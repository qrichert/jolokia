//! ChaCha20-Poly1305 implementation.
//!
//! This is the XChaCha20-Poly1305 variant. Its nonce is long enough to
//! be chosen at random for each message.
//!
//! # Message Format
//!
//! All ciphertexts begin with a **5-byte header**:
//! 1. **Algorithm ID**: 4 ASCII bytes, `b"CH20"`.
//! 2. **Version**: 1 byte, currently `0x01`.
//!
//! After the header comes the **stream framing**:
//!
//! ```text
//! [ header (5) ]
//! [ 19-byte nonce prefix ]
//! [ chunk 1 4096-byte ciphertext + 16-byte tag ]
//! [ chunk 2 4096-byte ciphertext + 16-byte tag ]
//!   ⋮
//! [ last chunk 0 to 4095-byte ciphertext + 16-byte tag ]
//! ```
//!
//! - **Nonce prefix** (19 bytes) is generated once per stream;
//!   it forms the high bits of each AEAD nonce under the `StreamBE32`
//!   scheme.
//!
//! - Each **chunk** encrypts 4096 bytes of plaintext, producing
//!   ciphertext + 16 bytes of Poly1305 tag. All chunks but the last are
//!   full, no matter how the plaintext was read. Their sizes would
//!   otherwise reveal it (e.g., the length of each line typed on a
//!   terminal).
//!
//! - The **last chunk** is always shorter, which is how the receiver
//!   recognizes it. If there is no plaintext left for it, it is empty.
//!   It is the only one encrypted with the "last block" flag of the
//!   `StreamBE32` scheme, so neither a message that was cut nor one
//!   followed by more data ends with a valid last chunk.
//!
//! - The header is authenticated along with each chunk (as associated
//!   data), so its version can't be changed.
//!
//! - An incomplete header or nonce prefix is a read error. After them,
//!   anything missing, added or changed is a decryption error.

use std::io::{Read, Write};

use aead::{Generate, Payload};
use aead_stream::{DecryptorBE32, EncryptorBE32};
use chacha20poly1305::aead::KeyInit;
use chacha20poly1305::{Key, XChaCha20Poly1305};
use secrecy::SecretSlice;

use crate::traits::{self, Cipher, Error, GeneratedKey};

// Contains algorithm name (4-bytes) and version (1-byte).
//
// SECURITY: The version is only protected because the header is passed
// as associated data to every chunk. Otherwise, one could change it to
// make a message pass for one in another version, possibly with weaker
// guarantees.
const HEADER: &[u8; 5] = b"CH20\x01";

// Plaintext bytes per chunk, except in the last one, which has fewer.
const CHUNK_LEN: usize = 4096;
// Poly1305 tag at the end of each encrypted chunk.
const TAG_LEN: usize = 16;

pub struct ChaCha20Poly1305;

impl Cipher for ChaCha20Poly1305 {
    /// Generate a 32-byte (256-bit) encryption key.
    fn generate_key(&self) -> GeneratedKey {
        let key = Key::generate();
        GeneratedKey::Symmetric(SecretSlice::from(key.to_vec()))
    }

    fn encrypt_stream(
        &self,
        key: &[u8],
        reader: &mut dyn Read,
        writer: &mut dyn Write,
    ) -> traits::Result<()> {
        let key = <&Key>::try_from(key).map_err(|_| Error::Encrypt)?;
        let cipher = XChaCha20Poly1305::new(key);

        writer
            .write_all(HEADER)
            .map_err(|e| Error::Write(e.to_string()))?;

        // 19-bytes (152-bits); unique per message.
        //
        // SECURITY: Two messages with the same key and nonce prefix
        // would reveal information about their contents, and enable
        // forging others. This many random bytes make it practically
        // impossible.
        //
        // As per the StreamBE32 docs:
        //
        //     [StreamBE32] uses a 32-bit big endian counter and 1-byte
        //     "last block" flag stored as the last 5-bytes of the AEAD
        //     nonce.
        //
        // XChaCha20-Poly1305 uses a 24-byte nonce, so 24 - 5 = 19
        // bytes.
        let nonce_prefix = <[u8; 19]>::generate();

        writer
            .write_all(&nonce_prefix)
            .map_err(|e| Error::Write(e.to_string()))?;

        let mut encryptor = EncryptorBE32::from_aead(cipher, (&nonce_prefix).into());

        let mut buffer = Vec::with_capacity(CHUNK_LEN);
        loop {
            // SECURITY: A read error must return before the last chunk
            // is written, or incomplete input would be accepted as a
            // complete message during decryption.
            read_until_full_or_eof(reader, &mut buffer, CHUNK_LEN)?;

            let payload = Payload {
                msg: &buffer,
                aad: HEADER,
            };

            if buffer.len() < CHUNK_LEN {
                let chunk = encryptor
                    .encrypt_last(payload)
                    .map_err(|_| Error::Encrypt)?;
                return writer
                    .write_all(&chunk)
                    .map_err(|e| Error::Write(e.to_string()));
            }

            // Encrypt 4096 bytes of plaintext, yielding:
            //     4096-byte ciphertext + 16-byte AEAD auth tag.
            let chunk = encryptor
                .encrypt_next(payload)
                .map_err(|_| Error::Encrypt)?;
            writer
                .write_all(&chunk)
                .map_err(|e| Error::Write(e.to_string()))?;
        }
    }

    fn decrypt_stream(
        &self,
        key: &[u8],
        reader: &mut dyn Read,
        writer: &mut dyn Write,
    ) -> traits::Result<()> {
        let key = <&Key>::try_from(key).map_err(|_| Error::Decrypt)?;
        let cipher = XChaCha20Poly1305::new(key);

        let mut header = [0u8; HEADER.len()];
        reader
            .read_exact(&mut header)
            .map_err(|e| Error::Read(e.to_string()))?;
        if header[..4] != HEADER[..4] {
            return Err(Error::Algorithm);
        }
        if header[4] != HEADER[4] {
            return Err(Error::Other(format!(
                "Message format version {} is not supported, only version {}.",
                header[4], HEADER[4],
            )));
        }

        let mut nonce_prefix = [0u8; 19];
        reader
            .read_exact(&mut nonce_prefix)
            .map_err(|e| Error::Read(e.to_string()))?;

        let mut decryptor = DecryptorBE32::from_aead(cipher, (&nonce_prefix).into());

        // Extra 16-bytes for the AEAD auth tag at the end of each chunk.
        let mut chunk_buf: Vec<u8> = Vec::with_capacity(CHUNK_LEN + TAG_LEN);
        loop {
            // Read the encrypted chunk.
            read_until_full_or_eof(reader, &mut chunk_buf, CHUNK_LEN + TAG_LEN)?;

            let payload = Payload {
                msg: &chunk_buf,
                aad: HEADER,
            };

            // SECURITY: Reaching the end of the input does not prove
            // that the message is complete, because anyone can cut it.
            // Only a valid last chunk does. Without one, this must
            // fail.
            if chunk_buf.len() < CHUNK_LEN + TAG_LEN {
                let chunk = decryptor
                    .decrypt_last(payload)
                    .map_err(|_| Error::Decrypt)?;
                return writer
                    .write_all(&chunk)
                    .map_err(|e| Error::Write(e.to_string()));
            }

            let chunk = decryptor
                .decrypt_next(payload)
                .map_err(|_| Error::Decrypt)?;

            writer
                .write_all(&chunk)
                .map_err(|e| Error::Write(e.to_string()))?;
        }
    }
}

/// Replace the contents of `buffer` with the next `length` bytes.
///
/// If there are fewer bytes in `buffer` afterwards, the end of the
/// input was reached. A single `read()` can't tell, because it may
/// return fewer bytes at any time.
fn read_until_full_or_eof(
    reader: &mut dyn Read,
    buffer: &mut Vec<u8>,
    length: usize,
) -> traits::Result<()> {
    buffer.clear();
    reader
        .take(length as u64)
        .read_to_end(buffer)
        .map_err(|e| Error::Read(e.to_string()))?;
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use std::io::{self, Cursor};

    use super::*;

    use crate::traits::Base64Decode;

    const KEY: [u8; 32] = [7; 32];

    // After the header and the nonce prefix.
    const FIRST_CHUNK_START: usize = HEADER.len() + 19;
    // Ciphertext and tag.
    const FIRST_CHUNK_END: usize = FIRST_CHUNK_START + 4096 + 16;

    /// Reader whose underlying source is broken.
    struct FailingReader;

    impl Read for FailingReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("disk failure"))
        }
    }

    /// Reader that returns a single byte at a time.
    struct OneByteReader<'a>(&'a [u8]);

    impl Read for OneByteReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(1);
            self.0.read(&mut buf[..n])
        }
    }

    // Note: We can't really test encryption alone, because the result
    // is not deteministic (the nonce prevents identical plaintexts from
    // encrypting to the same ciphertext).

    #[test]
    fn chacha_encrypt_decrypt_roundtrip() {
        let key = "aZZfFANQlAtS5jxyyzHh0R8BWpHGDR2iqsBqROXzPkQ"
            .base64_decode()
            .unwrap();
        let plaintext = b"hello, world!";

        let encrypted = ChaCha20Poly1305.encrypt(&key, plaintext).unwrap();

        let decrypted = ChaCha20Poly1305.decrypt(&key, &encrypted).unwrap();
        let decrypted = String::from_utf8_lossy(&decrypted);

        assert_eq!(decrypted, "hello, world!");
    }

    #[test]
    fn chacha_encrypt_decrypt_streaming_roundtrip_shorter_than_a_chunk() {
        let key = "aZZfFANQlAtS5jxyyzHh0R8BWpHGDR2iqsBqROXzPkQ"
            .base64_decode()
            .unwrap();
        let plaintext = b"hello, world!";

        // Chunks are `4096 + 16 = 4112` bytes (message + auth).
        assert!(plaintext.len() < 4096, "{} >= 4096", plaintext.len());

        let mut encrypted = Vec::new();
        // TODO: We don't need the `new()`s here.
        // `ChaCha20Poly1305.encrypt_stream()` works.
        ChaCha20Poly1305
            .encrypt_stream(&key, &mut Cursor::new(plaintext), &mut encrypted)
            .unwrap();
        dbg!(&encrypted);

        assert!(encrypted.len() > 8);

        let mut decrypted = Vec::new();
        ChaCha20Poly1305
            .decrypt_stream(&key, &mut Cursor::new(encrypted), &mut decrypted)
            .unwrap();
        let decrypted = String::from_utf8_lossy(&decrypted);
        dbg!(&decrypted);

        assert_eq!(decrypted, "hello, world!");
    }

    #[test]
    fn chacha_encrypt_decrypt_streaming_roundtrip_same_length_as_a_chunk() {
        let key = "aZZfFANQlAtS5jxyyzHh0R8BWpHGDR2iqsBqROXzPkQ"
            .base64_decode()
            .unwrap();
        let mut plaintext = b"hello, world!".repeat(315);
        plaintext.extend(b"1");

        // Chunks are `4096 + 16 = 4112` bytes (message + auth).
        assert_eq!(plaintext.len(), 4096);

        let mut encrypted = Vec::new();
        ChaCha20Poly1305
            .encrypt_stream(&key, &mut Cursor::new(plaintext), &mut encrypted)
            .unwrap();
        dbg!(&encrypted);

        assert!(encrypted.len() > 8);

        let mut decrypted = Vec::new();
        ChaCha20Poly1305
            .decrypt_stream(&key, &mut Cursor::new(encrypted), &mut decrypted)
            .unwrap();
        let decrypted = String::from_utf8_lossy(&decrypted);
        dbg!(&decrypted);

        assert_eq!(decrypted, "hello, world!".repeat(315) + "1");
    }

    #[test]
    fn chacha_encrypt_decrypt_streaming_roundtrip_longer_than_a_chunk() {
        let key = "aZZfFANQlAtS5jxyyzHh0R8BWpHGDR2iqsBqROXzPkQ"
            .base64_decode()
            .unwrap();
        let plaintext = b"hello, world!".repeat(320);

        // Chunks are `4096 + 16 = 4112` bytes (message + auth).
        assert!(plaintext.len() > 4096, "{} <= 4096", plaintext.len());

        let mut encrypted = Vec::new();
        ChaCha20Poly1305
            .encrypt_stream(&key, &mut Cursor::new(plaintext), &mut encrypted)
            .unwrap();
        dbg!(&encrypted);

        assert!(encrypted.len() > 8);

        let mut decrypted = Vec::new();
        ChaCha20Poly1305
            .decrypt_stream(&key, &mut Cursor::new(encrypted), &mut decrypted)
            .unwrap();
        let decrypted = String::from_utf8_lossy(&decrypted);
        dbg!(&decrypted);

        assert_eq!(decrypted, "hello, world!".repeat(320));
    }

    #[test]
    fn chacha_encrypt_stream_propagates_read_errors() {
        let key = "aZZfFANQlAtS5jxyyzHh0R8BWpHGDR2iqsBqROXzPkQ"
            .base64_decode()
            .unwrap();
        let mut reader = b"attack".as_slice().chain(FailingReader);

        let error = ChaCha20Poly1305
            .encrypt_stream(&key, &mut reader, &mut Vec::new())
            .unwrap_err();

        assert_eq!(error, Error::Read("disk failure".to_string()));
    }

    #[test]
    fn chacha_encrypt_stream_does_not_complete_message_after_read_error() {
        let key = "aZZfFANQlAtS5jxyyzHh0R8BWpHGDR2iqsBqROXzPkQ"
            .base64_decode()
            .unwrap();
        let mut reader = b"attack".as_slice().chain(FailingReader);

        let mut encrypted = Vec::new();
        _ = ChaCha20Poly1305.encrypt_stream(&key, &mut reader, &mut encrypted);

        // The key is correct, so only the missing last chunk can make
        // decryption fail.
        let error = ChaCha20Poly1305.decrypt(&key, &encrypted).unwrap_err();
        assert_eq!(error, Error::Decrypt);
    }

    #[test]
    fn chacha_encrypt_decrypt_empty_message_roundtrip() {
        let encrypted = ChaCha20Poly1305.encrypt(&KEY, b"").unwrap();

        let decrypted = ChaCha20Poly1305.decrypt(&KEY, &encrypted).unwrap();

        assert_eq!(decrypted, b"");
    }

    #[test]
    fn chacha_encrypt_decrypt_roundtrip_around_chunk_boundaries() {
        for length in [1, 4095, 4096, 4097, 8191, 8192, 8193] {
            let plaintext = vec![b'a'; length];

            let encrypted = ChaCha20Poly1305.encrypt(&KEY, &plaintext).unwrap();
            let decrypted = ChaCha20Poly1305.decrypt(&KEY, &encrypted).unwrap();

            assert_eq!(decrypted, plaintext, "{length} bytes");
        }
    }

    #[test]
    fn chacha_encrypt_uses_new_nonce_prefix_for_each_message() {
        let first = ChaCha20Poly1305.encrypt(&KEY, b"hello").unwrap();
        let second = ChaCha20Poly1305.encrypt(&KEY, b"hello").unwrap();

        assert_ne!(
            first[HEADER.len()..FIRST_CHUNK_START],
            second[HEADER.len()..FIRST_CHUNK_START],
        );
    }

    #[test]
    fn chacha_encrypt_ends_with_empty_chunk_if_others_are_full() {
        let encrypted = ChaCha20Poly1305.encrypt(&KEY, &[b'a'; 4096]).unwrap();

        // An empty chunk is only a tag.
        assert_eq!(encrypted.len(), FIRST_CHUNK_END + 16);
    }

    #[test]
    fn chacha_encrypt_stream_does_not_reveal_read_sizes() {
        let plaintext = [b'a'; 5000];

        let mut encrypted = Vec::new();
        ChaCha20Poly1305
            .encrypt_stream(&KEY, &mut OneByteReader(&plaintext), &mut encrypted)
            .unwrap();

        // Two chunks, as if the plaintext had been read at once.
        assert_eq!(encrypted.len(), FIRST_CHUNK_END + (5000 - 4096) + 16);
    }

    #[test]
    fn chacha_decrypt_stream_propagates_read_errors() {
        let encrypted = ChaCha20Poly1305.encrypt(&KEY, b"attack").unwrap();
        let mut reader = encrypted[..encrypted.len() - 1].chain(FailingReader);

        let error = ChaCha20Poly1305
            .decrypt_stream(&KEY, &mut reader, &mut Vec::new())
            .unwrap_err();

        assert_eq!(error, Error::Read("disk failure".to_string()));
    }

    #[test]
    fn chacha_decrypt_stream_accepts_short_reads() {
        let plaintext = [b'a'; 5000];
        let encrypted = ChaCha20Poly1305.encrypt(&KEY, &plaintext).unwrap();

        let mut decrypted = Vec::new();
        ChaCha20Poly1305
            .decrypt_stream(&KEY, &mut OneByteReader(&encrypted), &mut decrypted)
            .unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn chacha_decrypt_rejects_message_cut_anywhere() {
        let encrypted = ChaCha20Poly1305.encrypt(&KEY, b"hello").unwrap();

        for length in 0..encrypted.len() {
            let result = ChaCha20Poly1305.decrypt(&KEY, &encrypted[..length]);
            assert!(result.is_err(), "{length} bytes");
        }
    }

    #[test]
    fn chacha_decrypt_rejects_message_cut_after_full_chunk() {
        let encrypted = ChaCha20Poly1305.encrypt(&KEY, &[b'a'; 10_000]).unwrap();

        let error = ChaCha20Poly1305
            .decrypt(&KEY, &encrypted[..FIRST_CHUNK_END])
            .unwrap_err();

        assert_eq!(error, Error::Decrypt);
    }

    #[test]
    fn chacha_decrypt_rejects_message_with_missing_middle_chunk() {
        let encrypted = ChaCha20Poly1305.encrypt(&KEY, &[b'a'; 10_000]).unwrap();
        let second_chunk_end = FIRST_CHUNK_END + 4096 + 16;

        let shortened = [
            &encrypted[..FIRST_CHUNK_END],
            &encrypted[second_chunk_end..],
        ]
        .concat();

        let error = ChaCha20Poly1305.decrypt(&KEY, &shortened).unwrap_err();
        assert_eq!(error, Error::Decrypt);
    }

    #[test]
    fn chacha_decrypt_rejects_message_emptied_of_all_full_chunks() {
        // 8192 is a multiple of 4096, so the last chunk is empty.
        let encrypted = ChaCha20Poly1305.encrypt(&KEY, &[b'a'; 8192]).unwrap();
        let last_chunk = &encrypted[encrypted.len() - 16..];

        let emptied = [&encrypted[..FIRST_CHUNK_START], last_chunk].concat();

        let error = ChaCha20Poly1305.decrypt(&KEY, &emptied).unwrap_err();
        assert_eq!(error, Error::Decrypt);
    }

    #[test]
    fn chacha_decrypt_rejects_data_after_message() {
        let mut encrypted = ChaCha20Poly1305.encrypt(&KEY, b"hello").unwrap();
        encrypted.push(0);

        let error = ChaCha20Poly1305.decrypt(&KEY, &encrypted).unwrap_err();

        assert_eq!(error, Error::Decrypt);
    }

    #[test]
    fn chacha_decrypt_rejects_unsupported_format_version() {
        let mut encrypted = ChaCha20Poly1305.encrypt(&KEY, b"hello").unwrap();
        encrypted[4] = 255;

        let error = ChaCha20Poly1305.decrypt(&KEY, &encrypted).unwrap_err();

        assert_eq!(
            error,
            Error::Other(
                "Message format version 255 is not supported, only version 1.".to_string()
            )
        );
    }
}
