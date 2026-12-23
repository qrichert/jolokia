pub mod cli;
pub mod ui;

use std::io::{self, Read, Write};

use secrecy::{ExposeSecret, zeroize::Zeroizing};

use jolokia::base64::{Base64Sink, Base64Source};
use jolokia::traits::{Base64Decode, Base64Encode, Cipher, Error, GeneratedKey};

pub fn keygen<W: Write>(
    cipher: &dyn Cipher,
    mut output: W,
    add_newline: bool,
) -> Result<(), String> {
    match cipher.generate_key() {
        GeneratedKey::Symmetric(key) => {
            let key = Zeroizing::new(key.expose_secret().base64_encode());
            write!(output, "{}", key.as_str()).map_err(|e| write_error(&e))?;
        }
        GeneratedKey::Asymmetric { private, public } => {
            let public = Zeroizing::new(public.expose_secret().base64_encode());
            let private = Zeroizing::new(private.expose_secret().base64_encode());
            eprintln!("Public:");
            writeln!(output, "{}", public.as_str()).map_err(|e| write_error(&e))?;
            eprintln!("Private:");
            write!(output, "{}", private.as_str()).map_err(|e| write_error(&e))?;
        }
        GeneratedKey::None => {
            return Err("The selected algorithm does not generate keys.".to_string());
        }
    }
    if add_newline {
        writeln!(output).map_err(|e| write_error(&e))?;
    }

    flush_output(&mut output)
}

pub fn encrypt<R: Read, W: Write>(
    cipher: &dyn Cipher,
    key: &[u8],
    mut plaintext: R,
    mut output: W,
    from_raw_bytes: bool,
    add_newline: bool,
) -> Result<(), String> {
    let key = Zeroizing::new(decode_base64_key(key)?);

    if from_raw_bytes {
        cipher
            .encrypt_stream(&key, &mut plaintext, &mut output)
            .map_err(|e| e.to_string())?;
    } else {
        let mut sink = Base64Sink::new(&mut output);
        cipher
            .encrypt_stream(&key, &mut plaintext, &mut sink)
            .map_err(|e| e.to_string())?;
        sink.finish().map_err(|e| write_error(&e))?;
    }

    if add_newline && !cipher.terminates_output() {
        _ = writeln!(output);
    }

    flush_output(&mut output)
}

pub fn decrypt<R: Read, W: Write>(
    cipher: &dyn Cipher,
    key: &[u8],
    mut ciphertext: R,
    mut output: W,
    to_raw_bytes: bool,
) -> Result<(), String> {
    let key = Zeroizing::new(decode_base64_key(key)?);

    let mut source: Box<dyn Read> = if to_raw_bytes {
        Box::new(&mut ciphertext)
    } else {
        Box::new(Base64Source::new(&mut ciphertext))
    };

    cipher
        .decrypt_stream(&key, &mut source, &mut output)
        .map_err(|e| e.to_string())?;

    flush_output(&mut output)
}

fn decode_base64_key(key: &[u8]) -> Result<Vec<u8>, String> {
    match key.base64_decode() {
        Ok(key) => Ok(key),
        Err(reason) => Err(reason.to_string()),
    }
}

/// Write out everything `output` still holds back.
///
/// Buffered writers also do this when dropped, but they ignore errors
/// then, so a truncated output would pass for a complete one.
fn flush_output(output: &mut impl Write) -> Result<(), String> {
    output.flush().map_err(|e| write_error(&e))
}

fn write_error(reason: &io::Error) -> String {
    Error::Write(reason.to_string()).to_string()
}

#[cfg(test)]
mod tests {
    use jolokia::cipher::{ChaCha20Poly1305, Hpke, RotN};

    use super::*;

    const ROT_13_KEY: &[u8] = b"DQ"; // This is base64 for `13`.

    /// Writer whose underlying destination is full.
    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("disk full"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Writer whose underlying destination is full after one write.
    #[derive(Default)]
    struct OneWriteWriter {
        is_full: bool,
    }

    impl Write for OneWriteWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.is_full {
                return Err(io::Error::other("disk full"));
            }
            self.is_full = true;
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn keygen_reports_failed_immediate_write() {
        let error = keygen(&ChaCha20Poly1305, FailingWriter, false).unwrap_err();

        assert_eq!(error, "Could not write to output: disk full");
    }

    #[test]
    fn keygen_symmetric_reports_failed_final_write() {
        // `BufWriter` holds the output back until it is flushed.
        let output = io::BufWriter::new(FailingWriter);

        let error = keygen(&ChaCha20Poly1305, output, false).unwrap_err();

        assert_eq!(error, "Could not write to output: disk full");
    }

    #[test]
    fn keygen_asymmetric_reports_lost_private_key() {
        // Like stdout, `LineWriter` writes the public key right away,
        // because it ends with a newline, but holds the private key
        // back until it is flushed. There is only room for the public
        // key.
        let output = io::LineWriter::new(OneWriteWriter::default());

        let error = keygen(&Hpke, output, false).unwrap_err();

        assert_eq!(error, "Could not write to output: disk full");
    }

    #[test]
    fn encrypt_raw_reports_failed_final_write() {
        // `BufWriter` holds the output back until it is flushed.
        let output = io::BufWriter::new(FailingWriter);

        let error = encrypt(&RotN, ROT_13_KEY, b"a".as_slice(), output, true, false).unwrap_err();

        assert_eq!(error, "Could not write to output: disk full");
    }

    #[test]
    fn encrypt_base64_reports_failed_final_write() {
        // Base64 encodes groups of 3 bytes, so this single byte is held
        // back until encoding is finished.
        let plaintext = b"a".as_slice();

        let error = encrypt(&RotN, ROT_13_KEY, plaintext, FailingWriter, false, false).unwrap_err();

        assert_eq!(error, "Could not write to output: disk full");
    }

    #[test]
    fn encrypt_base64_reports_failed_final_write_when_buffered() {
        // The bytes held back by the encoder reach `BufWriter` last, so
        // flushing before encoding is finished would miss them.
        let output = io::BufWriter::new(FailingWriter);

        let error = encrypt(&RotN, ROT_13_KEY, b"a".as_slice(), output, false, false).unwrap_err();

        assert_eq!(error, "Could not write to output: disk full");
    }

    #[test]
    fn encrypt_base64_appends_newline_after_all_output() {
        let mut output = Vec::new();

        encrypt(&RotN, ROT_13_KEY, b"a".as_slice(), &mut output, false, true).unwrap();

        assert_eq!(output, b"bg\n"); // This is base64 for `n`.
    }

    #[test]
    fn decrypt_reports_failed_final_write() {
        // `BufWriter` holds the output back until it is flushed.
        let output = io::BufWriter::new(FailingWriter);

        let error = decrypt(&RotN, ROT_13_KEY, b"n".as_slice(), output, true).unwrap_err();

        assert_eq!(error, "Could not write to output: disk full");
    }
}
