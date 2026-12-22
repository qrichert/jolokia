pub mod cli;
pub mod ui;

use std::io::{Read, Write};

use secrecy::{ExposeSecret, zeroize::Zeroizing};

use jolokia::base64::{Base64Sink, Base64Source};
use jolokia::traits::{Base64Decode, Base64Encode, Cipher, Error, GeneratedKey};

#[allow(clippy::unnecessary_wraps)] // Keep return type consistent.
pub fn keygen(cipher: &dyn Cipher, add_newline: bool) -> Result<(), String> {
    match cipher.generate_key() {
        GeneratedKey::Symmetric(key) => {
            let key = Zeroizing::new(key.expose_secret().base64_encode());
            print!("{}", key.as_str());
        }
        GeneratedKey::Asymmetric { private, public } => {
            let public = Zeroizing::new(public.expose_secret().base64_encode());
            let private = Zeroizing::new(private.expose_secret().base64_encode());
            eprintln!("Public:");
            println!("{}", public.as_str());
            eprintln!("Private:");
            print!("{}", private.as_str());
        }
        GeneratedKey::None => {
            return Err("The selected algorithm does not generate keys.".to_string());
        }
    }
    if add_newline {
        println!();
    }
    Ok(())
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
        sink.finish()
            .map_err(|e| Error::Write(e.to_string()).to_string())?;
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
    output
        .flush()
        .map_err(|e| Error::Write(e.to_string()).to_string())
}

#[cfg(test)]
mod tests {
    use std::io;

    use jolokia::cipher::RotN;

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
