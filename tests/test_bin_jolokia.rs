mod utils;

use std::fs;
use std::path::Path;

use utils::{FIXTURES_DIR, checksum, run};

#[test]
fn short_help() {
    let output = run(&["-h"]);
    dbg!(&output);

    assert_eq!(output.exit_code, 0);

    assert!(output.stdout.contains(env!("CARGO_PKG_DESCRIPTION")));

    assert!(output.stdout.contains("keygen"));
    assert!(output.stdout.contains("encrypt"));
    assert!(output.stdout.contains("decrypt"));

    assert!(output.stdout.contains("<MESSAGE>"));
    assert!(output.stdout.contains("-a, --algorithm <ALGO>"));
    assert!(output.stdout.contains("default: ChaCha20-Poly1305"));
    assert!(output.stdout.contains("-k, --key"));
    assert!(output.stdout.contains("-r, --raw"));
    assert!(output.stdout.contains("-f, --file"));
    assert!(output.stdout.contains("-i, --in-place"));
    assert!(output.stdout.contains("-o, --output"));

    assert!(output.stdout.contains("-h, --help"));
    assert!(output.stdout.contains("-V, --version"));

    assert!(output.stdout.contains("`jolokia --help`"));
}

#[test]
fn long_help() {
    let output = run(&["--help"]);
    dbg!(&output);

    assert_eq!(output.exit_code, 0);

    // Short help.
    assert!(output.stdout.contains(env!("CARGO_PKG_DESCRIPTION")));

    assert!(output.stdout.contains("What does jolokia do?"));

    assert!(output.stdout.contains("Algorithms:"));
    assert!(output.stdout.contains("ChaCha20-Poly1305"));
    assert!(output.stdout.contains("HPKE"));
    assert!(output.stdout.contains("ROT-n"));
    assert!(!output.stdout.contains("Brainfuck"));

    assert!(output.stdout.contains("is the default algorithm"));
    assert!(output.stdout.contains("chacha20poly1305"));
    assert!(output.stdout.contains("rotn, rot"));

    assert!(output.stdout.contains("-a chacha"));
    assert!(output.stdout.contains("--algorithm hpke"));
    assert!(output.stdout.contains("-a rot"));
    assert!(output.stdout.contains("-a bf"));
}

#[test]
fn version() {
    let output = run(&["--version"]);
    dbg!(&output);

    assert_eq!(output.exit_code, 0);

    assert!(output.stdout.contains(env!("CARGO_PKG_NAME")));
    assert!(output.stdout.contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn failed_in_place_leaves_no_temporary_file() {
    // Work in an empty folder, to see every file left behind.
    let folder =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join("failed_in_place_leaves_no_temporary_file");
    _ = fs::remove_dir_all(&folder);
    fs::create_dir(&folder).unwrap();
    let file = folder.join("chat.webp");
    fs::copy(Path::new(FIXTURES_DIR).join("chat.webp"), &file).unwrap();
    let file_path = file.to_string_lossy().to_string();

    // Generate key.
    let output = run(&["keygen", "-a", "chacha"]);
    dbg!(&output);
    let key = output.stdout;

    // Encrypt file in-place.
    let output = run(&[
        "encrypt", "-r", "-a", "chacha", "-k", &key, "-f", &file_path, "-i",
    ]);
    dbg!(&output);
    assert_eq!(output.exit_code, 0);

    // Cut the end, so decryption fails only after writing out all the
    // chunks before it.
    let ciphertext = fs::read(&file).unwrap();
    fs::write(&file, &ciphertext[..ciphertext.len() - 100]).unwrap();
    let checksum_truncated = checksum(&file);

    // Decrypt file in-place.
    let output = run(&[
        "decrypt", "-r", "-a", "chacha", "-k", &key, "-f", &file_path, "-i",
    ]);
    dbg!(&output);

    assert_eq!(output.exit_code, 1);
    assert!(output.stderr.contains("Could not decrypt input."));
    assert_eq!(checksum(&file), checksum_truncated);
    let file_names: Vec<String> = fs::read_dir(&folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(file_names, ["chat.webp"]);
}
