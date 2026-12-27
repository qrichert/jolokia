mod utils;

use std::fs;
use std::path::Path;

#[cfg(unix)]
use utils::get_text_file;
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

#[cfg(unix)]
#[test]
fn in_place_keeps_file_mode() {
    use std::os::unix::fs::PermissionsExt;

    let file = get_text_file("in_place_keeps_file_mode");
    let file_path = file.to_string_lossy().to_string();
    // No umask gives a new file the execute bit.
    fs::set_permissions(&file, fs::Permissions::from_mode(0o740)).unwrap();

    // Encrypt file in-place.
    let output = run(&["encrypt", "-a", "rot", "-f", &file_path, "-i"]);
    dbg!(&output);

    assert_eq!(output.exit_code, 0);
    let mode = fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o740);
}

#[cfg(unix)]
#[test]
fn in_place_keeps_file_group() {
    use std::os::unix::fs::{MetadataExt, chown};

    // Work in an empty folder, so the file has the group a new file
    // gets there.
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join("in_place_keeps_file_group");
    _ = fs::remove_dir_all(&folder);
    fs::create_dir(&folder).unwrap();
    let file = folder.join("lorem.txt");
    fs::copy(Path::new(FIXTURES_DIR).join("lorem.txt"), &file).unwrap();
    let file_path = file.to_string_lossy().to_string();

    let new_file_group = fs::metadata(&file).unwrap().gid();
    let Some(group) = get_group_ids()
        .into_iter()
        .find(|&group| group != new_file_group)
    else {
        eprintln!("Skipped: no other group to move the file to.");
        return;
    };
    chown(&file, None, Some(group)).unwrap();

    // Encrypt file in-place.
    let output = run(&["encrypt", "-a", "rot", "-f", &file_path, "-i"]);
    dbg!(&output);

    assert_eq!(output.exit_code, 0);
    assert_eq!(fs::metadata(&file).unwrap().gid(), group);
}

#[cfg(unix)]
#[test]
fn in_place_through_symlink_replaces_target() {
    let target = get_text_file("in_place_through_symlink_replaces_target");
    let checksum_original = checksum(&target);
    let link = target.with_file_name("in_place_through_symlink_replaces_target_link.txt");
    _ = fs::remove_file(&link);
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let link_path = link.to_string_lossy().to_string();

    // Encrypt link in-place.
    let output = run(&["encrypt", "-a", "rot", "-f", &link_path, "-i"]);
    dbg!(&output);

    assert_eq!(output.exit_code, 0);
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());

    // Decrypt target in-place.
    let target_path = target.to_string_lossy().to_string();
    let output = run(&["decrypt", "-a", "rot", "-f", &target_path, "-i"]);
    dbg!(&output);

    assert_eq!(output.exit_code, 0);
    assert_eq!(checksum(&target), checksum_original);
}

#[cfg(unix)]
#[test]
fn output_to_hard_link_of_input_keeps_input() {
    let file = get_text_file("output_to_hard_link_of_input_keeps_input");
    let checksum_original = checksum(&file);
    let file_path = file.to_string_lossy().to_string();
    let hard_link = file.with_file_name("output_to_hard_link_of_input_keeps_input_link.txt");
    _ = fs::remove_file(&hard_link);
    fs::hard_link(&file, &hard_link).unwrap();
    let hard_link_path = hard_link.to_string_lossy().to_string();

    // Encrypt file to its hard link.
    let output = run(&[
        "encrypt",
        "-a",
        "rot",
        "-f",
        &file_path,
        "-o",
        &hard_link_path,
    ]);
    dbg!(&output);
    assert_eq!(output.exit_code, 0);
    assert_eq!(checksum(&file), checksum_original);

    // Decrypt hard link in-place.
    let output = run(&["decrypt", "-a", "rot", "-f", &hard_link_path, "-i"]);
    dbg!(&output);

    assert_eq!(output.exit_code, 0);
    assert_eq!(checksum(&hard_link), checksum_original);
}

#[cfg(unix)]
#[test]
fn output_to_hard_link_of_input_in_unresolvable_folder_keeps_input() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    // Paths can't be resolved below a parent folder we can't search,
    // but files can still be opened from inside.
    let parent = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("output_to_hard_link_of_input_in_unresolvable_folder_keeps_input");
    let folder = parent.join("folder");
    _ = fs::set_permissions(&parent, fs::Permissions::from_mode(0o700));
    _ = fs::remove_dir_all(&parent);
    fs::create_dir_all(&folder).unwrap();
    let file = folder.join("lorem.txt");
    fs::copy(Path::new(FIXTURES_DIR).join("lorem.txt"), &file).unwrap();
    let checksum_original = checksum(&file);
    fs::hard_link(&file, folder.join("link.txt")).unwrap();
    if fs::metadata(&file).unwrap().uid() == 0 {
        eprintln!("Skipped: root can search any folder.");
        return;
    }

    // Encrypt file to its hard link, from inside the folder. The folder
    // can't be entered once the parent can't be searched, so the shell
    // enters it first.
    let output = std::process::Command::new("sh")
        .arg("-c")
        .arg(r#"cd "$1" && chmod 600 "$2" && "$3" encrypt -a rot -f lorem.txt -o link.txt"#)
        .arg("sh")
        .arg(&folder)
        .arg(&parent)
        .arg(env!("CARGO_BIN_EXE_jolokia"))
        .output()
        .unwrap();
    dbg!(&output);
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();

    assert_eq!(output.status.code(), Some(1));
    // Shows the shell got to the command.
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("Could not resolve the path of 'link.txt'")
    );
    assert_eq!(checksum(&file), checksum_original);
}

/// The IDs of the groups we're in, as `id -G` lists them.
#[cfg(unix)]
fn get_group_ids() -> Vec<u32> {
    let output = std::process::Command::new("id").arg("-G").output().unwrap();
    String::from_utf8(output.stdout)
        .unwrap()
        .split_whitespace()
        .map(|group| group.parse().unwrap())
        .collect()
}
