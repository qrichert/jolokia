mod cmd;

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::SystemTime;
use std::{env, fs, process};

use lessify::Pager;
use secrecy::{ExposeSecret, SecretSlice};

use jolokia::traits::{Cipher, GeneratedKey};

use cmd::{cli, ui};

// TODO: This deserves refactoring. Error handling is inconsistent, and
// `if is_in_place` logic is brittle because correctness is not enforced
// by the compiler. But it's fine for now as long as we don't add new
// features.

fn main() {
    let args = match cli::Args::build_from_args(env::args().skip(1)) {
        Ok(args) => args,
        Err(err) => {
            eprintln!(
                "\
{fatal}: {err}.
Try '{bin} -h' for help.",
                fatal = ui::Color::error("fatal"),
                bin = env!("CARGO_BIN_NAME")
            );
            process::exit(2);
        }
    };

    if args.long_help {
        long_help();
    } else if args.short_help {
        short_help();
    } else if args.version {
        version();
    } else if let Some(command) = args.command {
        if let Err(reason) = execute_command(command, &args) {
            eprintln!(
                "{error}: {reason}{}",
                // Errors from dependencies may or may not end with `.`.
                if reason.ends_with('.') { "" } else { "." },
                error = ui::Color::error("error"),
            );
            process::exit(1);
        }
    } else {
        // No arguments.
        short_help();
    }
}

fn execute_command(command: cli::Command, args: &cli::Args) -> Result<(), String> {
    let algorithm = args.algorithm.unwrap_or_default();
    let cipher: Box<dyn Cipher> = algorithm.into();
    let add_newline = args.output == cli::Output::Stdout;

    match command {
        cli::Command::KeyGen => cmd::keygen(cipher.as_ref(), io::stdout(), add_newline),
        cli::Command::Encrypt | cli::Command::Decrypt => {
            let is_in_place = is_input_file_used_for_output(args);

            let cipher = cipher.as_ref();
            let key = get_key_or_default(args, algorithm);
            let message = get_message_or_exit(args);
            let output = if is_in_place {
                get_temporary_file_or_exit(args)
            } else {
                get_output_or_exit(args)
            };

            let key = key.expose_secret();
            let result = if command == cli::Command::Encrypt {
                cmd::encrypt(cipher, key, message, output, args.raw, add_newline)
            } else {
                cmd::decrypt(cipher, key, message, output, args.raw)
            };

            // SECURITY: The temporary file may hold part of the
            // plaintext, which a failed command must not leave behind.
            if is_in_place && result.is_err() {
                remove_temporary_file(args);
            }
            result?;

            if is_in_place {
                override_output_file_with_temporary_file_or_exit(args);
            }

            Ok(())
        }
    }
}

fn is_input_file_used_for_output(args: &cli::Args) -> bool {
    let (Some(cli::Message::File(input_file)), cli::Output::File(output_file)) =
        (&args.message, &args.output)
    else {
        return false;
    };
    let is_same_canonical_path = matches!(
        (input_file.canonicalize(), output_file.canonicalize()),
        (Ok(input_file), Ok(output_file)) if input_file == output_file
    );
    // SECURITY: Compare the paths as given too. Resolving them fails
    // below a parent folder we can't search, where the files can still
    // be opened, and `File::create()` would empty the input before it
    // is read.
    is_same_canonical_path || may_be_same_regular_file(input_file, output_file)
}

/// Whether both paths may lead to the same regular file, as hard links
/// do.
///
/// It is `true` when unsure, since the in-place path that follows is
/// safe for any output file, and fails if the error lasts.
#[cfg(unix)]
fn may_be_same_regular_file(file_a: &Path, file_b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    let is_missing = |metadata: &io::Result<fs::Metadata>| {
        metadata
            .as_ref()
            .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    };

    match (fs::metadata(file_a), fs::metadata(file_b)) {
        (Ok(file_a), Ok(file_b)) => {
            // Regular files only: `/dev/stdin` and `/dev/stdout` can
            // lead to the same terminal, and writing to it doesn't
            // overwrite the input.
            file_a.is_file() && file_a.dev() == file_b.dev() && file_a.ino() == file_b.ino()
        }
        // A missing file can't be the other one.
        (file_a, file_b) if is_missing(&file_a) || is_missing(&file_b) => false,
        // SECURITY: Other errors can be transient (e.g. I/O errors), and
        // `File::create()` would empty the input if both paths lead to
        // it.
        _ => true,
    }
}

#[cfg(not(unix))]
fn may_be_same_regular_file(_file_a: &Path, _file_b: &Path) -> bool {
    false
}

fn get_key_or_default(args: &cli::Args, algorithm: cli::Algorithm) -> SecretSlice<u8> {
    if algorithm == cli::Algorithm::RotN || algorithm == cli::Algorithm::Brainfuck {
        // Special do-not-warn cases.
        algorithm.default_key().get_symmetric().clone()
    } else if let Some(ref key) = args.key {
        SecretSlice::from(key.expose_secret().as_bytes().to_vec())
    } else {
        eprintln!(
            "\
{warning}: Using {package}'s default cipher key.

                       {b}THIS IS NOT SECURE!{rt}

Anyone using {package} will be able to decrypt your messages. To generate
a unique cipher key, run `{bin} keygen`, and use it on the command line
with `--key`, or set the `{key_env_var}` environment variable.",
            warning = ui::Color::warning("warning"),
            package = env!("CARGO_PKG_NAME"),
            bin = env!("CARGO_BIN_NAME"),
            key_env_var = cli::KEY_ENV_VAR,
            b = ui::Color::maybe_color(ui::color::BOLD),
            rt = ui::Color::maybe_color(ui::color::RESET),
        );

        let key = algorithm.default_key();
        match key {
            GeneratedKey::Symmetric(_) => key.get_symmetric(),
            GeneratedKey::Asymmetric { .. } => match args.command {
                Some(cli::Command::Encrypt) => key.get_asymmetric_public(),
                Some(cli::Command::Decrypt) => key.get_asymmetric_private(),
                _ => unreachable!(),
            },
            GeneratedKey::None => unreachable!(),
        }
        .clone()
    }
}

fn get_message_or_exit(args: &cli::Args) -> Box<dyn Read> {
    if let Some(ref message) = args.message {
        match message {
            cli::Message::String(message) => Box::new(io::Cursor::new(message.to_owned())),
            cli::Message::File(file) => {
                let f = match fs::File::open(file) {
                    Ok(f) => f,
                    Err(reason) => {
                        eprintln!(
                            "{error}: Could not read '{}': {reason}.",
                            file.display(),
                            error = ui::Color::error("error")
                        );
                        process::exit(1);
                    }
                };
                let reader = io::BufReader::new(f);
                Box::new(reader)
            }
            cli::Message::Stdin => Box::new(io::stdin()),
        }
    } else {
        eprintln!(
            "{fatal}: You must provide a message.",
            fatal = ui::Color::error("fatal")
        );
        process::exit(2);
    }
}

fn get_output_or_exit(args: &cli::Args) -> Box<dyn Write> {
    match args.output {
        cli::Output::File(ref file) => {
            let f = match fs::File::create(file) {
                Ok(f) => f,
                Err(reason) => {
                    eprintln!(
                        "{error}: Could not open file for writing '{}': {reason}.",
                        file.display(),
                        error = ui::Color::error("error")
                    );
                    process::exit(1);
                }
            };
            let writer = io::BufWriter::new(f);
            Box::new(writer)
        }
        cli::Output::Stdout | cli::Output::Redirected => Box::new(io::stdout()),
    }
}

fn get_temporary_file_or_exit(args: &cli::Args) -> Box<dyn Write> {
    debug_assert!(
        is_input_file_used_for_output(args),
        "Should only get called if in-place ciphering."
    );
    let resolved_file = resolve_output_file_or_exit(args);
    let tmp_file = build_temporary_file_path(args);
    let f = match create_temporary_file(&tmp_file) {
        Ok(f) => f,
        Err(reason) => {
            eprintln!(
                "{error}: Could not open file for writing '{}': {reason}.",
                tmp_file.display(),
                error = ui::Color::error("error")
            );
            process::exit(1);
        }
    };
    if let Err(reason) = copy_owner_and_permissions(resolved_file, &f) {
        remove_temporary_file(args);
        let cli::Output::File(ref file) = args.output else {
            unreachable!("if in-place, it's necessarily a file");
        };
        eprintln!(
            "{error}: Could not keep the owner and permissions of '{}': {reason}.",
            file.display(),
            error = ui::Color::error("error")
        );
        process::exit(1);
    }
    let writer = io::BufWriter::new(f);
    Box::new(writer)
}

fn create_temporary_file(tmp_file: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    // Never empty an existing file, and never keep its mode.
    options.write(true).create_new(true);
    // SECURITY: Others can't open the temporary file before it gets the
    // permissions of the file it replaces, since an open file stays
    // readable after a change of mode.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(tmp_file)
}

/// Give the temporary file the owner, group and permissions of the file
/// it replaces.
///
/// It fails on another user's file, unless running as root. ACLs,
/// extended attributes and other hard links to the file are lost.
#[cfg(unix)]
fn copy_owner_and_permissions(file: &Path, tmp_file: &fs::File) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, fchown};

    let metadata = fs::metadata(file)?;
    let mut permissions = metadata.permissions();
    fchown(tmp_file, Some(metadata.uid()), None)?;
    if fchown(tmp_file, None, Some(metadata.gid())).is_err() {
        // SECURITY: The temporary file keeps the group it was created
        // with (the folder's or ours), which must not get the access of
        // the file's group.
        permissions.set_mode(permissions.mode() & !0o070);
    }
    // This includes the setuid and setgid bits, which writing to the
    // file clears, unless running as root.
    tmp_file.set_permissions(permissions)
}

/// Give the temporary file the permissions of the file it replaces.
///
/// The owner is not kept outside Unix.
#[cfg(not(unix))]
fn copy_owner_and_permissions(file: &Path, tmp_file: &fs::File) -> io::Result<()> {
    tmp_file.set_permissions(fs::metadata(file)?.permissions())
}

fn override_output_file_with_temporary_file_or_exit(args: &cli::Args) {
    debug_assert!(
        is_input_file_used_for_output(args),
        "Should only get called if in-place ciphering."
    );
    let cli::Output::File(ref file) = args.output else {
        unreachable!("if in-place, it's necessarily a file");
    };
    let tmp_file = build_temporary_file_path(args);
    if let Err(reason) = std::fs::rename(tmp_file, resolve_output_file_or_exit(args)) {
        remove_temporary_file(args);
        eprintln!(
            "{error}: Could not override '{}': {reason}.",
            file.display(),
            error = ui::Color::error("error")
        );
        process::exit(1);
    }
}

fn remove_temporary_file(args: &cli::Args) {
    let tmp_file = build_temporary_file_path(args);
    if let Err(reason) = fs::remove_file(&tmp_file) {
        eprintln!(
            "{warning}: Could not remove '{}': {reason}.",
            tmp_file.display(),
            warning = ui::Color::warning("warning")
        );
    }
}

// TODO: Not good that we need to call this more than once, refactoring
// would do some good. This whole in-place thing doesn't "fit in" with
// the current design, it's too crafty.
fn build_temporary_file_path(args: &cli::Args) -> PathBuf {
    // File name can't change from create to rename or removal.
    static EXTENSION: OnceLock<String> = OnceLock::new();

    // Next to the file it replaces, so the rename stays on one
    // filesystem.
    resolve_output_file_or_exit(args).with_extension(EXTENSION.get_or_init(|| {
        let mut extension = env!("CARGO_CRATE_NAME").to_string();
        if let Ok(timestamp) = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|t| t.as_micros())
        {
            extension = format!("{timestamp}.{extension}");
        }
        extension
    }))
}

/// Resolve the symlinks in the output file's path, so that in-place
/// ciphering replaces the file a link points to, and keeps the link.
///
/// Exits if the path can't be resolved, since replacing a link would
/// leave the file it points to unchanged.
fn resolve_output_file_or_exit(args: &cli::Args) -> &'static Path {
    // Path can't change from create to rename or removal.
    static OUTPUT_FILE: OnceLock<PathBuf> = OnceLock::new();

    let cli::Output::File(ref file) = args.output else {
        unreachable!("if in-place, it's necessarily a file");
    };

    OUTPUT_FILE.get_or_init(|| match file.canonicalize() {
        Ok(file) => file,
        Err(reason) => {
            eprintln!(
                "{error}: Could not resolve the path of '{}': {reason}.",
                file.display(),
                error = ui::Color::error("error")
            );
            process::exit(1);
        }
    })
}

fn short_help() {
    println!("{}", short_help_message());
    println!(
        "For full help, see `{bin} --help`.",
        bin = env!("CARGO_BIN_NAME")
    );
}

fn short_help_message() -> String {
    format!(
        "\
{description}

Usage: {bin} [<options>] <command> [<args>]

Commands:
  keygen                  Generate cipher key
  encrypt                 Encrypt plaintext
  decrypt                 Decrypt ciphertext

Args:
  <MESSAGE>
  -a, --algorithm <ALGO>  Cipher algorithm (default: ChaCha20-Poly1305)
  -k, --key <KEY>         Cipher key (base64)
  -r, --raw               Handle message as raw binary
  -f, --file <FILE>       Read message from file
    -i, --in-place        Write output to input file
  -o, --output <FILE>     Write output to file

Options:
  -h, --help              Show help message and exit
  -V, --version           Show the version and exit
",
        description = env!("CARGO_PKG_DESCRIPTION"),
        bin = env!("CARGO_BIN_NAME"),
    )
}

#[allow(clippy::too_many_lines)]
fn long_help() {
    Pager::page_or_print(&format!(
        "\
{help}
What does {package} do?
  {package} provides strong, modern, hard-to-misuse encryption for the
  general public.

  {warning}: {package} has not been audited for security. It is based on
  audited dependencies for the underlying algorithm implementations, but
  the final package (what you're using) was not.

  {caution}: Do not encrypt data you can't afford to lose. Be especially
  cautious of in-place encryption; always make a backup first. If you
  lose your key, or if there's a bug, {b}YOUR DATA WILL NOT BE RECOVERABLE{rt}.

Algorithms:
  ChaCha20-Poly1305 is the default algorithm. Names are case-insensitive,
  and hyphens are optional.

  {u}Name{rt}                 {u}Key Size{rt}               {u}Type{rt}
  ChaCha20-Poly1305    32-bytes (256-bits)    Symmetric
  HPKE                 32-bytes (256-bits)    Asymmetric
  ROT-n                0..255 (insecure)      Symmetric

  Accepted values:
    ChaCha20-Poly1305: chacha20poly1305, chacha20, chacha, cha20, cha
    HPKE:              hpke
    ROT-n:             rotn, rot

  For example:

      {h}${rt} {bin} encrypt \"hello\"
      {h}${rt} {bin} encrypt \"hello\" -a chacha
      {h}${rt} {bin} keygen --algorithm hpke
      {h}${rt} {bin} decrypt \"uryyb\" -a rot --key 13
      {h}${rt} {bin} encrypt \"hello\" -a bf

Key:
  In {package}, a key is always a base64-encoded string of bytes. The
  size of the key varies depending on the selected algorithm.

  To generate a new key run:

      {h}${rt} {bin} keygen
      hNbaua5cGlUNsEp4HSUTSJG7gl5IURQiTvnABzhFW4w

  To use the key, pass it as `--key` or `-k`:

      {h}${rt} {bin} encrypt \"foo\" --key hNbaua5cGlUNsEp4HSUTSJG7gl5IURQiTvnABzhFW4w
      Q0gyMAFPyz12OEGLJHsKMEsKnej8b4oZwurrV+9WJVA9a2YMZL+AE8DcKg

  Or as an environment variable (but `--key` has precedence):

      {h}${rt} export {key_env_var}=hNbaua5cGlUNsEp4HSUTSJG7gl5IURQiTvnABzhFW4w
      {h}${rt} {bin} encrypt \"foo\"
      Q0gyMAFPyz12OEGLJHsKMEsKnej8b4oZwurrV+9WJVA9a2YMZL+AE8DcKg

  The key can also be the name of a file that contains a key:

      {h}${rt} echo hNbaua5cGlUNsEp4HSUTSJG7gl5IURQiTvnABzhFW4w > /secrets/{bin}.key
      {h}${rt} {bin} decrypt --key /secrets/{bin}.key Q0gyMAFPyz12OEGLJHsKMEsKnej8b4oZwurrV+9WJVA9a2YMZL+AE8DcKg
      foo

  To set a key permanently, the recommended solution is to point the
  environment variable to a file:

      {h}${rt} echo hNbaua5cGlUNsEp4HSUTSJG7gl5IURQiTvnABzhFW4w > ~/.{bin}.key
      {h}${rt} echo 'export {key_env_var}=\"$HOME/.{bin}.key\"' >> ~/.bashrc

Message:
  The message can be passed on the command line:

      {h}${rt} {bin} encrypt \"bar\"
      Q0gyMAEFdo/eLlkTjU/fgPtNQ+Y1Zjp5weGqotDqbIVmtj5EV5O7M+G4Fg

  Or from a file:

      {h}${rt} {bin} encrypt --file bar.txt
      Q0gyMAEFdo/eLlkTjU/fgPtNQ+Y1Zjp5weGqotDqbIVmtj5EV5O7M+G4Fg

  Or via `stdin` (but the command line has precedence):

      {h}${rt} cat bar.txt | {bin} encrypt
      Q0gyMAEFdo/eLlkTjU/fgPtNQ+Y1Zjp5weGqotDqbIVmtj5EV5O7M+G4Fg

  By definition, you can round-trip it:

      {h}${rt} {bin} encrypt \"hello, world\" -o encrypted.txt
      {h}${rt} {bin} decrypt -f encrypted.txt
      hello, world

  You can also encrypt or decrypt a file in-place:

      {h}${rt} {bin} encrypt -f cat.gif --in-place
      {h}${rt} {bin} decrypt -f cat.gif -i

Raw I/O:
  If you do not want base64 encoding, you can pass the `--raw` or `-r`
  flag. This makes sense for larger files for which you don't want the
  ~33% size overhead of base64.

      {h}${rt} {bin} encrypt --raw \"hello, world\" > hello.enc
      {h}${rt} cat hello.enc | {bin} decrypt --raw
      hello, world

  Base64 is the simplest and safest option for most users. It makes it
  easy to copy-paste and share ciphertext. Use `--raw` only if you know
  what you're doing.

Compression:
  BYOC. {package} does not provide built-in compression, but you can
  bring your own:

      {h}${rt} gzip -c cat.gif | {bin} encrypt -r > out.enc
      {h}${rt} {bin} decrypt -r -f out.enc | gunzip > cat.gif

  If you need to compress and encrypt multiple files or directories,
  consider `tar`ing them:

      {h}${rt} tar -czf - cat.gif more-gifs/ | {bin} encrypt -r > out.enc
      {h}${rt} {bin} decrypt -r -f out.enc | tar -xzf -

  It makes sense to combine compression with `--raw` to get the smallest
  file size possible.
",
        help = short_help_message(),
        bin = env!("CARGO_BIN_NAME"),
        package = env!("CARGO_PKG_NAME"),
        key_env_var = cli::KEY_ENV_VAR,
        warning = ui::Color::warning("warning"),
        caution = ui::Color::error("caution"),
        h = ui::Color::maybe_color(ui::color::HIGHLIGHT),
        b = ui::Color::maybe_color(ui::color::BOLD),
        u = ui::Color::maybe_color(ui::color::UNDERLINE),
        rt = ui::Color::maybe_color(ui::color::RESET),
    ));
}

fn version() {
    println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
}
