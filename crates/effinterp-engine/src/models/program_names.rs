//! Program name normalization for catalog dispatch and utility option dialects.

use std::borrow::Cow;

use effinterp_proto::OsDialect;

use super::{args, registry};
use crate::word::Word;

/// The program name argv's literal executable names on `dialect`, read as
/// model lookup reads it (`platform_program_name`): on Windows the last `/`
/// or `\` component without `.exe` or `.com`, folded to lowercase, so
/// `C:\tools\WGET2.EXE` is `wget2`. Homebrew GNU spellings stay as spelled
/// (`gsed`); `utility_name` maps them. Empty when argv has no literal
/// executable. Every model reader of the program's name goes through here or
/// `utility_name`; one with no host to ask, such as a model's causal
/// bindings, passes `OsDialect::Unknown`, which reads the last `/` component.
pub(crate) fn invoked_utility(argv: &[Word], dialect: OsDialect) -> Cow<'_, str> {
    platform_program_name(
        argv.first().and_then(Word::as_literal).unwrap_or(""),
        dialect,
    )
}

/// The command name, among a model's `command_names`, that argv's literal
/// executable selected, for a reader with no host to ask, such as a model's
/// causal bindings. Model lookup chose the model on the deciding host, so
/// whichever reading of the spelling names one of its commands is the one
/// that host made: the last `/` component, or the Windows file name
/// (`C:\Tools\7ZR.EXE` is `7zr`). None when neither does.
pub(crate) fn selected_command_name(
    argv: &[Word],
    command_names: &'static [&'static str],
) -> Option<&'static str> {
    [OsDialect::Unknown, OsDialect::Windows]
        .into_iter()
        .find_map(|dialect| {
            let name = invoked_utility(argv, dialect);
            command_names
                .iter()
                .copied()
                .find(|command| *command == name)
        })
}

/// The catalog name a model dispatches on for argv's literal executable on
/// `dialect`: the name model lookup matched (`invoked_utility`), with
/// explicit Homebrew GNU spellings mapped to their catalog names. Empty when
/// argv has no literal executable.
pub(crate) fn utility_name(argv: &[Word], dialect: OsDialect) -> Cow<'_, str> {
    let name = invoked_utility(argv, dialect);
    match registry::homebrew_gnu_name(&name) {
        Some(base) => Cow::Borrowed(base),
        None => name,
    }
}

/// The program name model lookup selects for an executable spelled
/// `spelling` on `dialect`, before Homebrew GNU names and case-insensitive
/// family folding (`Catalog::find`). Windows separates path components with
/// `\` as well as `/`, recognizes executable and batch suffixes and matches
/// file names without regard to case, so `C:\Windows\System32\SHUTDOWN.EXE`
/// selects `shutdown`. Elsewhere the last `/` component selects itself, except
/// that a bare `NAME.exe` off macOS may be WSL interop's NAME. Exec's lookup
/// (`platform_executable_name`) applies the same rule through
/// `platform_file_program`, and also reads the working directory.
pub(crate) fn platform_program_name(spelling: &str, dialect: OsDialect) -> Cow<'_, str> {
    let separators: &[char] = if dialect == OsDialect::Windows {
        &['/', '\\']
    } else {
        &['/']
    };
    let file = spelling
        .rsplit(separators)
        .find(|part| !part.is_empty())
        .unwrap_or(spelling);
    let bare = !spelling.contains(separators);
    platform_file_program(file, bare, dialect).map_or(Cow::Borrowed(file), Cow::Owned)
}

/// The program an executable's file name selects on `dialect` when that is
/// not the name itself: on Windows the name without its executable or batch suffix, folded
/// to lowercase; off Windows and macOS, a `bare` (separator-free) `NAME.exe`'s
/// NAME. None when the file name selects itself.
pub(crate) fn platform_file_program(file: &str, bare: bool, dialect: OsDialect) -> Option<String> {
    match dialect {
        OsDialect::Windows => windows_executable_stem(file)
            .map(str::to_ascii_lowercase)
            .or_else(|| {
                file.bytes()
                    .any(|byte| byte.is_ascii_uppercase())
                    .then(|| file.to_ascii_lowercase())
            }),
        OsDialect::Macos => None,
        _ => bare.then(|| exe_stem(file)).flatten(),
    }
}

/// Map an explicit Homebrew GNU utility name to its base name, leaving other names unchanged.
pub(crate) fn utility_base(name: &str) -> &str {
    registry::homebrew_gnu_name(name).unwrap_or(name)
}

/// Resolve a GNU install long option against its full option names, including unique prefixes.
pub(crate) fn gnu_install_long_option(name: &str) -> Option<&'static str> {
    args::resolve_long_option(name, GNU_INSTALL_LONG_OPTIONS.iter().copied())
}

/// GNU install long options shared with the declarative model's option scanner.
pub(super) const GNU_INSTALL_LONG_OPTIONS: &[&str] = &[
    "--backup",
    "--compare",
    "--context",
    "--debug",
    "--directory",
    "--group",
    "--mode",
    "--no-target-directory",
    "--owner",
    "--preserve-context",
    "--preserve-timestamps",
    "--strip",
    "--strip-program",
    "--suffix",
    "--target-directory",
    "--verbose",
    "--help",
    "--version",
];

/// Explicit GNU utility names use the Linux option dialect independently of the host.
pub(crate) fn utility_dialect(argv: &[Word], host: OsDialect) -> OsDialect {
    let name = invoked_utility(argv, host);
    if registry::homebrew_gnu_name(&name).is_some() {
        OsDialect::Linux
    } else {
        host
    }
}

/// The catalog spelling of an interpreter or shell named in another case, for
/// the families that resolve case-insensitively (`NODE` runs `node`); other
/// programs, such as `rm` and `git`, keep their exact names. This folds the
/// model-dispatch name only. Platform `.exe` and case resolution of the
/// launcher path is `program_name`'s job, which is platform-aware, so a
/// `pwsh.EXE` folds to `pwsh` on Windows or a DrvFs mount but stays a literal
/// filename on a POSIX path.
pub(crate) fn folded_program(command_name: &str) -> Option<String> {
    let lowercase = command_name.to_ascii_lowercase();
    crate::program_roles::case_folded_program_name(&lowercase)
        .map(str::to_owned)
        .or_else(|| {
            (versioned_python_program(&lowercase).is_some()
                || crate::lang::perl::versioned_interpreter(&lowercase))
            .then_some(lowercase)
        })
}

/// The program a separator-free command name selects when run from `cwd`.
/// Windows resolves executable names without regard to case and supplies
/// executable and batch suffixes; a WSL DrvFs mount (`/mnt/<drive>/`) supplies `.exe` the
/// same way, so from either `pwsh.EXE` runs `pwsh`.
pub(crate) fn program_name<'a>(name: &'a str, cwd: Option<&str>) -> std::borrow::Cow<'a, str> {
    let windows = cwd.is_some_and(|cwd| {
        crate::paths::path_platform(Some(cwd)) == effinterp_proto::PathPlatform::Windows
    });
    let drvfs = cwd.is_some_and(|cwd| {
        cwd.strip_prefix("/mnt/").is_some_and(|rest| {
            let mut bytes = rest.bytes();
            bytes
                .next()
                .is_some_and(|drive| drive.is_ascii_alphabetic())
                && bytes.next().is_none_or(|separator| separator == b'/')
        })
    });
    let stem = if windows {
        windows_executable_stem(name).map(str::to_ascii_lowercase)
    } else if drvfs {
        exe_stem(name)
    } else {
        None
    };
    match stem {
        Some(stem) => stem.into(),
        None => name.into(),
    }
}

/// The program a separator-free `.exe` name runs as a Windows executable,
/// matched without regard to case: `pwsh.EXE` runs `pwsh`.
pub(crate) fn exe_stem(name: &str) -> Option<String> {
    let lowercase = name.to_ascii_lowercase();
    lowercase
        .strip_suffix(".exe")
        .filter(|stem| !stem.is_empty() && !name.contains(['/', '\\']))
        .map(str::to_string)
}

/// The model stem of a Windows executable or batch filename. Callers keep the
/// original spelling for PATH search, process identity, and script selection.
pub(crate) fn windows_executable_stem(name: &str) -> Option<&str> {
    windows_binary_stem(name).or_else(|| windows_batch_stem(name))
}

/// The stem of a Windows executable image. A name such as `cmd.bat` does
/// not itself select the command interpreter's inline argument grammar.
pub(crate) fn windows_binary_stem(name: &str) -> Option<&str> {
    windows_suffix_stem(name, &["exe", "com"])
}

/// The stem of a Windows batch filename, whose contents run through cmd.
pub(crate) fn windows_batch_stem(name: &str) -> Option<&str> {
    windows_suffix_stem(name, &["bat", "cmd"])
}

fn windows_suffix_stem<'a>(name: &'a str, suffixes: &[&str]) -> Option<&'a str> {
    let (stem, suffix) = name.rsplit_once('.')?;
    (!stem.is_empty()
        && !name.contains(['/', '\\'])
        && suffixes.iter().any(|ext| suffix.eq_ignore_ascii_case(ext)))
    .then_some(stem)
}

/// Recognize a versioned Python, PyPy or pip program name (such as `pip3.13`).
pub(crate) fn versioned_python_program(command_name: &str) -> Option<&'static str> {
    let (name, version) = command_name.split_once('.')?;
    if version.is_empty() || !version.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    ["python2", "python3", "pypy3", "pip3"]
        .into_iter()
        .find(|entry| *entry == name)
}
