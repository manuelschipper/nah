//! Program name normalization for catalog dispatch and utility option dialects.

use super::{args, registry};
use crate::word::Word;

/// The invoked utility's literal basename, empty when argv has no literal executable.
pub(crate) fn invoked_utility(argv: &[Word]) -> &str {
    argv.first()
        .and_then(Word::as_literal)
        .map_or("", args::basename)
}

/// Utility name with explicit Homebrew GNU spellings mapped to their catalog names.
pub(crate) fn utility_name(argv: &[Word]) -> &str {
    let name = invoked_utility(argv);
    registry::homebrew_gnu_name(name.rsplit('\\').next().unwrap_or(name)).unwrap_or(name)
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
pub(crate) fn utility_dialect(
    argv: &[Word],
    host: effinterp_proto::OsDialect,
) -> effinterp_proto::OsDialect {
    let name = invoked_utility(argv);
    let name = if host == effinterp_proto::OsDialect::Windows {
        name.rsplit('\\').next().unwrap_or(name)
    } else {
        name
    };
    if registry::homebrew_gnu_name(name).is_some() {
        effinterp_proto::OsDialect::Linux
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
/// `.exe` or `.com`; a WSL DrvFs mount (`/mnt/<drive>/`) supplies `.exe` the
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
        windows_executable_stem(name)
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

/// The program a separator-free `.exe` or `.com` name runs on a Windows host,
/// which finds both through PATHEXT: `more.com` runs `more`.
pub(crate) fn windows_executable_stem(name: &str) -> Option<String> {
    exe_stem(name).or_else(|| {
        name.to_ascii_lowercase()
            .strip_suffix(".com")
            .filter(|stem| !stem.is_empty() && !name.contains(['/', '\\']))
            .map(str::to_string)
    })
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
