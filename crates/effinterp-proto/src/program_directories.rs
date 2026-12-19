//! Where a program is trusted to be the tool its name says: the one list of
//! standard program directories, read by the engine when it decides whether a
//! spelled path establishes its program (`established_program`) and by Nah
//! when it decides whether a model may excuse what the program does
//! (`nah_proto::labels::model_path_untrusted`).
//!
//! Directories are compared by spelling alone: callers pass a directory with
//! `/` separators and no trailing separator, and nothing here resolves a link.

use crate::OsDialect;

/// The POSIX system program directories, trusted on every platform and
/// before any other rule a caller adds.
const SYSTEM_PROGRAM_DIRECTORIES: [&str; 4] = ["/bin", "/sbin", "/usr/bin", "/usr/sbin"];

/// Whether `directory` is one of the POSIX system program directories
/// (`/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`). `folds_case` compares ASCII
/// case-insensitively, for a directory whose filesystem folds case.
pub fn system_program_directory(directory: &str, folds_case: bool) -> bool {
    SYSTEM_PROGRAM_DIRECTORIES
        .iter()
        .any(|known| same_spelling(known, directory, folds_case))
}

/// Whether `directory` is a standard program directory on `dialect`: one
/// where a program is trusted to be the tool its name says, so its model may
/// stand for it. On Linux, macOS and an unknown POSIX host that is the system
/// program directories and `/usr/local/bin` and `/usr/local/sbin`; macOS adds
/// Homebrew's `bin` and `sbin` and the `libexec/gnubin` directories its
/// coreutils and findutils formulae install GNU tools under their plain
/// names, at the stable `opt` link of both Homebrew prefixes (`/opt/homebrew`,
/// and `/usr/local` on Intel). On Windows it is `C:/Windows` and
/// `C:/Windows/System32`.
pub fn standard_program_directory(directory: &str, dialect: OsDialect, folds_case: bool) -> bool {
    let known = |members: &[&str]| {
        members
            .iter()
            .any(|known| same_spelling(known, directory, folds_case))
    };
    match dialect {
        // Windows installs its OpenSSH client in `System32\OpenSSH`, which
        // only administrators can change, as they can System32 itself.
        OsDialect::Windows => known(&[
            "C:/Windows",
            "C:/Windows/System32",
            "C:/Windows/System32/OpenSSH",
        ]),
        OsDialect::Linux | OsDialect::Macos | OsDialect::Unknown => {
            system_program_directory(directory, folds_case)
                || known(&["/usr/local/bin", "/usr/local/sbin"])
                || dialect == OsDialect::Macos
                    && known(&[
                        "/opt/homebrew/bin",
                        "/opt/homebrew/sbin",
                        "/opt/homebrew/opt/coreutils/libexec/gnubin",
                        "/opt/homebrew/opt/findutils/libexec/gnubin",
                        "/usr/local/opt/coreutils/libexec/gnubin",
                        "/usr/local/opt/findutils/libexec/gnubin",
                    ])
        }
    }
}

/// Homebrew prefix for GNU tar's stable plain-name PATH entry.
pub fn homebrew_gnu_tar_prefix(entry: &str) -> Option<&'static str> {
    match entry {
        "/opt/homebrew/opt/gnu-tar/libexec/gnubin/tar" => Some("/opt/homebrew"),
        "/usr/local/opt/gnu-tar/libexec/gnubin/tar" => Some("/usr/local"),
        _ => None,
    }
}

/// Whether `selected` is the stable Homebrew GNU tar PATH entry `entry`, or
/// the formula's Cellar `gtar` that entry links to.
pub fn homebrew_gnu_tar_entry(entry: &str, selected: &str) -> bool {
    let Some(prefix) = homebrew_gnu_tar_prefix(entry) else {
        return false;
    };
    selected == entry
        || selected
            .strip_prefix(prefix)
            .and_then(|path| path.strip_prefix("/Cellar/gnu-tar/"))
            .and_then(|path| path.strip_suffix("/bin/gtar"))
            .is_some_and(|version| !version.is_empty() && !version.contains('/'))
}

/// Whether `directory` spells `known`, ignoring the trailing separators a
/// spelling such as `/usr/bin//tmux` leaves on its directory.
fn same_spelling(known: &str, directory: &str, folds_case: bool) -> bool {
    let trimmed = directory.trim_end_matches('/');
    let directory = if trimmed.is_empty() && directory.starts_with('/') {
        "/"
    } else {
        trimmed
    };
    if folds_case {
        known.eq_ignore_ascii_case(directory)
    } else {
        known == directory
    }
}
