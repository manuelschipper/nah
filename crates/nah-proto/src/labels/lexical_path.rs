//! Lexical path identity: how Nah compares, contains, joins and normalizes host
//! paths by their spelling alone, and where Nah's binary is installed. Nothing
//! here resolves a symlink or reads the host.
//!
//! A backslash separates components only on Windows; on other platforms it is
//! part of a name, so a spelling that uses one there names a different file.

use crate::ctx::Platform;
use std::borrow::Cow;

/// The case rule of the directory containing a path, independent of its
/// syntax. Unknown observations use the host platform's default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathIdentity {
    platform: Platform,
    folds_case: bool,
}

impl PathIdentity {
    /// Resolve an established or unknown case observation.
    pub const fn new(platform: Platform, folds_case: Option<bool>) -> Self {
        Self {
            platform,
            folds_case: match folds_case {
                Some(value) => value,
                None => matches!(platform, Platform::Macos | Platform::Windows),
            },
        }
    }

    /// Whether the observed or default directory rule equates ASCII case.
    pub const fn folds_case(self) -> bool {
        self.folds_case
    }

    /// The path syntax, independently of case matching.
    pub const fn platform(self) -> Platform {
        self.platform
    }

    /// Compare a name to its protected spelling without treating POSIX
    /// backslashes as separators.
    pub fn same_name(self, left: &str, right: &str) -> bool {
        if self.folds_case {
            left.eq_ignore_ascii_case(right)
        } else {
            left == right
        }
    }

    /// Strip a literal prefix using the directory case rule, without rewriting
    /// the spelling of the suffix (which may be glob syntax).
    pub fn strip_prefix<'a>(self, path: &'a str, prefix: &str) -> Option<&'a str> {
        let (head, tail) = path.split_at_checked(prefix.len())?;
        self.same_path_bytes(head.as_bytes(), prefix.as_bytes())
            .then_some(tail)
    }

    fn is_separator(self, byte: u8) -> bool {
        byte == b'/' || self.platform == Platform::Windows && byte == b'\\'
    }

    /// Compare path components without materializing their folded spellings.
    fn same_path_bytes(self, left: &[u8], right: &[u8]) -> bool {
        if self.platform == Platform::Windows {
            left.len() == right.len()
                && left.iter().zip(right).all(|(&left, &right)| {
                    self.is_separator(left) && self.is_separator(right)
                        || if self.folds_case {
                            left.eq_ignore_ascii_case(&right)
                        } else {
                            left == right
                        }
                })
        } else if self.folds_case {
            left.eq_ignore_ascii_case(right)
        } else {
            left == right
        }
    }
}

impl From<Platform> for PathIdentity {
    fn from(platform: Platform) -> Self {
        Self::new(platform, None)
    }
}

/// Normalize separators without changing case or glob syntax.
pub fn slash_path_spelling(path: &str, platform: Platform) -> Cow<'_, str> {
    if platform == Platform::Windows && path.contains('\\') {
        Cow::Owned(path.replace('\\', "/"))
    } else {
        Cow::Borrowed(path)
    }
}

/// Whether two spellings name the same path once Windows separators are
/// normalized (`slash_path_spelling`): the engine's plan spells a Windows
/// path `C:/Users/me`, while the host's answers, labels and home spell it
/// `C:\Users\me`. Case and trailing separators count, as the host answered
/// the spelling it was asked; on Linux and macOS this is plain equality.
pub fn same_slash_path_spelling(left: &str, right: &str, platform: Platform) -> bool {
    slash_path_spelling(left, platform) == slash_path_spelling(right, platform)
}

/// The spelling two paths are compared by: normalized separators on Windows,
/// with case folded only according to their directory's case rule.
pub fn fold_path_spelling(path: &str, identity: impl Into<PathIdentity>) -> String {
    let identity = identity.into();
    let mut path = slash_path_spelling(path, identity.platform).into_owned();
    if identity.folds_case {
        path.make_ascii_lowercase();
    }
    path
}

/// Drop trailing separators except a single root separator.
fn comparison_spelling(path: &str, identity: PathIdentity) -> &str {
    let bytes = path.as_bytes();
    if bytes.len() == 1 && identity.is_separator(bytes[0]) {
        return path;
    }
    // Byte by byte: the classifiers compare every path a recursive read
    // lists against their catalogues, many times each.
    let mut end = bytes.len();
    while end > 0 && identity.is_separator(bytes[end - 1]) {
        end -= 1;
    }
    &path[..end]
}

/// `fold_path_spelling` without trailing separators, except the root's own.
/// Borrow already-normalized spellings so catalog lookups need no allocation.
pub(crate) fn comparison_key(path: &str, identity: impl Into<PathIdentity>) -> Cow<'_, str> {
    let identity = identity.into();
    let path = comparison_spelling(path, identity);
    if identity.platform == Platform::Windows && path.contains('\\')
        || identity.folds_case && path.as_bytes().iter().any(u8::is_ascii_uppercase)
    {
        Cow::Owned(fold_path_spelling(path, identity))
    } else {
        Cow::Borrowed(path)
    }
}

/// Collapses `.` and `..` components and repeated separators. A `..` never
/// climbs above the root: `/`, a drive or a UNC server and share. The case and
/// whether the path is rooted are kept.
pub fn lexically_normalized(path: &str, platform: Platform) -> String {
    let windows = platform == Platform::Windows;
    let separator = |character: char| character == '/' || windows && character == '\\';
    let unc = windows && path.starts_with(separator) && path[1..].starts_with(separator);
    let rooted = path.starts_with(separator);
    let floor = if unc {
        2
    } else if windows
        && path
            .split(separator)
            .find(|component| !component.is_empty())
            .is_some_and(|component| component.ends_with(':'))
    {
        1
    } else {
        0
    };
    let mut components = Vec::new();
    for component in path.split(separator) {
        match component {
            "" | "." => {}
            ".." if components.len() > floor => {
                components.pop();
            }
            ".." => {}
            component => components.push(component),
        }
    }
    if windows {
        let path = components.join("\\");
        if unc {
            format!(r"\\{path}")
        } else if rooted {
            format!(r"\{path}")
        } else {
            path
        }
    } else if rooted {
        format!("/{}", components.join("/"))
    } else {
        components.join("/")
    }
}

/// Reports whether `path` is `base` itself or sits under it.
pub fn lexically_contains(base: &str, path: &str, identity: impl Into<PathIdentity>) -> bool {
    let identity = identity.into();
    let base = comparison_spelling(base, identity).as_bytes();
    let path = comparison_spelling(path, identity).as_bytes();
    path.get(..base.len())
        .is_some_and(|prefix| identity.same_path_bytes(base, prefix))
        && (path.len() == base.len()
            || path
                .get(base.len())
                .is_some_and(|&byte| identity.is_separator(byte))
            || base.last().is_some_and(|&byte| identity.is_separator(byte)))
}

/// Reports whether two spellings name the same path.
pub fn same_path(left: &str, right: &str, identity: impl Into<PathIdentity>) -> bool {
    let identity = identity.into();
    identity.same_path_bytes(
        comparison_spelling(left, identity).as_bytes(),
        comparison_spelling(right, identity).as_bytes(),
    )
}

/// Joins a relative path onto a base with the platform's separator.
pub fn join_lexical_path(base: &str, relative: &str, platform: Platform) -> String {
    let (base, relative, separator) = if platform == Platform::Windows {
        (
            base.trim_end_matches(['/', '\\']),
            relative.replace('/', "\\"),
            '\\',
        )
    } else {
        (base.trim_end_matches('/'), relative.to_owned(), '/')
    };
    format!("{base}{separator}{relative}")
}

/// Nah's standard installed binary locations for `home`.
pub fn installed_binary_paths(home: &str, platform: Platform) -> Vec<String> {
    let binary = if platform == Platform::Windows {
        "nah.exe"
    } else {
        "nah"
    };
    let mut paths = [".local/bin", ".cargo/bin"]
        .iter()
        .map(|directory| {
            join_lexical_path(
                &join_lexical_path(home, directory, platform),
                binary,
                platform,
            )
        })
        .collect::<Vec<_>>();
    if platform == Platform::Windows {
        paths.push(join_lexical_path(
            &join_lexical_path(home, "AppData/Local/Programs/nah", platform),
            binary,
            platform,
        ));
    } else {
        paths.extend(
            ["/usr/local/bin/nah", "/usr/bin/nah"]
                .iter()
                .map(ToString::to_string),
        );
    }
    paths
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_identity_keeps_case_rules_and_component_boundaries() {
        for (platform, folds_case, base, path, equal, contains) in [
            (
                Platform::Macos,
                Some(true),
                "/Projects/Note/",
                "/projects/note",
                true,
                true,
            ),
            (
                Platform::Macos,
                Some(false),
                "/Projects/Note/",
                "/projects/note",
                false,
                false,
            ),
            (
                Platform::Macos,
                Some(true),
                "/Project",
                "/PROJECTS",
                false,
                false,
            ),
            (
                Platform::Windows,
                Some(true),
                r"C:\Work",
                "c:/work/report",
                false,
                true,
            ),
            (
                Platform::Windows,
                Some(false),
                r"C:\Work",
                "C:/Work/",
                true,
                true,
            ),
            (
                Platform::Windows,
                Some(false),
                r"C:\Work",
                "C:/work/",
                false,
                false,
            ),
            (Platform::Windows, Some(true), r"\", "/report", false, true),
            (
                Platform::Linux,
                Some(true),
                "/work",
                r"/work\report",
                false,
                false,
            ),
            (Platform::Linux, Some(false), "/", "/work", false, true),
        ] {
            let identity = PathIdentity::new(platform, folds_case);
            assert_eq!(same_path(base, path, identity), equal, "{base} / {path}");
            assert_eq!(
                lexically_contains(base, path, identity),
                contains,
                "{base} / {path}"
            );
        }
    }
}
