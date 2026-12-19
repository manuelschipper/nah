use serde::{Deserialize, Serialize};
use std::borrow::Cow;

use super::{ResourceExpr, ResourceIdentity};

/// The path syntax used for lexical normalization. Normalization never reads
/// the host filesystem, so callers must name the syntax instead of inheriting
/// it from the machine running the analyzer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathPlatform {
    Posix,
    Windows,
}

/// The lexical spelling used when comparing paths on `platform`.
/// Windows comparisons fold ASCII case and accept either directory separator.
pub fn path_comparison_text(path: &str, platform: PathPlatform) -> Cow<'_, str> {
    match platform {
        PathPlatform::Posix => Cow::Borrowed(path),
        PathPlatform::Windows => Cow::Owned(path.replace('\\', "/").to_ascii_lowercase()),
    }
}

/// Compose filesystem segments and verbatim text before lexical normalization.
/// Callers must establish filesystem typing before folding an all-Literal join.
pub fn fold_fs_join(parts: &[ResourceExpr], platform: PathPlatform) -> Option<String> {
    if parts.is_empty() {
        return None;
    }
    let mut joined = String::new();
    for part in parts {
        match part {
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } => {
                let separator = |c| c == '/' || platform == PathPlatform::Windows && c == '\\';
                if !joined.is_empty()
                    && !joined.ends_with(separator)
                    && !path.starts_with(separator)
                {
                    joined.push('/');
                }
                if !joined.is_empty() && joined.ends_with(separator) {
                    joined.push_str(path.trim_start_matches(separator));
                } else {
                    joined.push_str(path);
                }
            }
            ResourceExpr::Literal { value } => joined.push_str(value),
            _ => return None,
        }
    }
    Some(normalize_path(&joined, platform))
}

/// Lexically normalize a path without filesystem or symlink access. Windows
/// paths retain a trailing separator when removing it would change a directory
/// name that ends in dots or spaces.
pub fn normalize_path(path: &str, platform: PathPlatform) -> String {
    match platform {
        // A recursive selection matches every path a walk lists, and those
        // are already normal: they come back as they are.
        PathPlatform::Posix if normal_posix_path(path) => path.to_owned(),
        PathPlatform::Posix => normalize_slash_path(path, path.starts_with('/'), ""),
        PathPlatform::Windows => {
            let path = trim_windows_segments(&path.replace('\\', "/"));
            let path = windows_local_path(&path).replace('\\', "/");
            let mut normalized = if let Some(rest) = path.strip_prefix("//") {
                normalize_slash_path(rest, true, "//")
            } else {
                let mut drive_path = path.as_str();
                while let Some(rest) = drive_path.strip_prefix("./") {
                    drive_path = rest;
                }
                if let Some(path) = normalize_windows_drive(drive_path) {
                    path
                } else {
                    let path = normalize_slash_path(&path, path.starts_with('/'), "");
                    normalize_windows_drive(&path).unwrap_or(path)
                }
            };
            // Collapsing a separator, `.` or `..` can expose a directory whose
            // name ends in dots or spaces. Preserve a separator so it remains
            // an intermediate component on the next normalization pass.
            let last = normalized.rsplit('/').next().unwrap_or_default();
            if trim_windows_component(last, true) != last {
                normalized.push('/');
            }
            normalized
        }
    }
}

/// The local drive path a Windows device or loopback-share spelling names:
/// `\\?\C:\dir`, `\\.\C:\dir`, `\\localhost\C$\dir` and
/// `\\?\UNC\localhost\C$\dir` are all `C:\dir`. UNC device prefixes are
/// stripped from remote shares too. Other spellings, including raw device
/// names such as `\\.\PhysicalDrive0`, are returned as written.
pub fn windows_local_path(path: &str) -> std::borrow::Cow<'_, str> {
    let folded = path.replace('/', "\\");
    let drive_rooted = |text: &str| {
        text.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            && text.get(1..3) == Some(":\\")
    };
    let device = folded
        .strip_prefix("\\\\?\\")
        .or_else(|| folded.strip_prefix("\\\\.\\"));
    let unc;
    let named = match device {
        Some(device) if drive_rooted(device) => device,
        Some(device)
            if device
                .get(..4)
                .is_some_and(|unc| unc.eq_ignore_ascii_case("UNC\\")) =>
        {
            unc = format!("\\\\{}", &device[4..]);
            unc.as_str()
        }
        _ => folded.as_str(),
    };
    let mut share = named
        .strip_prefix("\\\\")
        .into_iter()
        .flat_map(|share| share.splitn(3, '\\'));
    let local = match (share.next(), share.next()) {
        (Some(host), Some(drive))
            if ["localhost", "127.0.0.1", "::1"]
                .iter()
                .any(|loopback| host.eq_ignore_ascii_case(loopback))
                && drive.len() == 2
                && drive.as_bytes()[0].is_ascii_alphabetic()
                && drive.ends_with('$') =>
        {
            format!("{}:\\{}", &drive[..1], share.next().unwrap_or(""))
        }
        _ if named == folded => return std::borrow::Cow::Borrowed(path),
        _ => named.to_string(),
    };
    std::borrow::Cow::Owned(local)
}

fn trim_windows_segments(path: &str) -> String {
    let last = path.split('/').count() - 1;
    path.split('/')
        .enumerate()
        .map(|(index, component)| trim_windows_component(component, index == last))
        .collect::<Vec<_>>()
        .join("/")
}

/// Win32 removes a lone trailing period from an intermediate name, but trims
/// trailing periods and spaces from the last name.
fn trim_windows_component(component: &str, last: bool) -> &str {
    let trimmed = if last {
        component.trim_end_matches(['.', ' '])
    } else if component.ends_with("..") {
        component
    } else {
        component.strip_suffix('.').unwrap_or(component)
    };
    // `.` and `..` are relative segments, and `C:.` is the current
    // directory of drive C, not names with a trailing period.
    if trimmed.is_empty() || trimmed.ends_with(':') {
        component
    } else {
        trimmed
    }
}

fn normalize_windows_drive(path: &str) -> Option<String> {
    path.as_bytes()
        .get(1)
        .is_some_and(|separator| *separator == b':')
        .then(|| {
            let prefix = format!("{}:", path[..1].to_ascii_uppercase());
            let rest = &path[2..];
            normalize_slash_path(rest, rest.starts_with('/'), &prefix)
        })
}

/// Whether `normalize_slash_path` gives the absolute POSIX `path` back as it
/// is: `/`, or `/` and segments none of which is empty, `.` or `..`.
fn normal_posix_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes == b"/"
        || bytes.first() == Some(&b'/')
            && bytes[1..]
                .split(|&byte| byte == b'/')
                .all(|segment| !matches!(segment, b"" | b"." | b".."))
}

/// Lexical segment kind for [`normalize_slash_path`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SegmentKind {
    Empty,
    Dot,
    DotDot,
    Name,
}

/// Stack transition for one lexical segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SegmentAction {
    Ignore,
    Pop,
    Push,
}

/// Pure stack transition rule for [`normalize_slash_path`]:
/// `root_depth` is `2` for UNC `//server/share` and `0` otherwise.
const fn segment_action(
    kind: SegmentKind,
    depth: usize,
    last_is_dotdot: bool,
    absolute: bool,
    root_depth: usize,
) -> SegmentAction {
    match kind {
        SegmentKind::Empty | SegmentKind::Dot => SegmentAction::Ignore,
        SegmentKind::DotDot if depth > root_depth && !last_is_dotdot => SegmentAction::Pop,
        SegmentKind::DotDot if !absolute => SegmentAction::Push,
        SegmentKind::DotDot => SegmentAction::Ignore,
        SegmentKind::Name => SegmentAction::Push,
    }
}

fn normalize_slash_path(path: &str, absolute: bool, prefix: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();
    // The server and share form the UNC root, not traversable directories.
    let root_depth = if prefix == "//" { 2 } else { 0 };
    for segment in path.split('/') {
        let kind = match segment {
            "" => SegmentKind::Empty,
            "." => SegmentKind::Dot,
            ".." => SegmentKind::DotDot,
            _ => SegmentKind::Name,
        };
        let last_is_dotdot = segments.last().is_some_and(|last| *last == "..");
        match segment_action(kind, segments.len(), last_is_dotdot, absolute, root_depth) {
            SegmentAction::Ignore => {}
            SegmentAction::Pop => {
                segments.pop();
            }
            SegmentAction::Push => segments.push(segment),
        }
    }
    let body = segments.join("/");
    match (prefix, absolute, body.is_empty()) {
        ("//", _, true) => "//".to_string(),
        ("//", _, false) => format!("//{body}"),
        (prefix, true, true) => format!("{prefix}/"),
        (prefix, true, false) => format!("{prefix}/{body}"),
        ("", false, true) => ".".to_string(),
        (prefix, false, true) => prefix.to_string(),
        (prefix, false, false) => format!("{prefix}{body}"),
    }
}

#[cfg(kani)]
mod kani_proofs;

/// Test whether the path is rooted in the given syntax without consulting the host.
pub fn is_absolute_path(path: &str, platform: PathPlatform) -> bool {
    match platform {
        PathPlatform::Posix => path.starts_with('/'),
        PathPlatform::Windows => {
            path.starts_with(['/', '\\'])
                || path
                    .as_bytes()
                    .get(1)
                    .is_some_and(|separator| *separator == b':')
                    && path
                        .as_bytes()
                        .get(2)
                        .is_some_and(|separator| matches!(separator, b'/' | b'\\'))
        }
    }
}
