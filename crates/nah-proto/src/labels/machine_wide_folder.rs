//! Machine-wide folders protected against losing the whole directory.

use super::PathScope;
use super::lexical_path::{PathIdentity, same_path, slash_path_spelling};
use super::pattern::protected_glob_match;
use crate::action::pattern_bound;
use crate::ctx::Platform;

const UNIX_FOLDERS: &[&str] = &[
    "/usr/lib",
    "/usr/libexec",
    "/usr/local",
    "/usr/share",
    "/var/log",
    "/var/spool",
];
const MACOS_FOLDERS: &[&str] = &[
    "/Applications",
    "/System/Volumes",
    "/System/Volumes/Data",
    "/System/Volumes/Preboot",
    "/System/Volumes/Recovery",
    "/Users",
    "/Users/Shared",
    "/opt/homebrew",
    "/opt/homebrew/Cellar",
    "/private/var/db",
    "/private/var/log",
    "/private/var/spool",
    "/usr/local/Cellar",
    "/var/db",
];
const LINUX_FOLDERS: &[&str] = &[
    "/home",
    "/libx32",
    "/media",
    "/nix",
    "/run/media",
    "/snap",
    "/usr/lib32",
    "/usr/lib64",
    "/usr/libx32",
];
const WINDOWS_FOLDERS: &[&str] = &[
    "/Program Files/Common Files",
    "/Program Files (x86)/Common Files",
    "/Program Files/WindowsApps",
    "/System Volume Information",
    "/Users",
    "/Users/Default",
    "/Users/Public",
];
// These folders live on the writable APFS Data volume even when reached
// through their root-level firmlinks. Do not treat arbitrary Data children
// (for example, a project) as system trees.
const MACOS_DATA_FOLDERS: &[&str] = &[
    "/Applications",
    "/Library",
    "/Users",
    "/Users/Shared",
    "/opt",
    "/opt/homebrew",
    "/opt/homebrew/Cellar",
    "/private/etc",
    "/private/tmp",
    "/private/var",
    "/private/var/db",
    "/private/var/lib",
    "/private/var/log",
    "/private/var/spool",
    "/usr/local",
    "/usr/local/Cellar",
];

/// Whether the selection takes a machine-wide folder itself or all its
/// ordinary entries. Without a mount-table observation, the first directory
/// below `/Volumes` or `/mnt` stands for a mounted disk unless that mount
/// root itself owns the selection as the observed project.
pub fn selects_machine_wide_folder(
    target: &str,
    pattern: bool,
    identity: impl Into<PathIdentity>,
    home: &str,
    scope: Option<&PathScope>,
) -> bool {
    let identity = identity.into();
    let platform = identity.platform();
    let spelled = slash_path_spelling(target, platform);
    let (target, profile_appdata) = if platform == Platform::Windows {
        if spelled.as_bytes().get(1) != Some(&b':') {
            return false;
        }
        let home = slash_path_spelling(home, platform);
        // The observed current profile may live outside the default Users
        // directory. Keep the drive identity when comparing its AppData.
        let profile_appdata = identity
            .strip_prefix(&home, &spelled[..2])
            .map(|home| format!("{}/AppData", home.trim_end_matches('/')));
        (&spelled[2..], profile_appdata)
    } else {
        (spelled.as_ref(), None)
    };
    let target = target.trim_end_matches('/');
    let folder = if pattern {
        target
            .rsplit_once('/')
            .filter(|(_, entry)| matches!(*entry, "*" | "**" | "?*" | "*?" | "{*,.*}"))
            .map_or(target, |(parent, _)| parent)
    } else {
        target
    };
    let selects = |spelling: &str, candidate: &str| {
        identity.same_name(spelling, candidate)
            || pattern
                && identity
                    .strip_prefix(candidate, pattern_bound(spelling))
                    .is_some()
                && protected_glob_match(spelling, candidate, identity, false) == Ok(true)
    };
    let (folders, mount_roots): (&[&str], &[&str]) = match platform {
        Platform::Linux => (LINUX_FOLDERS, &["/mnt"]),
        Platform::Macos => (MACOS_FOLDERS, &["/Volumes", "/mnt"]),
        Platform::Windows => (WINDOWS_FOLDERS, &[]),
    };
    folders
        .iter()
        .chain(mount_roots)
        .chain(
            UNIX_FOLDERS
                .iter()
                .filter(|_| platform != Platform::Windows),
        )
        .any(|candidate| selects(folder, candidate))
        || platform == Platform::Macos
            && identity
                .strip_prefix(folder, "/System/Volumes/Data")
                .is_some_and(|below_data| {
                    MACOS_DATA_FOLDERS
                        .iter()
                        .any(|candidate| selects(below_data, candidate))
                })
        || platform == Platform::Windows
            && (profile_appdata
                .as_deref()
                .is_some_and(|appdata| selects(folder, appdata))
                || identity
                    .strip_prefix(folder, "/Users/")
                    .and_then(|rest| rest.split_once('/'))
                    .is_some_and(|(profile, entry)| {
                        !profile.is_empty() && selects(entry, "AppData")
                    }))
        || folder.rsplit_once('/').is_some_and(|(parent, name)| {
            !name.is_empty()
                && mount_roots.iter().any(|root| {
                    selects(parent, root)
                        && !matches!(scope, Some(PathScope::Project { root: project })
                        if same_path(project.as_str(), root, identity))
                })
        })
}
