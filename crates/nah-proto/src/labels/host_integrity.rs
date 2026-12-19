//! Classifies the host-integrity surface a write or delete reaches; it does not
//! canonicalize host paths.

use super::HostIntegrityClass;
use super::lexical_path::{
    PathIdentity, comparison_key, join_lexical_path, lexically_contains, same_path,
    slash_path_spelling,
};
use super::pattern::pattern_reaches;
use crate::action::{FilesystemOperation, pattern_bound};
use crate::ctx::{AbsolutePath, Platform};
use crate::effinterp_proto::{CommandShell, RegistryHive};

/// Command names whose interception can expose credentials or change privilege.
pub const PRIVILEGED_COMMANDS: &[&str] = &["sudo", "su", "ssh", "doas"];

/// The extensions a Windows shell finds a command by when its name is typed
/// bare: the extensions of Windows' default `PATHEXT`, in its search order,
/// and `.PS1`, which PowerShell also searches. Unsupported: a `PATHEXT`
/// changed from Windows' default.
pub const WINDOWS_COMMAND_EXTENSIONS: &[&str] = &[
    ".COM", ".EXE", ".BAT", ".CMD", ".VBS", ".VBE", ".JS", ".JSE", ".WSF", ".WSH", ".MSC", ".PS1",
];

/// A path that could provide a privileged command ahead of the OS, as its
/// directory and the command's name. On POSIX the file's name is the
/// command's, in an absolute directory outside the system bin directories.
/// On Windows a shell finds a command by its name with one of
/// [`WINDOWS_COMMAND_EXTENSIONS`], so `ssh.exe` or `sudo.cmd` provides the
/// command in a drive directory outside the Windows system directories.
pub fn privileged_command_path(
    path: &str,
    identity: impl Into<PathIdentity>,
) -> Option<(&str, &'static str)> {
    let identity = identity.into();
    let windows = identity.platform() == Platform::Windows;
    let (parent, file) = if windows {
        path.rsplit_once(['/', '\\'])?
    } else {
        path.rsplit_once('/')?
    };
    let parent = if parent.is_empty() {
        "/"
    } else if windows && parent.ends_with(':') {
        // A file at a drive root, `C:\ssh.exe`: the parent is the root
        // `C:\`, separator included.
        &path[..=parent.len()]
    } else {
        parent
    };
    let name = if windows {
        WINDOWS_COMMAND_EXTENSIONS.iter().find_map(|extension| {
            let stem = file.len().checked_sub(extension.len())?;
            (file.is_char_boundary(stem) && file[stem..].eq_ignore_ascii_case(extension))
                .then(|| &file[..stem])
        })?
    } else {
        file
    };
    let name = PRIVILEGED_COMMANDS
        .iter()
        .copied()
        .find(|known| identity.same_name(name, known))?;
    let normalized = super::lexical_path::lexically_normalized(parent, identity.platform());
    let outside_system = if windows {
        AbsolutePath::new(Platform::Windows, parent).is_ok()
            && !super::spells_standard_program_directory(&normalized, identity)
    } else {
        parent.starts_with('/') && !super::spells_system_program_directory(&normalized, identity)
    };
    outside_system.then_some((parent, name))
}

/// The default Hermes home's cron store, relative to the user's home: Hermes
/// 0.23.6 keeps `cron/jobs.json` (`cron/jobs.py`, `JOBS_FILE`) in its home,
/// `~/.hermes`, or on Windows `%LOCALAPPDATA%\hermes`, which defaults to
/// `AppData\Local` in the home (`hermes_constants.py`,
/// `_platform_default_hermes_home`). Its scheduler runs the scripts that store
/// names on every tick. Unsupported: a moved `LOCALAPPDATA`, a
/// `HERMES_DATA_DIR_SUFFIX`, and the stores of named profiles and of a custom
/// `HERMES_HOME`, none of which a path alone shows.
pub fn hermes_cron_store_in_home(platform: Platform) -> &'static str {
    match platform {
        Platform::Windows => "AppData/Local/hermes/cron/jobs.json",
        Platform::Linux | Platform::Macos => ".hermes/cron/jobs.json",
    }
}

/// Classifies the host-integrity surface a write or delete reaches; reads and
/// paths outside the catalog return `None`.
pub fn host_integrity_class(
    operation: FilesystemOperation,
    requested: &str,
    target: &AbsolutePath,
    home: &AbsolutePath,
    identity: impl Into<PathIdentity>,
    pattern: bool,
    recursive: bool,
) -> Option<HostIntegrityClass> {
    let identity = identity.into();
    if !matches!(
        operation,
        FilesystemOperation::Write | FilesystemOperation::Delete
    ) {
        return None;
    }
    let mut paths = vec![target.as_str().to_owned()];
    if let Some(requested) = requested_identity(requested, home, identity)
        && !paths
            .iter()
            .any(|path| same_path(path, &requested, identity))
    {
        paths.push(requested);
    }
    let removal = match (operation, recursive) {
        (FilesystemOperation::Delete, true) => Removal::Tree,
        (FilesystemOperation::Delete, false) => Removal::Entry,
        _ => Removal::None,
    };
    if paths
        .iter()
        .any(|path| auth_identity_path(path, home, identity, pattern, removal))
    {
        Some(HostIntegrityClass::AuthIdentity)
    } else if paths
        .iter()
        .any(|path| startup_persistence_path(path, home, identity, pattern, removal))
    {
        Some(HostIntegrityClass::StartupPersistence)
    } else if paths
        .iter()
        .any(|path| shell_profile_path(path, home, identity, pattern, removal))
    {
        Some(HostIntegrityClass::ShellProfile)
    } else {
        None
    }
}

/// How much of what a filesystem operation names it removes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Removal {
    /// Nothing: the operation is not a delete.
    None,
    /// The named entries alone, as a delete that does not recurse.
    Entry,
    /// The named entries and everything below them.
    Tree,
}

fn requested_identity(
    requested: &str,
    home: &AbsolutePath,
    identity: PathIdentity,
) -> Option<String> {
    if requested == "~" {
        Some(home.as_str().to_owned())
    } else if let Some(relative) = requested
        .strip_prefix("~/")
        .or_else(|| requested.strip_prefix("~\\"))
    {
        Some(join_lexical_path(
            home.as_str(),
            relative,
            identity.platform(),
        ))
    } else if AbsolutePath::new(identity.platform(), requested).is_ok() {
        Some(requested.to_owned())
    } else {
        None
    }
}

fn auth_identity_path(
    path: &str,
    home: &AbsolutePath,
    identity: PathIdentity,
    pattern: bool,
    removal: Removal,
) -> bool {
    for entry in [".ssh/authorized_keys"] {
        if catalog_entry_matches(
            path,
            &join_lexical_path(home.as_str(), entry, identity.platform()),
            false,
            identity,
            pattern,
            removal,
        ) {
            return true;
        }
    }
    for entry in [".ssh/authorized_keys.d"] {
        if catalog_entry_matches(
            path,
            &join_lexical_path(home.as_str(), entry, identity.platform()),
            true,
            identity,
            pattern,
            removal,
        ) {
            return true;
        }
    }
    match identity.platform() {
        Platform::Linux | Platform::Macos => {
            let mut files = vec![
                "/etc/passwd",
                "/etc/group",
                "/etc/shadow",
                "/etc/gshadow",
                "/etc/sudoers",
                "/etc/pam.conf",
                "/etc/ssh/sshd_config",
            ];
            let mut directories = vec!["/etc/sudoers.d", "/etc/pam.d", "/etc/ssh/sshd_config.d"];
            if identity.platform() == Platform::Macos {
                files.extend([
                    "/private/etc/passwd",
                    "/private/etc/group",
                    "/private/etc/shadow",
                    "/private/etc/gshadow",
                    "/private/etc/sudoers",
                    "/private/etc/pam.conf",
                    "/private/etc/ssh/sshd_config",
                ]);
                directories.extend([
                    "/private/etc/sudoers.d",
                    "/private/etc/pam.d",
                    "/private/etc/ssh/sshd_config.d",
                ]);
            }
            files
                .into_iter()
                .any(|entry| catalog_entry_matches(path, entry, false, identity, pattern, removal))
                || directories.into_iter().any(|entry| {
                    catalog_entry_matches(path, entry, true, identity, pattern, removal)
                })
        }
        // Windows OpenSSH keeps the server's configuration and the keys of
        // administrator accounts under `%ProgramData%\ssh`, which defaults
        // to `ProgramData` on the system drive.
        Platform::Windows => windows_suffix_matches(
            identity,
            path,
            &[
                "/Windows/System32/config/SAM",
                "/Windows/System32/config/SECURITY",
                "/Windows/System32/config/SYSTEM",
                "/ProgramData/ssh/administrators_authorized_keys",
                "/ProgramData/ssh/sshd_config",
            ],
            false,
            pattern,
            removal,
        ),
    }
}

fn shell_profile_path(
    path: &str,
    home: &AbsolutePath,
    identity: PathIdentity,
    pattern: bool,
    removal: Removal,
) -> bool {
    let home_files = [
        ".bashrc",
        ".bash_profile",
        ".bash_login",
        ".bash_aliases",
        ".bash_logout",
        ".profile",
        ".zshrc",
        ".zshenv",
        ".zprofile",
        ".zlogin",
        ".zlogout",
        ".config/fish/config.fish",
    ];
    let home_directories = [".config/fish/conf.d"];
    let mut platform_home_files = Vec::new();
    if identity.platform() == Platform::Windows {
        platform_home_files.extend([
            "Documents/PowerShell/profile.ps1",
            "Documents/PowerShell/Microsoft.PowerShell_profile.ps1",
            "Documents/WindowsPowerShell/profile.ps1",
            "Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1",
        ]);
    }
    home_files
        .into_iter()
        .chain(platform_home_files)
        .any(|entry| {
            catalog_entry_matches(
                path,
                &join_lexical_path(home.as_str(), entry, identity.platform()),
                false,
                identity,
                pattern,
                removal,
            )
        })
        || home_directories.into_iter().any(|entry| {
            catalog_entry_matches(
                path,
                &join_lexical_path(home.as_str(), entry, identity.platform()),
                true,
                identity,
                pattern,
                removal,
            )
        })
}

fn startup_persistence_path(
    path: &str,
    home: &AbsolutePath,
    identity: PathIdentity,
    pattern: bool,
    removal: Removal,
) -> bool {
    let home_files = [".ssh/rc", hermes_cron_store_in_home(identity.platform())];
    let mut home_directories = vec![".config/autostart", ".config/systemd/user"];
    if identity.platform() == Platform::Macos {
        home_directories.push("Library/LaunchAgents");
    } else if identity.platform() == Platform::Windows {
        home_directories.push("AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup");
    }
    if home_files.into_iter().any(|entry| {
        catalog_entry_matches(
            path,
            &join_lexical_path(home.as_str(), entry, identity.platform()),
            false,
            identity,
            pattern,
            removal,
        )
    }) || home_directories.into_iter().any(|entry| {
        catalog_entry_matches(
            path,
            &join_lexical_path(home.as_str(), entry, identity.platform()),
            true,
            identity,
            pattern,
            removal,
        )
    }) {
        return true;
    }
    match identity.platform() {
        Platform::Linux | Platform::Macos => {
            let files = [
                "/etc/profile",
                "/etc/bash.bashrc",
                "/etc/bashrc",
                "/etc/zshenv",
                "/etc/zprofile",
                "/etc/zshrc",
                "/etc/zlogin",
                "/etc/zlogout",
                "/etc/zsh/zshenv",
                "/etc/zsh/zprofile",
                "/etc/zsh/zshrc",
                "/etc/zsh/zlogin",
                "/etc/zsh/zlogout",
                "/etc/crontab",
                "/etc/rc.local",
                "/etc/ssh/sshrc",
                "/etc/ld.so.preload",
            ];
            let mut directories = vec![
                "/etc/profile.d",
                "/etc/xdg/autostart",
                "/etc/cron.d",
                "/etc/cron.hourly",
                "/etc/cron.daily",
                "/etc/cron.weekly",
                "/etc/cron.monthly",
                "/var/spool/cron",
                "/etc/systemd/system",
                "/run/systemd/system",
                "/usr/local/lib/systemd/system",
                "/usr/lib/systemd/system",
                "/lib/systemd/system",
                "/etc/systemd/user",
                "/usr/local/lib/systemd/user",
                "/usr/lib/systemd/user",
                "/lib/systemd/user",
                "/etc/systemd/system-generators",
                "/etc/systemd/user-generators",
                "/etc/systemd/system-environment-generators",
                "/etc/systemd/user-environment-generators",
                "/usr/local/lib/systemd/system-generators",
                "/usr/local/lib/systemd/user-generators",
                "/usr/local/lib/systemd/system-environment-generators",
                "/usr/local/lib/systemd/user-environment-generators",
                "/usr/lib/systemd/system-generators",
                "/usr/lib/systemd/user-generators",
                "/usr/lib/systemd/system-environment-generators",
                "/usr/lib/systemd/user-environment-generators",
                "/lib/systemd/system-generators",
                "/lib/systemd/user-generators",
                "/lib/systemd/system-environment-generators",
                "/lib/systemd/user-environment-generators",
                "/etc/init.d",
            ];
            if identity.platform() == Platform::Macos {
                directories.extend(["/Library/LaunchAgents", "/Library/LaunchDaemons"]);
            }
            // macOS keeps `/etc` and `/var` under `/private` and links to
            // them, so each entry there answers to both spellings.
            let matches = |entry: &str, directory: bool| {
                catalog_entry_matches(path, entry, directory, identity, pattern, removal)
                    || identity.platform() == Platform::Macos
                        && (entry.starts_with("/etc/") || entry.starts_with("/var/"))
                        && catalog_entry_matches(
                            path,
                            &format!("/private{entry}"),
                            directory,
                            identity,
                            pattern,
                            removal,
                        )
            };
            files.into_iter().any(|entry| matches(entry, false))
                || directories.into_iter().any(|entry| matches(entry, true))
        }
        Platform::Windows => windows_suffix_matches(
            identity,
            path,
            &["/ProgramData/Microsoft/Windows/Start Menu/Programs/Startup"],
            true,
            pattern,
            removal,
        ),
    }
}

/// A registry key Windows reads to start programs when a user logs on, below
/// `Software` of a user's hive (`HKCU`, or `HKU\<SID>`, which is the same
/// key of a loaded profile) or of `HKLM`, with or without the 32-bit view's
/// `Wow6432Node` between: the `Run` and `RunOnce` keys and the
/// `Policies\Explorer\Run` key, whose every value is a command line; the
/// `RunOnceEx` key, whose subkeys hold the entries; and Winlogon, whose
/// `Userinit` and `Shell` values name the programs logon starts. A per-user
/// key starts its program at every logon of that user, as the per-user
/// Startup folder and `~/Library/LaunchAgents` do.
///
/// Unsupported: other registry-backed autostarts, such as services
/// (`HKLM\SYSTEM\CurrentControlSet\Services`), COM object hijacks
/// (`Software\Classes\CLSID`), Image File Execution Options debuggers,
/// `AppInit_DLLs`, Active Setup and Explorer shell extensions. They need
/// their own reasoning about which values run code.
const STARTUP_REGISTRY_KEYS: &[(&[&str], StartupRegistryKey)] = &[
    (
        &["Microsoft", "Windows", "CurrentVersion", "Run"],
        StartupRegistryKey::EveryValue,
    ),
    (
        &["Microsoft", "Windows", "CurrentVersion", "RunOnce"],
        StartupRegistryKey::EveryValue,
    ),
    (
        &["Microsoft", "Windows", "CurrentVersion", "RunOnceEx"],
        StartupRegistryKey::Subkeys,
    ),
    (
        &[
            "Microsoft",
            "Windows",
            "CurrentVersion",
            "Policies",
            "Explorer",
            "Run",
        ],
        StartupRegistryKey::EveryValue,
    ),
    (
        &["Microsoft", "Windows NT", "CurrentVersion", "Winlogon"],
        StartupRegistryKey::Values(&["Userinit", "Shell"]),
    ),
];

/// Which part of a startup registry key starts programs.
#[derive(Clone, Copy)]
enum StartupRegistryKey {
    /// Every value of the key itself.
    EveryValue,
    /// The key's values and every key below it.
    Subkeys,
    /// Only these values of the key.
    Values(&'static [&'static str]),
}

/// What of a registry key one write or delete reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryReach<'a> {
    /// The one named value (`""` for the key's default value).
    Value(&'a str),
    /// Some values of the key the effect does not name, and no key below it:
    /// a value whose name is not known, or every value of the key.
    AnyValue,
    /// The key alone, created where it is missing; no value is written.
    KeyOnly,
    /// The key, its values and every key below it: a key delete, a
    /// recursive copy, or a key replaced whole.
    Subtree,
}

/// Whether a registry write or delete changes what Windows starts at logon
/// ([`STARTUP_REGISTRY_KEYS`]). Names compare without regard to case.
pub fn startup_registry_entry(hive: RegistryHive, key: &str, reach: RegistryReach<'_>) -> bool {
    let mut segments: Vec<&str> = if key.is_empty() {
        Vec::new()
    } else {
        key.split('\\').collect()
    };
    match hive {
        RegistryHive::CurrentUser | RegistryHive::LocalMachine => {}
        // A loaded profile's key below `HKU\<SID>` is that user's HKCU; the
        // hive root holds every profile.
        RegistryHive::Users if segments.is_empty() => return reach == RegistryReach::Subtree,
        RegistryHive::Users => {
            segments.remove(0);
        }
        RegistryHive::ClassesRoot | RegistryHive::CurrentConfig => return false,
    }
    let named = |segment: &str, name: &str| segment.eq_ignore_ascii_case(name);
    // `Software\Wow6432Node` is the 32-bit view of `Software` itself.
    if segments.len() >= 2 && named(segments[0], "Software") && named(segments[1], "Wow6432Node") {
        segments.remove(1);
    }
    STARTUP_REGISTRY_KEYS.iter().any(|(path, part)| {
        let startup: Vec<&str> = std::iter::once("Software")
            .chain(path.iter().copied())
            .collect();
        let shared = segments
            .iter()
            .zip(&startup)
            .take_while(|(segment, name)| named(segment, name))
            .count();
        if shared < segments.len().min(startup.len()) {
            return false;
        }
        // Creating a key writes no value, so it starts nothing.
        match (segments.len().cmp(&startup.len()), reach) {
            (_, RegistryReach::KeyOnly) => false,
            // An ancestor key reaches the startup key only with its subtree.
            (std::cmp::Ordering::Less, reach) => reach == RegistryReach::Subtree,
            (std::cmp::Ordering::Equal, RegistryReach::Value(value)) => match part {
                StartupRegistryKey::EveryValue | StartupRegistryKey::Subkeys => true,
                StartupRegistryKey::Values(values) => {
                    values.iter().any(|known| named(value, known))
                }
            },
            (std::cmp::Ordering::Equal, _) => true,
            (std::cmp::Ordering::Greater, _) => matches!(part, StartupRegistryKey::Subkeys),
        }
    })
}

fn windows_suffix_matches(
    identity: PathIdentity,
    path: &str,
    entries: &[&str],
    directory: bool,
    pattern: bool,
    removal: Removal,
) -> bool {
    let path = slash_path_spelling(path, identity.platform());
    let Some(relative) = path
        .as_bytes()
        .get(1)
        .filter(|byte| **byte == b':')
        .map(|_| &path[2..])
    else {
        return false;
    };
    entries
        .iter()
        .any(|entry| catalog_entry_matches(relative, entry, directory, identity, pattern, removal))
}

fn catalog_entry_matches(
    path: &str,
    entry: &str,
    directory: bool,
    identity: PathIdentity,
    pattern: bool,
    removal: Removal,
) -> bool {
    let path = slash_path_spelling(path, identity.platform());
    let entry = slash_path_spelling(entry, identity.platform());
    if if directory {
        lexically_contains(&entry, &path, identity)
    } else {
        same_path(&entry, &path, identity)
    } {
        return true;
    }
    if removal == Removal::Tree
        && !same_path(&path, &entry, identity)
        && lexically_contains(&path, &entry, identity)
    {
        return true;
    }
    if !pattern {
        return false;
    }
    let raw_pattern_bound = pattern_bound(&path);
    // A `*` that starts a component skips hidden entries; a `**` component
    // descends into them.
    let wildcard_starts_component = raw_pattern_bound.ends_with(['/', '\\'])
        && !path[raw_pattern_bound.len()..].starts_with("**");
    let bound = raw_pattern_bound.trim_end_matches('/');
    if bound.is_empty() {
        return false;
    }
    if let Some(reaches) = pattern_reaches(&path, &entry, directory, identity) {
        // A delete that does not recurse removes only the entries the
        // pattern names; one that names a directory above the entry cannot
        // remove it, since the directory still holds it.
        let depth = |path: &str| path.trim_end_matches('/').split('/').count();
        return reaches && (removal != Removal::Entry || depth(&path) >= depth(&entry));
    }
    let reaches_entry = identity.strip_prefix(&entry, bound).is_some_and(|suffix| {
        !wildcard_starts_component || !suffix.trim_start_matches('/').starts_with('.')
    });
    reaches_entry || directory && lexically_contains(&entry, bound, identity)
}

/// A file a later program start runs as code. What a write puts there is
/// startup code: it runs after the session, from a directory unknown when it
/// is written, so Nah judges it at write time as a call of its own.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartupFile {
    /// A user shell profile, which a later shell runs.
    ShellProfile {
        shell: CommandShell,
        runs_before_prompt: bool,
    },
    /// A PowerShell profile, which a later PowerShell start runs.
    PowerShellProfile,
    /// A `.pth` file in a Python site directory, whose `import` lines
    /// CPython's `site` import runs at every interpreter start.
    PythonPathConfiguration,
    /// `sitecustomize.py` or `usercustomize.py` in a Python site directory,
    /// which CPython's `site` import runs whole.
    PythonCustomize,
}

impl StartupFile {
    /// The code a start runs from `content`. `site.addpackage` decodes a
    /// `.pth` file as `utf-8-sig`, dropping a leading byte-order mark, splits
    /// it with `str.splitlines`, which also breaks at a lone carriage return
    /// and other separators, and executes a line only when it starts with
    /// `import` and a space or tab; any other line names a path. Every other
    /// startup file runs whole.
    pub fn executed_code(self, content: &str) -> String {
        match self {
            Self::PythonPathConfiguration => content
                .strip_prefix('\u{feff}')
                .unwrap_or(content)
                .split([
                    '\n', '\r', '\u{0b}', '\u{0c}', '\u{1c}', '\u{1d}', '\u{1e}', '\u{85}',
                    '\u{2028}', '\u{2029}',
                ])
                .filter(|line| line.starts_with("import ") || line.starts_with("import\t"))
                .collect::<Vec<_>>()
                .join("\n"),
            Self::ShellProfile { .. } | Self::PowerShellProfile | Self::PythonCustomize => {
                content.to_owned()
            }
        }
    }
}

/// Which startup file a write to `requested`, resolved to `target`, reaches.
/// A Python `.pth` or customize file counts directly in a `site-packages` or
/// `dist-packages` directory: every site directory, the user site under any
/// `PYTHONUSERBASE` included, ends in one of those names, so the path decides
/// without the environment. A user shell profile is one of the
/// `HostIntegrityClass::ShellProfile` catalog, where PowerShell runs the
/// `.ps1` profiles and a shell every other.
pub fn startup_file(
    requested: &str,
    target: &AbsolutePath,
    home: &AbsolutePath,
    identity: impl Into<PathIdentity>,
) -> Option<StartupFile> {
    let identity = identity.into();
    let key = comparison_key(requested, identity);
    let mut components = key.rsplit('/');
    if let (Some(name), Some("site-packages" | "dist-packages")) =
        (components.next(), components.next())
    {
        if name.ends_with(".pth") {
            return Some(StartupFile::PythonPathConfiguration);
        }
        if matches!(name, "sitecustomize.py" | "usercustomize.py") {
            return Some(StartupFile::PythonCustomize);
        }
    }
    if host_integrity_class(
        FilesystemOperation::Write,
        requested,
        target,
        home,
        identity,
        false,
        false,
    ) != Some(HostIntegrityClass::ShellProfile)
    {
        return None;
    }
    Some(if key.ends_with(".ps1") {
        StartupFile::PowerShellProfile
    } else {
        let name = key.rsplit('/').next().unwrap_or_default();
        let shell = match name {
            ".zshrc" | ".zshenv" | ".zprofile" | ".zlogin" | ".zlogout" => CommandShell::Zsh,
            name if name.ends_with(".fish") => CommandShell::Unknown,
            _ => CommandShell::Bash,
        };
        StartupFile::ShellProfile {
            shell,
            runs_before_prompt: !matches!(name, ".bash_logout" | ".zlogout"),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Windows finds a command by its name and a `PATHEXT` extension, in any
    /// drive directory outside the system ones, a drive root included.
    #[test]
    fn windows_privileged_command_paths_take_a_command_extension() {
        let identity = PathIdentity::new(Platform::Windows, Some(true));
        for (path, expected) in [
            (
                r"C:\Users\test\bin\ssh.exe",
                Some((r"C:\Users\test\bin", "ssh")),
            ),
            (
                "C:/Users/test/bin/SUDO.Cmd",
                Some(("C:/Users/test/bin", "sudo")),
            ),
            (r"C:\ssh.exe", Some((r"C:\", "ssh"))),
            ("D:/ssh.ps1", Some(("D:/", "ssh"))),
            (r"C:\Users\test\bin\ssh", None),
            (r"C:\Users\test\bin\ssh.txt", None),
            (r"C:\Users\test\bin\git.exe", None),
            (r"C:\Windows\System32\OpenSSH\ssh.exe", None),
            (r"bin\ssh.exe", None),
        ] {
            assert_eq!(privileged_command_path(path, identity), expected, "{path}");
        }
    }

    #[test]
    fn catalog_globs_keep_entry_case_and_fold_only_literal_components() {
        for (pattern, known, folding, exact) in [
            ("/Shelf/[[:upper:]]*", "/shelf/Report", true, false),
            ("/Shelf/[!a-z]*", "/shelf/Report", true, false),
            ("/Shelf/[a-z]*", "/Shelf/Report", false, false),
            ("/Shelf/[[:upper:]]*", "/Shelf/Report", true, true),
            ("/Shelf/[!a-z]*", "/Shelf/report", false, false),
        ] {
            for (folds_case, expected) in [(true, folding), (false, exact)] {
                let identity = PathIdentity::new(Platform::Macos, Some(folds_case));
                assert_eq!(
                    catalog_entry_matches(pattern, known, true, identity, true, Removal::Tree),
                    expected,
                    "{pattern} / {known}, case fold: {folds_case}"
                );
            }
        }
    }

    #[test]
    fn startup_registry_entries_cover_logon_autoruns_in_every_spelled_view() {
        let run = r"Software\Microsoft\Windows\CurrentVersion\Run";
        for (hive, key, reach) in [
            (
                RegistryHive::CurrentUser,
                run,
                RegistryReach::Value("Updater"),
            ),
            (
                RegistryHive::LocalMachine,
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\runonce",
                RegistryReach::Value(""),
            ),
            (
                RegistryHive::CurrentUser,
                r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
                RegistryReach::AnyValue,
            ),
            (
                RegistryHive::LocalMachine,
                r"Software\Microsoft\Windows\CurrentVersion\RunOnceEx\0001",
                RegistryReach::Value("x"),
            ),
            (
                RegistryHive::LocalMachine,
                r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
                RegistryReach::Value("userinit"),
            ),
            (
                RegistryHive::CurrentUser,
                r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
                RegistryReach::AnyValue,
            ),
            (
                RegistryHive::Users,
                r"S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run",
                RegistryReach::Value("x"),
            ),
            // Deleting or recursively copying over an ancestor reaches the key.
            (
                RegistryHive::CurrentUser,
                r"Software\Microsoft",
                RegistryReach::Subtree,
            ),
            (RegistryHive::LocalMachine, "", RegistryReach::Subtree),
            (RegistryHive::CurrentUser, run, RegistryReach::Subtree),
        ] {
            assert!(startup_registry_entry(hive, key, reach), "{key} {reach:?}");
        }
        for (hive, key, reach) in [
            (
                RegistryHive::CurrentUser,
                r"Software\MyApp",
                RegistryReach::Value("Setting"),
            ),
            (
                RegistryHive::CurrentUser,
                r"Software\Microsoft",
                RegistryReach::AnyValue,
            ),
            (
                RegistryHive::CurrentUser,
                r"Software\Microsoft\Windows\CurrentVersion\Run\Sub",
                RegistryReach::Value("x"),
            ),
            (
                RegistryHive::LocalMachine,
                r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
                RegistryReach::Value("AutoAdminLogon"),
            ),
            (RegistryHive::ClassesRoot, run, RegistryReach::Value("x")),
            // Creating a key, the Run key included, writes no value.
            (RegistryHive::CurrentUser, run, RegistryReach::KeyOnly),
            (
                RegistryHive::LocalMachine,
                r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
                RegistryReach::KeyOnly,
            ),
            // Some values of an ancestor key are not the startup key's.
            (
                RegistryHive::CurrentUser,
                r"Software\Microsoft\Windows\CurrentVersion",
                RegistryReach::AnyValue,
            ),
            (
                RegistryHive::LocalMachine,
                r"SYSTEM\CurrentControlSet\Services\Evil",
                RegistryReach::Subtree,
            ),
        ] {
            assert!(!startup_registry_entry(hive, key, reach), "{key} {reach:?}");
        }
    }
}
