//! Nah's managed Claude Code hook: one drop-in,
//! `managed-settings.d/50-nah.json`, in Claude Code's managed settings
//! directory, which `sudo nah hook claude install --managed` writes through
//! the shared core (`commands/managed_installation.rs`).
//!
//! Claude Code merges `managed-settings.json` first, then every visible
//! `*.json` in `managed-settings.d/` by name; a later file's single value
//! replaces an earlier one, and hook lists combine. It refuses to start on a
//! managed file that does not parse and silently skips one its account
//! cannot read, so the drop-in is written atomically, read back, and left a
//! regular 0644 file in a 0755 directory. Nah never writes
//! `managed-settings.json` or another drop-in, and never rewrites a managed
//! file it cannot parse.

use std::path::{Path, PathBuf};

use nah_proto::ctx::AbsolutePath;
use serde_json::{Map, Value, json};

use crate::live_state;
use crate::managed_mode::{ManagedMarker, ManagedRuntimeInstall, managed_install_directory};
use crate::runtime::{FailurePolicy, HookWiring, Runtime};
use crate::state_protection::check_owned_path;

use super::super::RuntimeHookStatus;
use super::super::hook_config;
use super::super::hook_paths::{HookFileWriteErrorCodes, write_managed_json_atomically};
use super::super::managed_installation::{
    AgentAccount, CheckedManagedInstall, ManagedFailure, ManagedHost, ManagedInstallRequest,
    ManagedReport, ManagedWarning, check_managed_install, commit_managed_install,
    create_root_directory, inspect_root_directory, named_account_user_install_lines,
    uninstall_managed,
};
use super::super::runtime::{ManagedRuntimeStatus, ManagedWiringStatus};
use super::{
    claude_hook_status, desired_claude_handler, is_nah_claude_handler, set_post_tool_hooks,
};

/// Claude Code's managed settings directory, the file tier's home.
#[cfg(target_os = "macos")]
const CLAUDE_MANAGED_DIRECTORY: &str = "/Library/Application Support/ClaudeCode";
#[cfg(target_os = "linux")]
const CLAUDE_MANAGED_DIRECTORY: &str = "/etc/claude-code";

/// Nah's drop-in, the only managed file Nah writes.
const NAH_DROP_IN: &str = "50-nah.json";

/// The first Claude Code release that honours a handler's `onFailure`, which
/// a fail-closed install sets as `requiredMinimumVersion` unless another
/// managed file sets that key.
const ON_FAILURE_MINIMUM_VERSION: &str = "2.1.295";

const ALLOW_MANAGED_HOOKS_ONLY: &str = "allowManagedHooksOnly";
const REQUIRED_MINIMUM_VERSION: &str = "requiredMinimumVersion";
const DISABLE_ALL_HOOKS: &str = "disableAllHooks";

const CLAUDE_DROP_IN_WRITE_ERRORS: HookFileWriteErrorCodes = HookFileWriteErrorCodes {
    invalid_path: "invalid-claude-managed-drop-in-path",
    write_failed: "claude-managed-drop-in-write-failed",
    permissions: "claude-managed-drop-in-permissions-failed",
    sync_failed: "claude-managed-drop-in-sync-failed",
};

/// Installs Nah's managed Claude Code hook on this machine.
pub(crate) fn install_claude_managed_hook(
    request: &ManagedInstallRequest,
) -> Result<ManagedReport, ManagedFailure> {
    install_claude_managed_hook_at(
        &ManagedHost::this_machine()?,
        &managed_install_directory(CLAUDE_MANAGED_DIRECTORY),
        request,
    )
}

/// Removes Nah's managed Claude Code hook from this machine.
pub(crate) fn uninstall_claude_managed_hook() -> Result<ManagedReport, ManagedFailure> {
    uninstall_claude_managed_hook_at(
        &ManagedHost::this_machine()?,
        &managed_install_directory(CLAUDE_MANAGED_DIRECTORY),
    )
}

/// The managed wiring part of `nah hook claude status`, which needs no root:
/// Nah's drop-in, its owner and mode, the failure policy and what Claude Code
/// does when the hook fails, whether `--exclusive` is in effect, the
/// `requiredMinimumVersion` floor that applies, a managed setting that turns
/// hooks off, links in the drop-in directory, and user-level installs in the
/// named agent accounts.
pub(crate) fn claude_managed_status(
    install: &ManagedRuntimeInstall,
    marker: &ManagedMarker,
) -> ManagedRuntimeStatus {
    match ManagedHost::this_machine() {
        Ok(host) => claude_managed_status_at(
            &host,
            &managed_install_directory(CLAUDE_MANAGED_DIRECTORY),
            install,
            marker,
        ),
        Err(error) => ManagedRuntimeStatus::new(
            ManagedWiringStatus::NotChecked(error.to_string()),
            install,
            marker,
            vec![error.to_string()],
        ),
    }
}

/// The managed file whose `allowManagedHooksOnly: true` the merged file tier
/// keeps, so that Claude Code runs only managed hooks and skips every
/// user-level one, a user-wired Nah's included; `None` when no managed file
/// sets it, or the tier cannot be read. Server-managed and MDM sources are
/// not files Nah can read, so they are not seen here.
pub(crate) fn claude_managed_hooks_only_source() -> Option<PathBuf> {
    claude_managed_hooks_only_source_at(&managed_install_directory(CLAUDE_MANAGED_DIRECTORY))
}

fn claude_managed_hooks_only_source_at(directory: &Path) -> Option<PathBuf> {
    let tier = ClaudeFileTier::read(&ClaudeManagedPaths::new(directory)).ok()?;
    match tier.effective(ALLOW_MANAGED_HOOKS_ONLY, None) {
        Some((Value::Bool(true), file)) => Some(file.to_owned()),
        _ => None,
    }
}

struct ClaudeManagedPaths {
    directory: PathBuf,
    settings: PathBuf,
    drop_ins: PathBuf,
    nah_drop_in: PathBuf,
}

impl ClaudeManagedPaths {
    fn new(directory: &Path) -> Self {
        let drop_ins = directory.join("managed-settings.d");
        Self {
            directory: directory.to_owned(),
            settings: directory.join("managed-settings.json"),
            nah_drop_in: drop_ins.join(NAH_DROP_IN),
            drop_ins,
        }
    }
}

/// One parsed file of Claude Code's managed file tier.
struct ClaudeManagedFile {
    path: PathBuf,
    settings: Map<String, Value>,
}

/// The managed file tier in Claude Code's merge order, and the drop-ins that
/// are links.
struct ClaudeFileTier {
    files: Vec<ClaudeManagedFile>,
    symlinks: Vec<PathBuf>,
}

impl ClaudeFileTier {
    /// Reads `managed-settings.json` and every visible `*.json` drop-in by
    /// name, as Claude Code does; an empty file reads as `{}`. Returns why a
    /// file cannot be read or does not parse as a JSON object.
    fn read(paths: &ClaudeManagedPaths) -> Result<Self, String> {
        let mut files = Vec::new();
        let mut symlinks = Vec::new();
        if let Some(file) = read_managed_settings_file(&paths.settings)? {
            files.push(file);
        }
        let mut names = match std::fs::read_dir(&paths.drop_ins) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(_) => return Err(format!("{} cannot be read", paths.drop_ins.display())),
            Ok(entries) => entries
                .map(|entry| entry.map(|entry| entry.file_name()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| format!("{} cannot be read", paths.drop_ins.display()))?,
        };
        names.retain(|name| {
            let name = name.as_encoded_bytes();
            !name.starts_with(b".") && name.ends_with(b".json")
        });
        names.sort();
        for name in names {
            let path = paths.drop_ins.join(name);
            if std::fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_symlink()) {
                symlinks.push(path.clone());
            }
            if let Some(file) = read_managed_settings_file(&path)? {
                files.push(file);
            }
        }
        Ok(Self { files, symlinks })
    }

    /// The value the merged tier gives the top-level `key`, and the file
    /// that set it: the last file that sets it, `except` left out.
    fn effective(&self, key: &str, except: Option<&Path>) -> Option<(&Value, &Path)> {
        self.files
            .iter()
            .rev()
            .filter(|file| Some(file.path.as_path()) != except)
            .filter_map(|file| {
                let value = file.settings.get(key).filter(|value| !value.is_null())?;
                Some((value, file.path.as_path()))
            })
            .next()
    }

    fn file(&self, path: &Path) -> Option<&ClaudeManagedFile> {
        self.files.iter().find(|file| file.path == path)
    }
}

/// A managed file as Claude Code reads it, following a link; `None` when it
/// is absent or not a file.
fn read_managed_settings_file(path: &Path) -> Result<Option<ClaudeManagedFile>, String> {
    let bytes = match std::fs::read(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) if path.is_dir() => return Ok(None),
        Err(error) => return Err(format!("{} cannot be read: {error}", path.display())),
        Ok(bytes) => bytes,
    };
    let settings = if bytes.iter().all(u8::is_ascii_whitespace) {
        Map::new()
    } else {
        match serde_json::from_slice::<Value>(&bytes) {
            Ok(Value::Object(settings)) => settings,
            _ => {
                return Err(format!(
                    "{} does not parse as a JSON object",
                    path.display()
                ));
            }
        }
    };
    Ok(Some(ClaudeManagedFile {
        path: path.to_owned(),
        settings,
    }))
}

/// Nah's drop-in: the handlers the user installer writes, run as
/// `hook claude run --managed`, then `allowManagedHooksOnly` for an
/// exclusive install and the `onFailure` version floor when `set_floor`.
fn claude_drop_in(
    program: &Path,
    policy: FailurePolicy,
    exclusive: bool,
    set_floor: bool,
) -> Result<Value, String> {
    let mut drop_in = json!({});
    hook_config::add(
        &mut drop_in,
        desired_claude_handler(program, policy, HookWiring::Managed)?,
        is_nah_claude_handler,
        "invalid-claude-hooks",
    )?;
    set_post_tool_hooks(&mut drop_in, program, HookWiring::Managed)?;
    if exclusive {
        drop_in[ALLOW_MANAGED_HOOKS_ONLY] = json!(true);
    }
    if set_floor {
        drop_in[REQUIRED_MINIMUM_VERSION] = json!(ON_FAILURE_MINIMUM_VERSION);
    }
    Ok(drop_in)
}

fn install_claude_managed_hook_at(
    host: &ManagedHost,
    directory: &Path,
    request: &ManagedInstallRequest,
) -> Result<ManagedReport, ManagedFailure> {
    let paths = ClaudeManagedPaths::new(directory);
    let checked =
        check_managed_install(host, Runtime::Claude, request, claude_user_install_present)?;
    let tier = check_claude_managed_files(&paths, host.owner)?;
    let set_floor = checked.failure_policy == FailurePolicy::Block
        && tier
            .effective(REQUIRED_MINIMUM_VERSION, Some(&paths.nah_drop_in))
            .is_none();
    let drop_in = claude_drop_in(
        &host.program,
        checked.failure_policy,
        checked.exclusive,
        set_floor,
    )
    .map_err(|code| ManagedFailure::Failed(format!("{}: {code}", host.program.display())))?;
    let vendor_keys_set = drop_in
        .as_object()
        .into_iter()
        .flat_map(Map::keys)
        .filter(|key| *key != "hooks")
        .cloned()
        .collect::<Vec<_>>();
    let mut warnings = checked.warnings.clone();
    warnings.extend(claude_install_warnings(&paths, &tier, &checked));
    let committed = commit_managed_install(host, Runtime::Claude, &checked, || {
        create_root_directory(&paths.drop_ins, host.owner)
            .map_err(|detail| ManagedFailure::refused("managed-vendor-directory-unsafe", detail))?;
        refuse_symlinked_drop_in(&paths)?;
        write_managed_json_atomically(&paths.nah_drop_in, &drop_in, &CLAUDE_DROP_IN_WRITE_ERRORS)
            .map_err(|code| {
            ManagedFailure::Failed(format!("{}: {code}", paths.nah_drop_in.display()))
        })?;
        Ok(vendor_keys_set)
    })?;
    let policy = checked.failure_policy;
    let mut lines = vec![
        format!(
            "installed Claude Code managed hook in {}",
            paths.nah_drop_in.display()
        ),
        format!(
            "exclusive: {}",
            if checked.exclusive { "on" } else { "off" }
        ),
        format!("failure policy: {}", policy.summary()),
    ];
    lines.extend(committed);
    lines.push(
        "next: restart open Claude Code sessions, confirm /status lists `Enterprise managed settings` with `(drop-ins)` or `(file + drop-ins)` and no skipped source, then run `nah hook claude status` as an agent account to see the last managed decision".to_owned(),
    );
    lines.push(crate::commands::off_rules_install_line_at(
        &host
            .directory
            .join(crate::managed_mode::MANAGED_RULE_SWITCHES_FILE),
    ));
    Ok(ManagedReport { lines, warnings })
}

/// The Claude refusals, after the shared ones: a managed directory others
/// can write or every account cannot read, Nah's drop-in path a link, a
/// managed file that does not parse, and a managed file that turns every
/// hook off. Returns the file tier as read.
fn check_claude_managed_files(
    paths: &ClaudeManagedPaths,
    owner: u32,
) -> Result<ClaudeFileTier, ManagedFailure> {
    for directory in [&paths.directory, &paths.drop_ins] {
        inspect_root_directory(directory, owner)
            .map_err(|detail| ManagedFailure::refused("managed-vendor-directory-unsafe", detail))?;
    }
    refuse_symlinked_drop_in(paths)?;
    let tier = ClaudeFileTier::read(paths).map_err(|detail| {
        ManagedFailure::refused(
            "managed-vendor-file-invalid",
            format!("{detail}; nah does not write beside a managed file it cannot parse"),
        )
    })?;
    if let Some((Value::Bool(true), file)) =
        tier.effective(DISABLE_ALL_HOOKS, Some(&paths.nah_drop_in))
    {
        return Err(ManagedFailure::refused(
            "managed-vendor-hooks-disabled",
            format!(
                "{} sets disableAllHooks: true, so Claude Code would run no hook, nah's included",
                file.display()
            ),
        ));
    }
    Ok(tier)
}

fn refuse_symlinked_drop_in(paths: &ClaudeManagedPaths) -> Result<(), ManagedFailure> {
    if std::fs::symlink_metadata(&paths.nah_drop_in).is_ok_and(|metadata| metadata.is_symlink()) {
        return Err(ManagedFailure::refused(
            "managed-vendor-file-symlink",
            format!(
                "{} is a link; nah writes only a regular file there and does not replace a link it did not make",
                paths.nah_drop_in.display()
            ),
        ));
    }
    Ok(())
}

/// A later drop-in that undoes `--exclusive`, and, for a fail-closed
/// install, a named account whose Claude Code predates `onFailure` or whose
/// version Nah cannot read.
fn claude_install_warnings(
    paths: &ClaudeManagedPaths,
    tier: &ClaudeFileTier,
    checked: &CheckedManagedInstall,
) -> Vec<ManagedWarning> {
    let mut warnings = Vec::new();
    if checked.exclusive {
        let later = tier.files.iter().filter(|file| {
            file.path.parent() == Some(paths.drop_ins.as_path())
                && file.path.file_name() > paths.nah_drop_in.file_name()
                && file.settings.get(ALLOW_MANAGED_HOOKS_ONLY) == Some(&Value::Bool(false))
        });
        warnings.extend(later.map(|file| {
            ManagedWarning::new(
                "managed-exclusive-overridden",
                format!(
                    "{} sets allowManagedHooksOnly: false after nah's drop-in, and the later file wins, so user, project and plugin hooks still run",
                    file.path.display()
                ),
            )
        }));
    }
    if checked.failure_policy == FailurePolicy::Block {
        let floor = parse_claude_version(ON_FAILURE_MINIMUM_VERSION);
        for account in &checked.accounts {
            let Some(version) = installed_claude_version(account) else {
                warnings.push(ManagedWarning::new(
                    "managed-claude-version-unknown",
                    format!(
                        "account `{}`'s Claude Code version is unknown: nah reads it only from the native installer's ~/.local/bin/claude link and never runs the program; Claude Code before {ON_FAILURE_MINIMUM_VERSION} ignores onFailure, so check `claude --version` as that account",
                        account.name
                    ),
                ));
                continue;
            };
            if parse_claude_version(&version) < floor {
                warnings.push(ManagedWarning::new(
                    "managed-claude-version-old",
                    format!(
                        "account `{}` runs Claude Code {version}, which ignores onFailure before {ON_FAILURE_MINIMUM_VERSION}, so a hook that crashes or times out lets the call run",
                        account.name
                    ),
                ));
            }
        }
    }
    warnings
}

/// The Claude Code version the native installer links from the account's
/// `~/.local/bin/claude` (`~/.local/share/claude/versions/<version>`); `None`
/// when it is not installed that way. The binary itself is never run.
fn installed_claude_version(account: &AgentAccount) -> Option<String> {
    let target = std::fs::read_link(account.home.join(".local/bin/claude")).ok()?;
    let version = target.file_name()?.to_str()?;
    parse_claude_version(version).map(|_| version.to_owned())
}

fn parse_claude_version(version: &str) -> Option<[u32; 3]> {
    let mut parts = version.split('.').map(|part| part.parse::<u32>().ok());
    let parsed = [parts.next()??, parts.next()??, parts.next()??];
    parts.next().is_none().then_some(parsed)
}

/// Whether `account` has Nah wired in its user-level Claude Code settings,
/// read under its account-database home. Root reads a file the account
/// controls, so anything but a regular file or no file is refused before it
/// is opened: opening a FIFO would hang the install.
fn claude_user_install_present(account: &AgentAccount) -> Result<bool, String> {
    let settings = account.home.join(".claude/settings.json");
    match std::fs::symlink_metadata(&settings) {
        Ok(metadata) if !metadata.is_file() && !metadata.is_symlink() => {
            return Err(format!("{} is not a regular file", settings.display()));
        }
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(format!("{} cannot be examined", settings.display()));
        }
        _ => {}
    }
    let home = account
        .home
        .to_str()
        .ok_or_else(|| "its home is not UTF-8".to_owned())?;
    let home =
        AbsolutePath::new(live_state::host_platform(), home).map_err(|error| error.to_string())?;
    claude_hook_status(&home)
        .map(|inspection| inspection.status != RuntimeHookStatus::NotConfigured)
}

fn uninstall_claude_managed_hook_at(
    host: &ManagedHost,
    directory: &Path,
) -> Result<ManagedReport, ManagedFailure> {
    let paths = ClaudeManagedPaths::new(directory);
    uninstall_managed(host, Runtime::Claude, |_| {
        let path = &paths.nah_drop_in;
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(vec![format!(
                "Claude Code managed hook was not installed in {}",
                path.display()
            )]),
            Ok(metadata) if metadata.is_symlink() => {
                refuse_symlinked_drop_in(&paths).map(|()| Vec::new())
            }
            Ok(_) => std::fs::remove_file(path)
                .and_then(|()| crate::private_files::sync_parent_directory(&paths.drop_ins))
                .map(|()| {
                    vec![format!(
                        "uninstalled Claude Code managed hook from {}",
                        path.display()
                    )]
                })
                .map_err(|error| ManagedFailure::Failed(format!("{}: {error}", path.display()))),
            Err(error) => Err(ManagedFailure::Failed(format!(
                "{}: {error}",
                path.display()
            ))),
        }
    })
}

fn claude_managed_status_at(
    host: &ManagedHost,
    directory: &Path,
    install: &ManagedRuntimeInstall,
    marker: &ManagedMarker,
) -> ManagedRuntimeStatus {
    use std::os::unix::fs::MetadataExt;

    let paths = ClaudeManagedPaths::new(directory);
    let path = &paths.nah_drop_in;
    let reinstall = host.managed_reinstall_command(Runtime::Claude);
    let tier = ClaudeFileTier::read(&paths);
    let mut lines = Vec::new();
    let wiring = match std::fs::symlink_metadata(path) {
        Err(_) => {
            lines.push(format!(
                "Claude Code managed wiring: missing from {}; reinstall: {reinstall}",
                path.display()
            ));
            ManagedWiringStatus::NeedsReinstall
        }
        Ok(metadata) => {
            let ours = tier.as_ref().ok().and_then(|tier| tier.file(path));
            let command = ours.and_then(|file| {
                file.settings.get("hooks")?["PreToolUse"][0]["hooks"][0]["command"].as_str()
            });
            let current = ours.zip(command).is_some_and(|(file, command)| {
                let set_floor = install
                    .vendor_keys_set
                    .iter()
                    .any(|key| key == REQUIRED_MINIMUM_VERSION);
                claude_drop_in(
                    Path::new(command),
                    install.failure_policy,
                    install.exclusive,
                    set_floor,
                )
                .is_ok_and(|desired| desired.as_object() == Some(&file.settings))
            });
            let wiring = if current {
                lines.push(format!(
                    "Claude Code managed wiring: current in {}",
                    path.display()
                ));
                ManagedWiringStatus::Current
            } else {
                lines.push(format!(
                    "Claude Code managed wiring: reinstall required in {}; reinstall: {reinstall}",
                    path.display()
                ));
                ManagedWiringStatus::NeedsReinstall
            };
            let owner = match metadata.uid() {
                0 => "root".to_owned(),
                uid => format!("uid {uid}"),
            };
            let mode = metadata.mode() & 0o7777;
            lines.push(format!("managed file: owner {owner}, mode {mode:04o}"));
            if metadata.uid() != host.owner || mode != 0o644 || !metadata.is_file() {
                lines.push(
                    "warning: nah's drop-in must be a regular file, root-owned, mode 0644: Claude Code skips one its account cannot read, and an account that can write it can remove the hook".to_owned(),
                );
            }
            if let Some(command) = command {
                lines.push(format!("managed program: {command}"));
                if let Err(error) = check_owned_path(Path::new(command), host.owner) {
                    lines.push(format!(
                        "warning: the managed program fails the ownership check: {error}"
                    ));
                }
            }
            wiring
        }
    };
    lines.push(match install.failure_policy {
        FailurePolicy::Block => format!(
            "managed failure policy: fail-closed; Claude Code {ON_FAILURE_MINIMUM_VERSION} or later blocks the call when nah's hook crashes, times out or is missing (onFailure \"block\")"
        ),
        FailurePolicy::Delegate => {
            "managed failure policy: fail-open; Claude Code runs the call when nah's hook crashes or times out".to_owned()
        }
    });
    let tier = match tier {
        Ok(tier) => tier,
        Err(detail) => {
            lines.push(format!(
                "warning: {detail}; Claude Code refuses to start on a managed file that does not parse and skips one it cannot read: managed-vendor-file-invalid"
            ));
            lines.extend(named_account_user_install_lines(
                host,
                marker,
                Runtime::Claude,
                claude_user_install_present,
            ));
            return ManagedRuntimeStatus::new(wiring, install, marker, lines);
        }
    };
    match tier.effective(ALLOW_MANAGED_HOOKS_ONLY, None) {
        Some((Value::Bool(true), file)) => {
            lines.push(format!(
                "managed exclusive: on, set by {}: only managed hooks run",
                file.display()
            ));
            lines.push(
                "warning: allowManagedHooksOnly also disables user, project and plugin hooks, `command` plugins and /goal".to_owned(),
            );
        }
        Some((_, file)) if install.exclusive => lines.push(format!(
            "warning: managed exclusive: off; {} sets allowManagedHooksOnly: false after nah's drop-in, so user, project and plugin hooks still run",
            file.display()
        )),
        _ => lines.push("managed exclusive: off".to_owned()),
    }
    let floor = tier.effective(REQUIRED_MINIMUM_VERSION, None);
    lines.push(match floor {
        Some((value, file)) => format!(
            "required minimum Claude Code version: {}, set by {}",
            value.as_str().unwrap_or("not a version"),
            file.display()
        ),
        None => "required minimum Claude Code version: none".to_owned(),
    });
    let floor_version = floor
        .and_then(|(value, _)| value.as_str())
        .and_then(parse_claude_version);
    if install.failure_policy == FailurePolicy::Block
        && floor_version < parse_claude_version(ON_FAILURE_MINIMUM_VERSION)
    {
        lines.push(format!(
            "note: Claude Code releases before {ON_FAILURE_MINIMUM_VERSION} may start here, and they ignore onFailure"
        ));
    }
    if let Some((Value::Bool(true), file)) = tier.effective(DISABLE_ALL_HOOKS, None) {
        lines.push(format!(
            "warning: {} sets disableAllHooks: true, so Claude Code runs no hook, nah's included: managed-vendor-hooks-disabled",
            file.display()
        ));
    }
    for link in &tier.symlinks {
        lines.push(format!(
            "warning: {} is a link; Claude Code reads the file it leads to, wherever that is",
            link.display()
        ));
    }
    lines.extend(named_account_user_install_lines(
        host,
        marker,
        Runtime::Claude,
        claude_user_install_present,
    ));
    ManagedRuntimeStatus::new(wiring, install, marker, lines)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::commands::managed_installation::tests::{fixture_account, fixture_program};
    use crate::managed_mode::{MachineMode, detect_machine_mode};

    struct Fixture {
        _root: tempfile::TempDir,
        host: ManagedHost,
        claude: PathBuf,
        home: PathBuf,
    }

    /// A machine with an agent account `agent`, Nah's program, and no
    /// managed directory or Claude Code managed directory yet.
    fn fixture() -> Fixture {
        let root = crate::managed_mode::test_fixture_directory();
        let program = fixture_program(root.path());
        let home = root.path().join("agent-home");
        std::fs::create_dir(&home).unwrap();
        let host = ManagedHost::fixture(
            &root.path().join("Nah"),
            &program,
            vec![
                fixture_account("agent", &home),
                fixture_account("second", &home),
            ],
        );
        Fixture {
            claude: root.path().join("ClaudeCode"),
            home,
            host,
            _root: root,
        }
    }

    fn request(
        users: &[&str],
        exclusive: bool,
        policy: Option<FailurePolicy>,
    ) -> ManagedInstallRequest {
        ManagedInstallRequest {
            users: users.iter().map(|user| (*user).to_owned()).collect(),
            exclusive: Some(exclusive),
            failure_policy: policy,
        }
    }

    fn read_json(path: &Path) -> Value {
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    fn marker(fixture: &Fixture) -> ManagedMarker {
        match detect_machine_mode(&fixture.host.directory, fixture.host.owner) {
            MachineMode::Managed(install) => install.marker().clone(),
            mode => panic!("expected a managed machine, got {mode:?}"),
        }
    }

    /// The first managed install creates both managed directories and writes
    /// only Nah's drop-in, a regular 0644 file holding the user installer's
    /// handler set run as `--managed`, and `managed.json`. A later install
    /// adds its accounts, keeps the recorded failure policy, and sets the
    /// version floor only while no other managed file does; uninstall removes
    /// the drop-in and the runtime and keeps the managed directory. The
    /// install puts the program's directory on every account's `PATH`, in a
    /// file only its owner can write, and the uninstall that leaves no runtime
    /// managed takes it off.
    #[test]
    fn managed_install_writes_only_nahs_drop_in_and_the_marker() {
        let fixture = fixture();
        let host = &fixture.host;
        let report = install_claude_managed_hook_at(
            host,
            &fixture.claude,
            &request(&["agent"], true, Some(FailurePolicy::Block)),
        )
        .unwrap();
        let total_rules = crate::catalog::rule_ids().len();
        let off_rules = crate::catalog::rule_ids()
            .iter()
            .filter(|rule| !crate::catalog::on_by_default(rule))
            .count();
        let last = report.lines.last().map(String::as_str).unwrap_or_default();
        assert!(
            last.contains(&format!("{off_rules} of {total_rules}")) && last.contains("nah guards"),
            "{report:?}"
        );
        let paths = ClaudeManagedPaths::new(&fixture.claude);
        for directory in [&host.directory, &fixture.claude, &paths.drop_ins] {
            let mode = std::fs::metadata(directory).unwrap().permissions().mode();
            assert_eq!(mode & 0o7777, 0o755, "{}", directory.display());
        }
        let metadata = std::fs::symlink_metadata(&paths.nah_drop_in).unwrap();
        assert!(metadata.is_file());
        assert_eq!(metadata.permissions().mode() & 0o7777, 0o644);
        assert_eq!(
            std::fs::read_dir(&paths.drop_ins).unwrap().count(),
            1,
            "only nah's drop-in"
        );
        assert!(!paths.settings.exists());
        let path_file = std::fs::symlink_metadata(&host.program_path_file).unwrap();
        assert!(path_file.is_file());
        assert_eq!(path_file.permissions().mode() & 0o7777, 0o644);
        assert!(
            std::fs::read_to_string(&host.program_path_file)
                .unwrap()
                .contains(host.program.parent().unwrap().to_str().unwrap())
        );
        // The fixture program is a local build, which the install signs.
        #[cfg(target_os = "macos")]
        assert_eq!(
            crate::commands::hardened_runtime::inspect_program_hardening(&host.program),
            Ok(crate::commands::hardened_runtime::ProgramHardening::Hardened)
        );

        let drop_in = read_json(&paths.nah_drop_in);
        let program = host.program.to_str().unwrap();
        assert_eq!(
            drop_in["hooks"]["PreToolUse"],
            json!([{"matcher": "*", "hooks": [{
                "type": "command",
                "command": program,
                "args": ["hook", "claude", "run", "--managed", "--fail-closed"],
                "timeout": 5,
                "onFailure": "block"
            }]}])
        );
        for event in ["PostToolUse", "PostToolBatch", "PostToolUseFailure"] {
            assert_eq!(
                drop_in["hooks"][event][0]["hooks"][0]["args"],
                json!(["hook", "claude", "run", "--managed"]),
                "{event}"
            );
        }
        assert_eq!(drop_in[ALLOW_MANAGED_HOOKS_ONLY], json!(true));
        assert_eq!(
            drop_in[REQUIRED_MINIMUM_VERSION],
            json!(ON_FAILURE_MINIMUM_VERSION)
        );
        let recorded = marker(&fixture);
        let claude = recorded.runtime_install(Runtime::Claude).unwrap();
        assert_eq!(
            (claude.exclusive, claude.failure_policy),
            (true, FailurePolicy::Block)
        );
        let mut keys = claude.vendor_keys_set.clone();
        keys.sort();
        assert_eq!(keys, [ALLOW_MANAGED_HOOKS_ONLY, REQUIRED_MINIMUM_VERSION]);
        assert!(
            report
                .lines
                .iter()
                .any(|line| line.contains("managed.json")),
            "{report:?}"
        );
        // A fail-closed install says when it cannot read an account's
        // Claude Code version.
        assert!(
            report
                .warnings
                .iter()
                .any(|warning| warning.code == "managed-claude-version-unknown"),
            "{report:?}"
        );
        let status = claude_managed_status_at(host, &fixture.claude, claude, &recorded);
        assert_eq!(status.wiring, ManagedWiringStatus::Current);
        assert_eq!(status.failure_policy, FailurePolicy::Block);
        assert!(
            status.lines[0].starts_with("Claude Code managed wiring: current"),
            "{status:?}"
        );
        assert!(
            status
                .lines
                .iter()
                .any(|line| line.starts_with("managed exclusive: on")),
            "{status:?}"
        );

        // An administrator's floor wins, so Nah stops setting its own; the
        // recorded policy is kept, and accounts accumulate.
        std::fs::write(&paths.settings, r#"{"requiredMinimumVersion": "2.1.300"}"#).unwrap();
        install_claude_managed_hook_at(host, &fixture.claude, &request(&["second"], false, None))
            .unwrap();
        let drop_in = read_json(&paths.nah_drop_in);
        assert!(drop_in.get(REQUIRED_MINIMUM_VERSION).is_none());
        assert!(drop_in.get(ALLOW_MANAGED_HOOKS_ONLY).is_none());
        let recorded = marker(&fixture);
        let claude = recorded.runtime_install(Runtime::Claude).unwrap();
        assert_eq!(claude.failure_policy, FailurePolicy::Block);
        assert!(claude.vendor_keys_set.is_empty());
        assert_eq!(
            recorded
                .accounts
                .iter()
                .map(|account| account.name.as_str())
                .collect::<Vec<_>>(),
            ["agent", "second"]
        );
        let status = claude_managed_status_at(host, &fixture.claude, claude, &recorded);
        assert!(status.lines[0].contains("current"), "{status:?}");
        assert!(
            status
                .lines
                .iter()
                .any(|line| line.contains("2.1.300, set by")
                    && line.contains("managed-settings.json")),
            "{status:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&paths.settings).unwrap(),
            r#"{"requiredMinimumVersion": "2.1.300"}"#
        );

        // A drop-in edited by hand reads as stale.
        std::fs::write(&paths.nah_drop_in, "{}").unwrap();
        let status = claude_managed_status_at(host, &fixture.claude, claude, &recorded);
        assert!(status.lines[0].contains("reinstall required"), "{status:?}");
        assert_eq!(status.wiring, ManagedWiringStatus::NeedsReinstall);
        assert_eq!(status.failure_policy, FailurePolicy::Block);

        let report = uninstall_claude_managed_hook_at(host, &fixture.claude).unwrap();
        assert!(!paths.nah_drop_in.exists());
        assert!(!host.program_path_file.exists());
        assert!(paths.settings.exists());
        assert!(!marker(&fixture).manages(Runtime::Claude));
        assert!(host.directory.is_dir());
        assert!(
            report
                .lines
                .iter()
                .any(|line| line.contains(&host.directory.display().to_string())),
            "{report:?}"
        );
    }

    /// The Claude refusals: a link at Nah's drop-in path, a managed file that
    /// does not parse, a managed file that turns hooks off, and a user-level
    /// install in a named account. Each leaves every file as it was, and the
    /// machine in user mode.
    #[test]
    fn claude_refusals_write_nothing() {
        let fixture = fixture();
        let host = &fixture.host;
        let paths = ClaudeManagedPaths::new(&fixture.claude);
        std::fs::create_dir_all(&paths.drop_ins).unwrap();
        for directory in [&fixture.claude, &paths.drop_ins] {
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let refusal = || {
            install_claude_managed_hook_at(host, &fixture.claude, &request(&["agent"], false, None))
                .unwrap_err()
                .code()
                .unwrap()
        };

        let elsewhere = fixture.home.join("elsewhere.json");
        std::fs::write(&elsewhere, "{}").unwrap();
        std::os::unix::fs::symlink(&elsewhere, &paths.nah_drop_in).unwrap();
        assert_eq!(refusal(), "managed-vendor-file-symlink");
        std::fs::remove_file(&paths.nah_drop_in).unwrap();

        let administrator = paths.drop_ins.join("10-team.json");
        for invalid in ["{", "[]"] {
            std::fs::write(&administrator, invalid).unwrap();
            assert_eq!(refusal(), "managed-vendor-file-invalid");
            assert_eq!(std::fs::read_to_string(&administrator).unwrap(), invalid);
        }
        // A hidden file and one that does not end in `.json` are not read.
        std::fs::remove_file(&administrator).unwrap();
        std::fs::write(paths.drop_ins.join(".10-team.json"), "{").unwrap();
        std::fs::write(paths.drop_ins.join("10-team.json.bak"), "{").unwrap();

        std::fs::write(&paths.settings, r#"{"disableAllHooks": true}"#).unwrap();
        assert_eq!(refusal(), "managed-vendor-hooks-disabled");
        std::fs::write(&administrator, r#"{"disableAllHooks": false}"#).unwrap();

        std::fs::create_dir(fixture.home.join(".claude")).unwrap();
        std::fs::write(
            fixture.home.join(".claude/settings.json"),
            serde_json::to_vec(
                &json!({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{
                    "type": "command",
                    "command": "/home/agent/.local/bin/nah",
                    "args": ["hook", "claude", "run"],
                    "timeout": 5
                }]}]}}),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(refusal(), "managed-user-install-present");
        // A FIFO in its place is refused without being opened, which would
        // hang the install.
        let settings = fixture.home.join(".claude/settings.json");
        std::fs::remove_file(&settings).unwrap();
        let fifo = std::ffi::CString::new(settings.to_str().unwrap()).unwrap();
        // SAFETY: `fifo` is a NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
        assert_eq!(refusal(), "managed-user-install-present");
        assert!(!paths.nah_drop_in.exists());
        assert!(!host.directory.exists());

        std::fs::remove_dir_all(fixture.home.join(".claude")).unwrap();
        install_claude_managed_hook_at(host, &fixture.claude, &request(&["agent"], false, None))
            .unwrap();
        assert!(paths.nah_drop_in.is_file());
    }

    /// The managed file whose `allowManagedHooksOnly: true` the merged tier
    /// keeps is the one status names; a later `false` undoes it, and no
    /// managed directory means no such file.
    #[test]
    fn the_last_managed_file_decides_whether_only_managed_hooks_run() {
        let fixture = fixture();
        assert_eq!(claude_managed_hooks_only_source_at(&fixture.claude), None);
        let paths = ClaudeManagedPaths::new(&fixture.claude);
        std::fs::create_dir_all(&paths.drop_ins).unwrap();
        std::fs::write(&paths.settings, r#"{"allowManagedHooksOnly": true}"#).unwrap();
        assert_eq!(
            claude_managed_hooks_only_source_at(&fixture.claude),
            Some(paths.settings.clone())
        );
        std::fs::write(
            paths.drop_ins.join("90-late.json"),
            r#"{"allowManagedHooksOnly": false}"#,
        )
        .unwrap();
        assert_eq!(claude_managed_hooks_only_source_at(&fixture.claude), None);
    }

    /// Warnings name a later drop-in that undoes `--exclusive` and an agent
    /// account whose Claude Code predates `onFailure`; status reports the
    /// same override, the links in the drop-in directory and a managed file
    /// that turns hooks off after the install.
    #[test]
    fn warnings_and_status_name_what_undoes_the_install() {
        let fixture = fixture();
        let host = &fixture.host;
        let paths = ClaudeManagedPaths::new(&fixture.claude);
        std::fs::create_dir_all(&paths.drop_ins).unwrap();
        for directory in [&fixture.claude, &paths.drop_ins] {
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(
            paths.drop_ins.join("90-late.json"),
            r#"{"allowManagedHooksOnly": false}"#,
        )
        .unwrap();
        let versions = fixture.home.join(".local/share/claude/versions");
        std::fs::create_dir_all(&versions).unwrap();
        std::fs::create_dir_all(fixture.home.join(".local/bin")).unwrap();
        std::fs::write(versions.join("2.1.200"), "").unwrap();
        std::os::unix::fs::symlink(
            versions.join("2.1.200"),
            fixture.home.join(".local/bin/claude"),
        )
        .unwrap();
        let report = install_claude_managed_hook_at(
            host,
            &fixture.claude,
            &request(&["agent"], true, Some(FailurePolicy::Block)),
        )
        .unwrap();
        let codes = report
            .warnings
            .iter()
            .map(|warning| warning.code)
            .collect::<Vec<_>>();
        assert!(codes.contains(&"managed-exclusive-overridden"), "{codes:?}");
        assert!(codes.contains(&"managed-claude-version-old"), "{codes:?}");
        assert!(
            report.warnings[0].to_string().starts_with("nah: warning: "),
            "{report:?}"
        );

        std::fs::write(
            paths.drop_ins.join("95-off.json"),
            r#"{"disableAllHooks": true}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink(
            paths.drop_ins.join("95-off.json"),
            paths.drop_ins.join("96-link.json"),
        )
        .unwrap();
        let recorded = marker(&fixture);
        let status = claude_managed_status_at(
            host,
            &fixture.claude,
            recorded.runtime_install(Runtime::Claude).unwrap(),
            &recorded,
        );
        for expected in [
            "allowManagedHooksOnly: false after nah's drop-in",
            "managed-vendor-hooks-disabled",
            "96-link.json is a link",
        ] {
            assert!(
                status.lines.iter().any(|line| line.contains(expected)),
                "{expected}: {status:?}"
            );
        }
    }
}
