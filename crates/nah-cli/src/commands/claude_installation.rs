//! Installs and removes nah's user-level Claude Code PreToolUse hook. The
//! managed hook, a root-owned drop-in in Claude Code's managed settings
//! directory, is `claude_installation/managed_drop_in.rs`.

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod managed_drop_in;

use std::path::{Path, PathBuf};

use nah_proto::ctx::AbsolutePath;
use serde_json::{Value, json};

use crate::live_state;
use crate::runtime::{FailurePolicy, HookWiring};

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) use managed_drop_in::{
    claude_managed_hooks_only_source, claude_managed_status, install_claude_managed_hook,
    uninstall_claude_managed_hook,
};

use super::hook_config;
use super::hook_paths::{
    HookFileWriteErrorCodes, HookJsonReadErrorCodes, HookLockErrorCodes, acquire_hook_lock,
    read_hook_json_object, write_hook_json_atomically,
};
use super::{RuntimeHookInspection, RuntimeHookStatus, RuntimeMutation};

/// The tool hook events where Nah 0.x registered its Claude hooks.
const LEGACY_EVENTS: [&str; 3] = ["PreToolUse", "PostToolUse", "PostToolUseFailure"];

pub(crate) fn mutate_claude_hook(
    install: bool,
    policy: FailurePolicy,
) -> Result<RuntimeMutation, String> {
    let platform = live_state::host_platform();
    let (path, replaced_programs) = live_state::session_home(platform).and_then(|home| {
        if install {
            let executable = std::env::current_exe()
                .map_err(|_| "nah-executable-path-unavailable".to_owned())?;
            install_claude_hook(&home, &executable, policy)
        } else {
            uninstall_claude_hook(&home).map(|path| (path, Vec::new()))
        }
    })?;
    let mut mutation = RuntimeMutation::new(install, "Claude hook", path, None);
    mutation.replaced_programs = replaced_programs;
    Ok(mutation)
}

pub(crate) fn claude_hook_status(home: &AbsolutePath) -> Result<RuntimeHookInspection, String> {
    let paths = ClaudeHookPaths::new(home);
    reject_claude_hook_symlinks(&paths)?;
    let mut settings = load_claude_settings(&paths.settings)?;
    let executable =
        std::env::current_exe().map_err(|_| "nah-executable-path-unavailable".to_owned())?;
    let previous_programs = previous_claude_programs(&settings, &executable);
    let status = hook_config::inspect_modes(
        &settings,
        &desired_claude_handler(&executable, FailurePolicy::Delegate, HookWiring::User)?,
        &desired_claude_handler(&executable, FailurePolicy::Block, HookWiring::User)?,
        is_nah_claude_handler,
        is_fail_closed_claude_handler,
        "invalid-claude-hooks",
    )?;
    if remove_legacy(&mut settings, home)?
        || matches!(
            status,
            RuntimeHookStatus::WiringCurrent | RuntimeHookStatus::WiringCurrentFailClosed
        ) && set_post_tool_hooks(&mut settings, &executable, HookWiring::User)?
    {
        return Ok(RuntimeHookInspection::new(
            RuntimeHookStatus::stale(status.failure_policy()),
            previous_programs,
        ));
    }
    Ok(RuntimeHookInspection::new(status, previous_programs))
}

pub(crate) fn claude_self_protection_paths(home: &AbsolutePath) -> Result<Vec<PathBuf>, String> {
    Ok(vec![ClaudeHookPaths::new(home).settings])
}

fn install_claude_hook(
    home: &AbsolutePath,
    executable: &Path,
    policy: FailurePolicy,
) -> Result<(PathBuf, Vec<String>), String> {
    let paths = ClaudeHookPaths::new(home);
    let lock = acquire_hook_lock(&paths.lock, &CLAUDE_HOOK_LOCK_ERRORS)?;
    reject_claude_hook_symlinks(&paths)?;
    let mut settings = load_claude_settings(&paths.settings)?;
    let previous_programs = previous_claude_programs(&settings, executable);
    let desired = desired_claude_handler(executable, policy, HookWiring::User)?;
    let legacy = remove_legacy(&mut settings, home)?;
    let post_tool = set_post_tool_hooks(&mut settings, executable, HookWiring::User)?;
    if hook_config::add(
        &mut settings,
        desired,
        is_nah_claude_handler,
        "invalid-claude-hooks",
    )? || legacy
        || post_tool
    {
        save_claude_settings(&paths.settings, &settings)?;
    }
    drop(lock);
    Ok((paths.settings, previous_programs))
}

fn set_post_tool_hooks(
    settings: &mut Value,
    executable: &Path,
    wiring: HookWiring,
) -> Result<bool, String> {
    // Under session memory each call that ran settles in its own event,
    // `PostToolUse` or `PostToolUseFailure`: the batch lists an error's or a
    // permission denial's text as a response, as if the call had succeeded.
    let command = executable
        .to_str()
        .ok_or_else(|| "invalid-nah-executable-path".to_owned())?;
    let settle_handler = json!({
        "type": "command",
        "command": command,
        "args": claude_run_args(wiring, FailurePolicy::Delegate),
        "timeout": 10
    });
    // Settle synchronously before Claude can start the next call.
    let succeeded = set_post_tool_hook(
        settings,
        "PostToolUse",
        vec![(None, settle_handler.clone())],
    )?;
    let settle = set_post_tool_hook(
        settings,
        "PostToolBatch",
        vec![(None, settle_handler.clone())],
    )?;
    let failed = set_post_tool_hook(settings, "PostToolUseFailure", vec![(None, settle_handler)])?;
    Ok(succeeded || settle || failed)
}

fn uninstall_claude_hook(home: &AbsolutePath) -> Result<PathBuf, String> {
    let paths = ClaudeHookPaths::new(home);
    let lock = acquire_hook_lock(&paths.lock, &CLAUDE_HOOK_LOCK_ERRORS)?;
    reject_claude_hook_symlinks(&paths)?;
    if paths.settings.exists() {
        let mut settings = load_claude_settings(&paths.settings)?;
        let legacy = remove_legacy(&mut settings, home)?;
        let succeeded = set_post_tool_hook(&mut settings, "PostToolUse", Vec::new())?;
        let settle = set_post_tool_hook(&mut settings, "PostToolBatch", Vec::new())?;
        let failed = set_post_tool_hook(&mut settings, "PostToolUseFailure", Vec::new())?;
        if hook_config::remove(&mut settings, is_nah_claude_handler, "invalid-claude-hooks")?
            || legacy
            || succeeded
            || settle
            || failed
        {
            save_claude_settings(&paths.settings, &settings)?;
        }
    }
    drop(lock);
    Ok(paths.settings)
}

struct ClaudeHookPaths {
    settings: PathBuf,
    lock: PathBuf,
    directories: Vec<PathBuf>,
}

impl ClaudeHookPaths {
    fn new(home: &AbsolutePath) -> Self {
        let home = PathBuf::from(home.as_str());
        let claude = home.join(".claude");
        Self {
            settings: claude.join("settings.json"),
            lock: home.join(".nah/claude-hook.lock"),
            directories: vec![claude],
        }
    }
}

const CLAUDE_HOOK_LOCK_ERRORS: HookLockErrorCodes = HookLockErrorCodes {
    invalid_path: "invalid-claude-hook-lock-path",
    failed: "claude-hook-lock-failed",
    permissions: "claude-hook-permissions-failed",
};

const CLAUDE_SETTINGS_READ_ERRORS: HookJsonReadErrorCodes = HookJsonReadErrorCodes {
    read_failed: "claude-settings-read-failed",
    invalid: "invalid-claude-settings",
};

fn load_claude_settings(path: &Path) -> Result<Value, String> {
    reject_claude_settings_symlink(path)?;
    read_hook_json_object(path, &CLAUDE_SETTINGS_READ_ERRORS)
}

const CLAUDE_SETTINGS_WRITE_ERRORS: HookFileWriteErrorCodes = HookFileWriteErrorCodes {
    invalid_path: "invalid-claude-settings-path",
    write_failed: "claude-settings-write-failed",
    permissions: "claude-hook-permissions-failed",
    sync_failed: "claude-hook-sync-failed",
};

fn save_claude_settings(path: &Path, settings: &Value) -> Result<(), String> {
    reject_claude_settings_symlink(path)?;
    write_hook_json_atomically(path, settings, &CLAUDE_SETTINGS_WRITE_ERRORS)
}

fn reject_claude_settings_symlink(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err("claude-settings-symlink-unsupported".into())
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("claude-settings-read-failed".into()),
    }
}

fn reject_claude_hook_symlinks(paths: &ClaudeHookPaths) -> Result<(), String> {
    for directory in &paths.directories {
        reject_claude_settings_symlink(directory)?;
    }
    reject_claude_settings_symlink(&paths.settings)
}

/// The arguments of Nah's Claude handlers: `hook claude run`, then
/// `--managed` for managed wiring and `--fail-closed` for that policy.
fn claude_run_args(wiring: HookWiring, policy: FailurePolicy) -> Vec<&'static str> {
    let mut args = vec!["hook", "claude", "run"];
    if wiring == HookWiring::Managed {
        args.push("--managed");
    }
    if policy == FailurePolicy::Block {
        args.push("--fail-closed");
    }
    args
}

fn desired_claude_handler(
    executable: &Path,
    policy: FailurePolicy,
    wiring: HookWiring,
) -> Result<Value, String> {
    let command = executable
        .to_str()
        .ok_or_else(|| "invalid-nah-executable-path".to_owned())?;
    let mut handler = json!({
        "type": "command",
        "command": command,
        "args": claude_run_args(wiring, policy),
        "timeout": 5
    });
    // What Claude Code does when the hook dies or times out before answering
    // follows the policy. In fail-closed mode Claude Code (2.1.295 or later)
    // blocks it.
    if policy == FailurePolicy::Block {
        handler["onFailure"] = json!("block");
    }
    Ok(handler)
}

/// Makes Nah's handlers of the post-call `event` `desired`, each under its
/// matcher (none for every tool), and reports whether that changed
/// `settings`.
fn set_post_tool_hook(
    settings: &mut Value,
    event: &str,
    desired: Vec<(Option<&str>, Value)>,
) -> Result<bool, String> {
    hook_config::set_event_handlers(
        settings,
        event,
        desired,
        is_nah_claude_handler,
        "invalid-claude-hooks",
    )
}

fn previous_claude_programs(settings: &Value, executable: &Path) -> Vec<String> {
    hook_config::previous_grouped_hook_programs(
        &settings["hooks"],
        &[
            "PreToolUse",
            "PostToolUse",
            "PostToolBatch",
            "PostToolUseFailure",
        ],
        |handler| nah_claude_program(handler).map(str::to_owned),
        executable,
    )
}

fn is_nah_claude_handler(handler: &Value) -> bool {
    nah_claude_program(handler).is_some()
}

fn nah_claude_program(handler: &Value) -> Option<&str> {
    if handler["type"] != "command" {
        return None;
    }
    let command = handler["command"].as_str()?;
    if !hook_config::is_nah_hook_program(command) {
        return None;
    }
    let args = handler["args"]
        .as_array()?
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<_>>>()?;
    // Keep recognizing the removed form so reinstall and uninstall clean up old entries.
    matches!(
        args.as_slice(),
        ["hook", "claude", "run"]
            | ["hook", "claude", "run", "--fail-closed"]
            | ["hook", "claude", "run", "--strict"]
            | ["hook", "claude", "run", "--settle"]
    )
    .then_some(command)
}

/// Removes the hook handlers Nah 0.x wrote to Claude settings, which 1.x
/// cannot run, and reports whether any were found.
fn remove_legacy(settings: &mut Value, home: &AbsolutePath) -> Result<bool, String> {
    let scripts = legacy_scripts(home);
    let root = settings
        .as_object_mut()
        .ok_or_else(|| "invalid-claude-hooks".to_owned())?;
    let Some(hooks_value) = root.get_mut("hooks") else {
        return Ok(false);
    };
    let hooks = hooks_value
        .as_object_mut()
        .ok_or_else(|| "invalid-claude-hooks".to_owned())?;
    let mut changed = false;
    for event in LEGACY_EVENTS {
        let Some(groups_value) = hooks.get_mut(event) else {
            continue;
        };
        let groups = groups_value
            .as_array_mut()
            .ok_or_else(|| "invalid-claude-hooks".to_owned())?;
        if groups.iter().any(|group| {
            group
                .get("hooks")
                .is_some_and(|handlers| !handlers.is_array())
        }) {
            return Err("invalid-claude-hooks".into());
        }
        let mut removed = false;
        groups.retain_mut(|group| {
            let Some(handlers) = group.get_mut("hooks").and_then(Value::as_array_mut) else {
                return true;
            };
            let before = handlers.len();
            handlers.retain(|handler| !is_legacy_handler(handler, &scripts));
            let dropped = handlers.len() != before;
            removed |= dropped;
            !dropped || !handlers.is_empty()
        });
        if removed && groups.is_empty() {
            hooks.remove(event);
        }
        changed |= removed;
    }
    if changed && hooks.is_empty() {
        root.remove("hooks");
    }
    Ok(changed)
}

/// The spellings of the 0.x shim path, `~/.claude/hooks/nah_guard.py`. 0.x
/// built it from the configured home, which may be a symlink to the canonical
/// `home`, and from 0.5.3 wrote it with forward slashes.
fn legacy_scripts(home: &AbsolutePath) -> Vec<String> {
    let configured =
        live_state::configured_home(live_state::host_platform(), |name| std::env::var_os(name))
            .ok()
            .and_then(|home| home.into_string().ok());
    let mut scripts = Vec::new();
    for home in configured.iter().map(String::as_str).chain([home.as_str()]) {
        let script = Path::new(home)
            .join(".claude")
            .join("hooks")
            .join("nah_guard.py");
        let Some(script) = script.to_str() else {
            continue;
        };
        for script in [script.to_owned(), script.replace('\\', "/")] {
            if !scripts.contains(&script) {
                scripts.push(script);
            }
        }
    }
    scripts
}

/// Whether `handler` is exactly one Nah 0.x wrote: the two keys it set, and a
/// command its `_hook_command` produced for a nah executable or for a Python
/// interpreter running one of the shim `scripts`.
fn is_legacy_handler(handler: &Value, scripts: &[String]) -> bool {
    let Some(handler) = handler.as_object() else {
        return false;
    };
    let Some(command) = handler.get("command").and_then(Value::as_str) else {
        return false;
    };
    if handler.len() != 2 || handler.get("type").and_then(Value::as_str) != Some("command") {
        return false;
    }
    // 0.9.0 to 0.11.0: `quote_claude_argv([nah, "_claude-hook"])`
    if let Some(executable) = command.strip_suffix(r#" "_claude-hook""#) {
        return unquote_claude_word(executable).is_some_and(|path| {
            path.contains('/')
                && matches!(
                    path.rsplit('/')
                        .next()
                        .map(str::to_ascii_lowercase)
                        .as_deref(),
                    Some("nah" | "nah.exe")
                )
        });
    }
    scripts.iter().any(|script| {
        legacy_interpreter(command, script)
            .is_some_and(|interpreter| is_absolute_word(&interpreter) && is_python(&interpreter))
    })
}

/// The interpreter a 0.2.0 to 0.7.1 `_hook_command` wrote before `script`,
/// decoded from whichever of its serializations `command` is.
fn legacy_interpreter(command: &str, script: &str) -> Option<String> {
    // 0.5.3 to 0.7.1: each word double-quoted, unescaped. Callers try both the
    // native script spelling, which 0.5.3 to 0.5.5's `as_posix()` kept on POSIX
    // backslashes included, and the forward-slash spelling 0.6.0 wrote.
    if let Some(interpreter) = command
        .strip_suffix(&format!(r#" "{script}""#))
        .and_then(|word| word.strip_prefix('"'))
        .and_then(|word| word.strip_suffix('"'))
        .filter(|interpreter| !interpreter.contains('"'))
    {
        return Some(interpreter.to_owned());
    }
    // 0.5.1 and 0.5.2: `shlex.quote` on each word
    if let Some(interpreter) = command
        .strip_suffix(&format!(" {}", shlex_quote(script)))
        .and_then(shlex_unquote)
    {
        return Some(interpreter);
    }
    // 0.2.0 to 0.5.0: both words unquoted. An interpreter path with spaces is
    // indistinguishable from another program given arguments, so only a single
    // word without shell syntax counts.
    command
        .strip_suffix(&format!(" {script}"))
        .filter(|interpreter| {
            !interpreter.contains(|c: char| c.is_whitespace() || ";&|<>$`'\"".contains(c))
        })
        .map(str::to_owned)
}

fn is_absolute_word(word: &str) -> bool {
    word.starts_with(['/', '\\']) || word.as_bytes().get(1) == Some(&b':')
}

/// Whether `path` names a Python interpreter, as `sys.executable` does.
fn is_python(path: &str) -> bool {
    let name = path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    nah_effinterp::interpreter_mode(name, nah_effinterp::ProgramCapability::LegacyHookLauncher)
        .is_some()
}

/// Python's `shlex.quote`: unchanged when every character is safe for a POSIX
/// shell, otherwise single-quoted with each `'` written as `'"'"'`.
fn shlex_quote(word: &str) -> String {
    if word.is_empty() {
        return "''".into();
    }
    if word
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c))
    {
        return word.to_owned();
    }
    format!("'{}'", word.replace('\'', r#"'"'"'"#))
}

/// The word `shlex_quote` turned into `quoted`, if it produced exactly that.
fn shlex_unquote(quoted: &str) -> Option<String> {
    let word = match quoted
        .strip_prefix('\'')
        .and_then(|quoted| quoted.strip_suffix('\''))
    {
        Some(inner) => inner.replace(r#"'"'"'"#, "'"),
        None => quoted.to_owned(),
    };
    (shlex_quote(&word) == quoted).then_some(word)
}

/// The argument 0.x `quote_claude_argv` turned into `quoted`: double-quoted,
/// with backslashes made forward slashes and `"` escaped as `\"`.
fn unquote_claude_word(quoted: &str) -> Option<String> {
    let inner = quoted.strip_prefix('"')?.strip_suffix('"')?;
    let word = inner.replace(r#"\""#, "\"");
    (!word.contains('\\') && word.replace('"', r#"\""#) == inner).then_some(word)
}

fn is_fail_closed_claude_handler(handler: &Value) -> bool {
    handler
        .get("args")
        .and_then(Value::as_array)
        .is_some_and(|args| {
            args.iter()
                .map(Value::as_str)
                .collect::<Option<Vec<_>>>()
                .as_deref()
                == Some(&["hook", "claude", "run", "--fail-closed"][..])
        })
}
