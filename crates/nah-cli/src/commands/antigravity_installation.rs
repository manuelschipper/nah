//! Installs and removes nah's shared Antigravity hook: its PreToolUse
//! handler decides and its PostToolUse handler settles session memory.

use std::path::{Path, PathBuf};

use nah_proto::ctx::AbsolutePath;
use serde_json::{Value, json};

use crate::{live_state, runtime::FailurePolicy};

use super::hook_config;
use super::hook_paths::{
    HookFileWriteErrorCodes, HookJsonReadErrorCodes, HookLockErrorCodes,
    acquire_hook_lock_in_unlinked_directory, read_hook_json_object, reject_hook_path_symlink,
    write_hook_json_atomically,
};
use super::shell_word::quote_posix_shell_word;
use super::{RuntimeHookInspection, RuntimeHookStatus, RuntimeMutation};

const HOOK_NAME: &str = "nah";
/// The tools nah's hook decides. `read_file`, `write_file` and `edit_file`
/// are agy's current file tools. Every agy from 1.5.4 through 1.5.25, the
/// newest checked, still ships the legacy file tools (`view_file` to
/// `multi_replace_file_content`), and keeps `list_dir`, `find_by_name` and
/// `grep_search` for custom agents that list them, so their names stay.
const HOOK_MATCHER: &str = "run_command|read_file|write_file|edit_file|view_file|write_to_file|replace_file_content|multi_replace_file_content|list_dir|find_by_name|grep_search";

pub(crate) fn mutate_antigravity_hook(
    install: bool,
    policy: FailurePolicy,
) -> Result<RuntimeMutation, String> {
    let platform = live_state::host_platform();
    let (path, replaced_programs) = live_state::session_home(platform).and_then(|home| {
        if install {
            let executable = std::env::current_exe()
                .map_err(|_| "nah-executable-path-unavailable".to_owned())?;
            install_antigravity_hook(&home, &executable, policy)
        } else {
            uninstall_antigravity_hook(&home).map(|path| (path, Vec::new()))
        }
    })?;
    let mut mutation = RuntimeMutation::new(
        install,
        "Antigravity hook",
        path,
        Some("Restart Antigravity, then review the hook in /hooks."),
    );
    mutation.replaced_programs = replaced_programs;
    Ok(mutation)
}

pub(crate) fn antigravity_hook_status(
    home: &AbsolutePath,
) -> Result<RuntimeHookInspection, String> {
    let paths = AntigravityHookPaths::new(home);
    reject_hook_symlinks(&paths)?;
    let config = load_antigravity_hooks(&paths.hooks)?;
    let Some(configured) = config.get(HOOK_NAME) else {
        return Ok(RuntimeHookStatus::NotConfigured.into());
    };
    let executable =
        std::env::current_exe().map_err(|_| "nah-executable-path-unavailable".to_owned())?;
    if configured == &desired_antigravity_hook(&executable, FailurePolicy::Delegate)? {
        Ok(RuntimeHookStatus::WiringCurrent.into())
    } else if configured == &desired_antigravity_hook(&executable, FailurePolicy::Block)? {
        Ok(RuntimeHookStatus::WiringCurrentFailClosed.into())
    } else if is_owned_antigravity_hook(configured) {
        Ok(RuntimeHookInspection::new(
            RuntimeHookStatus::stale(if is_fail_closed(configured) {
                FailurePolicy::Block
            } else {
                FailurePolicy::Delegate
            }),
            previous_antigravity_programs(configured, &executable),
        ))
    } else {
        Err("antigravity-hook-name-conflict".into())
    }
}

pub(crate) fn antigravity_self_protection_paths(
    home: &AbsolutePath,
) -> Result<Vec<PathBuf>, String> {
    Ok(vec![AntigravityHookPaths::new(home).hooks])
}

fn install_antigravity_hook(
    home: &AbsolutePath,
    executable: &Path,
    policy: FailurePolicy,
) -> Result<(PathBuf, Vec<String>), String> {
    let paths = AntigravityHookPaths::new(home);
    let lock = acquire_hook_lock_in_unlinked_directory(&paths.lock, &ANTIGRAVITY_HOOK_LOCK_ERRORS)?;
    reject_hook_symlinks(&paths)?;
    let mut config = load_antigravity_hooks(&paths.hooks)?;
    let desired = desired_antigravity_hook(executable, policy)?;
    let root = config
        .as_object_mut()
        .ok_or_else(|| "invalid-antigravity-hooks".to_owned())?;
    let mut previous_programs = Vec::new();
    match root.get(HOOK_NAME) {
        Some(configured) if configured == &desired => {}
        Some(configured) if !is_owned_antigravity_hook(configured) => {
            return Err("antigravity-hook-name-conflict".into());
        }
        configured => {
            if let Some(configured) = configured {
                previous_programs = previous_antigravity_programs(configured, executable);
            }
            root.insert(HOOK_NAME.into(), desired);
            save_antigravity_hooks(&paths.hooks, &config)?;
        }
    }
    drop(lock);
    Ok((paths.hooks, previous_programs))
}

fn uninstall_antigravity_hook(home: &AbsolutePath) -> Result<PathBuf, String> {
    let paths = AntigravityHookPaths::new(home);
    let lock = acquire_hook_lock_in_unlinked_directory(&paths.lock, &ANTIGRAVITY_HOOK_LOCK_ERRORS)?;
    reject_hook_symlinks(&paths)?;
    if paths.hooks.exists() {
        let mut config = load_antigravity_hooks(&paths.hooks)?;
        let root = config
            .as_object_mut()
            .ok_or_else(|| "invalid-antigravity-hooks".to_owned())?;
        match root.get(HOOK_NAME) {
            Some(configured) if is_owned_antigravity_hook(configured) => {
                root.remove(HOOK_NAME);
                save_antigravity_hooks(&paths.hooks, &config)?;
            }
            Some(_) => return Err("antigravity-hook-name-conflict".into()),
            None => {}
        }
    }
    drop(lock);
    Ok(paths.hooks)
}

struct AntigravityHookPaths {
    hooks: PathBuf,
    lock: PathBuf,
    hook_directories: Vec<PathBuf>,
}

impl AntigravityHookPaths {
    fn new(home: &AbsolutePath) -> Self {
        let home = PathBuf::from(home.as_str());
        let gemini = home.join(".gemini");
        let config = gemini.join("config");
        Self {
            hooks: config.join("hooks.json"),
            lock: home.join(".nah/antigravity-hook.lock"),
            hook_directories: vec![gemini, config],
        }
    }
}

const ANTIGRAVITY_HOOK_LOCK_ERRORS: HookLockErrorCodes = HookLockErrorCodes {
    invalid_path: "invalid-antigravity-hook-lock-path",
    failed: "antigravity-hook-lock-failed",
    permissions: "antigravity-hook-permissions-failed",
};

fn reject_hook_symlinks(paths: &AntigravityHookPaths) -> Result<(), String> {
    for directory in &paths.hook_directories {
        reject_hook_path_symlink(directory, "antigravity-hooks-symlink-unsupported")?;
    }
    reject_hook_path_symlink(&paths.hooks, "antigravity-hooks-symlink-unsupported")
}

const ANTIGRAVITY_HOOKS_READ_ERRORS: HookJsonReadErrorCodes = HookJsonReadErrorCodes {
    read_failed: "antigravity-hooks-read-failed",
    invalid: "invalid-antigravity-hooks",
};

fn load_antigravity_hooks(path: &Path) -> Result<Value, String> {
    reject_hook_path_symlink(path, "antigravity-hooks-symlink-unsupported")?;
    read_hook_json_object(path, &ANTIGRAVITY_HOOKS_READ_ERRORS)
}

/// Antigravity has no setting for what a failed hook does. The post-call
/// hook runs with `--settle`, since only Antigravity 1.5.4 and later name
/// the event in its input.
fn desired_antigravity_hook(executable: &Path, policy: FailurePolicy) -> Result<Value, String> {
    Ok(json!({
        "enabled": true,
        "PreToolUse": [{
            "matcher": HOOK_MATCHER,
            "hooks": [{
                "type": "command",
                "command": antigravity_command(executable, policy.command_suffix())?,
                "timeout": 5
            }]
        }],
        "PostToolUse": [{
            "matcher": HOOK_MATCHER,
            "hooks": [{
                "type": "command",
                "command": antigravity_command(executable, " --settle")?,
                "timeout": 10
            }]
        }]
    }))
}

/// The shell command Antigravity runs for a Nah hook: `nah hook antigravity
/// run` and `suffix`.
fn antigravity_command(executable: &Path, suffix: &str) -> Result<String, String> {
    let executable = executable
        .to_str()
        .ok_or_else(|| "invalid-nah-executable-path".to_owned())?;
    Ok(if cfg!(windows) {
        format!("\"{executable}\" hook antigravity run{suffix}")
    } else {
        format!(
            "{} hook antigravity run{suffix}",
            quote_posix_shell_word(executable)
        )
    })
}

fn previous_antigravity_programs(definition: &Value, executable: &Path) -> Vec<String> {
    hook_config::previous_grouped_hook_programs(
        definition,
        &["PreToolUse", "PostToolUse"],
        |handler| antigravity_hook_program(handler["command"].as_str()?),
        executable,
    )
}

// The named entry is replaced whole, so a foreign handler anywhere in it
// makes it a conflict rather than a Nah-owned definition.
fn is_owned_antigravity_hook(definition: &Value) -> bool {
    let Some(events) = definition.as_object() else {
        return false;
    };
    let owned_group = |group: &Value| {
        group["hooks"].as_array().is_some_and(|handlers| {
            !handlers.is_empty()
                && handlers.iter().all(|handler| {
                    handler["type"] == "command"
                        && handler["command"]
                            .as_str()
                            .is_some_and(is_owned_antigravity_command)
                })
        })
    };
    events.contains_key("PreToolUse")
        && events.iter().all(|(event, groups)| match event.as_str() {
            "enabled" => groups.is_boolean(),
            "PreToolUse" | "PostToolUse" => groups
                .as_array()
                .is_some_and(|groups| !groups.is_empty() && groups.iter().all(owned_group)),
            _ => false,
        })
}

fn is_fail_closed(definition: &Value) -> bool {
    let mut commands = definition["PreToolUse"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|group| group["hooks"].as_array().into_iter().flatten())
        .filter_map(|handler| handler["command"].as_str())
        .filter(|command| is_owned_antigravity_command(command));
    commands
        .next()
        .is_some_and(|command| command.ends_with(" hook antigravity run --fail-closed"))
        && commands.all(|command| command.ends_with(" hook antigravity run --fail-closed"))
}

fn is_owned_antigravity_command(command: &str) -> bool {
    antigravity_hook_program(command).is_some()
}

fn antigravity_hook_program(command: &str) -> Option<String> {
    let command = command
        .strip_suffix(" --fail-closed")
        .or_else(|| command.strip_suffix(" --settle"))
        .unwrap_or(command);
    let word = command.strip_suffix(" hook antigravity run")?;
    hook_config::quoted_nah_hook_program(word)
}

const ANTIGRAVITY_HOOKS_WRITE_ERRORS: HookFileWriteErrorCodes = HookFileWriteErrorCodes {
    invalid_path: "invalid-antigravity-hooks-path",
    write_failed: "antigravity-hooks-write-failed",
    permissions: "antigravity-hook-permissions-failed",
    sync_failed: "antigravity-hook-sync-failed",
};

fn save_antigravity_hooks(path: &Path, config: &Value) -> Result<(), String> {
    reject_hook_path_symlink(path, "antigravity-hooks-symlink-unsupported")?;
    write_hook_json_atomically(path, config, &ANTIGRAVITY_HOOKS_WRITE_ERRORS)
}
