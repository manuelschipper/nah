//! Inspects and removes the Cursor hooks of nah 2.0 betas from `~/.cursor/hooks.json`:
//! the `preToolUse` entry that decided and the `postToolUse` and
//! `postToolUseFailure` entries that settled session memory.

use std::path::PathBuf;

use nah_proto::ctx::AbsolutePath;
use serde_json::Value;

use crate::live_state;

use super::super::RuntimeMutation;
use super::super::hook_config;
use super::super::hook_paths::{
    HookFileWriteErrorCodes, HookJsonReadErrorCodes, HookLockErrorCodes, acquire_hook_lock,
    read_hook_json_object, reject_hook_path_symlink, write_hook_json_atomically,
};

const EVENTS: [&str; 3] = ["preToolUse", "postToolUse", "postToolUseFailure"];

pub(super) fn uninstall() -> Result<RuntimeMutation, String> {
    let platform = live_state::host_platform();
    let path = live_state::session_home(platform).and_then(|home| uninstall_cursor_hook(&home))?;
    Ok(RuntimeMutation::new(false, "Cursor hook", path, None))
}

/// Whether Nah's own old wiring is present, without changing configuration.
pub(super) fn cursor_hook_status(home: &AbsolutePath) -> Result<bool, String> {
    Ok(cursor_hooks_after_removal(&CursorHookPaths::new(home))?.is_some())
}

fn uninstall_cursor_hook(home: &AbsolutePath) -> Result<PathBuf, String> {
    let paths = CursorHookPaths::new(home);
    let lock = acquire_hook_lock(&paths.lock, &CURSOR_HOOK_LOCK_ERRORS)?;
    if let Some(config) = cursor_hooks_after_removal(&paths)? {
        write_hook_json_atomically(&paths.hooks, &config, &CURSOR_HOOKS_WRITE_ERRORS)?;
    }
    drop(lock);
    Ok(paths.hooks)
}

/// The configuration with Nah's wiring removed, if removal would change it.
fn cursor_hooks_after_removal(paths: &CursorHookPaths) -> Result<Option<Value>, String> {
    for path in [&paths.cursor, &paths.hooks] {
        reject_hook_path_symlink(path, "cursor-hooks-symlink-unsupported")?;
    }
    if paths.hooks.exists() {
        let mut config = read_hook_json_object(&paths.hooks, &CURSOR_HOOKS_READ_ERRORS)?;
        if remove_cursor_hooks(&mut config)? {
            return Ok(Some(config));
        }
    }
    Ok(None)
}

struct CursorHookPaths {
    cursor: PathBuf,
    hooks: PathBuf,
    lock: PathBuf,
}

impl CursorHookPaths {
    fn new(home: &AbsolutePath) -> Self {
        let home = PathBuf::from(home.as_str());
        let cursor = home.join(".cursor");
        Self {
            hooks: cursor.join("hooks.json"),
            lock: home.join(".nah/cursor-hook.lock"),
            cursor,
        }
    }
}

const CURSOR_HOOK_LOCK_ERRORS: HookLockErrorCodes = HookLockErrorCodes {
    invalid_path: "invalid-cursor-hook-lock-path",
    failed: "cursor-hook-lock-failed",
    permissions: "cursor-hook-permissions-failed",
};

const CURSOR_HOOKS_READ_ERRORS: HookJsonReadErrorCodes = HookJsonReadErrorCodes {
    read_failed: "cursor-hooks-read-failed",
    invalid: "invalid-cursor-hooks",
};

const CURSOR_HOOKS_WRITE_ERRORS: HookFileWriteErrorCodes = HookFileWriteErrorCodes {
    invalid_path: "invalid-cursor-hooks-path",
    write_failed: "cursor-hooks-write-failed",
    permissions: "cursor-hook-permissions-failed",
    sync_failed: "cursor-hook-sync-failed",
};

/// Removes nah's entries from every event it installed one under, and
/// reports whether there were any. An event or the `hooks` object left
/// empty goes too.
fn remove_cursor_hooks(config: &mut Value) -> Result<bool, String> {
    let root = config
        .as_object_mut()
        .ok_or_else(|| "invalid-cursor-hooks".to_owned())?;
    let Some(hooks_value) = root.get_mut("hooks") else {
        return Ok(false);
    };
    let hooks = hooks_value
        .as_object_mut()
        .ok_or_else(|| "invalid-cursor-hooks".to_owned())?;
    let mut changed = false;
    for event in EVENTS {
        let Some(entries) = hooks.get_mut(event) else {
            continue;
        };
        let entries = entries
            .as_array_mut()
            .ok_or_else(|| "invalid-cursor-hooks".to_owned())?;
        let before = entries.len();
        entries.retain(|hook| !is_nah_hook(hook));
        if entries.len() != before {
            changed = true;
            if entries.is_empty() {
                hooks.remove(event);
            }
        }
    }
    if changed && hooks.is_empty() {
        root.remove("hooks");
    }
    Ok(changed)
}

fn is_nah_hook(hook: &Value) -> bool {
    let Some(command) = hook.get("command").and_then(Value::as_str) else {
        return false;
    };
    let command = command.strip_suffix(" --fail-closed").unwrap_or(command);
    let Some(executable) = command.strip_suffix(" hook cursor run") else {
        return false;
    };
    let executable = executable.to_ascii_lowercase();
    hook_config::is_one_quoted_word(&executable)
        && ((executable.starts_with('\'') && executable.ends_with("/nah'"))
            || (executable.starts_with('"')
                && (executable.ends_with("\\nah.exe\"") || executable.ends_with("/nah.exe\""))))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn removes_only_nah_entries() {
        let mut config = json!({
            "version": 1,
            "hooks": {
                "preToolUse": [
                    {"command": "'/usr/bin/nah' hook cursor run --fail-closed", "failClosed": true},
                    {"command": "./mine.sh"}
                ],
                "postToolUse": [{"command": "'/usr/bin/nah' hook cursor run"}],
                "postToolUseFailure": [{"command": "\"C:\\tools\\nah.exe\" hook cursor run"}]
            }
        });
        assert!(remove_cursor_hooks(&mut config).unwrap());
        assert_eq!(
            config,
            json!({"version": 1, "hooks": {"preToolUse": [{"command": "./mine.sh"}]}})
        );
        assert!(!remove_cursor_hooks(&mut config).unwrap());
    }
}
