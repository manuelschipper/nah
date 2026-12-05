//! Installs and removes nah's Grok Build hook file, `~/.grok/hooks/nah.json`,
//! which nah owns whole: its `PreToolUse` handler decides, and its
//! `PostToolUse`, `PostToolUseFailure` and `PermissionDenied` handlers
//! settle session memory.

use std::path::{Path, PathBuf};

use nah_proto::ctx::AbsolutePath;
use serde_json::{Value, json};

use crate::{live_state, runtime::FailurePolicy};

use super::hook_config;
use super::hook_paths::{
    HookFileWriteErrorCodes, HookJsonReadErrorCodes, HookLockErrorCodes, acquire_hook_lock,
    read_hook_json_object, reject_hook_path_symlink, write_hook_json_atomically,
};
use super::{RuntimeHookInspection, RuntimeHookStatus, RuntimeMutation};

/// The post-call events whose handler settles session memory.
const POST_EVENTS: [&str; 3] = ["PostToolUse", "PostToolUseFailure", "PermissionDenied"];

pub(crate) fn mutate_grok_hook(
    install: bool,
    policy: FailurePolicy,
) -> Result<RuntimeMutation, String> {
    let platform = live_state::host_platform();
    let (path, replaced_programs) = live_state::session_home(platform).and_then(|home| {
        let paths = GrokHookPaths::new(&home)?;
        if install {
            let executable = std::env::current_exe()
                .map_err(|_| "nah-executable-path-unavailable".to_owned())?;
            install_grok_hook(&paths, &executable, policy)
        } else {
            uninstall_grok_hook(&paths).map(|path| (path, Vec::new()))
        }
    })?;
    let mut mutation = RuntimeMutation::new(
        install,
        "Grok Build hook",
        path,
        Some("Restart Grok or reload hooks in /hooks, and trust the folder when Grok asks."),
    );
    mutation.replaced_programs = replaced_programs;
    Ok(mutation)
}

pub(crate) fn grok_hook_status(home: &AbsolutePath) -> Result<RuntimeHookInspection, String> {
    let paths = GrokHookPaths::new(home)?;
    reject_grok_hook_symlinks(&paths)?;
    let Some(configured) = load_grok_hook(&paths.hook)? else {
        return Ok(RuntimeHookStatus::NotConfigured.into());
    };
    let executable =
        std::env::current_exe().map_err(|_| "nah-executable-path-unavailable".to_owned())?;
    if configured == desired_grok_hook(&executable, FailurePolicy::Delegate)? {
        Ok(RuntimeHookStatus::WiringCurrent.into())
    } else if configured == desired_grok_hook(&executable, FailurePolicy::Block)? {
        Ok(RuntimeHookStatus::WiringCurrentFailClosed.into())
    } else if is_owned_grok_hook(&configured) {
        Ok(RuntimeHookInspection::new(
            RuntimeHookStatus::stale(stale_grok_hook_policy(&configured)),
            previous_grok_programs(&configured, &executable),
        ))
    } else {
        Err("grok-hook-file-conflict".into())
    }
}

/// nah's hook file, and the files where Grok can switch it off: its config
/// (the `[compat]` and hook settings) and its list of disabled hooks.
pub(crate) fn grok_self_protection_paths(home: &AbsolutePath) -> Result<Vec<PathBuf>, String> {
    let paths = GrokHookPaths::new(home)?;
    Ok(vec![
        paths.hook,
        paths.grok.join("config.toml"),
        paths.grok.join("disabled-hooks"),
    ])
}

fn install_grok_hook(
    paths: &GrokHookPaths,
    executable: &Path,
    policy: FailurePolicy,
) -> Result<(PathBuf, Vec<String>), String> {
    let lock = acquire_hook_lock(&paths.lock, &GROK_HOOK_LOCK_ERRORS)?;
    reject_grok_hook_symlinks(paths)?;
    let desired = desired_grok_hook(executable, policy)?;
    let mut previous_programs = Vec::new();
    match load_grok_hook(&paths.hook)? {
        Some(configured) if configured == desired => {}
        Some(configured) if !is_owned_grok_hook(&configured) => {
            return Err("grok-hook-file-conflict".into());
        }
        configured => {
            if let Some(configured) = configured {
                previous_programs = previous_grok_programs(&configured, executable);
            }
            write_hook_json_atomically(&paths.hook, &desired, &GROK_HOOK_WRITE_ERRORS)?;
        }
    }
    drop(lock);
    Ok((paths.hook.clone(), previous_programs))
}

fn uninstall_grok_hook(paths: &GrokHookPaths) -> Result<PathBuf, String> {
    let lock = acquire_hook_lock(&paths.lock, &GROK_HOOK_LOCK_ERRORS)?;
    reject_grok_hook_symlinks(paths)?;
    match load_grok_hook(&paths.hook)? {
        Some(configured) if is_owned_grok_hook(&configured) => {
            std::fs::remove_file(&paths.hook).map_err(|_| "grok-hook-remove-failed")?;
        }
        Some(_) => return Err("grok-hook-file-conflict".into()),
        None => {}
    }
    drop(lock);
    Ok(paths.hook.clone())
}

struct GrokHookPaths {
    grok: PathBuf,
    hook: PathBuf,
    lock: PathBuf,
}

impl GrokHookPaths {
    /// Grok's home is `GROK_HOME`, or `~/.grok`. nah keeps to `~/.grok`, so a
    /// `GROK_HOME` that names another directory is refused.
    fn new(home: &AbsolutePath) -> Result<Self, String> {
        let home = PathBuf::from(home.as_str());
        let grok = home.join(".grok");
        if let Some(configured) = std::env::var_os("GROK_HOME").filter(|value| !value.is_empty())
            && Path::new(&configured).components().ne(grok.components())
        {
            return Err("custom-GROK_HOME-unsupported".into());
        }
        Ok(Self {
            hook: grok.join("hooks").join("nah.json"),
            lock: home.join(".nah/grok-hook.lock"),
            grok,
        })
    }
}

const GROK_HOOK_LOCK_ERRORS: HookLockErrorCodes = HookLockErrorCodes {
    invalid_path: "invalid-grok-hook-lock-path",
    failed: "grok-hook-lock-failed",
    permissions: "grok-hook-permissions-failed",
};

const GROK_HOOK_READ_ERRORS: HookJsonReadErrorCodes = HookJsonReadErrorCodes {
    read_failed: "grok-hook-read-failed",
    invalid: "invalid-grok-hook",
};

const GROK_HOOK_WRITE_ERRORS: HookFileWriteErrorCodes = HookFileWriteErrorCodes {
    invalid_path: "invalid-grok-hook-path",
    write_failed: "grok-hook-write-failed",
    permissions: "grok-hook-permissions-failed",
    sync_failed: "grok-hook-sync-failed",
};

fn reject_grok_hook_symlinks(paths: &GrokHookPaths) -> Result<(), String> {
    for path in [&paths.grok, &paths.grok.join("hooks"), &paths.hook] {
        reject_hook_path_symlink(path, "grok-hook-symlink-unsupported")?;
    }
    Ok(())
}

/// The hook file, or `None` where there is none.
fn load_grok_hook(path: &Path) -> Result<Option<Value>, String> {
    if !path.exists() {
        return Ok(None);
    }
    read_hook_json_object(path, &GROK_HOOK_READ_ERRORS).map(Some)
}

/// The hook file `policy` installs. Each handler runs nah as one program
/// with `args`, so no shell reads it on any platform. Grok's default
/// `PreToolUse` timeout is 5 seconds; `failClosed` makes Grok deny a call
/// whose hook crashes, times out or answers what it cannot read. A matcher
/// is left out, so every tool is matched.
fn desired_grok_hook(executable: &Path, policy: FailurePolicy) -> Result<Value, String> {
    let command = executable
        .to_str()
        .ok_or_else(|| "invalid-nah-executable-path".to_owned())?;
    let mut decide = json!({
        "type": "command",
        "command": command,
        "args": ["hook", "grok", "run"],
        "timeout": 5
    });
    if policy == FailurePolicy::Block {
        decide["args"] = json!(["hook", "grok", "run", "--fail-closed"]);
        decide["failClosed"] = json!(true);
    }
    let mut hooks = json!({"PreToolUse": [{"hooks": [decide]}]});
    for event in POST_EVENTS {
        hooks[event] = json!([{"hooks": [{
            "type": "command",
            "command": command,
            "args": ["hook", "grok", "run"],
            "timeout": 10
        }]}]);
    }
    Ok(json!({"hooks": hooks}))
}

/// The failure policy a stale file still selects: the one nah's deciding
/// handlers ask for with `--fail-closed`, whatever Grok's `failClosed`
/// says, so a flagless reinstall keeps it.
fn stale_grok_hook_policy(config: &Value) -> FailurePolicy {
    let mut deciding = hook_config::event_handlers(&config["hooks"]["PreToolUse"]).peekable();
    let fail_closed = deciding.peek().is_some()
        && deciding.all(|handler| {
            handler["args"]
                .as_array()
                .is_some_and(|args| args.contains(&json!("--fail-closed")))
        });
    if fail_closed {
        FailurePolicy::Block
    } else {
        FailurePolicy::Delegate
    }
}

fn previous_grok_programs(config: &Value, executable: &Path) -> Vec<String> {
    hook_config::previous_grouped_hook_programs(
        &config["hooks"],
        &[
            "PreToolUse",
            "PostToolUse",
            "PostToolUseFailure",
            "PermissionDenied",
        ],
        |handler| handler["command"].as_str().map(str::to_owned),
        executable,
    )
}

/// Whether the file holds nothing but what an install of nah writes, so it
/// is nah's to replace or remove: a `hooks` object of nah's events, each a
/// list of groups whose handlers all run a nah program's `hook grok run`,
/// with no key nah does not write. Anything else, including an entry whose
/// shape Grok or nah would not read, is someone's work and makes the file
/// a conflict.
fn is_owned_grok_hook(config: &Value) -> bool {
    let only_keys = |value: &Value, keys: &[&str]| {
        value
            .as_object()
            .is_some_and(|object| object.keys().all(|key| keys.contains(&key.as_str())))
    };
    let owned_handler = |handler: &Value| {
        let program = handler["command"].as_str().unwrap_or_default();
        only_keys(
            handler,
            &["type", "command", "args", "timeout", "failClosed"],
        ) && handler["type"] == "command"
            && hook_config::is_nah_hook_program(program)
            && Path::new(program).is_absolute()
            && handler["args"].as_array().is_some_and(|args| {
                args.starts_with(&[json!("hook"), json!("grok"), json!("run")])
                    && args.iter().all(Value::is_string)
            })
    };
    let owned_group = |group: &Value| {
        only_keys(group, &["hooks"])
            && group["hooks"]
                .as_array()
                .is_some_and(|handlers| !handlers.is_empty() && handlers.iter().all(owned_handler))
    };
    let Some(events) = config["hooks"].as_object() else {
        return false;
    };
    only_keys(config, &["hooks"])
        && !events.is_empty()
        && events.iter().all(|(event, groups)| {
            (event == "PreToolUse" || POST_EVENTS.contains(&event.as_str()))
                && groups
                    .as_array()
                    .is_some_and(|groups| !groups.is_empty() && groups.iter().all(owned_group))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ownership_needs_every_handler_to_run_nah_for_grok() {
        let executable = Path::new(if cfg!(windows) {
            "C:\\tools\\nah.exe"
        } else {
            "/usr/local/bin/nah"
        });
        for policy in [FailurePolicy::Delegate, FailurePolicy::Block] {
            assert!(is_owned_grok_hook(
                &desired_grok_hook(executable, policy).unwrap()
            ));
        }
        let mut other = desired_grok_hook(executable, FailurePolicy::Delegate).unwrap();
        other["hooks"]["Stop"] = json!([{"hooks": [{"type":"command","command":"/bin/notify"}]}]);
        assert!(!is_owned_grok_hook(&other));
        let mut relative = desired_grok_hook(Path::new("nah"), FailurePolicy::Delegate).unwrap();
        assert!(!is_owned_grok_hook(&relative));
        relative["hooks"] = json!({});
        assert!(!is_owned_grok_hook(&relative));
        // A user's entry that misses a level of nesting is still theirs.
        let mut unnested = desired_grok_hook(executable, FailurePolicy::Delegate).unwrap();
        unnested["hooks"]["SessionStart"] = json!([{"type":"command","command":"/bin/notify"}]);
        assert!(!is_owned_grok_hook(&unnested));
        let mut extra = desired_grok_hook(executable, FailurePolicy::Delegate).unwrap();
        extra["hooks"]["PreToolUse"][0]["matcher"] = json!("write");
        assert!(!is_owned_grok_hook(&extra));
    }
}
