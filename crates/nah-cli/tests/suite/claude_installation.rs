#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use crate::support;

use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use support::repo;

fn nah(home: &std::path::Path, args: &[&str]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_nah"));
    command
        .args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("XDG_CONFIG_HOME")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if args.contains(&"uninstall") || args.contains(&"--fail-open") {
        crate::support::operator_output(&mut command)
    } else {
        command.output().unwrap()
    }
}

fn settings(home: &std::path::Path) -> Value {
    serde_json::from_slice(&std::fs::read(home.join(".claude/settings.json")).unwrap()).unwrap()
}

fn is_nah_handler(handler: &Value) -> bool {
    let command = handler["command"]
        .as_str()
        .and_then(|command| std::path::Path::new(command).file_name())
        .and_then(|name| name.to_str());
    handler["type"] == "command"
        && matches!(command, Some("nah" | "nah.exe"))
        && (matches!(
            handler["args"].as_array().map(|args| args.as_slice()),
            Some([hook, claude, run])
                if hook == "hook" && claude == "claude" && run == "run"
        ) || matches!(
            handler["args"].as_array().map(|args| args.as_slice()),
            Some([hook, claude, run, strict])
                if hook == "hook"
                    && claude == "claude"
                    && run == "run"
                    && (strict == "--strict" || strict == "--settle")
        ))
}

fn nah_handlers(settings: &Value) -> Vec<&Value> {
    settings["hooks"]["PreToolUse"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|group| group["hooks"].as_array().into_iter().flatten())
        .filter(|handler| is_nah_handler(handler))
        .collect()
}

fn run_installed_hook(
    home: &std::path::Path,
    project: &std::path::Path,
    handler: &Value,
    tool: &str,
    tool_input: Value,
) -> std::process::Output {
    let mut child = crate::support::isolated_command(handler["command"].as_str().unwrap())
        .args(
            handler["args"]
                .as_array()
                .unwrap()
                .iter()
                .map(|arg| arg.as_str().unwrap()),
        )
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("XDG_CONFIG_HOME")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let payload = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": tool_input,
        "cwd": project,
    });
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

/// A versioned or backed-up 1.x installation must not keep enforcing
/// alongside 2.0. Its handler has the 1.x argument and timeout layout.
#[test]
fn upgrade_replaces_claude_hooks_at_older_program_paths() {
    for old_name in [
        if cfg!(windows) {
            "nah-1.8.0-before-2.0-dev.exe"
        } else {
            "nah-1.8.0-before-2.0-dev"
        },
        "nah.old",
        "nah.bak",
        "nah-backup",
        "nah~",
        "nah.exe.old",
        "nah.old.exe",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let home = support::test_temp_path(temp.path());
        let path = home.join(".claude/settings.json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let old_program = home.join(old_name);
        let foreign = json!({
            "type":"command",
            "command":home.join("nah-helper"),
            "args":["hook","claude","run"],
            "timeout":5
        });
        let old = json!({
            "type":"command",
            "command":old_program,
            "args":["hook","claude","run"],
            "timeout":5
        });
        let original = json!({"hooks":{"PreToolUse":[
            {"matcher":"*", "hooks":[old, foreign.clone()]}
        ]}});
        std::fs::write(&path, original.to_string()).unwrap();

        let status = nah(&home, &["hook", "claude", "status"]);
        let output = String::from_utf8_lossy(&status.stdout);
        assert!(
            status.status.success() && output.contains("reinstall required"),
            "{status:?}"
        );
        assert!(output.contains(old_program.to_str().unwrap()), "{output}");

        let install = nah(&home, &["hook", "claude", "install"]);
        let output = String::from_utf8_lossy(&install.stdout);
        assert!(
            install.status.success() && output.contains("replaced older nah"),
            "{install:?}"
        );
        assert!(output.contains(old_program.to_str().unwrap()), "{output}");
        let configured = settings(&home);
        for event in [
            "PreToolUse",
            "PostToolUse",
            "PostToolBatch",
            "PostToolUseFailure",
        ] {
            let handlers = configured["hooks"][event]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|group| group["hooks"].as_array().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(
                handlers
                    .iter()
                    .filter(|handler| is_nah_handler(handler))
                    .count(),
                1,
                "{event}: {handlers:?}"
            );
            assert!(
                !handlers
                    .iter()
                    .any(|handler| handler["command"] == old["command"]),
                "{event}: {handlers:?}"
            );
            assert_eq!(
                handlers.len(),
                if event == "PreToolUse" { 2 } else { 1 },
                "{event}: {handlers:?}"
            );
        }
        assert_eq!(configured["hooks"]["PreToolUse"][0]["hooks"][0], foreign);
        let status = nah(&home, &["hook", "claude", "status"]);
        assert!(
            String::from_utf8_lossy(&status.stdout).contains("wiring current"),
            "{status:?}"
        );

        // Uninstall must also recognize 1.x wiring without a reinstall first.
        std::fs::write(&path, original.to_string()).unwrap();
        let uninstall = nah(&home, &["hook", "claude", "uninstall"]);
        assert!(uninstall.status.success(), "{uninstall:?}");
        assert_eq!(
            settings(&home),
            json!({"hooks":{"PreToolUse":[{"matcher":"*","hooks":[foreign]}]}})
        );
    }
}

#[test]
fn install_runs_the_real_hook_and_uninstall_preserves_other_settings() {
    let home_temp = tempfile::tempdir().unwrap();
    // macOS temp directories sit under a symlinked /var, and nah
    // resolves paths before matching them
    let home = support::test_temp_path(home_temp.path());
    let home = home.as_path();
    let project = repo(home);
    // The secret file the read below must not disclose.
    std::fs::write(project.join(".env"), "FAKE_KEY=not-a-real-secret\n").unwrap();
    let settings_path = home.join(".claude/settings.json");
    std::fs::create_dir_all(settings_path.parent().unwrap()).unwrap();
    let original = json!({
        "theme": "dark",
        "hooks": {
            "PostToolUse": [{
                "matcher": "Bash",
                "hooks": [{"type": "command", "command": "existing-hook"}]
            }],
            "PreToolUse": [{
                "matcher": "Bash",
                "hooks": []
            }, {
                "matcher": "*",
                "hooks": [{
                    "type": "command",
                    "command": "other-hook",
                    "args": ["hook", "claude", "run"]
                }]
            }]
        }
    });
    std::fs::write(
        &settings_path,
        serde_json::to_vec_pretty(&original).unwrap(),
    )
    .unwrap();

    let installed = nah(home, &["hook", "claude", "install"]);
    assert!(installed.status.success(), "{installed:?}");
    let first_bytes = std::fs::read(&settings_path).unwrap();
    let configured = settings(home);
    assert_eq!(configured["theme"], "dark");
    assert_eq!(
        configured["hooks"]["PostToolUse"][0]["hooks"][0]["command"],
        "existing-hook"
    );
    let handlers = nah_handlers(&configured);
    assert_eq!(handlers.len(), 1);
    assert_eq!(handlers[0]["args"], json!(["hook", "claude", "run"]));
    assert_eq!(handlers[0]["timeout"], 5);
    assert!(std::path::Path::new(handlers[0]["command"].as_str().unwrap()).is_absolute());

    let installed_again = nah(home, &["hook", "claude", "install"]);
    assert!(installed_again.status.success(), "{installed_again:?}");
    assert_eq!(std::fs::read(&settings_path).unwrap(), first_bytes);
    assert_eq!(nah_handlers(&settings(home)).len(), 1);

    let mut without_settlement = settings(home);
    without_settlement["hooks"]
        .as_object_mut()
        .unwrap()
        .remove("PostToolBatch");
    std::fs::write(
        &settings_path,
        serde_json::to_vec_pretty(&without_settlement).unwrap(),
    )
    .unwrap();
    let stale = nah(home, &["hook", "claude", "status"]);
    assert!(String::from_utf8_lossy(&stale.stdout).contains("reinstall required"));
    let reinstalled = nah(home, &["hook", "claude", "install"]);
    assert!(reinstalled.status.success(), "{reinstalled:?}");
    assert_eq!(std::fs::read(&settings_path).unwrap(), first_bytes);

    let mut narrowed = settings(home);
    let nah_group = narrowed["hooks"]["PreToolUse"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|group| {
            group["hooks"]
                .as_array()
                .unwrap()
                .iter()
                .any(is_nah_handler)
        })
        .unwrap();
    nah_group["matcher"] = json!("Read");
    std::fs::write(
        &settings_path,
        serde_json::to_vec_pretty(&narrowed).unwrap(),
    )
    .unwrap();
    let repaired = nah(home, &["hook", "claude", "install"]);
    assert!(repaired.status.success(), "{repaired:?}");
    let repaired_settings = settings(home);
    assert_eq!(nah_handlers(&repaired_settings).len(), 1);
    assert!(
        repaired_settings["hooks"]["PreToolUse"]
            .as_array()
            .unwrap()
            .iter()
            .any(|group| {
                group["matcher"] == "*"
                    && group["hooks"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(is_nah_handler)
            })
    );

    let handler = nah_handlers(&repaired_settings)[0];
    let delegated = run_installed_hook(
        home,
        &project,
        handler,
        "Read",
        json!({"file_path":"src/lib.rs"}),
    );
    assert!(delegated.status.success(), "{delegated:?}");
    assert!(delegated.stdout.is_empty(), "{delegated:?}");
    let blocked = run_installed_hook(home, &project, handler, "Read", json!({"file_path":".env"}));
    assert!(blocked.status.success(), "{blocked:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&blocked.stdout).unwrap()["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );

    let lifecycle = run_installed_hook(
        home,
        &project,
        handler,
        "Bash",
        json!({"command":"nah hook claude uninstall"}),
    );
    let decision: Value = serde_json::from_slice(&lifecycle.stdout).unwrap();
    assert_eq!(decision["hookSpecificOutput"]["permissionDecision"], "deny");
    for (tool, input) in [
        (
            "Write",
            json!({"file_path":settings_path,"content":"{\"hooks\":{}}"}),
        ),
        ("Bash", json!({"command":"claude --safe-mode"})),
    ] {
        let output = run_installed_hook(home, &project, handler, tool, input);
        assert!(output.status.success(), "{tool}: {output:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap()["hookSpecificOutput"]["permissionDecision"],
            "deny",
            "{tool}: {output:?}"
        );
    }

    let mut legacy_settings = settings(home);
    let legacy_handler = legacy_settings["hooks"]["PreToolUse"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .flat_map(|group| group["hooks"].as_array_mut().into_iter().flatten())
        .find(|handler| is_nah_handler(handler))
        .unwrap();
    legacy_handler["args"] = json!(["hook", "claude", "run", "--strict"]);
    std::fs::write(
        &settings_path,
        serde_json::to_vec_pretty(&legacy_settings).unwrap(),
    )
    .unwrap();
    let migrated = nah(home, &["hook", "claude", "install"]);
    assert!(migrated.status.success(), "{migrated:?}");
    let migrated_settings = settings(home);
    let handlers = nah_handlers(&migrated_settings);
    assert_eq!(handlers.len(), 1);
    assert_eq!(handlers[0]["args"], json!(["hook", "claude", "run"]));
    let delegated = run_installed_hook(home, &project, handlers[0], "UnknownTool", json!({}));
    assert!(delegated.status.success(), "{delegated:?}");
    assert!(delegated.stdout.is_empty());

    let rejected = nah(home, &["hook", "claude", "install", "--strict"]);
    assert_eq!(rejected.status.code(), Some(4));
    assert_eq!(settings(home), migrated_settings);

    let uninstalled = nah(home, &["hook", "claude", "uninstall"]);
    assert!(uninstalled.status.success(), "{uninstalled:?}");
    assert_eq!(settings(home), original);
    let uninstalled_again = nah(home, &["hook", "claude", "uninstall"]);
    assert!(uninstalled_again.status.success(), "{uninstalled_again:?}");
    assert_eq!(settings(home), original);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&settings_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

/// Python's `shlex.quote`, which Nah 0.5.1 and 0.5.2 applied to each word.
fn shlex_quote(word: &str) -> String {
    if word
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c))
    {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', r#"'"'"'"#))
    }
}

/// Nah 0.9.0 to 0.11.0's `quote_claude_argv` for one word.
fn quote_claude_word(word: &str) -> String {
    format!(r#""{}""#, word.replace('\\', "/").replace('"', r#"\""#))
}

#[test]
fn install_and_uninstall_remove_nah_0x_hooks_without_touching_other_handlers() {
    let home_temp = tempfile::tempdir().unwrap();
    // macOS temp directories sit under a symlinked /var, and nah
    // resolves paths before matching them
    let temp = support::test_temp_path(home_temp.path());
    // 0.x quoted paths holding spaces and apostrophes, and on POSIX kept a
    // literal backslash in some releases
    let canonical_home = temp.join(if cfg!(unix) {
        "o'neil home\\name"
    } else {
        "o'neil home"
    });
    std::fs::create_dir_all(&canonical_home).unwrap();
    // 0.x spelled the shim through HOME as given, here a symlink to the home
    // nah resolves
    #[cfg(unix)]
    let home = {
        let alias = temp.join("alias");
        std::os::unix::fs::symlink(&canonical_home, &alias).unwrap();
        alias
    };
    #[cfg(not(unix))]
    let home = canonical_home.clone();
    let home = home.as_path();
    let settings_path = home.join(".claude/settings.json");
    std::fs::create_dir_all(settings_path.parent().unwrap()).unwrap();
    let shim = home.join(".claude").join("hooks").join("nah_guard.py");
    let shim = shim.to_str().unwrap();
    let canonical_shim = canonical_home
        .join(".claude")
        .join("hooks")
        .join("nah_guard.py");
    let canonical_shim = canonical_shim.to_str().unwrap();
    let handler = |command: String| json!({"type": "command", "command": command});
    // Each command is what that release's `_hook_command` wrote
    let unquoted = handler(format!("/usr/local/bin/python3.11 {shim}"));
    let shell_quoted = handler(format!(
        "{} {}",
        shlex_quote("/opt/o'brien/bin/python3.12"),
        shlex_quote(shim)
    ));
    // 0.5.3 to 0.5.5 wrote `as_posix()`, which keeps a POSIX backslash; 0.6.0
    // replaced backslashes with `/`
    let native_double_quoted = handler(format!(r#""/usr/bin/python3" "{shim}""#));
    let double_quoted = handler(format!(
        r#""/usr/bin/python3" "{}""#,
        canonical_shim.replace('\\', "/")
    ));
    let hidden = |nah: &str| handler(format!(r#"{} "_claude-hook""#, quote_claude_word(nah)));
    let other = handler("other-tool".into());
    // Other programs reading the shim, and a hand-written entry naming it
    // through `~`, are not what 0.x wrote. An unquoted interpreter path with
    // spaces may have been 0.x's, but reads the same as a program and its
    // arguments, so it stays too.
    let readers = [
        handler(format!("/usr/bin/shasum {shim}")),
        handler(format!("/bin/cat {shim}")),
        handler(format!("/usr/bin/nice /usr/bin/python3 {shim}")),
        handler(format!("/bin/cat -- ./python3 {shim}")),
        handler(format!("/bin/cat archive/python3 {shim}")),
        handler(format!("/usr/bin/nice .venv/bin/python3 {shim}")),
        handler(format!("/usr/bin/env ./venv/bin/python3 {shim}")),
        handler(format!("/opt/py env/bin/python3 {shim}")),
    ];
    let hand_written = handler("python ~/.claude/hooks/nah_guard.py".into());
    let original = json!({
        "hooks": {
            "PreToolUse": [
                {"matcher": "Bash", "hooks": [unquoted]},
                {"matcher": "Read", "hooks": [shell_quoted]},
                {"matcher": "Glob", "hooks": [native_double_quoted, double_quoted]},
                {"matcher": "Write", "hooks": [hidden(r#"/opt/say "hi"/nah"#), other.clone()]},
                {"matcher": "Edit", "hooks": [hand_written.clone()]},
                {"matcher": "Grep", "hooks": readers.clone()}
            ],
            "PostToolUse": [{"matcher": "Bash", "hooks": [hidden("/opt/bin/nah")]}],
            "PostToolUseFailure": [{"matcher": "Bash", "hooks": [hidden("/opt/bin/nah")]}]
        }
    });
    let original_bytes = serde_json::to_vec_pretty(&original).unwrap();
    std::fs::write(&settings_path, &original_bytes).unwrap();
    let kept = json!({
        "hooks": {
            "PreToolUse": [
                {"matcher": "Write", "hooks": [other]},
                {"matcher": "Edit", "hooks": [hand_written]},
                {"matcher": "Grep", "hooks": readers}
            ]
        }
    });

    let stale = nah(home, &["hook", "claude", "status"]);
    assert!(
        String::from_utf8_lossy(&stale.stdout).contains("reinstall required"),
        "{stale:?}"
    );

    let installed = nah(home, &["hook", "claude", "install"]);
    assert!(installed.status.success(), "{installed:?}");
    let mut configured = settings(home);
    assert_eq!(nah_handlers(&configured).len(), 1);
    let current = nah(home, &["hook", "claude", "status"]);
    assert!(
        String::from_utf8_lossy(&current.stdout).contains("wiring current"),
        "{current:?}"
    );
    configured["hooks"]["PreToolUse"]
        .as_array_mut()
        .unwrap()
        .retain(|group| {
            !group["hooks"]
                .as_array()
                .unwrap()
                .iter()
                .any(is_nah_handler)
        });
    // The current post-call handlers replace the 0.x handlers.
    let hooks = configured["hooks"].as_object_mut().unwrap();
    for event in ["PostToolUse", "PostToolUseFailure", "PostToolBatch"] {
        let post = hooks.remove(event).unwrap();
        assert!(
            post.as_array().unwrap().iter().all(|group| group["hooks"]
                .as_array()
                .unwrap()
                .iter()
                .all(is_nah_handler)),
            "{post}"
        );
    }
    assert_eq!(configured, kept);

    std::fs::write(&settings_path, &original_bytes).unwrap();
    let uninstalled = nah(home, &["hook", "claude", "uninstall"]);
    assert!(uninstalled.status.success(), "{uninstalled:?}");
    assert_eq!(settings(home), kept);
}

#[test]
fn malformed_settings_fail_without_overwriting_user_configuration() {
    let home_temp = tempfile::tempdir().unwrap();
    // macOS temp directories sit under a symlinked /var, and nah
    // resolves paths before matching them
    let home = support::test_temp_path(home_temp.path());
    let home = home.as_path();
    let settings_path = home.join(".claude/settings.json");
    std::fs::create_dir_all(settings_path.parent().unwrap()).unwrap();
    std::fs::write(&settings_path, "not-json\n").unwrap();

    let installed = nah(home, &["hook", "claude", "install"]);
    assert_eq!(installed.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&installed.stderr).contains("invalid-claude-settings"));
    assert_eq!(
        std::fs::read_to_string(settings_path).unwrap(),
        "not-json\n"
    );
}

#[cfg(unix)]
#[test]
fn install_rejects_symlinked_claude_config_paths() {
    use std::os::unix::fs::symlink;

    let directory_home = tempfile::tempdir().unwrap();
    let directory_target = directory_home.path().join("real-claude");
    std::fs::create_dir(&directory_target).unwrap();
    symlink(&directory_target, directory_home.path().join(".claude")).unwrap();
    let installed = nah(directory_home.path(), &["hook", "claude", "install"]);
    assert_eq!(installed.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&installed.stderr).contains("claude-settings-symlink-unsupported")
    );
    assert!(!directory_target.join("settings.json").exists());

    let home_temp = tempfile::tempdir().unwrap();
    // macOS temp directories sit under a symlinked /var, and nah
    // resolves paths before matching them
    let home = support::test_temp_path(home_temp.path());
    let home = home.as_path();
    let settings_path = home.join(".claude/settings.json");
    let target = home.join("real-settings.json");
    std::fs::create_dir_all(settings_path.parent().unwrap()).unwrap();
    std::fs::write(&target, "{\"theme\":\"dark\"}\n").unwrap();
    symlink(&target, &settings_path).unwrap();

    let installed = nah(home, &["hook", "claude", "install"]);
    assert_eq!(installed.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&installed.stderr).contains("claude-settings-symlink-unsupported")
    );
    assert!(
        std::fs::symlink_metadata(&settings_path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "{\"theme\":\"dark\"}\n"
    );
}

#[cfg(unix)]
#[test]
fn install_rejects_a_symlinked_lock_file() {
    use std::os::unix::fs::symlink;

    let home_temp = tempfile::tempdir().unwrap();
    // macOS temp directories sit under a symlinked /var, and nah
    // resolves paths before matching them
    let home = support::test_temp_path(home_temp.path());
    let home = home.as_path();
    let lock_path = home.join(".nah/claude-hook.lock");
    let target = home.join("lock-target");
    std::fs::create_dir_all(lock_path.parent().unwrap()).unwrap();
    std::fs::write(&target, "unchanged\n").unwrap();
    symlink(&target, &lock_path).unwrap();

    let installed = nah(home, &["hook", "claude", "install"]);
    assert_eq!(installed.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&installed.stderr).contains("claude-hook-lock-failed"));
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "unchanged\n");
}

/// `--managed` routes to the managed installer, which runs only as root and
/// only for Claude Code here, and never falls through to the user install;
/// its options are refused without it.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn managed_options_never_reach_the_user_install() {
    let home_temp = tempfile::tempdir().unwrap();
    let home = support::test_temp_path(home_temp.path());
    let home = home.as_path();
    // Run with no terminal, as root under MDM may: the managed commands are
    // gated by root, not by the user installers' operator terminal.
    let refusal = |args: &[&str], code: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_nah"))
            .args(args)
            .env("HOME", home)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(
            stderr.starts_with("nah: managed install refused: ")
                && stderr.trim_end().ends_with(&format!(": {code}")),
            "{args:?}: {stderr}"
        );
    };
    // The test runs as an ordinary account, so it is never root.
    refusal(
        &["hook", "claude", "install", "--managed", "--user", "agent"],
        "managed-not-root",
    );
    refusal(
        &[
            "hook",
            "claude",
            "install",
            "--managed",
            "--user",
            "agent",
            "--fail-open",
        ],
        "managed-not-root",
    );
    refusal(
        &["hook", "claude", "uninstall", "--managed"],
        "managed-not-root",
    );
    for runtime in ["grok", "pi", "opencode", "amp", "cursor"] {
        refusal(
            &["hook", runtime, "install", "--managed", "--user", "agent"],
            "managed-unsupported-runtime",
        );
        refusal(
            &["hook", runtime, "uninstall", "--managed"],
            "managed-unsupported-runtime",
        );
    }
    let output = nah(home, &["hook", "claude", "install", "--exclusive"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--managed"));
    // Without `--managed`, `--user` names the one account whose own hook
    // root changes, acting as that account; only root may.
    let account_refusal = |args: &[&str], code: &str| {
        let output = nah(home, args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(4), "{args:?}: {stderr}");
        assert!(
            stderr.trim_end().ends_with(&format!(": {code}")),
            "{args:?}: {stderr}"
        );
    };
    for args in [
        ["hook", "claude", "install", "--user", "agent"].as_slice(),
        &["hook", "pi", "install", "--fail-open", "--user", "agent"],
        &["hook", "codex", "uninstall", "--user", "agent"],
        &["hook", "amp", "uninstall", "--user", "agent"],
    ] {
        account_refusal(args, "managed-not-root");
    }
    account_refusal(
        &[
            "hook", "pi", "install", "--user", "agent", "--user", "agent2",
        ],
        "hook-user-not-one",
    );
    assert!(!home.join(".claude").exists());
}
