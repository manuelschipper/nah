#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use crate::support;

use std::process::{Command, Stdio};

use serde_json::Value;
use serde_json::json;
use std::io::Write;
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

fn hooks(home: &std::path::Path) -> Value {
    serde_json::from_slice(&std::fs::read(home.join(".cursor/hooks.json")).unwrap()).unwrap()
}

fn nah_hooks(config: &Value) -> Vec<&Value> {
    config["hooks"]["preToolUse"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|hook| {
            hook["command"]
                .as_str()
                .is_some_and(|command| command.ends_with(" hook cursor run"))
        })
        .collect()
}

fn run_installed_hook(
    home: &std::path::Path,
    project: &std::path::Path,
    command: &str,
    tool_name: &str,
    tool_input: Value,
) -> std::process::Output {
    run_installed_hook_input(
        home,
        command,
        json!({
            "conversation_id": "conversation-1",
            "generation_id": "generation-1",
            "hook_event_name": "preToolUse",
            "tool_name": tool_name,
            "tool_input": tool_input,
            "tool_use_id": "call-1",
            "cwd": project,
        }),
    )
}

fn run_installed_hook_input(
    home: &std::path::Path,
    command: &str,
    input: Value,
) -> std::process::Output {
    let mut command = configured_command(command);
    let mut child = command
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("XDG_CONFIG_HOME")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.to_string().as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[cfg(unix)]
fn configured_command(command: &str) -> Command {
    let mut configured = crate::support::isolated_command("sh");
    configured.args(["-c", command]);
    configured
}

#[cfg(windows)]
fn configured_command(command: &str) -> Command {
    use std::os::windows::process::CommandExt;

    let mut configured = crate::support::isolated_command("cmd.exe");
    configured.raw_arg(format!("/d /c {command}"));
    configured
}

#[test]
fn install_runs_cursor_hook_and_uninstall_preserves_other_hooks() {
    let home_temp = tempfile::tempdir().unwrap();
    // macOS temp directories sit under a symlinked /var, and nah
    // resolves paths before matching them
    let home = support::test_temp_path(home_temp.path());
    let home = home.as_path();
    let project = repo(home);
    std::fs::write(project.join(".env"), "TOKEN=secret\n").unwrap();
    let path = home.join(".cursor/hooks.json");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let original = json!({
        "version": 1,
        "description": "existing hooks",
        "hooks": {
            "postToolUse": [{"command":"existing-post"}],
            "preToolUse": [{"command":"existing-pre","matcher":"Shell"}]
        }
    });
    std::fs::write(&path, serde_json::to_vec_pretty(&original).unwrap()).unwrap();

    let installed = nah(home, &["hook", "cursor", "install"]);
    assert!(installed.status.success(), "{installed:?}");
    let first_bytes = std::fs::read(&path).unwrap();
    let configured = hooks(home);
    assert_eq!(configured["description"], "existing hooks");
    assert_eq!(
        configured["hooks"]["postToolUse"][0]["command"],
        "existing-post"
    );
    let handlers = nah_hooks(&configured);
    assert_eq!(handlers.len(), 1);
    assert_eq!(handlers[0]["matcher"], "*");
    assert_eq!(handlers[0]["timeout"], 5);
    // Fail-open lets a call the hook never answers run, as in 1.x.
    assert!(handlers[0].get("failClosed").is_none());
    if cfg!(windows) {
        let command = handlers[0]["command"].as_str().unwrap();
        assert!(command.starts_with('"'));
        assert!(
            command
                .to_ascii_lowercase()
                .contains("nah.exe\" hook cursor run")
        );
    }
    assert!(nah(home, &["hook", "cursor", "status"]).status.success());

    let installed_again = nah(home, &["hook", "cursor", "install"]);
    assert!(installed_again.status.success(), "{installed_again:?}");
    assert_eq!(std::fs::read(&path).unwrap(), first_bytes);

    // Fail-closed has Cursor block a call the hook never answers, and the
    // hook still hands an undecided call back with a reply, which
    // `failClosed` does not take for a failure.
    let strict = nah(home, &["hook", "cursor", "install", "--fail-closed"]);
    assert!(strict.status.success(), "{strict:?}");
    let strict_hook = hooks(home)["hooks"]["preToolUse"]
        .as_array()
        .unwrap()
        .iter()
        .find(|hook| {
            hook["command"]
                .as_str()
                .unwrap()
                .ends_with(" hook cursor run --fail-closed")
        })
        .unwrap()
        .clone();
    assert_eq!(strict_hook["failClosed"], true);
    let delegated = run_installed_hook(
        home,
        &project,
        strict_hook["command"].as_str().unwrap(),
        "Read",
        json!({"file_path":"src/lib.rs"}),
    );
    assert!(delegated.status.success(), "{delegated:?}");
    assert_eq!(delegated.stdout, b"{}\n", "{delegated:?}");
    // Wiring whose `failClosed` does not match its policy needs reinstalling,
    // in either direction, and reinstalling keeps the policy.
    for (config, policy) in [
        (&first_bytes, "fail-open"),
        (&std::fs::read(&path).unwrap(), "fail-closed"),
    ] {
        let mut mismatched: Value = serde_json::from_slice(config).unwrap();
        let entry = mismatched["hooks"]["preToolUse"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|hook| {
                hook["command"]
                    .as_str()
                    .unwrap()
                    .contains(" hook cursor run")
            })
            .unwrap()
            .as_object_mut()
            .unwrap();
        if entry.remove("failClosed").is_none() {
            entry.insert("failClosed".into(), json!(true));
        }
        std::fs::write(&path, serde_json::to_vec_pretty(&mismatched).unwrap()).unwrap();
        let status = String::from_utf8(nah(home, &["hook", "cursor", "status"]).stdout).unwrap();
        assert!(status.contains("reinstall required"), "{policy}: {status}");
        assert!(
            status.contains(&format!("detected failure policy: {policy}")),
            "{status}"
        );
        assert!(nah(home, &["hook", "cursor", "install"]).status.success());
        assert_eq!(&std::fs::read(&path).unwrap(), config, "{policy}");
    }
    std::fs::write(&path, &first_bytes).unwrap();

    // Another tool's hook appended after Nah's leaves the wiring current, and
    // install agrees by leaving the file alone. This one prints a command line
    // naming Nah without running it.
    let mut followed = hooks(home);
    followed["hooks"]["preToolUse"]
        .as_array_mut()
        .unwrap()
        .push(json!({"command":"'/bin/echo' '/opt/nah' hook cursor run"}));
    let followed_bytes = serde_json::to_vec_pretty(&followed).unwrap();
    std::fs::write(&path, &followed_bytes).unwrap();
    let status = nah(home, &["hook", "cursor", "status"]);
    assert!(
        String::from_utf8_lossy(&status.stdout).contains("wiring current"),
        "{status:?}"
    );
    let installed_followed = nah(home, &["hook", "cursor", "install"]);
    assert!(
        installed_followed.status.success(),
        "{installed_followed:?}"
    );
    assert_eq!(std::fs::read(&path).unwrap(), followed_bytes);
    std::fs::write(&path, &first_bytes).unwrap();

    let mut duplicated = hooks(home);
    let duplicate = nah_hooks(&duplicated)[0].clone();
    duplicated["hooks"]["preToolUse"]
        .as_array_mut()
        .unwrap()
        .push(duplicate);
    std::fs::write(&path, serde_json::to_vec_pretty(&duplicated).unwrap()).unwrap();
    let repaired = nah(home, &["hook", "cursor", "install"]);
    assert!(repaired.status.success(), "{repaired:?}");
    let repaired = hooks(home);
    assert_eq!(nah_hooks(&repaired).len(), 1);
    let command = nah_hooks(&repaired)[0]["command"].as_str().unwrap();

    for (tool, input) in [
        ("Read", json!({"file_path":"src/lib.rs"})),
        (
            "Write",
            json!({"file_path":"src/new.rs","content":"pub fn new() {}\n"}),
        ),
        ("Delete", json!({"file_path":"src/lib.rs"})),
        ("Grep", json!({"pattern":"demo","file_path":"src"})),
        ("List", json!({"file_path":"src"})),
        (
            "Shell",
            json!({"command":"echo ok","working_directory":project}),
        ),
        ("WebSearch", json!({"query":"example"})),
    ] {
        let output = run_installed_hook(home, &project, command, tool, input);
        assert!(output.status.success(), "{tool}: {output:?}");
        assert_eq!(output.stdout, b"{}\n", "{tool}: {output:?}");
    }

    let secret = run_installed_hook(home, &project, command, "Read", json!({"file_path":".env"}));
    assert_eq!(secret.status.code(), Some(2), "{secret:?}");
    let denied: Value = serde_json::from_slice(&secret.stdout).unwrap();
    assert_eq!(denied["permission"], "deny");
    assert!(
        denied["user_message"]
            .as_str()
            .unwrap()
            .starts_with("nah · ")
    );
    assert_eq!(denied["agent_message"], denied["user_message"]);
    let cli_secret = run_installed_hook_input(
        home,
        command,
        json!({
            "conversation_id": "conversation-2",
            "generation_id": "generation-2",
            "model": "default",
            "tool_name": "Read",
            "tool_input": {"file_path":project.join(".env")},
            "tool_use_id": "call-2",
            "session_id": "conversation-2",
            "hook_event_name": "preToolUse",
            "cursor_version": "2026.07.23-e383d2b",
            "workspace_roots": [project],
            "user_email": "user@example.com",
            "transcript_path": null
        }),
    );
    assert_eq!(cli_secret.status.code(), Some(2), "{cli_secret:?}");
    let denied: Value = serde_json::from_slice(&cli_secret.stdout).unwrap();
    assert_eq!(denied["permission"], "deny");
    let lifecycle = run_installed_hook(
        home,
        &project,
        command,
        "Shell",
        json!({"command":"nah hook cursor uninstall","cwd":project}),
    );
    if cfg!(windows) {
        assert!(lifecycle.status.success(), "{lifecycle:?}");
        assert_eq!(lifecycle.stdout, b"{}\n", "{lifecycle:?}");
    } else {
        assert_eq!(lifecycle.status.code(), Some(2), "{lifecycle:?}");
        let denied: Value = serde_json::from_slice(&lifecycle.stdout).unwrap();
        assert_eq!(denied["permission"], "deny");
        assert!(
            denied["agent_message"]
                .as_str()
                .unwrap()
                .contains("· self/")
        );
    }
    for (tool, input) in [
        (
            "Write",
            json!({
                "file_path":home.join(".cursor/hooks.json"),
                "content":"disabled"
            }),
        ),
        (
            "Delete",
            json!({"file_path":home.join(".cursor/hooks.json")}),
        ),
    ] {
        let output = run_installed_hook(home, &project, command, tool, input);
        assert_eq!(output.status.code(), Some(2), "{tool}: {output:?}");
        let denied: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(denied["permission"], "deny", "{tool}: {output:?}");
    }

    let uninstalled = nah(home, &["hook", "cursor", "uninstall"]);
    assert!(uninstalled.status.success(), "{uninstalled:?}");
    assert_eq!(hooks(home), original);
    let uninstalled_again = nah(home, &["hook", "cursor", "uninstall"]);
    assert!(uninstalled_again.status.success(), "{uninstalled_again:?}");
    assert_eq!(hooks(home), original);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn malformed_cursor_input_delegates() {
    let home_temp = tempfile::tempdir().unwrap();
    // macOS temp directories sit under a symlinked /var, and nah
    // resolves paths before matching them
    let home = support::test_temp_path(home_temp.path());
    let home = home.as_path();
    let project = repo(home);
    let installed = nah(home, &["hook", "cursor", "install"]);
    assert!(installed.status.success(), "{installed:?}");
    let configured = hooks(home);
    let command = nah_hooks(&configured)[0]["command"].as_str().unwrap();

    for (tool, input) in [
        ("Shell", json!({"command":7})),
        ("Read", json!({"file_path":""})),
        ("Write", json!({"file_path":"src/lib.rs"})),
        ("Delete", json!({"file_path":7})),
    ] {
        let output = run_installed_hook(home, &project, command, tool, input);
        assert!(output.status.success(), "{tool}: {output:?}");
        assert_eq!(output.stdout, b"{}\n", "{tool}: {output:?}");
        assert!(output.stderr.is_empty(), "{tool}: {output:?}");
    }
}

// Native Windows keeps Cursor Shell calls opaque; see docs/runtimes/cursor.md.
#[cfg(unix)]
#[test]
fn cursor_cli_shell_without_a_directory_is_checked_and_audited() {
    let home_temp = tempfile::tempdir().unwrap();
    // macOS temp directories sit under a symlinked /var, and nah
    // resolves paths before matching them
    let home = support::test_temp_path(home_temp.path());
    let home = home.as_path();
    let project = repo(home);
    let installed = nah(home, &["hook", "cursor", "install"]);
    assert!(installed.status.success(), "{installed:?}");
    let configured = hooks(home);
    let command = nah_hooks(&configured)[0]["command"].as_str().unwrap();
    let audit = home.join(".nah/audit.jsonl");
    let last_record = || -> Value {
        let records = std::fs::read_to_string(&audit).unwrap();
        serde_json::from_str(records.lines().last().unwrap()).unwrap()
    };
    // The shape the Cursor CLI sends for a Shell call made without a directory.
    let cli_shell = |roots: Value| {
        json!({
            "conversation_id": "conversation-3",
            "generation_id": "generation-3",
            "model": "default",
            "tool_name": "Shell",
            "tool_input": {"command":"rm -rf ~","cwd":"","timeout":30000},
            "tool_use_id": "call-3",
            "cwd": "",
            "session_id": "conversation-3",
            "hook_event_name": "preToolUse",
            "cursor_version": "2026.10.22-27dcf5f",
            "workspace_roots": roots,
            "user_email": "",
            "transcript_path": null
        })
    };

    let guessed = run_installed_hook_input(home, command, cli_shell(json!([project])));
    assert_eq!(guessed.status.code(), Some(2), "{guessed:?}");
    let denied: Value = serde_json::from_slice(&guessed.stdout).unwrap();
    assert_eq!(denied["permission"], "deny");
    let record = last_record();
    assert_eq!(record["core"]["verdict"], "block");
    assert_eq!(record["core"]["coverage"], "partial");

    // A Shell call's own directory needs no usable workspace root.
    let mut explicit = cli_shell(json!([""]));
    explicit["tool_input"]["cwd"] = json!(project);
    let explicit = run_installed_hook_input(home, command, explicit);
    assert_eq!(explicit.status.code(), Some(2), "{explicit:?}");
    let record = last_record();
    assert_eq!(record["core"]["verdict"], "block");
    assert_eq!(record["core"]["coverage"], "full");

    let unusable = cli_shell(json!([""]));
    let delegated = run_installed_hook_input(home, command, unusable.clone());
    assert!(delegated.status.success(), "{delegated:?}");
    assert_eq!(delegated.stdout, b"{}\n", "{delegated:?}");
    let record = last_record();
    assert_eq!(record["status"], "unavailable");
    assert_eq!(record["failures"][0]["component"], "hook-input");

    let fail_closed = run_installed_hook_input(home, &format!("{command} --fail-closed"), unusable);
    assert_eq!(fail_closed.status.code(), Some(2), "{fail_closed:?}");
    let denied: Value = serde_json::from_slice(&fail_closed.stdout).unwrap();
    assert_eq!(denied["permission"], "deny");
    assert_eq!(std::fs::read_to_string(&audit).unwrap().lines().count(), 4);
    assert_eq!(last_record()["status"], "unavailable");
}

#[test]
fn malformed_cursor_configuration_is_not_overwritten() {
    let home_temp = tempfile::tempdir().unwrap();
    // macOS temp directories sit under a symlinked /var, and nah
    // resolves paths before matching them
    let home = support::test_temp_path(home_temp.path());
    let home = home.as_path();
    let path = home.join(".cursor/hooks.json");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();

    for malformed in [
        json!([]),
        json!({"version":2}),
        json!({"version":1,"hooks":[]}),
        json!({"version":1,"hooks":{"preToolUse":{}}}),
        json!({"version":1,"hooks":{"preToolUse":["not-a-hook"]}}),
    ] {
        let bytes = serde_json::to_vec_pretty(&malformed).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        let installed = nah(home, &["hook", "cursor", "install"]);
        assert_eq!(installed.status.code(), Some(2), "{malformed}");
        assert!(String::from_utf8_lossy(&installed.stderr).contains("invalid-cursor-hooks"));
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
}

#[cfg(unix)]
#[test]
fn install_rejects_symlinked_cursor_config_and_lock() {
    use std::os::unix::fs::symlink;

    let directory_home = tempfile::tempdir().unwrap();
    let directory_target = directory_home.path().join("real-cursor");
    std::fs::create_dir(&directory_target).unwrap();
    symlink(&directory_target, directory_home.path().join(".cursor")).unwrap();
    let installed = nah(directory_home.path(), &["hook", "cursor", "install"]);
    assert_eq!(installed.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&installed.stderr).contains("cursor-hooks-symlink-unsupported")
    );
    assert!(!directory_target.join("hooks.json").exists());

    let home_temp = tempfile::tempdir().unwrap();
    // macOS temp directories sit under a symlinked /var, and nah
    // resolves paths before matching them
    let home = support::test_temp_path(home_temp.path());
    let home = home.as_path();
    let path = home.join(".cursor/hooks.json");
    let target = home.join("real-hooks.json");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&target, "{\"version\":1}\n").unwrap();
    symlink(&target, &path).unwrap();
    let installed = nah(home, &["hook", "cursor", "install"]);
    assert_eq!(installed.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&installed.stderr).contains("cursor-hooks-symlink-unsupported")
    );
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "{\"version\":1}\n"
    );

    std::fs::remove_file(&path).unwrap();
    let lock = home.join(".nah/cursor-hook.lock");
    let lock_target = home.join("lock-target");
    std::fs::create_dir_all(lock.parent().unwrap()).unwrap();
    std::fs::remove_file(&lock).unwrap();
    std::fs::write(&lock_target, "unchanged\n").unwrap();
    symlink(&lock_target, &lock).unwrap();
    let installed = nah(home, &["hook", "cursor", "install"]);
    assert_eq!(installed.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&installed.stderr).contains("cursor-hook-lock-failed"));
    assert_eq!(
        std::fs::read_to_string(&lock_target).unwrap(),
        "unchanged\n"
    );
}
