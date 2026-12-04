#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use crate::support;

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use support::repo;

fn nah(home: &Path, args: &[&str]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_nah"));
    command
        .args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("GROK_HOME")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if args.contains(&"uninstall") || args.contains(&"--fail-open") {
        support::operator_output(&mut command)
    } else {
        command.output().unwrap()
    }
}

fn hook_file(home: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(home.join(".grok/hooks/nah.json")).unwrap()).unwrap()
}

/// Runs `args` as a hook process Grok starts, with `event` on stdin.
fn run_as_grok(home: &Path, program: &str, args: &[&str], event: &Value) -> std::process::Output {
    let mut child = support::isolated_command(program)
        .args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("GROK_HOOK_EVENT", "pre_tool_use")
        .env("GROK_SESSION_ID", "session-1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(event.to_string().as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

/// Grok's `PreToolUse` payload, which spells its fields in camel case and in
/// Claude Code's snake case.
fn grok_event(project: &Path, call: &str, tool: &str, input: Value) -> Value {
    json!({
        "hookEventName": "pre_tool_use",
        "hook_event_name": "PreToolUse",
        "sessionId": "session-1",
        "session_id": "session-1",
        "cwd": project,
        "workspaceRoot": project,
        "permissionMode": "default",
        "toolName": tool,
        "tool_name": tool,
        "toolInput": input,
        "tool_input": input,
        "toolUseId": call,
        "tool_use_id": call,
        "toolInputTruncated": false,
        "timestamp": "2026-11-28T12:00:00Z"
    })
}

fn records(home: &Path) -> Vec<Value> {
    std::fs::read_to_string(home.join(".nah/audit.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn install_runs_grok_hook_and_uninstall_removes_it() {
    let home_temp = tempfile::tempdir().unwrap();
    // macOS temp directories sit under a symlinked /var, and nah
    // resolves paths before matching them
    let home = support::test_temp_path(home_temp.path());
    let home = home.as_path();
    let project = repo(home);
    std::fs::write(project.join(".env"), "TOKEN=secret\n").unwrap();
    let path = home.join(".grok/hooks/nah.json");

    let installed = nah(home, &["hook", "grok", "install"]);
    assert!(installed.status.success(), "{installed:?}");
    let first_bytes = std::fs::read(&path).unwrap();
    let configured = hook_file(home);
    let decide = &configured["hooks"]["PreToolUse"][0]["hooks"][0];
    assert_eq!(decide["args"], json!(["hook", "grok", "run"]));
    assert_eq!(decide["timeout"], 5);
    assert!(decide.get("failClosed").is_none());
    assert!(
        configured["hooks"]["PreToolUse"][0]
            .get("matcher")
            .is_none()
    );
    for event in ["PostToolUse", "PostToolUseFailure", "PermissionDenied"] {
        assert_eq!(
            configured["hooks"][event][0]["hooks"][0]["args"],
            json!(["hook", "grok", "run"]),
            "{event}"
        );
    }
    let status = nah(home, &["hook", "grok", "status"]);
    assert!(
        String::from_utf8_lossy(&status.stdout).contains("wiring current"),
        "{status:?}"
    );
    assert!(nah(home, &["hook", "grok", "install"]).status.success());
    assert_eq!(std::fs::read(&path).unwrap(), first_bytes);

    let strict = nah(home, &["hook", "grok", "install", "--fail-closed"]);
    assert!(strict.status.success(), "{strict:?}");
    let decide = hook_file(home)["hooks"]["PreToolUse"][0]["hooks"][0].clone();
    assert_eq!(decide["failClosed"], true);
    assert_eq!(
        decide["args"],
        json!(["hook", "grok", "run", "--fail-closed"])
    );
    let status = String::from_utf8(nah(home, &["hook", "grok", "status"]).stdout).unwrap();
    assert!(status.contains("failure policy: fail-closed"), "{status}");
    let strict_bytes = std::fs::read(&path).unwrap();
    // Inconsistent wiring needs reinstalling, and a flagless reinstall keeps
    // the policy nah's own arguments select, whatever Grok's `failClosed`
    // says, in either direction.
    for (edit, selected, repaired) in [
        ("failClosed", "fail-closed", &strict_bytes),
        ("args", "fail-open", &first_bytes),
    ] {
        let mut mismatched = hook_file(home);
        let handler = &mut mismatched["hooks"]["PreToolUse"][0]["hooks"][0];
        if edit == "failClosed" {
            handler.as_object_mut().unwrap().remove("failClosed");
        } else {
            handler["args"] = json!(["hook", "grok", "run"]);
            handler["failClosed"] = json!(true);
        }
        handler["timeout"] = json!(9);
        std::fs::write(&path, serde_json::to_vec(&mismatched).unwrap()).unwrap();
        let status = String::from_utf8(nah(home, &["hook", "grok", "status"]).stdout).unwrap();
        assert!(status.contains("reinstall required"), "{edit}: {status}");
        assert!(
            status.contains(&format!("detected failure policy: {selected}")),
            "{edit}: {status}"
        );
        assert!(nah(home, &["hook", "grok", "install"]).status.success());
        assert_eq!(&std::fs::read(&path).unwrap(), repaired, "{edit}");
        assert!(
            nah(home, &["hook", "grok", "install", "--fail-closed"])
                .status
                .success()
        );
    }
    assert!(
        nah(home, &["hook", "grok", "install", "--fail-open"])
            .status
            .success()
    );
    assert_eq!(std::fs::read(&path).unwrap(), first_bytes);

    // An entry of the user's in nah's file, even one shaped as Grok would
    // not read it, makes the file theirs: nothing replaces or removes it.
    let mut edited = hook_file(home);
    edited["hooks"]["SessionStart"] = json!([{"type":"command","command":"/usr/bin/true"}]);
    std::fs::write(&path, serde_json::to_vec(&edited).unwrap()).unwrap();
    let edited_bytes = std::fs::read(&path).unwrap();
    for action in ["status", "install", "uninstall"] {
        let refused = nah(home, &["hook", "grok", action]);
        let printed = format!(
            "{}{}",
            String::from_utf8_lossy(&refused.stdout),
            String::from_utf8_lossy(&refused.stderr)
        );
        assert!(
            printed.contains("grok-hook-file-conflict"),
            "{action}: {refused:?}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), edited_bytes, "{action}");
    }
    std::fs::write(&path, &first_bytes).unwrap();

    let program = decide["command"].as_str().unwrap();
    let run = |call: &str, tool: &str, input: Value| {
        run_as_grok(
            home,
            program,
            &["hook", "grok", "run"],
            &grok_event(&project, call, tool, input),
        )
    };
    for (call, tool, input) in [
        ("call-1", "read_file", json!({"target_file":"src/lib.rs"})),
        (
            "call-2",
            "search_replace",
            json!({"file_path":"src/lib.rs","old_string":"demo","new_string":"shown"}),
        ),
        ("call-3", "web_search", json!({"query":"example"})),
    ] {
        let output = run(call, tool, input);
        assert!(output.status.success(), "{tool}: {output:?}");
        assert_eq!(output.stdout, b"{}\n", "{tool}: {output:?}");
    }
    for (call, tool, input) in [
        ("call-4", "read_file", json!({"target_file":".env"})),
        ("call-5", "write", json!({"file_path":path,"content":"{}"})),
    ] {
        let output = run(call, tool, input);
        assert_eq!(output.status.code(), Some(2), "{tool}: {output:?}");
        let denied: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            denied["hookSpecificOutput"]["permissionDecision"], "deny",
            "{tool}"
        );
    }
    assert!(
        records(home)
            .iter()
            .all(|record| record["runtime"] == "grok")
    );

    // A post-call event settles session memory and answers nothing, since
    // Grok hands `PostToolUse` stdout to the model.
    let mut finished = grok_event(
        &project,
        "call-1",
        "read_file",
        json!({"target_file":"src/lib.rs"}),
    );
    finished["hook_event_name"] = json!("PostToolUse");
    let settled = run_as_grok(home, program, &["hook", "grok", "run"], &finished);
    assert!(settled.status.success(), "{settled:?}");
    assert!(settled.stdout.is_empty(), "{settled:?}");

    let uninstalled = nah(home, &["hook", "grok", "uninstall"]);
    assert!(uninstalled.status.success(), "{uninstalled:?}");
    assert!(!path.exists());
    assert!(nah(home, &["hook", "grok", "uninstall"]).status.success());

    // A file of that name nah did not write is left alone.
    let foreign =
        json!({"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"/bin/mine"}]}]}});
    std::fs::write(&path, foreign.to_string()).unwrap();
    for action in ["install", "uninstall"] {
        let refused = nah(home, &["hook", "grok", action]);
        assert!(!refused.status.success(), "{action}: {refused:?}");
        assert!(String::from_utf8_lossy(&refused.stderr).contains("grok-hook-file-conflict"));
        assert_eq!(hook_file(home), foreign);
    }
}

/// Grok runs the nah hooks of its own file, of Claude Code's settings and
/// of Cursor's `hooks.json`, each with Grok's payload. Whichever reaches a
/// call first decides it as Grok, once; the others hand it back.
#[test]
fn every_nah_hook_grok_runs_decides_each_call_once_as_grok() {
    let home_temp = tempfile::tempdir().unwrap();
    let home = support::test_temp_path(home_temp.path());
    let home = home.as_path();
    let project = repo(home);
    let program = env!("CARGO_BIN_EXE_nah");
    let read = grok_event(
        &project,
        "call-1",
        "read_file",
        json!({"target_file":"src/lib.rs"}),
    );

    for runtime in ["grok", "claude"] {
        let output = run_as_grok(home, program, &["hook", runtime, "run"], &read);
        assert!(output.status.success(), "{runtime}: {output:?}");
        assert_eq!(output.stdout, b"{}\n", "{runtime}: {output:?}");
    }
    let decided = records(home);
    assert_eq!(decided.len(), 1, "{decided:?}");
    assert_eq!(decided[0]["runtime"], "grok");

    // A Claude Code entry alone decides as Grok. Use a synthetic key in
    // the test home, so its path can be observed on every platform.
    let key = home.join("id_rsa");
    std::fs::write(&key, "test fixture\n").unwrap();
    let secret = grok_event(&project, "call-2", "read_file", json!({"target_file":key}));
    let blocked = run_as_grok(home, program, &["hook", "claude", "run"], &secret);
    assert_eq!(blocked.status.code(), Some(2), "{blocked:?}");
    let reply: Value = serde_json::from_slice(&blocked.stdout).unwrap();
    assert_eq!(reply["hookSpecificOutput"]["permissionDecision"], "deny");
    let decided = records(home);
    assert_eq!(decided.len(), 2);
    assert_eq!(decided[1]["runtime"], "grok");
    assert_eq!(decided[1]["core"]["verdict"], "block");

    // A retired Cursor entry gets Cursor's input and answers in Cursor's
    // fields, which Grok reads only from a run that exits 0.
    let cursor_entry = json!({
        "hook_event_name": "preToolUse",
        "cursor_version": "1.0.0",
        "tool_name": "Shell",
        "tool_input": {"command": "rm -rf ~", "cwd": project},
        "cwd": project,
        "workspace_roots": [project],
        "session_id": "session-1",
        "conversation_id": "session-1",
        "generation_id": "",
        "tool_use_id": "call-3",
        "tool_input_truncated": false,
        "model": ""
    });
    let output = run_as_grok(home, program, &["hook", "cursor", "run"], &cursor_entry);
    assert!(output.status.success(), "{output:?}");
    let decided = records(home);
    assert_eq!(decided.len(), 3);
    assert_eq!(decided[2]["runtime"], "grok");
    // Native Windows shell calls are opaque; only Unix analyses the shell.
    #[cfg(unix)]
    {
        let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(reply["permission"], "deny", "{output:?}");
        assert!(
            reply["agent_message"]
                .as_str()
                .unwrap()
                .starts_with("nah · ")
        );
        assert_eq!(decided[2]["core"]["verdict"], "block");
    }
    #[cfg(windows)]
    {
        assert_eq!(output.stdout, b"{}\n", "{output:?}");
        assert_eq!(decided[2]["core"]["verdict"], "delegate");
    }

    // A tool input Grok cut to fit its payload is not judged.
    let mut cut = grok_event(
        &project,
        "call-4",
        "run_terminal_command",
        json!({"command":"echo"}),
    );
    cut["toolInputTruncated"] = json!(true);
    let delegated = run_as_grok(home, program, &["hook", "grok", "run"], &cut);
    assert!(delegated.status.success(), "{delegated:?}");
    assert_eq!(delegated.stdout, b"{}\n");
    assert_eq!(records(home)[3]["status"], "unavailable");
    cut["toolUseId"] = json!("call-5");
    let refused = run_as_grok(
        home,
        program,
        &["hook", "grok", "run", "--fail-closed"],
        &cut,
    );
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
}

#[test]
fn a_grok_home_elsewhere_is_refused() {
    let home_temp = tempfile::tempdir().unwrap();
    let home = support::test_temp_path(home_temp.path());
    let mut command = Command::new(env!("CARGO_BIN_EXE_nah"));
    command
        .args(["hook", "grok", "install"])
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("GROK_HOME", home.join("elsewhere"));
    let refused = command.output().unwrap();
    assert!(!refused.status.success(), "{refused:?}");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("custom-GROK_HOME-unsupported"));
    assert!(!home.join("elsewhere").exists());
    assert!(!home.join(".grok").exists());
}
