#![cfg(unix)]
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

#[cfg(unix)]
use std::process::Command;

#[cfg(unix)]
use serde_json::{Value, json};

#[cfg(unix)]
fn fake_hermes(home: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf, String) {
    let bin = home.join("bin");
    let log = home.join("hermes.log");
    std::fs::create_dir_all(&bin).unwrap();
    crate::support::write_test_executable(
        &bin.join("hermes"),
        br#"#!/bin/sh
printf '%s|%s\n' "$HERMES_HOME" "$*" >> "$HERMES_LOG"
"#
        .as_slice(),
        0o755,
    );
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    (bin, log, path)
}

#[cfg(unix)]
fn run_lifecycle(
    home: &std::path::Path,
    hermes_home: &std::path::Path,
    log: &std::path::Path,
    path: &str,
    action: &str,
) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_nah"));
    command
        .args(["hook", "hermes", action])
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("XDG_CONFIG_HOME")
        .env("HERMES_HOME", hermes_home)
        .env("HERMES_LOG", log)
        .env("PATH", path);
    if action == "uninstall" {
        crate::support::operator_output(&mut command)
    } else {
        command.output().unwrap()
    }
}

#[cfg(unix)]
fn yaml(path: &std::path::Path) -> serde_yaml_ng::Value {
    serde_yaml_ng::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[cfg(unix)]
#[test]
fn install_approves_only_nah_and_uninstall_preserves_other_hooks() {
    let home_temp = tempfile::tempdir().unwrap();
    // macOS temp directories sit under a symlinked /var, and nah
    // resolves paths before matching them
    let home = std::fs::canonicalize(home_temp.path()).unwrap();
    let home = home.as_path();
    let hermes_home = home.join(".hermes-test");
    std::fs::create_dir_all(&hermes_home).unwrap();
    std::fs::write(
        hermes_home.join("config.yaml"),
        "model:\n  default: test\nhooks:\n  pre_tool_call:\n    - command: existing-hook\n      matcher: terminal\n",
    )
    .unwrap();
    // The second approval runs `/bin/echo`; its `/nah` is only an argument.
    let unrelated_approval = json!([
        {
            "event":"pre_tool_call",
            "command":"existing-hook",
            "approved_at":"user-approved",
            "script_mtime_at_approval":null
        },
        {
            "event":"pre_tool_call",
            "command":"'/bin/echo' '/nah' hook hermes run",
            "approved_at":"user-approved",
            "script_mtime_at_approval":null
        }
    ]);
    std::fs::write(
        hermes_home.join("shell-hooks-allowlist.json"),
        json!({"approvals":unrelated_approval.clone()}).to_string(),
    )
    .unwrap();
    let (_, log, path) = fake_hermes(home);
    let hook_command = format!("'{}' hook hermes run", env!("CARGO_BIN_EXE_nah"));

    let installed = run_lifecycle(home, &hermes_home, &log, &path, "install");
    assert!(installed.status.success(), "{installed:?}");
    let config = yaml(&hermes_home.join("config.yaml"));
    let hooks = config["hooks"]["pre_tool_call"].as_sequence().unwrap();
    assert_eq!(hooks.len(), 2);
    assert_eq!(hooks[0]["command"], "existing-hook");
    assert_eq!(hooks[1]["command"], hook_command.as_str());
    assert_eq!(hooks[1]["timeout"], 5);
    assert_eq!(hooks[1]["managed_by"], "nah");
    assert!(hooks[1].get("fail_closed").is_none());
    let post = config["hooks"]["post_tool_call"].as_sequence().unwrap();
    assert_eq!(post.len(), 1);
    assert_eq!(post[0]["command"], hook_command.as_str());
    assert_eq!(post[0]["managed_by"], "nah");
    assert_eq!(config["model"]["default"], "test");
    let allowlist: Value = serde_json::from_str(
        &std::fs::read_to_string(hermes_home.join("shell-hooks-allowlist.json")).unwrap(),
    )
    .unwrap();
    let approvals = allowlist["approvals"].as_array().unwrap();
    assert_eq!(approvals.len(), 4);
    assert_eq!(approvals[..2], unrelated_approval.as_array().unwrap()[..]);
    assert_eq!(approvals[2]["event"], "pre_tool_call");
    assert_eq!(approvals[2]["command"], hook_command.as_str());
    assert_eq!(approvals[3]["event"], "post_tool_call");
    assert_eq!(approvals[3]["command"], hook_command.as_str());
    let current = run_lifecycle(home, &hermes_home, &log, &path, "status");
    let stdout = String::from_utf8_lossy(&current.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[0], "Hermes: wiring current", "{stdout}");
    assert!(lines.contains(&"failure policy: fail-open"), "{stdout}");
    assert!(
        lines.iter().any(|line| line
            .strip_prefix("guarantee: ")
            .is_some_and(|text| !text.is_empty())),
        "{stdout}"
    );
    assert!(
        lines.contains(&"verify: nah docs runtime-hermes"),
        "{stdout}"
    );

    // An install without its post-call hook is stale.
    let installed_config = std::fs::read_to_string(hermes_home.join("config.yaml")).unwrap();
    let mut without_post = yaml(&hermes_home.join("config.yaml"));
    without_post["hooks"]
        .as_mapping_mut()
        .unwrap()
        .remove("post_tool_call");
    std::fs::write(
        hermes_home.join("config.yaml"),
        serde_yaml_ng::to_string(&without_post).unwrap(),
    )
    .unwrap();
    let stale = run_lifecycle(home, &hermes_home, &log, &path, "status");
    assert!(
        String::from_utf8_lossy(&stale.stdout).starts_with("Hermes: reinstall required"),
        "{stale:?}"
    );
    std::fs::write(hermes_home.join("config.yaml"), installed_config).unwrap();

    std::fs::write(
        hermes_home.join("shell-hooks-allowlist.json"),
        json!({"approvals":unrelated_approval.clone()}).to_string(),
    )
    .unwrap();
    let stale = run_lifecycle(home, &hermes_home, &log, &path, "status");
    let stdout = String::from_utf8_lossy(&stale.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[0], "Hermes: reinstall required", "{stdout}");
    assert!(
        lines.contains(&"detected failure policy: fail-open"),
        "{stdout}"
    );
    assert!(
        lines.iter().any(|line| line
            .strip_prefix("guarantee: ")
            .is_some_and(|text| !text.is_empty())),
        "{stdout}"
    );
    assert!(lines.contains(&"next: nah hook hermes install"), "{stdout}");
    assert!(lines.contains(&"docs: nah docs runtime-hermes"), "{stdout}");

    let reinstalled = run_lifecycle(home, &hermes_home, &log, &path, "install");
    assert!(reinstalled.status.success(), "{reinstalled:?}");
    assert_eq!(
        yaml(&hermes_home.join("config.yaml"))["hooks"]["pre_tool_call"]
            .as_sequence()
            .unwrap()
            .len(),
        2
    );

    // Hermes ignores a hook that cannot start unless the entry fails closed.
    let strict = Command::new(env!("CARGO_BIN_EXE_nah"))
        .args(["hook", "hermes", "install", "--fail-closed"])
        .env("HOME", home)
        .env_remove("XDG_CONFIG_HOME")
        .env("HERMES_HOME", &hermes_home)
        .env("PATH", &path)
        .output()
        .unwrap();
    assert!(strict.status.success(), "{strict:?}");
    let config = yaml(&hermes_home.join("config.yaml"));
    let hook = &config["hooks"]["pre_tool_call"][1];
    assert_eq!(
        hook["command"],
        format!("{hook_command} --fail-closed").as_str()
    );
    assert_eq!(hook["fail_closed"], true);

    let uninstalled = run_lifecycle(home, &hermes_home, &log, &path, "uninstall");
    assert!(uninstalled.status.success(), "{uninstalled:?}");
    let config = yaml(&hermes_home.join("config.yaml"));
    let hooks = config["hooks"]["pre_tool_call"].as_sequence().unwrap();
    assert_eq!(hooks.len(), 1);
    assert_eq!(hooks[0]["command"], "existing-hook");
    assert!(
        config["hooks"].get("post_tool_call").is_none(),
        "{config:?}"
    );
    assert_eq!(config["model"]["default"], "test");
    let allowlist: Value = serde_json::from_str(
        &std::fs::read_to_string(hermes_home.join("shell-hooks-allowlist.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(allowlist["approvals"], unrelated_approval);
}

#[cfg(unix)]
#[test]
fn install_rejects_unowned_or_ambiguous_native_hooks() {
    use std::os::unix::fs::symlink;

    let home_temp = tempfile::tempdir().unwrap();
    // macOS temp directories sit under a symlinked /var, and nah
    // resolves paths before matching them
    let home = std::fs::canonicalize(home_temp.path()).unwrap();
    let home = home.as_path();
    let (_, log, path) = fake_hermes(home);

    let unowned_home = home.join("unowned");
    std::fs::create_dir_all(&unowned_home).unwrap();
    // Beside stale managed wiring, status reports the conflict install refuses
    // rather than recommending that install
    let unowned_config = "hooks:\n  pre_tool_call:\n    - command: /old/bin/nah hook hermes run\n      timeout: 5\n      managed_by: nah\n    - command: nah hook hermes run\n      timeout: 9\n";
    std::fs::write(unowned_home.join("config.yaml"), unowned_config).unwrap();
    let status = run_lifecycle(home, &unowned_home, &log, &path, "status");
    assert!(!status.status.success(), "{status:?}");
    assert!(String::from_utf8_lossy(&status.stderr).contains("hermes-hook-not-owned"));
    assert!(!String::from_utf8_lossy(&status.stdout).contains("next:"));
    let unowned = run_lifecycle(home, &unowned_home, &log, &path, "install");
    assert!(!unowned.status.success());
    assert!(String::from_utf8_lossy(&unowned.stderr).contains("hermes-hook-not-owned"));
    assert_eq!(
        std::fs::read_to_string(unowned_home.join("config.yaml")).unwrap(),
        unowned_config
    );

    let ambiguous_home = home.join("ambiguous");
    std::fs::create_dir_all(&ambiguous_home).unwrap();
    std::fs::write(
        ambiguous_home.join("config.yaml"),
        "hooks:\n  pre_tool_call:\n    - command: first\n      managed_by: nah\n    - command: second\n      managed_by: nah\n",
    )
    .unwrap();
    let ambiguous = run_lifecycle(home, &ambiguous_home, &log, &path, "install");
    assert!(!ambiguous.status.success());
    assert!(String::from_utf8_lossy(&ambiguous.stderr).contains("hermes-hook-ownership-ambiguous"));

    let symlink_home = home.join("symlink");
    std::fs::create_dir_all(&symlink_home).unwrap();
    let target = home.join("user-config.yaml");
    std::fs::write(&target, "model: user\n").unwrap();
    symlink(&target, symlink_home.join("config.yaml")).unwrap();
    let linked = run_lifecycle(home, &symlink_home, &log, &path, "install");
    assert!(!linked.status.success());
    assert!(String::from_utf8_lossy(&linked.stderr).contains("hermes-hook-symlink-unsupported"));
    assert_eq!(std::fs::read_to_string(target).unwrap(), "model: user\n");
}

#[cfg(unix)]
#[test]
fn install_refuses_an_executable_self_protection_cannot_recognize() {
    let home_temp = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(home_temp.path()).unwrap();
    let home = home.as_path();
    let hermes_home = home.join(".hermes");
    std::fs::create_dir_all(&hermes_home).unwrap();
    let renamed = home.join("nah-v1");
    crate::support::write_test_executable(
        &renamed,
        std::fs::File::open(env!("CARGO_BIN_EXE_nah")).unwrap(),
        0o755,
    );

    let installed = crate::support::isolated_command(&renamed)
        .args(["hook", "hermes", "install", "--fail-closed"])
        .env("HOME", home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("HERMES_HOME")
        .output()
        .unwrap();
    assert!(!installed.status.success(), "{installed:?}");
    assert!(String::from_utf8_lossy(&installed.stderr).contains("nah-executable-name-unsupported"));
    assert!(!hermes_home.join("config.yaml").exists());
    assert!(!hermes_home.join("shell-hooks-allowlist.json").exists());
}

#[cfg(unix)]
#[test]
fn stale_failure_policy_comes_only_from_nah_hook() {
    let home_temp = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(home_temp.path()).unwrap();
    let home = home.as_path();
    let hermes_home = home.join(".hermes-test");
    std::fs::create_dir_all(&hermes_home).unwrap();
    std::fs::write(
        hermes_home.join("config.yaml"),
        "hooks:\n  pre_tool_call:\n    - command: other-hook --fail-closed\n    - command: nah hook hermes run\n      timeout: 5\n      managed_by: nah\n",
    )
    .unwrap();
    let (_, log, path) = fake_hermes(home);

    let stale = run_lifecycle(home, &hermes_home, &log, &path, "status");
    assert!(
        String::from_utf8_lossy(&stale.stdout).contains("detected failure policy: fail-open"),
        "{stale:?}"
    );

    let reinstalled = run_lifecycle(home, &hermes_home, &log, &path, "install");
    assert!(reinstalled.status.success(), "{reinstalled:?}");
    let config = yaml(&hermes_home.join("config.yaml"));
    let hooks = config["hooks"]["pre_tool_call"].as_sequence().unwrap();
    assert_eq!(hooks[0]["command"], "other-hook --fail-closed");
    assert_eq!(
        hooks[1]["command"],
        format!("'{}' hook hermes run", env!("CARGO_BIN_EXE_nah")).as_str()
    );
    assert!(hooks[1].get("fail_closed").is_none());
}
