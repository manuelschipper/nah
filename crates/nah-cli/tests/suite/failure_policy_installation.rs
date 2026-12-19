#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::fs;
use std::path::Path;
use std::process::Command;

fn nah(
    home: &std::path::Path,
    runtime: &str,
    action: &str,
    flag: Option<&str>,
) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_nah"));
    command.args(["hook", runtime, action]);
    if let Some(flag) = flag {
        command.arg(flag);
    }
    // OpenClaw's installer records its plugin through OpenClaw's CLI.
    #[cfg(unix)]
    command.env("PATH", crate::support::openclaw_cli_path(home));
    command
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("CODEX_HOME")
        .env_remove("HERMES_HOME")
        .env_remove("OPENCLAW_HOME")
        .env_remove("OPENCLAW_STATE_DIR")
        .env_remove("OPENCLAW_CONFIG_PATH");
    if action == "uninstall" || flag == Some("--fail-open") {
        crate::support::operator_output(&mut command)
    } else {
        command.output().unwrap()
    }
}

#[test]
fn every_installer_selects_preserves_and_downgrades_failure_policy() {
    let shipped = nah_policy::ShippedGuards::new();
    let total_rules = shipped.rule_ids().len();
    let default_off_rules = shipped
        .rule_ids()
        .iter()
        .filter(|rule| !shipped.on_by_default(rule))
        .count();
    let first_default_off = shipped
        .rule_ids()
        .iter()
        .copied()
        .find(|rule| !shipped.on_by_default(rule))
        .expect("factory defaults leave at least one rule off");

    for runtime in [
        "antigravity",
        "claude",
        "codex",
        "grok",
        "hermes",
        "openclaw",
        "opencode",
        "pi",
    ]
    .into_iter()
    .filter(installation_supported_on_host)
    {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join(".hermes")).unwrap();

        // Install states the policy it wrote, with what it means for a call
        // nah cannot finish checking, including when reinstalling keeps it,
        // and ends with how many rules are off and where to inspect them.
        let installed_policy = |output: &std::process::Output,
                                policy: &str,
                                expected_off: usize| {
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                stdout
                    .lines()
                    .any(|line| line.starts_with(&format!("failure policy: {policy} ("))),
                "{runtime}: {stdout}"
            );
            let last = stdout.lines().last().unwrap_or_default();
            assert!(
                last.contains(&format!("{expected_off} of {total_rules}"))
                    && last.contains("nah guards"),
                "{runtime}: expected off-rules tail line ({expected_off} of {total_rules}), got: {stdout}"
            );
        };
        let default = nah(temp.path(), runtime, "install", None);
        assert!(default.status.success(), "{runtime}: {default:?}");
        installed_policy(&default, "fail-open", default_off_rules);
        let status = nah(temp.path(), runtime, "status", None);
        assert!(
            String::from_utf8_lossy(&status.stdout).contains("failure policy: fail-open"),
            "{runtime}: {status:?}"
        );

        let strict = nah(temp.path(), runtime, "install", Some("--fail-closed"));
        assert!(strict.status.success(), "{runtime}: {strict:?}");
        installed_policy(&strict, "fail-closed", default_off_rules);
        let status = nah(temp.path(), runtime, "status", None);
        assert!(status.status.success(), "{runtime}: {status:?}");
        assert!(
            String::from_utf8_lossy(&status.stdout).contains("failure policy: fail-closed"),
            "{runtime}: {status:?}"
        );

        // Turning a rule on updates the install tail line's off count to match settings.
        let enabled = Command::new(env!("CARGO_BIN_EXE_nah"))
            .args(["rule", "on", first_default_off])
            .env("HOME", temp.path())
            .env("USERPROFILE", temp.path())
            .env_remove("XDG_CONFIG_HOME")
            .output()
            .unwrap();
        assert!(enabled.status.success(), "{runtime}: {enabled:?}");

        let preserved = nah(temp.path(), runtime, "install", None);
        assert!(preserved.status.success(), "{runtime}: {preserved:?}");
        installed_policy(&preserved, "fail-closed", default_off_rules - 1);
        let status = nah(temp.path(), runtime, "status", None);
        assert!(
            String::from_utf8_lossy(&status.stdout).contains("failure policy: fail-closed"),
            "{runtime}: {status:?}"
        );

        for action in [vec!["install", "--fail-open"], vec!["uninstall"]] {
            let refused = Command::new(env!("CARGO_BIN_EXE_nah"))
                .args(["hook", runtime])
                .args(action)
                .env("HOME", temp.path())
                .env("USERPROFILE", temp.path())
                .env_remove("XDG_CONFIG_HOME")
                .output()
                .unwrap();
            assert_eq!(refused.status.code(), Some(4), "{runtime}: {refused:?}");
            let status = nah(temp.path(), runtime, "status", None);
            assert!(
                String::from_utf8_lossy(&status.stdout).contains("failure policy: fail-closed"),
                "{runtime}: {status:?}"
            );
        }

        let downgraded = nah(temp.path(), runtime, "install", Some("--fail-open"));
        assert!(downgraded.status.success(), "{runtime}: {downgraded:?}");
        let status = nah(temp.path(), runtime, "status", None);
        assert!(
            String::from_utf8_lossy(&status.stdout).contains("failure policy: fail-open"),
            "{runtime}: {status:?}"
        );

        let removed = nah(temp.path(), runtime, "uninstall", None);
        assert!(removed.status.success(), "{runtime}: {removed:?}");
    }

    // When `~/.nah/built-ins.json` cannot be read, install reports the read
    // failure rather than falling back to the factory off-rule count.
    let temp = tempfile::tempdir().unwrap();
    fs::create_dir(temp.path().join(".nah")).unwrap();
    fs::write(temp.path().join(".nah/built-ins.json"), "not-json\n").unwrap();
    let installed = nah(temp.path(), "claude", "install", None);
    assert!(installed.status.success(), "{installed:?}");
    let stdout = String::from_utf8_lossy(&installed.stdout);
    let last = stdout.lines().last().unwrap_or_default();
    assert!(last.contains("invalid-shipped-state"), "{stdout}");
    assert!(
        !last.contains(&format!("{default_off_rules} of {total_rules}")),
        "{stdout}"
    );
}

#[test]
fn stale_strict_wiring_is_preserved_for_path_based_installers() {
    for runtime in [
        "antigravity",
        "claude",
        "codex",
        "grok",
        "hermes",
        "openclaw",
        "opencode",
        "pi",
    ]
    .into_iter()
    .filter(installation_supported_on_host)
    {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join(".hermes")).unwrap();
        let strict = nah(temp.path(), runtime, "install", Some("--fail-closed"));
        assert!(strict.status.success(), "{runtime}: {strict:?}");
        let stale_executable = if cfg!(windows) {
            r"C:\old\nah-1.8.0.exe"
        } else {
            "/old/nah-1.8.0"
        };
        assert!(
            rewrite_executable(temp.path(), env!("CARGO_BIN_EXE_nah"), stale_executable) > 0,
            "{runtime}"
        );

        let stale = nah(temp.path(), runtime, "status", None);
        let stale_stdout = String::from_utf8_lossy(&stale.stdout);
        assert!(
            stale_stdout.contains("reinstall required"),
            "{runtime}: {stale:?}"
        );
        assert!(
            stale_stdout.contains("detected failure policy: fail-closed"),
            "{runtime}: {stale:?}"
        );

        assert!(
            stale_stdout.contains(stale_executable),
            "{runtime}: {stale:?}"
        );

        let preserved = nah(temp.path(), runtime, "install", None);
        assert!(preserved.status.success(), "{runtime}: {preserved:?}");
        let output = String::from_utf8_lossy(&preserved.stdout);
        assert!(
            output.contains("replaced older nah hook") && output.contains(stale_executable),
            "{runtime}: {preserved:?}"
        );
        if runtime == "hermes" {
            let approvals: serde_json::Value = serde_json::from_slice(
                &fs::read(temp.path().join(".hermes/shell-hooks-allowlist.json")).unwrap(),
            )
            .unwrap();
            assert_eq!(approvals["approvals"].as_array().unwrap().len(), 2);
            assert!(!approvals.to_string().contains(stale_executable));
        }
        let current = nah(temp.path(), runtime, "status", None);
        assert!(
            String::from_utf8_lossy(&current.stdout).contains("failure policy: fail-closed"),
            "{runtime}: {current:?}"
        );
        assert!(
            String::from_utf8_lossy(&current.stdout).contains("wiring current"),
            "{runtime}: {current:?}"
        );

        assert!(rewrite_executable(temp.path(), env!("CARGO_BIN_EXE_nah"), stale_executable) > 0);
        let removed = nah(temp.path(), runtime, "uninstall", None);
        assert!(removed.status.success(), "{runtime}: {removed:?}");
        if runtime == "hermes" {
            let approvals: serde_json::Value = serde_json::from_slice(
                &fs::read(temp.path().join(".hermes/shell-hooks-allowlist.json")).unwrap(),
            )
            .unwrap();
            assert!(approvals["approvals"].as_array().unwrap().is_empty());
        }
        let absent = nah(temp.path(), runtime, "status", None);
        assert!(
            String::from_utf8_lossy(&absent.stdout).contains("not configured"),
            "{runtime}: {absent:?}"
        );
    }
}

/// OpenClaw's stand-in CLI is a Node script with a POSIX shebang.
fn installation_supported_on_host(runtime: &&str) -> bool {
    if *runtime == "openclaw" {
        #[cfg(unix)]
        return crate::support::interpreter_available("node");
        #[cfg(not(unix))]
        return false;
    }
    !cfg!(windows) || !matches!(*runtime, "hermes" | "opencode")
}

fn rewrite_executable(directory: &Path, from: &str, to: &str) -> usize {
    let mut changed = 0;
    for entry in fs::read_dir(directory).unwrap().filter_map(Result::ok) {
        let path = entry.path();
        if path.is_dir() {
            changed += rewrite_executable(&path, from, to);
        } else if let Ok(contents) = fs::read_to_string(&path) {
            let escaped = |path: &str| {
                let literal = serde_json::to_string(path).unwrap();
                literal[1..literal.len() - 1].to_owned()
            };
            let rewritten = contents
                .replace(&escaped(from), &escaped(to))
                .replace(from, to);
            if rewritten != contents {
                fs::write(path, rewritten).unwrap();
                changed += 1;
            }
        }
    }
    changed
}
