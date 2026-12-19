#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use crate::support;

use std::io::Write;
use std::process::Stdio;

use nah_proto::decision::Verdict;
use serde_json::json;
use support::repo;

#[test]
fn decide_command_emits_machine_json_and_verdict_exit_codes() {
    let temp = tempfile::tempdir().unwrap();
    // macOS temp directories sit under a symlinked /var, and nah resolves
    // paths before matching them
    let root = support::test_temp_path(temp.path());
    let repo = repo(&root);
    // The secret file the read below must not disclose.
    std::fs::write(repo.join(".env"), "FAKE_KEY=not-a-real-secret\n").unwrap();
    for (path, expected_code, expected_verdict) in [
        ("src/lib.rs", 2, Verdict::Delegate),
        (".env", 1, Verdict::Block),
    ] {
        let input = json!({
            "v": 1,
            "tool": "Read",
            "input": {"file_path": path},
            "cwd": repo,
        });
        let mut child = support::nah_command()
            .arg("decide")
            .env("HOME", &root)
            .env("USERPROFILE", &root)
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
        let result = child.wait_with_output().unwrap();
        assert_eq!(result.status.code(), Some(expected_code));
        let output: support::DecideReply = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(output.verdict(), expected_verdict);

        // `nah test --tool` dry-runs the same call to the same decision.
        let tested = support::nah_command()
            .args(["test", "--json", "--tool", "Read", "--args-json"])
            .arg(json!({"file_path": path}).to_string())
            .current_dir(&repo)
            .env("HOME", &root)
            .env("USERPROFILE", &root)
            .env_remove("XDG_CONFIG_HOME")
            .output()
            .unwrap();
        assert_eq!(tested.status.code(), Some(0), "{tested:?}");
        let tested: serde_json::Value = serde_json::from_slice(&tested.stdout).unwrap();
        let decided: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        for field in [
            "verdict",
            "coverage",
            "reason",
            "policy_attributions",
            "cause",
        ] {
            assert_eq!(tested["decision"][field], decided[field], "{path}: {field}");
        }
        assert_eq!(tested["failures"], decided["failures"], "{path}");
    }
}

#[test]
fn parser_bounds_emit_verdicts_and_block_unread_nests() {
    let temp = tempfile::tempdir().unwrap();
    // macOS temp directories sit under a symlinked /var, and nah resolves
    // paths before matching them
    let root = support::test_temp_path(temp.path());
    let repo = repo(&root);
    let oversized = format!("echo {}", "a".repeat(1024 * 1024));
    let too_complex = (0..20_000).map(|_| ":").collect::<Vec<_>>().join(" && ");
    // A command past the input byte limit is never analyzed, so it blocks;
    // an incomplete analysis keeps the effects it established and delegates.
    // `nah decide` types why a check stopped, so no tool greps the warning;
    // a limit on gathering evidence is ordinary partial coverage.
    for (command, expected_reason, expected, cause, failures) in [
        (
            &oversized,
            "input-byte-limit",
            Verdict::Block,
            Some("unfinished-check"),
            &["input-byte-limit"][..],
        ),
        (
            &too_complex,
            "analysis is incomplete",
            Verdict::Delegate,
            None,
            &[],
        ),
    ] {
        let input = json!({
            "v": 1,
            "tool": "Bash",
            "input": {"command": command},
            "cwd": repo,
        });
        let mut child = support::nah_command()
            .arg("decide")
            .env("HOME", &root)
            .env("USERPROFILE", &root)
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
        let result = child.wait_with_output().unwrap();
        // `code()` is None when a signal ended the process, so this also
        // asserts that nah still exits with a documented verdict code.
        let code = if expected == Verdict::Block { 1 } else { 2 };
        assert_eq!(result.status.code(), Some(code), "{expected_reason}");
        let output: support::DecideReply = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(output.verdict(), expected);
        assert_eq!(output.cause(), cause, "{expected_reason}");
        assert!(output.rules().is_empty(), "{expected_reason}");
        assert_eq!(
            output
                .failures()
                .iter()
                .map(|failure| failure.code.as_str())
                .collect::<Vec<_>>(),
            failures,
            "{expected_reason}"
        );
        let warning = String::from_utf8(result.stderr).unwrap();
        assert!(
            warning.contains(expected_reason),
            "{expected_reason}: {warning}"
        );
    }

    // 8000 nested groups is 40 KB and used to overflow the parser's stack,
    // which ended `nah` on a signal with no verdict at all. The engine keeps
    // the trailing root deletion outside the unread nest, so this
    // asserts both that nah exits with a documented verdict code (never None)
    // and that the proven `rm -rf /` still reaches a guard.
    let nested = format!("{}true{}; rm -rf /", "{ ".repeat(8000), "; }".repeat(8000));
    let input = json!({
        "v": 1,
        "tool": "Bash",
        "input": {"command": &nested},
        "cwd": repo,
    });
    let mut child = support::nah_command()
        .arg("decide")
        .env("HOME", &root)
        .env("USERPROFILE", &root)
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
    let result = child.wait_with_output().unwrap();
    assert_eq!(result.status.code(), Some(1));
    let output: support::DecideReply = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(output.verdict(), Verdict::Block);
    assert!(
        output
            .rules()
            .iter()
            .any(|rule| rule.id == "machine/system-files-modify")
    );

    let result = support::nah_command()
        .arg("test")
        .arg(&nested)
        .current_dir(&repo)
        .env("HOME", &root)
        .env("USERPROFILE", &root)
        .env_remove("XDG_CONFIG_HOME")
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(0));
    let rendered = String::from_utf8(result.stdout).unwrap();
    assert!(rendered.starts_with("verdict: block\n"), "{rendered}");

    let wrapped = format!("bash -c '{}true{}'", "{ ".repeat(8000), "; }".repeat(8000));
    let result = support::nah_command()
        .arg("test")
        .arg(wrapped)
        .current_dir(&repo)
        .env("HOME", &root)
        .env("USERPROFILE", &root)
        .env_remove("XDG_CONFIG_HOME")
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(0));
    let rendered = String::from_utf8(result.stdout).unwrap();
    assert!(rendered.starts_with("verdict: block\n"), "{rendered}");
}
