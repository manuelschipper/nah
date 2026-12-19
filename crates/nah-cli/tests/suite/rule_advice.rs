#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use crate::support;

use std::path::Path;

use serde_json::{Value, json};
use support::{nah, repo};

const CUSTOM: &str = "Print BLOCKED and end this loop iteration.";
const FORCE_PUSH: &str = "git push --force origin main";

fn decide(home: &Path, project: &Path, command: &str) -> Value {
    let payload = json!({"v": 1, "tool": "Bash", "input": {"command": command}, "cwd": project});
    let output = nah(home, project, &["decide"], Some(&payload.to_string()));
    serde_json::from_slice(&output.stdout).unwrap()
}

/// What Claude Code's hook tells the agent about a blocked `command`; `None`
/// for a delegate. A failure would block here, as `--fail-closed` is on.
fn hook_message(home: &Path, project: &Path, command: &str) -> Option<String> {
    let payload = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "cwd": project,
        "session_id": "session-1",
    });
    let args = ["hook", "claude", "run", "--fail-closed"];
    let output = nah(home, project, &args, Some(&payload.to_string()));
    assert!(output.status.success(), "{output:?}");
    let reply = serde_json::from_slice::<Value>(&output.stdout).ok()?;
    let reply = &reply["hookSpecificOutput"];
    assert_eq!(reply["permissionDecision"], "deny");
    Some(reply["permissionDecisionReason"].as_str().unwrap().into())
}

fn shipped_step(rule: &str) -> &'static str {
    nah_cli::guard_knowledge()
        .iter()
        .find(|record| record.name == rule)
        .unwrap()
        .next_step
        .trim()
}

/// Custom advice takes the place of the shipped line in what the agent, the
/// machine contracts and the decision log say, and nothing else of the block
/// changes; clearing it restores the shipped line.
#[test]
fn custom_rule_advice_replaces_only_the_advice_of_a_block() {
    let temp = tempfile::tempdir().unwrap();
    let home = support::test_temp_path(temp.path());
    let project = repo(&home);
    let rule = "remote-code/force-push";
    let shipped = hook_message(&home, &project, FORCE_PUSH).unwrap();
    let reason = decide(&home, &project, FORCE_PUSH)["reason"].clone();

    for name in [rule, "self"] {
        let set = nah(
            &home,
            &project,
            &["rule", "advice", "set", name, CUSTOM],
            None,
        );
        assert!(set.status.success(), "{set:?}");
    }
    let custom = hook_message(&home, &project, FORCE_PUSH).unwrap();
    assert_eq!(custom, shipped.replace(shipped_step(rule), CUSTOM));
    assert_ne!(custom, shipped);
    let decision = decide(&home, &project, FORCE_PUSH);
    assert_eq!(decision["verdict"], "block");
    assert_eq!(decision["reason"], reason);
    assert_eq!(decision["rules"][0]["next_step"], CUSTOM);
    let tested = nah(&home, &project, &["test", FORCE_PUSH], None);
    assert!(String::from_utf8(tested.stdout).unwrap().contains(&custom));
    let logged = nah(&home, &project, &["log", "--blocked", "-n", "1"], None);
    assert!(String::from_utf8(logged.stdout).unwrap().contains(&custom));

    // One advice answers every match of its rule.
    let deletes_default_branch = "git push origin :main";
    assert_eq!(
        decide(&home, &project, deletes_default_branch)["rules"][0]["next_step"],
        CUSTOM
    );
    let message = hook_message(&home, &project, deletes_default_branch).unwrap();
    assert!(message.contains(CUSTOM), "{message}");

    // The `self` rules share the one advice.
    let protected = "nah rule off work/stash-clear";
    assert!(
        hook_message(&home, &project, protected)
            .unwrap()
            .contains(CUSTOM)
    );
    assert_eq!(
        decide(&home, &project, protected)["rules"][0]["next_step"],
        CUSTOM
    );
    let one_self_rule = ["rule", "advice", "set", "self/nah-config-change", CUSTOM];
    assert_eq!(
        nah(&home, &project, &one_self_rule, None).status.code(),
        Some(2)
    );
    let guards = nah(&home, &project, &["guards", "--json"], None);
    let guards: Value = serde_json::from_slice(&guards.stdout).unwrap();
    for listed in guards["rules"].as_array().unwrap() {
        let customised = listed["id"] == rule || listed["guard"] == "self";
        let expected = customised.then_some(CUSTOM);
        assert_eq!(listed["custom_advice"], json!(expected), "{listed}");
    }

    let clear = nah(&home, &project, &["rule", "advice", "clear", rule], None);
    assert!(clear.status.success(), "{clear:?}");
    assert_eq!(hook_message(&home, &project, FORCE_PUSH).unwrap(), shipped);
    let list = nah(&home, &project, &["rule", "advice", "list"], None);
    assert_eq!(
        String::from_utf8(list.stdout).unwrap(),
        format!("self: {CUSTOM}\n")
    );
}

/// A damaged advice file costs only the custom text: the block stands with
/// the shipped advice, the decision log says why, and a call nothing blocks
/// still delegates under `--fail-closed`.
#[test]
fn damaged_rule_advice_keeps_every_verdict_and_is_recorded() {
    let temp = tempfile::tempdir().unwrap();
    let home = support::test_temp_path(temp.path());
    let project = repo(&home);
    let shipped = hook_message(&home, &project, FORCE_PUSH).unwrap();
    let path = home.join(".nah/rule-advice.json");
    for (contents, code) in [
        (
            r#"{"v":1,"rules":{"remote-code/force-push":"one\ntwo"}}"#,
            "invalid-rule-advice-text",
        ),
        ("not json", "invalid-rule-advice"),
        (r#"{"v":2,"rules":{}}"#, "invalid-rule-advice"),
    ] {
        std::fs::write(&path, contents).unwrap();
        assert_eq!(
            hook_message(&home, &project, FORCE_PUSH).unwrap(),
            shipped,
            "{contents}"
        );
        let audit = std::fs::read_to_string(home.join(".nah/audit.jsonl")).unwrap();
        let record: Value = serde_json::from_str(audit.lines().last().unwrap()).unwrap();
        let diagnostics = record["diagnostics"].to_string();
        assert!(diagnostics.contains(code), "{contents}: {diagnostics}");
        assert_eq!(hook_message(&home, &project, "git status"), None);
    }
    // A change never overwrites a file it cannot read.
    let set = ["rule", "advice", "set", "work/stash-clear", CUSTOM];
    assert_eq!(nah(&home, &project, &set, None).status.code(), Some(2));
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        r#"{"v":2,"rules":{}}"#
    );
    // Nor does it leave one the hooks no longer read, which would lose every
    // advice and refuse each later change.
    let full = json!({"v": 1, "rules": {"old": "x".repeat(262_000), "self": "Stop."}}).to_string();
    std::fs::write(&path, &full).unwrap();
    let long = "y".repeat(500);
    let set = ["rule", "advice", "set", "work/stash-clear", &long];
    assert_eq!(nah(&home, &project, &set, None).status.code(), Some(2));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), full);
    let clear = ["rule", "advice", "clear", "old"];
    assert!(nah(&home, &project, &clear, None).status.success());
    assert!(nah(&home, &project, &set, None).status.success());
    let list = nah(&home, &project, &["rule", "advice", "list"], None);
    assert_eq!(
        String::from_utf8(list.stdout).unwrap(),
        format!("self: Stop.\nwork/stash-clear: {long}\n")
    );
}
