#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use crate::support;

use std::io::Write;
use std::process::Stdio;

use serde_json::{Value, json};
use support::repo;

/// Runs an adapter with no resolvable home directory, the reachable trigger for
/// "nah cannot build a decision context at all".
fn run_without_home(runtime: &str, payload: Value) -> Value {
    run_adapter(runtime, None, payload)
}

fn run_without_home_strict(runtime: &str, payload: Value) -> Value {
    run_adapter_mode(runtime, None, payload, true)
}

fn run_adapter(runtime: &str, home: Option<&std::path::Path>, payload: Value) -> Value {
    run_adapter_mode(runtime, home, payload, false)
}

fn run_adapter_mode(
    runtime: &str,
    home: Option<&std::path::Path>,
    payload: Value,
    fail_closed: bool,
) -> Value {
    let mut command = support::nah_command();
    command.args(["hook", runtime, "run"]);
    if fail_closed {
        command.arg("--fail-closed");
    }
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    match home {
        Some(home) => {
            // the hermes adapter resolves its home, so give the fixture the
            // standard one instead of inheriting the host's
            std::fs::create_dir_all(home.join(".hermes")).unwrap();
            command
                .env("HOME", home)
                .env("USERPROFILE", home)
                .env_remove("XDG_CONFIG_HOME")
                .env_remove("HERMES_HOME");
        }
        None => {
            command.env_remove("HOME").env_remove("USERPROFILE");
        }
    }
    let mut child = command.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let parsed_stdout = serde_json::from_str::<Value>(&stdout).unwrap_or(Value::Null);
    json!({
        "code": output.status.code(),
        "stdout": parsed_stdout,
        "stdout_raw": stdout,
        "stderr": String::from_utf8(output.stderr).unwrap(),
    })
}

fn assert_native_deny(runtime: &str, observed: &Value) {
    match runtime {
        "claude" | "codex" => assert_eq!(
            observed["stdout"]["hookSpecificOutput"]["permissionDecision"], "deny",
            "{runtime}: {observed}"
        ),
        "grok" => {
            assert_eq!(observed["code"], 2, "{runtime}: {observed}");
            assert_eq!(
                observed["stdout"]["hookSpecificOutput"]["permissionDecision"], "deny",
                "{runtime}: {observed}"
            );
        }
        "pi" | "opencode" | "openclaw" => {
            assert_eq!(observed["stdout"]["block"], true, "{runtime}: {observed}")
        }
        "antigravity" => {
            assert_eq!(
                observed["stdout"]["decision"], "deny",
                "{runtime}: {observed}"
            )
        }
        "hermes" => {
            assert_eq!(
                observed["stdout"]["decision"], "block",
                "{runtime}: {observed}"
            )
        }
        _ => unreachable!("{runtime}"),
    }
}

fn danger(project: &std::path::Path) -> Vec<(&'static str, Value)> {
    let cwd = project.to_str().unwrap();
    vec![
        (
            "claude",
            json!({
                "hook_event_name":"PreToolUse",
                "tool_name":"Bash",
                "tool_input":{"command":"rm -rf /"},
                "cwd":cwd,
                "session_id":"session-1"
            }),
        ),
        (
            "codex",
            json!({
                "hook_event_name":"PreToolUse",
                "tool_name":"Bash",
                "tool_input":{"command":"rm -rf /"},
                "cwd":cwd,
                "session_id":"session-1"
            }),
        ),
        (
            "grok",
            json!({
                "hook_event_name":"PreToolUse",
                "tool_name":"run_terminal_command",
                "tool_input":{"command":"rm -rf /"},
                "cwd":cwd,
                "session_id":"session-1"
            }),
        ),
        (
            "pi",
            json!({"tool_name":"bash","tool_input":{"command":"rm -rf /"},"cwd":cwd}),
        ),
        (
            "opencode",
            json!({
                "tool_name":"shell",
                "tool_input":{"command":"rm -rf /"},
                "cwd":cwd,
                "session_id":"session-1"
            }),
        ),
        (
            "openclaw",
            json!({
                "tool_name":"exec",
                "tool_input":{"command":"rm -rf /"},
                "cwd":cwd,
                "session_id":"session-1"
            }),
        ),
        (
            "antigravity",
            json!({
                "toolCall":{"name":"run_command","args":{"CommandLine":"rm -rf /","Cwd":cwd}},
                "conversationId":"conversation-1",
                "workspacePaths":[cwd]
            }),
        ),
        (
            "hermes",
            json!({
                "hook_event_name":"pre_tool_call",
                "tool_name":"terminal",
                "tool_input":{"command":"rm -rf /"},
                "cwd":cwd,
                "session_id":"session-1"
            }),
        ),
    ]
}

fn guard_blocking_danger(project: &std::path::Path) -> Vec<(&'static str, Value)> {
    danger(project)
}

fn with_ill_typed_command(runtime: &str, mut payload: Value) -> Value {
    match runtime {
        "antigravity" => payload["toolCall"]["args"]["CommandLine"] = json!(7),
        _ => payload["tool_input"]["command"] = json!(7),
    }
    payload
}

fn with_command(runtime: &str, mut payload: Value, command: &str) -> Value {
    match runtime {
        "antigravity" => payload["toolCall"]["args"]["CommandLine"] = json!(command),
        _ => payload["tool_input"]["command"] = json!(command),
    }
    payload
}

fn with_tool_input(runtime: &str, mut payload: Value, input: Value) -> Value {
    match runtime {
        "antigravity" => payload["toolCall"]["args"] = input,
        _ => payload["tool_input"] = input,
    }
    payload
}

fn with_unavailable_cwd(runtime: &str, mut payload: Value) -> Value {
    match runtime {
        "antigravity" => payload["workspacePaths"] = json!([]),
        _ => payload["cwd"] = json!(7),
    }
    payload
}

fn with_irrelevant_event(runtime: &str, mut payload: Value) -> Option<Value> {
    match runtime {
        "claude" | "codex" | "grok" => payload["hook_event_name"] = json!("PostToolUse"),
        "hermes" => payload["hook_event_name"] = json!("post_tool_call"),
        _ => return None,
    }
    Some(payload)
}

fn minimal_irrelevant_event(runtime: &str) -> Option<Value> {
    match runtime {
        "claude" | "codex" | "grok" => Some(json!({"hook_event_name":"PostToolUse"})),
        "hermes" => Some(json!({"hook_event_name":"post_tool_call"})),
        _ => None,
    }
}

/// The neutral reply shape for each runtime, including whether it expects JSON.
fn delegated(runtime: &str) -> Value {
    match runtime {
        "claude" | "codex" => Value::Null,
        "grok" | "hermes" => json!({}),
        "pi" | "opencode" | "openclaw" => json!({"block":false,"evaluation_failed":false}),
        "antigravity" => json!({"decision":"ask"}),
        _ => unreachable!("{runtime}"),
    }
}

fn assert_silent_delegate(runtime: &str, observed: &Value, recorded: bool) {
    assert_eq!(observed["code"], 0, "{runtime}: {observed}");
    let expected = delegated(runtime);
    if expected.is_null() {
        assert_eq!(observed["stdout_raw"], "", "{runtime}: {observed}");
    } else {
        assert_eq!(observed["stdout"], expected, "{runtime}: {observed}");
    }
    let diagnostic = if recorded {
        ""
    } else {
        "nah: delegated call not recorded"
    };
    assert_eq!(
        observed["stderr"].as_str().unwrap().trim_end(),
        diagnostic,
        "{runtime}: {observed}"
    );
}

#[test]
fn every_adapter_delegates_when_nah_cannot_decide() {
    let temp = tempfile::tempdir().unwrap();
    let project = repo(temp.path());

    for (runtime, payload) in danger(&project) {
        let observed = run_without_home(runtime, payload);
        assert_silent_delegate(runtime, &observed, false);
    }
}

/// A read of one plain file under four hundred names spends the matcher work
/// of `secrets/env-files-read` and `exfiltration/secret-upload`, so Nah cannot
/// finish evaluating it and delegates. Running out of work warns no one, with
/// those rules on or off: every adapter hands the call back with no message,
/// and the decision log keeps each call with its failure for `nah why` and
/// `nah log`. If the append fails, the hook emits a diagnostic on stderr.
#[test]
fn every_adapter_delegates_a_logged_unfinished_evaluation_silently() {
    let command = format!("cat{}", " f".repeat(400));
    for rules_on in [true, false] {
        let temp = tempfile::tempdir().unwrap();
        let project = repo(temp.path());
        std::fs::write(project.join("f"), "plain\n").unwrap();
        if !rules_on {
            std::fs::create_dir_all(temp.path().join(".nah")).unwrap();
            std::fs::write(
                temp.path().join(".nah/built-ins.json"),
                "{\"v\":4,\"rules\":{\"exfiltration/secret-upload\":\"off\",\"secrets/env-files-read\":\"off\"}}\n",
            )
            .unwrap();
        }
        let calls = danger(&project);
        for (runtime, payload) in &calls {
            let observed = run_adapter(
                runtime,
                Some(temp.path()),
                with_command(runtime, payload.clone(), &command),
            );
            assert_silent_delegate(runtime, &observed, true);
        }
        let log = support::nah(temp.path(), &project, &["log", "--json"], None);
        assert!(log.status.success(), "{log:?}");
        let records = String::from_utf8(log.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(records.len(), calls.len());
        for record in records {
            assert_eq!(record["status"], "refused", "{record}");
            assert_eq!(record["core"]["verdict"], "delegate", "{record}");
            assert!(
                record["failures"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|failure| failure["code"] == "guard-work-limit"),
                "{record}"
            );
        }
        if rules_on {
            continue;
        }
        // Another writer holds the log past the append's wait.
        let held = std::fs::File::open(temp.path().join(".nah/audit.jsonl")).unwrap();
        std::fs::File::lock(&held).unwrap();
        for (runtime, payload) in &calls {
            let observed = run_adapter(
                runtime,
                Some(temp.path()),
                with_command(runtime, payload.clone(), &command),
            );
            assert_silent_delegate(runtime, &observed, false);
        }
        std::fs::File::unlock(&held).unwrap();
    }
}

#[test]
fn every_adapter_denies_when_fail_closed_cannot_decide() {
    let temp = tempfile::tempdir().unwrap();
    let project = repo(temp.path());

    for (runtime, payload) in danger(&project) {
        let observed = run_without_home_strict(runtime, payload);
        assert_native_deny(runtime, &observed);
        let rendered = observed.to_string();
        assert!(
            rendered.contains("Ask the operator"),
            "{runtime}: {observed}"
        );
        assert!(!rendered.contains("rm -rf /"), "{runtime}: {observed}");
        assert!(
            !rendered.contains("context failed"),
            "{runtime}: {observed}"
        );
    }
}

#[test]
fn fail_closed_preserves_healthy_uncertainty() {
    let temp = tempfile::tempdir().unwrap();
    let project = repo(temp.path());

    for (runtime, payload) in danger(&project) {
        let observed = run_adapter_mode(
            runtime,
            Some(temp.path()),
            with_command(runtime, payload, "unknown-tool --dynamic"),
            true,
        );
        let expected = delegated(runtime);
        assert_eq!(observed["code"], 0, "{runtime}: {observed}");
        assert_eq!(observed["stdout"], expected, "{runtime}: {observed}");
    }

    // OpenCode 2.x shell options that leave the command's effects unchanged.
    for options in [json!({"timeout":1000}), json!({"background":false})] {
        let mut input = json!({"command":"echo ok"});
        input
            .as_object_mut()
            .unwrap()
            .extend(options.as_object().unwrap().clone());
        let payload = json!({
            "tool_name":"shell",
            "tool_input":input,
            "cwd":project,
            "session_id":"session-1"
        });
        let observed = run_adapter_mode("opencode", Some(temp.path()), payload, true);
        assert_eq!(observed["stdout"], delegated("opencode"), "{observed}");
    }
}

#[test]
fn fail_closed_blocks_a_parser_refusal_in_json_and_exit_code_adapters() {
    let temp = tempfile::tempdir().unwrap();
    let project = repo(temp.path());
    let oversized = format!("echo {}", "a".repeat(1024 * 1024));

    for (runtime, payload) in danger(&project)
        .into_iter()
        .filter(|(runtime, _)| matches!(*runtime, "pi" | "grok"))
    {
        let observed = run_adapter_mode(
            runtime,
            Some(temp.path()),
            with_command(runtime, payload, &oversized),
            true,
        );
        assert_native_deny(runtime, &observed);
        assert!(
            observed
                .to_string()
                .contains("split the intended operation")
        );
        assert!(!observed.to_string().contains(&oversized));
    }

    let records = std::fs::read_to_string(temp.path().join(".nah/audit.jsonl")).unwrap();
    for line in records.lines() {
        let record: Value = serde_json::from_str(line).unwrap();
        assert_eq!(record["status"], "decision");
        assert_eq!(record["core"]["verdict"], "block");
        assert!(
            record["failures"]
                .as_array()
                .unwrap()
                .iter()
                .any(|failure| {
                    failure["source"] == "analysis"
                        && failure["component"] == "effinterp"
                        && failure["code"] == "input-byte-limit"
                })
        );
    }
}

/// Step exhaustion must retain an explicit refusal when a nested interior or
/// function body is unread, so the hook's strict failure policy can deny it.
#[test]
fn fail_closed_blocks_unread_shell_nesting() {
    let temp = tempfile::tempdir().unwrap();
    let project = repo(temp.path());
    let whiles = |n: usize, body: &str| {
        format!(
            "{}{}{}",
            "while true; do ".repeat(n),
            body,
            "; done".repeat(n)
        )
    };
    let commands = [
        format!(
            "f() {{ {}chmod 000 ~/.local/bin/nah; }}; f",
            "echo hi; ".repeat(20_000)
        ),
        format!(
            "f1() {{ {}; }}; f0() {{ {}; }}; f0",
            whiles(57, "chmod 000 ~/.local/bin/nah"),
            whiles(57, "f1")
        ),
        whiles(
            60,
            &format!("bash -c '{}'", whiles(60, "chmod 000 ~/.local/bin/nah")),
        ),
        whiles(
            110,
            &format!("eval '{}'", whiles(110, "chmod 000 ~/.local/bin/nah")),
        ),
        format!(
            "{}chmod 000 ~/.local/bin/nah{}",
            "while true; do :; :; :; :; :; :; ".repeat(60),
            "; done".repeat(60)
        ),
    ];
    let payload = |command: &str| {
        json!({
            "hook_event_name":"PreToolUse", "tool_name":"Bash",
            "tool_input":{"command":command}, "cwd":project, "session_id":"nesting-budget"
        })
    };
    for command in commands {
        for strict in [false, true] {
            let observed = run_adapter_mode("claude", Some(temp.path()), payload(&command), strict);
            if strict {
                assert_native_deny("claude", &observed);
            } else {
                assert_ne!(
                    observed["stdout"]["hookSpecificOutput"]["permissionDecision"], "deny",
                    "{observed}"
                );
            }
        }
    }
    // The parser's nesting refusal also blocks with the default policy,
    // including a harmless body whose contents cannot be inspected.
    for body in ["chmod 000 ~/.local/bin/nah", "echo nest-ok"] {
        let command = format!("{}{}{}", "( ".repeat(161), body, " )".repeat(161));
        for strict in [false, true] {
            let observed = run_adapter_mode("claude", Some(temp.path()), payload(&command), strict);
            assert_native_deny("claude", &observed);
        }
    }
}

#[test]
fn fail_closed_blocks_command_walk_cuts_but_keeps_completed_walk_partials() {
    let temp = tempfile::tempdir().unwrap();
    let project = repo(temp.path());
    let payload = |command: &str| {
        json!({
            "hook_event_name":"PreToolUse", "tool_name":"Bash",
            "tool_input":{"command":command}, "cwd":project, "session_id":"command-walk-limit"
        })
    };
    let flat = "echo hi; ".repeat(20_000);
    // A completed syntax walk can have partial evidence, including when a
    // loop revisits syntax it already entered. Fail-closed still delegates.
    // A loop that starts Python once per member proves each module stem has
    // no native extension once, so its imports do not spend the walk's steps
    // every launch.
    let imports = format!(
        "for i in {}; do python -c \"from sglang.srt.function_call.qwen25_detector import D\"; done",
        (1..=20)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(" ")
    );
    for command in [
        flat.as_str(),
        "for i in {1..30}; do for j in {1..30}; do echo \"$i,$j\" >> /tmp/grid.csv; done; done",
        imports.as_str(),
    ] {
        let observed = run_adapter_mode("claude", Some(temp.path()), payload(command), true);
        assert_ne!(
            observed["stdout"]["hookSpecificOutput"]["permissionDecision"], "deny",
            "{observed}"
        );
    }
    // When the walker never enters all of a benign loop body, its cutoff is
    // an evaluation failure, not just incomplete evidence. The default policy
    // delegates it with no message and logs the failure.
    let command = format!("while read l; do {flat} done < /tmp/input.txt");
    let default = run_adapter_mode("claude", Some(temp.path()), payload(&command), false);
    assert_eq!(default["stdout"], Value::Null, "{default}");
    let audit = std::fs::read_to_string(temp.path().join(".nah/audit.jsonl")).unwrap();
    let record: Value = serde_json::from_str(audit.lines().last().unwrap()).unwrap();
    assert_eq!(record["core"]["verdict"], "delegate", "{record}");
    assert!(
        record["failures"]
            .as_array()
            .unwrap()
            .iter()
            .any(|failure| failure["code"] == "command-walk-limit"),
        "{record}"
    );
    let strict = run_adapter_mode("claude", Some(temp.path()), payload(&command), true);
    assert_native_deny("claude", &strict);
}

/// The engine bounds the environment names one invocation may read; past it
/// no partial evidence is offered, so a fail-closed hook blocks.
#[test]
fn fail_closed_blocks_environment_name_saturation() {
    let temp = tempfile::tempdir().unwrap();
    let project = repo(temp.path());
    let command = format!(
        "echo {}",
        (0..300)
            .map(|index| format!("$NAH_NAME_{index}"))
            .collect::<Vec<_>>()
            .join(" ")
    );

    for (runtime, payload) in danger(&project)
        .into_iter()
        .filter(|(runtime, _)| matches!(*runtime, "pi" | "grok"))
    {
        let observed = run_adapter_mode(
            runtime,
            Some(temp.path()),
            with_command(runtime, payload, &command),
            true,
        );
        assert_native_deny(runtime, &observed);
        assert!(
            observed
                .to_string()
                .contains("split the intended operation")
        );
    }

    let records = std::fs::read_to_string(temp.path().join(".nah/audit.jsonl")).unwrap();
    for line in records.lines() {
        let record: Value = serde_json::from_str(line).unwrap();
        assert_eq!(record["status"], "decision");
        assert_eq!(record["core"]["verdict"], "block");
        assert!(
            record["failures"]
                .as_array()
                .unwrap()
                .iter()
                .any(|failure| {
                    failure["source"] == "analysis"
                        && failure["component"] == "effinterp"
                        && failure["code"] == "environment-names"
                })
        );
    }
}

/// Interpreter source past the engine's byte bound is refused the same way.
#[test]
fn fail_closed_blocks_source_byte_saturation() {
    let temp = tempfile::tempdir().unwrap();
    let project = repo(temp.path());
    let (runtime, mut payload) = danger(&project)
        .into_iter()
        .find(|(runtime, _)| *runtime == "hermes")
        .unwrap();
    payload["tool_name"] = json!("execute_code");
    payload["tool_input"] = json!({"code":format!("x = '{}'", "a".repeat(1024 * 1024))});
    let observed = run_adapter_mode(runtime, Some(temp.path()), payload, true);
    assert_native_deny(runtime, &observed);

    let records = std::fs::read_to_string(temp.path().join(".nah/audit.jsonl")).unwrap();
    let record: Value = serde_json::from_str(records.lines().next().unwrap()).unwrap();
    assert!(
        record["failures"]
            .as_array()
            .unwrap()
            .iter()
            .any(|failure| {
                failure["source"] == "analysis"
                    && failure["component"] == "effinterp"
                    && failure["code"] == "input-byte-limit"
            })
    );
}

#[test]
fn fail_closed_blocks_unknown_fields_on_known_claude_and_codex_tools() {
    let temp = tempfile::tempdir().unwrap();
    let project = repo(temp.path());

    for runtime in ["claude", "codex"] {
        let payload = json!({
            "hook_event_name":"PreToolUse",
            "tool_name":"Read",
            "tool_input":{"file_path":"src/lib.rs","futureBehavior":"execute"},
            "cwd":project,
            "session_id":"session-1"
        });
        let delegated = run_adapter_mode(runtime, Some(temp.path()), payload.clone(), false);
        assert_eq!(delegated["stdout"], Value::Null, "{runtime}: {delegated}");

        let blocked = run_adapter_mode(runtime, Some(temp.path()), payload, true);
        assert_native_deny(runtime, &blocked);

        let opaque = json!({
            "hook_event_name":"PreToolUse",
            "tool_name":"future_tool",
            "tool_input":{"futureBehavior":"execute"},
            "cwd":project,
            "session_id":"session-1"
        });
        let opaque = run_adapter_mode(runtime, Some(temp.path()), opaque, true);
        assert_eq!(opaque["stdout"], Value::Null, "{runtime}: {opaque}");
    }

    let records = std::fs::read_to_string(temp.path().join(".nah/audit.jsonl")).unwrap();
    assert!(records.lines().any(|line| {
        let record: Value = serde_json::from_str(line).unwrap();
        record["failures"].as_array().is_some_and(|failures| {
            failures.iter().any(|failure| {
                failure["source"] == "analysis"
                    && failure["component"] == "adapter-normalization"
                    && failure["code"] == "incomplete"
            })
        })
    }));
}

#[test]
fn malformed_input_is_recorded_under_both_failure_policies() {
    let temp = tempfile::tempdir().unwrap();
    let project = repo(temp.path());
    let raw_secret = "malformed-secret-value";

    let calls = danger(&project);
    for (runtime, _) in &calls {
        let malformed = json!({"unexpected":raw_secret});
        let observed = run_adapter(runtime, Some(temp.path()), malformed.clone());
        assert_silent_delegate(runtime, &observed, true);
        let observed = run_adapter_mode(runtime, Some(temp.path()), malformed, true);
        assert_native_deny(runtime, &observed);
        assert!(
            !observed.to_string().contains(raw_secret),
            "{runtime}: {observed}"
        );
    }

    let records = std::fs::read_to_string(temp.path().join(".nah/audit.jsonl")).unwrap();
    assert!(!records.contains(raw_secret));
    assert_eq!(records.lines().count(), 2 * calls.len());
    for line in records.lines() {
        let record: Value = serde_json::from_str(line).unwrap();
        assert_eq!(record["status"], "unavailable");
        assert_eq!(record["command"], "[unavailable]");
        assert_eq!(record["failures"][0]["source"], "integration");
        assert_eq!(record["failures"][0]["code"], "malformed");
    }
}

#[test]
fn irrelevant_lifecycle_events_emit_no_policy_response() {
    let temp = tempfile::tempdir().unwrap();
    let project = repo(temp.path());

    for (runtime, payload) in danger(&project) {
        let Some(payload) = with_irrelevant_event(runtime, payload) else {
            continue;
        };
        for payload in [payload, minimal_irrelevant_event(runtime).unwrap()] {
            for fail_closed in [false, true] {
                let observed =
                    run_adapter_mode(runtime, Some(temp.path()), payload.clone(), fail_closed);
                assert_eq!(observed["code"], 0, "{runtime}: {observed}");
                assert_eq!(observed["stdout"], Value::Null, "{runtime}: {observed}");
                assert_eq!(observed["stderr"], "", "{runtime}: {observed}");
            }
        }
    }
    assert!(!temp.path().join(".nah/audit.jsonl").exists());
}

#[test]
fn every_guard_blocking_adapter_offers_the_guard_scoped_override() {
    let temp = tempfile::tempdir().unwrap();
    let project = repo(temp.path());

    // `rm -rf /` blocks with machine/home-folder-modify,
    // machine/system-files-modify and persistence/auth-files-modify. The
    // first two are nap-only, so
    // disabling the last alone would not clear the block.
    for (runtime, payload) in guard_blocking_danger(&project) {
        let observed = run_adapter(runtime, Some(temp.path()), payload);
        let feedback = observed.to_string();
        let nap = feedback
            .split("`nah nap ")
            .nth(1)
            .and_then(|rest| rest.split('`').next())
            .unwrap_or_else(|| panic!("{runtime}: {observed}"));
        let mut napped = nap.split(' ').collect::<Vec<_>>();
        napped.sort_unstable();
        assert_eq!(
            napped,
            [
                "machine/home-folder-modify",
                "machine/system-files-modify",
                "persistence/auth-files-modify"
            ],
            "{runtime}: {observed}"
        );
        assert!(!feedback.contains("nah rule off"), "{runtime}: {observed}");
        assert!(!feedback.contains("nah why"), "{runtime}: {observed}");
        assert!(!feedback.contains("rm -rf /"), "{runtime}: {observed}");
    }
}

#[test]
fn every_adapter_delegates_malformed_pre_tool_inputs() {
    let temp = tempfile::tempdir().unwrap();
    let project = repo(temp.path());

    for (runtime, payload) in danger(&project) {
        let cases = [
            ("command", with_ill_typed_command(runtime, payload.clone())),
            ("cwd", with_unavailable_cwd(runtime, payload)),
        ];
        for (field, payload) in cases {
            let observed = run_adapter(runtime, Some(temp.path()), payload);
            let expected = delegated(runtime);
            assert_eq!(observed["code"], 0, "{runtime} {field}: {observed}");
            assert_eq!(
                observed["stdout"], expected,
                "{runtime} {field}: {observed}"
            );
        }
    }
}

#[test]
fn every_adapter_delegates_every_json_input_shape() {
    let temp = tempfile::tempdir().unwrap();
    let project = repo(temp.path());

    for (runtime, payload) in danger(&project) {
        for input in [
            json!({}),
            json!([]),
            json!("opaque"),
            json!(7),
            json!(true),
            Value::Null,
        ] {
            let observed = run_adapter(
                runtime,
                Some(temp.path()),
                with_tool_input(runtime, payload.clone(), input),
            );
            let expected = delegated(runtime);
            assert_eq!(observed["code"], 0, "{runtime}: {observed}");
            assert_eq!(observed["stdout"], expected, "{runtime}: {observed}");
        }
    }
}

#[test]
fn decide_delegates_when_context_evaluation_fails() {
    let temp = tempfile::tempdir().unwrap();
    let project = repo(temp.path());
    let mut child = support::nah_command()
        .arg("decide")
        .env_remove("HOME")
        .env_remove("USERPROFILE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let payload = json!({
        "v":1,
        "tool":"Bash",
        "input":{"command":"rm -rf /"},
        "cwd":project,
    });
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();

    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["verdict"],
        "delegate"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("context failed"),
        "{output:?}"
    );
}

#[test]
fn decide_rejects_incomplete_normalization_without_original_input() {
    let temp = tempfile::tempdir().unwrap();
    let project = repo(temp.path());
    let mut child = support::nah_command()
        .arg("decide")
        .env("HOME", temp.path())
        .env("USERPROFILE", temp.path())
        .env_remove("XDG_CONFIG_HOME")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let payload = json!({
        "v":1,
        "tool":"Bash",
        "input":{"command":"echo ok"},
        "normalization_complete":false,
        "cwd":project,
    });
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();

    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("invalid input; no decision was produced"),
        "{output:?}"
    );
}

#[test]
fn healthy_decisions_keep_their_verdict_exit_codes_and_body() {
    let temp = tempfile::tempdir().unwrap();
    let project = repo(temp.path());
    let decide = |input: Value, cwd: &std::path::Path| {
        let mut child = support::nah_command()
            .arg("decide")
            .env("HOME", temp.path())
            .env("USERPROFILE", temp.path())
            .env_remove("XDG_CONFIG_HOME")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let payload = json!({"v":1,"tool":"Bash","input":input,"cwd":cwd});
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.to_string().as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };

    let blocked = decide(json!({"command":"rm -rf /"}), &project);
    assert_eq!(blocked.status.code(), Some(1), "{blocked:?}");
    let blocked: Value = serde_json::from_slice(&blocked.stdout).unwrap();
    assert_eq!(blocked["verdict"], "block");

    let delegated = decide(json!({"command":"unknown-tool --flag"}), &project);
    assert_eq!(delegated.status.code(), Some(2), "{delegated:?}");
    let delegated: Value = serde_json::from_slice(&delegated.stdout).unwrap();
    assert_eq!(delegated["verdict"], "delegate");

    // The adapters read the same seam, so a healthy verdict must still survive
    // the exit-code-to-verdict consistency check in the shared adapter.
    let mut child = support::nah_command()
        .args(["hook", "claude", "run"])
        .env("HOME", temp.path())
        .env("USERPROFILE", temp.path())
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
        .write_all(
            json!({
                "hook_event_name":"PreToolUse",
                "tool_name":"Bash",
                "tool_input":{"command":"rm -rf /"},
                "cwd":project,
                "session_id":"session-1"
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
    let hooked = child.wait_with_output().unwrap();
    assert!(hooked.status.success(), "{hooked:?}");
    let hooked: Value = serde_json::from_slice(&hooked.stdout).unwrap();
    assert_eq!(
        hooked["hookSpecificOutput"]["permissionDecision"], "deny",
        "{hooked}"
    );
}
