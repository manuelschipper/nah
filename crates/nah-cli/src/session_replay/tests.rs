mod content_sources;
mod fetched_archives;
mod find_rejection;
mod git_facts;
mod observed_case_rule;
mod python_logging;
mod sed_awk;
mod shell_execution;

use serde_json::{Value, json};

/// Every path lives under `/stand-in`, which no host has, so an answer
/// the replay takes from the host's disk instead of the file shows.
pub(super) const WORK: &str = "/stand-in/work";
pub(super) const HOME: &str = "/stand-in/home";
pub(super) const TOKEN: &str = "ghp_0000000000000000000000000000standin";

pub(super) fn entry(path: &str, kind: &str) -> Value {
    let path = format!("{WORK}/{path}");
    let path = path.trim_end_matches('/');
    let mut entry =
        json!({"requested": path, "resolved": path, "kind": kind, "exists": kind != "missing"});
    if kind == "missing" {
        entry["followed"] = json!(path);
    } else {
        entry["realpath"] = json!(path);
        entry["modified_ns"] = json!(1);
    }
    entry
}

pub(super) fn file(path: &str, contents: &str) -> Value {
    let mut entry = entry(path, "file");
    entry["contents"] = json!(contents);
    entry
}

/// The state around one call: the work folder, `paths` and the shell
/// profiles, which are absent.
pub(super) fn state(paths: Vec<Value>) -> Value {
    let profiles = [
        ".bashrc",
        ".bash_profile",
        ".profile",
        ".zshrc",
        ".zshenv",
        ".zprofile",
        ".zlogin",
    ]
    .map(|name| {
        let path = format!("{HOME}/{name}");
        json!({"requested": path, "resolved": path, "kind": "missing", "exists": false})
    });
    json!({
        "platform": "linux",
        "cwd": WORK,
        "env": {"HOME": HOME, "PATH": null, "GITHUB_TOKEN": TOKEN},
        "paths": std::iter::once(entry("", "directory")).chain(paths).chain(profiles).collect::<Vec<_>>(),
        "roots": [{"kind": "project", "path": WORK}],
    })
}

pub(super) fn bash(id: &str, command: &str, state: Value) -> Value {
    json!({"type": "tool_call", "id": id, "tool": "Bash", "input": {"command": command}, "state": state})
}

pub(super) fn ran(id: &str, state: Value) -> Value {
    json!({"type": "tool_result", "id": id, "outcome": "succeeded", "state": state})
}

pub(super) fn session(guard_settings: Value, events: Vec<Value>) -> String {
    json!({
        "schema": "nah/session/v2",
        "runtime": "claude",
        "session_id": "stand-in",
        "from_start": true,
        "context": {"platform": "linux", "home": HOME, "guard_settings": guard_settings},
        "events": events,
    })
    .to_string()
}

pub(super) fn replay(guard_settings: Value, events: Vec<Value>) -> Vec<Value> {
    let printed = super::replay(&session(guard_settings, events)).unwrap();
    let export: Value = serde_json::from_str(&printed).unwrap();
    export["events"].as_array().unwrap().clone()
}
