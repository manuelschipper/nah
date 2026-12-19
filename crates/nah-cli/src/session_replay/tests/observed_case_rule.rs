use serde_json::{Value, json};

use super::{WORK, file, session, state};

/// A recording supplies the case rule of the folder that holds a file, and
/// the replay decides with it as the live hook did: a write to `Notes.txt`
/// reaches the protected `NOTES.TXT` only where that folder folds case.
/// Where the recording says nothing, the platform's default rule applies.
#[test]
fn a_supplied_case_rule_decides_whether_another_spelling_is_protected() {
    for (platform, folds_case, verdict) in [
        ("macos", Some(true), "block"),
        ("macos", Some(false), "delegate"),
        ("macos", None, "block"),
        ("linux", Some(true), "block"),
        ("linux", None, "delegate"),
    ] {
        let mut notes = file("Notes.txt", "old");
        if let Some(folds_case) = folds_case {
            notes["folds_case"] = json!(folds_case);
        }
        let mut state = state(vec![notes]);
        state["platform"] = json!(platform);
        let write = json!({
            "type": "tool_call", "id": "write", "tool": "Write",
            "input": {"file_path": format!("{WORK}/Notes.txt"), "content": "edited"},
            "state": state,
        });
        let mut input: Value =
            serde_json::from_str(&session(json!("factory-defaults"), vec![write])).unwrap();
        input["context"]["platform"] = json!(platform);
        input["context"]["protected_paths"] = json!([format!("{WORK}/NOTES.TXT")]);
        let result: Value =
            serde_json::from_str(&crate::session_replay::replay(&input.to_string()).unwrap())
                .unwrap();
        let decision = &result["events"][0]["facts"]["decision"];
        assert_eq!(
            decision["verdict"], verdict,
            "{platform}, case rule {folds_case:?}: {decision}"
        );
    }
}
