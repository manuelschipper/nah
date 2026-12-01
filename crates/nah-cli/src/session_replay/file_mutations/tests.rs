use serde_json::json;

use super::super::tests::{WORK, bash, entry, file, replay, state};

#[test]
fn mode_change_before_append_requires_initial_absence_and_foreground_order() {
    for (script, missing, reports) in [
        (
            "chmod 600 log 2>/dev/null || true\nprintf '%s' sample >> log",
            true,
            true,
        ),
        (
            "touch log\nchmod 600 log\nprintf '%s' sample >> log",
            true,
            false,
        ),
        (
            "printf x > log\nchmod 600 log\nprintf y >> log",
            true,
            false,
        ),
        (
            "chmod 600 log\nprintf x > log\nprintf y >> log",
            true,
            false,
        ),
        (
            "chmod 600 log\nprintf x >> log\nprintf y >> log",
            true,
            true,
        ),
        ("chmod 600 log\nprintf '%s' sample >> log", false, false),
        ("chmod 600 log &\nprintf '%s' sample >> log", true, false),
        (
            "unknown-writer\nchmod 600 log\nprintf '%s' sample >> log",
            true,
            false,
        ),
    ] {
        let mut program = file("append.sh", &format!("#!/bin/bash\n{script}\n"));
        program["executable"] = json!(true);
        let supplied = state(vec![
            program,
            if missing {
                entry("log", "missing")
            } else {
                file("log", "old")
            },
        ]);
        let events = replay(
            json!("factory-defaults"),
            vec![bash("log", "./append.sh", supplied)],
        );
        let facts = &events[0]["facts"];
        let entries = facts["call_facts"].get("mode_changes_before_create");
        assert_eq!(
            entries.is_some(),
            reports,
            "{script} with missing={missing}"
        );
        if let Some(entries) = entries {
            let [entry] = entries.as_array().unwrap().as_slice() else {
                panic!("one mode-change fact expected")
            };
            assert_eq!(entry["path"], format!("{WORK}/log"));
            assert_eq!(entry["path_missing"], true);
            assert_eq!(entry["creation_uses_default_mode"], true);
            let effects = facts["plan"]["effects"].as_array().unwrap();
            let mode = entry["effect"].as_u64().unwrap() as usize;
            let append = entry["creation_effect"].as_u64().unwrap() as usize;
            assert!(mode < append);
            assert_eq!(entry["effect_id"], effects[mode]["id"]);
            assert_eq!(entry["creation_effect_id"], effects[append]["id"]);
            assert_eq!(effects[mode]["attributes"]["spec"], "600");
            assert_eq!(effects[append]["attributes"]["append"], true);
            assert_eq!(
                effects.iter().position(|effect| {
                    effect["attributes"]["append"] == true
                        && effect["resource"]["identity"]["path"] == entry["path"]
                }),
                Some(append),
            );
        }
    }
}
