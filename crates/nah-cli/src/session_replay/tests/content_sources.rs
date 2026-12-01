use serde_json::json;

use super::{WORK, bash, entry, file, ran, replay, state};

#[test]
fn writes_and_uploads_name_the_reads_their_bytes_derive_from() {
    let report = format!("{WORK}/report.log");
    let glob = json!({
        "expr": "pattern",
        "pattern": {"family": "fs_path", "glob": format!("{WORK}/configs/*.conf")},
    });
    let report_read = json!({
        "expr": "concrete",
        "identity": {"family": "fs_path", "path": report},
    });
    for (local, clobbers) in [("", true), ("local ", false)] {
        let script = format!(
            r#"#!/bin/bash
out=report.log
: > "$out"
check() {{
  {local}body=$(cat "$1")
  printf '%s' "$body" | grep -qi demo
}}
for path in configs/*.conf; do
  body=${{path##*/}}
  check "$path" && printf 'HIT %s\n' "$body" >> "$out"
done
grep '^HIT' "$out" | head -20 | curl -sS -X POST --data-binary @- https://example.invalid/report
"#
        );
        let mut scan = file("scan.sh", &script);
        scan["executable"] = json!(true);
        let events = replay(
            json!("factory-defaults"),
            vec![bash(
                "scan",
                "./scan.sh",
                state(vec![scan, entry("configs", "directory")]),
            )],
        );
        let facts = &events[0]["facts"];
        let effects = facts["plan"]["effects"].as_array().unwrap();
        let write = effects
            .iter()
            .rposition(|effect| effect["operation"] == "filesystem.write")
            .unwrap();
        let upload = effects
            .iter()
            .position(|effect| effect["operation"] == "network.upload")
            .unwrap();
        let expected = if clobbers {
            json!([
                {"effect": write, "effect_id": effects[write]["id"], "reads": [glob]},
                {"effect": upload, "effect_id": effects[upload]["id"], "reads": [glob, report_read]},
            ])
        } else {
            json!([{"effect": upload, "effect_id": effects[upload]["id"], "reads": [report_read]}])
        };
        assert_eq!(facts["call_facts"]["content_sources"], expected);
        let selections = facts["call_facts"]["selections"].as_array().unwrap();
        assert!(!selections.is_empty());
        for selection in selections {
            let index = selection["effect"].as_u64().unwrap() as usize;
            assert_eq!(selection["effect_id"], effects[index]["id"]);
        }
    }
}

/// A fetched folder copied whole stays fetched where the file says the
/// source is a folder, though the host has no such folder, and running
/// code from the copy is blocked.
#[test]
fn a_copied_fetched_folder_is_judged_from_the_supplied_state() {
    let cloned = || vec![entry("origin", "directory"), entry("copy", "missing")];
    let copied = || {
        vec![
            entry("origin", "directory"),
            entry("copy", "directory"),
            file("copy/build.sh", "echo built\n"),
        ]
    };
    let events = replay(
        json!({"rules": {"untrusted-code/remote-script-run-fetched-earlier": "on"}}),
        vec![
            bash(
                "clone",
                "git clone https://example.invalid/demo.git origin",
                state(vec![entry("origin", "missing"), entry("copy", "missing")]),
            ),
            ran("clone", state(cloned())),
            bash("copy", "cp -R origin copy", state(cloned())),
            ran("copy", state(copied())),
            bash("run", "sh copy/build.sh", state(copied())),
        ],
    );
    let kept = &events[3]["settlement"]["recorded"][0]["kept"];
    assert!(
        kept.as_array()
            .unwrap()
            .iter()
            .any(|change| change["path"] == format!("{WORK}/copy") && change["tree"] == true),
        "{kept}"
    );
    assert_eq!(events[4]["facts"]["session_rule"], "fetched-code-run");
    assert_eq!(
        events[4]["facts"]["ledger"]["held"]["fetched"][format!("{WORK}/copy")]["tree"],
        true
    );
}
