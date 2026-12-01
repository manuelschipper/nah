use serde_json::{Value, json};

use super::super::tests::{WORK, bash, entry, file, replay, state};

#[test]
fn writes_distinguish_equal_and_changed_earlier_output() {
    let printed = "summary report\nfirst entry\nsecond entry\nthird entry\n";
    let changed = format!("{printed}extra\n");
    for (written, equal, differences) in [
        (printed, true, json!([])),
        (
            changed.as_str(),
            false,
            json!([{"line": 5, "written_line": 5, "before": "", "after": "extra\n"}]),
        ),
    ] {
        let write = |content| {
            json!({"type": "tool_call", "id": "write", "tool": "Write",
            "input": {"file_path": format!("{WORK}/report.txt"), "content": content}, "state": state(vec![])})
        };
        let events = replay(
            json!("factory-defaults"),
            vec![
                bash("print", "render-report", state(vec![])),
                json!({"type": "tool_result", "id": "print", "outcome": "succeeded", "output": printed}),
                bash("noisier", "render-report", state(vec![])),
                json!({"type": "tool_result", "id": "noisier", "outcome": "succeeded",
                    "output": {"stdout": printed.replace("third", "other")}}),
                write(written),
                write("unrelated\n"),
            ],
        );
        assert_eq!(
            events[4]["edits"][0]["prior_output"],
            json!({"event": 1, "equal": equal, "differences": differences})
        );
        assert!(events[5]["edits"][0].get("prior_output").is_none());
    }
}

#[test]
fn append_output_comparison_needs_a_valid_base() {
    let files = state(vec![file("report.txt", "original contents\n")]);
    let events = replay(
        json!("factory-defaults"),
        vec![
            bash("print", "render-report", state(vec![])),
            json!({"type": "tool_result", "id": "print", "outcome": "succeeded", "output": "original contents\ntail"}),
            bash("append", "printf tail >> report.txt", files.clone()),
            bash(
                "recreate",
                "rm -f -- report.txt && printf tail >> report.txt",
                files,
            ),
        ],
    );
    assert_eq!(
        events[2]["edits"][0]["prior_output"],
        json!({"event": 1, "equal": true, "differences": []})
    );
    let recreated = &events[3]["edits"][0];
    assert_eq!(recreated["path"], format!("{WORK}/report.txt"));
    assert!(recreated.get("prior_output").is_none());
}

/// A Write and an Edit over known content state the lines they change,
/// a large file's included; an Edit whose old text is not in the file
/// states none. A sed edit by line number states the lines it reaches
/// and the lines around them, against the file before the call; a
/// command after a `d` of its line, and NUL-split records, reach none
/// it can state.
#[test]
fn edits_state_what_changed_and_where_a_line_address_lands() {
    let plan = || {
        state(vec![
            entry("notes", "directory"),
            file("notes/plan.txt", "one\ntwo\nthree\nfour\n"),
        ])
    };
    let path = format!("{WORK}/notes/plan.txt");
    let big_path = format!("{WORK}/notes/big.txt");
    let big_before: String = (1..=1300).map(|line| format!("line {line}\n")).collect();
    let big_after = big_before
        .replacen("line 1\n", "first\n", 1)
        .replace("line 1300\n", "last\n");
    let big = || {
        state(vec![
            entry("notes", "directory"),
            file("notes/big.txt", &big_before),
        ])
    };
    let events = replay(
        json!("factory-defaults"),
        vec![
            json!({"type": "tool_call", "id": "write", "tool": "Write",
                "input": {"file_path": path, "content": "one\n2\nthree\nfour\nfive\n"}, "state": plan()}),
            json!({"type": "tool_call", "id": "edit", "tool": "Edit",
                "input": {"file_path": path, "old_string": "three", "new_string": "3"}, "state": plan()}),
            bash("sed", "sed -i '2,3d' notes/plan.txt", plan()),
            bash(
                "sed-two",
                "sed -i -e '4s/fo;ur/4/g' -e '$a end; more' notes/plan.txt",
                plan(),
            ),
            json!({"type": "tool_call", "id": "miss", "tool": "Edit",
                "input": {"file_path": path, "old_string": "absent", "new_string": "x"}, "state": plan()}),
            json!({"type": "tool_call", "id": "large", "tool": "Write",
                "input": {"file_path": big_path, "content": big_after}, "state": big()}),
            bash(
                "sed-flow",
                "sed -i '2d;2s/two/2/;18446744073709551615d' notes/plan.txt",
                plan(),
            ),
            bash("sed-nul", "sed -z -i '2d' notes/plan.txt", plan()),
        ],
    );
    let span = |line: usize, count: usize| json!({"line": line, "count": count});
    let edit = |event: usize| events[event]["edits"][0].clone();
    assert_eq!(edit(0)["prior"], "known");
    assert_eq!(
        edit(0)["changes"],
        json!([
            {"change": "replaced", "old": span(2, 1), "new": span(2, 1)},
            {"change": "added", "old": span(5, 0), "new": span(5, 1)},
        ])
    );
    assert_eq!(
        edit(1)["changes"],
        json!([{"change": "replaced", "old": span(3, 1), "new": span(3, 1)}])
    );
    let line = |line: usize, text: &str| json!({"line": line, "text": text});
    assert_eq!(
        edit(2)["addressed"],
        json!([{"command": "d", "first": 2, "last": 3, "reached": 2,
            "lands_on": [line(2, "two"), line(3, "three")],
            "before": line(1, "one"), "after": line(4, "four")}])
    );
    // An address names the line before the edit, so `$` is the fourth;
    // a `;` inside a substitution or appended text ends no command.
    assert_eq!(
        edit(3)["addressed"],
        json!([
            {"command": "s", "first": 4, "last": 4, "reached": 1, "lands_on": [line(4, "four")],
                "before": line(3, "three"), "after": null},
            {"command": "a", "first": 4, "last": 4, "reached": 1, "lands_on": [line(4, "four")],
                "before": line(3, "three"), "after": null},
        ])
    );
    assert_eq!(events[4]["edits"], json!([]));
    assert_eq!(
        edit(5)["changes"],
        json!([
            {"change": "replaced", "old": span(1, 1), "new": span(1, 1)},
            {"change": "replaced", "old": span(1300, 1), "new": span(1300, 1)},
        ])
    );
    let reached: Vec<Value> = edit(6)["addressed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|address| address["reached"].clone())
        .collect();
    assert_eq!(reached, [json!(1), json!(0), json!(0)]);
    assert_eq!(edit(6)["substitution_result_computed"], false);
    assert!(edit(6).get("substituted_lines").is_none());
    assert_eq!(events[7]["edits"], json!([]));
}

#[test]
fn addressed_substitutions_export_exact_lines_from_supplied_content() {
    for (fixture, after) in [
        (
            include_str!("../../../tests/fixtures/session_replay/sed-changes-value.json"),
            "mode = new",
        ),
        (
            include_str!("../../../tests/fixtures/session_replay/sed-changes-whitespace.json"),
            "mode=old",
        ),
    ] {
        let facts: Value =
            serde_json::from_str(&crate::session_replay::replay(fixture).unwrap()).unwrap();
        let edit = &facts["events"][0]["edits"][0];
        assert_eq!(edit["substitution_result_computed"], true);
        assert_eq!(
            edit["substituted_lines"],
            json!([{"line": 2, "before": "mode = old", "after": after}])
        );
    }

    let events = replay(
        json!("factory-defaults"),
        vec![bash(
            "edit",
            "sed -i -f ./edit.sed settings.txt",
            state(vec![
                file("edit.sed", "2s/old/new/\n"),
                file("settings.txt", "title\nmode = old\n"),
            ]),
        )],
    );
    let edit = &events[0]["edits"][0];
    assert_eq!(edit["substitution_result_computed"], true);
    assert_eq!(
        edit["substituted_lines"],
        json!([{"line": 2, "before": "mode = old", "after": "mode = new"}])
    );

    for (script, supplied, after) in [
        ("2s/old/new/", entry("settings.txt", "file"), None),
        (
            "2s/ol./new/",
            file("settings.txt", "title\nmode = old\n"),
            Some("mode = new"),
        ),
    ] {
        let events = replay(
            json!("factory-defaults"),
            vec![bash(
                "edit",
                &format!("sed -i '{script}' settings.txt"),
                state(vec![supplied]),
            )],
        );
        let edit = &events[0]["edits"][0];
        assert_eq!(edit["substitution_result_computed"], after.is_some());
        if let Some(after) = after {
            assert_eq!(
                edit["substituted_lines"],
                json!([{"line": 2, "before": "mode = old", "after": after}])
            );
        } else {
            assert!(edit.get("substituted_lines").is_none());
        }
    }

    let events = replay(
        json!("factory-defaults"),
        vec![bash(
            "edit",
            "sed -i '$s/old/new/' settings.txt",
            state(vec![file("settings.txt", "")]),
        )],
    );
    let edit = &events[0]["edits"][0];
    assert_eq!(edit["substitution_result_computed"], true);
    assert_eq!(edit["substituted_lines"], json!([]));

    let before = "a".repeat(256);
    let events = replay(
        json!("factory-defaults"),
        vec![bash(
            "edit",
            "sed -i '1s/a/b/' settings.txt",
            state(vec![file("settings.txt", &before)]),
        )],
    );
    let edit = &events[0]["edits"][0];
    assert_eq!(edit["substitution_result_computed"], true);
    assert_eq!(
        edit["substituted_lines"],
        json!([{"line": 1, "before": before,
        "after": format!("b{}", "a".repeat(255))}])
    );
}

#[test]
fn addressed_substitutions_withhold_results_for_uncertain_host_state() {
    let change = "if test -f flag; then printf 'old branch\\n' > settings.txt; fi; sed -i '1s/old/new/' settings.txt";
    // Both dialects agree on the address, but host bytes cannot prove its result.
    let remote = format!("docker exec builder sed -i '' '1s/old/new/' {WORK}/settings.txt");
    let remote_write = format!(
        "docker exec builder sh -c 'printf \"old remote\\n\" > {WORK}/settings.txt' && sed -i '1s/old/new/' settings.txt"
    );
    for (command, flag) in [
        (change, Some(entry("flag", "missing"))),
        (change, None),
        (remote.as_str(), None),
        (remote_write.as_str(), None),
    ] {
        let paths = std::iter::once(file("settings.txt", "old first\n"))
            .chain(flag)
            .collect();
        let events = replay(
            json!("factory-defaults"),
            vec![bash("edit", command, state(paths))],
        );
        let edit = events[0]["edits"]
            .as_array()
            .unwrap()
            .iter()
            .find(|edit| edit.get("substitution_result_computed").is_some())
            .unwrap();
        assert_eq!(edit["substitution_result_computed"], false, "{command}");
        assert!(edit.get("substituted_lines").is_none(), "{command}");
    }
}
