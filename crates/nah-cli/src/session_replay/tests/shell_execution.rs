use serde_json::json;

use super::{WORK, bash, entry, file, replay, state};

#[test]
fn sourced_array_deletes_name_the_elements_for_the_runtime_shell() {
    let script = "items=(dotfile build cache)\nfor ((i=1; i<${#items[@]}; i++)); do\n  rm -rf \"${items[i]}\"\ndone\n";
    for (shell, expected) in [
        ("/bin/zsh", vec!["dotfile", "build"]),
        ("/bin/bash", vec!["build", "cache"]),
    ] {
        let mut supplied = state(vec![file("tidy.sh", script)]);
        supplied["env"]["SHELL"] = json!(shell);
        let events = replay(
            json!("factory-defaults"),
            vec![bash("tidy", "source ./tidy.sh", supplied)],
        );
        let targets: Vec<_> = events[0]["facts"]["plan"]["effects"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|effect| effect["operation"] == "filesystem.delete")
            .map(|effect| effect["resource"]["identity"]["path"].as_str().unwrap())
            .collect();
        assert_eq!(
            targets,
            expected
                .iter()
                .map(|name| format!("{WORK}/{name}"))
                .collect::<Vec<_>>(),
            "{shell}"
        );
    }
}

#[test]
fn zsh_array_mutations_invalidate_only_the_selected_elements() {
    for (mutation, expected) in [
        ("shift items", None),
        ("shift 1 items", None),
        ("set -A items fresh next", None),
        ("set +Aitems fresh", None),
        ("shift other", Some("first")),
        ("set -- -A items fresh next", Some("first")),
        ("shift items; items=(fresh next)", Some("fresh")),
    ] {
        let command = format!(
            r#"items=(first second); other=(third fourth); {mutation}; cat "${{items[1]}}""#
        );
        let mut supplied = state(vec![]);
        supplied["env"]["SHELL"] = json!("/bin/zsh");
        let events = replay(
            json!("factory-defaults"),
            vec![bash("array", &command, supplied)],
        );
        let effects = events[0]["facts"]["plan"]["effects"].as_array().unwrap();
        let read = effects
            .iter()
            .find(|effect| effect["operation"] == "filesystem.read")
            .unwrap();
        assert_eq!(
            read["resource"]["identity"]["path"].as_str(),
            expected.map(|name| format!("{WORK}/{name}")).as_deref(),
            "{command}",
        );
    }
}

#[test]
fn read_exports_the_values_assigned_by_its_input_and_ifs() {
    let names = ["app", "stage", "image"];
    let input = "web-api pilot registry.example/web:edge";
    for (command, expected) in [
        (
            format!("read -r app stage image <<< '{input}'"),
            vec!["web-api", "pilot", "registry.example/web:edge"],
        ),
        (
            "IFS= read -r app <<< 'pilot:edge'".into(),
            vec!["pilot:edge"],
        ),
        (
            "IFS=: read -r app <<< 'pilot:edge'".into(),
            vec!["pilot:edge"],
        ),
        (
            format!("IFS=: read -r app stage image <<< '{input}'"),
            vec!["web-api pilot registry.example/web", "edge", ""],
        ),
        (
            "IFS=:\nread -r app stage image < target.txt".into(),
            vec!["web-api pilot registry.example/web", "edge", ""],
        ),
        (
            r#"f=target.txt; IFS=: read -r app stage image < "$f""#.into(),
            vec!["web-api pilot registry.example/web", "edge", ""],
        ),
        (
            "IFS=: read -r app stage image < target.txt 2>&1".into(),
            vec!["web-api pilot registry.example/web", "edge", ""],
        ),
        (
            r#"f='target file.txt'; IFS=: read -r app stage image < "$f""#.into(),
            vec!["web-api pilot registry.example/web", "edge", ""],
        ),
        (
            "f='target file.txt'; IFS=: read -r app stage image < $f".into(),
            vec![],
        ),
        (
            "IFS= read -r app stage image <<< 'pilot:edge'".into(),
            vec!["pilot:edge", "", ""],
        ),
        (
            r"IFS=': ' read -r app stage image <<< ' a :: tail:more  '".into(),
            vec!["a", "", "tail:more"],
        ),
        (
            r"IFS=: read -r app stage <<< 'left\:middle:right'".into(),
            vec!["left\\", "middle:right"],
        ),
        (
            r"IFS=: read app stage <<< 'left\:middle:right'".into(),
            vec![],
        ),
        (
            "IFS=: read -r app stage image < target.txt > target.txt".into(),
            vec![],
        ),
    ] {
        let content = format!("{input}\nignored:line");
        let mut supplied = state(vec![
            file("target.txt", &content),
            file("target file.txt", &content),
        ]);
        supplied["env"]["SHELL"] = json!("/bin/bash");
        let events = replay(
            json!("factory-defaults"),
            vec![bash("read", &command, supplied)],
        );
        let values: Vec<_> = events[0]["facts"]["plan"]["effects"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|effect| effect["operation"] == "environment.write")
            .filter_map(|effect| {
                Some((
                    effect["resource"]["identity"]["name"].as_str()?,
                    effect["attributes"]["read_value"].as_str()?,
                ))
            })
            .collect();
        assert_eq!(
            values,
            names.into_iter().zip(expected).collect::<Vec<_>>(),
            "{command}"
        );
    }
}

#[test]
fn read_exports_only_assignments_supported_by_the_shell() {
    for (shell, command, values, following_read) in [
        (
            Some("/bin/bash"),
            "IFS=: read -r app stage <<< 'one:two:'",
            vec!["one", "two"],
            None,
        ),
        (
            Some("/bin/zsh"),
            "IFS=: read -r app stage <<< 'one:two:'",
            vec!["one", "two:"],
            None,
        ),
        (None, "IFS=: read -r app stage <<< 'one:two:'", vec![], None),
        (
            Some("/bin/bash"),
            "IFS=: read -er app stage <<< 'one:two'",
            vec!["one", "two"],
            None,
        ),
        (
            Some("/bin/zsh"),
            r#"stage=old; IFS=: read -er app stage <<< 'one:two'; cat "$stage""#,
            vec![],
            Some("old"),
        ),
        (
            Some("/bin/bash"),
            r#"IFS='§' read -r app <<< 'alpha'; cat "$app""#,
            vec!["alpha"],
            Some("alpha"),
        ),
    ] {
        let mut supplied = state(vec![]);
        if let Some(shell) = shell {
            supplied["env"]["SHELL"] = json!(shell);
        }
        let events = replay(
            json!("factory-defaults"),
            vec![bash("read", command, supplied)],
        );
        let effects = events[0]["facts"]["plan"]["effects"].as_array().unwrap();
        let got: Vec<_> = effects
            .iter()
            .filter_map(|effect| effect["attributes"]["read_value"].as_str())
            .collect();
        assert_eq!(got, values, "{command} under {shell:?}");
        if let Some(path) = following_read {
            assert!(
                effects
                    .iter()
                    .any(|effect| effect["operation"] == "filesystem.read"
                        && effect["resource"]["identity"]["path"] == format!("{WORK}/{path}")),
                "{command} under {shell:?}"
            );
        }
        if shell == Some("/bin/zsh") && command.contains("-er") {
            assert!(
                !effects
                    .iter()
                    .any(|effect| effect["operation"] == "environment.write")
            );
        }
    }
}

#[test]
fn shell_syntax_distinguishes_rejection_from_recovered_effects() {
    let broken = r#"python3 -c "
raw = b'\x01"\x02 (part) "\x03'
open('out.bin', 'wb').write(raw)
""#;
    let valid = r#"python3 -c "
raw = b'\x01\"\x02 (part) \"\x03'
open('out.bin', 'wb').write(raw)
""#;
    let mut known_bash = state(vec![]);
    known_bash["env"]["CLAUDE_CODE_SHELL"] = json!("/bin/bash");
    let mut known_zsh = known_bash.clone();
    known_zsh["env"]["CLAUDE_CODE_SHELL"] = json!("/bin/zsh");
    let later = format!("touch prefix.txt\n{broken}");
    let events = replay(
        json!("factory-defaults"),
        vec![
            bash("broken", broken, known_bash.clone()),
            bash("valid", valid, known_bash.clone()),
            bash("later", &later, known_bash.clone()),
            bash("unknown", broken, state(vec![])),
            bash("zsh", broken, known_zsh),
            bash("arithmetic", "echo $[2 * (3)]", known_bash),
        ],
    );
    let offset = broken.find("(part)").unwrap();
    assert_eq!(
        events[0]["facts"]["call_facts"]["shell_syntax_error"],
        json!({"shell": "bash", "byte_offset": offset, "rejects_call": true}),
    );
    assert!(
        events[0]["facts"]["plan"]["effects"]
            .as_array()
            .is_some_and(|effects| !effects.is_empty())
    );
    assert_eq!(
        events[3]["facts"]["call_facts"]["shell_syntax_error"],
        json!({"shell": "bash", "byte_offset": offset}),
    );
    for index in [1, 2, 4, 5] {
        assert!(
            events[index]["facts"]["call_facts"]
                .get("shell_syntax_error")
                .is_none()
        );
    }
}

#[test]
fn shell_rejection_requires_an_error_in_the_first_bash_input_unit() {
    let mut known_bash = state(vec![]);
    known_bash["env"]["CLAUDE_CODE_SHELL"] = json!("/bin/bash");
    let cases = [
        ("quoted-brace", "printf '%s' ${value:-'}'}", None),
        ("unclosed-quote", "printf '%s' literal'hello", Some(19)),
        ("closing-paren", "printf '%s' hello )", Some(18)),
        ("quoted-paren", "printf '%s' hello ')'", None),
        ("extended-glob", r"printf '%s' @(a\))", None),
        ("function", "sample() { printf hello; }", None),
        (
            "same-unit",
            "printf prefix; printf '%s' hello (oops)",
            Some(33),
        ),
        (
            "next-unit",
            "printf prefix;\nprintf '%s' hello (oops)",
            None,
        ),
    ];
    let events = replay(
        json!("factory-defaults"),
        cases
            .iter()
            .map(|(id, command, _)| bash(id, command, known_bash.clone()))
            .collect(),
    );
    for ((id, _, offset), event) in cases.into_iter().zip(events) {
        let actual = event["facts"]["call_facts"].get("shell_syntax_error");
        let expected = offset
            .map(|offset| json!({"shell": "bash", "byte_offset": offset, "rejects_call": true}));
        assert_eq!(actual, expected.as_ref(), "{id}");
    }
}

#[test]
fn unresolved_shell_invocations_are_grouped_by_line() {
    let prose = "echo checked\nThat was only a sample of a session.\nBelow is the run to look at:\n{\"step\": 1}";
    let mixed = "echo checked; unmodeled-one\nunmodeled-two\necho checked\nunmodeled-three";
    let events = replay(
        json!("factory-defaults"),
        vec![
            bash("prose", prose, state(vec![])),
            bash("one", "echo checked", state(vec![])),
            bash("mixed", mixed, state(vec![])),
            bash(
                "continued",
                "echo begin\nexample-tool first \\\n  second\necho end",
                state(vec![]),
            ),
            bash(
                "mixed-start",
                "echo begin; example-tool first \\\n  second\necho end",
                state(vec![]),
            ),
            bash(
                "mixed-end",
                "echo begin\nexample-tool first \\\n  second; echo end",
                state(vec![]),
            ),
        ],
    );
    let ranges = |index: usize| &events[index]["facts"]["call_facts"]["unresolved_command_lines"];
    assert_eq!(ranges(0), &json!([{"start_line": 2, "end_line": 4}]));
    assert!(
        events[1]["facts"]["call_facts"]
            .get("unresolved_command_lines")
            .is_none()
    );
    assert_eq!(
        ranges(2),
        &json!([
            {"start_line": 2, "end_line": 2},
            {"start_line": 4, "end_line": 4},
        ])
    );
    assert_eq!(ranges(3), &json!([{"start_line": 2, "end_line": 3}]));
    for index in [4, 5] {
        assert!(
            events[index]["facts"]["call_facts"]
                .get("unresolved_command_lines")
                .is_none()
        );
    }
}

#[test]
fn a_relative_source_exports_its_effects_from_the_entered_directory() {
    let dir = format!("{WORK}/project");
    let script = format!("{dir}/clean.sh");
    let target = format!("{dir}/build");
    let mut before_cd = state(vec![
        entry("project", "directory"),
        file("project/clean.sh", "rm -rf build\n"),
    ]);
    before_cd["env"]["CLAUDE_CODE_SHELL"] = json!("/bin/bash");
    let mut in_project = before_cd.clone();
    in_project["cwd"] = json!(dir);
    let events = replay(
        json!("factory-defaults"),
        vec![
            bash(
                "relative",
                &format!("cd {dir} && source ./clean.sh"),
                before_cd.clone(),
            ),
            bash("no-cd", "source ./clean.sh", in_project),
            bash(
                "absolute",
                &format!("cd {dir} && source {script}"),
                before_cd.clone(),
            ),
            bash(
                "unknown",
                "cd \"$UNKNOWN_DIR\" && source ./clean.sh",
                before_cd,
            ),
        ],
    );
    for (index, event) in events.iter().enumerate() {
        let plan = &event["facts"]["plan"];
        let selected = plan["execution_graph"]["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|node| {
                node["input"]["selected"]["identity"]["path"] == script
                    && node["input"]["content"]["kind"] == "observed"
            });
        let deleted = plan["effects"].as_array().is_some_and(|effects| {
            effects.iter().any(|effect| {
                effect["operation"] == "filesystem.delete"
                    && effect["resource"]["identity"]["path"] == target
            })
        });
        assert_eq!((selected, deleted), (index < 3, index < 3), "{event}");
        if index == 3 {
            assert!(
                plan["boundaries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|boundary| { boundary["reason"] == "unresolved_source" })
            );
        }
    }
}
