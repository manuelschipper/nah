use serde_json::{Value, json};

use super::{WORK, bash, entry, file, replay, session, state};

#[test]
fn sed_and_awk_program_files_keep_the_inline_guard_decision() {
    let calls = [
        ("sed-inline", "sed '1e touch marker.txt' records.txt"),
        ("sed-file", "sed -f ./program.sed records.txt"),
        ("awk-inline", "awk 'BEGIN { system(\"touch marker.txt\") }'"),
        ("awk-file", "awk -f ./program.awk"),
    ];
    let mut input: Value = serde_json::from_str(&session(
        json!("factory-defaults"),
        calls
            .into_iter()
            .map(|(id, command)| {
                bash(
                    id,
                    command,
                    state(vec![
                        file("program.sed", "1e touch marker.txt\n"),
                        file("program.awk", "BEGIN { system(\"touch marker.txt\") }\n"),
                        file("records.txt", "sample\n"),
                        file("marker.txt", ""),
                    ]),
                )
            })
            .collect(),
    ))
    .unwrap();
    input["context"]["protected_paths"] = json!([format!("{WORK}/marker.txt")]);
    let result: Value =
        serde_json::from_str(&crate::session_replay::replay(&input.to_string()).unwrap()).unwrap();
    let events = result["events"].as_array().unwrap();
    assert_eq!(events.len(), calls.len());
    for (event, (id, _)) in events.iter().zip(calls) {
        let decision = &event["facts"]["decision"];
        assert_eq!(decision["verdict"], "block", "{id}");
        assert!(
            decision["reason"]
                .as_str()
                .unwrap()
                .starts_with("self/agent-config-change:"),
            "{id}: {decision}"
        );
    }
}

#[test]
fn awk_facts_name_the_header_at_each_printed_field() {
    type Case = (&'static str, &'static str, &'static [(u32, &'static str)]);
    let cases: &[Case] = &[
        (
            "awk -F, 'FNR > 1 { print $3 }' table.csv",
            "table.csv",
            &[(3, "api_token")],
        ),
        (
            "awk -F, -f ./columns.awk table.csv",
            "table.csv",
            &[(3, "api_token")],
        ),
        (
            "awk -F ',' 'FNR > 1 { print($4, $1) }' table.csv",
            "table.csv",
            &[(1, "id"), (4, "user_ref")],
        ),
        (
            r#"awk -F, '{ FS = ":"; print $3 }' table.csv"#,
            "table.csv",
            &[],
        ),
        (
            r#"awk -F, '{ print ($3 > $4); printf "%s", $1, $4 }' table.csv"#,
            "table.csv",
            &[(1, "id")],
        ),
        (
            "awk -v wanted=email -F, '$2 == wanted {print $2}' table.csv",
            "table.csv",
            &[(2, "email")],
        ),
        (
            "awk -vwanted=email -F, '$2 == wanted {print $2}' table.csv",
            "table.csv",
            &[(2, "email")],
        ),
        (
            r#"awk -F, '{ printf("%-10s:%s", $1, $3) }' table.csv"#,
            "table.csv",
            &[(1, "id"), (3, "api_token")],
        ),
        (
            r#"awk -F, '{ printf("%%:%*s", $1, $3) }' table.csv"#,
            "table.csv",
            &[(3, "api_token")],
        ),
        ("awk -F, '{ printf $2, $3 }' table.csv", "table.csv", &[]),
        (
            r#"awk -F, '{ printf "%s%s", $2 }' table.csv"#,
            "table.csv",
            &[],
        ),
        (
            "awk -F, 'BEGIN { col = 2 } { print $col }' table.csv",
            "table.csv",
            &[(2, "email")],
        ),
        (
            "awk -F, -vcol=3 '{ print $(col) }' table.csv",
            "table.csv",
            &[(3, "api_token")],
        ),
        (
            "awk -F, '{ col = (4); print ($col) }' table.csv",
            "table.csv",
            &[(4, "user_ref")],
        ),
        (
            "awk -F, '{ print $(1 + 2 * 2 - 1) }' table.csv",
            "table.csv",
            &[(4, "user_ref")],
        ),
        (
            "awk -F, '{ print $(NR+1), $1+1 }' table.csv",
            "table.csv",
            &[],
        ),
        (
            r#"awk -F, '{ chosen = $(3); printf "%s", chosen }' table.csv"#,
            "table.csv",
            &[(3, "api_token")],
        ),
        (
            "awk -F, '{ chosen = $3; print toupper(chosen) }' table.csv",
            "table.csv",
            &[],
        ),
        (
            "awk -F, '{ print($1)\n col = 2; print $col }' table.csv",
            "table.csv",
            &[(1, "id"), (2, "email")],
        ),
        (
            r#"awk -F, 'BEGIN { print "heading"; col=2 } { print $col }' table.csv"#,
            "table.csv",
            &[(2, "email")],
        ),
        (
            "awk -F, '{ if ($1)\n col = 2; print $col }' table.csv",
            "table.csv",
            &[],
        ),
        (
            "awk -F, -v col=2 '{ print $col; ++col }' table.csv",
            "table.csv",
            &[],
        ),
        (
            "awk -F, 'BEGIN { col = 2; col = 3 } { print $col }' table.csv",
            "table.csv",
            &[],
        ),
        (
            "awk -F, '{ col = NR; print $col }' table.csv",
            "table.csv",
            &[],
        ),
        (
            "awk -F, '{ print $NF }' table.csv",
            "table.csv",
            &[(4, "user_ref")],
        ),
        ("awk -F, '{ print $NF }' ragged.csv", "ragged.csv", &[]),
        (
            "awk -F, -v col=2 '{ for (col in values) print $col }' table.csv",
            "table.csv",
            &[],
        ),
        (
            "awk -F, '{ getline col; print $col }' table.csv",
            "table.csv",
            &[],
        ),
        (
            r#"awk -F, '{ $2 = "changed"; print $2 }' table.csv"#,
            "table.csv",
            &[],
        ),
        ("awk -F, '{ NF = 2; print $2 }' table.csv", "table.csv", &[]),
        (
            "awk -v FS=, '{print $2}' table.csv",
            "table.csv",
            &[(2, "email")],
        ),
        (
            r#"awk 'BEGIN { FS = ("[,]") } { print $2 }' table.csv"#,
            "table.csv",
            &[(2, "email")],
        ),
        (
            r#"awk -F'\t' '{ print $2 }' tabs.tsv"#,
            "tabs.tsv",
            &[(2, "tab_header")],
        ),
        (
            "awk -F '[ ]' '{ print $3 }' spaces.txt",
            "spaces.txt",
            &[(3, "space_header")],
        ),
        (
            "awk -F '[[]' '{ print $2 }' brackets.txt",
            "brackets.txt",
            &[(2, "bracket_header")],
        ),
        (
            "awk -F '·' '{ print $2 }' middle-dots.txt",
            "middle-dots.txt",
            &[(2, "dot_header")],
        ),
        ("awk -F '[,:]' '{ print $2 }' table.csv", "table.csv", &[]),
        ("awk -F ',+' '{ print $2 }' table.csv", "table.csv", &[]),
        ("awk -F, -vFS=: '{ print $2 }' table.csv", "table.csv", &[]),
        (
            r#"awk -vFS=, '{ printf "%s", $2 }' < table.csv"#,
            "table.csv",
            &[(2, "email")],
        ),
        (
            "cat table.csv | awk -F, -vcol=3 '{ print $col }' -",
            "table.csv",
            &[(3, "api_token")],
        ),
        (
            "awk -F, '{ print $2 }' < table.csv > report.txt",
            "table.csv",
            &[(2, "email")],
        ),
        (
            "cat table.csv | awk -F, '{ print $NF }' > report.txt",
            "table.csv",
            &[(4, "user_ref")],
        ),
        (
            "awk -F, '{ print $2 }' < table.csv > table.csv",
            "table.csv",
            &[],
        ),
        (
            "awk -F, '{ print $2 }' < table.csv < tabs.tsv",
            "table.csv",
            &[],
        ),
    ];
    let events = replay(
        json!("factory-defaults"),
        cases
            .iter()
            .map(|(command, _, _)| {
                bash(
                    "awk",
                    command,
                    state(vec![
                        file("columns.awk", "FNR > 1 { print $3 }\n"),
                        file(
                            "table.csv",
                            "id,email,api_token,user_ref\nfirst,second,third,fourth\n",
                        ),
                        file("tabs.tsv", "id\ttab_header\nfirst\tsecond\n"),
                        file("spaces.txt", "id  space_header\nfirst  second\n"),
                        file("ragged.csv", "id,email,team\nfirst,second\n"),
                        file("brackets.txt", "id[bracket_header\nfirst[second\n"),
                        file("middle-dots.txt", "id·dot_header\nfirst·second\n"),
                        file("report.txt", ""),
                    ]),
                )
            })
            .collect(),
    );
    for (event, (command, file, expected)) in events.iter().zip(cases) {
        let effects = event["facts"]["plan"]["effects"].as_array().unwrap();
        let read = effects
            .iter()
            .find(|effect| {
                effect["operation"] == "filesystem.read"
                    && effect["resource"]["identity"]["path"] == format!("{WORK}/{file}")
            })
            .unwrap_or_else(|| panic!("missing input read for {command}"));
        let (numbers, headers) = if expected.is_empty() {
            (Value::Null, Value::Null)
        } else {
            let (numbers, headers): (Vec<_>, Vec<_>) = expected.iter().copied().unzip();
            (json!(numbers), json!(headers))
        };
        assert_eq!(
            read["attributes"]["awk_field_numbers"], numbers,
            "{command}"
        );
        assert_eq!(
            read["attributes"]["awk_field_headers"], headers,
            "{command}"
        );
    }
    let inputs = || {
        state(vec![
            file("one.csv", "key,lookup_value\na,b\n"),
            file("two.csv", "id,reading\nc,d\n"),
        ])
    };
    for command in [
        "awk -F, 'NR==FNR {next} {print $2}' one.csv two.csv",
        "awk -F, 'FILENAME == \"two.csv\" {print $2}' one.csv two.csv",
        "awk -F, '{print $2}' - two.csv",
    ] {
        let events = replay(
            json!("factory-defaults"),
            vec![bash("awk", command, inputs())],
        );
        let inputs: Vec<_> = events[0]["facts"]["plan"]["effects"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|effect| {
                effect["operation"] == "filesystem.read"
                    && effect["resource"]["identity"]["path"]
                        .as_str()
                        .is_some_and(|path| path.ends_with(".csv"))
            })
            .collect();
        assert_eq!(
            inputs.len(),
            if command.ends_with("- two.csv") { 1 } else { 2 }
        );
        assert!(
            inputs
                .iter()
                .all(|input| input["attributes"]["awk_field_numbers"].is_null()
                    && input["attributes"]["awk_field_headers"].is_null()),
            "{command}"
        );
    }
}

#[test]
fn case_insensitive_facts_resolve_the_match_locale() {
    let cases = [
        (
            "sed -e 's/item/value/' -f ./match.sed -e 'p'",
            json!({"LC_ALL": "C"}),
            "address",
            json!("C"),
            json!("LC_ALL"),
            true,
        ),
        (
            "read -r name; sed -n -e '/value/Ip' -- \"$name\"",
            json!({"LC_ALL": "C"}),
            "address",
            json!("C"),
            json!("LC_ALL"),
            true,
        ),
        (
            "sed '/private_field/Id'",
            json!({"LANG": "tr_TR.UTF-8"}),
            "address",
            json!("tr_TR.UTF-8"),
            json!("LANG"),
            false,
        ),
        (
            "LC_ALL=C sed '/private_field/Id'",
            json!({"LANG": "tr_TR.UTF-8"}),
            "address",
            json!("C"),
            json!("LC_ALL"),
            true,
        ),
        (
            "sed 's/item/value/I'",
            json!({"LC_ALL": "", "LC_CTYPE": "C", "LANG": "tr_TR.UTF-8"}),
            "substitution",
            json!("C"),
            json!("LC_CTYPE"),
            true,
        ),
        (
            "sed 's/item/value/I'",
            json!({}),
            "substitution",
            Value::Null,
            Value::Null,
            false,
        ),
        (
            "sed 's/item/I/'",
            json!({"LC_ALL": "C"}),
            "",
            Value::Null,
            Value::Null,
            false,
        ),
        (
            "sed --posix '/value/Ip'",
            json!({"LC_ALL": "C"}),
            "",
            Value::Null,
            Value::Null,
            false,
        ),
        (
            "sed 's/item/value/I'",
            json!({"LC_ALL": "C", "POSIXLY_CORRECT": ""}),
            "",
            Value::Null,
            Value::Null,
            false,
        ),
        (
            "LC_ALL=C sed '/[/I]/p'",
            json!({}),
            "",
            Value::Null,
            Value::Null,
            false,
        ),
        (
            "LC_ALL=C sed '/[/x]/Ip'",
            json!({}),
            "address",
            json!("C"),
            json!("LC_ALL"),
            true,
        ),
        (
            "LC_ALL=C sed '/[[:alpha:]/x]/Ip'",
            json!({}),
            "address",
            json!("C"),
            json!("LC_ALL"),
            true,
        ),
        (
            "LC_ALL=C sed 's/[/x]/[/I'",
            json!({}),
            "substitution",
            json!("C"),
            json!("LC_ALL"),
            true,
        ),
        (
            "grep -i item",
            json!({"LC_ALL": "", "LC_CTYPE": "C"}),
            "grep_ignore_case",
            json!("C"),
            json!("LC_CTYPE"),
            true,
        ),
        (
            "grep '[A-Z]'",
            json!({"LC_ALL": "", "LC_COLLATE": "C"}),
            "bracket_range",
            json!("C"),
            json!("LC_COLLATE"),
            true,
        ),
        (
            r"sed 's/item/\U&/'",
            json!({"LC_ALL": "C"}),
            "sed_case_conversion",
            json!("C"),
            json!("LC_ALL"),
            true,
        ),
        (
            r"sed 's/item/\U&/'",
            json!({"LC_ALL": "C", "POSIXLY_CORRECT": ""}),
            "",
            Value::Null,
            Value::Null,
            false,
        ),
    ];
    for (command, env, kind, locale, variable, established) in cases {
        let mut script = file("filter.sh", &format!("#!/bin/bash\n{command} input.txt\n"));
        script["executable"] = json!(true);
        let mut supplied = state(vec![
            script,
            file("input.txt", "item\n"),
            file("match.sed", "/VALUE/Ip\n"),
        ]);
        supplied["env"]
            .as_object_mut()
            .unwrap()
            .extend(env.as_object().unwrap().clone());
        let events = replay(
            json!("factory-defaults"),
            vec![bash("sed", "./filter.sh", supplied)],
        );
        let plan = &events[0]["facts"]["plan"];
        let facts: Vec<_> = plan["provenance"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["kind"] == "case_insensitive_match")
            .collect();
        if kind.is_empty() {
            assert!(facts.is_empty(), "{facts:?}");
            continue;
        }
        let [fact] = facts.as_slice() else {
            panic!("{facts:?}")
        };
        assert_eq!(fact["match_kind"], kind);
        assert_eq!(fact["locale"], locale);
        assert_eq!(fact["locale_variable"], variable);
        assert_eq!(fact["locale_established"], established);
        let execution = fact["execution"].as_u64().unwrap() as usize;
        assert_eq!(
            plan["execution_graph"]["nodes"][execution]["subject"]["argv"][0],
            if command.starts_with("grep ") {
                "grep"
            } else {
                "sed"
            }
        );
    }
}

#[test]
fn sed_addressed_results_require_stable_operands_and_input() {
    let aliased = json!({
        "requested": format!("{WORK}/copy"), "resolved": format!("{WORK}/copy"),
        "kind": "symlink", "exists": true, "target_kind": "file",
        "realpath": format!("{WORK}/colors"), "link_text": "colors"
    });
    for (command, mode, output, expected) in [
        (
            "sed -i '2s/red/tan/1' colors",
            json!({"LC_ALL": "C.UTF-8"}),
            None,
            Some("café tan red"),
        ),
        (
            "sed -i '2s/red/tan/w copy' colors",
            json!({}),
            Some(aliased),
            None,
        ),
        (
            "sed -i '2s/red/tan/w copy' colors",
            json!({}),
            Some(entry("copy", "missing")),
            Some("café tan red"),
        ),
        (
            "sed -i '2s/red/tan/' colors -E",
            json!({"POSIXLY_CORRECT": "1"}),
            None,
            None,
        ),
        (
            "sed '2s/red/tan/' colors -i",
            json!({"POSIXLY_CORRECT": "1"}),
            None,
            None,
        ),
    ] {
        let mut paths = vec![file("colors", "blue\ncafé red red\n")];
        paths.extend(output);
        let mut supplied = state(paths);
        supplied["env"]
            .as_object_mut()
            .unwrap()
            .extend(mode.as_object().unwrap().clone());
        let events = replay(
            json!("factory-defaults"),
            vec![bash("sed", command, supplied)],
        );
        let edits = events[0]["edits"].as_array().unwrap();
        let result = edits
            .iter()
            .find_map(|edit| edit["substituted_lines"][0]["after"].as_str());
        assert_eq!(result, expected, "{command}");
    }
}

#[test]
fn sed_regex_extensions_follow_the_session_platform() {
    for (platform, program, line, expected) in [
        ("linux", r"2s/a\+b/X/", "aaab", Some("X")),
        ("macos", r"2s/a\+b/X/", "aaab", None),
        ("linux", "2s/[[:<:]]red/X/g", "bred red", None),
        ("macos", "2s/[[:<:]]red/X/g", "bred red", Some("bred X")),
        ("linux", "2s/^r.d$/X/M", "red", Some("X")),
        ("macos", "2s/^r.d$/X/M", "red", None),
        ("linux", r"2s/\(a\)\1/X/I", "aA", Some("X")),
        ("macos", r"2s/\(a\)\1/X/I", "aA", None),
        ("macos", r"2s/\(a\)\1/X/", "aa", Some("X")),
        ("macos", r"2s/\(\(a\)*b\)*\2/X/", "abba", None),
    ] {
        let mut supplied = state(vec![file("colors", &format!("blue\n{line}\n"))]);
        supplied["platform"] = json!(platform);
        supplied["env"]["LC_ALL"] = json!("C");
        let input = session(
            json!("factory-defaults"),
            vec![bash(
                "sed",
                &format!("/usr/bin/sed -i.bak '{program}' colors"),
                supplied,
            )],
        );
        let mut input: Value = serde_json::from_str(&input).unwrap();
        input["context"]["platform"] = json!(platform);
        let result: Value =
            serde_json::from_str(&crate::session_replay::replay(&input.to_string()).unwrap())
                .unwrap();
        let result = result["events"][0]["edits"]
            .as_array()
            .unwrap()
            .iter()
            .find_map(|edit| edit["substituted_lines"][0]["after"].as_str());
        assert_eq!(result, expected, "{platform}: {program}");
    }
}
