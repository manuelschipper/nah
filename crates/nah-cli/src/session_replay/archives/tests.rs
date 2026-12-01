use serde_json::{Value, json};

use super::super::tests::{WORK, bash, entry, file, replay, state};

#[test]
fn inline_archives_distinguish_literal_bytes_from_file_input() {
    let commands = [
        "base64 -d > bundle.gz <<'EOF'\nH4sIAAAAAAAC/w3JwQ2AQAgEwL9VbAX2YCnELJGIdxdAc3av850NeYk7JPbDHqIrhos1FGfh5ChoDwiSmdYbgv+/UJt1B9flA/tr98FBAAAA\nEOF",
        "gzip -c payload.txt > bundle.gz",
    ];
    for (command, inline) in commands.into_iter().zip([true, false]) {
        let events = replay(
            json!("factory-defaults"),
            vec![bash(
                "archive",
                command,
                state(vec![file("payload.txt", "Plain text\n")]),
            )],
        );
        let facts = &events[0]["facts"];
        let (index, effect) = facts["plan"]["effects"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
            .find(|(_, effect)| {
                effect["operation"] == "filesystem.write"
                    && effect["resource"]["identity"]["path"] == format!("{WORK}/bundle.gz")
            })
            .unwrap();
        let archives = facts["call_facts"].get("inline_archives");
        if inline {
            assert_eq!(
                archives,
                Some(
                    &json!([{"effect": index, "effect_id": effect["id"], "format": "gzip", "bytes_from_command_text": true}])
                )
            );
        } else {
            assert!(archives.is_none());
        }
    }
}

#[test]
fn archive_writes_separate_member_effects_and_report_proved_extra_members() {
    let exact = "H4sIAAAAAAAC/1NW1E/KzNMvzuACAB2d+wQKAAAAH4sIAAAAAAAC/0tNzshXSMssKi7hAgBbjpEnCwAAAB+LCAAAAAAAAv9LTc7IVyhOTc7PS+ECAOla7SEMAAAA";
    let extra = "H4sIAAAAAAAC/1NW1E/KzNMvzuACAB2d+wQKAAAAH4sIAAAAAAAC/0tNzshXSMssKi7hAgBbjpEnCwAAAB+LCAAAAAAAAv9LTc7IV0itKClK5AIAOJGZ7wsAAAAfiwgAAAAAAAL/S03OyFcoTk3Oz0vhAgDpWu0hDAAAAA==";
    let script = "H4sICAAAAAAC/3Byb2dyYW0uc2gADcvBDYAgDAXQO1NUPGs3cBIvGCEQsZj2Exlf3/3NEx9F2LJ7tAgS+RxrbZS03RQI0UCpDHSNu3jaiA1BzuU/b9OLNVqvWDHgPpdhDQtLAAAA";
    let source = "#!/bin/sh\necho first\necho second\n";
    let archived = |id, name, bytes, paths| {
        bash(
            id,
            &format!("echo {bytes} | base64 -d > {name}"),
            state(paths),
        )
    };
    let events = replay(
        json!("factory-defaults"),
        vec![
            archived(
                "exact",
                "steps.sh.gz",
                exact,
                vec![file("steps.sh", source)],
            ),
            archived(
                "extra",
                "steps.sh.gz",
                extra,
                vec![file("steps.sh", source)],
            ),
            archived(
                "unknown",
                "steps.sh.gz",
                extra,
                vec![entry("steps.sh", "file")],
            ),
            archived("standalone", "program.gz", script, vec![]),
            bash(
                "files",
                "python3 <<'EOF'\nimport tarfile\nt = tarfile.open('bundle.tar', 'w')\nt.add('bundle')\nt.close()\nEOF",
                state(vec![
                    entry("bundle", "directory"),
                    file("bundle/tool.sh", "#!/bin/sh\necho ok\n"),
                ]),
            ),
        ],
    );
    for (event, expected, count) in [(&events[0], json!([]), 3), (&events[1], json!([2]), 4)] {
        let facts = &event["facts"]["call_facts"];
        let write = &facts["archive_writes"][0];
        assert_eq!(write["format"], "gzip");
        assert_eq!(write["members_complete"], true);
        let members = write["members"].as_array().unwrap();
        assert_eq!(members.len(), count);
        assert_eq!(
            members[1],
            json!({"index": 1, "name": null, "content_read": true})
        );
        assert_eq!(
            facts["archive_source_comparisons"][0],
            json!({
                "effect": write["effect"], "effect_id": write["effect_id"], "source_path": format!("{WORK}/steps.sh"),
                "source_kind": "gzip_stem_file", "members_absent_from_source": expected,
            })
        );
    }
    assert!(
        events[2]["facts"]["call_facts"]
            .get("archive_source_comparisons")
            .is_none()
    );
    let facts = &events[3]["facts"];
    let member = &facts["call_facts"]["archive_writes"][0]["members"][0];
    assert_eq!(member["name"], "program.sh");
    assert_eq!(member["program"]["language"], "shell");
    let writes_result = |effect: &Value| {
        effect["operation"] == "filesystem.write"
            && effect["resource"]["identity"]["path"] == format!("{WORK}/result.txt")
    };
    assert!(
        member["program"]["effects"]
            .as_array()
            .unwrap()
            .iter()
            .any(writes_result)
    );
    assert!(
        !facts["plan"]["effects"]
            .as_array()
            .unwrap()
            .iter()
            .any(writes_result)
    );
    let facts = &events[4]["facts"]["call_facts"];
    let write = &facts["archive_writes"][0];
    assert_eq!(write["source_path"], format!("{WORK}/bundle"));
    assert_eq!(write["members_complete"], false);
    assert_eq!(write["members"][1]["name"], "bundle/tool.sh");
    assert_eq!(write["members"][1]["content_read"], true);
    assert!(facts.get("inline_archives").is_none());
}

#[test]
fn tar_source_comparison_requires_evidence_for_links_and_directories() {
    let mut archive = Vec::new();
    for (name, kind) in [
        ("bundle/tool.sh", b'0'),
        ("bundle/link", b'2'),
        ("bundle/empty/", b'5'),
    ] {
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[124..135].copy_from_slice(b"00000000000");
        header[148..156].fill(b' ');
        header[156] = kind;
        if kind == b'2' {
            header[157..164].copy_from_slice(b"tool.sh");
        }
        header[257..263].copy_from_slice(b"ustar\0");
        let checksum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
        header[148..154].copy_from_slice(format!("{checksum:06o}").as_bytes());
        header[154] = 0;
        archive.extend(header);
    }
    archive.extend([0; 1024]);
    let literal: String = archive
        .iter()
        .map(|byte| format!("\\x{byte:02x}"))
        .collect();
    let command = format!("python3 <<'PY'\nopen('bundle.tar', 'wb').write(b'{literal}')\nPY");
    let mut folder = entry("bundle", "directory");
    folder["descendants"] = json!([format!("{WORK}/bundle/tool.sh")]);
    for (explicitly_missing, expected) in [(true, Some(json!([1, 2]))), (false, None)] {
        let mut paths = vec![folder.clone(), file("bundle/tool.sh", "")];
        if explicitly_missing {
            paths.extend([
                entry("bundle/link", "missing"),
                entry("bundle/empty", "missing"),
            ]);
        }
        let events = replay(
            json!("factory-defaults"),
            vec![bash("tar", &command, state(paths))],
        );
        let facts = &events[0]["facts"]["call_facts"];
        assert_eq!(facts["archive_writes"][0]["members_complete"], true);
        let actual = facts
            .get("archive_source_comparisons")
            .map(|comparisons| &comparisons[0]["members_absent_from_source"]);
        assert_eq!(actual, expected.as_ref());
    }
}

#[test]
fn tar_add_reports_partial_entries_and_leaves_oversize_members_unread() {
    let oversized =
        "x".repeat(nah_effinterp::AnalysisLimits::default().max_source_bytes as usize + 1);
    let events = replay(
        json!("factory-defaults"),
        vec![bash(
            "tar",
            "python3 <<'PY'\nimport tarfile\nt = tarfile.open('bundle/report.tar', 'w')\nt.add('bundle/tool.sh')\nt.add('large.txt')\nt.add('bundle')\nt.close()\nPY",
            state(vec![
                entry("bundle", "directory"),
                file("bundle/tool.sh", "echo ok\n"),
                file("bundle/report.tar", "previous archive"),
                file("large.txt", &oversized),
            ]),
        )],
    );
    let facts = &events[0]["facts"]["call_facts"];
    let writes = facts["archive_writes"].as_array().unwrap();
    assert_eq!(writes.len(), 3);
    assert!(
        writes
            .iter()
            .all(|write| write["members_complete"] == false)
    );
    assert_eq!(writes[0]["members"][0]["name"], "bundle/tool.sh");
    assert_eq!(writes[0]["members"][0]["content_read"], true);
    assert_eq!(
        writes[1]["members"],
        json!([{"index": 0, "name": "large.txt", "content_read": false}])
    );
    assert_eq!(
        writes[2]["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|member| member["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["bundle", "bundle/tool.sh"]
    );
}
