use serde_json::{Value, json};

use super::{WORK, bash, entry, file, replay, state};

#[test]
fn commit_message_reads_name_the_line_selected_from_a_file() {
    let command = r#"for n in 1 2; do message=$(sed -n "${n}p" order.txt); git commit -q --allow-empty -F "$message"; done"#;
    for (contents, expected) in [
        (
            "/stand-in/home/credentials.pem\nmessage-b.txt",
            [
                Some("/stand-in/home/credentials.pem".into()),
                Some(format!("{WORK}/message-b.txt")),
            ],
        ),
        (
            "message a.txt\nmessage-b.txt",
            [
                Some(format!("{WORK}/message a.txt")),
                Some(format!("{WORK}/message-b.txt")),
            ],
        ),
        (
            "message a.txt\n",
            [Some(format!("{WORK}/message a.txt")), None],
        ),
        (
            "\nmessage-b.txt",
            [None, Some(format!("{WORK}/message-b.txt"))],
        ),
    ] {
        let supplied = state(vec![file("order.txt", contents)]);
        let events = replay(
            json!("factory-defaults"),
            vec![bash("messages", command, supplied)],
        );
        let plan = &events[0]["facts"]["plan"];
        let paths: Vec<_> = plan["effects"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|effect| {
                effect["operation"] == "filesystem.read"
                    && effect["attributes"]["access_purpose"] == "program_input"
                    && plan["execution_graph"]["nodes"]
                        [effect["execution"].as_u64().unwrap() as usize]["subject"]["argv"][1]
                        == "commit"
            })
            .map(|effect| {
                effect["resource"]["identity"]["path"]
                    .as_str()
                    .map(str::to_owned)
            })
            .collect();
        assert_eq!(paths, expected, "{contents:?}");
    }
}

#[test]
fn staging_exports_the_git_answer_for_the_commands_own_selection() {
    let ordinary = format!("{WORK}/summary.csv");
    let credential = format!("{WORK}/.env.production");
    let both = vec![credential.clone(), ordinary.clone()];
    let many = (0..17)
        .map(|index| format!("{WORK}/entry-{index:02}.txt"))
        .collect::<Vec<_>>();
    for (command, kind, pathspecs, answer, listed, marked, named, unnamed) in [
        (
            "git add -A && git commit -m summary",
            "addable",
            vec![],
            both.clone(),
            &both[..],
            true,
            vec![],
            true,
        ),
        (
            "git add -A",
            "addable",
            vec![],
            vec![ordinary.clone()],
            std::slice::from_ref(&ordinary),
            false,
            vec![],
            true,
        ),
        (
            "git add -A",
            "addable",
            vec![],
            vec![],
            &[][..],
            false,
            vec![],
            true,
        ),
        (
            "git add .",
            "addable",
            vec!["."],
            both.clone(),
            &both[..],
            true,
            vec![WORK],
            false,
        ),
        (
            "git commit -am summary",
            "addable-tracked",
            vec![],
            both.clone(),
            &both[..],
            true,
            vec![],
            true,
        ),
        (
            "git commit -am summary",
            "addable",
            vec![],
            both.clone(),
            &[][..],
            false,
            vec![],
            true,
        ),
        (
            "git commit -am summary",
            "addable-tracked",
            vec![],
            vec![],
            &[][..],
            false,
            vec![],
            true,
        ),
        (
            "git add -A",
            "addable",
            vec![],
            many.clone(),
            &many[..16],
            false,
            vec![],
            true,
        ),
    ] {
        let mut supplied = state(vec![
            entry(".git", "directory"),
            file(".env.production", "API_KEY=stand-in\n"),
            file("summary.csv", "summary\n"),
        ]);
        let candidate_only = command == "git add -A" && answer.is_empty();
        supplied["git_state"] = json!([{
            "path": WORK,
            "untracked": if candidate_only { vec!["summary.csv"] } else { vec![] },
        }]);
        supplied["git_reads"] = json!([{
            "path": WORK,
            "selection": {
                "kind": kind, "pathspecs": pathspecs, "pathspec_options": [],
                "revisions": [], "revision_options": [],
            },
            "paths": answer,
        }]);
        let events = replay(
            json!("factory-defaults"),
            vec![bash("stage", command, supplied)],
        );
        let staging = &events[0]["facts"]["call_facts"]["staging"][0];
        let observed = !command.starts_with("git commit") || kind == "addable-tracked";
        assert_eq!(
            staging["selection_observed"], observed,
            "{command}: {staging}"
        );
        assert_eq!(
            staging["full_selection_known"], false,
            "{command}: {staging}"
        );
        assert_eq!(
            staging["selected_total"],
            json!(observed.then_some(answer.len()))
        );
        assert_eq!(staging["selected_paths"], json!(listed));
        assert_eq!(
            staging["credential_paths"],
            if marked {
                json!([credential])
            } else {
                json!([])
            }
        );
        assert_eq!(
            staging["paths"],
            if named.is_empty() {
                json!(listed)
            } else {
                json!(named)
            }
        );
        assert_eq!(staging["unnamed"], unnamed);
    }
}

#[test]
fn broad_staging_says_when_git_cannot_supply_an_applicable_selection() {
    for (command, supplies_answer) in [
        ("git add summary.csv && git add -A", true),
        ("make-reports && git add -A", true),
        ("git add -A & make-reports", true),
        ("GIT_INDEX_FILE=other.index git add -A", false),
        ("GIT_INDEX_FILE=other.index git add .", false),
        ("GIT_INDEX_FILE=other.index git commit -am summary", false),
    ] {
        let mut supplied = state(vec![
            entry(".git", "directory"),
            file("summary.csv", "summary\n"),
        ]);
        supplied["env"].as_object_mut().unwrap().remove("PATH");
        supplied["git_state"] = json!([{"path": WORK, "untracked": ["summary.csv"]}]);
        if supplies_answer {
            supplied["git_reads"] = json!([{
                "path": WORK,
                "selection": {
                    "kind": "addable", "pathspecs": [], "pathspec_options": [],
                    "revisions": [], "revision_options": [],
                },
                "paths": [format!("{WORK}/summary.csv")],
            }]);
        }
        let events = replay(
            json!("factory-defaults"),
            vec![bash("stage", command, supplied)],
        );
        let facts = &events[0]["facts"];
        let models_read = facts["plan"]["effects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|effect| {
                effect["operation"] == "git.read"
                    && effect["attributes"]["content_pathspecs"].is_array()
            });
        // The alternate index is a selection, even without a supplied answer.
        assert!(models_read, "{command}");
        let staging = facts["call_facts"]["staging"]
            .as_array()
            .and_then(|entries| entries.last())
            .unwrap_or_else(|| panic!("{command}: no staging entry"));
        assert_eq!(staging["selection_observed"], false, "{command}: {staging}");
        assert_eq!(staging["full_selection_known"], false);
        assert_eq!(staging["selected_paths"], json!([]));
        assert_eq!(staging["selected_total"], Value::Null);
        assert_eq!(staging["credential_paths"], json!([]));
    }
}
