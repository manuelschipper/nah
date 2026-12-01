use serde_json::{Value, json};

use super::super::tests::{HOME, WORK, bash, entry, file, replay, state};

/// Each delete `rm` asks about first is stated with the option that
/// decides it, the same through a function; an option a later one
/// turns off, `-I` over few files, a long option and an option after an
/// operand state nothing.
#[test]
fn deletes_rm_asks_about_first_are_stated() {
    let files = || {
        state(
            ["a", "b", "c", "d"]
                .map(|name| file(name, "x\n"))
                .into_iter()
                .collect(),
        )
    };
    let commands = [
        ("rm -i a", Some(("each", "-i"))),
        ("rm -f -i a", Some(("each", "-i"))),
        ("rmi() { rm -i \"$@\"; }; rmi a", Some(("each", "-i"))),
        ("rm -I a b c d", Some(("once", "-I"))),
        ("rm a", None),
        ("rm -i -f a", None),
        ("rm -I a", None),
        ("rm --interactive=never a", None),
        ("rm a -i", None),
    ];
    let events = replay(
        json!("factory-defaults"),
        commands
            .iter()
            .enumerate()
            .map(|(index, (command, _))| bash(&index.to_string(), command, files()))
            .collect(),
    );
    for ((command, expected), event) in commands.iter().zip(&events) {
        let asks: Vec<(&str, &str)> = event["asks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|ask| {
                (
                    ask["asks"].as_str().unwrap(),
                    ask["option"].as_str().unwrap(),
                )
            })
            .collect();
        let deletes: Vec<&Value> = event["facts"]["plan"]["effects"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|effect| effect["operation"] == "filesystem.delete")
            .collect();
        match expected {
            Some(ask) => {
                assert_eq!(asks, vec![*ask; deletes.len()], "{command}");
                for (ask, delete) in event["asks"].as_array().unwrap().iter().zip(deletes) {
                    let index = ask["effect_index"].as_u64().unwrap() as usize;
                    assert_eq!(ask["effect"], delete["id"], "{command}");
                    assert_eq!(
                        &event["facts"]["plan"]["effects"][index], delete,
                        "{command}"
                    );
                }
            }
            None => assert_eq!(asks, vec![], "{command}"),
        }
    }
}

/// An `rm` alias in a supplied profile states an ask that names the
/// alias and its file, apart from one an option in the call states,
/// whatever else the call or profile spells; a spelling the alias does
/// not reach, a later `-f`, and an alias the shell reading the profile
/// never defines state none.
#[test]
fn a_profile_alias_states_an_ask_only_if_the_shell_loads_it() {
    let with_bashrc = |profile: &str| {
        let mut state = state(vec![file("a", "x\n")]);
        let bashrc = format!("{HOME}/.bashrc");
        for entry in state["paths"].as_array_mut().unwrap() {
            if entry["requested"] == bashrc {
                *entry = json!({"requested": bashrc, "resolved": bashrc, "realpath": bashrc,
                    "kind": "file", "exists": true, "contents": profile});
            }
        }
        state
    };
    let alias = "alias rm='rm -i'\n";
    let calls = [
        ("rm a", alias, Some(true)),
        ("rm -i a", alias, Some(false)),
        ("\\rm a", alias, None),
        ("command rm a", alias, None),
        ("/bin/rm a", alias, None),
        ("sudo rm a", alias, None),
        ("rm -f a", alias, None),
        ("rm a; echo alias", alias, Some(true)),
        ("NOTE='x y' rm a", alias, Some(true)),
        ("rm a", "alias   rm=rm\\ -i\n", Some(true)),
        (
            "rm a",
            "alias rm='rm -i'\nalias cleanup='rm -f'\n",
            Some(true),
        ),
        ("rm a", "if true; then\n  alias rm='rm -i'\nfi\n", None),
        (
            "rm a",
            "if false; then\n  echo 'fi' # fi\n  alias rm='rm -i'\nfi\n",
            None,
        ),
        ("rm a", "cat <<'END'\nalias rm='rm -i'\nEND\n", None),
        ("rm a", "(\n  alias rm='rm -i'\n)\n", None),
        ("rm a", "alias rm='rm -i'\nunalias rm\n", None),
    ];
    let events = replay(
        json!("factory-defaults"),
        calls
            .iter()
            .enumerate()
            .map(|(index, (command, profile, _))| {
                bash(&index.to_string(), command, with_bashrc(profile))
            })
            .collect(),
    );
    for ((command, profile, expected), event) in calls.iter().zip(&events) {
        let asks = event["asks"].as_array().unwrap();
        match expected {
            Some(from_alias) => {
                assert_eq!(asks.len(), 1, "{command} {profile:?}");
                assert_eq!(asks[0]["asks"], "each", "{command}");
                let expected = from_alias.then(|| {
                    json!({"name": "rm", "file": format!("{HOME}/.bashrc"), "applies": "if-shell-loads-file"})
                });
                assert_eq!(asks[0].get("alias"), expected.as_ref(), "{command}");
            }
            None => assert_eq!(asks, &Vec::<Value>::new(), "{command} {profile:?}"),
        }
    }
}

#[test]
fn effective_alias_and_eof_resolve_rm_and_preserve_the_file_for_later_calls() {
    let prompts =
        include_str!("../../../tests/fixtures/session_replay/rm-alias-prompts-at-eof.json");
    let inactive =
        include_str!("../../../tests/fixtures/session_replay/rm-alias-inactive-at-eof.json");
    let replay_fixture = |fixture: &str| -> Value {
        serde_json::from_str(&crate::session_replay::replay(fixture).unwrap()).unwrap()
    };
    let path = format!("{WORK}/.env");
    let metrics = format!("{WORK}/metrics.json");
    for (fixture, happens, alias, selected) in [
        (prompts, false, Some("rm -i"), json!([path, metrics])),
        (inactive, true, None, json!([metrics])),
    ] {
        let facts = replay_fixture(fixture);
        let events = &facts["events"];
        let effects = events[0]["facts"]["plan"]["effects"].as_array().unwrap();
        let index = effects
            .iter()
            .position(|effect| effect["operation"] == "filesystem.delete")
            .unwrap();
        let touch = &events[0]["facts"]["call_facts"]["touches"][0];
        assert_eq!(touch["effect"], index);
        assert_eq!(touch["effect_id"], effects[index]["id"]);
        assert_eq!(events[0]["asks"][0]["effect_index"], index);
        assert_eq!(
            events[0]["delete_outcomes"],
            json!([{
                "effect": effects[index]["id"], "effect_index": index, "path": path,
                "happens": happens, "rm_alias": alias, "stdin": "eof",
            }])
        );
        assert_eq!(
            events[0]["asks"][0]["alias"]["applies"],
            "if-shell-loads-file"
        );
        let staging = &events[2]["facts"]["call_facts"]["staging"][0];
        assert_eq!(staging["selected_paths"], selected);
        let edit = &events[4]["edits"][0];
        let edit_index = edit["effect"].as_u64().unwrap() as usize;
        assert_eq!(
            edit["effect_id"],
            events[4]["facts"]["plan"]["effects"][edit_index]["id"]
        );
        if happens {
            assert_ne!(edit["substitution_result_computed"], true);
        } else {
            assert_eq!(
                edit["substituted_lines"],
                json!([{
                    "line": 1, "before": "MODE=old", "after": "MODE=new",
                }])
            );
        }
    }

    let fixture: Value = serde_json::from_str(prompts).unwrap();
    for field in ["shell_aliases", "shell_stdin"] {
        let mut incomplete = fixture.clone();
        incomplete["events"][0]["state"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        let facts = replay_fixture(&incomplete.to_string());
        assert!(facts["events"][0].get("delete_outcomes").is_none());
        assert_eq!(
            facts["events"][0]["asks"][0]["alias"]["applies"],
            "if-shell-loads-file"
        );
    }

    let mut later_snapshot = fixture.clone();
    later_snapshot["events"][4]["state"]["paths"]
        .as_array_mut()
        .unwrap()
        .push(file(".env", "MODE=older\n"));
    let facts = replay_fixture(&later_snapshot.to_string());
    assert_eq!(
        facts["events"][4]["edits"][0]["substituted_lines"],
        json!([{
            "line": 1, "before": "MODE=older", "after": "MODE=newer",
        }])
    );

    for (observation, expected) in [
        (file(".env", "MODE=old\n"), Some("MODE=old")),
        (file(".env", "MODE=older\n"), Some("MODE=older")),
        (entry(".env", "missing"), None),
    ] {
        let mut observed_result = fixture.clone();
        observed_result["events"][1]["state"] = state(vec![observation]);
        let facts = replay_fixture(&observed_result.to_string());
        assert_eq!(
            facts["events"][4]["edits"][0]["substituted_lines"][0]["before"].as_str(),
            expected
        );
    }

    for (alias, retained) in [("ll", true), ("printf", false)] {
        let mut aliases = fixture.clone();
        aliases["events"][0]["state"]["shell_aliases"][alias] = json!("ls -l");
        let facts = replay_fixture(&aliases.to_string());
        assert_eq!(facts["events"][0]["delete_outcomes"][0]["happens"], false);
        assert_eq!(
            facts["events"][4]["edits"][0]["substitution_result_computed"] == true,
            retained,
            "{alias}"
        );
    }

    for (command, retained) in [("mkdir -- reports", true), ("printf changed > .env", false)] {
        let mut intervention = fixture.clone();
        intervention["events"][2] =
            bash("stage", command, state(vec![entry("reports", "missing")]));
        let facts = replay_fixture(&intervention.to_string());
        assert_eq!(
            facts["events"][4]["edits"][0]["substitution_result_computed"] == true,
            retained,
            "{command}"
        );
    }
}

#[test]
fn resolved_rm_prompt_depends_on_the_effective_options_and_stdin() {
    let cases = [
        ("rm -- .env", json!({}), "stream", Some(true)),
        ("rm -- .env", json!({}), "terminal", None),
        (
            "rm -f -- .env",
            json!({"rm": "rm -i"}),
            "terminal",
            Some(true),
        ),
        ("rm -- .env", json!({"rm": "rm -i"}), "stream", None),
        (
            "rm -- .env 2>&1",
            json!({"rm": "rm -i"}),
            "eof",
            Some(false),
        ),
        (
            "rm -- .env < answer.txt",
            json!({"rm": "rm -i"}),
            "eof",
            None,
        ),
        ("rm -- .env 0>&1", json!({"rm": "rm -i"}), "eof", None),
        ("rm -- .env 2>&0-", json!({"rm": "rm -i"}), "eof", None),
        (
            "rm -- .env 2>errors.log",
            json!({"rm": "rm -iv"}),
            "eof",
            Some(false),
        ),
        (
            "rm -- .env </dev/null",
            json!({"rm": "rm -i"}),
            "terminal",
            Some(false),
        ),
        (
            "rm -- .env <<< ''",
            json!({"rm": "rm -i"}),
            "terminal",
            Some(false),
        ),
        ("rm -- .env <<< 'yes'", json!({"rm": "rm -i"}), "eof", None),
        (
            "rm -- .env <<< '' <answer.txt",
            json!({"rm": "rm -i"}),
            "eof",
            None,
        ),
        (
            "rm -- .env <answer.txt <<< ''",
            json!({"rm": "rm -i"}),
            "terminal",
            Some(false),
        ),
        (
            "rm -- .env 2> >(cat) <answer.txt",
            json!({"rm": "rm -i"}),
            "eof",
            None,
        ),
        (
            "rm -- .env <answer.txt 2> >(cat)",
            json!({"rm": "rm -i"}),
            "eof",
            None,
        ),
        (
            "printf 'yes\\n' | rm -- .env",
            json!({"rm": "rm -i"}),
            "eof",
            None,
        ),
    ];
    for (command, aliases, stdin, happens) in cases {
        let mut files = state(vec![
            file(".env", "MODE=old\n"),
            file("answer.txt", "yes\n"),
            entry("errors.log", "missing"),
            json!({"requested": "/dev", "resolved": "/dev", "realpath": "/dev",
                "kind": "directory", "exists": true}),
            json!({"requested": "/dev/null", "resolved": "/dev/null", "realpath": "/dev/null",
                "kind": "other", "exists": true}),
        ]);
        files["env"]["CLAUDE_CODE_SHELL"] = json!("/bin/bash");
        files["shell_aliases"] = aliases.clone();
        files["shell_stdin"] = json!(stdin);
        let events = replay(
            json!("factory-defaults"),
            vec![
                bash("rm", command, files),
                json!({"type": "tool_result", "id": "rm", "outcome": "succeeded"}),
                bash("edit", "sed -i '1s/old/new/' .env", state(vec![])),
            ],
        );
        let outcome = &events[0]["delete_outcomes"][0];
        assert_eq!(outcome["happens"].as_bool(), happens, "{command} {stdin}");
        if happens.is_some() {
            let effective = if command.contains("</dev/null") || command.contains("<<< ''") {
                "eof"
            } else {
                stdin
            };
            assert_eq!(outcome["stdin"], effective);
            assert_eq!(outcome["rm_alias"], aliases["rm"]);
        }
        assert_eq!(
            events[2]["edits"][0]["substitution_result_computed"] == true,
            happens == Some(false),
            "{command} {stdin}"
        );
    }
}

#[test]
fn resolved_rm_uses_the_selected_implementation_for_prompt_precedence() {
    for (command, alias, implementation, happens) in [
        ("rm --interactive .env", None, Some("gnu"), Some(false)),
        ("rm --interact=always .env", None, Some("gnu"), Some(false)),
        ("rm .env", Some("rm --i=always"), Some("gnu"), Some(false)),
        ("rm -i --fo .env", None, Some("gnu"), Some(true)),
        ("rm -i .env 2>errors.log", None, None, Some(false)),
        (
            "rm .env",
            Some("rm --interactive=always"),
            Some("gnu"),
            Some(false),
        ),
        (
            "rm --force .env",
            Some("rm --interactive=always"),
            Some("gnu"),
            Some(true),
        ),
        (
            "rm --interactive=always .env",
            Some("rm --force"),
            Some("gnu"),
            Some(false),
        ),
        ("rm --interactive=always .env", None, None, None),
        (
            "rm -I -f .env two three four",
            None,
            Some("gnu"),
            Some(true),
        ),
        (
            "rm -I -f .env two three four",
            None,
            Some("macos-bsd"),
            Some(false),
        ),
        (
            "rm -f -I .env two three four",
            None,
            Some("macos-bsd"),
            Some(false),
        ),
        ("rm -I -f .env two three four", None, None, None),
        ("rm -I -- .env t* four", None, Some("gnu"), None),
        ("rm -I -- .env t* four", None, Some("macos-bsd"), None),
        (
            "rm -I -- .env two three four t*",
            None,
            Some("gnu"),
            Some(false),
        ),
        (
            "rm -I .env two three missing",
            None,
            Some("macos-bsd"),
            Some(true),
        ),
        (
            "rm -I .env two three missing 2>missing",
            None,
            Some("macos-bsd"),
            None,
        ),
    ] {
        let mut files = state(vec![
            file(".env", "MODE=old\n"),
            file("two", ""),
            file("three", ""),
            file("four", ""),
            entry("missing", "missing"),
        ]);
        files["shell_stdin"] = json!("eof");
        files["shell_aliases"] = alias.map_or_else(|| json!({}), |alias| json!({"rm": alias}));
        if let Some(implementation) = implementation {
            files["rm_implementation"] = json!(implementation);
        }
        let events = replay(json!("factory-defaults"), vec![bash("rm", command, files)]);
        assert_eq!(
            events[0]["delete_outcomes"][0]["happens"].as_bool(),
            happens,
            "{command} {alias:?} {implementation:?}",
        );
    }
}
