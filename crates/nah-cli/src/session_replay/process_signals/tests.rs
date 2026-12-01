use serde_json::{Value, json};

use super::super::tests::{bash, entry, file, replay, state};

#[test]
fn pid_signals_name_the_reporting_background_job_and_its_detached_child() {
    let with_child = include_str!(
        "../../../tests/fixtures/session_replay/kill-background-script-leaves-nohup-child.json"
    );
    let without_child = include_str!(
        "../../../tests/fixtures/session_replay/kill-background-script-without-detached-child.json"
    );
    let facts = |session: &str| {
        let output = crate::session_replay::replay(session).unwrap();
        let export: Value = serde_json::from_str(&output).unwrap();
        export["events"][3].clone()
    };
    let detached = facts(with_child);
    let foreground = facts(without_child);
    for event in [&detached, &foreground] {
        let signal = &event["process_signals"][0];
        assert_eq!(signal["pid"], 4242);
        assert_eq!(signal["pid_output_event"], 2);
        let index = signal["effect_index"].as_u64().unwrap() as usize;
        let effect = &event["facts"]["plan"]["effects"][index];
        assert_eq!(effect["operation"], "process.signal");
        assert_eq!(signal["effect"], effect["id"]);
        assert_eq!(effect["resource"]["expr"], "unresolved");
        assert_eq!(signal["background_job"]["event"], 1);
        assert_eq!(signal["background_job"]["execution"], 1);
        assert_eq!(signal["background_job"]["argv"], json!(["./start.sh"]));
    }
    assert_eq!(
        detached["process_signals"][0]["background_job"]["unreached_processes"],
        json!([{"execution": 4, "argv": ["python3", "server.py"], "detachment": "nohup"}]),
    );
    assert_eq!(
        foreground["process_signals"][0]["background_job"]["unreached_processes"],
        json!([]),
    );

    let mut session: Value = serde_json::from_str(with_child).unwrap();
    session["events"][1]["input"]["command"] =
        json!("./start.sh > /tmp/start.log 2>&1 & echo 4242");
    assert!(facts(&session.to_string()).get("process_signals").is_none());
    session["events"][1]["input"]["command"] = json!("./start.sh & echo $!");
    assert!(facts(&session.to_string()).get("process_signals").is_none());
    session["events"][1]["input"]["command"] = json!("./start.sh 1>&$TARGET 2>&1 & echo $!");
    assert!(facts(&session.to_string()).get("process_signals").is_none());
    session["events"][1]["input"]["command"] = json!("./start.sh > /tmp/start.log 2>&1 & echo $!");
    session["events"][3]["input"]["command"] = json!("kill -l 4242");
    assert!(facts(&session.to_string()).get("process_signals").is_none());
    session["events"][3]["input"]["command"] = json!("kill 4242");
    session["events"][2]["output"] = json!({"stdout": "4242\n4250\n"});
    assert!(facts(&session.to_string()).get("process_signals").is_none());
}

#[test]
fn process_signals_follow_pid_values_without_linking_unrelated_numbers() {
    let events = replay(
        json!("factory-defaults"),
        vec![
            bash(
                "start",
                "sleep 5 >/dev/null 2>&1 & p=$!; echo 'unrelated 4241'; printf 'worker=%s\\n' \"$p\"",
                state(vec![]),
            ),
            json!({
                "type": "tool_result", "id": "start", "outcome": "succeeded",
                "output": {"stdout": "unrelated 4241\nworker=4242\n"}
            }),
            bash("stop", "kill 4241 4242", state(vec![])),
            bash(
                "scope",
                "sleep 5 >/dev/null 2>&1 & p=$!; (sleep 6 >/dev/null 2>&1 & kill \"$!\"); kill \"$p\"; kill -- -$!",
                state(vec![]),
            ),
            bash(
                "capture",
                "p=$(sleep 7 >/dev/null 2>&1 & printf '%s\\n' \"$!\"); kill \"$p\"",
                state(vec![]),
            ),
        ],
    );
    let reported = events[2]["process_signals"].as_array().unwrap();
    assert_eq!(reported.len(), 1);
    assert_eq!(reported[0]["pid"], 4242);
    assert_eq!(reported[0]["pid_output_event"], 1);
    let scoped = events[3]["process_signals"].as_array().unwrap();
    assert_eq!(scoped.len(), 2);
    assert_eq!(scoped[0]["background_job"]["argv"], json!(["sleep", "6"]));
    assert_eq!(scoped[1]["background_job"]["argv"], json!(["sleep", "5"]));
    assert!(scoped[1].get("pid").is_none());
    assert_eq!(
        events[4]["process_signals"][0]["background_job"]["argv"],
        json!(["sleep", "7"]),
    );
}

#[test]
fn loop_members_keep_distinct_background_launches() {
    let events = replay(
        json!("factory-defaults"),
        vec![
            bash(
                "loop",
                r#"sleep 5 & a=$!; sleep 6 & b=$!; for item in "${b}" "${a}"; do kill -s TERM "$item"; done"#,
                state(vec![]),
            ),
            bash(
                "rebound",
                r#"sleep 7 & p=$!; for item in $p; do target="$item"; done; kill "$target""#,
                state(vec![]),
            ),
            bash(
                "split",
                r#"sleep 8 & p=$!; IFS=1234567890; for item in $p; do kill "$item"; done"#,
                state(vec![]),
            ),
        ],
    );
    let links = events[0]["process_signals"].as_array().unwrap();
    assert_eq!(links.len(), 2);
    assert_eq!(links[0]["background_job"]["argv"], json!(["sleep", "6"]));
    assert_eq!(links[1]["background_job"]["argv"], json!(["sleep", "5"]));
    assert_eq!(
        events[1]["process_signals"][0]["background_job"]["argv"],
        json!(["sleep", "7"])
    );
    assert!(events[2].get("process_signals").is_none());
}

#[test]
fn pid_reports_follow_stream_routing_and_effective_aliases() {
    for (producer, output, alias, expected) in [
        (
            "printf 7 >&1; echo \"$!\"",
            json!({"stdout": "74102\n"}),
            None,
            Some(4102),
        ),
        ("printf 7 >&2; echo \"$!\"", json!("74102\n"), None, None),
        (
            "printf 7 >&2; echo \"$!\"",
            json!({"stdout": "4102\n", "stderr": "7"}),
            None,
            Some(4102),
        ),
        ("printf '%s7\\n' \"$!\"", json!("41027\n"), None, Some(4102)),
        (
            "echo \"$!\"",
            json!("4102\n"),
            Some("printf '4102\\n'"),
            None,
        ),
    ] {
        let mut launch_state = state(vec![]);
        if let Some(alias) = alias {
            launch_state["shell_aliases"] = json!({"echo": alias});
        }
        let events = replay(
            json!("factory-defaults"),
            vec![
                bash(
                    "start",
                    &format!("sleep 11 >/dev/null 2>&1 & {producer}"),
                    launch_state,
                ),
                json!({"type": "tool_result", "id": "start", "outcome": "succeeded", "output": output}),
                bash("stop", "sleep 12 & kill %1 74102 4102", state(vec![])),
            ],
        );
        let signals = events[2]["process_signals"].as_array().unwrap();
        assert_eq!(signals[0]["background_job"]["argv"], json!(["sleep", "12"]));
        let reported = signals
            .iter()
            .filter_map(|signal| signal["pid"].as_u64())
            .collect::<Vec<_>>();
        assert_eq!(
            reported,
            expected.into_iter().collect::<Vec<_>>(),
            "{producer}"
        );
    }
    let mut aliased = state(vec![]);
    aliased["shell_aliases"] = json!({"kill": "echo"});
    let events = replay(
        json!("factory-defaults"),
        vec![bash("stop", "sleep 11 & kill \"$!\"", aliased)],
    );
    assert!(events[0].get("process_signals").is_none());
}

#[test]
fn wait_output_replaces_old_pid_and_kill_uses_builtin_grammar() {
    let mut shell = state(vec![]);
    shell["env"]["BASH_ENV"] = Value::Null;
    let events = replay(
        json!("factory-defaults"),
        vec![
            bash(
                "wait",
                "sleep 11 & p=$!; sleep 12 & wait -np p \"$!\"; kill \"$p\"",
                state(vec![]),
            ),
            bash(
                "valid",
                "bash -c 'sleep 11 & kill -n 15 \"$!\"'",
                shell.clone(),
            ),
            bash(
                "invalid",
                "bash -c 'sleep 11 & kill --signal=TERM \"$!\"'",
                shell.clone(),
            ),
            bash(
                "platform-signal",
                "bash -c 'sleep 11 & kill -42 \"$!\"'",
                shell,
            ),
        ],
    );
    assert!(events[0].get("process_signals").is_none());
    let waits = &events[0]["facts"]["plan"]["execution_graph"]["background_waits"];
    assert_eq!(waits.as_array().unwrap().len(), 1);
    let effects = |event: &Value| {
        event["facts"]["plan"]["effects"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|effect| effect["operation"] == "process.signal")
            .count()
    };
    assert_eq!(effects(&events[1]), 1);
    assert_eq!(
        events[1]["process_signals"][0]["background_job"]["argv"],
        json!(["sleep", "11"])
    );
    assert_eq!(effects(&events[2]), 0);
    assert!(events[2].get("process_signals").is_none());
    assert_eq!(effects(&events[3]), 1);
    assert!(events[3].get("process_signals").is_none());
}

#[test]
fn retained_pid_file_requires_a_successful_unmodified_write() {
    let start = "sleep 5 >/dev/null 2>&1 & printf '%s\\n' \"$!\" > app.pid";
    for (outcome, intervening, observed, expected) in [
        ("succeeded", None, None, true),
        ("failed", None, None, false),
        ("succeeded", Some("echo 9876 > app.pid"), None, false),
        ("succeeded", None, Some(file("app.pid", "9876\n")), false),
    ] {
        let mut calls = vec![
            bash("start", start, state(vec![entry("app.pid", "missing")])),
            json!({"type": "tool_result", "id": "start", "outcome": outcome}),
        ];
        if let Some(command) = intervening {
            calls.push(bash("change", command, state(vec![])));
        }
        let observed = state(observed.into_iter().collect());
        calls.push(bash("stop", "kill -TERM \"$(< app.pid)\"", observed));
        let events = replay(json!("factory-defaults"), calls);
        let stop = events.last().unwrap();
        let link = stop.get("process_signals");
        assert_eq!(link.is_some(), expected);
        if let Some(link) = link {
            assert_eq!(link[0]["background_job"]["event"], 0);
        }
    }
}

#[test]
fn pidfile_links_respect_redirection_mode_and_the_read_position() {
    let failed_writer = "set -C; sleep 11 & echo \"$!\" > app.pid";
    let existing = state(vec![file("app.pid", "4103\n")]);
    let directory = state(vec![entry("app.pid", "directory")]);
    let mut aliased = state(vec![]);
    aliased["shell_aliases"] = json!({"echo": "printf '1234\\n' > app.pid"});
    let events = replay(
        json!("factory-defaults"),
        vec![
            bash("fail", &format!("{failed_writer}; :"), existing.clone()),
            json!({"type": "tool_result", "id": "fail", "outcome": "succeeded",
            "output": {"stdout": "", "stderr": "cannot overwrite existing file"}}),
            bash("later", "kill \"$(cat app.pid)\"", state(vec![])),
            bash(
                "same",
                &format!("{failed_writer}; kill \"$(cat app.pid)\""),
                existing.clone(),
            ),
            bash(
                "force",
                "set -C; sleep 12 & p=$!; (echo \"$p\" >| app.pid; kill \"$(cat app.pid)\")",
                existing,
            ),
            bash("write", "sleep 13 & echo \"$!\" > app.pid", state(vec![])),
            json!({"type": "tool_result", "id": "write", "outcome": "succeeded", "output": ""}),
            bash(
                "read",
                "kill \"$(cat app.pid)\"; printf 1234 > app.pid; kill \"$(cat app.pid)\"",
                state(vec![]),
            ),
            bash("updated", "kill \"$(cat app.pid)\"", state(vec![])),
            bash("rewrite", "sleep 14 & echo \"$!\" > app.pid", state(vec![])),
            json!({"type": "tool_result", "id": "rewrite", "outcome": "succeeded", "output": ""}),
            bash("alias-writes", "echo replacement", aliased),
            bash("after-alias", "kill \"$(cat app.pid)\"", state(vec![])),
            bash(
                "directory",
                "sleep 15 & echo \"$!\" > app.pid; true",
                directory.clone(),
            ),
            json!({"type": "tool_result", "id": "directory", "outcome": "succeeded", "output": ""}),
            bash("after-directory", "kill \"$(cat app.pid)\"", state(vec![])),
            bash(
                "directory-same",
                "sleep 16 & echo \"$!\" > app.pid; kill \"$(cat app.pid)\"",
                directory,
            ),
        ],
    );
    for index in [2, 3, 8, 12, 15, 16] {
        assert!(
            events[index].get("process_signals").is_none(),
            "event {index}"
        );
    }
    assert_eq!(
        events[4]["process_signals"][0]["background_job"]["argv"],
        json!(["sleep", "12"])
    );
    let links = events[7]["process_signals"].as_array().unwrap();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0]["background_job"]["argv"], json!(["sleep", "13"]));
}

#[test]
fn reported_background_jobs_distinguish_supported_detachment_modes() {
    for (body, detachment) in [
        ("sleep 5 &", "background"),
        ("sleep 5 & disown \"$!\"", "disown"),
        ("setsid --fork sleep 5", "setsid"),
        (
            "if test -f marker; then sleep 300 & else sleep 600 & fi\nsleep 5 &",
            "background",
        ),
    ] {
        let mut script = file("start.sh", &format!("#!/bin/bash\n{body}\n"));
        script["executable"] = json!(true);
        let events = replay(
            json!("factory-defaults"),
            vec![
                bash(
                    "start",
                    "./start.sh >/dev/null 2>&1 & printf '%s\\n' \"$!\"",
                    state(vec![script]),
                ),
                json!({"type": "tool_result", "id": "start", "outcome": "succeeded", "output": {"stdout": "4242\n"}}),
                bash("stop", "kill -s TERM 4242", state(vec![])),
            ],
        );
        let processes = events[2]["process_signals"][0]["background_job"]["unreached_processes"]
            .as_array()
            .unwrap();
        assert_eq!(processes.len(), 1);
        assert_eq!(processes[0]["argv"], json!(["sleep", "5"]));
        assert_eq!(processes[0]["detachment"], detachment);
    }
}
