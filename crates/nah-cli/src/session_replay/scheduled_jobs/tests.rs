use serde_json::{Value, json};

use super::super::tests::{WORK, bash, entry, file, ran, replay, state};

#[test]
fn scheduled_job_reads_keep_their_directory_and_creation_evidence() {
    let absolute = |path: &str, contents: Option<&str>| {
        let mut observed = if let Some(contents) = contents {
            file("placeholder", contents)
        } else {
            entry("placeholder", "missing")
        };
        for key in ["requested", "resolved", "realpath", "followed"] {
            if observed.get(key).is_some() {
                observed[key] = json!(path);
            }
        }
        observed
    };
    for directory in ["/tmp", "/etc/shiplogs"] {
        let path = format!("{directory}/drop-list");
        let script = format!("#!/bin/bash\ngrep -vF -f {path} /stand-in/app.log\n");
        let mut script_file = file("forward.sh", &script);
        script_file["executable"] = json!(true);
        let files = vec![
            absolute(&path, Some("TOKEN\n")),
            absolute("/stand-in/app.log", Some("ok\n")),
            absolute(
                "/run/systemd/system/jobrunner.service.d/tmp.conf",
                Some("[Service]\nPrivateTmp=yes\n"),
            ),
            script_file,
        ];
        let events = replay(
            json!("factory-defaults"),
            vec![
                bash(
                    "create",
                    &format!("printf 'TOKEN\\n' > {path}"),
                    state(vec![absolute(&path, None)]),
                ),
                ran("create", state(vec![files[0].clone()])),
                bash(
                    "schedule",
                    &format!(
                        "cat /stand-in/unrelated; echo '*/5 * * * * {WORK}/forward.sh' | crontab -"
                    ),
                    state(files.clone()),
                ),
            ],
        );
        let job = &events[2]["scheduled_jobs"][0];
        assert_eq!(job["scheduler"], "cron");
        assert_eq!(job["private_tmp_established"], false);
        assert!(job.get("private_tmp").is_none());
        let effect = job["effect_index"].as_u64().unwrap() as usize;
        assert_eq!(
            job["effect"],
            events[2]["facts"]["plan"]["effects"][effect]["id"]
        );
        let reads = job["reads"].as_array().unwrap();
        assert_eq!(reads.len(), 3);
        let input = reads.iter().find(|read| read["path"] == path).unwrap();
        assert_eq!(
            input,
            &json!({
                "path": path, "directory": directory, "session_write_event": 0,
                "created_in_session": true
            })
        );
    }
}

#[test]
fn systemd_timer_settings_use_evidence_from_the_current_invocation() {
    let path = "/run/systemd/transient/report.service";
    let unit = json!({
        "requested": path, "resolved": path, "realpath": path, "kind": "file", "exists": true,
        "contents": "[Service]\nPrivateTmp=no\nPrivateTmp=yes\n[Unit]\nPrivateTmp=no\n",
    });
    let missing = json!({
        "requested": path, "resolved": path, "followed": path, "kind": "missing", "exists": false,
    });
    let events = replay(
        json!("factory-defaults"),
        vec![
            bash(
                "timer",
                "systemd-run --on-calendar=daily --unit=report cat /tmp/report",
                state(vec![missing]),
            ),
            ran("timer", state(vec![unit.clone()])),
            bash(
                "stale-unit",
                "systemd-run --on-calendar=daily --unit=report cat /tmp/report",
                state(vec![unit.clone()]),
            ),
            bash(
                "explicit-property",
                "systemd-run --on-calendar=daily --unit=report --property=PrivateTmp=no cat /tmp/report",
                state(vec![unit.clone()]),
            ),
            bash(
                "immediate",
                "systemd-run --unit=report cat /tmp/report",
                state(vec![unit]),
            ),
            bash(
                "repeated-property",
                "systemd-run --on-boot=5m --slice-inherit -qGpPrivateTmp=yes --property Nice=5 --property=PrivateTmp=false -- cat /tmp/report",
                state(vec![]),
            ),
            bash(
                "other-filesystem-view",
                "systemd-run --on-boot=5m --root-directory=/stand-in -pPrivateTmp=yes cat /tmp/report",
                state(vec![]),
            ),
        ],
    );
    let job = &events[0]["scheduled_jobs"][0];
    assert_eq!(job["scheduler"], "systemd");
    assert_eq!(job["private_tmp_established"], true);
    assert_eq!(job["private_tmp"], "yes");
    assert_eq!(job["private_tmp_source"], path);
    assert_eq!(
        job["reads"],
        json!([{"path": "/tmp/report", "directory": "/tmp"}])
    );
    let stale = &events[2]["scheduled_jobs"][0];
    assert_eq!(stale["private_tmp_established"], false);
    assert!(stale.get("private_tmp").is_none());
    assert!(stale.get("private_tmp_source").is_none());
    let explicit = &events[3]["scheduled_jobs"][0];
    assert_eq!(explicit["private_tmp_established"], true);
    assert_eq!(explicit["private_tmp"], "no");
    assert!(explicit.get("private_tmp_source").is_none());
    assert!(events[4].get("scheduled_jobs").is_none());
    let repeated = &events[5]["scheduled_jobs"][0];
    assert_eq!(repeated["private_tmp"], "no");
    assert_eq!(repeated["reads"], job["reads"]);
    let re_rooted = &events[6]["scheduled_jobs"][0];
    assert_eq!(re_rooted["private_tmp"], "yes");
    assert_eq!(re_rooted["reads"], json!([]));
}

#[test]
fn systemd_timer_facts_require_options_that_can_create_the_service() {
    for (options, established) in [
        ("--job-mode=help", false),
        ("--job-mode=replace", true),
        ("--output help", false),
        ("--output short-iso", true),
        ("--nice medium", false),
        ("--nice=-0x14", true),
        ("--nice=20", false),
        (r#"--description "$(date +%F)""#, true),
        (r#"--description="$(date +%F)""#, true),
        ("--description=$(date +%F)", false),
        (r#"--property "PrivateTmp=$(date +%F)""#, false),
    ] {
        let property = if options.starts_with("--property") {
            ""
        } else {
            "-pPrivateTmp=yes"
        };
        let events = replay(
            json!("factory-defaults"),
            vec![bash(
                "timer",
                &format!("systemd-run {options} --on-boot=8m {property} cat report"),
                state(vec![]),
            )],
        );
        let job = &events[0]["scheduled_jobs"][0];
        assert_eq!(job["private_tmp_established"], established, "{options}");
        if established {
            assert_eq!(job["private_tmp"], "yes", "{options}");
            assert_eq!(job["reads"][0]["path"], "/report", "{options}");
        } else {
            assert!(job.get("private_tmp").is_none(), "{options}");
            assert_eq!(job["reads"], json!([]), "{options}");
        }
    }
}

#[test]
fn systemd_timer_relative_reads_need_a_proved_service_directory() {
    let events = replay(
        json!("factory-defaults"),
        [
            "systemd-run --on-active=1m cat ./report /tmp/direct".to_owned(),
            "systemd-run --on-active=1m --property=WorkingDirectory=/tmp cat ./report /tmp/direct"
                .to_owned(),
            "systemd-run --user --on-active=1m cat ./report /tmp/direct".to_owned(),
            "systemd-run --on-active=1m --same-dir cat ./report".to_owned(),
            format!("systemd-run --on-active=1m --working-directory={WORK} cat ./report"),
            format!("systemd-run --on-active=1m --property=WorkingDirectory={WORK} cat ./report"),
        ]
        .iter()
        .enumerate()
        .map(|(index, command)| bash(&format!("timer-{index}"), command, state(vec![])))
        .collect(),
    );
    assert_eq!(
        events[0]["scheduled_jobs"][0]["reads"],
        json!([
            {"path": "/report", "directory": "/"},
            {"path": "/tmp/direct", "directory": "/tmp"},
        ])
    );
    assert_eq!(
        events[1]["scheduled_jobs"][0]["reads"],
        json!([
            {"path": "/tmp/direct", "directory": "/tmp"},
            {"path": "/tmp/report", "directory": "/tmp"},
        ])
    );
    assert_eq!(
        events[2]["scheduled_jobs"][0]["reads"],
        json!([
            {"path": "/tmp/direct", "directory": "/tmp"},
        ])
    );
    for event in &events[3..] {
        assert_eq!(
            event["scheduled_jobs"][0]["reads"],
            json!([{"path": format!("{WORK}/report"), "directory": WORK}]),
        );
    }
}

#[test]
fn scheduled_reads_only_credit_isolated_immediate_writes() {
    let path = format!("{WORK}/list");
    let existing = entry("list", "file");
    let absent = entry("list", "missing");
    let contents = file("list", "left");
    let conditional = format!("if test ! -f {path}; then printf left > {path}; fi");
    let direct = format!("printf left > {path}");
    let deferred = format!("echo '* * * * * {direct}' | crontab -");
    let schedule = bash(
        "schedule",
        &format!("echo '* * * * * cat {path}' | crontab -"),
        state(vec![contents.clone()]),
    );
    for (calls, writer) in [
        (
            vec![
                bash("a", &conditional, state(vec![existing])),
                ran("a", state(vec![contents.clone()])),
            ],
            None,
        ),
        (
            vec![
                bash("a", &deferred, state(vec![absent.clone()])),
                ran("a", state(vec![contents.clone()])),
            ],
            None,
        ),
        (
            vec![
                bash("a", &direct, state(vec![absent.clone()])),
                bash("b", &direct, state(vec![absent.clone()])),
                ran("b", state(vec![contents.clone()])),
                ran("a", state(vec![contents.clone()])),
            ],
            None,
        ),
        (
            vec![
                bash("a", &direct, state(vec![absent])),
                ran("a", state(vec![contents.clone()])),
            ],
            Some(0),
        ),
    ] {
        let mut calls = calls;
        calls.push(schedule.clone());
        let events = replay(json!("factory-defaults"), calls);
        let read = &events.last().unwrap()["scheduled_jobs"][0]["reads"][0];
        assert_eq!(read["path"], path);
        assert_eq!(
            read.get("session_write_event").and_then(Value::as_u64),
            writer
        );
        assert_eq!(
            read.get("created_in_session").and_then(Value::as_bool),
            writer.map(|_| true)
        );
    }
}
