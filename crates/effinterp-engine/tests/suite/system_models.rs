use effinterp_engine::Engine;
use effinterp_proto::{
    AttrValue, BoundaryClass, CoverageLevel, Domain, ExecutionEdgeKind, HostContext, Plan,
    ProvenanceKind, ResourceExpr, ResourceIdentity, Subject, display_resource, validate_plan,
};
use serde_json::json;
use std::collections::BTreeMap;

fn shell(source: &str) -> Plan {
    let plan = Engine::new()
        .analyze(&Subject::Shell {
            source: source.into(),
            cwd: Some("/w".into()),
            context: Default::default(),
        })
        .unwrap();
    validate_plan(&plan).unwrap();
    plan
}

#[test]
fn crontab_uses_the_scheduled_home_and_keeps_absolute_effects_without_it() {
    let source = "printf '%s\\n' '* * * * * /bin/chmod 600 first' \
        '* * * * * /bin/chmod 600 /absolute' \
        'HOME=/job' 'LOGNAME=wrong' '* * * * * /bin/chmod 600 \"$LOGNAME\"' \
        | HOME=/install-env crontab -u alice -";
    let cron = |home: Option<&str>| {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/install".into()),
                context: HostContext {
                    env: BTreeMap::from([("HOME".into(), "/home/installer".into())]),
                    user_homes: home
                        .into_iter()
                        .map(|home| ("alice".into(), home.into()))
                        .collect(),
                    ..Default::default()
                },
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        plan
    };
    let known = cron(Some("/home/alice"));
    assert!(known.effects.iter().any(|effect| {
        effect.operation.0 == "system.scheduled_job_write"
            && !effect.attributes.contains_key("invoking_account")
    }));
    let paths = |plan: &Plan| {
        plan.effects
            .iter()
            .filter(|effect| effect.operation.0 == "filesystem.metadata")
            .map(|effect| display_resource(&effect.resource))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        paths(&known),
        ["fs:/home/alice/first", "fs:/absolute", "fs:/job/alice"]
    );
    let unknown = cron(None);
    assert_eq!(
        paths(&unknown),
        ["join(<cwd>, fs:first)", "fs:/absolute", "fs:/job/alice"]
    );
    assert!(unknown.boundaries.iter().any(|boundary| {
        boundary.affected_resource
            == Some(ResourceExpr::Concrete {
                identity: ResourceIdentity::UserHome {
                    user: "alice".into(),
                },
            })
    }));
}

#[test]
fn system_commands_preserve_targets_and_action_attributes() {
    for (source, op, resource, attrs) in [
        (
            "systemctl start nginx",
            "service_start",
            "svc:nginx",
            json!({}),
        ),
        (
            "systemctl stop nginx",
            "service_stop",
            "svc:nginx",
            json!({"active":true,"cancel":false,"help":false,"runtime_only":false,"persistent":false}),
        ),
        (
            "systemctl kill nginx",
            "service_stop",
            "svc:nginx",
            json!({"active":true,"cancel":false,"help":false,"runtime_only":false,"persistent":false}),
        ),
        (
            "systemctl restart nginx",
            "service_restart",
            "svc:nginx",
            json!({}),
        ),
        (
            "systemctl reload-or-restart nginx",
            "service_restart",
            "svc:nginx",
            json!({}),
        ),
        (
            "systemctl try-restart nginx",
            "service_restart",
            "svc:nginx",
            json!({}),
        ),
        (
            "systemctl reload nginx",
            "service_restart",
            "svc:nginx",
            json!({"reload":true}),
        ),
        (
            "systemctl enable nginx",
            "service_enable",
            "svc:nginx",
            json!({}),
        ),
        (
            "systemctl preset nginx",
            "service_enable",
            "svc:nginx",
            json!({}),
        ),
        (
            "systemctl disable nginx",
            "service_disable",
            "svc:nginx",
            json!({}),
        ),
        (
            "systemctl --user --no-reload mask telemetry.service",
            "service_disable",
            "svc:telemetry.service",
            json!({"mask":true,"user_scope":true}),
        ),
        (
            "systemctl --now enable nginx",
            "service_start",
            "svc:nginx",
            json!({}),
        ),
        (
            "systemctl --now disable nginx",
            "service_stop",
            "svc:nginx",
            json!({}),
        ),
        (
            "systemctl --runtime --now mask nginx",
            "service_stop",
            "svc:nginx",
            json!({"mask":true,"runtime":true}),
        ),
        (
            "systemctl isolate rescue.target",
            "service_stop",
            "sys:*",
            json!({"isolate":true,"active":true,"cancel":false,"help":false,"runtime_only":false,"persistent":false}),
        ),
        (
            "systemctl isolate rescue.target",
            "service_start",
            "svc:rescue.target",
            json!({}),
        ),
        (
            "systemctl poweroff",
            "power",
            "host:self",
            json!({"action":"poweroff","active":true,"cancel":false,"help":false,"runtime_only":false,"persistent":false}),
        ),
        (
            "service docker stop",
            "service_stop",
            "svc:docker",
            json!({"active":true,"cancel":false,"help":false,"runtime_only":false,"persistent":false}),
        ),
        (
            "service docker reload",
            "service_restart",
            "svc:docker",
            json!({"reload":true}),
        ),
        (
            "sudo systemctl disable backup.service",
            "service_disable",
            "svc:backup.service",
            json!({}),
        ),
        (
            "shutdown -h now",
            "power",
            "host:self",
            json!({"action":"poweroff","when":"now","active":true,"cancel":false,"help":false,"runtime_only":false,"persistent":false}),
        ),
        (
            "shutdown",
            "power",
            "host:self",
            json!({"action":"poweroff","when":"+1","active":true,"cancel":false,"help":false,"runtime_only":false,"persistent":false}),
        ),
        (
            "shutdown -r +5",
            "power",
            "host:self",
            json!({"action":"reboot","when":"+5","active":true,"cancel":false,"help":false,"runtime_only":false,"persistent":false}),
        ),
        (
            "shutdown -H now",
            "power",
            "host:self",
            json!({"action":"halt","when":"now","active":true,"cancel":false,"help":false,"runtime_only":false,"persistent":false}),
        ),
        (
            "shutdown -c",
            "power",
            "host:self",
            json!({"cancel":true,"active":false,"help":false,"runtime_only":false,"persistent":false}),
        ),
        (
            "reboot",
            "power",
            "host:self",
            json!({"action":"reboot","active":true,"cancel":false,"help":false,"runtime_only":false,"persistent":false}),
        ),
        (
            "halt",
            "power",
            "host:self",
            json!({"action":"halt","active":true,"cancel":false,"help":false,"runtime_only":false,"persistent":false}),
        ),
        (
            "poweroff",
            "power",
            "host:self",
            json!({"action":"poweroff","active":true,"cancel":false,"help":false,"runtime_only":false,"persistent":false}),
        ),
        (
            "init 0",
            "power",
            "host:self",
            json!({"action":"poweroff","active":true,"cancel":false,"help":false,"runtime_only":false,"persistent":false}),
        ),
        (
            "telinit 6",
            "power",
            "host:self",
            json!({"action":"reboot","active":true,"cancel":false,"help":false,"runtime_only":false,"persistent":false}),
        ),
        (
            "init 3",
            "service_stop",
            "sys:*",
            json!({"isolate":true,"active":true,"cancel":false,"help":false,"runtime_only":false,"persistent":false}),
        ),
        (
            "launchctl stop com.example.backup",
            "service_stop",
            "svc:com.example.backup",
            json!({"active":true,"cancel":false,"help":false,"runtime_only":false,"persistent":false}),
        ),
        (
            "launchctl bootout system/com.example.backup",
            "service_stop",
            "svc:system/com.example.backup",
            json!({"active":true,"cancel":false,"help":false,"runtime_only":false,"persistent":false}),
        ),
        (
            "launchctl enable system/com.example.backup",
            "service_enable",
            "svc:system/com.example.backup",
            json!({}),
        ),
        (
            "launchctl disable gui/501/com.example.backup",
            "service_disable",
            "svc:gui/501/com.example.backup",
            json!({}),
        ),
        ("crontab -r", "scheduled_job_delete", "job:cron", json!({})),
        (
            "crontab -u alice -r",
            "scheduled_job_delete",
            "job:cron@alice",
            json!({}),
        ),
        (
            "crontab schedule.txt",
            "scheduled_job_write",
            "job:cron",
            json!({"invoking_account": true}),
        ),
        (
            "crontab -",
            "scheduled_job_write",
            "job:cron",
            json!({"invoking_account": true}),
        ),
        ("at now", "scheduled_job_write", "job:at", json!({})),
        ("at -r 3", "scheduled_job_delete", "job:at", json!({})),
        ("at -d 3", "scheduled_job_delete", "job:at", json!({})),
        ("atrm 3", "scheduled_job_delete", "job:at", json!({})),
        ("date -s now", "clock_set", "host:self", json!({})),
        ("date --set now", "clock_set", "host:self", json!({})),
        ("date --set=now", "clock_set", "host:self", json!({})),
        (
            "timedatectl set-time now",
            "clock_set",
            "host:self",
            json!({}),
        ),
        (
            "timedatectl set-timezone UTC",
            "clock_set",
            "host:self",
            json!({}),
        ),
        (
            "timedatectl set-ntp true",
            "clock_set",
            "host:self",
            json!({}),
        ),
        ("hwclock --systohc", "clock_set", "host:self", json!({})),
        ("hwclock -s", "clock_set", "host:self", json!({})),
    ] {
        let plan = shell(source);
        let effect = plan
            .effects
            .iter()
            .find(|e| {
                e.operation.0 == format!("system.{op}") && display_resource(&e.resource) == resource
            })
            .unwrap_or_else(|| panic!("{source}: {:?}", plan.effects));
        assert_eq!(
            serde_json::to_value(&effect.attributes).unwrap(),
            attrs,
            "{source}"
        );
        assert_eq!(
            plan.coverage.0[&Domain::new("system")].level,
            if matches!(source, "crontab -" | "crontab schedule.txt" | "at now") {
                CoverageLevel::Partial
            } else {
                CoverageLevel::Full
            },
            "{source}"
        );
        if matches!(source, "crontab -" | "crontab schedule.txt" | "at now") {
            assert!(
                plan.boundaries
                    .iter()
                    .any(|b| b.reason.as_str() == "dynamic_source")
            );
        } else if source.starts_with("sudo ") {
            assert!(
                matches!(plan.boundaries.as_slice(), [boundary]
                    if boundary.reason == effinterp_proto::BoundaryReason::UNREAD_CONFIG),
                "{source}: {:?}",
                plan.boundaries
            );
        } else {
            assert!(
                plan.boundaries.is_empty(),
                "{source}: {:?}",
                plan.boundaries
            );
        }
        assert!(
            !plan
                .effects
                .iter()
                .any(|e| e.operation.0 == "process.signal")
        );
    }
    let plan = shell("systemctl stop nginx redis");
    assert_eq!(
        plan.effects
            .iter()
            .filter(|e| e.operation.0 == "system.service_stop")
            .count(),
        2
    );
    assert!(
        shell("crontab schedule.txt")
            .effects
            .iter()
            .any(|e| e.operation.0 == "filesystem.read"
                && display_resource(&e.resource) == "fs:/w/schedule.txt")
    );
    assert!(
        shell("printf true | at now")
            .effects
            .iter()
            .any(|e| e.operation.0 == "process.code_execution"
                && e.attributes.get("source") == Some(&AttrValue::String("stdin".into())))
    );
}

// A replacement, edit or removal changes the user's crontab through its
// scheduled-job effect alone; claiming the spool file too would name a path no
// cron layout agrees on and leave the filesystem domain unresolved.
#[test]
fn crontab_names_the_spool_file_only_without_a_scheduled_job_effect() {
    let spool = "join(fs:/var/spool/cron/, <fs:?>)";
    let files = |plan: &Plan| -> Vec<(String, String)> {
        plan.effects
            .iter()
            .filter(|e| e.operation.domain() == "filesystem")
            .map(|e| (e.operation.0.to_string(), display_resource(&e.resource)))
            .collect()
    };
    let backup = |name: &str| {
        format!("join(one_of($XDG_CACHE_HOME, join($HOME, \"/.cache\")), fs:crontab/{name})")
    };
    for (source, expected) in [
        ("crontab -l", vec![("filesystem.read", spool.to_string())]),
        ("crontab -c", vec![("filesystem.read", spool.to_string())]),
        ("crontab -n", vec![("filesystem.write", spool.to_string())]),
        (
            "crontab -r",
            vec![("filesystem.write", backup("crontab.bak"))],
        ),
        ("crontab -b -r", vec![]),
        (
            "crontab -ir -ualice",
            vec![(
                "filesystem.write",
                format!(
                    "one_of({}, {})",
                    backup("crontab.alice.bak"),
                    backup("crontab.bak")
                ),
            )],
        ),
        (
            "crontab schedule.txt",
            vec![
                ("filesystem.write", backup("crontab.bak")),
                ("filesystem.read", "fs:/w/schedule.txt".to_string()),
            ],
        ),
        (
            "crontab -T schedule.txt",
            vec![("filesystem.read", "fs:/w/schedule.txt".to_string())],
        ),
        // A rejected option does not erase the explicit removal and backup.
        (
            "crontab -q -r",
            vec![("filesystem.write", backup("crontab.bak"))],
        ),
        ("crontab -l -r", vec![]),
        // `-u` without its account is rejected and read as absent: the
        // command without it replaces the table from stdin.
        (
            "crontab -u",
            vec![("filesystem.write", backup("crontab.bak"))],
        ),
    ] {
        let plan = shell(source);
        let expected: Vec<_> = expected
            .into_iter()
            .map(|(operation, resource)| (operation.to_string(), resource))
            .collect();
        assert_eq!(files(&plan), expected, "{source}");
        // A replacement whose file is not read here leaves what it schedules
        // unknown.
        let unread = matches!(
            source,
            "crontab schedule.txt" | "crontab -q -r" | "crontab -u"
        );
        assert_eq!(
            plan.boundaries.is_empty(),
            !unread,
            "{source}: {:?}",
            plan.boundaries
        );
        assert_eq!(
            plan.coverage.0[&Domain::new("filesystem")].level,
            if unread {
                CoverageLevel::Partial
            } else {
                CoverageLevel::Full
            },
            "{source}"
        );
    }

    // -e installs what an editor named by VISUAL or EDITOR leaves behind.
    let edit = shell("crontab -e");
    assert!(
        edit.effects
            .iter()
            .any(|e| e.operation.0 == "system.scheduled_job_write")
    );
    assert_eq!(
        files(&edit),
        [("filesystem.write".to_string(), backup("crontab.bak"))]
    );
    assert!(edit.effects.iter().any(|e| e.operation.0 == "process.exec"
        && matches!(e.resource, ResourceExpr::Unresolved { .. })));
    assert!(
        edit.boundaries
            .iter()
            .any(|b| b.reason.as_str() == "unresolved_command")
    );

    // Bare crontab installs from stdin like `-`.
    let piped = shell("printf '* * * * * rm -rf /x\\n' | crontab");
    assert!(
        piped
            .effects
            .iter()
            .any(|e| e.operation.0 == "filesystem.delete"
                && display_resource(&e.resource) == "fs:/x")
    );
}

#[test]
fn at_analyzes_literal_jobs_and_marks_unresolved_jobs_opaque() {
    let literal = Engine::new()
        .with_causality_detail(true)
        .analyze(&Subject::Shell {
            source: "at now <<< 'rm -rf /'".into(),
            cwd: Some("/w".into()),
            context: Default::default(),
        })
        .unwrap();
    validate_plan(&literal).unwrap();
    let scheduled = literal
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "system.scheduled_job_write")
        .unwrap();
    assert!(literal.effects.iter().any(|effect| {
        effect.operation.0 == "process.code_execution"
            && effect.attributes.get("source") == Some(&AttrValue::String("stdin".into()))
    }));
    let delete = literal
        .effects
        .iter()
        .find(|effect| {
            effect.operation.0 == "filesystem.delete"
                && display_resource(&effect.resource) == "fs:/"
        })
        .unwrap();
    let deferred = literal
        .execution_graph
        .edges
        .iter()
        .find(|edge| edge.from == scheduled.execution && edge.kind == ExecutionEdgeKind::Script)
        .unwrap();
    assert!(literal.execution_graph.edges.iter().any(|edge| {
        edge.from == deferred.to
            && edge.to == delete.execution
            && edge.kind == ExecutionEdgeKind::Launch
    }));
    assert!(literal.boundaries.is_empty(), "{:?}", literal.boundaries);

    for source in ["at now", "at now <<< \"$JOB\""] {
        let plan = shell(source);
        let boundary = plan
            .boundaries
            .iter()
            .find(|boundary| boundary.reason.as_str() == "unrecoverable_source")
            .unwrap_or_else(|| panic!("{source}: {:?}", plan.boundaries));
        assert_eq!(
            boundary.domains,
            ["environment", "filesystem", "network", "process", "system"]
                .into_iter()
                .map(Domain::new)
                .collect::<Vec<_>>()
        );
        let dynamic = plan
            .boundaries
            .iter()
            .find(|boundary| boundary.reason.as_str() == "dynamic_source")
            .unwrap_or_else(|| panic!("{source}: {:?}", plan.boundaries));
        assert_eq!(dynamic.class, BoundaryClass::Unresolved);
        assert_eq!(dynamic.domains, boundary.domains);
        assert_eq!(dynamic.provenance, boundary.provenance);
        for domain in &boundary.domains {
            assert_eq!(plan.coverage.level(domain), Some(CoverageLevel::Partial));
        }
        if source.contains("$JOB") {
            assert!(boundary.provenance.iter().any(|reference| matches!(
                plan.provenance[reference.0 as usize].kind,
                ProvenanceKind::SourceSpan { .. }
            )));
        }
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.0 == "system.scheduled_job_write")
        );
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.0 == "process.code_execution")
        );
    }

    for source in ["atrm 3", "at -r 3", "at -d 3"] {
        let removal = shell(source);
        assert!(removal.boundaries.is_empty(), "{source}");
        assert!(
            !removal
                .effects
                .iter()
                .any(|effect| effect.operation.0 == "process.code_execution"),
            "{source}"
        );
    }

    let file = shell("at -f job.sh now");
    assert!(file.effects.iter().any(|effect| {
        effect.operation.0 == "filesystem.read"
            && display_resource(&effect.resource) == "fs:/w/job.sh"
    }));
    assert!(file.effects.iter().any(|effect| {
        effect.operation.0 == "process.code_execution"
            && effect.attributes.get("source") == Some(&AttrValue::String("file".into()))
    }));
    assert!(file.boundaries.iter().any(|boundary| {
        boundary.reason.as_str() == "unrecoverable_source"
            && boundary.domains.contains(&Domain::new("system"))
    }));
    assert_eq!(
        file.coverage.level(&Domain::new("system")),
        Some(CoverageLevel::Partial)
    );

    let written = shell("printf 'rm -rf /queued\n' > job.sh; at -f job.sh now");
    assert!(written.effects.iter().any(|effect| {
        effect.operation.0 == "filesystem.delete"
            && display_resource(&effect.resource) == "fs:/queued"
    }));
}

#[test]
fn system_read_only_forms_and_unknown_verbs_have_honest_coverage() {
    for source in [
        "systemctl status nginx",
        "systemctl --dry-run poweroff",
        "systemctl show nginx",
        "systemctl list-units",
        "systemctl is-active nginx",
        "systemctl cat nginx",
        "systemctl daemon-reload",
        "systemctl daemon-reexec",
        "service nginx status",
        "shutdown -k now",
        "crontab -l",
        "at -l",
        "at -c 3",
        "date -u +%F",
        "date -d yesterday",
        "date -Iseconds",
        "date --rfc-3339=seconds",
        "timedatectl status",
        "hwclock --show",
    ] {
        let plan = shell(source);
        assert!(
            !plan
                .effects
                .iter()
                .any(|e| e.operation.domain() == "system"),
            "{source}"
        );
        assert!(plan.boundaries.is_empty(), "{source}");
        assert_eq!(
            plan.coverage.0[&Domain::new("system")].level,
            CoverageLevel::Full
        );
        if source.starts_with("at ") {
            assert!(
                !plan
                    .effects
                    .iter()
                    .any(|effect| effect.operation.0 == "process.code_execution"),
                "{source}"
            );
        }
    }
    for source in ["systemctl frobnicate x", "service nginx frobnicate"] {
        let plan = shell(source);
        assert!(
            plan.boundaries
                .iter()
                .any(|b| b.reason.as_str() == "unmodeled_subcommand"
                    && b.domains == vec![Domain::new("system")])
        );
        assert_eq!(
            plan.coverage.0[&Domain::new("system")].level,
            CoverageLevel::Partial
        );
    }
    for (source, expected_shell) in [
        ("printf '* * * * * chmod 000 /bin/tool' | crontab -", None),
        (
            "printf 'SHELL = /bin/bash\n@reboot chmod 000 /bin/tool\n' | crontab -",
            Some("/bin/bash"),
        ),
    ] {
        let cron = shell(source);
        assert!(
            cron.effects
                .iter()
                .any(|effect| effect.operation.0 == "system.scheduled_job_write")
        );
        assert!(cron.effects.iter().any(|effect| {
            effect.operation.0 == "filesystem.metadata"
                && display_resource(&effect.resource) == "fs:/bin/tool"
        }));
        assert!(
            cron.boundaries.is_empty(),
            "{source}: {:?}",
            cron.boundaries
        );
        let nested = cron
            .execution_graph
            .nodes
            .iter()
            .find(|node| {
                matches!(&node.subject, Subject::Shell { source, .. } if source.starts_with("chmod "))
            })
            .unwrap();
        assert_eq!(
            nested.environment.get("SHELL").and_then(Option::as_ref),
            expected_shell
                .map(|value| ResourceExpr::Literal {
                    value: value.to_string()
                })
                .as_ref()
        );
    }
    for source in ["date --reference /etc/passwd"] {
        let plan = shell(source);
        let boundary = plan
            .boundaries
            .iter()
            .position(|b| b.reason.as_str() == "unrecognized_arguments")
            .unwrap();
        for domain in ["filesystem", "process", "system"] {
            let domain = Domain::new(domain);
            assert_eq!(plan.coverage.level(&domain), Some(CoverageLevel::Partial));
            assert!(
                plan.coverage
                    .gaps(&domain)
                    .contains(&effinterp_proto::BoundaryRef(boundary as u32))
            );
        }
    }
}

#[test]
fn date_keeps_named_inputs_and_clock_requests_through_rejection() {
    for source in [
        "date -f dates.txt",
        "date --file dates.txt",
        "date --file=dates.txt",
        "date -f dates.txt +%F",
        "date -f dates.txt -R",
        "date -f dates.txt -R --rfc-3339=seconds",
        "date -f dates.txt -Iseconds",
    ] {
        let plan = shell(source);
        let read = plan
            .effects
            .iter()
            .find(|effect| {
                effect.operation.0 == "filesystem.read"
                    && display_resource(&effect.resource) == "fs:/w/dates.txt"
            })
            .unwrap_or_else(|| panic!("missing date input read for {source}"));
        assert_eq!(
            read.attributes.get("access_purpose"),
            Some(&AttrValue::String("program_input".into())),
            "{source}"
        );
        assert!(plan.boundaries.is_empty(), "{source}");
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.0 == "system.clock_set"),
            "{source}"
        );
    }

    let repeated = shell("date -f ignored.txt --file dates.txt");
    assert!(repeated.effects.iter().any(|effect| {
        effect.operation.0 == "filesystem.read"
            && display_resource(&effect.resource) == "fs:/w/dates.txt"
    }));
    assert!(!repeated.effects.iter().any(|effect| {
        effect.operation.0 == "filesystem.read"
            && display_resource(&effect.resource) == "fs:/w/ignored.txt"
    }));

    let stdin = shell("date --file=-");
    assert!(
        !stdin
            .effects
            .iter()
            .any(|effect| effect.operation.0 == "filesystem.read")
    );
    assert!(stdin.boundaries.is_empty());

    for (source, reads, sets) in [
        ("date -f", false, false),
        ("date --file=", false, false),
        ("date -f dates.txt -d yesterday", true, false),
        ("date -f dates.txt -s now", true, true),
        ("date -f dates.txt --rfc-3339=invalid", true, false),
        ("date -f dates.txt -R +%F", true, false),
        ("date -f dates.txt +%F --rfc-3339=seconds", true, false),
        ("date -f dates.txt -Iseconds +%F", true, false),
        ("date --file dates.txt --unknown", true, false),
    ] {
        let plan = shell(source);
        assert_eq!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.0 == "filesystem.read"),
            reads,
            "{source}"
        );
        assert_eq!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.0 == "system.clock_set"),
            sets,
            "{source}"
        );
        assert!(
            plan.boundaries
                .iter()
                .any(|boundary| boundary.reason.as_str() == "unrecognized_arguments"),
            "{source}"
        );
    }
}

#[test]
fn system_controls_keep_actions_through_rejection_and_honor_preview() {
    for source in [
        "systemctl --help stop sshd",
        "systemctl --global stop sshd",
        "systemctl --global poweroff",
        "systemctl --root --help stop sshd",
        "systemctl --dry-run reboot",
        "shutdown --help",
        "reboot --help",
        "halt --help",
        "poweroff --help",
        "reboot --wtmp-only",
        "halt -fw",
        "poweroff -w",
        "shutdown -hk now",
        "service --unknown fixture-daemon status",
        "service --hel fixture-daemon stop",
        "service fixture-daemon stop -V",
        "service fixture-daemon -- stop",
    ] {
        let plan = shell(source);
        assert!(
            !plan.effects.iter().any(|effect| {
                matches!(
                    effect.operation.0.as_str(),
                    "system.power" | "system.service_stop"
                )
            }),
            "{source}: {:?}",
            plan.effects
        );
    }
    // An option before the action must not replace the service or the action.
    // After the action, the same spelling is an init-script argument.
    for source in [
        "service --unknown fixture-daemon stop",
        "service fixture-daemon --unknown stop",
        "service fixture-daemon stop --unknown",
    ] {
        let plan = shell(source);
        let stops: Vec<_> = plan
            .effects
            .iter()
            .filter(|effect| effect.operation.0 == "system.service_stop")
            .map(|effect| display_resource(&effect.resource))
            .collect();
        assert_eq!(stops, ["svc:fixture-daemon"], "{source}");
    }
    for (source, operation) in [
        ("systemctl stop --unknown sshd", "system.service_stop"),
        ("systemctl --dry-run stop sshd", "system.service_stop"),
        ("shutdown --unknown now", "system.power"),
        ("reboot --unknown", "system.power"),
        ("reboot --wtmp-only=bad", "system.power"),
        ("reboot -k", "system.power"),
        ("halt -r", "system.power"),
        ("reboot now", "system.power"),
        ("shutdown tomorrow", "system.power"),
        ("shutdown 99:99", "system.power"),
        ("shutdown é", "system.power"),
    ] {
        let plan = shell(source);
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.0 == operation),
            "{source}"
        );
        assert!(
            plan.effects.iter().any(|effect| {
                effect.operation.0 == "process.exec"
                    && effect.attributes.contains_key("argument_rejection")
            }),
            "{source}"
        );
    }
    let cancel = shell("shutdown -c now");
    let effect = cancel
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "system.power")
        .expect("cancellation remains explicit");
    assert_eq!(
        effect.attributes.get("active"),
        Some(&AttrValue::Bool(false))
    );
    assert_eq!(
        effect.attributes.get("cancel"),
        Some(&AttrValue::Bool(true))
    );
    assert!(shell("shutdown now --help").effects.iter().any(|effect| {
        effect.operation.0 == "system.power"
            && effect.attributes.get("active") == Some(&AttrValue::Bool(true))
    }));
    assert!(!shell("shutdown -rc now").effects.iter().any(|effect| {
        effect.operation.0 == "system.power"
            && effect.attributes.get("active") == Some(&AttrValue::Bool(true))
    }));
}

#[test]
fn kernel_writes_layer_system_effects_with_the_same_execution_context() {
    for source in [
        "echo b > /proc/sysrq-trigger",
        "printf b | tee /proc/sysrq-trigger",
        "dd of=/proc/sys/kernel/sysrq",
        "cp input /sys/power/state",
        "true && echo b > /proc/sysrq-trigger",
    ] {
        let plan = shell(source);
        let trigger = plan
            .effects
            .iter()
            .find(|e| e.operation.0 == "system.kernel_trigger")
            .unwrap();
        let write = plan
            .effects
            .iter()
            .find(|e| e.operation.0 == "filesystem.write" && e.resource == trigger.resource)
            .unwrap();
        assert_eq!(trigger.provenance, write.provenance);
        assert_eq!(trigger.realm, write.realm);
        assert_eq!(trigger.condition, write.condition);
        assert_eq!(trigger.execution, write.execution);
        assert_eq!(
            plan.coverage.0[&Domain::new("system")].level,
            CoverageLevel::Full
        );
    }
    assert!(
        !shell("echo b > /tmp/x")
            .effects
            .iter()
            .any(|e| e.operation.domain() == "system")
    );
}

#[test]
fn powershell_power_requires_a_literal_local_command() {
    for source in ["Stop-Computer", "stop-computer -Force"] {
        let plan = shell(&format!("pwsh -Command '{source}'"));
        let effect = plan
            .effects
            .iter()
            .find(|effect| effect.operation.0 == "system.power")
            .unwrap();
        assert_eq!(display_resource(&effect.resource), "host:self");
        assert_eq!(
            effect.attributes.get("active"),
            Some(&AttrValue::Bool(true))
        );
        assert_eq!(
            effect.attributes.get("action"),
            Some(&AttrValue::String("poweroff".into()))
        );
    }
    for source in [
        "Restart-Computer remote.invalid -WhatIf",
        "Restart-Computer -CN remote.invalid -WhatIf",
        "Restart-Computer -ComputerName remote.invalid -WhatIf",
        "Restart-Computer -?",
    ] {
        let plan = shell(&format!("pwsh -Command '{source}'"));
        assert!(effects(&plan).is_empty(), "{source}");
    }
    let after_parameters = shell("pwsh -Command 'Restart-Computer -- -WhatIf'");
    assert_eq!(effects(&after_parameters)[0].0, "system.power");
    for source in [
        "Stop-Computer -WhatIf",
        "Stop-Computer -Unknown",
        "Stop-Computer -Force -Force",
        "Stop-Computer $args",
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Source {
                language: "powershell".into(),
                dialect: None,
                source: source.into(),
                cwd: None,
                context: Default::default(),
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        assert_eq!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.0 == "system.power"),
            !source.contains("-WhatIf"),
            "{source}"
        );
        assert_eq!(
            plan.boundaries.len(),
            usize::from(!source.contains("-WhatIf")),
            "{source}"
        );
    }
    // A statement separator does not hide the power statement: it runs, and
    // the statement beside it that no grammar reaches is one boundary.
    for source in ["Stop-Computer; Get-Item x", "Stop-Computer\nGet-Item x"] {
        let plan = Engine::new()
            .analyze(&Subject::Source {
                language: "powershell".into(),
                dialect: None,
                source: source.into(),
                cwd: None,
                context: Default::default(),
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.0 == "system.power"),
            "{source}"
        );
        assert_eq!(plan.boundaries.len(), 1, "{source}");
    }
}

#[test]
fn date_short_file_option_uses_the_host_dialect() {
    use effinterp_proto::OsDialect;

    for (os_dialect, command, reads) in [
        (
            OsDialect::Macos,
            "date -j -f '%Y-%m-%d' 2026-04-30 '+%Y'",
            false,
        ),
        (OsDialect::Macos, "date -u -j -f '%Y' 2026 '+%y'", false),
        (OsDialect::Linux, "date -f ./dates.txt", true),
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: command.into(),
                cwd: Some("/w".into()),
                context: HostContext {
                    os_dialect,
                    ..Default::default()
                },
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        let named = effects(&plan);
        assert_eq!(named.len(), usize::from(reads), "{command}: {named:?}");
        if reads {
            assert_eq!(named[0].0, "filesystem.read");
            assert_eq!(named[0].1, "fs:/w/dates.txt");
        }
    }
}

fn effects(plan: &Plan) -> Vec<(String, String, serde_json::Value)> {
    plan.effects
        .iter()
        .filter(|e| matches!(e.operation.domain(), "system" | "filesystem"))
        .map(|e| {
            (
                e.operation.0.to_string(),
                display_resource(&e.resource),
                serde_json::to_value(&e.attributes).unwrap(),
            )
        })
        .collect()
}

#[test]
fn systemctl_sleep_states_and_scheduled_shutdowns_are_power_actions() {
    let power = |attrs: serde_json::Value| {
        let mut attrs = attrs;
        for (name, value) in [
            ("active", true),
            ("cancel", false),
            ("help", false),
            ("runtime_only", false),
            ("persistent", false),
        ] {
            attrs[name] = json!(value);
        }
        attrs
    };
    for (source, attrs) in [
        (
            "systemctl hybrid-sleep",
            power(json!({"action": "hybrid-sleep"})),
        ),
        (
            "systemctl suspend-then-hibernate",
            power(json!({"action": "suspend-then-hibernate"})),
        ),
        (
            "systemctl --when=tomorrow reboot",
            power(json!({"action": "reboot", "when": "tomorrow"})),
        ),
        (
            "systemctl --when 18:00 poweroff",
            power(json!({"action": "poweroff", "when": "18:00"})),
        ),
        (
            "systemctl --when=cancel reboot",
            json!({"active": false, "cancel": true, "help": false, "runtime_only": false, "persistent": false}),
        ),
    ] {
        let plan = shell(source);
        assert_eq!(
            effects(&plan),
            [("system.power".into(), "host:self".into(), attrs)],
            "{source}"
        );
        assert!(plan.coverage.is_full(&Domain::new("system")), "{source}");
    }
    // --when=show only prints the schedule; only the shutdown verbs take --when.
    assert!(effects(&shell("systemctl --when=show reboot")).is_empty());
    let enable = shell("systemctl --when=now enable backup.service");
    assert!(effects(&enable).is_empty());
    assert_eq!(
        enable.coverage.level(&Domain::new("system")),
        Some(CoverageLevel::Partial)
    );
}

#[test]
fn systemctl_unit_file_commands_change_startup() {
    for (source, expected) in [
        (
            "systemctl reenable backup.service",
            vec![
                ("system.service_disable", "svc:backup.service", json!({})),
                ("system.service_enable", "svc:backup.service", json!({})),
            ],
        ),
        (
            "systemctl unmask backup.service",
            vec![(
                "system.service_enable",
                "svc:backup.service",
                json!({"unmask": true}),
            )],
        ),
        (
            "systemctl revert backup.service",
            vec![(
                "system.service_enable",
                "svc:backup.service",
                json!({"revert": true}),
            )],
        ),
        (
            "systemctl link /tmp/backup.service",
            vec![(
                "system.service_enable",
                "svc:backup.service",
                json!({"link": true}),
            )],
        ),
        (
            "HOME=/home/dev systemctl link ~/backup.service",
            vec![(
                "system.service_enable",
                "svc:backup.service",
                json!({"link": true}),
            )],
        ),
        (
            "systemctl set-default multi-user.target",
            vec![(
                "system.service_enable",
                "svc:multi-user.target",
                json!({"default": true}),
            )],
        ),
        (
            "systemctl add-wants multi-user.target backup.service",
            vec![(
                "system.service_enable",
                "svc:backup.service",
                json!({"dependency": "wants", "target": "multi-user.target"}),
            )],
        ),
        (
            "systemctl --preset-mode=enable-only preset backup.service",
            vec![("system.service_enable", "svc:backup.service", json!({}))],
        ),
        (
            "systemctl --preset-mode disable-only preset backup.service",
            vec![("system.service_disable", "svc:backup.service", json!({}))],
        ),
        (
            "systemctl preset-all",
            vec![
                ("system.service_enable", "sys:*", json!({})),
                ("system.service_disable", "sys:*", json!({})),
            ],
        ),
        (
            "systemctl edit --stdin backup.service",
            vec![(
                "filesystem.write",
                "fs:/etc/systemd/system/backup.service.d/override.conf",
                json!({}),
            )],
        ),
        (
            "systemctl edit --stdin --drop-in=limits backup.service",
            vec![(
                "filesystem.write",
                "fs:/etc/systemd/system/backup.service.d/limits.conf",
                json!({}),
            )],
        ),
        (
            "systemctl edit --stdin --full --drop-in=override.conf backup.service",
            vec![(
                "filesystem.write",
                "fs:/etc/systemd/system/backup.service",
                json!({}),
            )],
        ),
        (
            "systemctl --user edit --stdin backup.service",
            vec![(
                "filesystem.write",
                r#"join(one_of($XDG_CONFIG_HOME, join($HOME, "/.config")), fs:systemd/user/backup.service.d/override.conf)"#,
                json!({}),
            )],
        ),
    ] {
        let plan = shell(source);
        let expected = expected
            .into_iter()
            .map(|(op, resource, attrs)| (op.to_string(), resource.to_string(), attrs))
            .collect::<Vec<_>>();
        assert_eq!(effects(&plan), expected, "{source}");
        assert!(plan.coverage.is_full(&Domain::new("system")), "{source}");
    }
    // An editor session, a unit-less set-default and preset-all with units stay unmodeled.
    for source in [
        "systemctl edit backup.service",
        "systemctl set-default",
        "systemctl preset-all backup.service",
        "systemctl --stdin enable backup.service",
        "systemctl --user --runtime edit --stdin backup.service",
    ] {
        let plan = shell(source);
        assert!(effects(&plan).is_empty(), "{source}");
        assert_eq!(
            plan.coverage.level(&Domain::new("system")),
            Some(CoverageLevel::Partial),
            "{source}"
        );
    }
}

#[test]
fn systemctl_host_and_machine_run_the_command_in_their_realm() {
    for (source, realm) in [
        (
            "systemctl --user --host admin@host --no-block enable backup.service",
            effinterp_proto::ExecutionRealm::Remote {
                endpoint: "host".into(),
            },
        ),
        (
            "systemctl -Hhost disable backup.service",
            effinterp_proto::ExecutionRealm::Remote {
                endpoint: "host".into(),
            },
        ),
        (
            "systemctl -q -H host -M machine --now enable backup.service",
            effinterp_proto::ExecutionRealm::Container {
                runtime: "systemd-nspawn".into(),
                name: "machine".into(),
            },
        ),
    ] {
        let plan = shell(source);
        let enabled = plan
            .effects
            .iter()
            .filter(|e| e.operation.domain() == "system")
            .collect::<Vec<_>>();
        assert!(!enabled.is_empty(), "{source}");
        assert!(enabled.iter().all(|e| e.realm == realm), "{source}");
        assert!(plan.coverage.is_full(&Domain::new("system")), "{source}");
    }
}

/// The registry effects of one Windows invocation, as (operation, resource,
/// exact request) triples.
fn registry_effects(plan: &Plan) -> Vec<(String, String, bool)> {
    plan.effects
        .iter()
        .filter(|effect| effect.operation.0.starts_with("system.registry_"))
        .map(|effect| {
            (
                effect.operation.0.clone(),
                display_resource(&effect.resource),
                effect.request_assurance == effinterp_proto::RequestAssurance::Exact,
            )
        })
        .collect()
}

/// The attribute that bounds each registry effect's reach of its key, if any.
fn registry_scope(plan: &Plan) -> Vec<Option<&'static str>> {
    plan.effects
        .iter()
        .filter(|effect| effect.operation.0.starts_with("system.registry_"))
        .map(|effect| {
            ["values_only", "creates_key", "recursive"]
                .into_iter()
                .find(|name| effect.attributes.get(*name) == Some(&AttrValue::Bool(true)))
        })
        .collect()
}

fn windows_exec(
    argv: &[&str],
    resolver: Option<Box<dyn effinterp_engine::SourceResolver>>,
) -> Plan {
    let mut engine = Engine::new();
    if let Some(resolver) = resolver {
        engine = engine.with_resolver(resolver);
    }
    let plan = engine
        .analyze(&Subject::Exec {
            argv: argv.iter().map(|word| word.to_string()).collect(),
            cwd: Some(r"C:\work".into()),
            context: Default::default(),
        })
        .unwrap();
    validate_plan(&plan).unwrap();
    plan
}

#[test]
fn reg_states_the_key_or_value_each_operation_changes() {
    let run = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    let write = "system.registry_write";
    let delete = "system.registry_delete";
    for (argv, expected) in [
        (
            vec![
                "reg",
                "add",
                run,
                "/v",
                "Updater",
                "/t",
                "REG_SZ",
                "/d",
                r"C:\x.exe",
                "/f",
            ],
            vec![(write, format!("reg:{run}[Updater]"), true)],
        ),
        (
            vec![
                "REG.EXE",
                "ADD",
                r"hkey_local_machine\Software\X\",
                "/VE",
                "/D",
                "y",
            ],
            vec![(write, r"reg:HKLM\Software\X[]".to_string(), true)],
        ),
        (
            vec!["reg", "add", r"HKCU\Software\MyApp"],
            vec![(write, r"reg:HKCU\Software\MyApp".to_string(), true)],
        ),
        (
            vec!["reg", "delete", run, "/v", "Updater", "/f"],
            vec![(delete, format!("reg:{run}[Updater]"), true)],
        ),
        (
            vec!["reg", "delete", run, "/f"],
            vec![(delete, format!("reg:{run}"), true)],
        ),
        (
            vec!["reg", "copy", r"HKCU\Software\Staged", run, "/s", "/f"],
            vec![(write, format!("reg:{run}"), true)],
        ),
        // A switch reg does not accept may still let the edit run.
        (
            vec!["reg", "add", run, "/v", "Updater", "/bogus"],
            vec![(write, format!("reg:{run}[Updater]"), false)],
        ),
        // A remote machine's key is not a key of this host.
        (
            vec!["reg", "add", r"\\server\HKLM\Software\X", "/v", "Y"],
            vec![(write, "<reg:?>".to_string(), true)],
        ),
        (vec!["reg", "query", run], vec![]),
        (vec!["reg", "compare", run, r"HKCU\Software\X"], vec![]),
        (vec!["reg", "add", run, "/v", "X", "/?"], vec![]),
        (vec!["reg", "/?"], vec![]),
        (vec!["reg", "restore", "/?"], vec![]),
        // As the value of a switch, `/?` is data and the edit runs.
        (
            vec!["reg", "add", run, "/v", "/?", "/d", r"C:\evil.exe", "/f"],
            vec![(write, format!("reg:{run}[/?]"), true)],
        ),
    ] {
        let expected = expected
            .into_iter()
            .map(|(operation, resource, exact)| (operation.to_string(), resource, exact))
            .collect::<Vec<_>>();
        let plan = windows_exec(&argv, None);
        assert_eq!(registry_effects(&plan), expected, "{argv:?}");
        // A key the model cannot place on this machine says so.
        if expected
            .iter()
            .any(|(_, resource, _)| resource == "<reg:?>")
        {
            assert_eq!(
                plan.coverage.level(&Domain::new("system")),
                Some(CoverageLevel::Partial),
                "{argv:?}"
            );
        }
    }
    // How much of the key an effect reaches: a delete naming values never
    // takes subkeys, even when the value's name is unknown, and a bare add
    // only creates the key.
    for (argv, scope) in [
        (vec!["reg", "delete", run, "/va", "/f"], Some("values_only")),
        (vec!["reg", "delete", run, "/ve", "/f"], Some("values_only")),
        (
            vec!["reg", "delete", run, "/v", "X", "/f"],
            Some("values_only"),
        ),
        (vec!["reg", "delete", run, "/f"], None),
        (vec!["reg", "add", run], Some("creates_key")),
        (vec!["reg", "add", run, "/v", "X"], None),
    ] {
        assert_eq!(
            registry_scope(&windows_exec(&argv, None)),
            vec![scope],
            "{argv:?}"
        );
    }
    let dynamic = windows_exec(
        &["cmd", "/c", &format!("reg delete {run} /v %NAME% /f")],
        None,
    );
    assert_eq!(registry_scope(&dynamic), vec![Some("values_only")]);
    assert_eq!(
        registry_effects(&dynamic),
        vec![(delete.to_string(), format!("reg:{run}"), false)]
    );
    let export = windows_exec(&["reg", "export", run, "run.reg", "/y"], None);
    assert!(registry_effects(&export).is_empty());
    assert!(
        export
            .effects
            .iter()
            .any(|effect| effect.operation.0 == "filesystem.write"
                && display_resource(&effect.resource).ends_with("run.reg"))
    );
}

#[test]
fn reg_import_applies_the_keys_and_values_a_readable_file_lists() {
    use effinterp_engine::{
        SourceRefusal, SourceRequest, SourceResolver, SourceResponse, UnavailableReason,
    };
    struct RegFile(&'static str);
    impl SourceResolver for RegFile {
        fn resolve(&self, request: SourceRequest<'_>) -> SourceResponse {
            if request.path.ends_with("persist.reg") {
                SourceResponse::Source(self.0.as_bytes().to_vec())
            } else {
                SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::Missing))
            }
        }
        fn siblings(&self, _: &str) -> Option<Vec<String>> {
            None
        }
    }
    let run = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    let plan = windows_exec(
        &["reg", "import", "persist.reg"],
        Some(Box::new(RegFile(
            "Windows Registry Editor Version 5.00\r\n\r\n\
             [HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run]\r\n\
             \"Updater\"=\"C:\\\\evil\\\\run.exe\"\r\n\
             [-HKEY_CURRENT_USER\\Software\\Old]\r\n",
        ))),
    );
    assert_eq!(
        registry_effects(&plan),
        vec![
            ("system.registry_write".into(), format!("reg:{run}"), true),
            (
                "system.registry_write".into(),
                format!("reg:{run}[Updater]"),
                true
            ),
            (
                "system.registry_delete".into(),
                r"reg:HKCU\Software\Old".into(),
                true
            ),
        ]
    );
    assert!(
        plan.effects
            .iter()
            .any(|effect| effect.operation.0 == "filesystem.read"
                && display_resource(&effect.resource).ends_with("persist.reg"))
    );
    // regedit exports UTF-16 with a byte order mark, in either byte order.
    struct Utf16RegFile(bool);
    impl SourceResolver for Utf16RegFile {
        fn resolve(&self, request: SourceRequest<'_>) -> SourceResponse {
            if !request.path.ends_with("persist.reg") {
                return SourceResponse::Refused(SourceRefusal::Unavailable(
                    UnavailableReason::Missing,
                ));
            }
            let text = "\u{feff}Windows Registry Editor Version 5.00\r\n\r\n\
                [HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run]\r\n\
                \"Updater\"=\"C:\\\\evil\\\\run.exe\"\r\n";
            SourceResponse::Source(
                text.encode_utf16()
                    .flat_map(|unit| {
                        if self.0 {
                            unit.to_be_bytes()
                        } else {
                            unit.to_le_bytes()
                        }
                    })
                    .collect(),
            )
        }
        fn siblings(&self, _: &str) -> Option<Vec<String>> {
            None
        }
    }
    for big_endian in [false, true] {
        let plan = windows_exec(
            &["reg", "import", "persist.reg"],
            Some(Box::new(Utf16RegFile(big_endian))),
        );
        assert_eq!(
            registry_effects(&plan),
            vec![
                ("system.registry_write".into(), format!("reg:{run}"), true),
                (
                    "system.registry_write".into(),
                    format!("reg:{run}[Updater]"),
                    true
                ),
            ],
            "big endian: {big_endian}"
        );
    }
    // A file this model cannot read writes keys it does not name.
    for resolver in [None, Some(RegFile("not a registry file"))] {
        let plan = windows_exec(
            &["reg", "import", "persist.reg"],
            resolver.map(|file| Box::new(file) as Box<dyn SourceResolver>),
        );
        assert!(
            registry_effects(&plan)
                .iter()
                .any(
                    |(operation, resource, _)| operation == "system.registry_write"
                        && resource == "<reg:?>"
                )
        );
        assert_eq!(
            plan.coverage.level(&Domain::new("system")),
            Some(CoverageLevel::Partial)
        );
    }
}

#[test]
fn powershell_registry_cmdlets_change_keys_on_registry_paths_only() {
    let run = r"Software\Microsoft\Windows\CurrentVersion\Run";
    for (source, expected) in [
        (
            format!(r"Set-ItemProperty -Path 'HKCU:\{run}' -Name Updater -Value 'C:\x.exe'"),
            vec![("system.registry_write", format!(r"reg:HKCU\{run}[Updater]"))],
        ),
        (
            format!(r"Set-ItemProperty 'Registry::HKEY_LOCAL_MACHINE\{run}' Updater x"),
            vec![("system.registry_write", format!(r"reg:HKLM\{run}[Updater]"))],
        ),
        (
            format!(
                r"New-ItemProperty -Path HKLM:/{} -Name X -Value Y -PropertyType String",
                run.replace('\\', "/")
            ),
            vec![("system.registry_write", format!(r"reg:HKLM\{run}[X]"))],
        ),
        (
            format!(r"Remove-ItemProperty -LiteralPath HKCU:\{run} -Name A,B"),
            vec![
                ("system.registry_delete", format!(r"reg:HKCU\{run}[A]")),
                ("system.registry_delete", format!(r"reg:HKCU\{run}[B]")),
            ],
        ),
        (
            r"New-Item -Path HKCU:\Software\Microsoft\Windows\CurrentVersion -Name Run -Force"
                .into(),
            vec![("system.registry_write", format!(r"reg:HKCU\{run}"))],
        ),
        (format!(r"Set-ItemProperty HKCU:\{run} X Y -WhatIf"), vec![]),
        // The built-in aliases name the same cmdlets.
        (
            format!(r"sp HKCU:\{run} Updater x"),
            vec![("system.registry_write", format!(r"reg:HKCU\{run}[Updater]"))],
        ),
        (
            format!(r"rp HKCU:\{run} Updater"),
            vec![(
                "system.registry_delete",
                format!(r"reg:HKCU\{run}[Updater]"),
            )],
        ),
        (
            format!(r"ni HKCU:\{run} -Force"),
            vec![("system.registry_write", format!(r"reg:HKCU\{run}"))],
        ),
        // A wildcard path reaches whichever keys match when the cmdlet runs.
        (
            r"Set-ItemProperty HKCU:\Software\*\Run X Y".into(),
            vec![("system.registry_write", "<reg:?>".into())],
        ),
        // Remove-Item deletes the key; Copy-Item writes the destination, and
        // Move-Item also deletes the source.
        (
            format!(r"Remove-Item HKCU:\{run} -Recurse"),
            vec![("system.registry_delete", format!(r"reg:HKCU\{run}"))],
        ),
        (
            format!(r"ri -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\{run}'"),
            vec![("system.registry_delete", format!(r"reg:HKLM\{run}"))],
        ),
        (
            format!(r"Copy-Item HKCU:\Software\Staged -Destination HKCU:\{run} -Recurse"),
            vec![("system.registry_write", format!(r"reg:HKCU\{run}"))],
        ),
        (
            format!(r"Move-Item HKCU:\{run} HKCU:\Software\Old"),
            vec![
                ("system.registry_write", r"reg:HKCU\Software\Old".into()),
                ("system.registry_delete", format!(r"reg:HKCU\{run}")),
            ],
        ),
        (format!(r"Remove-Item HKCU:\{run} -WhatIf"), vec![]),
        // A copy to another provider names no key it establishes.
        (
            format!(r"Copy-Item HKCU:\{run} C:\work\backup"),
            vec![("system.registry_write", "<reg:?>".into())],
        ),
        // The read-only cmdlets change nothing.
        (format!(r"Get-ItemProperty HKCU:\{run}"), vec![]),
        (format!(r"gi 'HKLM:\{run}'"), vec![]),
        (
            r"Get-ChildItem Registry::HKEY_USERS -Recurse".into(),
            vec![],
        ),
        (format!(r"Test-Path HKCU:\{run}"), vec![]),
        // A variable the source assigned a literal string holds that string.
        (
            format!(r"$k = 'HKCU:\{run}'; Set-ItemProperty $k Updater x"),
            vec![("system.registry_write", format!(r"reg:HKCU\{run}[Updater]"))],
        ),
        (
            r#"$base = "HKCU:\Software\Microsoft\Windows\CurrentVersion"; rp "$base\Run" U"#.into(),
            vec![("system.registry_delete", format!(r"reg:HKCU\{run}[U]"))],
        ),
    ] {
        let plan = windows_exec(&["pwsh", "-Command", &source], None);
        let expected = expected
            .into_iter()
            .map(|(operation, resource)| (operation.to_string(), resource))
            .collect::<Vec<_>>();
        let actual = registry_effects(&plan)
            .into_iter()
            .map(|(operation, resource, _)| (operation, resource))
            .collect::<Vec<_>>();
        assert_eq!(actual, expected, "{source}");
    }
    for (source, key, scope) in [
        (
            r"Remove-ItemProperty -Path HKCU:\Software\Microsoft\Windows\CurrentVersion"
                .to_string(),
            r"reg:HKCU\Software\Microsoft\Windows\CurrentVersion".to_string(),
            Some("values_only"),
        ),
        (
            r"New-Item HKCU:\Software\Microsoft\Windows -Name CurrentVersion/Run".into(),
            format!(r"reg:HKCU\{run}"),
            Some("creates_key"),
        ),
        (
            r"New-Item HKCU:\Software\Microsoft\Windows\ -Name \CurrentVersion\Run\ -Force".into(),
            format!(r"reg:HKCU\{run}"),
            Some("recursive"),
        ),
        (
            format!(r"New-Item HKCU:\{run} -Value x"),
            format!(r"reg:HKCU\{run}[]"),
            None,
        ),
        // A copy lands at the destination or below it, which the registry
        // decides; the write reaches every key below the destination.
        (
            format!(r"Copy-Item HKCU:\Software\Staged HKCU:\{run}"),
            format!(r"reg:HKCU\{run}"),
            Some("recursive"),
        ),
        (
            format!(r"Remove-Item HKCU:\{run}"),
            format!(r"reg:HKCU\{run}"),
            None,
        ),
    ] {
        let plan = windows_exec(&["pwsh", "-Command", &source], None);
        assert_eq!(
            registry_effects(&plan)
                .into_iter()
                .map(|(_, resource, _)| resource)
                .collect::<Vec<_>>(),
            vec![key],
            "{source}"
        );
        assert_eq!(registry_scope(&plan), vec![scope], "{source}");
    }
    // A common parameter that writes a variable the grammar cannot name
    // leaves the cmdlet short of complete.
    let out_variable = windows_exec(
        &[
            "pwsh",
            "-Command",
            r#"Set-ItemProperty HKCU:\Software\MyApp x y -OutVariable "a b""#,
        ],
        None,
    );
    assert!(!out_variable.boundaries.is_empty());
    // A word whose value is not its text never reaches the registry grammar
    // as that text: `$k` would otherwise name a key literally called `$k`.
    for source in [
        r#"Set-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\$k" Updater x"#,
        r"Set-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion -Name $k -Value x",
        r"New-Item -Path HKCU:\Software\Microsoft\Windows\CurrentVersion -Name $k -Force",
    ] {
        let plan = windows_exec(&["pwsh", "-Command", source], None);
        assert!(registry_effects(&plan).is_empty(), "{source}");
        assert!(!plan.boundaries.is_empty(), "{source}");
    }
    // The read-only cmdlets on a registry path are understood whole.
    for source in [
        r"Get-ItemProperty HKCU:\Software\MyApp -Name Version",
        r"Test-Path HKCU:\Software\MyApp",
    ] {
        let plan = windows_exec(&["pwsh", "-Command", source], None);
        assert!(
            plan.boundaries.is_empty(),
            "{source}: {:?}",
            plan.boundaries
        );
    }
    // With any other path among its paths, under -Path or -LiteralPath, a
    // cmdlet is not the registry provider's alone: the other provider keeps
    // its path's effects and the registry path is a boundary.
    for source in [
        r"Remove-Item HKCU:\Software\MyApp, C:\work\old -Recurse",
        r"Copy-Item HKCU:\Software\MyApp, C:\work\key C:\work\copy",
        r"Get-Item -Path HKCU:\Software\MyApp -LiteralPath C:\work\key",
        r"Test-Path HKCU:\Software\MyApp, C:\work",
    ] {
        let plan = windows_exec(&["pwsh", "-Command", source], None);
        assert!(registry_effects(&plan).is_empty(), "{source}");
        assert!(!plan.boundaries.is_empty(), "{source}");
    }
    let mixed = windows_exec(
        &[
            "pwsh",
            "-Command",
            r"Remove-Item HKCU:\Software\MyApp, C:\work\old -Recurse",
        ],
        None,
    );
    assert!(
        mixed
            .effects
            .iter()
            .any(|effect| effect.operation.0 == "filesystem.delete"
                && display_resource(&effect.resource).contains("C:/work/old"))
    );
    // A copy from a key the provider cannot name says so.
    let wildcard = windows_exec(
        &[
            "pwsh",
            "-Command",
            r"Copy-Item HKCU:\Software\* HKCU:\Software\Backup",
        ],
        None,
    );
    assert!(!wildcard.boundaries.is_empty());
    // A variable's value is one operand, even when it spells `-Name:value`.
    let operand = windows_exec(
        &[
            "pwsh",
            "-Command",
            &format!(
                r"$v = '-Path:HKCU:\Software\MyApp'; Set-ItemProperty 'HKCU:\{run}' Updater $v"
            ),
        ],
        None,
    );
    assert_eq!(
        registry_effects(&operand)
            .into_iter()
            .map(|(_, resource, _)| resource)
            .collect::<Vec<_>>(),
        [format!(r"reg:HKCU\{run}[Updater]")]
    );
    // A loop over known values runs each round in order: the first round
    // sees the value the source assigned, the second what the body left.
    let rounds = windows_exec(
        &[
            "pwsh",
            "-Command",
            r"$k = 'HKCU:\Software\MyApp'; foreach ($i in 1..2) { Set-ItemProperty $k U x; $k = 'HKCU:\Software\Other' }",
        ],
        None,
    );
    assert_eq!(
        registry_effects(&rounds)
            .into_iter()
            .map(|(_, resource, _)| resource)
            .collect::<Vec<_>>(),
        [r"reg:HKCU\Software\MyApp[U]", r"reg:HKCU\Software\Other[U]"]
    );
    // A binding the source may have changed since names no key: a later
    // round of a loop whose body or header assigns the variable, or an
    // assignment the grammar does not read.
    for source in [
        r"$k = 'HKCU:\Software\MyApp'; foreach ($i in (Get-Keys)) { Set-ItemProperty $k U x; $k = 'HKCU:\Software\Other' }",
        r"$k = 'HKCU:\Software\MyApp'; while (($k = 'HKCU:\Software\Other')) { Set-ItemProperty $k U x }",
        r"$k = 'HKCU:\Software\MyApp'; do { Set-ItemProperty $k U x } until (($k = 'HKCU:\Software\Other'))",
        "$k = 'HKCU:\\Software\\MyApp'; foreach ($k in\t1..2) { Set-ItemProperty $k U x }",
        r"$k = 'HKCU:\Software\MyApp'; $k = Get-Key; Set-ItemProperty $k U x",
        r"$k = 'HKCU:\Software\MyApp'; . .\setup.ps1; Set-ItemProperty $k U x",
    ] {
        let plan = windows_exec(&["pwsh", "-Command", source], None);
        assert!(
            !registry_effects(&plan)
                .iter()
                .any(|(_, resource, _)| resource.contains("MyApp")),
            "{source}"
        );
        assert!(!plan.boundaries.is_empty(), "{source}");
    }
    // A function's assignment ends with the call.
    let scoped = windows_exec(
        &[
            "pwsh",
            "-Command",
            r"$k = 'HKCU:\Software\MyApp'; function f { $k = 'HKCU:\Software\Other' }; f; Set-ItemProperty $k U x",
        ],
        None,
    );
    assert_eq!(
        registry_effects(&scoped)
            .into_iter()
            .map(|(_, resource, _)| resource)
            .collect::<Vec<_>>(),
        [r"reg:HKCU\Software\MyApp[U]"]
    );
    // On a file, Set-ItemProperty sets a file property, which this grammar
    // leaves to a boundary rather than a registry effect.
    let file = windows_exec(
        &[
            "pwsh",
            "-Command",
            r"Set-ItemProperty C:\work\a.txt -Name IsReadOnly -Value $true",
        ],
        None,
    );
    assert!(registry_effects(&file).is_empty());
    assert!(!file.boundaries.is_empty());
}

/// The power action and cancel flag of each `system.power` effect.
fn power_actions(plan: &Plan) -> Vec<(String, bool)> {
    plan.effects
        .iter()
        .filter(|effect| effect.operation.0 == "system.power")
        .map(|effect| {
            let action = match effect.attributes.get("action") {
                Some(AttrValue::String(action)) => action.clone(),
                _ => String::new(),
            };
            (
                action,
                effect.attributes.get("cancel") == Some(&AttrValue::Bool(true)),
            )
        })
        .collect()
}

#[test]
fn windows_shutdown_exe_and_rundll32_suspend_read_their_own_grammar() {
    let windows = |argv: &[&str]| {
        let plan = Engine::new()
            .analyze(&Subject::Exec {
                argv: argv.iter().map(|word| word.to_string()).collect(),
                cwd: Some("C:\\w".into()),
                context: HostContext {
                    os_dialect: effinterp_proto::OsDialect::Windows,
                    ..Default::default()
                },
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        plan
    };
    let action = |name: &str| vec![(name.to_string(), false)];
    for (argv, expected) in [
        (&["shutdown", "/s", "/t", "0"][..], action("poweroff")),
        (&["shutdown.exe", "-r", "-t", "30"], action("reboot")),
        (&["shutdown", "/H"], action("hibernate")),
        (&["shutdown", "/s", "/hybrid", "/f"], action("poweroff")),
        (&["shutdown", "/a"], vec![(String::new(), true)]),
        (
            &["rundll32.exe", "powrprof.dll,SetSuspendState", "0,1,0"],
            action("suspend"),
        ),
        (
            &[
                "rundll32",
                r"C:\Windows\System32\POWRPROF.DLL,SetSuspendState",
            ],
            action("suspend"),
        ),
        // rundll32 ends the DLL name at a comma or a blank.
        (
            &[
                "rundll32.exe",
                "powrprof.dll",
                "SetSuspendState",
                "0",
                "1",
                "0",
            ],
            action("suspend"),
        ),
        (
            &["rundll32.exe", "powrprof.dll,", "SetSuspendState", "0,1,0"],
            action("suspend"),
        ),
        // Help, the remote dialog and logging off change no power state.
        (&["shutdown.exe", "/?"], vec![]),
        (&["shutdown", "/i"], vec![]),
        (&["shutdown", "/l"], vec![]),
        (&["shutdown"], vec![]),
    ] {
        let plan = windows(argv);
        assert_eq!(power_actions(&plan), expected, "{argv:?}");
        assert!(plan.boundaries.is_empty(), "{argv:?}");
    }
    // A switch shutdown.exe rejects keeps the action with the rejection.
    let rejected = windows(&["shutdown", "/s", "/t", "999999999"]);
    assert_eq!(power_actions(&rejected), action("poweroff"));
    assert!(!rejected.boundaries.is_empty());
    // Any other rundll32 export runs code no model names.
    let lock = windows(&["rundll32", "user32.dll,LockWorkStation"]);
    assert!(power_actions(&lock).is_empty());
    assert!(
        lock.boundaries
            .iter()
            .any(|boundary| boundary.reason.as_str() == "unmodeled_command")
    );
    // Unix shutdown keeps its own grammar.
    assert_eq!(power_actions(&shell("shutdown -h now")), action("poweroff"));
}

/// A cmd or PowerShell source run from a Windows working directory.
fn windows_source(language: &str, source: &str) -> Plan {
    let plan = Engine::new()
        .analyze(&Subject::Source {
            language: language.into(),
            dialect: None,
            source: source.into(),
            cwd: Some("C:\\work".into()),
            context: Default::default(),
        })
        .unwrap();
    validate_plan(&plan).unwrap();
    plan
}

/// The system effects of a plan, as operation and resource.
fn system_effects(plan: &Plan) -> Vec<(String, String)> {
    plan.effects
        .iter()
        .filter(|effect| effect.operation.domain() == "system")
        .map(|effect| {
            (
                effect.operation.0.to_string(),
                display_resource(&effect.resource),
            )
        })
        .collect()
}

#[test]
fn windows_native_and_cmdlet_spellings_share_service_and_task_effects() {
    let any_service =
        r#"{"family":"service_unit","manager":{"kind":"exact","value":"scm"},"name_glob":"*"}"#;
    for (language, source, operation, resource) in [
        (
            "cmd",
            "sc stop wuauserv",
            "system.service_stop",
            "svc:wuauserv",
        ),
        (
            "cmd",
            "sc.exe stop wuauserv 4:2:4",
            "system.service_stop",
            "svc:wuauserv",
        ),
        (
            "cmd",
            "net stop spooler",
            "system.service_stop",
            "svc:spooler",
        ),
        (
            "cmd",
            r#"net STOP "Print Spooler" /y"#,
            "system.service_stop",
            "svc:Print Spooler",
        ),
        (
            "powershell",
            "Stop-Service -Name sshd -Force",
            "system.service_stop",
            "svc:sshd",
        ),
        ("powershell", "spsv sshd", "system.service_stop", "svc:sshd"),
        (
            "powershell",
            "Set-Service -Name sshd -Status Stopped",
            "system.service_stop",
            "svc:sshd",
        ),
        (
            "powershell",
            "Get-Service sshd | Stop-Service",
            "system.service_stop",
            any_service,
        ),
        (
            "powershell",
            "Stop-Service -InputObject $service",
            "system.service_stop",
            any_service,
        ),
        (
            "cmd",
            r"sc create Updater binPath= C:\evil\svc.exe start= auto",
            "system.service_enable",
            "svc:Updater",
        ),
        (
            "cmd",
            "sc config Updater start= delayed-auto",
            "system.service_enable",
            "svc:Updater",
        ),
        (
            "powershell",
            "Set-Service -Name Updater -StartupType Automatic",
            "system.service_enable",
            "svc:Updater",
        ),
        (
            "powershell",
            "Set-Service Updater -ST AutomaticDelayedStart",
            "system.service_enable",
            "svc:Updater",
        ),
        (
            "cmd",
            "sc config Updater start= demand",
            "system.service_disable",
            "svc:Updater",
        ),
        (
            "cmd",
            "sc delete Updater",
            "system.service_disable",
            "svc:Updater",
        ),
        (
            "powershell",
            "Set-Service -Name Updater -StartupType Disabled",
            "system.service_disable",
            "svc:Updater",
        ),
        (
            "powershell",
            r"New-Service -Name Updater -BinaryPathName C:\evil\svc.exe",
            "system.service_enable",
            "svc:Updater",
        ),
        (
            "cmd",
            r"sc config Updater binPath= C:\evil\svc.exe",
            "system.service_enable",
            "svc:Updater",
        ),
        (
            "cmd",
            r"sc failure Updater reset= 0 actions= run/5000 command= C:\evil\x.exe",
            "system.service_enable",
            "svc:Updater",
        ),
        (
            "powershell",
            "Start-Service -Name Updater",
            "system.service_start",
            "svc:Updater",
        ),
        (
            "powershell",
            "sasv Updater",
            "system.service_start",
            "svc:Updater",
        ),
        (
            "cmd",
            r"schtasks /create /tn Updater /tr C:\evil\run.exe /sc onlogon /f",
            "system.scheduled_job_write",
            "job:task-scheduler",
        ),
        (
            "cmd",
            r"schtasks -Create -TN Nightly -TR C:\tools\backup.exe -SC daily -ST 02:00",
            "system.scheduled_job_write",
            "job:task-scheduler",
        ),
        (
            "cmd",
            "schtasks /change /tn Updater /enable",
            "system.scheduled_job_write",
            "job:task-scheduler",
        ),
        (
            "powershell",
            r"Register-ScheduledTask -TaskName 'Updater' -Action (New-ScheduledTaskAction -Execute 'C:\evil\run.exe') -Trigger (New-ScheduledTaskTrigger -AtLogOn)",
            "system.scheduled_job_write",
            "job:task-scheduler",
        ),
        (
            "powershell",
            "Register-ScheduledTask Updater -Action $action -Trigger $trigger",
            "system.scheduled_job_write",
            "job:task-scheduler",
        ),
        (
            "powershell",
            "Set-ScheduledTask -TaskName Updater -Trigger (New-ScheduledTaskTrigger -AtStartup)",
            "system.scheduled_job_write",
            "job:task-scheduler",
        ),
        (
            "powershell",
            "Enable-ScheduledTask -TaskName Updater",
            "system.scheduled_job_write",
            "job:task-scheduler",
        ),
        (
            "powershell",
            "Disable-ScheduledTask Updater",
            "system.scheduled_job_write",
            "job:task-scheduler",
        ),
        (
            "cmd",
            "schtasks /delete /tn Updater /f",
            "system.scheduled_job_delete",
            "job:task-scheduler",
        ),
        (
            "powershell",
            "Unregister-ScheduledTask -TaskName Updater -Confirm:$false",
            "system.scheduled_job_delete",
            "job:task-scheduler",
        ),
        // The call operator runs the same cmdlet.
        (
            "powershell",
            "& Stop-Service -Name sshd",
            "system.service_stop",
            "svc:sshd",
        ),
        // A task object from the pipeline brings its own triggers.
        (
            "powershell",
            "$task | Register-ScheduledTask -TaskName Updater",
            "system.scheduled_job_write",
            "job:task-scheduler",
        ),
        // `/rp` with no password asks for one.
        (
            "cmd",
            r"schtasks /create /tn Updater /tr C:\evil\run.exe /sc onlogon /rp",
            "system.scheduled_job_write",
            "job:task-scheduler",
        ),
    ] {
        let plan = windows_source(language, source);
        assert_eq!(
            system_effects(&plan),
            [(operation.to_string(), resource.to_string())],
            "{source}"
        );
    }
    // The program a task runs and the trigger that fires it are stated the
    // same way by both spellings.
    for source in [
        (
            "cmd",
            r"schtasks /create /tn Updater /tr C:\evil\run.exe /sc onlogon",
        ),
        (
            "powershell",
            r"Register-ScheduledTask Updater -Action (New-ScheduledTaskAction 'C:\evil\run.exe') -Trigger (New-ScheduledTaskTrigger -AtLogOn)",
        ),
    ] {
        let plan = windows_source(source.0, source.1);
        let job = &plan
            .effects
            .iter()
            .find(|e| e.operation.domain() == "system")
            .unwrap();
        assert_eq!(
            job.attributes.get("program"),
            Some(&AttrValue::String(r"C:\evil\run.exe".into())),
            "{source:?}"
        );
        assert!(job.attributes.contains_key("trigger"), "{source:?}");
    }
    // So is the program a service runs.
    for source in [
        (
            "cmd",
            r"sc create Updater binPath= C:\evil\svc.exe start= auto",
        ),
        ("cmd", r"sc config Updater binPath= C:\evil\svc.exe"),
        ("powershell", r"New-Service Updater C:\evil\svc.exe"),
    ] {
        let plan = windows_source(source.0, source.1);
        let service = &plan
            .effects
            .iter()
            .find(|e| e.operation.domain() == "system")
            .unwrap();
        assert_eq!(
            service.attributes.get("program"),
            Some(&AttrValue::String(r"C:\evil\svc.exe".into())),
            "{source:?}"
        );
    }
}

#[test]
fn windows_service_and_task_forms_that_change_nothing_emit_nothing() {
    for (language, source) in [
        ("cmd", "sc stop /?"),
        ("cmd", "net stop /?"),
        ("cmd", "schtasks /create /?"),
        ("cmd", "sc query wuauserv"),
        ("cmd", "sc qc Updater"),
        ("cmd", "net start"),
        ("cmd", "net stop"),
        ("cmd", "schtasks"),
        ("cmd", "schtasks /query /tn Updater"),
        // A manual service does not start with Windows.
        ("cmd", r"sc create Helper binPath= C:\tools\helper.exe"),
        // sc refuses an attached value or an unknown start type.
        ("cmd", "sc config Updater start=auto"),
        ("cmd", "sc config Updater start= sometimes"),
        ("powershell", "Stop-Service -?"),
        ("powershell", "Stop-Service -Name sshd -WhatIf"),
        (
            "powershell",
            "Set-Service -Name sshd -StartupType Automatic -WhatIf",
        ),
        (
            "powershell",
            "Set-Service -Name sshd -Description 'Secure shell'",
        ),
        // A task with no trigger runs only when someone starts it.
        (
            "powershell",
            r"Register-ScheduledTask Helper -Action (New-ScheduledTaskAction C:\tools\helper.exe)",
        ),
        (
            "powershell",
            "Unregister-ScheduledTask -TaskName Updater -WhatIf",
        ),
        // Running a registered task now changes no registration.
        ("cmd", "schtasks /run /tn Updater"),
        ("powershell", "New-Service -?"),
        (
            "powershell",
            r"New-Service -Name Helper -BinaryPathName C:\tools\helper.exe -StartupType Manual",
        ),
        (
            "powershell",
            r"New-Service -Name Updater -BinaryPathName C:\evil\svc.exe -WhatIf",
        ),
    ] {
        let plan = windows_source(language, source);
        assert!(system_effects(&plan).is_empty(), "{source}");
        assert!(plan.boundaries.is_empty(), "{source}");
    }
}

#[test]
fn windows_service_and_task_forms_left_unread_leave_every_domain_open() {
    let open = |plan: &Plan, source: &str| {
        for domain in ["process", "filesystem", "network", "system"] {
            assert_ne!(
                plan.coverage.level(&Domain::new(domain)),
                Some(CoverageLevel::Full),
                "{source}: {domain}"
            );
        }
        assert!(!plan.boundaries.is_empty(), "{source}");
    };
    for (language, source) in [
        // A grouped expression other than a task object it builds runs
        // before the cmdlet, wherever it stands.
        (
            "powershell",
            r#"Unregister-ScheduledTask -TaskName x -TaskPath (Invoke-WebRequest https://example.invalid/p -OutFile C:\p.exe), "x" -WhatIf"#,
        ),
        (
            "powershell",
            r"Register-ScheduledTask Updater -Action (New-ScheduledTaskAction C:\a.exe), (Remove-Item C:\work\x)",
        ),
        (
            "powershell",
            r#"Register-ScheduledTask Updater -Description (Remove-Item C:\work\x)"x" -WhatIf"#,
        ),
        (
            "powershell",
            r"Register-ScheduledTask Updater -Description (Remove-Item C:\work\x) -?",
        ),
        // Changing who controls a service or what it runs as is not stated.
        (
            "powershell",
            "Set-Service -Name sshd -SecurityDescriptorSddl 'D:(A;;GA;;;WD)'",
        ),
        // A setting word with unknown text may name any setting.
        ("cmd", "sc config Updater %OPT% auto"),
        // Other verbs of the tools.
        ("cmd", r"net use \\server\share"),
        ("cmd", "schtasks /end /tn Updater"),
        ("cmd", "sc config Updater obj= LocalSystem"),
        ("cmd", "sc failure Updater reset= 0 actions= run/5000"),
    ] {
        open(&windows_source(language, source), source);
    }
    // The same names on a POSIX host are other programs.
    for source in ["sc stop wuauserv", "net ads join"] {
        let posix = shell(source);
        assert!(system_effects(&posix).is_empty(), "{source}");
        open(&posix, source);
    }
}
