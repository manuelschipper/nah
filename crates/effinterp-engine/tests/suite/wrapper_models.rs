use effinterp_engine::{Catalog, Engine};
use effinterp_proto::{
    AttrValue, BoundaryReason, CoverageLevel, Domain, ExecutionAssurance, ExecutionEdgeKind,
    ExecutionRealm, OsDialect, Plan, RequestAssurance, ResourceExpr, ResourceIdentity, Subject,
    validate_plan,
};

fn analyze(argv: &[&str]) -> Plan {
    analyze_subject(Subject::Exec {
        argv: argv.iter().map(|value| value.to_string()).collect(),
        cwd: Some("/w".to_string()),
        context: Default::default(),
    })
}

fn analyze_shell(source: &str) -> Plan {
    analyze_subject(Subject::Shell {
        source: source.to_string(),
        cwd: Some("/w".to_string()),
        context: Default::default(),
    })
}

fn analyze_subject(subject: Subject) -> Plan {
    let plan = Engine::new().analyze(&subject).unwrap();
    validate_plan(&plan).unwrap();
    let repeated = Engine::new().analyze(&subject).unwrap();
    validate_plan(&repeated).unwrap();
    assert_eq!(
        effinterp_proto::canonical_json(&plan),
        effinterp_proto::canonical_json(&repeated)
    );
    plan
}

fn has_op_on(plan: &Plan, operation: &str, needle: &str) -> bool {
    plan.effects
        .iter()
        .any(|effect| effect.operation.0 == operation && render(&effect.resource).contains(needle))
}

fn render(resource: &ResourceExpr) -> String {
    match resource {
        ResourceExpr::Concrete { identity } => match identity {
            ResourceIdentity::FsPath { path } => path.clone(),
            ResourceIdentity::Process { executable, .. } => executable.clone(),
            ResourceIdentity::NetworkEndpoint { host, .. } => host.clone(),
            _ => format!("{identity:?}"),
        },
        resource => format!("{resource:?}"),
    }
}

fn boundary(plan: &Plan, reason: &str) -> bool {
    plan.boundaries
        .iter()
        .any(|boundary| boundary.reason.as_str() == reason)
}

fn assert_wrapped_delete(plan: &Plan, process_coverage: CoverageLevel) {
    let deletes = plan
        .effects
        .iter()
        .filter(|effect| {
            effect.operation.0 == "filesystem.delete"
                && matches!(
                    &effect.resource,
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path }
                    } if path == "/x"
                )
        })
        .collect::<Vec<_>>();
    assert_eq!(deletes.len(), 1);
    assert_eq!(
        deletes[0].attributes.get("force"),
        Some(&AttrValue::Bool(true))
    );
    assert_eq!(
        deletes[0].attributes.get("recursive"),
        Some(&AttrValue::Bool(true))
    );
    assert!(has_op_on(plan, "process.exec", "rm"));
    assert!(!boundary(plan, "unmodeled_command"));
    for (domain, expected) in [
        ("filesystem", CoverageLevel::Full),
        ("process", process_coverage),
    ] {
        assert_eq!(
            plan.coverage
                .0
                .get(&Domain::new(domain))
                .map(|claim| &claim.level),
            Some(&expected)
        );
    }
}

#[test]
fn rtk_read_keeps_root_rejection_separate_from_raw_child_arguments() {
    let root = analyze(&["rtk", "--sample", "read", "./data.txt"]);
    assert!(has_op_on(&root, "process.exec", "--sample"));
    assert!(!has_op_on(&root, "filesystem.read", "/w/data.txt"));
    assert!(root.effects.iter().any(|effect| {
        effect.operation.0 == "process.exec"
            && render(&effect.resource) == "rtk"
            && effect.attributes.contains_key("argument_rejection")
    }));

    let forwarded = analyze(&["rtk", "read", "./data.txt", "--sample"]);
    assert!(has_op_on(&forwarded, "process.exec", "read"));
    assert!(!has_op_on(&forwarded, "filesystem.read", "/w/data.txt"));

    let operand = analyze(&["rtk", "read", "--", "--sample"]);
    assert!(has_op_on(&operand, "filesystem.read", "/w/--sample"));
    assert!(!has_op_on(&operand, "process.exec", "read"));
    let operand = analyze(&["rtk", "read", "-m", "3", "./data.txt"]);
    assert!(has_op_on(&operand, "filesystem.read", "/w/data.txt"));
    assert!(!has_op_on(&operand, "process.exec", "read"));

    for (options, external) in [
        (&["--help", "--sample"][..], false),
        (&["--sample", "--help"][..], true),
        (&["-m", "three"][..], true),
        (&["-mthree", "--help"][..], true),
        (&["--help", "--max-lines=three"][..], false),
        (&["-m", "--help"][..], true),
        (&["--level", "other"][..], true),
    ] {
        let argv = ["rtk", "read", "./data.txt"]
            .into_iter()
            .chain(options.iter().copied())
            .collect::<Vec<_>>();
        let plan = analyze(&argv);
        assert_eq!(
            has_op_on(&plan, "process.exec", "read"),
            external,
            "{argv:?}"
        );
        assert!(
            !has_op_on(&plan, "filesystem.read", "/w/data.txt"),
            "{argv:?}"
        );
    }
}

#[test]
fn wrappers_expose_the_commands_they_run() {
    for argv in [
        &["su", "-c", "rm -rf /x", "root"][..],
        &["su", "root", "-c", "rm -rf /x"][..],
        &["su", "-", "root", "-c", "rm -rf /x"][..],
        &["su", "--session-command=rm -rf /x"][..],
        &["runuser", "-u", "www", "--", "rm", "-rf", "/x"][..],
        &["runuser", "www", "-c", "rm -rf /x"][..],
        &["runuser", "www", "sudo", "-u", "root", "rm", "-rf", "/x"][..],
        &["sshpass", "-p", "x", "ssh", "host", "rm", "-rf", "/x"][..],
        &["watch", "-n1", "rm", "-rf", "/x"][..],
        &["watch", "-x", "rm", "-rf", "/x"][..],
        &["watch", "-xn1", "rm", "-rf", "/x"][..],
        &["watch", "rm -rf /x; ls"][..],
        &["script", "-c", "rm -rf /x", "/dev/null"][..],
        &["script", "-qec", "rm -rf /x", "/dev/null"][..],
        &["flock", "/tmp/lock", "rm", "-rf", "/x"][..],
        &["flock", "-n", "/tmp/lock", "-c", "rm -rf /x"][..],
        &["systemd-run", "--scope", "rm", "-rf", "/x"][..],
        &[
            "systemd-run",
            "--unit=probe",
            "-p",
            "MemoryMax=1G",
            "rm",
            "-rf",
            "/x",
        ][..],
        &["nsenter", "-t", "1", "-n", "--", "rm", "-rf", "/x"][..],
        &["unshare", "-m", "rm", "-rf", "/x"][..],
        &["unshare", "--mount-proc", "rm", "-rf", "/x"][..],
        &["setsid", "--fork", "rm", "-rf", "/x"][..],
        &["ltrace", "rm", "-rf", "/x"][..],
        &["ltrace", "-f", "--", "rm", "-rf", "/x"][..],
        &["chrt", "--fifo", "1", "rm", "-rf", "/x"][..],
        &["ionice", "--class", "3", "rm", "-rf", "/x"][..],
        &["taskset", "--cpu-list", "0", "rm", "-rf", "/x"][..],
        &["strace", "-q", "rm", "-rf", "/x"][..],
        &["prlimit", "--nofile=1024:2048", "--", "rm", "-rf", "/x"][..],
        &["dbus-run-session", "--", "rm", "-rf", "/x"][..],
        &["eatmydata", "rm", "-rf", "/x"][..],
        &["pkexec", "rm", "-rf", "/x"][..],
        &["firejail", "rm", "-rf", "/x"][..],
        &["proot", "rm", "-rf", "/x"][..],
        &["sg", "users", "-c", "rm -rf /x"][..],
        &["sg", "-", "users", "rm -rf /x"][..],
        &["screen", "-dm", "rm", "-rf", "/x"][..],
        &["screen", "-dmS", "probe", "rm", "-rf", "/x"][..],
        &[
            "parallel",
            "--halt",
            "soon,fail=1",
            "rm -rf {}",
            ":::",
            "/x",
        ][..],
        &[
            "parallel",
            "-j4",
            "-k",
            "--will-cite",
            "rm",
            "-rf",
            ":::",
            "/x",
        ][..],
        &["parallel", "rm -rf {//}", ":::", "/x/y.tar"][..],
        &["parallel", "rm -rf /{/.}", ":::", "dir/x.tar"][..],
        &["parallel", ":::", "rm -rf /x"][..],
        &[
            "env", "-u", "X", "exec", "nice", "-n", "5", "rm", "-rf", "/x",
        ][..],
    ] {
        let plan = analyze(argv);
        let process_coverage = if argv.contains(&"sudo") {
            assert!(matches!(plan.boundaries.as_slice(), [boundary]
                if boundary.reason == BoundaryReason::UNREAD_CONFIG));
            CoverageLevel::Partial
        } else {
            CoverageLevel::Full
        };
        assert_wrapped_delete(&plan, process_coverage);
    }
    assert_wrapped_delete(
        &analyze_shell("printf '/x\\n' | parallel rm -rf"),
        CoverageLevel::Full,
    );

    // Each input is shell-quoted into the template, so it stays one operand.
    let quoted = analyze(&["parallel", "rm -rf {}", ":::", "/x y", "/it's"]);
    let deletes = quoted
        .effects
        .iter()
        .filter(|effect| effect.operation.0 == "filesystem.delete")
        .map(|effect| render(&effect.resource))
        .collect::<Vec<_>>();
    assert_eq!(deletes, ["/x y", "/it's"]);

    let password_file = analyze(&["sshpass", "-f", "/run/pw", "ssh", "host", "true"]);
    assert!(has_op_on(&password_file, "filesystem.read", "/run/pw"));

    for plan in [
        analyze(&["sshpass", "-p", "x", "ssh", "host", "rm", "-rf", "/x"]),
        password_file,
    ] {
        assert!(has_op_on(&plan, "network.connect", "host"));
    }
}

#[test]
fn transparent_wrappers_preserve_argv_and_nested_execution_context() {
    let plan = analyze_shell("FOO=bar setsid --fork ltrace -f rm -rf 'relative path'");
    let rm = plan
        .execution_graph
        .nodes
        .iter()
        .find(|node| {
            matches!(&node.subject, Subject::Exec { argv, .. }
                if argv.first().map(String::as_str) == Some("rm"))
        })
        .unwrap();
    assert!(matches!(&rm.subject, Subject::Exec { argv, cwd, .. }
        if argv == &["rm", "-rf", "relative path"] && cwd.as_deref() == Some("/w")));
    assert!(rm.environment.contains_key("FOO"));
    assert_eq!(rm.realm, ExecutionRealm::Host);
    assert_eq!(rm.assurance, ExecutionAssurance::Exact);
    assert!(!rm.evidence.is_empty());
    assert!(plan.execution_graph.edges.iter().any(|edge| {
        edge.kind == ExecutionEdgeKind::ToolModel
            && !edge.evidence.is_empty()
            && plan.execution_graph.nodes[edge.to.0 as usize] == *rm
    }));
    let delete = plan
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "filesystem.delete")
        .unwrap();
    assert_eq!(render(&delete.resource), "/w/relative path");
    assert_eq!(delete.realm, ExecutionRealm::Host);
    assert_eq!(delete.request_assurance, RequestAssurance::Exact);
    assert!(!delete.provenance.is_empty());
}

#[test]
fn transparent_wrappers_do_not_guess_past_rejected_or_nonexecuting_options() {
    for argv in [
        &["ltrace", "--help", "rm", "-rf", "/x"][..],
        &["ltrace", "--version", "rm", "-rf", "/x"][..],
    ] {
        let plan = analyze(argv);
        assert!(!boundary(&plan, "unrecognized_arguments"), "{argv:?}");
        assert!(!has_op_on(&plan, "filesystem.delete", "/x"), "{argv:?}");
        assert_eq!(plan.execution_graph.nodes.len(), 1, "{argv:?}");
    }

    for argv in [
        &["stdbuf", "-o", "rm", "-rf", "/x"][..],
        &["timeout", "--signal", "5", "rm", "-rf", "/x"][..],
    ] {
        let plan = analyze(argv);
        assert!(!has_op_on(&plan, "filesystem.delete", "/x"), "{argv:?}");
        assert!(
            plan.execution_graph.nodes.iter().all(|node| {
                !matches!(&node.subject, Subject::Exec { argv, .. }
                if argv.first().map(String::as_str) == Some("rm"))
            }),
            "{argv:?}"
        );
    }

    // Sandbox options remap what the command sees, and these screen
    // options act on a running session instead.
    for argv in [
        &["firejail", "--private", "rm", "-rf", "/x"][..],
        &["proot", "-r", "/srv/root", "rm", "-rf", "/x"][..],
        &["screen", "-d", "rm", "-rf", "/x"][..],
        &["screen", "-X", "stuff", "rm -rf /x"][..],
    ] {
        let plan = analyze(argv);
        assert!(boundary(&plan, "unrecognized_arguments"), "{argv:?}");
        assert!(!has_op_on(&plan, "filesystem.delete", "/x"), "{argv:?}");
        assert_eq!(plan.execution_graph.nodes.len(), 1, "{argv:?}");
    }

    let plan = analyze(&["prlimit", "--pid", "1", "rm", "-rf", "/x"]);
    assert!(!has_op_on(&plan, "filesystem.delete", "/x"));
    assert_eq!(plan.execution_graph.nodes.len(), 1);

    for source in [
        "parallel --help rm -rf /x",
        "parallel --version",
        "parallel --citation",
        "parallel --dry-run 'rm -rf {}' ::: /x",
        "parallel --delay 1 --dr 'rm -rf {}' ::: /x",
        "parallel --shell-quote 'rm -rf {}' ::: /x",
        "parallel --shellquote 'rm -rf {}' ::: /x",
        "parallel --shell_quote 'rm -rf {}' ::: /x",
        "parallel --quote 'rm -rf {}' ::: /x",
        "parallel -S host 'rm -rf {}' ::: /x",
        "parallel --pipe rm -rf /x",
        "parallel \"$CMD\" ::: /x",
        "parallel 'rm -rf {%}' ::: /x",
        "parallel 'rm -rf {}' ::: \"$DIR\"",
        "parallel 'rm -rf {}' :::: list",
        "parallel rm -rf",
        "env exec -c rm -rf /x",
    ] {
        let plan = analyze_shell(source);
        assert!(!has_op_on(&plan, "filesystem.delete", "/x"), "{source}");
        assert!(
            plan.execution_graph.nodes.iter().all(|node| {
                !matches!(&node.subject, Subject::Exec { argv, .. }
                if argv.first().map(String::as_str) == Some("rm"))
            }),
            "{source}"
        );
        // Only the options that exit before any job runs leave nothing open.
        assert_eq!(
            plan.boundaries.is_empty(),
            source.contains("--help")
                || source.contains("--version")
                || source.contains("--dr")
                || source.contains("--shell"),
            "{source}"
        );
    }

    let missing_value = analyze(&["timeout", "--signal"]);
    assert!(!has_op_on(&missing_value, "filesystem.delete", "/x"));
    assert_eq!(missing_value.execution_graph.nodes.len(), 1);
}

#[test]
fn timeout_distinguishes_verbosity_from_version() {
    let ambiguous = analyze(&["timeout", "--ver", "1", "cat", "notes"]);
    assert!(has_op_on(&ambiguous, "filesystem.read", "/w/notes"));
    assert!(ambiguous.boundaries.iter().any(|boundary| {
        boundary.reason == BoundaryReason::UNRECOGNIZED_ARGUMENTS
            && boundary
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("--ver"))
    }));
    let verbose = analyze(&["timeout", "--verb", "1", "cat", "notes"]);
    assert!(has_op_on(&verbose, "filesystem.read", "/w/notes"));
    assert!(verbose.boundaries.is_empty());
    let version = analyze(&["timeout", "--vers", "1", "cat", "notes"]);
    assert!(!has_op_on(&version, "filesystem.read", "/w/notes"));
    assert!(version.boundaries.is_empty());
    let setsid_help = analyze(&["setsid", "--hel", "cat", "notes"]);
    assert!(!has_op_on(&setsid_help, "filesystem.read", "/w/notes"));
    assert!(setsid_help.boundaries.is_empty());
    let setsid_fork = analyze(&["setsid", "--fo", "cat", "notes"]);
    assert!(has_op_on(&setsid_fork, "filesystem.read", "/w/notes"));
    assert!(setsid_fork.boundaries.is_empty());
}

#[test]
fn parallel_value_options_keep_the_selected_job() {
    for option in [
        &["--delay", "1"][..],
        &["--delay=1"][..],
        &["--tagstring", "cat ./label.txt"][..],
        &["--tag-string=cat ./label.txt"][..],
        &["--joblog", "./jobs.log"][..],
        &["--timeout", "5", "--retries", "2"][..],
        &["--timeout=5", "--sshdelay=.5", "--termseq", "TERM,100"][..],
        &["-kvj4", "--load", "60%", "--memfree=1G"][..],
        &["--load=+2"][..],
        &["--load", "1.5"][..],
        &["--show-limits", "--nice", "-5", "--max-chars=4k"][..],
    ] {
        let argv = [&["parallel"][..], option, &["cat", "{}", ":::", "./notes"]].concat();
        let plan = analyze(&argv);
        assert!(has_op_on(&plan, "filesystem.read", "/w/notes"), "{argv:?}");
        assert!(
            !has_op_on(&plan, "filesystem.read", "label.txt"),
            "{argv:?}"
        );
        assert!(plan.boundaries.is_empty(), "{argv:?}");
    }
    for (option, expected, reads) in [
        ("--joblog=./jobs.log", true, true),
        ("--jl=+./jobs.log", true, true),
        ("--joblog=-", false, true),
        ("--shell-quote --joblog ./jobs.log", true, false),
        ("--joblog=./jobs.log --shell_quote", true, false),
        ("--joblog=./jobs.log --dry-run", false, false),
        ("--joblog=./jobs.log --shellquote --dr", false, false),
    ] {
        let plan = analyze_shell(&format!("parallel {option} cat {{}} ::: ./notes"));
        assert_eq!(
            has_op_on(&plan, "filesystem.write", "/w/jobs.log"),
            expected,
            "{option}"
        );
        assert_eq!(
            has_op_on(&plan, "filesystem.read", "/w/notes"),
            reads,
            "{option}"
        );
    }

    for option in [
        "--tmpdir ./scratch",
        "--results ./output",
        "--basefile ./base",
        "--load ./limits",
    ] {
        let plan = analyze_shell(&format!("parallel {option} cat {{}} ::: ./notes"));
        assert!(has_op_on(&plan, "filesystem.read", "/w/notes"), "{option}");
        assert!(boundary(&plan, "model_coverage"), "{option}");
        assert!(!boundary(&plan, "unrecognized_arguments"), "{option}");
    }
    for option in [
        "--sshloginfile hosts",
        "-ahosts",
        "--pipe-part",
        "--env HOME",
        "--workdir=./output",
        "--tmuxpane",
        "--shebang",
        "--embed",
    ] {
        let plan = analyze_shell(&format!("parallel {option} cat {{}} ::: ./notes"));
        assert!(boundary(&plan, "model_coverage"), "{option}");
        assert!(!boundary(&plan, "unrecognized_arguments"), "{option}");
    }
    for (source, reads) in [
        ("parallel -ij2 cat ./{} -- notes", true),
        ("parallel -n2 cat -- ./notes ./other", true),
        ("parallel --unknown -n2 cat -- ./notes ./other", true),
        ("parallel -Zi cat ./{} -- notes", true),
        ("parallel --unknown -h cat -- ./notes ./other", false),
        ("parallel --dry-run cat -- ./notes", false),
        ("parallel -- 'cat ./notes'", true),
        ("parallel --dry-run -j2 cat {} ::: ./notes", false),
        ("parallel --sshlogin host --dr cat {} ::: ./notes", false),
        ("parallel --embed cat {} ::: ./notes", false),
    ] {
        let plan = analyze_shell(source);
        assert_eq!(
            has_op_on(&plan, "filesystem.read", "/w/notes"),
            reads,
            "{source}"
        );
    }

    let shuffled = analyze_shell("parallel --shuf cat './{#}-{}.txt' ::: red blue");
    for file in ["1-red.txt", "2-red.txt", "1-blue.txt", "2-blue.txt"] {
        assert!(
            has_op_on(&shuffled, "filesystem.read", &format!("/w/{file}")),
            "{file}"
        );
    }
    let citation = analyze_shell("printf 'will cite\\n' | parallel --bibtex");
    assert!(boundary(&citation, "model_coverage"));
    assert!(!has_op_on(&citation, "process.code_execution", "parallel"));
}

#[test]
fn rejected_wrapper_options_preserve_the_selected_command() {
    for flags in ["-rt", "-tr", "-r -t"] {
        let plan = analyze_shell(&format!("printf '' | xargs {flags} touch ./report.txt"));
        assert!(
            !has_op_on(&plan, "filesystem.write", "/w/report.txt"),
            "{flags}"
        );
        assert!(!boundary(&plan, "unrecognized_arguments"), "{flags}");
    }
    for source in [
        "busybox --bogus /bin/rm -rf /x",
        "busybox rm --bogus -rf /x",
        "nice --adjustmentx rm -rf /x",
        "parallel --bogus 'rm -rf {}' ::: /x",
        "prlimit --bogus --nofile=1024:2048 -- rm -rf /x",
        "sg --bogus -l users -c 'rm -rf /x'",
        "xargs --bogus rm -rf /x <<< ''",
    ] {
        let plan = analyze_shell(source);
        assert!(boundary(&plan, "unrecognized_arguments"), "{source}");
        assert!(has_op_on(&plan, "filesystem.delete", "/x"), "{source}");
    }

    let plan = analyze(&["sg", "users", "-c", "rm -rf /x", "--bogus"]);
    assert!(has_op_on(&plan, "filesystem.delete", "/x"));
    let plan = analyze(&["sg", "users", "rm", "-rf /x"]);
    assert!(!has_op_on(&plan, "filesystem.delete", "/x"));
    assert!(
        plan.execution_graph
            .nodes
            .iter()
            .any(|node| { matches!(&node.subject, Subject::Exec { argv, .. } if argv == &["rm"]) })
    );

    for source in [
        "busybox --list-full rm -rf /x",
        "busybox --help rm -rf /x",
        "prlimit --help rm -rf /x",
        "prlimit -V -- rm -rf /x",
        "xargs --help rm -rf /x",
        "xargs --version rm -rf /x",
        "xargs --hel rm -rf /x",
        "xargs --vers rm -rf /x",
    ] {
        let plan = analyze_shell(source);
        assert!(!has_op_on(&plan, "filesystem.delete", "/x"), "{source}");
        assert!(plan.boundaries.is_empty(), "{source}");
    }

    let plan = analyze_shell("xargs --ver rm -rf /x <<< ''");
    assert!(has_op_on(&plan, "filesystem.delete", "/x"));
    assert!(boundary(&plan, "unrecognized_arguments"));
}

#[test]
fn argument_rejection_retains_ltrace_program_and_trace_file() {
    for options in [
        &["-u", "sample-user", "--unknown"][..],
        &["-fusample-user", "--unknown=value"][..],
        &["--unknown", "-f", "-u", "sample-user"][..],
    ] {
        let argv = [
            &["ltrace"][..],
            options,
            &["-o", "trace.txt", "--", "cat", "sample.txt"],
        ]
        .concat();
        let plan = analyze(&argv);
        assert!(boundary(&plan, "unrecognized_arguments"), "{argv:?}");
        assert!(
            has_op_on(&plan, "filesystem.read", "/w/sample.txt"),
            "{argv:?}"
        );
        assert!(
            has_op_on(&plan, "filesystem.write", "/w/trace.txt"),
            "{argv:?}"
        );
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.0 == "process.exec"
                    && effect.attributes.contains_key("argument_rejection")),
            "{argv:?}"
        );
    }
}

#[test]
fn argument_rejection_preserves_ltrace_config_path_roles() {
    for argv in [
        &["ltrace", "-F", "alpha.conf:beta.conf", "cat", "sample.txt"][..],
        &[
            "ltrace",
            "--config=alpha.conf::beta.conf",
            "cat",
            "sample.txt",
        ][..],
        &[
            "ltrace",
            "-Falpha.conf",
            "--config",
            "beta.conf",
            "cat",
            "sample.txt",
        ][..],
        &[
            "ltrace",
            "--unknown",
            "-F",
            "alpha.conf:beta.conf",
            "cat",
            "sample.txt",
        ][..],
        &[
            "ltrace",
            "--help=invalid",
            "-F",
            "alpha.conf:beta.conf",
            "cat",
            "sample.txt",
        ][..],
    ] {
        let plan = analyze(argv);
        for path in ["/w/alpha.conf", "/w/beta.conf", "/w/sample.txt"] {
            assert!(
                has_op_on(&plan, "filesystem.read", path),
                "{argv:?} missing {path}"
            );
        }
        assert!(
            !has_op_on(&plan, "filesystem.read", "/w/alpha.conf:beta.conf"),
            "{argv:?}"
        );
    }
    for flag in ["--help", "-V", "-Dh"] {
        let plan = analyze(&[
            "ltrace",
            "-F",
            "alpha.conf:beta.conf",
            "-o",
            "trace.txt",
            flag,
        ]);
        assert!(
            !has_op_on(&plan, "filesystem.read", "/w/alpha.conf"),
            "{flag}"
        );
        assert!(
            !has_op_on(&plan, "filesystem.read", "/w/beta.conf"),
            "{flag}"
        );
        assert!(
            has_op_on(&plan, "filesystem.write", "/w/trace.txt"),
            "{flag}"
        );
    }
}

#[test]
fn argument_rejection_retains_sbatch_wrap_and_script() {
    for argv in [
        &["sbatch", "--wrap=cat sample.txt", "./job.sh"][..],
        &["sbatch", "--wrap", "cat sample.txt", "--", "./job.sh"][..],
        &["sbatch", "-v", "--wrap=cat sample.txt", "./job.sh", "arg"][..],
    ] {
        let plan = analyze(argv);
        assert!(
            has_op_on(&plan, "filesystem.read", "/w/sample.txt"),
            "{argv:?}"
        );
        assert!(has_op_on(&plan, "process.exec", "job.sh"), "{argv:?}");
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.0 == "process.exec"
                    && effect.attributes.contains_key("argument_rejection")),
            "{argv:?}"
        );
    }
}

#[test]
fn wrapper_environment_and_cwd_reach_the_inner_command() {
    let systemd = analyze(&[
        "systemd-run",
        "-E",
        "FOO=1",
        "--working-directory=/srv",
        "rm",
        "-rf",
        "data",
    ]);
    assert!(has_op_on(&systemd, "filesystem.delete", "/srv/data"));
    assert!(systemd.execution_graph.nodes.iter().any(|node| {
        node.environment.contains_key("FOO")
            && matches!(&node.subject, Subject::Exec { argv, cwd, .. }
                if argv.first().map(String::as_str) == Some("rm")
                    && cwd.as_deref() == Some("/srv"))
    }));

    let unshare = analyze(&["unshare", "--wd=/srv", "rm", "-rf", "data"]);
    assert!(has_op_on(&unshare, "filesystem.delete", "/srv/data"));

    // pkexec runs in the target user's home unless told to keep the cwd.
    let pkexec = analyze(&["pkexec", "rm", "-rf", "data"]);
    assert!(has_op_on(&pkexec, "filesystem.delete", "/root/data"));
    assert!(!has_op_on(&pkexec, "filesystem.delete", "/w/data"));
    let kept = analyze(&["pkexec", "--keep-cwd", "rm", "-rf", "data"]);
    assert!(has_op_on(&kept, "filesystem.delete", "/w/data"));
    let other_user = analyze(&["pkexec", "--user", "www", "rm", "-rf", "data"]);
    assert!(!has_op_on(&other_user, "filesystem.delete", "/w/data"));
    assert!(!has_op_on(&other_user, "filesystem.delete", "/root/data"));
    let option_shaped_user = analyze(&["pkexec", "-u", "--keep-cwd", "rm", "-rf", "data"]);
    assert!(!has_op_on(
        &option_shaped_user,
        "filesystem.delete",
        "/w/data"
    ));
    let option_shaped_program = analyze(&["pkexec", "--sample", "echo", "hello"]);
    assert!(has_op_on(
        &option_shaped_program,
        "process.exec",
        "--sample"
    ));
    assert!(!has_op_on(&option_shaped_program, "process.exec", "echo"));
}

#[test]
fn script_runs_operands_after_the_file_only_where_the_host_does() {
    let on = |os_dialect, argv: &[&str]| {
        analyze_subject(Subject::Exec {
            argv: argv.iter().map(|value| value.to_string()).collect(),
            cwd: Some("/w".to_string()),
            context: effinterp_proto::HostContext {
                os_dialect,
                ..Default::default()
            },
        })
    };
    let process_full = |plan: &Plan| {
        plan.coverage
            .0
            .get(&Domain::new("process"))
            .is_some_and(|claim| claim.level == CoverageLevel::Full)
    };
    // BSD script launches the words after the file; `-t` takes a value.
    for argv in [
        &["script", "-q", "/dev/null", "rm", "-rf", "/x"][..],
        &["script", "-t", "0", "/dev/null", "rm", "-rf", "/x"][..],
        &["script", "-qt0", "out.log", "rm", "-rf", "/x"][..],
    ] {
        let plan = on(OsDialect::Macos, argv);
        assert!(has_op_on(&plan, "filesystem.delete", "/x"), "{argv:?}");
        assert!(!boundary(&plan, "unrecognized_arguments"), "{argv:?}");
    }
    // Playback reads the file and runs nothing.
    let playback = on(
        OsDialect::Macos,
        &["script", "-p", "rec", "rm", "-rf", "/x"],
    );
    assert!(has_op_on(&playback, "filesystem.read", "/w/rec"));
    assert!(!has_op_on(&playback, "filesystem.delete", "/x"));
    assert!(!process_full(&playback));
    // util-linux rejects a second operand; an unknown host takes both readings.
    let linux = on(
        OsDialect::Linux,
        &["script", "-q", "/dev/null", "rm", "-rf", "/x"],
    );
    assert!(boundary(&linux, "unrecognized_arguments"));
    assert!(!has_op_on(&linux, "filesystem.delete", "/x"));
    assert!(!process_full(&linux));
    let unknown = analyze(&["script", "-q", "/dev/null", "rm", "-rf", "/x"]);
    assert!(boundary(&unknown, "unrecognized_arguments"));
    assert!(has_op_on(&unknown, "filesystem.delete", "/x"));
    // util-linux runs the words after `--` as a shell command.
    for plan in [
        on(
            OsDialect::Linux,
            &["script", "-q", "/dev/null", "--", "rm", "-rf", "/x"],
        ),
        analyze(&["script", "--", "rm", "-rf", "/x"]),
        // `-I` takes the first `--` as its log file.
        on(
            OsDialect::Linux,
            &["script", "-I", "--", "--", "rm", "-rf", "/x"],
        ),
    ] {
        assert!(has_op_on(&plan, "filesystem.delete", "/x"));
        assert!(!has_op_on(&plan, "filesystem.write", "/w/rm"));
        assert!(!boundary(&plan, "unrecognized_arguments"));
    }
    let both = on(
        OsDialect::Linux,
        &["script", "-c", "true", "/dev/null", "--", "rm", "-rf", "/x"],
    );
    assert!(boundary(&both, "unrecognized_arguments"));
}

#[test]
fn wrappers_report_their_own_files() {
    let script = analyze(&["script", "-c", "rm -rf /x", "out.log"]);
    assert!(has_op_on(&script, "filesystem.write", "/w/out.log"));

    let script = analyze(&["script"]);
    assert!(has_op_on(&script, "filesystem.write", "/w/typescript"));
    assert_eq!(script.execution_graph.nodes.len(), 1);

    let flock = analyze(&["flock", "/tmp/lock", "cmd"]);
    assert!(has_op_on(&flock, "filesystem.write", "/tmp/lock"));

    let fd = analyze(&["flock", "9"]);
    assert!(
        !fd.effects
            .iter()
            .any(|effect| effect.operation.0.starts_with("filesystem."))
    );
}

#[test]
fn shell_source_wrappers_distinguish_recoverable_and_opaque_source() {
    for source in [r#"su -c "$(cat cmd)" root"#, r#"watch "$(cat cmd)""#] {
        let plan = analyze_shell(source);
        assert!(boundary(&plan, "unrecoverable_source"));
        assert!(!has_op_on(&plan, "filesystem.delete", "/x"));
    }

    for argv in [
        &["su", "root"][..],
        &["script"][..],
        &["systemd-run", "--shell"][..],
    ] {
        let plan = analyze(argv);
        assert_eq!(plan.execution_graph.nodes.len(), 1);
        assert!(!boundary(&plan, "unrecoverable_source"));
    }

    let symbolic = analyze_shell("su root -c 'rm -rf $DIR'");
    assert!(has_op_on(&symbolic, "filesystem.delete", "DIR"));
}

#[test]
fn wrapper_unknown_flags_degrade_without_hiding_the_command() {
    let plan = analyze(&["su", "--future", "-c", "rm -rf /x", "root"]);
    assert!(boundary(&plan, "unrecognized_arguments"));
    assert!(has_op_on(&plan, "filesystem.delete", "/x"));
}

#[test]
fn shell_source_wrappers_emit_code_execution() {
    for argv in [
        &["su", "-c", "rm -rf /x", "root"][..],
        &["watch", "rm -rf /x"][..],
    ] {
        assert!(
            analyze(argv)
                .effects
                .iter()
                .any(|effect| effect.operation.0 == "process.code_execution")
        );
    }
}

#[test]
fn wrapper_command_names_have_the_expected_model_owners() {
    let catalog = Catalog::builtin();
    for (name, model) in [
        ("su", "util-linux/su@v0"),
        ("runuser", "util-linux/runuser@v0"),
        ("sshpass", "sshpass/sshpass@v0"),
        ("watch", "procps/watch@v0"),
        ("script", "util-linux/script@v0"),
        ("flock", "util-linux/flock@v0"),
        ("systemd-run", "systemd/systemd-run@v0"),
        ("nsenter", "util-linux/nsenter@v0"),
        ("unshare", "util-linux/unshare@v0"),
        ("setsid", "util-linux/setsid@v0"),
        ("ltrace", "ltrace/ltrace@v0"),
        ("prlimit", "util-linux/prlimit@v0"),
        ("dbus-run-session", "dbus/dbus-run-session@v0"),
        ("eatmydata", "libeatmydata/eatmydata@v0"),
        ("pkexec", "polkit/pkexec@v0"),
        ("firejail", "firejail/firejail@v0"),
        ("proot", "proot/proot@v0"),
        ("sg", "shadow/sg@v0"),
        ("screen", "gnu/screen@v0"),
        ("srun", "slurm/srun@v0"),
        ("sbatch", "slurm/sbatch@v0"),
        ("salloc", "slurm/salloc@v0"),
    ] {
        assert_eq!(catalog.find(name).map(|owner| owner.id()), Some(model));
    }
}
