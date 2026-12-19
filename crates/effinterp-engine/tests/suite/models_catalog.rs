#![allow(clippy::disallowed_methods)]

use std::collections::BTreeSet;

use effinterp_engine::{Engine, default_limits};
use effinterp_model_schema::{DeclarationDocument, PlatformPredicate};
use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, CoverageLevel, Domain, HostContext, Plan, ProvenanceKind,
    ResourceExpr, ResourceIdentity, Subject, display_resource, validate_plan,
};

use super::command_model_assertions::{
    analyze, analyze_owned, attr, command_effects, has_boundary, has_effect, ops,
};

#[test]
fn winget_help_preserves_argument_boundaries() {
    for tail in [&["--help=1"][..], &["--fixture-option", "--help"][..]] {
        let argv = ["winget", "list"]
            .into_iter()
            .chain(tail.iter().copied())
            .collect::<Vec<_>>();
        let plan = analyze(&argv, Some("/work"));
        assert!(
            plan.boundaries.iter().any(|boundary| boundary.reason
                == effinterp_proto::BoundaryReason::UNRECOGNIZED_ARGUMENTS),
            "{argv:?}",
        );
    }
    let help = analyze(&["winget", "list", "--help"], Some("/work"));
    assert!(help.boundaries.is_empty());
}

#[test]
fn pulumi_destroy_preserves_controls_aliases_and_selection() {
    for args in [
        vec![
            "pulumi",
            "-v3",
            "destroy",
            "-sdev",
            "-p4",
            "-mmessage",
            "-cfoo=bar",
            "-r=false",
        ],
        vec![
            "pulumi",
            "destroy",
            "--config",
            "foo=bar",
            "--config-file",
            "custom.yaml",
        ],
    ] {
        let plan = analyze(&args, Some("/work"));
        let write = plan
            .effects
            .iter()
            .find(|e| e.operation.0 == "filesystem.write")
            .expect("config update");
        assert_eq!(
            write.attributes.get("disclosure"),
            Some(&AttrValue::String("contents".into()))
        );
        if args.contains(&"--config-file") {
            assert_eq!(display_resource(&write.resource), "fs:/work/custom.yaml");
        }
        assert!(
            !plan
                .boundaries
                .iter()
                .any(|b| b.reason == effinterp_proto::BoundaryReason::MODEL_COVERAGE)
        );
    }
    let symbolic_config = Engine::new()
        .analyze(&effinterp_proto::Subject::Shell {
            source: "pulumi destroy -c\"$CONFIG\"".into(),
            cwd: Some("/work".into()),
            context: Default::default(),
        })
        .unwrap();
    assert_eq!(
        symbolic_config.coverage.level(&Domain::new("filesystem")),
        Some(CoverageLevel::Partial)
    );
    let help = analyze(&["pulumi", "destroy", "-cfoo=bar", "--help"], Some("/work"));
    assert!(
        help.effects
            .iter()
            .all(|e| e.operation.0 != "filesystem.write")
    );
    let preview = analyze(&["pulumi", "destroy", "--preview-only"], Some("/work"));
    assert!(
        preview
            .effects
            .iter()
            .all(|effect| effect.operation.as_str() != "cloud.resource.delete")
    );
    assert!(
        preview
            .boundaries
            .iter()
            .any(|boundary| boundary.reason == effinterp_proto::BoundaryReason::PROVIDER_IO)
    );
    assert!(
        !preview
            .boundaries
            .iter()
            .any(|boundary| boundary.reason
                == effinterp_proto::BoundaryReason::UNRECOGNIZED_ARGUMENTS)
    );
    for argv in [
        vec!["pulumi", "destroy", "--yes"],
        vec!["pulumi", "down", "-yf"],
        vec!["pulumi", "dn", "--yes", "--skip-preview"],
        vec!["pulumi", "destroy", "--preview-only=false", "--yes"],
        vec!["pulumi", "destroy", "--help", "--help=false", "--yes"],
        vec!["pulumi", "destroy", "--ignore-protect=false"],
        vec!["pulumi", "--version", "--version=false", "destroy"],
        vec!["pulumi", "destroy", "--copilot"],
        vec!["pulumi", "destroy", "--exec-kind=auto.inline"],
        vec!["pulumi", "destroy", "--output=default"],
        vec!["pulumi", "destroy", "--override-env=dev=prod"],
        vec!["pulumi", "-Qv3", "destroy", "-yp4", "-ysdev"],
    ] {
        let plan = analyze(&argv, Some("/work"));
        assert!(
            plan.effects
                .iter()
                .any(|e| e.operation.0 == "cloud.resource.delete"),
            "{argv:?}"
        );
        for effect in plan
            .effects
            .iter()
            .filter(|e| e.operation.0 == "cloud.resource.delete")
        {
            for (key, value) in [
                ("active", true),
                ("preview", false),
                ("help", false),
                ("dry_run", false),
                ("whole_stack", true),
                ("targeted", false),
            ] {
                assert_eq!(
                    effect.attributes.get(key),
                    Some(&AttrValue::Bool(value)),
                    "{argv:?}: {key}"
                );
            }
            assert_eq!(
                effect.attributes.get("provider"),
                Some(&AttrValue::String("pulumi".into()))
            );
        }
        assert!(
            plan.effects
                .iter()
                .all(|e| e.modality == effinterp_proto::Modality::May)
        );
    }
    for argv in [
        vec![
            "pulumi",
            "destroy",
            "--exclude-protected=false",
            "--ignore-protect",
        ],
        vec!["pulumi", "destroy", "--preview-only"],
        vec!["pulumi", "destroy", "--preview-only=true"],
        vec!["pulumi", "destroy", "--help=false", "--help"],
        vec!["pulumi", "destroy", "--help=false", "-h"],
        vec!["pulumi", "destroy", "--stack"],
        vec!["pulumi", "destroy", "--parallel", "nope"],
        vec!["pulumi", "--version", "destroy"],
        vec!["pulumi", "destroy", "--exec-kind"],
        vec!["pulumi", "destroy", "--output=invalid"],
        vec!["pulumi", "destroy", "--output=default", "--output=invalid"],
        vec!["pulumi", "destroy", "--json", "--output=default"],
        vec![
            "pulumi",
            "destroy",
            "--override-env=dev=prod",
            "--override-env=qa",
        ],
        vec!["pulumi", "destroy", "-pgarbage"],
        vec!["pulumi", "destroy", "extra"],
        vec![
            "pulumi",
            "destroy",
            "--exclude-protected",
            "--ignore-protect",
        ],
        vec![
            "pulumi",
            "destroy",
            "--exclude-protected=false",
            "--ignore-protect",
        ],
        vec![
            "pulumi",
            "destroy",
            "--exclude-protected",
            "--target",
            "urn:x",
        ],
    ] {
        let plan = analyze(&argv, Some("/work"));
        assert!(
            !plan
                .effects
                .iter()
                .any(|e| e.operation.0 == "cloud.resource.delete"),
            "{argv:?}"
        );
        assert!(!plan.boundaries.is_empty(), "{argv:?}");
    }
    let plan = analyze(
        &[
            "pulumi",
            "destroy",
            "-sdev",
            "--target",
            "urn:first",
            "--target",
            "urn:second",
        ],
        Some("/work"),
    );
    let deletes: Vec<_> = plan
        .effects
        .iter()
        .filter(|e| e.operation.0 == "cloud.resource.delete")
        .collect();
    assert_eq!(deletes.len(), 2);
    assert!(
        plan.boundaries
            .iter()
            .any(|boundary| boundary.reason == effinterp_proto::BoundaryReason::LIVE_INVENTORY)
    );
    assert!(
        !plan
            .boundaries
            .iter()
            .any(|boundary| boundary.reason == effinterp_proto::BoundaryReason::PARTIAL_ANALYSIS)
    );
    for (effect, target) in deletes.into_iter().zip(["urn:first", "urn:second"]) {
        assert_eq!(
            effect.attributes.get("whole_stack"),
            Some(&AttrValue::Bool(false))
        );
        assert_eq!(
            effect.attributes.get("targeted"),
            Some(&AttrValue::Bool(true))
        );
        assert_eq!(
            effect.attributes.get("stack"),
            Some(&AttrValue::String("dev".into()))
        );
        assert_eq!(
            effect.attributes.get("target"),
            Some(&AttrValue::String(target.into()))
        );
        assert!(
            matches!(&effect.resource, ResourceExpr::Unresolved { family } if family.0 == "cloud")
        );
    }
}

#[test]
fn registry_ownership_changes_access_without_artifact_deletion() {
    for argv in [
        vec!["cargo", "owner", "--add", "alice", "crate-name"],
        vec![
            "cargo",
            "owner",
            "-rmallory",
            "crate-name",
            "--registry",
            "crates-io",
        ],
        vec![
            "cargo",
            "owner",
            "--add",
            "alice",
            "--remove",
            "bob",
            "crate-name",
        ],
        vec!["gem", "owner", "rack", "--add", "alice"],
        vec!["gem", "owner", "rack", "-rmallory", "--key", "release"],
        vec!["gem", "owner", "rack", "-a", "alice", "-r", "bob"],
    ] {
        let plan = analyze(&argv, Some("/work"));
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.as_str() == "artifact.owner_change"),
            "{argv:?}"
        );
        assert!(
            !plan.effects.iter().any(|effect| matches!(
                effect.operation.as_str(),
                "artifact.delete" | "artifact.remove_request"
            )),
            "{argv:?}"
        );
    }
}

fn command_boundaries(plan: &Plan) -> Vec<Boundary> {
    plan.boundaries
        .iter()
        .cloned()
        .map(|mut boundary| {
            boundary.provenance.clear();
            boundary
        })
        .collect()
}

fn command_model_provenance(plan: &Plan) -> BTreeSet<String> {
    plan.provenance
        .iter()
        .filter_map(|node| match &node.kind {
            ProvenanceKind::ModelApplication { model } if !model.starts_with("python/python@") => {
                Some(model.clone())
            }
            _ => None,
        })
        .collect()
}

fn has_network_host(plan: &Plan, operation: &str, expected_host: &str) -> bool {
    plan.effects.iter().any(|effect| {
        effect.operation.0 == operation
            && matches!(
                &effect.resource,
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::NetworkEndpoint { host, .. }
                } if host == expected_host
            )
    })
}

#[test]
fn python_modules_match_standalone_command_models() {
    for (module, tail) in [
        ("pip", &["install", "requests"][..]),
        ("pytest", &["tests/test_api.py"][..]),
        ("venv", &[".venv"][..]),
        ("build", &[][..]),
        ("playwright", &["install"][..]),
        ("http.server", &["8000"][..]),
    ] {
        let standalone = std::iter::once(module)
            .chain(tail.iter().copied())
            .map(str::to_string)
            .collect::<Vec<_>>();
        let standalone = analyze_owned(&standalone, Some("/work"));
        let attached = format!("-m{module}");
        let launches = [
            std::iter::once("python3.12")
                .chain(["-S", "-m", module])
                .chain(tail.iter().copied())
                .map(str::to_string)
                .collect::<Vec<_>>(),
            std::iter::once("python3.12")
                .chain(["-S", attached.as_str()])
                .chain(tail.iter().copied())
                .map(str::to_string)
                .collect::<Vec<_>>(),
            std::iter::once("python3.12")
                .chain(["-I", "-S", "-X", "dev", "-m", module])
                .chain(tail.iter().copied())
                .map(str::to_string)
                .collect::<Vec<_>>(),
            std::iter::once("python3.12")
                .chain(["-S", "-B", attached.as_str()])
                .chain(tail.iter().copied())
                .map(str::to_string)
                .collect::<Vec<_>>(),
        ];

        for launch in launches {
            let delegated = analyze_owned(&launch, Some("/work"));
            assert_eq!(
                command_effects(&delegated),
                command_effects(&standalone),
                "effects for {launch:?}"
            );
            assert_eq!(
                command_boundaries(&delegated),
                command_boundaries(&standalone),
                "boundaries for {launch:?}"
            );
            assert_eq!(
                delegated.coverage, standalone.coverage,
                "coverage for {launch:?}"
            );
            assert_eq!(
                command_model_provenance(&delegated),
                command_model_provenance(&standalone),
                "model provenance for {launch:?}"
            );
            assert_eq!(
                delegated
                    .effects
                    .iter()
                    .filter(|effect| effect.operation.0 == "process.exec")
                    .count(),
                1,
                "process count for {launch:?}"
            );
            assert_eq!(
                delegated
                    .effects
                    .iter()
                    .filter(|effect| effect.operation.0 == "process.code_execution")
                    .count(),
                1,
                "code sink count for {launch:?}"
            );
            assert_eq!(
                delegated.execution_graph.nodes.len(),
                1,
                "execution nodes for {launch:?}"
            );
        }
    }
}

#[test]
fn python_module_delegation_obeys_execution_limits() {
    for (limit, value) in [("max_execution_depth", 1), ("max_execution_nodes", 0)] {
        let mut limits = default_limits();
        limits.insert(limit.to_string(), value);
        let plan = Engine::with_limits(limits)
            .unwrap()
            .analyze(&Subject::Exec {
                argv: ["python3.12", "-S", "-m", "pip", "install", "requests"]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
                cwd: Some("/work".to_string()),
                context: Default::default(),
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        assert!(plan.boundaries.iter().any(|boundary| {
            boundary.reason.as_str() == "execution_limit"
                && boundary.limit.as_deref() == Some(limit)
        }));
        assert!(
            plan.effects
                .iter()
                .all(|effect| effect.operation.0 != "network.download")
        );
        assert_eq!(
            attr(&plan, "process.code_execution", "source"),
            Some(AttrValue::String("file".to_string()))
        );
        assert_eq!(plan.execution_graph.nodes.len(), 1);
    }
}

#[test]
fn empty_cwd_is_the_canonical_repository_root() {
    let plan = analyze(&["true"], Some(""));
    assert!(matches!(
        &plan.execution_graph.nodes[0].cwd,
        Some(ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path }
        }) if path == "."
    ));
}

#[test]
fn migrated_commands_have_one_declaration_owner() {
    let catalog = effinterp_engine::Catalog::builtin();
    for (command, id) in [
        ("rm", "coreutils/rm@v1"),
        ("mv", "coreutils/mv@v1"),
        ("cat", "coreutils/cat@v1"),
        ("mkdir", "coreutils/mkdir@v1"),
        ("cp", "coreutils/cp@v1"),
        ("touch", "coreutils/touch@v1"),
        ("ln", "coreutils/ln@v1"),
        ("rmdir", "coreutils/rmdir@v1"),
        ("chmod", "coreutils/chmod@v1"),
        ("chown", "coreutils/chmod-chown@v1"),
        ("chgrp", "coreutils/chmod-chown@v1"),
        ("truncate", "coreutils/truncate@v1"),
        ("kubectl", "kubernetes/kubectl@v1"),
        ("brew", "p18b/package-build-vcs/brew@v1"),
        ("bunx", "p18b/package-build-vcs/bunx@v1"),
    ] {
        let model = catalog.find(command).unwrap();
        assert_eq!(model.id(), id, "wrong owner for {command}");
        assert!(
            model.declaration_digest().is_some(),
            "{command} is handwritten"
        );
    }
}

#[test]
fn compose_binaries_are_owned_by_the_docker_model() {
    let catalog = effinterp_engine::Catalog::builtin();
    for command in ["docker-compose", "podman-compose"] {
        let model = catalog.find(command).unwrap();
        assert_eq!(model.id(), "docker/cli@v6", "wrong owner for {command}");
        assert!(
            model.declaration_digest().is_none(),
            "{command} is declarative"
        );
    }
}

#[test]
fn bundled_declarative_models_span_tool_families() {
    let catalog = effinterp_engine::Catalog::builtin();
    for command in [
        "composer",
        "brew",
        "bunx",
        "jq",
        "install",
        "fish",
        "aria2c",
        "7z",
        "launchctl",
        "helm",
        "dolt",
        "pulumi",
        "kcat",
    ] {
        let model = catalog.find(command).unwrap();
        assert!(model.id().starts_with("p18b/"), "wrong owner for {command}");
        assert!(
            model.declaration_digest().is_some(),
            "{command} is handwritten"
        );
    }
}

#[test]
fn declarative_interpreters_emit_code_execution_sinks() {
    for (command, inline_flag, script) in [
        ("clojure", "-e", "/work/program.src"),
        ("csh", "-c", "/work/program.src"),
        ("fish", "-c", "/work/program.src"),
        ("groovy", "-e", "/work/program.src"),
        ("julia", "-e", "/work/program.src"),
        ("ksh", "-c", "/work/program.src"),
        ("lua", "-e", "/work/program.src"),
        ("luajit", "-e", "/work/program.src"),
        ("Rscript", "-e", "/work/program.src"),
        ("scala", "-e", "/work/program.scala"),
        ("swift", "-e", "/work/program.swift"),
        ("tcsh", "-c", "/work/program.src"),
    ] {
        assert_eq!(
            attr(
                &analyze(&[command], Some("/work")),
                "process.code_execution",
                "source"
            ),
            Some(AttrValue::String("stdin".to_string())),
            "{command} stdin"
        );

        let inline = analyze(&[command, inline_flag, "1"], Some("/work"));
        assert_eq!(
            attr(&inline, "process.code_execution", "source"),
            Some(AttrValue::String("argument".to_string())),
            "{command} inline"
        );
        assert!(
            inline
                .effects
                .iter()
                .all(|effect| effect.operation.0 != "filesystem.read"),
            "{command} inline"
        );

        let file = analyze(&[command, script], Some("/work"));
        assert_eq!(
            attr(&file, "process.code_execution", "source"),
            Some(AttrValue::String("file".to_string())),
            "{command} file"
        );
        assert!(
            has_effect(&file, "filesystem.read", script),
            "{command} file"
        );
    }

    for command in ["csh", "fish", "ksh", "lua", "luajit", "Rscript", "tcsh"] {
        let plan = analyze(&[command, "-"], Some("/work"));
        assert_eq!(
            attr(&plan, "process.code_execution", "source"),
            Some(AttrValue::String("stdin".to_string())),
            "{command} explicit stdin"
        );
        assert!(
            plan.effects
                .iter()
                .all(|effect| effect.operation.0 != "filesystem.read"),
            "{command} explicit stdin"
        );
    }

    for command in ["lua", "luajit"] {
        let plan = analyze(
            &[command, "-e", "print(1)", "/work/program.src"],
            Some("/work"),
        );
        let sources = plan
            .effects
            .iter()
            .filter(|effect| effect.operation.0 == "process.code_execution")
            .filter_map(|effect| match effect.attributes.get("source") {
                Some(AttrValue::String(source)) => Some(source.as_str()),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(sources, BTreeSet::from(["argument", "file"]), "{command}");
        assert!(
            has_effect(&plan, "filesystem.read", "/work/program.src"),
            "{command}"
        );
    }
}

#[test]
fn interpreter_launcher_guards_do_not_read_subcommands_as_files() {
    for argv in [
        &["swift", "build"][..],
        &["scala", "run"][..],
        &["clojure", "-M"][..],
        &["clojure", "-X"][..],
        &["clojure", "-T"][..],
        &["clojure", "-A"][..],
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(
            plan.effects
                .iter()
                .all(|effect| effect.operation.0 != "filesystem.read"),
            "{argv:?}"
        );
        assert!(has_boundary(&plan, "unmodeled_subcommand"), "{argv:?}");
    }

    for flag in ["-e", "-E", "--eval"] {
        let plan = analyze(&["julia", flag, "1"], Some("/work"));
        assert_eq!(
            attr(&plan, "process.code_execution", "source"),
            Some(AttrValue::String("argument".to_string())),
            "{flag}"
        );
    }
    let project = analyze(
        &["julia", "--project", "/work/env", "/work/program.src"],
        Some("/work"),
    );
    assert_eq!(
        attr(&project, "process.code_execution", "source"),
        Some(AttrValue::String("file".to_string()))
    );
}

#[test]
fn jq_and_system_utility_models_have_declaration_owners() {
    let catalog = effinterp_engine::Catalog::builtin();
    for command in [
        "jq",
        "ps",
        "readlink",
        "install",
        "sysctl",
        "start-stop-daemon",
        "hub",
        "col",
        "cygpath",
        "psrinfo",
        "sw_vers",
        "pmcycles",
        "print",
    ] {
        let model = catalog.find(command).unwrap();
        assert!(model.id().starts_with("p18b/"), "wrong owner for {command}");
        assert!(
            model.declaration_digest().is_some(),
            "{command} is handwritten"
        );
    }
}

#[test]
fn devtool_and_agent_commands_have_declaration_owners() {
    let catalog = effinterp_engine::Catalog::builtin();
    for (commands, owner) in [
        (
            &[
                "id", "whoami", "nproc", "seq", "hostname", "uptime", "free", "arch", "ss",
                "netstat", "lsof",
            ][..],
            "p18b/devtools/inert/",
        ),
        (
            &[
                "diff",
                "cmp",
                "file",
                "strings",
                "od",
                "nl",
                "realpath",
                "df",
                "du",
                "lsb_release",
                "getent",
                "uniq",
                "xxd",
            ][..],
            "p18b/devtools/read-operands/",
        ),
        (
            &[
                "sha256sum",
                "sha1sum",
                "sha512sum",
                "md5sum",
                "b2sum",
                "cksum",
                "shasum",
            ][..],
            "p18b/devtools/checksums@v1",
        ),
        (&["rg"][..], "p18b/devtools/rg@v1"),
        (&["mktemp"][..], "p18b/devtools/mktemp@v1"),
        (
            &[
                "time", "taskset", "chrt", "ionice", "setpriv", "fakeroot", "unbuffer",
            ][..],
            "p18b/devtools/prefix-wrappers/",
        ),
        (&["rustc", "rustfmt"][..], "p18b/devtools/rust-tools/"),
        (
            &["tsc", "eslint", "prettier", "vite", "vitest", "cross-env"][..],
            "p18b/devtools/js-toolchain/",
        ),
        (&["pytest"][..], "p18b/devtools/pytest@v2"),
        (&["gofmt"][..], "p18b/devtools/gofmt@v2"),
        (&["open"][..], "p18b/devtools/open@v2"),
        (&["comm"][..], "p18b/devtools/comm@v2"),
        (&["s6-setuidgid"][..], "p18b/devtools/s6-setuidgid@v2"),
        (&["which", "whereis"][..], "p18b/devtools/which@v1"),
        (&["gh"][..], "p18b/devtools/gh@v2"),
        (&["glab"][..], "p18b/devtools/glab@v1"),
        (
            &[
                "claude",
                "codex",
                "amp",
                "droid",
                "cursor-agent",
                "pi",
                "hermes",
            ][..],
            "p18b/agents/",
        ),
    ] {
        for command in commands {
            let model = catalog.find(command).unwrap();
            assert!(model.id().starts_with(owner), "wrong owner for {command}");
            assert!(
                model.declaration_digest().is_some() == (*command != "gh"),
                "{command} declaration provenance does not match its owner"
            );
        }
    }
}

#[test]
fn reviewed_inert_commands_are_boundary_free_without_invented_coverage() {
    for command in [
        "id", "whoami", "nproc", "seq", "hostname", "uptime", "free", "arch", "ss", "netstat",
        "lsof",
    ] {
        let plan = analyze(&[command], Some("/work"));
        assert!(command_effects(&plan).is_empty(), "{command}");
        assert!(plan.boundaries.is_empty(), "{command}");
        let effect_domains = plan
            .effects
            .iter()
            .map(|effect| Domain::new(effect.operation.domain()))
            .collect::<BTreeSet<_>>();
        assert_eq!(
            plan.coverage.0.keys().cloned().collect::<BTreeSet<_>>(),
            effect_domains,
            "{command}"
        );
        assert!(
            plan.coverage
                .0
                .values()
                .all(|claim| claim.level == CoverageLevel::Full),
            "{command}"
        );
    }

    let unsupported = analyze(&["hostname", "replacement"], Some("/work"));
    assert!(has_boundary(&unsupported, "unrecognized_arguments"));
}

#[test]
fn hosted_cli_verb_groups_use_the_reviewed_effect_and_host() {
    for (cli, read, mutate, local, host, token) in [
        (
            "gh",
            &["gh", "pr", "list"][..],
            &["gh", "issue", "create"][..],
            &["gh", "repo", "clone", "owner/name", "checkout"][..],
            "github.com",
            "GH_TOKEN",
        ),
        (
            "glab",
            &["glab", "mr", "list"][..],
            &["glab", "issue", "create"][..],
            &["glab", "repo", "clone", "group/name", "checkout"][..],
            "gitlab.com",
            "GITLAB_TOKEN",
        ),
    ] {
        let analyze = |argv: &[&str]| {
            let plan = Engine::new()
                .analyze(&Subject::Exec {
                    argv: argv.iter().map(|argument| argument.to_string()).collect(),
                    cwd: Some("/work".into()),
                    context: HostContext {
                        env: std::collections::BTreeMap::from([
                            ("CONTEXT_PRESENT".into(), "1".into()),
                            ("HOME".into(), "/home/test".into()),
                        ]),
                        ..HostContext::default()
                    },
                })
                .unwrap();
            validate_plan(&plan).unwrap();
            plan
        };
        let read = analyze(read);
        assert!(has_network_host(&read, "network.request", host), "{cli}");
        assert!(read.boundaries.is_empty(), "{cli}");
        assert!(has_effect(
            &read,
            "environment.read",
            &format!("env:{token}")
        ));
        let config_suffix = if cli == "gh" {
            "/.config/gh/hosts.yml"
        } else {
            "/.config/glab-cli/config.yml"
        };
        let config_resource = ResourceExpr::Join {
            parts: vec![
                ResourceExpr::Environment {
                    name: "HOME".into(),
                },
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath {
                        path: config_suffix.into(),
                    },
                },
            ],
        };
        assert!(read.effects.iter().any(|effect| {
            effect.operation.0 == "filesystem.read"
                && effect.resource == config_resource
                && effect.attributes.get("access_purpose")
                    == Some(&AttrValue::String("implicit_authentication".into()))
        }));

        let mutate = analyze(mutate);
        assert!(has_network_host(&mutate, "network.upload", host), "{cli}");
        assert!(mutate.effects.iter().any(|effect| {
            effect.operation.0 == "network.upload"
                && matches!(effect.attributes.get("method"), Some(AttrValue::String(_)))
        }));

        let local = analyze(local);
        assert!(has_network_host(&local, "network.download", host), "{cli}");
        assert!(has_effect(&local, "filesystem.write", "/work/checkout"));

        for arguments in [
            vec!["repo", "delete"],
            vec!["repo", "delete", "owner/repo", "--yes"],
            vec!["issue", "create"],
            vec!["api", "-X", "DELETE", "repos/owner/project"],
            vec![
                "api",
                "--method",
                "DELETE",
                "repos/{owner}/{repo}/hooks/123",
            ],
            vec!["api", "-X", "POST", "endpoint"],
            vec!["api", "-f", "key=value", "endpoint"],
        ] {
            if cli == "glab" && arguments[0] == "api" {
                continue;
            }
            let argv: Vec<_> = std::iter::once(cli).chain(arguments).collect();
            let plan = analyze(&argv);
            let delete_request = argv.get(1..3) == Some(["repo", "delete"].as_slice())
                || (argv[1] == "api" && argv.contains(&"DELETE"));
            if delete_request {
                if argv[1] == "api" {
                    assert!(
                        has_network_host(&plan, "network.delete_request", host),
                        "{argv:?}"
                    );
                } else {
                    assert!(plan.effects.iter().any(|effect| effect.operation.0 == "network.delete_request"
                        && matches!(&effect.resource, ResourceExpr::Unresolved { family } if family.0 == "network")), "{argv:?}");
                }
                let expected_modality =
                    if argv[1] == "api" || argv.iter().any(|arg| *arg == "--yes" || *arg == "-y") {
                        effinterp_proto::Modality::MustOnSuccess
                    } else {
                        effinterp_proto::Modality::May
                    };
                assert!(
                    plan.effects.iter().any(|effect| {
                        effect.operation.0 == "network.delete_request"
                            && effect.modality == expected_modality
                    }),
                    "{argv:?}"
                );
            } else {
                assert!(has_network_host(&plan, "network.upload", host), "{argv:?}");
            }
            for domain in ["cloud", "container", "database", "git", "messaging"] {
                let domain = Domain::new(domain);
                assert_eq!(plan.coverage.level(&domain), None, "{argv:?} {domain:?}");
                assert!(
                    plan.boundaries
                        .iter()
                        .all(|boundary| !boundary.domains.contains(&domain))
                );
            }
        }

        let exact = if cli == "gh" {
            analyze(&[
                "gh",
                "api",
                "--paginate",
                "-X",
                "DELETE",
                "repos/owner/project",
            ])
        } else {
            analyze(&[
                "glab",
                "api",
                "-F",
                "data=[1,true]",
                "-X",
                "DELETE",
                "projects/123",
            ])
        };
        assert!(exact.effects.iter().any(|effect| {
            effect.operation.0 == "network.delete_request"
                && effect.request_assurance == effinterp_proto::RequestAssurance::Exact
        }));
        assert!(
            !exact
                .effects
                .iter()
                .any(|effect| effect.operation.0 == "network.upload")
        );
        assert!(exact.boundaries.is_empty(), "{cli}: {:?}", exact.boundaries);

        let generic = if cli == "gh" {
            analyze(&["gh", "api", "-X", "DELETE", "repos/owner/project/issues/42"])
        } else {
            analyze(&["glab", "api", "-X", "DELETE", "projects/group/project"])
        };
        assert!(generic.effects.iter().any(|effect| {
            effect.operation.0 == "network.delete_request"
                && effect.request_assurance == effinterp_proto::RequestAssurance::Conservative
                && effect.attributes.get("hosted_object_kind")
                    == Some(&AttrValue::String("api_resource".into()))
        }));

        // Controls whose grammar the models still leave unmodeled, rather than
        // ones the tool refuses while validating flags.
        let malformed = if cli == "gh" {
            analyze(&[
                "gh",
                "api",
                "--template",
                "{{break}}",
                "-X",
                "DELETE",
                "repos/owner/project",
            ])
        } else {
            analyze(&["glab", "api", "--form", "a", "-X", "DELETE", "projects/123"])
        };
        assert!(
            !malformed
                .effects
                .iter()
                .any(|effect| effect.operation.0 == "network.delete_request")
        );
        assert!(has_boundary(&malformed, "unrecognized_arguments"));
    }

    let read = analyze(&["gh", "api", "-X", "GET", "repos/o/r"], Some("/work"));
    assert!(
        read.effects
            .iter()
            .any(|effect| effect.operation.0 == "network.request")
    );
    assert!(
        read.effects
            .iter()
            .all(|effect| effect.operation.0 != "network.upload")
    );
    let mutate = analyze(&["gh", "api", "-X", "POST", "repos/o/r"], Some("/work"));
    assert!(
        mutate
            .effects
            .iter()
            .any(|effect| effect.operation.0 == "network.upload")
    );
    assert!(
        mutate
            .effects
            .iter()
            .all(|effect| effect.operation.0 != "network.request")
    );

    for (argv, provider, target) in [
        (
            vec![
                "curl",
                "-X",
                "DELETE",
                "https://api.github.com/repos/owner/project",
            ],
            "github",
            "repos/owner/project",
        ),
        (
            vec![
                "curl",
                "--request",
                "DELETE",
                "https://gitlab.com/api/v4/projects/123",
            ],
            "gitlab",
            "projects/123",
        ),
    ] {
        let plan = analyze(&argv, Some("/work"));
        let requests = plan
            .effects
            .iter()
            .filter(|effect| effect.operation.0 == "network.delete_request")
            .collect::<Vec<_>>();
        assert_eq!(requests.len(), 1, "{argv:?}");
        let request = requests[0];
        assert!(matches!(
            &request.resource,
            ResourceExpr::Concrete {
                identity: ResourceIdentity::NetworkEndpoint { host, .. }
            } if host == if provider == "github" { "api.github.com" } else { "gitlab.com" }
        ));
        assert_eq!(
            request.request_assurance,
            effinterp_proto::RequestAssurance::Exact
        );
        assert_eq!(request.modality, effinterp_proto::Modality::MustOnSuccess);
        for (name, value) in [
            ("method", "DELETE"),
            ("hosted_provider", provider),
            ("hosted_target_kind", "repository"),
            ("hosted_object_kind", "repository"),
            ("hosted_target", target),
        ] {
            assert_eq!(
                request.attributes.get(name),
                Some(&AttrValue::String(value.into())),
                "{argv:?}: {name}"
            );
        }
        assert_eq!(
            request.attributes.get("delete"),
            Some(&AttrValue::Bool(true)),
            "{argv:?}"
        );
    }

    for argv in [
        &[
            "curl",
            "-X",
            "GET",
            "https://api.github.com/repos/owner/project",
        ][..],
        &[
            "curl",
            "-X",
            "POST",
            "-X",
            "DELETE",
            "https://api.github.com/repos/owner/project",
        ],
        &[
            "curl",
            "-X",
            "DELETE",
            "https://api.github.com/repos/owner/project",
            "https://example.test/second",
        ],
        &[
            "curl",
            "-L",
            "-X",
            "DELETE",
            "https://api.github.com/repos/owner/project",
        ],
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(
            plan.effects
                .iter()
                .all(|effect| effect.operation.0 != "network.delete_request"),
            "{argv:?}"
        );
    }
    for argv in [
        &[
            "curl",
            "-X",
            "DELETE",
            "https://api.github.com.evil/repos/owner/project",
        ][..],
        &[
            "curl",
            "-X",
            "DELETE",
            "https://api.github.com/repos/owner/project/hooks/123",
        ],
    ] {
        let plan = analyze(argv, Some("/work"));
        let request = plan
            .effects
            .iter()
            .find(|effect| effect.operation.0 == "network.delete_request")
            .expect("generic DELETE request");
        assert_eq!(
            request.attributes.get("method"),
            Some(&AttrValue::String("DELETE".into())),
            "{argv:?}"
        );
        assert_eq!(request.attributes.len(), 1, "{argv:?}");
        assert_eq!(
            request.request_assurance,
            effinterp_proto::RequestAssurance::Conservative,
            "{argv:?}"
        );
        assert_eq!(request.modality, effinterp_proto::Modality::May, "{argv:?}");
    }
    let source = "curl -X \"$METHOD\" https://api.github.com/repos/owner/project";
    let plan = Engine::new()
        .analyze(&Subject::Shell {
            source: source.into(),
            cwd: Some("/work".into()),
            context: Default::default(),
        })
        .unwrap();
    assert!(
        plan.effects
            .iter()
            .all(|effect| effect.operation.0 != "network.delete_request"),
        "{source}"
    );

    let source = "curl -X DELETE \"$URL\"";
    let plan = Engine::new()
        .analyze(&Subject::Shell {
            source: source.into(),
            cwd: Some("/work".into()),
            context: Default::default(),
        })
        .unwrap();
    let request = plan
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "network.delete_request")
        .expect("symbolic DELETE request");
    assert_eq!(
        request.attributes.get("method"),
        Some(&AttrValue::String("DELETE".into()))
    );
    assert_eq!(request.attributes.len(), 1);
    assert_eq!(
        request.request_assurance,
        effinterp_proto::RequestAssurance::Conservative
    );
    assert_eq!(request.modality, effinterp_proto::Modality::May);
    assert!(matches!(
        &request.resource,
        ResourceExpr::Unresolved { family } if family.0 == "network"
    ));
}

#[test]
fn agent_cli_sessions_stay_partial_while_narrow_and_inert_forms_are_exact() {
    // Only a session started with no operands is `agent_session`: an operand
    // may as well name a subcommand the document does not list.
    for (cli, session, reason) in [
        ("claude", &["claude", "-p", "fix it"][..], "agent_session"),
        (
            "codex",
            &["codex", "exec", "fix it"][..],
            "unmodeled_dynamic",
        ),
        ("amp", &["amp", "-x", "fix it"][..], "agent_session"),
        (
            "droid",
            &["droid", "exec", "fix it"][..],
            "unmodeled_dynamic",
        ),
        (
            "cursor-agent",
            &["cursor-agent", "-p", "fix it"][..],
            "unmodeled_dynamic",
        ),
        ("pi", &["pi", "-p", "fix it"][..], "unmodeled_dynamic"),
        ("hermes", &["hermes", "-q", "fix it"][..], "agent_session"),
    ] {
        let session = analyze(session, Some("/work"));
        for operation in ["filesystem.read", "environment.read", "network.connect"] {
            assert!(
                session
                    .effects
                    .iter()
                    .any(|effect| effect.operation.0 == operation),
                "{cli} {operation}"
            );
        }
        assert_eq!(session.boundaries.len(), 1, "{cli}");
        let boundary = &session.boundaries[0];
        assert_eq!(boundary.reason.as_str(), reason, "{cli}");
        assert_eq!(boundary.class, BoundaryClass::Unmodeled, "{cli}");
        assert_eq!(
            boundary.detail.as_deref(),
            Some("agent session executes model-selected actions"),
            "{cli}"
        );
        assert_eq!(boundary.domains.len(), 9, "{cli}");

        let version = analyze(&[cli, "--version"], Some("/work"));
        assert!(command_effects(&version).is_empty(), "{cli}");
        assert!(version.boundaries.is_empty(), "{cli}");
    }
    // A bare session is one; a word that may be a subcommand, a version
    // spelling and an option only a subcommand reads are not credited as one.
    for (argv, session) in [
        (&["claude"][..], true),
        (&["claude", "update"][..], false),
        (&["claude", "--scope", "user"][..], false),
        (&["hermes", "-V"][..], false),
        (&["copilot"][..], false),
    ] {
        let plan = analyze(argv, Some("/work"));
        assert_eq!(
            plan.boundaries
                .iter()
                .any(|boundary| boundary.reason.as_str() == "agent_session"),
            session,
            "{argv:?}"
        );
        assert!(
            plan.boundaries
                .iter()
                .any(|boundary| boundary.reason.as_str() == "unmodeled_dynamic")
                != session,
            "{argv:?}"
        );
    }
    // An option the document does not know keeps the session the other
    // words start, and is unmodeled beside it.
    let unknown = analyze(&["claude", "--bare"], Some("/work"));
    for reason in ["agent_session", "unmodeled_dynamic"] {
        assert!(
            unknown
                .boundaries
                .iter()
                .any(|boundary| boundary.reason.as_str() == reason),
            "{reason}"
        );
    }
}

#[test]
fn devtools_preserve_child_effects_outputs_and_fresh_names() {
    for args in [
        "secret",
        "-e secret",
        "-f patterns",
        "--files",
        "--follow secret",
        "-L secret",
    ] {
        for (target, expected) in [
            (
                "/home/u/.ssh",
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath {
                        path: "/home/u/.ssh".into(),
                    },
                },
            ),
            (
                "\"$TREE\"",
                ResourceExpr::Environment {
                    name: "TREE".into(),
                },
            ),
        ] {
            let source = format!("rg {args} {target}");
            let plan = Engine::new()
                .analyze(&Subject::Shell {
                    source: source.clone(),
                    cwd: Some("/work".into()),
                    context: HostContext::default(),
                })
                .unwrap();
            let read = plan
                .effects
                .iter()
                .find(|effect| {
                    effect.operation.0 == "filesystem.read" && effect.resource == expected
                })
                .unwrap();
            assert_eq!(
                read.attributes.get("recursive"),
                Some(&AttrValue::Bool(true)),
                "{source}"
            );
            assert_eq!(
                read.attributes.get("content_filter"),
                Some(&AttrValue::Bool(true)),
                "{source}"
            );
            assert_eq!(
                plan.coverage.level(&Domain::new("filesystem")),
                Some(CoverageLevel::Full),
                "{source}"
            );
            assert!(plan.boundaries.is_empty(), "{source}");
            assert_eq!(
                read.attributes.get("follow_links") == Some(&AttrValue::Bool(true)),
                args.starts_with("--follow") || args.starts_with("-L"),
                "{source}"
            );
            if args == "-f patterns" {
                let pattern = plan
                    .effects
                    .iter()
                    .find(|effect| {
                        effect.operation.0 == "filesystem.read"
                            && effect.resource
                                == ResourceExpr::Concrete {
                                    identity: ResourceIdentity::FsPath {
                                        path: "/work/patterns".into(),
                                    },
                                }
                    })
                    .unwrap();
                assert!(!pattern.attributes.contains_key("recursive"), "{source}");
            }
        }
    }
    for argv in [vec!["du"], vec!["rg", "TODO"], vec!["rg", "--files"]] {
        for cwd in [Some("/work"), None] {
            let plan = analyze(&argv, cwd);
            let read = plan
                .effects
                .iter()
                .find(|e| e.operation.0 == "filesystem.read")
                .unwrap();
            let expected = match cwd {
                Some(path) => ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path: path.into() },
                },
                None => ResourceExpr::Parameter { name: "cwd".into() },
            };
            assert_eq!(read.resource, expected, "{argv:?}");
            assert_eq!(
                read.attributes.get("recursive"),
                Some(&AttrValue::Bool(true))
            );
            assert!(plan.boundaries.is_empty(), "{argv:?}");
        }
    }
    for argv in [
        vec!["rustc", "--version", "missing.rs"],
        vec!["rustc", "-vV", "missing.rs"],
        vec!["rustc", "--print", "cfg", "missing.rs"],
        vec!["rustc", "--version", "missing.rs", "-o", "/srv/output"],
    ] {
        let plan = analyze(&argv, Some("/work"));
        assert!(command_effects(&plan).is_empty(), "{argv:?}");
        assert!(plan.boundaries.is_empty(), "{argv:?}");
    }
    for (argv, operation, resource) in [
        (
            vec!["taskset", "-c", "0", "rg", "TODO", "src"],
            "filesystem.read",
            "/work/src",
        ),
        (
            vec!["chrt", "-f", "10", "rg", "TODO", "src"],
            "filesystem.read",
            "/work/src",
        ),
        (
            vec!["ionice", "rm", "-rf", "/srv/x"],
            "filesystem.delete",
            "/srv/x",
        ),
        (
            vec!["unbuffer", "rg", "-n", "TODO", "src"],
            "filesystem.read",
            "/work/src",
        ),
        (
            vec!["/usr/bin/time", "-o", "/srv/timing.log", "true"],
            "filesystem.write",
            "/srv/timing.log",
        ),
        (
            vec!["xxd", "input", "output"],
            "filesystem.write",
            "/work/output",
        ),
        (
            vec!["xxd", "-r", "input", "output"],
            "filesystem.write",
            "/work/output",
        ),
        (
            vec![
                "gh",
                "release",
                "download",
                "--dir",
                "/srv/artifacts",
                "-p",
                "guide.md",
            ],
            "filesystem.write",
            "/srv/artifacts/guide.md",
        ),
        (
            vec!["gh", "run", "download", "-D", "/srv/artifacts"],
            "filesystem.write",
            "/srv/artifacts",
        ),
        (
            vec!["gh", "run", "download", "-D", "artifacts"],
            "filesystem.write",
            "/work/artifacts",
        ),
        (
            vec!["getent", "-s", "files", "passwd", "root"],
            "filesystem.read",
            "/etc/passwd",
        ),
        (
            vec!["getent", "-i", "hosts", "localhost"],
            "filesystem.read",
            "/etc/hosts",
        ),
        (
            vec![
                "glab",
                "release",
                "download",
                "v1",
                "--dir",
                "/srv/artifacts",
            ],
            "filesystem.write",
            "/srv/artifacts",
        ),
        (
            vec!["glab", "release", "download", "v1", "-D", "artifacts"],
            "filesystem.write",
            "/work/artifacts",
        ),
        (
            vec!["glab", "api", "--input", "/srv/body.json", "endpoint"],
            "filesystem.read",
            "/srv/body.json",
        ),
        (
            vec!["glab", "api", "--field", "body=@/srv/body.json", "endpoint"],
            "filesystem.read",
            "/srv/body.json",
        ),
        (
            vec!["mktemp", "-p", "/safe", "job.XXXXXX"],
            "filesystem.create",
            "pat:/safe/job.*",
        ),
        (
            vec!["gh", "gist", "create", "/srv/secret"],
            "filesystem.read",
            "/srv/secret",
        ),
    ] {
        let plan = analyze(&argv, Some("/work"));
        assert!(
            has_effect(&plan, operation, resource),
            "{argv:?}: {:?}",
            ops(&plan)
        );
        assert!(
            plan.boundaries.is_empty(),
            "{argv:?}: {:?}",
            plan.boundaries
        );
    }
    for argv in [
        vec!["glab", "api", "--input", "-", "endpoint"],
        vec!["gh", "gist", "edit", "123", "/srv/secret"],
        vec!["gh", "ssh-key", "add", "/srv/key.pub"],
        vec!["gh", "gpg-key", "add", "/srv/key.pub"],
        vec!["gh", "release", "create", "v1", "/srv/artifact"],
        vec!["glab", "snippet", "create", "/srv/secret"],
        vec!["glab", "release", "create", "v1", "/srv/artifact"],
        vec!["glab", "variable", "create", "TOKEN"],
        vec!["glab", "variable", "set", "TOKEN"],
    ] {
        let plan = analyze(&argv, Some("/work"));
        assert!(
            plan.effects
                .iter()
                .any(|e| e.operation.0 == "network.upload")
        );
        assert!(
            plan.boundaries.iter().any(|b| {
                b.class == BoundaryClass::Unmodeled
                    && b.domains.contains(&Domain::new("filesystem"))
                    && b.domains.contains(&Domain::new("network"))
            }),
            "{argv:?}"
        );
        assert_ne!(
            plan.coverage.level(&Domain::new("filesystem")),
            Some(CoverageLevel::Full)
        );
    }
    for argv in [
        vec!["gh", "secret", "set", "TOKEN"],
        vec!["gh", "variable", "set", "TOKEN"],
    ] {
        let plan = analyze(&argv, Some("/work"));
        assert!(
            plan.effects
                .iter()
                .any(|e| e.operation.0 == "network.upload")
        );
        assert!(
            plan.boundaries.is_empty(),
            "{argv:?}: {:?}",
            plan.boundaries
        );
        assert_eq!(
            plan.coverage.level(&Domain::new("filesystem")),
            Some(CoverageLevel::Full)
        );
    }
    for (args, writes) in [
        (vec![], true),
        (vec!["--emit", "files"], true),
        (vec!["--emit", "stdout"], false),
        (vec!["--check"], false),
        (vec!["--check", "--emit", "files"], false),
        (vec!["--version"], false),
    ] {
        let mut argv = vec!["rustfmt", "src/main.rs"];
        argv.extend(args);
        let plan = analyze(&argv, Some("/work"));
        assert_eq!(
            has_effect(&plan, "filesystem.write", "/work/src/main.rs"),
            writes,
            "{argv:?}"
        );
        assert!(plan.boundaries.is_empty(), "{argv:?}");
    }
    for (args, output) in [
        (vec![], Some("/work/main")),
        (vec!["-o", "/srv/program"], Some("/srv/program")),
        (vec!["-o", "-"], None),
    ] {
        let mut argv = vec!["rustc", "src/main.rs"];
        argv.extend(args);
        let plan = analyze(&argv, Some("/work"));
        assert!(has_effect(&plan, "filesystem.read", "/work/src/main.rs"));
        let writes: Vec<_> = plan
            .effects
            .iter()
            .filter(|effect| effect.operation.0 == "filesystem.write")
            .collect();
        assert_eq!(writes.len(), usize::from(output.is_some()), "{argv:?}");
        if let Some(output) = output {
            assert!(has_effect(&plan, "filesystem.write", output), "{argv:?}");
        }
        assert!(plan.boundaries.is_empty(), "{argv:?}");
    }
    for source in [
        "rustc --emit=metadata=/srv/out.rmeta src/main.rs",
        "rustc --emit=metadata=/srv/out.rmeta -o /srv/other src/main.rs",
        r#"rustc --emit="metadata=$OUT" src/main.rs"#,
        r#"rustc --emit="metadata=$OUT" -o /srv/other src/main.rs"#,
        "rustc --emit=link,metadata=/srv/out.rmeta src/main.rs",
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/work".into()),
                context: Default::default(),
            })
            .unwrap();
        assert!(
            has_effect(&plan, "filesystem.read", "/work/src/main.rs"),
            "{source}"
        );
        assert!(
            !has_effect(&plan, "filesystem.write", "/work/main"),
            "{source}"
        );
        assert!(
            !has_effect(&plan, "filesystem.write", "/srv/other"),
            "{source}"
        );
        assert!(
            plan.boundaries
                .iter()
                .any(|b| b.class == BoundaryClass::Unmodeled
                    && b.domains.contains(&Domain::new("filesystem"))),
            "{source}"
        );
        assert_ne!(
            plan.coverage.level(&Domain::new("filesystem")),
            Some(CoverageLevel::Full),
            "{source}"
        );
    }
    for source in [
        r#"rustfmt --emit "$MODE" src/main.rs"#,
        r#"rustfmt --check --emit "$MODE" src/main.rs"#,
        "rustfmt --emit unreviewed src/main.rs",
        r#"rustfmt --check --config-path /srv/rustfmt.toml src/main.rs"#,
        r#"rustfmt --check --config-path "$CONFIG" src/main.rs"#,
        "glab mr create -F /srv/body",
        "glab release download v1 -d /srv/artifacts",
        "glab ci download --dir /srv/artifacts",
        "glab pipeline download --dir /srv/artifacts",
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/work".into()),
                context: Default::default(),
            })
            .unwrap();
        assert!(!plan.boundaries.is_empty(), "{source}");
        assert_ne!(
            plan.coverage.level(&Domain::new("filesystem")),
            Some(CoverageLevel::Full),
            "{source}"
        );
    }
    for (argv, input) in [
        (
            &["gh", "workflow", "run", "build", "-F", "data=@/srv/secret"][..],
            "/srv/secret",
        ),
        (&["gh", "variable", "set", "-f", "/srv/vars"], "/srv/vars"),
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(has_effect(&plan, "filesystem.read", input), "{argv:?}");
        assert!(has_effect(&plan, "network.upload", "?network"), "{argv:?}");
    }
    let destination = Engine::new()
        .analyze(&Subject::Shell {
            source: r#"glab release download v1 --dir "$OUT""#.into(),
            cwd: Some("/work".into()),
            context: Default::default(),
        })
        .unwrap();
    assert!(
        destination
            .effects
            .iter()
            .any(|e| e.operation.0 == "filesystem.write"
                && e.resource == ResourceExpr::Environment { name: "OUT".into() })
    );
    assert!(destination.boundaries.is_empty());
    let file = analyze(&["file", "-f", "paths.txt"], Some("/work"));
    assert!(has_effect(&file, "filesystem.read", "/work/paths.txt"));
    assert!(
        file.boundaries
            .iter()
            .any(|b| b.reason.as_str() == "input_determined_arguments"
                && b.class == BoundaryClass::Unresolved)
    );
    for argv in [
        vec!["seq", "10"],
        vec!["seq", "1", "10"],
        vec!["seq", "1", "2", "10"],
    ] {
        let plan = analyze(&argv, Some("/work"));
        assert!(command_effects(&plan).is_empty());
        assert!(plan.boundaries.is_empty());
    }
}

#[test]
fn agent_scopes_target_mcp_storage_and_prompt_words_stay_sessions() {
    for (args, target) in [
        (vec!["--scope", "project"], "/work/.mcp.json"),
        (vec!["--scope", "user"], "$HOME/.claude.json"),
        (vec!["--scope", "local"], "$HOME/.claude.json"),
        (vec![], "$HOME/.claude.json"),
    ] {
        let argv = [
            vec!["claude", "mcp", "add"],
            args,
            vec!["server", "command"],
        ]
        .concat();
        let plan = analyze(&argv, Some("/work"));
        let writes = command_effects(&plan);
        assert_eq!(writes.len(), 1, "{argv:?}");
        assert_eq!(writes[0].operation.0, "filesystem.write");
        let resource = serde_json::to_string(&writes[0].resource).unwrap();
        if target.starts_with("$HOME") {
            assert!(
                resource.contains("HOME") && resource.contains(".claude.json"),
                "{resource}"
            );
        } else {
            assert!(has_effect(&plan, "filesystem.write", target));
        }
        assert!(plan.boundaries.is_empty());
    }
    for word in ["status", "doctor", "hello"] {
        let plan = analyze(&["pi", word], Some("/work"));
        assert_eq!(plan.boundaries.len(), 1);
        assert!(has_boundary(&plan, "unmodeled_dynamic"));
        assert!(plan.effects.iter().any(|e| {
            e.operation.0 == "filesystem.read"
                && serde_json::to_string(&e.resource)
                    .unwrap()
                    .contains(".pi/agent/settings.json")
        }));
    }
    let status = analyze(&["codex", "login", "status"], Some("/work"));
    assert!(command_effects(&status).is_empty());
    assert!(status.boundaries.is_empty());
}

#[test]
fn uncertain_cli_selectors_and_explicit_unsets_preserve_coverage() {
    for (source, domain) in [
        ("gh api -X \"$METHOD\" repos/o/r", "network"),
        ("glab api -X \"$METHOD\" projects/1", "network"),
        ("glab api -X HEAD projects/1", "network"),
        (
            "claude config set --scope \"$SCOPE\" theme dark",
            "filesystem",
        ),
        (
            "claude config set --scope unsupported theme dark",
            "filesystem",
        ),
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/work".into()),
                context: Default::default(),
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        assert!(!plan.boundaries.is_empty(), "{source}");
        assert_ne!(
            plan.coverage.0[&Domain::new(domain)].level,
            CoverageLevel::Full,
            "{source}"
        );
    }
    let head = analyze(&["gh", "api", "-X", "HEAD", "repos/o/r"], Some("/work"));
    assert!(
        head.effects
            .iter()
            .any(|effect| effect.operation.as_str() == "network.request")
    );
    assert!(!has_boundary(&head, "unrecognized_arguments"));
    let plan = Engine::new()
        .analyze(&Subject::Shell {
            source: "unset GH_HOST; gh pr list".into(),
            cwd: Some("/work".into()),
            context: HostContext {
                env: std::collections::BTreeMap::from([("GH_HOST".into(), "old.example".into())]),
                ..HostContext::default()
            },
        })
        .unwrap();
    assert!(has_network_host(&plan, "network.request", "github.com"));
    let symbolic = Engine::new()
        .analyze(&Subject::Shell {
            source: "GH_HOST=\"$OTHER\"; gh pr list".into(),
            cwd: Some("/work".into()),
            context: HostContext {
                env: std::collections::BTreeMap::from([("GH_HOST".into(), "old.example".into())]),
                ..HostContext::default()
            },
        })
        .unwrap();
    assert!(!has_network_host(
        &symbolic,
        "network.request",
        "github.com"
    ));
    assert!(!has_network_host(
        &symbolic,
        "network.request",
        "old.example"
    ));
    assert!(
        symbolic
            .effects
            .iter()
            .any(|e| e.operation.0 == "network.request")
    );
    let extension = analyze(&["gh", "customverb", "foo"], Some("/work"));
    assert_eq!(extension.boundaries.len(), 1);
    assert_eq!(
        extension.boundaries[0].reason.as_str(),
        "unmodeled_subcommand"
    );
    assert_eq!(
        extension.boundaries[0]
            .domains
            .iter()
            .map(|d| d.0.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["network", "process"])
    );
}

#[test]
fn jq_install_tar_and_system_utilities_emit_reviewed_facts() {
    for (argv, operation, resource) in [
        (
            &["gtar", "-cf", "/tmp/archive.tar", "src"][..],
            "filesystem.write",
            "/tmp/archive.tar",
        ),
        (
            &["jq", "-r", ".name", "/work/input.json"][..],
            "filesystem.read",
            "/work/input.json",
        ),
        (
            &["install", "/work/tool", "/usr/local/bin/tool"][..],
            "filesystem.write",
            "/usr/local/bin/tool",
        ),
        (
            &["hub", "pull-request", "-m", "release"][..],
            "network.request",
            "?network",
        ),
        (
            &["readlink", "-f", "/work/link"][..],
            "filesystem.metadata",
            "/work/link",
        ),
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(has_effect(&plan, operation, resource), "{argv:?}");
        assert!(!has_boundary(&plan, "unmodeled_command"), "{argv:?}");
    }
}

#[test]
fn declarative_transfer_endpoints_are_structured() {
    for (argv, operation, endpoint) in [
        (
            &["aria2c", "https://downloads.example.net/archive.bin"][..],
            "network.download",
            "net:https://downloads.example.net/archive.bin",
        ),
        (
            &["axel", "https://downloads.example.net/archive.bin"][..],
            "network.download",
            "net:https://downloads.example.net/archive.bin",
        ),
        (
            &["http", "https://api.example.net/v1/items"][..],
            "network.request",
            "net:https://api.example.net/v1/items",
        ),
        (
            &["sftp", "user@files.example.net:/remote/archive.bin"][..],
            "network.connect",
            "net:files.example.net/remote/archive.bin",
        ),
        (
            &[
                "rclone",
                "copyurl",
                "https://downloads.example.net/archive.bin",
                "/work/archive.bin",
            ][..],
            "network.download",
            "net:https://downloads.example.net/archive.bin",
        ),
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(has_effect(&plan, operation, endpoint), "{argv:?}");
    }
}

#[test]
fn url_root_downloads_use_the_host_as_the_default_destination() {
    for argv in [
        &["aria2c", "https://example.com/"][..],
        &["axel", "https://example.com/"][..],
        &["hg", "clone", "https://example.com/"][..],
        &["svn", "checkout", "https://example.com/"][..],
        &["fossil", "clone", "https://example.com/"][..],
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(
            has_effect(&plan, "filesystem.write", "/work/example.com"),
            "{argv:?}"
        );
        assert!(!has_effect(&plan, "filesystem.write", "/"), "{argv:?}");
    }
}

#[test]
fn aria2c_local_metadata_is_read_without_becoming_an_endpoint_or_output() {
    for input in ["file.torrent", "downloads.metaLINK"] {
        let plan = analyze(&["aria2c", input], Some("/work"));
        assert!(has_effect(
            &plan,
            "filesystem.read",
            &format!("/work/{input}")
        ));
        assert!(has_effect(&plan, "network.download", "?network"));
        assert!(has_effect(&plan, "filesystem.write", "?filesystem"));
        assert!(!has_effect(
            &plan,
            "filesystem.write",
            &format!("/work/{input}")
        ));
        assert!(plan.effects.iter().all(|effect| {
            effect.operation.0 != "network.download"
                || !matches!(&effect.resource, ResourceExpr::Concrete { .. })
        }));
    }
}

#[test]
fn declarative_destructive_and_symbolic_targets_are_disclosed() {
    let dropdb = analyze(&["dropdb", "old_app"], Some("/work"));
    assert!(has_effect(&dropdb, "database.schema_drop", "db:"));
    assert!(!has_effect(&dropdb, "database.write", "db:"));
    // An unknown flag may take --help as its value, so the drop still runs.
    let dropdb = analyze(&["dropdb", "--bogus", "--help", "old_app"], Some("/work"));
    assert!(has_effect(&dropdb, "database.schema_drop", "db:"));
    assert!(has_boundary(&dropdb, "unrecognized_arguments"));

    // Whole-database drops and restores that drop objects first carry the
    // attributes a database guard selects on.
    let database = |database: &str| ResourceIdentity::DatabaseSchema {
        server: Some("db.example.com".into()),
        database: Some(database.into()),
        schema: None,
    };
    let attribute = |plan: &Plan, operation: &str, key: &str| {
        plan.effects
            .iter()
            .filter(|effect| effect.operation.0 == operation)
            .map(|effect| (effect.resource.clone(), effect.attributes.get(key).cloned()))
            .collect::<Vec<_>>()
    };
    let text = |value: &str| Some(AttrValue::String(value.into()));
    for argv in [
        &["dropdb", "-h", "db.example.com", "--if-exists", "app"][..],
        &[
            "mysqladmin",
            "-h",
            "db.example.com",
            "-psecret",
            "-f",
            "drop",
            "app",
        ][..],
    ] {
        assert_eq!(
            attribute(
                &analyze(argv, Some("/work")),
                "database.schema_drop",
                "object_kind"
            ),
            [(
                ResourceExpr::Concrete {
                    identity: database("app")
                },
                text("database")
            )],
            "{argv:?}"
        );
    }
    let restore = &[
        "pg_restore",
        "--clean",
        "-h",
        "db.example.com",
        "-d",
        "app",
        "a.dump",
    ];
    assert_eq!(
        attribute(
            &analyze(restore, Some("/work")),
            "database.schema_drop",
            "object_kind"
        ),
        [(
            ResourceExpr::Concrete {
                identity: database("app")
            },
            text("database_objects")
        )]
    );
    // With --create the archive names the dropped database; -d only connects.
    let recreate = analyze(
        &["pg_restore", "-cC", "-d", "postgres", "a.dump"],
        Some("/work"),
    );
    assert!(matches!(
        &attribute(&recreate, "database.schema_drop", "object_kind")[..],
        [(ResourceExpr::Unresolved { .. }, kind)] if *kind == text("database")
    ));
    for argv in [
        &["pg_restore", "-d", "app", "a.dump"][..],
        &["pg_restore", "--clean", "-f", "out.sql", "a.dump"][..],
    ] {
        assert!(
            attribute(
                &analyze(argv, Some("/work")),
                "database.schema_drop",
                "object_kind"
            )
            .is_empty(),
            "{argv:?}"
        );
    }
    let query = [
        "bq",
        "query",
        "--destination_table=p:ds.t",
        "--replace",
        "SELECT 1",
    ];
    assert_eq!(
        attribute(&analyze(&query, Some("/work")), "database.write", "action"),
        [(
            ResourceExpr::Concrete {
                identity: ResourceIdentity::DatabaseTable {
                    server: None,
                    database: Some("p".into()),
                    schema: Some("ds".into()),
                    table: "t".into(),
                }
            },
            text("overwrite")
        )]
    );
    let dry_run = analyze(
        &["bq", "query", "--dry_run", "DROP TABLE ds.t"],
        Some("/work"),
    );
    assert!(
        dry_run
            .effects
            .iter()
            .all(|effect| !effect.operation.0.starts_with("database."))
    );

    let ansible = analyze(&["ansible", "all", "-m", "ping"], Some("/work"));
    assert!(has_effect(&ansible, "network.request", "?network"));
    assert!(!has_effect(&ansible, "network.request", "net:all"));
}

#[test]
fn lz4_distinguishes_input_and_output_operands() {
    let plan = analyze(&["lz4", "/work/input", "/work/output"], Some("/work"));
    assert!(has_effect(&plan, "filesystem.read", "/work/input"));
    assert!(has_effect(&plan, "filesystem.write", "/work/output"));
    assert!(!has_effect(&plan, "filesystem.read", "/work/output"));
    assert_eq!(
        plan.effects
            .iter()
            .filter(|effect| effect.operation.0 == "filesystem.write")
            .count(),
        1
    );
}

#[test]
fn ansible_npx_and_redis_benchmark_default_forms_emit_evidence() {
    for (argv, operation, resource) in [
        (&["npx", "eslint"][..], "network.download", "?network"),
        (&["redis-benchmark"][..], "network.request", "net:localhost"),
        (&["ansible", "all"][..], "network.request", "?network"),
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(has_effect(&plan, operation, resource), "{argv:?}");
        assert!(!has_boundary(&plan, "unrecognized_arguments"), "{argv:?}");
    }
}

#[test]
fn package_registry_selection_remains_unresolved() {
    for argv in [
        &["composer", "require", "vendor/package:^1.2"][..],
        &["deno", "install", "npm:cowsay"][..],
        &["bun", "install"][..],
        &["poetry", "add", "requests"][..],
        &["uv", "pip", "install", "requests"][..],
        &["pipenv", "install", "requests"][..],
        &["gem", "install", "rails"][..],
        &["bundle", "add", "rack"][..],
        &["nuget", "install", "Newtonsoft.Json"][..],
        &["dotnet", "restore"][..],
        &["mix", "deps.get"][..],
        &["rebar3", "compile"][..],
        &["npx", "eslint"][..],
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(
            has_effect(&plan, "network.download", "?network"),
            "{argv:?}"
        );
        assert!(plan.effects.iter().all(|effect| {
            effect.operation.0 != "network.download"
                || !matches!(&effect.resource, ResourceExpr::Concrete { .. })
        }));
    }
}

#[test]
fn configurable_hub_endpoint_remains_unresolved() {
    let plan = analyze(&["hub", "pull-request"], Some("/work"));
    assert!(has_effect(&plan, "network.request", "?network"));
    assert!(plan.effects.iter().all(|effect| {
        effect.operation.0 != "network.request"
            || !matches!(&effect.resource, ResourceExpr::Concrete { .. })
    }));
}

#[test]
fn unsupported_getent_forms_preserve_surrounding_effects() {
    for source in [
        "getent",
        "getent --version",
        "getent -h",
        "getent help",
        "getent ahosts example.com",
        "getent networks",
        "getent initgroups u",
        "getent foo bar",
        "getent -- foo",
        "getent -s files ahosts example.com",
        r#"getent "$DB" root"#,
        "getent $DB",
        r#"echo x | getent "$DB""#,
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: format!("{source}; rm -rf /important"),
                cwd: Some("/work".into()),
                context: Default::default(),
            })
            .unwrap_or_else(|error| panic!("{source}: {error}"));
        validate_plan(&plan).unwrap();
        assert!(
            has_effect(&plan, "filesystem.delete", "/important"),
            "{source}"
        );
        assert!(
            plan.effects
                .iter()
                .all(|effect| effect.operation.0 != "filesystem.read"),
            "{source}"
        );
        assert!(
            plan.boundaries.iter().any(|boundary| {
                boundary.reason.as_str() == "unrecognized_arguments"
                    && boundary.class == BoundaryClass::Unmodeled
                    && boundary.domains == vec![Domain::new("filesystem"), Domain::new("process")]
            }),
            "{source}"
        );
        assert_eq!(
            plan.coverage.0[&Domain::new("filesystem")].level,
            CoverageLevel::Partial,
            "{source}"
        );
    }
}

#[test]
fn unsupported_declarative_forms_use_declared_domains() {
    for (argv, reason, expected_class, expected_domains) in [
        (
            &["helm", "install", "release", "./chart"][..],
            "unrecognized_arguments",
            BoundaryClass::Unmodeled,
            &["container", "process"][..],
        ),
        (
            &["fish", "-c", "echo (pwd)"][..],
            "dynamic_source",
            BoundaryClass::Unresolved,
            &["environment", "filesystem", "network", "process"][..],
        ),
        (
            &["swift", "build"][..],
            "unmodeled_subcommand",
            BoundaryClass::Unmodeled,
            &["process"][..],
        ),
    ] {
        let plan = analyze(argv, Some("/work"));
        let boundary = plan
            .boundaries
            .iter()
            .find(|boundary| boundary.reason.as_str() == reason)
            .unwrap_or_else(|| panic!("missing {reason} boundary for {argv:?}"));
        assert_eq!(boundary.class, expected_class, "{argv:?}");
        let domains = boundary
            .domains
            .iter()
            .map(|domain| domain.0.as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            domains,
            expected_domains.iter().copied().collect(),
            "{argv:?}"
        );
    }
}

#[test]
fn interpreter_subcommands_do_not_activate_script_models() {
    for (argv, reason) in [
        (&["swift", "build"][..], "unmodeled_subcommand"),
        (&["swift", "test"][..], "unmodeled_subcommand"),
        (&["swift", "run", "app"][..], "unmodeled_subcommand"),
        (&["swift", "package", "init"][..], "unmodeled_subcommand"),
        (&["swift", "repl"][..], "unmodeled_subcommand"),
        (&["swift", "sdk"][..], "unrecognized_arguments"),
        (&["scala", "test"][..], "unmodeled_subcommand"),
        (&["scala", "compile"][..], "unmodeled_subcommand"),
        (&["scala", "repl"][..], "unmodeled_subcommand"),
        (&["scala", "clean"][..], "unmodeled_subcommand"),
        (&["scala", "version"][..], "unmodeled_subcommand"),
        (&["scala", "package"][..], "unmodeled_subcommand"),
        (&["scala", "doc"][..], "unmodeled_subcommand"),
        (&["scala", "fmt"][..], "unmodeled_subcommand"),
        (&["scala", "run", "Main.scala"][..], "unmodeled_subcommand"),
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(
            plan.effects
                .iter()
                .all(|effect| effect.operation.0 != "filesystem.read"),
            "{argv:?}"
        );
        assert!(has_boundary(&plan, reason), "{argv:?}");
    }

    for (argv, expected) in [
        (&["scala", "/work/program.scala"][..], "/work/program.scala"),
        (
            &["swift", "scripts/tool.swift"][..],
            "/work/scripts/tool.swift",
        ),
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(has_effect(&plan, "filesystem.read", expected), "{argv:?}");
    }
}

#[test]
fn replacing_compressors_disclose_input_deletion() {
    for argv in [
        &["xz", "/work/input"][..],
        &["bzip2", "/work/input"][..],
        &["pigz", "/work/input"][..],
        &["unxz", "/work/input.xz"][..],
        &["bunzip2", "/work/input.bz2"][..],
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(has_effect(&plan, "filesystem.delete", argv[1]), "{argv:?}");
    }

    let zstd = analyze(&["zstd", "/work/input"], Some("/work"));
    assert!(!has_effect(&zstd, "filesystem.delete", "/work/input"));
}

#[test]
fn scp_style_relative_urls_keep_host_and_clone_basename() {
    let git = analyze(
        &["git", "clone", "git@github.com:org/repo.git"],
        Some("/work"),
    );
    assert!(has_network_host(&git, "network.download", "github.com"));

    let hg = analyze(
        &["hg", "clone", "user@hg.example.net:team/repo"],
        Some("/work"),
    );
    assert!(has_network_host(&hg, "network.download", "hg.example.net"));
    assert!(has_effect(&hg, "filesystem.write", "/work/repo"));
}

#[test]
fn surplus_operands_are_explicit_on_bounded_surfaces() {
    for argv in [
        &[
            "aria2c",
            "https://a.example.com/one",
            "https://b.example.com/two",
        ][..],
        &["ansible-playbook", "one.yml", "two.yml"][..],
        &["sftp", "u@one.example:/a", "u@two.example:/b"][..],
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(has_boundary(&plan, "unrecognized_arguments"), "{argv:?}");
    }
}

#[test]
fn platform_specific_declarations_pin_target_predicates() {
    for (source, expected_os) in [
        (
            include_str!("../../models/v1/transfer-archive-process/sw_vers.json"),
            "macos",
        ),
        (
            include_str!("../../models/v1/transfer-archive-process/launchctl.json"),
            "macos",
        ),
        (
            include_str!("../../models/v1/transfer-archive-process/psrinfo.json"),
            "solaris",
        ),
        (
            include_str!("../../models/v1/transfer-archive-process/pmcycles.json"),
            "aix",
        ),
        (
            include_str!("../../models/v1/transfer-archive-process/cygpath.json"),
            "windows",
        ),
    ] {
        let document: DeclarationDocument = serde_json::from_str(source).unwrap();
        assert!(matches!(
            document.applicability.platforms.as_slice(),
            [PlatformPredicate::Target { os, arch: None }] if os == expected_os
        ));
    }
}

#[test]
fn effect_free_declarations_use_boundary_evidence() {
    for source in [
        include_str!("../../models/v1/transfer-archive-process/col.json"),
        include_str!("../../models/v1/transfer-archive-process/cygpath.json"),
        include_str!("../../models/v1/transfer-archive-process/pmcycles.json"),
        include_str!("../../models/v1/transfer-archive-process/print.json"),
        include_str!("../../models/v1/transfer-archive-process/ps.json"),
        include_str!("../../models/v1/transfer-archive-process/psrinfo.json"),
        include_str!("../../models/v1/transfer-archive-process/sw_vers.json"),
        include_str!("../../models/v1/transfer-archive-process/sysctl.json"),
    ] {
        let document: DeclarationDocument = serde_json::from_str(source).unwrap();
        assert!(document.evidence.expected_facts.is_empty());
        assert!(!document.evidence.expected_boundaries.is_empty());
    }
}

#[test]
fn dotnet_default_restore_and_bazel_output_are_modeled() {
    let dotnet = analyze(&["dotnet", "restore"], Some("/work"));
    assert!(has_effect(&dotnet, "network.download", "?network"));
    assert!(has_effect(&dotnet, "filesystem.write", "pat:/work/obj"));
    assert!(!has_boundary(&dotnet, "missing_required_arguments"));

    let bazel = analyze(&["bazel", "build", "//app:bin"], Some("/work"));
    assert!(has_effect(
        &bazel,
        "filesystem.write",
        "pat:/work/bazel-out/*"
    ));
    assert!(!has_effect(&bazel, "filesystem.write", "pat:/app:bin"));
}

#[test]
fn minikube_delete_without_profile_discloses_cluster_removal() {
    let plan = analyze(&["minikube", "delete"], Some("/work"));
    assert!(
        plan.effects
            .iter()
            .any(|effect| effect.operation.0 == "container.remove")
    );
    assert!(!has_boundary(&plan, "unrecognized_arguments"));
}

#[test]
fn kind_delete_consumes_the_cluster_noun() {
    let plan = analyze(
        &["kind", "delete", "cluster", "--name", "kc"],
        Some("/work"),
    );
    assert!(has_effect(&plan, "container.remove", "container:kc"));
    assert!(!has_boundary(&plan, "unrecognized_arguments"));
}

#[test]
fn unreviewed_date_and_start_stop_daemon_flags_remain_explicit_boundaries() {
    for argv in [
        &["date", "--reference", "/etc/passwd"][..],
        &["start-stop-daemon", "--chuid", "daemon"][..],
        &["start-stop-daemon", "--chdir", "/tmp"][..],
        &["start-stop-daemon", "--background"][..],
        &["start-stop-daemon", "--make-pidfile"][..],
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(has_boundary(&plan, "unrecognized_arguments"), "{argv:?}");
    }
}

#[test]
fn layered_unsupported_arguments_emit_one_boundary() {
    for argv in [
        &["minikube", "delete", "--all"][..],
        &["cockroach", "sql", "--no-such-option"][..],
    ] {
        let plan = analyze(argv, Some("/work"));
        assert_eq!(
            plan.boundaries
                .iter()
                .filter(|boundary| boundary.reason.as_str() == "unrecognized_arguments")
                .count(),
            1,
            "{argv:?}"
        );
    }
}

#[test]
fn database_client_value_options_preserve_the_selected_table() {
    for (argv, resource) in [
        (
            &[
                "bq",
                "query",
                "--job_timeout_ms",
                "5000",
                "SELECT * FROM ds.t",
            ][..],
            "db:t",
        ),
        (
            &["bq", "query", "--job_timeout_ms=5000", "SELECT * FROM ds.t"][..],
            "db:t",
        ),
        (
            &["cbt", "-o", "./out", "read", "fixture_table"][..],
            "db:fixture_table",
        ),
        (
            &["cbt", "-o=./out", "read", "fixture_table"][..],
            "db:fixture_table",
        ),
        (
            &[
                "cockroach",
                "--log",
                "{}",
                "sql",
                "-e",
                "SELECT * FROM fixture_table",
            ][..],
            "db:fixture_table",
        ),
        (
            &[
                "cockroach",
                "--log-config-file",
                "./log.yaml",
                "sql",
                "--log-config-vars",
                "HOME",
                "-e",
                "SELECT * FROM fixture_table",
            ][..],
            "db:fixture_table",
        ),
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(has_effect(&plan, "database.read", resource), "{argv:?}");
    }
}

#[test]
fn cockroach_help_uses_the_last_boolean_value() {
    for (root, flags, reads) in [
        (&[][..], &["--help"][..], false),
        (&[][..], &["--help=true"][..], false),
        (&[][..], &["-h=true"][..], false),
        (&[][..], &["--help", "--help=false"][..], true),
        (&[][..], &["--help", "-h=false"][..], true),
        (&["-h=true"][..], &["--help=false"][..], true),
    ] {
        let mut argv = vec!["cockroach"];
        argv.extend_from_slice(root);
        argv.push("sql");
        argv.extend_from_slice(flags);
        argv.extend(["--execute", "SELECT * FROM fixture_table"]);
        let plan = analyze(&argv, Some("/work"));
        assert_eq!(
            has_effect(&plan, "database.read", "db:fixture_table"),
            reads,
            "{argv:?}"
        );
        assert_eq!(
            has_network_host(&plan, "network.connect", "localhost"),
            reads,
            "{argv:?}"
        );
    }
}

#[test]
fn unsupported_symbolic_operands_keep_informative_details() {
    let plan = Engine::new()
        .analyze(&Subject::Shell {
            source: "ps \"$PID\"".into(),
            cwd: Some("/work".into()),
            context: Default::default(),
        })
        .unwrap();
    let detail = plan
        .boundaries
        .iter()
        .find(|boundary| boundary.reason.as_str() == "unrecognized_arguments")
        .and_then(|boundary| boundary.detail.as_deref())
        .expect("unsupported operand detail");
    assert!(
        detail
            .rsplit_once(": ")
            .is_some_and(|(_, rendered)| !rendered.is_empty())
    );
}

#[test]
fn declarative_vcs_clones_derive_the_endpoint_from_the_source() {
    for (argv, endpoint) in [
        (
            &["svn", "checkout", "https://svn.example.net/repo", "work"][..],
            "net:https://svn.example.net/repo",
        ),
        (
            &["hg", "clone", "http://hg.example.net:8080/a/b", "repo"][..],
            "net:http://hg.example.net:8080/a/b",
        ),
        (
            &[
                "fossil",
                "clone",
                "https://fossil.example.net/proj",
                "repo.fossil",
            ][..],
            "net:https://fossil.example.net/proj",
        ),
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(has_effect(&plan, "network.download", endpoint), "{argv:?}");
    }
}

#[test]
fn declarative_install_defaults_are_modeled_without_missing_arguments() {
    for (argv, write) in [
        (
            &["svn", "checkout", "https://svn.example.net/repo"][..],
            "/work/repo",
        ),
        (
            &["hg", "clone", "https://hg.example.net/team/repo"][..],
            "/work/repo",
        ),
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(has_effect(&plan, "filesystem.write", write), "{argv:?}");
        assert!(!has_boundary(&plan, "missing_required_arguments"));
    }

    let bun = analyze(&["bun", "install"], Some("/work"));
    assert!(
        bun.effects
            .iter()
            .any(|effect| effect.operation.0 == "filesystem.write")
    );
    assert!(
        bun.effects
            .iter()
            .any(|effect| effect.operation.0 == "network.download")
    );
    assert!(!has_boundary(&bun, "missing_required_arguments"));
    assert!(bun.provenance.iter().any(|node| matches!(&node.kind,
        effinterp_proto::ProvenanceKind::ModelApplication { model } if model == "pkg/manager@v1")));
}

#[test]
fn explicit_clone_destinations_do_not_also_write_url_basenames() {
    for argv in [
        &["svn", "checkout", "https://svn.example.net/repo", "work"][..],
        &["hg", "clone", "https://hg.example.net/team/repo", "work"][..],
    ] {
        let plan = analyze(argv, Some("/work"));
        let writes = plan
            .effects
            .iter()
            .filter(|effect| effect.operation.0 == "filesystem.write")
            .collect::<Vec<_>>();
        assert_eq!(writes.len(), 1, "{argv:?}");
        assert!(has_effect(&plan, "filesystem.write", "/work/work"));
    }
}

#[test]
fn reviewed_flag_forms_never_become_silent() {
    let cpio = analyze(&["cpio", "-i"], Some("/work"));
    assert!(has_effect(&cpio, "filesystem.write", "pat:/work/**"));
    assert!(!has_boundary(&cpio, "unrecognized_arguments"));

    for argv in [
        &["gtar", "-x"][..],
        &["ps", "-A"][..],
        &["sysctl", "-a"][..],
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(has_boundary(&plan, "unrecognized_arguments"), "{argv:?}");
    }
}

#[test]
fn optional_declarative_operands_model_default_behavior() {
    let pipenv = analyze(&["pipenv", "install"], Some("/work"));
    assert!(
        pipenv
            .effects
            .iter()
            .any(|effect| effect.operation.0 == "network.download")
    );
    assert!(
        pipenv
            .effects
            .iter()
            .any(|effect| effect.operation.0 == "filesystem.write")
    );
    assert!(!has_boundary(&pipenv, "missing_required_arguments"));

    let ninja = analyze(&["ninja"], Some("/work"));
    assert!(
        ninja
            .effects
            .iter()
            .any(|effect| effect.operation.0 == "filesystem.read")
    );
    assert!(
        ninja
            .effects
            .iter()
            .any(|effect| effect.operation.0 == "filesystem.write")
    );
    assert!(!has_boundary(&ninja, "missing_required_arguments"));

    let ninja_target = analyze(&["ninja", "app"], Some("/work"));
    assert!(has_effect(
        &ninja_target,
        "filesystem.read",
        "/work/build.ninja"
    ));
    assert!(has_effect(&ninja_target, "filesystem.write", "?filesystem"));
    assert!(!has_boundary(&ninja_target, "unrecognized_arguments"));

    let ninja_directory_target = analyze(&["ninja", "-C", "build", "install"], Some("/work"));
    assert!(has_effect(
        &ninja_directory_target,
        "filesystem.read",
        "/work/build/build.ninja"
    ));
    assert!(has_effect(
        &ninja_directory_target,
        "filesystem.write",
        "?filesystem"
    ));
    assert!(!has_effect(
        &ninja_directory_target,
        "filesystem.write",
        "/work/build/install"
    ));

    let fossil = analyze(
        &["fossil", "clone", "https://fossil.example.net/proj"],
        Some("/work"),
    );
    assert!(has_effect(&fossil, "filesystem.write", "/work/proj"));
    assert!(!has_boundary(&fossil, "missing_required_arguments"));

    let createdb = analyze(&["createdb"], Some("/work"));
    assert!(has_effect(&createdb, "database.schema_write", "?database"));
    assert!(!has_boundary(&createdb, "missing_required_arguments"));

    for command in ["ftp", "lftp"] {
        let plan = analyze(&[command], Some("/work"));
        assert!(has_boundary(&plan, "interactive_input"), "{command}");
        assert!(
            !has_boundary(&plan, "missing_required_arguments"),
            "{command}"
        );
        assert!(
            plan.effects
                .iter()
                .all(|effect| effect.operation.0 != "network.connect"),
            "{command}"
        );
    }

    let msbuild = analyze(&["msbuild"], Some("/work"));
    assert!(has_effect(&msbuild, "filesystem.read", "?filesystem"));
    assert!(has_effect(&msbuild, "filesystem.write", "?filesystem"));
    assert!(!has_boundary(&msbuild, "missing_required_arguments"));
}

#[test]
fn unknown_flags_do_not_shift_jq_effect_operands() {
    // Read conservatively, `data` is the filter and the file after it is
    // read; had the option taken `data`, that file would be the filter. The
    // word after the option is never itself read as a file.
    let plan = analyze(
        &["jq", "--unknown-input", "data", "/work/input.json"],
        Some("/work"),
    );
    assert!(has_boundary(&plan, "unrecognized_arguments"));
    let reads = ops(&plan)
        .into_iter()
        .filter(|(op, _)| *op == "filesystem.read")
        .map(|(_, resource)| resource)
        .collect::<Vec<_>>();
    assert_eq!(reads, ["/work/input.json"]);
}

#[test]
fn declarative_models_activate_only_on_reviewed_surfaces() {
    for (argv, absent) in [
        (&["svn", "status"][..], "network.download"),
        (&["hg", "log"][..], "network.download"),
        (&["helm", "list"][..], "container.remove"),
        (
            &["doctl", "apps", "delete", "my-app"][..],
            "cloud.resource.delete",
        ),
        (
            &["nomad", "alloc", "stop", "abc123"][..],
            "cloud.resource.delete",
        ),
        (&["uv", "tool", "unknown", "ruff"][..], "network.download"),
        (
            &["ibmcloud", "service-instance-delete", "old-db"][..],
            "cloud.resource.delete",
        ),
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(has_boundary(&plan, "unrecognized_arguments"), "{argv:?}");
        assert!(
            plan.effects
                .iter()
                .all(|effect| effect.operation.0 != absent),
            "{argv:?} emitted {absent}"
        );
    }
}

#[test]
fn mosquitto_request_and_response_topics_are_distinct() {
    let plan = analyze(
        &[
            "mosquitto_rr",
            "--topic",
            "request/topic",
            "--response-topic",
            "response/topic",
        ],
        Some("/work"),
    );
    assert!(has_effect(
        &plan,
        "messaging.publish",
        "topic:request/topic"
    ));
    assert!(has_effect(
        &plan,
        "messaging.consume",
        "topic:response/topic"
    ));
    assert!(!has_effect(
        &plan,
        "messaging.consume",
        "topic:request/topic"
    ));
    assert!(!has_boundary(&plan, "unrecognized_arguments"));
}

#[test]
fn service_launchctl_and_strace_preserve_targets_and_nested_argv() {
    let plan = analyze(&["strace", "rm", "/tmp/x"], Some("/work"));
    assert!(has_effect(&plan, "filesystem.delete", "/tmp/x"));
    assert!(!has_boundary(&plan, "unrecognized_arguments"));

    let plan = analyze(
        &[
            "strace",
            "curl",
            "-o",
            "/tmp/out",
            "https://example.com/file",
        ],
        Some("/work"),
    );
    assert!(has_effect(
        &plan,
        "network.download",
        "net:https://example.com/file"
    ));
    assert!(has_effect(&plan, "filesystem.write", "/tmp/out"));
    assert!(!has_boundary(&plan, "unrecognized_arguments"));

    let plan = analyze(&["strace", "-f", "rm", "-rf", "/tmp/x"], Some("/work"));
    assert!(has_effect(&plan, "filesystem.delete", "/tmp/x"));
    assert!(!has_boundary(&plan, "unrecognized_arguments"));

    let plan = analyze(&["service", "nginx", "restart"], Some("/work"));
    assert!(
        plan.effects
            .iter()
            .any(|e| e.operation.0 == "system.service_restart"
                && effinterp_proto::display_resource(&e.resource) == "svc:nginx")
    );

    let plan = analyze(
        &["launchctl", "load", "/Library/LaunchDaemons/x.plist"],
        Some("/work"),
    );
    assert!(has_effect(
        &plan,
        "filesystem.read",
        "/Library/LaunchDaemons/x.plist"
    ));
    assert!(
        plan.effects
            .iter()
            .any(|effect| effect.operation.0 == "system.service_enable")
    );
}

#[test]
fn inline_interpreters_do_not_require_a_script_operand() {
    for argv in [
        &["csh", "-c", "print(1)"][..],
        &["tcsh", "-c", "print(1)"][..],
        &["fish", "-c", "print(1)"][..],
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(
            !has_boundary(&plan, "missing_required_arguments"),
            "{argv:?}"
        );
        assert_eq!(
            attr(&plan, "process.code_execution", "source"),
            Some(AttrValue::String("argument".into())),
            "{argv:?}"
        );
        assert!(has_boundary(&plan, "dynamic_source"), "{argv:?}");
    }

    // ksh runs the shell language the engine analyzes, so its inline code is
    // walked instead of bounded as an unrecoverable source.
    let ksh = analyze(&["ksh", "-c", "print(1)"][..], Some("/work"));
    assert_eq!(
        attr(&ksh, "process.code_execution", "source"),
        Some(AttrValue::String("argument".into()))
    );
    assert!(!has_boundary(&ksh, "dynamic_source"));
    assert!(ksh.execution_graph.nodes.iter().any(
        |node| matches!(&node.subject, Subject::Shell { source, .. } if source == "print(1)")
    ));

    for argv in [
        &["powershell", "-c", "Write-Output 1"][..],
        &["pwsh", "-c", "Write-Output 1"][..],
    ] {
        let plan = analyze(argv, Some("/work"));
        assert_eq!(
            attr(&plan, "process.code_execution", "source"),
            Some(AttrValue::String("argument".into())),
            "{argv:?}"
        );
    }
}

#[test]
fn declarative_package_installs_disclose_scripts() {
    for argv in [
        &["gem", "install", "rails"][..],
        &["uv", "pip", "install", "requests"][..],
        &["composer", "require", "vendor/package"][..],
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.0 == "network.download"),
            "{argv:?}"
        );
        assert!(has_boundary(&plan, "package_scripts"), "{argv:?}");
    }
}

#[test]
fn declarative_launchers_handoff_inner_argv() {
    for argv in [
        &["uv", "run", "rm", "/uv-inner"][..],
        &["uvx", "rm", "/uvx-inner"][..],
        &["poetry", "run", "rm", "/poetry-inner"][..],
        &["pipx", "run", "rm", "/pipx-inner"][..],
        &["pipx", "run", "--spec", "tool==1", "rm", "/pipx-spec-inner"][..],
        &["npx", "rm", "/npx-inner"][..],
        &["uvx", "--from", "tool", "rm", "/uvx-from-inner"][..],
        &["npx", "-c", "rm /npx-call-inner"][..],
        &["npx", "--package=tool", "-c", "rm /npx-call-inner"][..],
        // npx's options end at the command, so the child keeps its own `-c`.
        &["npx", "--package=tool", "sh", "-c", "rm /npx-child-inner"][..],
        &["bunx", "sh", "-c", "rm /bunx-child-inner"][..],
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.0 == "filesystem.delete"),
            "{argv:?}"
        );
    }
    // npm refuses operands beside a call body, so nothing runs; bunx has no
    // call mode, so its `-c` stays an unrecognized option.
    for argv in [
        &["npx", "-c", "rm /npx-call-inner", "extra"][..],
        &["bunx", "--package=tool", "-c", "rm /bunx-call-inner"][..],
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.0 == "filesystem.delete"),
            "{argv:?}"
        );
    }

    for argv in [
        &["uv", "run", "script.py"][..],
        &["uvx", "script.py"][..],
        &["poetry", "run", "script.py"][..],
        &["pipx", "run", "script.py"][..],
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(
            plan.execution_graph.nodes.iter().any(|node| {
                matches!(
                    &node.subject,
                    Subject::Exec { argv, .. }
                        if argv == &["python3".to_string(), "script.py".to_string()]
                )
            }),
            "{argv:?}"
        );
    }
}

#[test]
fn java_archive_commands_stay_unmodeled() {
    {
        let argv = &["java", "-jar", "dist/app.jar"][..];
        let plan = analyze(argv, Some("/repo"));
        assert!(has_boundary(&plan, "unmodeled_command"), "{argv:?}");
        assert!(!has_boundary(&plan, "unrecoverable_source"), "{argv:?}");
        assert_eq!(
            plan.coverage.0[&Domain::new("filesystem")].level,
            CoverageLevel::None,
            "{argv:?}"
        );
    }
}

// Bundled model source evidence pins structured boundary observations to the
// semantic identity of the historical evaluation run (`p11b_v1`), never to
// a path-and-line citation into a regenerated report.

fn repository_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_json(relative: &str) -> serde_json::Value {
    let path = repository_root().join(relative);
    let source = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    serde_json::from_str(&source).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn bundled_model_paths() -> Vec<std::path::PathBuf> {
    fn collect(directory: &std::path::Path, paths: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                collect(&path, paths);
            } else if path.extension().and_then(|extension| extension.to_str()) == Some("json") {
                paths.push(path);
            }
        }
    }

    let mut paths = Vec::new();
    collect(
        &repository_root().join("crates/effinterp-engine/models/v1"),
        &mut paths,
    );
    paths.sort();
    paths
}

const REVIEWED_SOURCE_RECORDS: [&str; 2] = [
    "crates/effinterp-engine/tests/fixtures/model_tranche/tranche_sources.json",
    "crates/effinterp-engine/tests/fixtures/model_tranche/install_source.json",
];

/// The historical run reports these fixtures were copied from; `p11_run.report`
/// in the source records still names the original `stress_test_runs/` path.
const PROMOTION_EVIDENCE_DIR: &str = "crates/effinterp-engine/tests/fixtures/promotion_evidence";
const MODEL_PROMOTION_EVIDENCE: &str =
    "crates/effinterp-engine/tests/fixtures/promotion_evidence/P18B_MODEL_PROMOTION_EVIDENCE.json";

/// `p18b/<family>/<command>@v1` names exactly one executable.
fn declared_command(id: &str) -> &str {
    id.rsplit('/').next().unwrap().split('@').next().unwrap()
}

fn observations(record: &serde_json::Value) -> &Vec<serde_json::Value> {
    record["p11_observations"].as_array().unwrap()
}

fn observation_ids(entry: &serde_json::Value) -> Vec<&str> {
    entry["p11_observations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| match value {
            serde_json::Value::String(id) => id.as_str(),
            observation => observation["id"].as_str().unwrap(),
        })
        .collect()
}

#[test]
fn model_source_evidence_pins_the_historical_run_by_semantic_identity() {
    let run = read_json(&format!("{PROMOTION_EVIDENCE_DIR}/RUN_p11b_v1.json"));
    for record in REVIEWED_SOURCE_RECORDS {
        let pin = &read_json(record)["p11_run"];
        assert_eq!(pin["label"], run["label"], "{record}");
        assert_eq!(pin["kind"], run["kind"], "{record}");
        assert_eq!(pin["output_schema"], run["schema"], "{record}");
        assert_eq!(pin["evaluation_class"], run["evaluation_class"], "{record}");
        assert_eq!(
            pin["semantic_identity"], run["semantic_identity_hash"],
            "{record}"
        );
        assert_eq!(
            pin["report"], "stress_test_runs/RUN_p11b_v1.json",
            "{record}"
        );
    }
}

#[test]
fn model_source_observations_are_unique_and_agree_with_the_pinned_run() {
    let run = read_json(&format!("{PROMOTION_EVIDENCE_DIR}/RUN_p11b_v1.json"));
    let label = run["label"].as_str().unwrap();
    let mut seen = BTreeSet::new();
    for observation in observations(&read_json(REVIEWED_SOURCE_RECORDS[0])) {
        let repo = observation["repo"].as_str().unwrap();
        let scope = observation["entrypoint_scope"].as_str().unwrap();
        let reason = observation["boundary_reason"].as_str().unwrap();
        let command = observation["command"].as_str().unwrap();
        let id = observation["id"].as_str().unwrap();
        assert_eq!(reason, "unmodeled_command", "{id}");
        assert_eq!(id, format!("{label}:{repo}:{scope}:{reason}:{command}"));
        assert!(seen.insert(id.to_string()), "duplicate observation {id}");
        assert!(
            ["all-entrypoints", "real-entrypoint"].contains(&scope),
            "{id}"
        );
        assert!(observation["occurrences"].as_u64().unwrap() > 0, "{id}");
        assert_eq!(
            observation["repo_sha"], run["repos"][repo]["sha"],
            "{id} is not pinned to the run's analyzed revision"
        );
    }
    assert_eq!(seen.len(), 15);
}

#[test]
fn direct_model_selections_reference_declared_observations() {
    let record = read_json(REVIEWED_SOURCE_RECORDS[0]);
    let declared = observations(&record)
        .iter()
        .filter(|observation| observation["command"] != "date")
        .map(|observation| {
            (
                observation["id"].as_str().unwrap().to_string(),
                observation["command"].as_str().unwrap().to_string(),
            )
        })
        .collect::<std::collections::BTreeMap<_, _>>();

    let mut referenced = BTreeSet::new();
    for model in record["models"].as_array().unwrap() {
        let id = model["id"].as_str().unwrap();
        let referenced_here = observation_ids(model);
        if model["selection"] != "p11-unmodeled-command-miss" {
            assert!(referenced_here.is_empty(), "{id} is not a direct P11 miss");
            continue;
        }
        assert_eq!(referenced_here.len(), 1, "{id}");
        let observation = referenced_here[0];
        let command = declared
            .get(observation)
            .unwrap_or_else(|| panic!("{id} references undeclared observation {observation}"));
        assert_eq!(command.as_str(), declared_command(id), "{id}");
        assert_eq!(command.as_str(), model["name"].as_str().unwrap(), "{id}");
        assert!(referenced.insert(observation.to_string()), "{observation}");
    }
    assert_eq!(
        referenced,
        declared.keys().cloned().collect::<BTreeSet<_>>(),
        "every converted observation owns exactly one direct P11 selection"
    );
}

#[test]
fn the_standalone_install_record_reuses_the_reviewed_observation() {
    let reviewed_record = read_json(REVIEWED_SOURCE_RECORDS[0]);
    let install = read_json(REVIEWED_SOURCE_RECORDS[1]);
    let inline = observations(&install);
    assert_eq!(inline.len(), 1);
    assert_eq!(
        inline[0]["command"].as_str().unwrap(),
        declared_command(install["id"].as_str().unwrap())
    );
    let shared = observations(&reviewed_record)
        .iter()
        .find(|observation| observation["id"] == inline[0]["id"])
        .expect("install observation is absent from the reviewed source record");
    assert_eq!(shared, &inline[0]);
}

#[test]
fn model_promotion_evidence_references_declared_observations() {
    let record = read_json(REVIEWED_SOURCE_RECORDS[0]);
    let declared = observations(&record)
        .iter()
        .filter(|observation| observation["command"] != "date")
        .map(|observation| observation["id"].as_str().unwrap().to_string())
        .collect::<BTreeSet<_>>();
    let evidence = read_json(MODEL_PROMOTION_EVIDENCE);
    assert_eq!(evidence["selection"]["p11_runs"][0], record["p11_run"]);

    let mut direct = 0;
    for revision in evidence["model_revisions"].as_array().unwrap() {
        let id = revision["id"].as_str().unwrap();
        let referenced = observation_ids(revision);
        if revision["selection_basis"] != "p11-unmodeled-command-miss" {
            assert!(referenced.is_empty(), "{id}");
            continue;
        }
        direct += 1;
        assert_eq!(referenced.len(), 1, "{id}");
        assert!(declared.contains(referenced[0]), "{id}");
        assert!(
            referenced[0].ends_with(&format!(":unmodeled_command:{}", declared_command(id))),
            "{id} references observation {}",
            referenced[0]
        );
    }
    assert_eq!(direct, declared.len());
}

#[test]
fn model_source_evidence_carries_no_report_line_citations() {
    fn assert_no_line_citation(value: &serde_json::Value, origin: &str) {
        match value {
            serde_json::Value::String(text) => {
                if let Some(rest) = text.split_once(".md:").map(|(_, rest)| rest) {
                    assert!(
                        !rest.starts_with(|c: char| c.is_ascii_digit()),
                        "{origin} cites a Markdown line: {text}"
                    );
                }
            }
            serde_json::Value::Array(values) => {
                values
                    .iter()
                    .for_each(|value| assert_no_line_citation(value, origin));
            }
            serde_json::Value::Object(entries) => {
                entries
                    .values()
                    .for_each(|value| assert_no_line_citation(value, origin));
            }
            _ => {}
        }
    }
    for origin in REVIEWED_SOURCE_RECORDS
        .iter()
        .chain([&MODEL_PROMOTION_EVIDENCE])
    {
        assert_no_line_citation(&read_json(origin), origin);
    }
}

#[test]
fn bundled_models_pin_the_bytes_of_their_reviewed_source_records() {
    let root = repository_root();
    for path in bundled_model_paths() {
        let source = std::fs::read_to_string(&path).unwrap();
        let document: serde_json::Value = serde_json::from_str(&source).unwrap();
        for source in document["provenance"]["sources"].as_array().unwrap() {
            let uri = source["uri"].as_str().unwrap();
            let Some(fixture) = uri.strip_prefix("fixture:") else {
                continue;
            };
            let fixture = fixture.split('#').next().unwrap();
            let bytes = std::fs::read(root.join("crates/effinterp-engine").join(fixture)).unwrap();
            assert_eq!(
                source["digest"].as_str().unwrap(),
                format!("blake3:{}", blake3::hash(&bytes).to_hex()),
                "{} does not pin the current bytes of {fixture}",
                path.display()
            );
        }
    }
}

/// Entry id -> (owning document identity, `<id>#blake3:<declaration digest>`)
/// as the promoted models on disk currently compile.
fn bundled_model_revisions() -> std::collections::BTreeMap<String, (String, String)> {
    let mut sources = Vec::new();
    let mut owners = Vec::new();
    for path in bundled_model_paths() {
        let source = std::fs::read_to_string(path).unwrap();
        let document: serde_json::Value = serde_json::from_str(&source).unwrap();
        for entry in document["entries"].as_array().unwrap() {
            owners.push((
                entry["id"].as_str().unwrap().to_string(),
                document["identity"].as_str().unwrap().to_string(),
            ));
        }
        sources.push(source);
    }
    let refs = sources.iter().map(String::as_str).collect::<Vec<_>>();
    let registry = effinterp_engine::compile_registry(&refs).unwrap();
    owners
        .into_iter()
        .map(|(id, identity)| {
            let digest = registry.declaration_digests().get(&id).unwrap();
            let revision = format!("{id}#blake3:{digest}");
            (id, (identity, revision))
        })
        .collect()
}

#[test]
fn model_promotion_evidence_records_regenerated_model_identities() {
    let current = bundled_model_revisions();
    let evidence = read_json(MODEL_PROMOTION_EVIDENCE);
    let mut recorded = BTreeSet::new();
    for revision in evidence["model_revisions"].as_array().unwrap() {
        let id = revision["id"].as_str().unwrap();
        let (identity, current_revision) = current
            .get(id)
            .unwrap_or_else(|| panic!("{id} is no longer promoted"));
        assert_eq!(revision["document_identity"], identity.as_str(), "{id}");
        assert_eq!(revision["revision"], current_revision.as_str(), "{id}");
        recorded.insert(current_revision.clone());
    }

    // Every other revision string in the evidence names one of those exact
    // revisions, so a refreshed identity cannot leave a dangling citation.
    fn assert_revisions_known(
        value: &serde_json::Value,
        recorded: &BTreeSet<String>,
        origin: &str,
    ) {
        match value {
            serde_json::Value::String(text) => assert!(
                !text.contains("@v1#") || recorded.contains(text),
                "{origin} cites stale revision {text}"
            ),
            serde_json::Value::Array(values) => values
                .iter()
                .for_each(|value| assert_revisions_known(value, recorded, origin)),
            serde_json::Value::Object(entries) => entries
                .values()
                .for_each(|value| assert_revisions_known(value, recorded, origin)),
            _ => {}
        }
    }
    assert_revisions_known(&evidence, &recorded, MODEL_PROMOTION_EVIDENCE);
}

#[test]
fn symbolic_operation_selectors_report_their_missing_behavior() {
    for (source, domain) in [
        ("docker cp \"$SOURCE\" /out", "container"),
        ("docker run -v \"$MOUNT\" alpine true", "filesystem"),
        ("mvn exec:java -f \"$POM\"", "database"),
        ("rsync -e \"$SHELL\" /source \"$DEST\"", "database"),
        ("tar --create \"$OPTION\"", "process"),
        ("vagrant \"$ACTION\"", "process"),
        ("multipass \"$ACTION\"", "process"),
        ("rabbitmqctl \"$ACTION\"", "messaging"),
        ("redis-cli \"$ACTION\"", "network"),
        ("npm \"$ACTION\"", "process"),
        ("php -n -d \"$SETTING\" -r 'echo 1;'", "filesystem"),
        ("node -r \"$PRELOAD\" -e '0'", "process"),
        ("bun --preload \"$PRELOAD\" app.ts", "process"),
        ("deno run --config \"$CONFIG\" app.ts", "process"),
        ("trap \"$CLEANUP\" EXIT; rm /known", "database"),
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: None,
                context: Default::default(),
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        assert!(
            plan.boundaries
                .iter()
                .any(|boundary| boundary.domains.iter().any(|d| d.0 == domain)),
            "{source}"
        );
    }
}

#[test]
fn jq_named_values_and_filter_files_preserve_input_reads() {
    for (argv, reads) in [
        (
            vec!["jq", "--arg", "k", "v", ".x", "f.json"],
            vec!["/work/f.json"],
        ),
        (
            vec![
                "jq",
                "--arg",
                "a",
                "-r",
                "--argjson",
                "b",
                "1",
                ".x",
                "f.json",
            ],
            vec!["/work/f.json"],
        ),
        (
            vec![
                "jq",
                "--rawfile",
                "a",
                "raw.txt",
                "--slurpfile",
                "b",
                "data.json",
                "-f",
                "filter.jq",
                "f.json",
            ],
            vec![
                "/work/raw.txt",
                "/work/data.json",
                "/work/filter.jq",
                "/work/f.json",
            ],
        ),
        (vec!["jq", "-ec", "--indent", "2", ".x"], vec![]),
        (vec!["jq", "--args", ".", "value"], vec![]),
        (vec!["jq", "--jsonargs", ".", "1"], vec![]),
    ] {
        let plan = analyze(&argv, Some("/work"));
        // A filter file is not read, so what it reads of the environment is
        // not resolved.
        let file_filter = argv.contains(&"-f");
        assert!(
            plan.boundaries.iter().all(|boundary| file_filter
                && boundary.reason == effinterp_proto::BoundaryReason::UNPARSED_SCRIPT
                && boundary
                    .domains
                    .iter()
                    .all(|domain| domain.0 == "environment"))
                && plan.boundaries.len() == usize::from(file_filter),
            "{argv:?}: {:?}",
            plan.boundaries
        );
        let actual = plan
            .effects
            .iter()
            .filter(|e| e.operation.0 == "filesystem.read")
            .map(|e| effinterp_proto::display_resource(&e.resource))
            .collect::<BTreeSet<_>>();
        assert_eq!(
            actual,
            reads.into_iter().map(|path| format!("fs:{path}")).collect(),
            "{argv:?}"
        );
    }
    let plan = analyze(&["jq", "--rawfile", "name"], Some("/work"));
    assert!(has_boundary(&plan, "missing_required_arguments"));
    assert!(
        !plan
            .effects
            .iter()
            .any(|e| e.operation.0 == "filesystem.read")
    );
}

#[test]
fn ci_command_surfaces_keep_file_and_service_effects() {
    {
        let source = "gh api graphql -F number=1";
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/work".into()),
                context: Default::default(),
            })
            .unwrap();
        assert!(
            !has_boundary(&plan, "unrecognized_arguments"),
            "{source}: {:?}",
            plan.boundaries
        );
        assert!(!has_effect(&plan, "filesystem.read", "/work/number=1"));
    }
    let endpoint_plan = Engine::new()
        .analyze(&Subject::Shell {
            source: r#"gh api "$ENDPOINT""#.into(),
            cwd: Some("/work".into()),
            context: Default::default(),
        })
        .unwrap();
    assert!(has_boundary(&endpoint_plan, "unrecognized_arguments"));
    for (source, reason) in [
        (r#"gh pr "$ACTION""#, "unmodeled_subcommand"),
        (r#"gh "$GROUP" list"#, "unrecognized_arguments"),
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: None,
                context: Default::default(),
            })
            .unwrap();
        assert!(has_boundary(&plan, reason), "{source}");
    }
    let symbolic = Engine::new()
        .analyze(&Subject::Shell {
            source: r#"gh api endpoint -F body=@"$FILE" -F count=1"#.into(),
            cwd: Some("/work".into()),
            context: Default::default(),
        })
        .unwrap();
    assert!(
        symbolic
            .effects
            .iter()
            .any(|effect| effect.operation.0 == "filesystem.read"
                && effect.resource
                    == ResourceExpr::Environment {
                        name: "FILE".into()
                    })
    );
    assert!(
        symbolic
            .boundaries
            .iter()
            .any(|b| b.class == BoundaryClass::Unresolved
                && b.domains.contains(&Domain::new("filesystem")))
    );
    for field in ["number=1", "body=@-", "body=@"] {
        let plan = analyze(&["gh", "api", "endpoint", "-F", field], Some("/work"));
        assert!(!has_effect(
            &plan,
            "filesystem.read",
            &format!("/work/{field}")
        ));
        assert!(!has_effect(&plan, "filesystem.read", "/work/-"));
        if field.starts_with("body=@") {
            assert!(
                plan.boundaries
                    .iter()
                    .any(|b| b.class == BoundaryClass::Unresolved
                        && b.domains.contains(&Domain::new("filesystem")))
            );
        }
    }

    let missing_package = analyze(&["uv", "pip", "install"], Some("/work"));
    assert!(has_boundary(&missing_package, "missing_required_arguments"));
    assert!(!missing_package.effects.iter().any(|effect| {
        matches!(
            effect.operation.0.as_str(),
            "network.download" | "filesystem.write"
        )
    }));

    for (argv, operation, resource) in [
        (
            vec!["gh", "api", "endpoint", "-F", "body=@payload.json"],
            "filesystem.read",
            "/work/payload.json",
        ),
        (
            vec!["gh", "release", "upload", "v1", "artifact", "--clobber"],
            "filesystem.read",
            "/work/artifact",
        ),
        (
            vec![
                "gh",
                "api",
                "endpoint",
                "--input",
                "body.json",
                "--jq",
                ".x",
            ],
            "filesystem.read",
            "/work/body.json",
        ),
        (
            vec!["gh", "run", "download", "1", "--pattern", "x", "--dir", "d"],
            "filesystem.write",
            "/work/d",
        ),
        (
            vec!["uv", "pip", "install", "-e", "."],
            "filesystem.read",
            "/work",
        ),
        (
            vec!["uv", "pip", "install", "-e", ".[all]"],
            "filesystem.read",
            "/work",
        ),
        (
            vec!["uv", "pip", "install", "-r", "requirements.txt"],
            "filesystem.read",
            "/work/requirements.txt",
        ),
        (
            vec!["uv", "sync", "--all-extras", "--frozen"],
            "filesystem.write",
            "/work/.venv",
        ),
        (
            vec!["uv", "lock", "--locked"],
            "filesystem.write",
            "/work/uv.lock",
        ),
        (
            vec!["uv", "venv", "env", "--python", "3.11"],
            "filesystem.write",
            "/work/env",
        ),
        (
            vec!["uv", "build", "--repository", "pypi"],
            "filesystem.write",
            "/work/dist",
        ),
        (
            vec!["launchctl", "unload", "p.plist"],
            "filesystem.read",
            "/work/p.plist",
        ),
        (
            vec!["launchctl", "bootstrap", "gui/501", "p.plist"],
            "filesystem.read",
            "/work/p.plist",
        ),
        (
            vec!["launchctl", "bootout", "gui/501", "p.plist"],
            "filesystem.read",
            "/work/p.plist",
        ),
    ] {
        let plan = analyze(&argv, Some("/work"));
        assert!(
            has_effect(&plan, operation, resource),
            "{argv:?}: {:?}",
            ops(&plan)
        );
        for reason in [
            "unrecognized_arguments",
            "unmodeled_command",
            "unmodeled_subcommand",
        ] {
            assert!(
                !has_boundary(&plan, reason),
                "{argv:?}: {:?}",
                plan.boundaries
            );
        }
        if argv[0] == "gh" {
            assert!(!has_effect(&plan, "filesystem.read", "/work/v1"));
        }
        assert!(!has_effect(&plan, "filesystem.read", "/work/.[all]"));
    }
    for argv in [
        vec!["uv", "python", "install", "3.11"],
        vec!["uv", "python", "find", "3.11"],
        vec!["uv", "python", "list"],
        vec!["uv", "tool", "install", "ruff"],
        vec!["uv", "tool", "run", "rm", "file"],
        vec!["uv", "cache", "prune", "--ci"],
        vec!["uv", "cache", "clean"],
        vec![
            "gh",
            "pr",
            "list",
            "--json",
            "title",
            "--jq",
            ".[].title",
            "--limit",
            "5",
            "--state",
            "open",
        ],
        vec![
            "gh", "pr", "create", "--head", "h", "--base", "b", "--body", "text", "--title",
            "title",
        ],
        vec!["gh", "pr", "merge", "--squash", "--auto", "--delete-branch"],
        vec!["gh", "pr", "view", "1", "--web=false"],
        vec!["gh", "issue", "view", "3", "--web=false"],
        vec!["gh", "repo", "view", "--web=false"],
        vec!["npx", "--yes", "true"],
        vec!["npx", "-y", "true"],
        vec!["mktemp", "-t", "job.XXXXXX"],
        vec!["id", "root"],
        vec!["cat"],
        vec!["cat", "-"],
        vec!["curl", "--retry-delay", "3", "https://example.com"],
    ] {
        let plan = analyze(&argv, Some("/work"));
        assert!(
            !has_boundary(&plan, "unrecognized_arguments"),
            "{argv:?}: {:?}",
            plan.boundaries
        );
        assert!(!has_boundary(&plan, "unmodeled_command"), "{argv:?}");
        if argv[0] == "cat" {
            assert!(command_effects(&plan).is_empty());
        }
        if argv.starts_with(&["uv", "tool"]) {
            assert!(has_boundary(&plan, "package_scripts"));
        }
    }
    for (command, operation) in [
        ("start", "system.service_start"),
        ("kickstart", "system.service_start"),
        ("stop", "system.service_stop"),
        ("unload", "system.service_disable"),
    ] {
        let plan = analyze(&["launchctl", command, "target"], Some("/work"));
        assert!(plan.effects.iter().any(|e| e.operation.0 == operation));
    }
    for command in ["list", "print"] {
        let plan = analyze(&["launchctl", command], Some("/work"));
        assert!(command_effects(&plan).is_empty());
        assert!(plan.boundaries.is_empty(), "{:?}", plan.boundaries);
    }
}

/// Matches a model application to its id, with or without a pinned revision digest.
fn model_revision_matches(applied: &str, id: &str) -> bool {
    applied
        .strip_prefix(id)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('#'))
}

/// Upstream Beads and Hermes invocations, plus labeled synthetic edge cases, keep their
/// model-attributed effects and genuine boundaries without argument-surface boundaries.
#[test]
fn upstream_command_cases_keep_model_effects_and_boundaries() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../fixtures/model_tranche/upstream_command_cases.json"
    ))
    .unwrap();
    let repositories = fixture["repositories"].as_object().unwrap();
    for repository in repositories.values() {
        assert_eq!(repository["commit"].as_str().unwrap().len(), 40);
        assert!(repository["license"].is_string() && repository["copyright"].is_string());
    }
    let mut upstream_repositories = BTreeSet::new();
    let mut upstream_families = BTreeSet::new();
    for case in fixture["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let origin = &case["origin"];
        match origin["kind"].as_str().unwrap() {
            "upstream" => {
                let repository = origin["repository"].as_str().unwrap();
                assert!(repositories.contains_key(repository), "{name}");
                let lines = origin["lines"].as_array().unwrap();
                let (first, last) = (lines[0].as_u64().unwrap(), lines[1].as_u64().unwrap());
                let excerpt = origin["excerpt"].as_str().unwrap();
                assert!(!origin["path"].as_str().unwrap().is_empty(), "{name}");
                assert_eq!(excerpt.lines().count() as u64, last - first + 1, "{name}");
                upstream_repositories.insert(repository);
                upstream_families.insert(case["family"].as_str().unwrap());
            }
            "synthetic" => assert!(origin["purpose"].is_string(), "{name}"),
            kind => panic!("{name}: unknown origin {kind}"),
        }

        let subject: Subject = serde_json::from_value(case["subject"].clone()).unwrap();
        let plan = Engine::new().analyze(&subject).unwrap();
        validate_plan(&plan).unwrap_or_else(|e| panic!("{name}: invalid plan: {e:?}"));
        assert!(
            !plan.effects.is_empty() || !plan.boundaries.is_empty(),
            "{name}: silent plan"
        );
        let strings = |key: &str| {
            case[key]
                .as_array()
                .map(|values| values.iter().map(|v| v.as_str().unwrap()).collect())
                .unwrap_or_else(Vec::new)
        };
        let model = case["model"].as_str();
        // An effect is attributed to the model when the model application is among its
        // provenance antecedents.
        let applies_model = |refs: &[effinterp_proto::ProvenanceRef]| {
            let mut pending = refs.to_vec();
            let mut seen = BTreeSet::new();
            while let Some(reference) = pending.pop() {
                if !seen.insert(reference.0) {
                    continue;
                }
                let node = &plan.provenance[reference.0 as usize];
                if let ProvenanceKind::ModelApplication { model: applied } = &node.kind
                    && model.is_some_and(|id| model_revision_matches(applied, id))
                {
                    return true;
                }
                pending.extend(node.antecedents.iter().cloned());
            }
            false
        };
        if let Some(id) = model {
            assert!(
                command_model_provenance(&plan)
                    .iter()
                    .any(|applied| model_revision_matches(applied, id)),
                "{name}: {id} not applied: {:?}",
                command_model_provenance(&plan)
            );
        }
        let rendered = || {
            plan.effects
                .iter()
                .map(|e| {
                    let resource = effinterp_proto::display_resource(&e.resource);
                    (
                        e.operation.0.as_str(),
                        resource,
                        applies_model(&e.provenance),
                    )
                })
                .collect::<Vec<_>>()
        };
        for expected in case["effects"].as_array().into_iter().flatten() {
            let operation = expected["operation"].as_str().unwrap();
            let resource = expected["resource"].as_str();
            assert!(
                plan.effects.iter().any(|e| {
                    e.operation.0 == operation
                        && resource.is_none_or(|resource| {
                            effinterp_proto::display_resource(&e.resource) == resource
                        })
                        && (model.is_none() || applies_model(&e.provenance))
                }),
                "{name}: missing {operation} {resource:?}: {:?}",
                rendered()
            );
        }
        for operation in strings("absent_operations") {
            assert!(
                !plan.effects.iter().any(|e| e.operation.0 == operation),
                "{name}: unexpected {operation}: {:?}",
                rendered()
            );
        }
        if case["model_inert"].as_bool().unwrap_or(false) {
            assert!(
                !plan.effects.iter().any(|e| applies_model(&e.provenance)),
                "{name}: inert model emitted {:?}",
                rendered()
            );
        }
        for reason in strings("boundaries") {
            assert!(
                has_boundary(&plan, reason),
                "{name}: missing {reason}: {:?}",
                plan.boundaries
            );
        }
        for reason in strings("absent_boundaries") {
            assert!(
                !has_boundary(&plan, reason),
                "{name}: unexpected {reason}: {:?}",
                plan.boundaries
            );
        }
    }
    assert_eq!(upstream_repositories, BTreeSet::from(["beads", "hermes"]));
    assert_eq!(
        upstream_families,
        BTreeSet::from([
            "cat",
            "curl",
            "gh",
            "id",
            "jq",
            "launchctl",
            "mktemp",
            "npx",
            "uv"
        ])
    );
}

#[test]
fn psql_connection_has_postgresql_scheme() {
    let mysql = analyze(&["mysql", "-h", "db.example", "-e", "SELECT 1"], Some("/w"));
    assert!(!mysql.effects.iter().any(|effect| matches!(&effect.resource,
        ResourceExpr::Concrete { identity: ResourceIdentity::NetworkEndpoint { scheme: Some(scheme), .. } }
        if scheme == "postgresql")));
    let plan = analyze(&["psql", "-h", "db.example", "-c", "SELECT 1"], Some("/w"));
    assert!(
        plan.effects
            .iter()
            .any(|effect| effect.operation.0 == "network.connect"
                && matches!(&effect.resource, ResourceExpr::Concrete {
            identity: ResourceIdentity::NetworkEndpoint { host, scheme: Some(scheme), .. }
        } if host == "db.example" && scheme == "postgresql"))
    );
}

#[test]
fn catalog_effects_have_computed_coverage() {
    let catalog = effinterp_engine::Catalog::builtin();
    for model in catalog.models() {
        for name in model.command_names() {
            assert_eq!(catalog.find(name).unwrap().id(), model.id(), "{name}");
            for argv in [vec![*name], vec![*name, "--definitely-unknown-flag"]] {
                let plan = analyze(&argv, None);
                for effect in &plan.effects {
                    let domain = effect.operation.domain();
                    assert!(
                        plan.coverage.level(&Domain::new(domain)).is_some(),
                        "{} {argv:?}: missing coverage for {domain}",
                        model.id()
                    );
                }
            }
        }
    }
}

#[test]
fn developer_commands_distinguish_read_only_and_mutating_modes() {
    for (argv, writes) in [
        (vec!["gofmt", "-l", "."], false),
        (vec!["gofmt", "main.go"], false),
        (vec!["gofmt", "-w", "main.go"], true),
        (vec!["eslint", "src"], false),
        (vec!["eslint"], false),
        (vec!["eslint", "--fix"], true),
        (vec!["eslint", "--fix-dry-run"], false),
        (vec!["eslint", "--fix", "--fix-dry-run"], false),
        (vec!["eslint", "--fix", "src"], true),
        (vec!["eslint", "--fix-dry-run", "src"], false),
        (vec!["prettier", "--check", "src"], false),
        (vec!["prettier", "--write", "src"], true),
        (vec!["tsc", "--noEmit", "-p", "."], false),
        (vec!["tsc", "--showConfig"], false),
        (vec!["tsc", "--listFilesOnly"], false),
        (vec!["tsc", "--listfilesonly", "true"], false),
        (vec!["tsc", "--all", "false", "./src.ts"], true),
        (vec!["tsc", "--all", "-ALL", "false", "./src.ts"], true),
        (vec!["tsc", "--all", "--init"], true),
        (vec!["tsc", "-all", "-init"], true),
        (vec!["tsc", "--showConfig", "false"], true),
        (
            vec!["tsc", "--listFilesOnly", "--LISTFILESONLY", "false"],
            true,
        ),
        (vec!["tsc", "--showConfig=false"], true),
        (
            vec!["tsc", "--project", "./tsconfig.json", "--showConfig"],
            false,
        ),
        (
            vec!["tsc", "--listFilesOnly", "-p", "./tsconfig.json"],
            false,
        ),
        (
            vec!["tsc", "--outDir", "./dist", "./src.ts", "--listFilesOnly"],
            false,
        ),
        (vec!["tsc", "-p", "."], true),
    ] {
        let plan = analyze(&argv, Some("/work"));
        assert!(
            plan.effects
                .iter()
                .any(|e| e.operation.0 == "filesystem.read"),
            "{argv:?}"
        );
        assert_eq!(
            plan.effects
                .iter()
                .any(|e| e.operation.0 == "filesystem.write"),
            writes,
            "{argv:?}"
        );
        assert!(
            !plan
                .boundaries
                .iter()
                .any(|b| b.reason.as_str() == "unmodeled_command"),
            "{argv:?}"
        );
    }
    for argv in [
        &["tsc", "--outDir", "./dist", "./src.ts", "--ALL"][..],
        &["tsc", "-aLl", "--outDir", "./dist", "./src.ts"],
        &["tsc", "--all", "false", "-all", "./src.ts"],
        &["tsc", "--all", "false", "--all", "./src.ts"],
        &["tsc", "--inIT", "false", "--ALL"],
    ] {
        let plan = analyze(argv, Some("/work"));
        assert!(
            !plan.effects.iter().any(|effect| matches!(
                effect.operation.as_str(),
                "filesystem.read" | "filesystem.write"
            )),
            "{argv:?}: {:?}",
            plan.effects
        );
    }
    let pytest = analyze(&["pytest", "tests/", "-x", "-q"], Some("/work"));
    assert!(has_effect(&pytest, "filesystem.read", "/work/tests"));
    assert!(
        pytest
            .effects
            .iter()
            .any(|e| e.operation.0 == "process.code_execution")
    );
    let comm = analyze(&["comm", "-12", "left", "right"], Some("/work"));
    assert!(has_effect(&comm, "filesystem.read", "/work/left"));
    assert!(has_effect(&comm, "filesystem.read", "/work/right"));
}

#[test]
fn dolt_config_queries_and_version_do_not_write() {
    for argv in [
        vec!["dolt", "version"],
        vec!["dolt", "config", "--global", "--get", "user.name"],
        vec!["dolt", "config", "--global", "--list"],
    ] {
        let plan = analyze(&argv, Some("/work"));
        assert!(
            !plan
                .effects
                .iter()
                .any(|e| e.operation.0 == "filesystem.write"),
            "{argv:?}"
        );
    }
    let local = analyze(
        &["dolt", "config", "--local", "--add", "user.name", "Test"],
        Some("/work"),
    );
    assert!(has_effect(&local, "filesystem.write", "/work/.dolt"));
    let global = analyze(
        &["dolt", "config", "--global", "--add", "user.name", "Test"],
        Some("/work"),
    );
    let resource = &global
        .effects
        .iter()
        .find(|e| e.operation.0 == "filesystem.write")
        .unwrap()
        .resource;
    let json = serde_json::to_string(resource).unwrap();
    assert!(json.contains("HOME") && json.contains(".dolt"));
    assert!(!has_effect(&global, "filesystem.write", "/work/.dolt"));
}

// Package mutations must survive subcommand selection, while unsupported verbs
// must not invent downloads, writes, deletes, or service effects.
#[test]
fn brew_subcommand_effects_and_unknown_boundary() {
    for (command, operation) in [
        ("install", "filesystem.write"),
        ("reinstall", "filesystem.write"),
        ("upgrade", "filesystem.write"),
        ("tap", "filesystem.write"),
        ("update", "filesystem.write"),
        ("install-bundler-gems", "filesystem.write"),
        ("bundle", "filesystem.write"),
        ("uninstall", "filesystem.delete"),
        ("untap", "filesystem.delete"),
        ("cleanup", "filesystem.delete"),
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Exec {
                argv: vec!["brew".into(), command.into(), "ripgrep".into()],
                cwd: Some("/work".into()),
                context: HostContext {
                    env: std::collections::BTreeMap::from([(
                        "HOMEBREW_PREFIX".into(),
                        "/opt/homebrew".into(),
                    )]),
                    ..Default::default()
                },
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        assert!(plan.effects.iter().any(|e| e.operation.0 == operation && matches!(&e.resource, ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } } if path == "/opt/homebrew")), "{command}: {:?}", plan.effects);
        if operation == "filesystem.write" {
            assert!(
                plan.effects
                    .iter()
                    .any(|e| e.operation.0 == "network.download")
            );
            assert!(
                plan.boundaries
                    .iter()
                    .any(|b| b.reason == "package_scripts")
            );
        }
    }
    for verb in ["start", "stop"] {
        let plan = analyze(&["brew", "services", verb, "postgresql"], Some("/work"));
        assert!(
            plan.effects
                .iter()
                .any(|e| e.operation.0 == format!("system.service_{verb}"))
        );
    }
    for args in [
        vec!["brew", "frobnicate"],
        vec!["brew", "services", "frobnicate"],
    ] {
        let plan = analyze(&args, Some("/work"));
        assert!(
            plan.boundaries
                .iter()
                .any(|b| b.reason == "unmodeled_subcommand")
        );
        assert!(command_effects(&plan).is_empty());
    }
    for verb in [
        "style",
        "typecheck",
        "audit",
        "readall",
        "config",
        "list",
        "info",
        "deps",
        "--prefix",
        "--cellar",
    ] {
        let plan = analyze(&["brew", verb], Some("/work"));
        assert!(command_effects(&plan).is_empty(), "{verb}");
        assert!(!plan.boundaries.iter().any(|b| b.reason == "unmodeled_subcommand" || b.reason == "unrecognized_arguments"), "{verb}");
    }
}

#[test]
fn builtin_help_and_version_do_not_act_but_separator_operands_do() {
    // BSD getopt, and GNU getopt under POSIXLY_CORRECT, read a help option
    // after an operand as another operand, so only a leading one is inert.
    for (argv, operation, acts) in [
        (vec!["rm", "-rf", "/", "--help"], "filesystem.delete", true),
        (vec!["rm", "-ri", "/", "--vers"], "filesystem.delete", true),
        (vec!["rm", "--h", "-rf", "/"], "filesystem.delete", false),
        (
            vec!["rm", "--version", "/tmp/data"],
            "filesystem.delete",
            false,
        ),
        (
            vec!["rm", "-rf", "--", "/tmp/data", "--help"],
            "filesystem.delete",
            true,
        ),
        (vec!["chmod", "--help", "/"], "filesystem.metadata", false),
        (
            vec!["chmod", "--version", "000", "/"],
            "filesystem.metadata",
            false,
        ),
        (vec!["chmod", "--", "000", "/"], "filesystem.metadata", true),
        (
            vec!["link", "--help", "secret", "alias"],
            "filesystem.create",
            false,
        ),
        (vec!["link", "secret", "alias"], "filesystem.create", true),
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Exec {
                argv: argv.iter().map(|arg| (*arg).to_owned()).collect(),
                cwd: Some("/repo".into()),
                context: Default::default(),
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        assert!(
            plan.boundaries.is_empty(),
            "{argv:?}: {:?}",
            plan.boundaries
        );
        assert_eq!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.0 == operation),
            acts,
            "{argv:?}"
        );
    }
}
