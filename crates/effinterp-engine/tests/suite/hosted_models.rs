use effinterp_engine::Engine;
use effinterp_proto::{
    AttrValue, Effect, HostContext, Plan, ResourceExpr, ResourceIdentity, Subject, validate_plan,
};

fn analyze(argv: &[&str]) -> Plan {
    let plan = Engine::new()
        .analyze(&Subject::Exec {
            argv: argv.iter().map(|arg| (*arg).into()).collect(),
            cwd: Some("/work".into()),
            context: Default::default(),
        })
        .unwrap();
    validate_plan(&plan).unwrap();
    plan
}

#[test]
fn github_release_download_links_the_named_asset_across_unknown_options() {
    use effinterp_proto::{CausalReason, OccurrenceKind, display_resource};

    for position in [1, 2, 7] {
        let mut argv = vec![
            "gh",
            "release",
            "download",
            "v1",
            "--dir=downloads",
            "-p",
            "guide.txt",
        ];
        argv.insert(position, "--example-option");
        let plan = Engine::new()
            .with_causality_detail(true)
            .analyze(&Subject::Exec {
                argv: argv.iter().map(|word| (*word).into()).collect(),
                cwd: Some("/work".into()),
                context: Default::default(),
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        let graph = plan.causality.graph.unwrap();
        let write = graph.nodes.iter().find(|node| matches!(&node.occurrence,
            OccurrenceKind::ResourceInteraction { operation, resource, .. }
            if operation.as_str() == "filesystem.write" && display_resource(resource) == "fs:/work/downloads/guide.txt"
        )).unwrap_or_else(|| panic!("missing named write: {argv:?}"));
        assert!(graph.edges.iter().any(|edge| edge.to == write.id && edge.reason == CausalReason::ResourceTransfer
            && graph.nodes.iter().any(|node| node.id == edge.from && matches!(&node.occurrence,
                OccurrenceKind::ResourceInteraction { operation, .. } if operation.as_str() == "network.download"
            ))), "{argv:?}");
    }
    for output in [
        vec!["--output", "renamed.md"],
        vec!["-O=renamed.md"],
        vec!["-Orenamed.md"],
    ] {
        let mut argv = vec!["gh", "release", "download", "v1", "-pguide.txt"];
        argv.extend(output);
        let plan = analyze(&argv);
        let mut writes = plan
            .effects
            .iter()
            .filter(|effect| effect.operation.as_str() == "filesystem.write");
        assert_eq!(
            display_resource(&writes.next().expect("explicit output").resource),
            "fs:/work/renamed.md"
        );
        assert!(writes.next().is_none(), "{argv:?}");
    }
    let stdout = analyze(&["gh", "release", "download", "v1", "-pguide.txt", "-O-"]);
    assert!(
        stdout
            .effects
            .iter()
            .all(|effect| effect.operation.as_str() != "filesystem.write")
    );
    for options in [
        &["--archive=unknown", "-Orenamed.md"][..],
        &["--archive=zip", "-pguide.txt", "-Orenamed.md"],
        &["-pguide.txt", "-Orenamed.md", "--dir=downloads"],
        &["-pguide.txt", "--clobber", "--skip-existing"],
    ] {
        let mut argv = vec!["gh", "release", "download", "v1"];
        argv.extend_from_slice(options);
        let plan = analyze(&argv);
        assert!(
            plan.effects.iter().all(|effect| !matches!(
                effect.operation.as_str(),
                "network.request" | "network.download" | "filesystem.write"
            )),
            "{argv:?}"
        );
        assert!(
            plan.boundaries
                .iter()
                .any(|gap| gap.reason.as_str() == "unrecognized_arguments"),
            "{argv:?}"
        );
    }
    let help = analyze(&[
        "gh",
        "--example-option",
        "release",
        "download",
        "--help",
        "-p",
        "guide.txt",
    ]);
    assert!(help.effects.iter().all(|effect| !matches!(
        effect.operation.as_str(),
        "network.download" | "filesystem.write"
    )));
}

#[test]
fn github_issue_artifact_output_checks_collisions_and_directory_destinations() {
    use effinterp_engine::{ObservationBudget, ObservationResolver};
    use effinterp_proto::{
        Fact, ObservationOutcome, ObservationQuery, ObservationRefusal, PathFact, PathKind,
        display_resource,
    };
    use std::sync::Arc;

    struct Destinations;
    impl ObservationResolver for Destinations {
        fn observe(&self, query: &ObservationQuery, _: ObservationBudget) -> ObservationOutcome {
            let ObservationQuery::Path { path } = query else {
                return ObservationOutcome::Refused(ObservationRefusal::Unobserved);
            };
            let kind = match path.as_str() {
                "/work/notes.md" => PathKind::File,
                "/work/docs" => PathKind::Directory,
                "/work/new.md" => PathKind::Missing,
                _ => return ObservationOutcome::Refused(ObservationRefusal::Unobserved),
            };
            ObservationOutcome::Path(PathFact {
                entry: path.clone(),
                kind,
                followed: Fact::Unavailable(ObservationRefusal::Unobserved),
                link_text: None,
                executable: None,
                folds_case: None,
            })
        }
    }
    for (args, expected) in [
        (&["--output=notes.md"][..], None),
        (&["--skip-existing", "-Onotes.md"], None),
        (&["--clobber", "-O", "notes.md"], Some("fs:/work/notes.md")),
        (&["--output=new.md"], Some("fs:/work/new.md")),
        (&["--output=docs"], None),
    ] {
        let plan = Engine::new()
            .analyze_with_observations(
                &Subject::Exec {
                    argv: ["gh", "issue", "artifact", "download", "142", "2"]
                        .iter()
                        .chain(args)
                        .map(|arg| (*arg).into())
                        .collect(),
                    cwd: Some("/work".into()),
                    context: HostContext {
                        os_dialect: effinterp_proto::OsDialect::Linux,
                        ..Default::default()
                    },
                },
                None,
                None,
                Some(Arc::new(Destinations)),
            )
            .unwrap();
        validate_plan(&plan).unwrap();
        let writes: Vec<_> = plan
            .effects
            .iter()
            .filter(|e| e.operation.as_str() == "filesystem.write")
            .map(|e| display_resource(&e.resource))
            .collect();
        assert_eq!(writes, expected.into_iter().collect::<Vec<_>>(), "{args:?}");
    }
    let unknown = analyze(&[
        "gh",
        "issue",
        "artifact",
        "download",
        "142",
        "2",
        "--skip-existing",
        "-Onotes.md",
    ]);
    assert!(unknown.boundaries.iter().any(|boundary| {
        boundary
            .domains
            .iter()
            .any(|domain| domain.0 == "filesystem")
            && boundary
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("--skip-existing"))
    }));
}

#[test]
fn github_cli_option_effects_follow_effective_values_and_source_selection() {
    use effinterp_proto::display_resource;

    for method in ["--method=GET", "--method=get", "-XgEt"] {
        let plan = analyze(&["gh", "api", method, "fixture"]);
        assert!(
            plan.effects
                .iter()
                .any(|e| e.operation.as_str() == "network.request"),
            "{method}"
        );
    }
    for argv in [
        &["gh", "issue", "create", "--recover", "draft.json"][..],
        &["gh", "pr", "create", "--recover=draft.json"],
    ] {
        let plan = analyze(argv);
        assert!(
            plan.boundaries.iter().any(|boundary| {
                boundary.affected_resource.as_ref().is_some_and(|path| {
                    display_resource(path) == "fs:/work/draft.json"
                        && boundary
                            .domains
                            .iter()
                            .any(|domain| domain.0 == "filesystem")
                })
            }),
            "{argv:?}"
        );
    }
    for (options, expected) in [
        (vec!["--add", "guide.md"], "fs:/work/guide.md"),
        (vec!["-aoutput.md", "guide.md"], "fs:/work/guide.md"),
        (vec!["-a-"], "fs:/work/-"),
    ] {
        let mut argv = vec!["gh", "gist", "edit", "fixture"];
        argv.extend(options);
        let plan = analyze(&argv);
        let reads = plan
            .effects
            .iter()
            .filter(|e| e.operation.as_str() == "filesystem.read")
            .map(|e| display_resource(&e.resource))
            .collect::<Vec<_>>();
        assert!(reads.iter().any(|read| read == expected), "{argv:?}");
        assert!(
            reads.iter().all(|read| read != "fs:/work/output.md"),
            "{argv:?}"
        );
    }
    let review = analyze(&[
        "gh",
        "pr",
        "review",
        "42",
        "--comment",
        "-Fbackup.md",
        "-F",
        "guide.md",
    ]);
    assert!(
        review
            .effects
            .iter()
            .any(|e| e.operation.as_str() == "filesystem.read"
                && display_resource(&e.resource) == "fs:/work/guide.md")
    );
    assert!(
        review
            .effects
            .iter()
            .all(|e| display_resource(&e.resource) != "fs:/work/backup.md")
    );

    let upgrade = analyze(&[
        "gh",
        "extension",
        "upgrade",
        "--all",
        "--dry-run",
        "--dry-run=false",
    ]);
    assert!(
        upgrade
            .effects
            .iter()
            .any(|e| e.operation.as_str() == "filesystem.write")
    );
    assert!(upgrade.boundaries.iter().all(|gap| {
        gap.detail
            .as_deref()
            .is_none_or(|d| !d.contains("--dry-run"))
    }));

    for (argv, name) in [
        (
            &["gh", "release", "edit", "v1", "--draft=false"][..],
            "--draft",
        ),
        (
            &["gh", "repo", "edit", "fixture/sample", "--enable-issues=0"],
            "--enable-issues",
        ),
        (
            &["gh", "issue", "artifact", "view", "42", "1", "--version=2"],
            "--version",
        ),
        (
            &["gh", "label", "edit", "bug", "--color", "FF0000"],
            "--color",
        ),
    ] {
        assert!(
            analyze(argv)
                .boundaries
                .iter()
                .any(|gap| gap.detail.as_deref().is_some_and(|d| d.contains(name))),
            "{argv:?}"
        );
    }
    let unset = analyze(&["gh", "repo", "set-default", "-u"]);
    assert!(
        unset
            .effects
            .iter()
            .all(|e| e.operation.as_str() != "network.upload")
    );
    assert!(
        unset
            .boundaries
            .iter()
            .any(|gap| gap.domains.iter().any(|d| d.0 == "git")
                && gap.detail.as_deref().is_some_and(|d| d.contains("--unset")))
    );
    let dash = analyze(&["gh", "codespace", "select", "--file", "-"]);
    assert!(
        dash.effects
            .iter()
            .any(|e| e.operation.as_str() == "filesystem.write"
                && display_resource(&e.resource) == "fs:/work/-")
    );
}

#[test]
fn platform_information_and_previews_suppress_cloud_deletes() {
    for (argv, deletes) in [
        (vec!["modal", "-h", "volume", "delete", "fixture"], false),
        (vec!["modal", "volume", "delete", "fixture", "-h"], false),
        (
            vec![
                "modal",
                "--profile",
                "fixture",
                "--version",
                "volume",
                "delete",
                "fixture",
            ],
            false,
        ),
        (
            vec!["modal", "volume", "delete", "fixture", "--version"],
            true,
        ),
        (
            vec!["modal", "volume", "delete", "fixture", "--env", "-h"],
            true,
        ),
        (vec!["wrangler", "delete", "fixture", "--dryRun"], false),
        (
            vec![
                "wrangler",
                "--unknown",
                "delete",
                "fixture",
                "--dryRun",
                "true",
            ],
            false,
        ),
        (
            vec!["wrangler", "delete", "fixture", "--dryRun=false"],
            true,
        ),
        (
            vec!["wrangler", "delete", "fixture", "--dry-run", "--no-dryRun"],
            true,
        ),
        (
            vec![
                "wrangler",
                "delete",
                "fixture",
                "--dry-run=false",
                "--dryRun=true",
            ],
            false,
        ),
    ] {
        let plan = analyze(&argv);
        assert_eq!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.as_str() == "cloud.resource.delete"),
            deletes,
            "{argv:?}",
        );
    }
}

#[test]
fn turso_selects_its_shell_before_the_option_terminator() {
    for (command, executes) in [
        (&["--", "db", "shell"][..], false),
        (&["db", "--", "shell"][..], false),
        (&["db", "shell", "--"][..], true),
        (&["db", "shell", "--unknown"][..], true),
    ] {
        let mut argv = vec!["turso"];
        argv.extend_from_slice(command);
        argv.extend(["fixture", "DROP TABLE sample"]);
        let plan = analyze(&argv);
        assert_eq!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.as_str() == "database.schema_drop"),
            executes,
            "{argv:?}",
        );
    }
}

fn deletions(plan: &Plan) -> Vec<&Effect> {
    plan.effects
        .iter()
        .filter(|effect| {
            effect.attributes.get("delete") == Some(&AttrValue::Bool(true))
                && effect.attributes.contains_key("hosted_provider")
        })
        .collect()
}

#[test]
fn hosted_deletions_preserve_kind_target_scope_and_unknown_endpoint() {
    for (argv, provider, kind, object, target, scope) in [
        (
            vec!["gh", "repo", "delete", "owner/repo", "--yes"],
            "github",
            "repository",
            "repository",
            Some("owner/repo"),
            "repository",
        ),
        (
            vec!["gh", "repo", "delete"],
            "github",
            "repository",
            "repository",
            None,
            "repository",
        ),
        (
            vec!["glab", "project", "delete", "group/repo", "-y"],
            "gitlab",
            "repository",
            "repository",
            Some("group/repo"),
            "repository",
        ),
        (
            vec!["glab", "repo", "delete"],
            "gitlab",
            "repository",
            "repository",
            None,
            "repository",
        ),
        (
            vec!["gh", "release", "delete", "v1", "--cleanup-tag", "-y"],
            "github",
            "resource",
            "release",
            Some("v1"),
            "repository",
        ),
        (
            vec!["glab", "release", "delete", "v1", "--with-tag"],
            "gitlab",
            "resource",
            "release",
            Some("v1"),
            "repository",
        ),
        (
            vec!["gh", "secret", "delete", "TOKEN", "--org", "team"],
            "github",
            "resource",
            "secret",
            Some("TOKEN"),
            "organization",
        ),
        (
            vec!["gh", "secret", "remove", "TOKEN", "--user"],
            "github",
            "resource",
            "secret",
            Some("TOKEN"),
            "user",
        ),
        (
            vec![
                "gh",
                "variable",
                "remove",
                "KEY",
                "--env",
                "prod",
                "-R",
                "owner/repo",
            ],
            "github",
            "resource",
            "variable",
            Some("KEY"),
            "environment",
        ),
        (
            vec!["glab", "variable", "delete", "KEY", "--group", "team"],
            "gitlab",
            "resource",
            "variable",
            Some("KEY"),
            "group",
        ),
        (
            vec!["glab", "variable", "remove", "KEY"],
            "gitlab",
            "resource",
            "variable",
            Some("KEY"),
            "repository",
        ),
        (
            vec![
                "gh",
                "cache",
                "delete",
                "cache-key",
                "--ref",
                "refs/heads/main",
            ],
            "github",
            "resource",
            "cache",
            Some("cache-key"),
            "repository",
        ),
        (
            vec!["gh", "cache", "delete", "--all"],
            "github",
            "resource",
            "cache",
            None,
            "repository",
        ),
        (
            vec!["gh", "cache", "delete", "--all", "--succeed-on-no-caches"],
            "github",
            "resource",
            "cache",
            None,
            "repository",
        ),
        (
            vec!["gh", "ssh-key", "delete", "42", "-y"],
            "github",
            "resource",
            "ssh_key",
            Some("42"),
            "user",
        ),
        (
            vec!["glab", "ssh-key", "delete", "42"],
            "gitlab",
            "resource",
            "ssh_key",
            Some("42"),
            "user",
        ),
        (
            vec!["glab", "ssh-key", "delete", "--page", "2"],
            "gitlab",
            "resource",
            "ssh_key",
            None,
            "user",
        ),
    ] {
        let plan = analyze(&argv);
        let effects = deletions(&plan);
        assert_eq!(effects.len(), 1, "{argv:?}");
        let effect = effects[0];
        let audited_direct = argv.windows(2).any(|pair| {
            matches!(
                pair,
                ["gh", "repo"]
                    | ["gh", "release"]
                    | ["glab", "repo"]
                    | ["glab", "project"]
                    | ["glab", "release"]
                    | ["glab", "ssh-key"]
                    | ["gh", "ssh-key"]
            )
        });
        let exact_delete = audited_direct || matches!(object, "secret" | "cache" | "variable");
        assert_eq!(
            effect.operation.0,
            if exact_delete {
                "network.delete_request"
            } else {
                "network.upload"
            },
            "{argv:?}"
        );
        let confirmed = audited_direct
            && matches!(object, "repository" | "release" | "ssh_key")
            && argv.iter().any(|arg| matches!(*arg, "--yes" | "-y"));
        let must_request = confirmed
            || matches!(object, "secret" | "variable")
            || (object == "cache" && !argv.contains(&"--succeed-on-no-caches"))
            || (object == "ssh_key" && provider == "gitlab" && target.is_some());
        assert_eq!(
            effect.modality,
            if must_request {
                effinterp_proto::Modality::MustOnSuccess
            } else {
                effinterp_proto::Modality::May
            },
            "{argv:?}"
        );
        assert!(
            matches!(&effect.resource, ResourceExpr::Unresolved { family } if family.0 == "network"),
            "{argv:?}: {:?}",
            effect.resource
        );
        for (key, value) in [
            ("method", "DELETE"),
            ("hosted_provider", provider),
            ("hosted_target_kind", kind),
            ("hosted_object_kind", object),
            ("hosted_scope", scope),
        ] {
            assert_eq!(
                effect.attributes.get(key),
                Some(&AttrValue::String(value.into())),
                "{argv:?}: {key}"
            );
        }
        assert_eq!(
            effect.attributes.get("hosted_target"),
            target
                .map(|target| AttrValue::String(target.into()))
                .as_ref(),
            "{argv:?}"
        );
        for (flag, key) in [
            ("--org", "hosted_organization"),
            ("--env", "hosted_environment"),
            ("--scope", "hosted_environment"),
            ("--group", "hosted_group"),
            ("-R", "hosted_repository"),
            ("--ref", "hosted_ref"),
        ] {
            if let Some(index) = argv.iter().position(|arg| *arg == flag) {
                assert_eq!(
                    effect.attributes.get(key),
                    Some(&AttrValue::String(argv[index + 1].into())),
                    "{argv:?}"
                );
            }
        }
    }
}

#[test]
fn hosted_repository_selectors_and_global_overrides_preserve_exact_requests() {
    for (target, repository, repo_override) in [
        (
            "https://github.com/owner/project/issues/42",
            "owner/project",
            "other/repository",
        ),
        (
            "http://github.example.com/team/project/issues/42?tab=comments#issuecomment-1",
            "team/project",
            "bare-name",
        ),
        (
            "https://github.com/owner/project.git/issues/42",
            "owner/project.git",
            "other/repository",
        ),
        (
            "https://github.com/owner/project/pull/42",
            "owner/project",
            "ignored/override",
        ),
        (
            "https://github.com/owner/project/issues/42/",
            "owner/project",
            "ignored/override",
        ),
        (
            "https://github.com/owner/project/issues/42/comments",
            "owner/project",
            "ignored/override",
        ),
        (
            "https://github.com/issues/pull.git/issues/42/comments",
            "issues/pull.git",
            "ignored/override",
        ),
        (
            "HTTPS://github.com/owner/project.git/issues/42",
            "owner/project.git",
            "ignored/override",
        ),
    ] {
        let plan = analyze(&["gh", "issue", "delete", target, "-R", repo_override]);
        let effects = deletions(&plan);
        assert_eq!(effects.len(), 1, "{target}");
        let effect = effects[0];
        assert_eq!(effect.operation.as_str(), "network.delete_request");
        assert_eq!(
            effect.request_assurance,
            effinterp_proto::RequestAssurance::Exact
        );
        assert_eq!(effect.modality, effinterp_proto::Modality::MustOnSuccess);
        for (key, value) in [
            ("hosted_object_kind", "issue"),
            ("hosted_target", target),
            ("hosted_repository", repository),
        ] {
            assert_eq!(
                effect.attributes.get(key),
                Some(&AttrValue::String(value.into())),
                "{target}: {key}"
            );
        }
        assert!(
            plan.boundaries.is_empty(),
            "{target}: {:?}",
            plan.boundaries
        );
    }

    for target in [
        "github.example.com/owner/project",
        "localhost:9/owner/project",
        "[::1]/owner/project",
        "bücher.invalid/owner/project",
        "bücher.invalid:9/owner/project",
        "[::ffff:127.0.0.1]:9/owner/project",
        "[fe80::1%25lo]:9/owner/project",
        "bu\u{0308}cher.invalid/owner/project",
        "हिन्दी.invalid/owner/project",
        "শক্তি.invalid/owner/project",
        "தமிழ்.invalid/owner/project",
        "ಕನ್ನಡ.invalid/owner/project",
        "శక్తి.invalid/owner/project",
        "[fe80::1%25%6Co]:9/owner/project",
        // The remote-URL forms the selector also takes.
        "https://github.com/owner/project",
        "http://github.example.com/owner/project.git",
        "ssh://git@github.example.com:22/owner/project",
        "git+https://github.example.com/owner/project",
        "git@github.example.com:owner/project.git",
    ] {
        let plan = analyze(&["gh", "repo", "delete", target, "--yes"]);
        let effects = deletions(&plan);
        assert_eq!(effects.len(), 1, "{target}");
        assert_eq!(
            effects[0].request_assurance,
            effinterp_proto::RequestAssurance::Exact,
            "{target}"
        );
        assert_eq!(
            effects[0].modality,
            effinterp_proto::Modality::MustOnSuccess,
            "{target}"
        );
    }

    for target in [
        "https://github.com/owner/project/extra",
        "https://github.com/owner",
        "https:///owner/project",
        "ftp://github.example.com/owner/project",
        "git@github.example.com",
        "owner/project/extra/more",
    ] {
        let plan = analyze(&["gh", "repo", "delete", target, "--yes"]);
        assert!(deletions(&plan).is_empty(), "{target}");
        assert!(
            plan.boundaries
                .iter()
                .any(|boundary| boundary.reason.as_str() == "unrecognized_arguments"),
            "{target}: {:?}",
            plan.boundaries
        );
    }

    for argv in [
        vec!["gh", "repo", "delete", "owner/project", "--confirm=1"],
        vec!["glab", "repo", "delete", "group/project", "-y=T"],
        vec!["glab", "repo", "delete", "-R", "group/project", "-y"],
        vec![
            "glab",
            "repo",
            "delete",
            "group/project",
            "-yRother/project",
        ],
    ] {
        let plan = analyze(&argv);
        let effects = deletions(&plan);
        assert_eq!(effects.len(), 1, "{argv:?}");
        assert_eq!(
            effects[0].request_assurance,
            effinterp_proto::RequestAssurance::Exact,
            "{argv:?}"
        );
        assert_eq!(
            effects[0].modality,
            effinterp_proto::Modality::MustOnSuccess,
            "{argv:?}"
        );
    }
}

#[test]
fn gh_confirmed_symbolic_repository_deletion_keeps_bounded_targets() {
    let plan = Engine::new()
        .analyze(&Subject::Shell {
            source: r#"gh repo delete "$REPOSITORY" --yes"#.into(),
            cwd: Some("/work".into()),
            context: Default::default(),
        })
        .unwrap();
    validate_plan(&plan).unwrap();

    let effects = deletions(&plan);
    assert_eq!(effects.len(), 1);
    assert_eq!(
        effects[0].request_assurance,
        effinterp_proto::RequestAssurance::Exact
    );
    assert_eq!(
        effects[0].modality,
        effinterp_proto::Modality::MustOnSuccess
    );
    let ResourceExpr::Union { alternatives } = &effects[0].resource else {
        panic!("unexpected repository targets: {:?}", effects[0].resource);
    };
    assert!(alternatives.iter().any(
        |target| matches!(target, ResourceExpr::Environment { name } if name == "REPOSITORY")
    ));
    assert!(alternatives.iter().any(|target| matches!(
        target,
        ResourceExpr::Concrete {
            identity: ResourceIdentity::NetworkEndpoint { host, path: None, .. }
        } if host == "github.com"
    )));
    assert!(plan.boundaries.iter().all(|boundary| {
        boundary.reason.as_str() != "unrecognized_arguments"
            || !boundary.domains.iter().any(|domain| domain.0 == "network")
    }));

    let plan = Engine::new()
        .analyze(&Subject::Shell {
            source: r#"gh repo delete "$REPOSITORY" --yes"#.into(),
            cwd: Some("/work".into()),
            context: HostContext {
                env_unset: ["REPOSITORY".into()].into_iter().collect(),
                ..Default::default()
            },
        })
        .unwrap();
    validate_plan(&plan).unwrap();

    let effects = deletions(&plan);
    assert_eq!(effects.len(), 1);
    assert_eq!(
        effects[0].request_assurance,
        effinterp_proto::RequestAssurance::Exact
    );
    assert_eq!(
        effects[0].modality,
        effinterp_proto::Modality::MustOnSuccess
    );
    assert!(matches!(
        &effects[0].resource,
        ResourceExpr::Concrete {
            identity: ResourceIdentity::NetworkEndpoint { host, path: None, .. }
        } if host == "github.com"
    ));
    assert!(plan.boundaries.iter().all(|boundary| {
        boundary.reason.as_str() != "unrecognized_arguments"
            || !boundary.domains.iter().any(|domain| domain.0 == "network")
    }));

    let unconfirmed = analyze(&["gh", "repo", "delete", ""]);
    assert!(unconfirmed.boundaries.iter().any(|boundary| {
        boundary.reason.as_str() == "unrecognized_arguments"
            && boundary.domains.iter().any(|domain| domain.0 == "network")
    }));
}

#[test]
fn hosted_negative_controls_do_not_claim_deletion() {
    let long_key = "A".repeat(256);
    for argv in [
        vec!["glab", "variable", "delete", &long_key],
        vec!["gh", "release", "delete", "v1", "--repo", "bare-name"],
        vec!["glab", "ssh-key", "delete", "42", "--page", "08"],
        vec!["gh", "repo", "delete", ""],
        vec!["gh", "repo", "delete", "owner//repo"],
        vec!["gh", "repo", "delete", "host/owner/repo/extra"],
        vec![
            "gh",
            "repo",
            "delete",
            "localhost:65536/owner/repo",
            "--yes",
        ],
        vec!["gh", "repo", "delete", "[::1/owner/repo", "--yes"],
        vec![
            "gh",
            "repo",
            "delete",
            "[fe80::1%25%ZZ]/owner/repo",
            "--yes",
        ],
        vec!["glab", "repo", "delete", ""],
        vec!["glab", "repo", "delete", "group//repo"],
        vec!["gh", "release", "delete", ""],
        vec!["gh", "release", "delete", "bad tag"],
        vec!["gh", "release", "delete", "v1..2"],
        vec!["glab", "release", "delete", "v1.lock"],
        vec!["glab", "release", "delete", ""],
        vec!["gh", "secret", "delete", ""],
        vec!["gh", "variable", "delete", "KEY", "--env="],
        vec!["gh", "secret", "delete", "KEY", "--org="],
        vec!["glab", "variable", "delete", ""],
        vec!["glab", "variable", "delete", "invalid-key"],
        vec![
            "glab", "variable", "delete", "KEY", "--group", "team", "--scope", "prod",
        ],
        vec!["gh", "cache", "delete", ""],
        vec!["gh", "cache", "delete", "42", "--ref", "refs/heads/main"],
        vec!["gh", "cache", "delete", "+42", "--ref", "refs/heads/main"],
        vec!["gh", "ssh-key", "delete", ""],
        vec!["gh", "ssh-key", "delete", "invalid"],
        vec!["gh", "ssh-key", "delete", "0"],
        vec!["gh", "issue", "delete", "https:///owner/project/issues/42"],
        vec![
            "gh",
            "issue",
            "delete",
            "ftp://github.com/owner/project/issues/42",
        ],
        vec![
            "gh",
            "issue",
            "delete",
            "https://github.com/owner/project/issue/42",
        ],
        vec![
            "gh",
            "issue",
            "delete",
            "https://github.com/owner/project/issues/invalid",
        ],
        vec![
            "gh",
            "issue",
            "delete",
            "https://github.com/owner/project/issues/-42",
        ],
        vec![
            "gh",
            "issue",
            "delete",
            "https://github.com/owner/project/issues/42%ZZ",
        ],
        vec!["glab", "ssh-key", "delete", "--", "-1"],
        vec!["glab", "ssh-key", "delete", ""],
        vec!["glab", "ssh-key", "delete", "invalid"],
        vec!["glab", "ssh-key", "delete", "42", "--page", "invalid"],
        vec!["gh", "release", "delete", "v1", "--repo", "owner/"],
        vec!["gh", "repo", "delete", "owner/repo", "--help"],
        vec!["glab", "project", "delete", "group/repo", "-h"],
        vec!["glab", "repo", "delete", "group/repo", "--with-tag=false"],
        vec!["gh", "release", "delete"],
        vec!["gh", "repo", "delete", "first", "second"],
        vec![
            "gh", "secret", "delete", "KEY", "--org", "team", "--env", "prod",
        ],
        vec!["gh", "secret", "delete", "KEY", "--app", "unknown"],
        vec![
            "gh", "secret", "delete", "KEY", "--user", "--app", "actions",
        ],
        vec!["gh", "secret", "delete", "KEY", "--org"],
        vec!["gh", "cache", "delete"],
        vec!["gh", "cache", "delete", "--all=false"],
        vec!["gh", "cache", "delete", "key", "--all"],
        vec!["gh", "cache", "delete", "key", "--succeed-on-no-caches"],
        vec!["glab", "secret", "delete", "KEY"],
        vec!["glab", "cache", "delete", "--all"],
        vec!["gh", "project", "delete", "1"],
        vec![
            "gh",
            "--example-option",
            "api",
            "--help",
            "-X",
            "DELETE",
            "repos/o/r",
        ],
        vec![
            "gh",
            "repo",
            "delete",
            "owner/repo",
            "--repo",
            "another/repo",
        ],
    ] {
        let plan = analyze(&argv);
        assert!(deletions(&plan).is_empty(), "{argv:?}");
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.0 == "artifact.delete"),
            "{argv:?}"
        );
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.0 == "network.upload"),
            "{argv:?}"
        );
    }
    for source in [
        r#"gh repo delete "$TARGET""#,
        r#"gh repo delete owner/repo --yes="$CONFIRM""#,
        r#"gh release delete "$TAG" --yes"#,
        r#"gh release delete v1 --cleanup-tag="$CLEANUP""#,
        r#"gh secret delete "$NAME" --org team"#,
        r#"glab project delete "$PROJECT" --yes"#,
        r#"glab variable delete KEY --scope "$SCOPE""#,
        r#"gh cache delete --all="$ALL""#,
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/work".into()),
                context: Default::default(),
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        assert!(deletions(&plan).is_empty(), "{source}");
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.0 == "network.upload"),
            "{source}"
        );
        assert!(
            plan.boundaries
                .iter()
                .any(|boundary| boundary.reason.as_str() == "unrecognized_arguments"),
            "{source}"
        );
    }
    let plan = analyze(&[
        "gh",
        "release",
        "delete",
        "v1",
        "--yes",
        "--yes=false",
        "--cleanup-tag",
        "--cleanup-tag=false",
        "--help=false",
    ]);
    let effects = deletions(&plan);
    assert_eq!(effects.len(), 1);
    for key in ["confirmation_requested", "cleanup_tag"] {
        assert_eq!(
            effects[0].attributes.get(key),
            Some(&AttrValue::Bool(false)),
            "{key}"
        );
    }
    let plan = analyze(&["gh", "cache", "delete", "--all=false", "--all"]);
    let effects = deletions(&plan);
    assert_eq!(effects.len(), 1);
    assert_eq!(
        effects[0].attributes.get("all"),
        Some(&AttrValue::Bool(true))
    );

    // gh defines a persistent long help flag without a shorthand. The
    // pflag implicit -h exits immediately, even with an attached value.
    for option in ["-h", "-h=false", "-ih"] {
        let plan = analyze(&["gh", "api", option, "-X", "DELETE", "repos/owner/project"]);
        assert!(deletions(&plan).is_empty(), "{option}");
    }

    // pflag refuses an option value it cannot parse and an option the command
    // does not define, but the model's option list may lag the CLI's, so a
    // refused option keeps the deletion the other words request.
    for argv in [
        vec![
            "gh",
            "api",
            "-i=maybe",
            "-X",
            "DELETE",
            "repos/owner/project",
        ],
        vec!["gh", "issue", "delete", "42", "--unknown"],
        vec!["gh", "repo", "delete", "owner/repo", "--dry-run"],
        vec!["glab", "release", "delete", "v1", "--unknown"],
    ] {
        let plan = analyze(&argv);
        assert!(!deletions(&plan).is_empty(), "{argv:?}");
        assert!(
            plan.boundaries
                .iter()
                .any(|boundary| boundary.reason.as_str() == "unrecognized_arguments"),
            "{argv:?}"
        );
    }
}

#[test]
fn hosted_api_delete_routes_keep_repository_and_resource_identity_distinct() {
    for hostname in [
        "localhost",
        "ghe.example",
        "GHE-1.example.",
        "127.0.0.1",
        "bücher.example",
        "bu\u{0308}cher.example",
        "हिन्दी.example",
        "শক্তি.example",
        "தமிழ்.example",
        "ಕನ್ನಡ.example",
        "శక్తి.example",
    ] {
        let plan = analyze(&[
            "gh",
            "api",
            "--hostname",
            hostname,
            "-X",
            "DELETE",
            "repos/owner/project",
        ]);
        let effects = deletions(&plan);
        assert_eq!(effects.len(), 1, "{hostname}");
        assert_eq!(
            effects[0].modality,
            effinterp_proto::Modality::MustOnSuccess
        );
        assert_eq!(
            effects[0].request_assurance,
            effinterp_proto::RequestAssurance::Exact
        );
    }
    for (argv, provider, target_kind, object_kind) in [
        (
            vec!["gh", "api", "-X", "DELETE", "repos/owner/project"],
            "github",
            "repository",
            "repository",
        ),
        (
            vec!["gh", "api", "-X", "DELETE", "/repos/owner/project"],
            "github",
            "repository",
            "repository",
        ),
        (
            vec![
                "gh",
                "api",
                "--hostname",
                "ghe.example",
                "--silent",
                "--method=delete",
                "repos/owner/project?audit=true",
            ],
            "github",
            "repository",
            "repository",
        ),
        (
            vec!["gh", "api", "-X", "DELETE", "repos/owner/project#/issues"],
            "github",
            "repository",
            "repository",
        ),
        (
            vec!["gh", "api", "-iXDELETE", "repos/owner/project"],
            "github",
            "repository",
            "repository",
        ),
        (
            vec!["gh", "api", "-i=false", "-XDELETE", "repos/owner/project"],
            "github",
            "repository",
            "repository",
        ),
        (
            vec!["gh", "api", "-iiX", "DELETE", "repos/owner/project"],
            "github",
            "repository",
            "repository",
        ),
        (
            vec![
                "gh",
                "api",
                "-ip",
                "corsair",
                "-X",
                "DELETE",
                "repos/owner/project",
            ],
            "github",
            "repository",
            "repository",
        ),
        (
            vec!["gh", "api", "--method=delete", "repos/{owner}/{repo}"],
            "github",
            "repository",
            "repository",
        ),
        (
            vec![
                "gh",
                "api",
                "--hostname",
                "ghe.example",
                "--silent",
                "--method=delete",
                "repos/owner/project",
            ],
            "github",
            "repository",
            "repository",
        ),
        (
            vec![
                "gh",
                "api",
                "--paginate=false",
                "-X",
                "DELETE",
                "repos/owner/project",
            ],
            "github",
            "repository",
            "repository",
        ),
        (
            vec!["gh", "api", "-X", "DELETE", "repos/owner/project/hooks/123"],
            "github",
            "resource",
            "api_resource",
        ),
        (
            vec!["gh", "api", "-X", "DELETE", "gists/0123456789abcdef"],
            "github",
            "resource",
            "api_resource",
        ),
        (
            vec!["glab", "api", "projects/123", "-X", "DELETE"],
            "gitlab",
            "repository",
            "repository",
        ),
        (
            vec!["glab", "api", "-X", "DELETE", "/projects/123"],
            "gitlab",
            "repository",
            "repository",
        ),
        (
            vec![
                "glab",
                "api",
                "--method",
                "DELETE",
                "/projects/group%2Fproject?hard_delete=true",
            ],
            "gitlab",
            "repository",
            "repository",
        ),
        (
            vec!["glab", "api", "-X", "DELETE", "projects/123#anything"],
            "gitlab",
            "repository",
            "repository",
        ),
        (
            vec!["glab", "api", "-X", "DELETE", "projects/:namespace/:repo"],
            "gitlab",
            "repository",
            "repository",
        ),
        (
            vec![
                "glab",
                "api",
                "-X",
                "DELETE",
                "projects/:group/:namespace/:repo",
            ],
            "gitlab",
            "repository",
            "repository",
        ),
        (
            vec!["glab", "api", "-iXDELETE", "projects/123"],
            "gitlab",
            "repository",
            "repository",
        ),
        (
            vec![
                "glab",
                "api",
                "-iRother/project",
                "-X",
                "DELETE",
                "projects/123",
            ],
            "gitlab",
            "repository",
            "repository",
        ),
        (
            vec!["glab", "api", "--silent", "-X", "DELETE", "projects/123"],
            "gitlab",
            "repository",
            "repository",
        ),
        (
            vec![
                "glab",
                "api",
                "--method",
                "DELETE",
                "projects/group%2Fproject",
            ],
            "gitlab",
            "repository",
            "repository",
        ),
        (
            vec![
                "glab",
                "api",
                "-X",
                "DELETE",
                "projects/123/variables/DEPLOY_ENV",
            ],
            "gitlab",
            "resource",
            "api_resource",
        ),
    ] {
        let plan = analyze(&argv);
        let effects = deletions(&plan);
        assert_eq!(effects.len(), 1, "{argv:?}");
        let effect = effects[0];
        assert_eq!(effect.operation.0, "network.delete_request");
        assert_eq!(
            effect.modality,
            effinterp_proto::Modality::MustOnSuccess,
            "{argv:?}"
        );
        assert_eq!(
            effect.attributes.get("method"),
            Some(&AttrValue::String("DELETE".into())),
            "{argv:?}"
        );
        for (key, value) in [
            ("hosted_provider", provider),
            ("hosted_target_kind", target_kind),
            ("hosted_object_kind", object_kind),
        ] {
            assert_eq!(
                effect.attributes.get(key),
                Some(&AttrValue::String(value.into())),
                "{argv:?}: {key}"
            );
        }
    }
    for template in [
        "}}",
        "{{.name}}",
        "{{\"literal\"}}",
        "{{$item := .}}{{$item}}",
        "{{$é := .}}{{$é}}",
        "{{printf \"%c\" 'a'}}",
        "{{replace \"a\" \"b\" \"a\"}}",
        "{{range $i, $v := .}}{{$v}}{{end}}",
        "{{range .}}{{break}}{{end}}",
        "{{1_000}}",
        "{{0x1.fp2}}",
        "{{1+2i}}",
    ] {
        let plan = analyze(&[
            "gh",
            "api",
            "--template",
            template,
            "-X",
            "DELETE",
            "repos/owner/project",
        ]);
        let effects = deletions(&plan);
        assert_eq!(effects.len(), 1, "{template}");
        assert_eq!(
            effects[0].request_assurance,
            effinterp_proto::RequestAssurance::Exact,
            "{template}"
        );
    }
    for argv in [
        [
            "gh",
            "api",
            "-F",
            "ref={branch}",
            "-X",
            "DELETE",
            "repos/owner/project",
        ],
        [
            "glab",
            "api",
            "-F",
            "audit=true",
            "-X",
            "DELETE",
            "projects/123",
        ],
        [
            "glab",
            "api",
            "-F",
            "data=[1,true,\"audit\"]",
            "-X",
            "DELETE",
            "projects/123",
        ],
        [
            "glab",
            "api",
            "-F",
            "data=null",
            "-X",
            "DELETE",
            "projects/123",
        ],
        [
            "glab",
            "api",
            "-f",
            "data={\"audit\":true}",
            "-X",
            "DELETE",
            "projects/123",
        ],
    ] {
        assert_eq!(deletions(&analyze(&argv)).len(), 1, "{argv:?}");
    }
}

#[test]
fn hosted_api_delete_routes_distinguish_assurance_and_reject_invalid_controls() {
    for hostname in [
        "",
        "bad#host",
        "bad host",
        "bad:443",
        "bad@host",
        "bad?host",
        "bad..host",
        "\u{200d}.example",
    ] {
        let plan = analyze(&[
            "gh",
            "api",
            "--hostname",
            hostname,
            "-X",
            "DELETE",
            "repos/owner/project",
        ]);
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.0.starts_with("network.")),
            "{hostname}"
        );
        assert!(
            plan.boundaries.iter().any(|boundary| {
                boundary.reason.as_str() == "unrecognized_arguments"
                    && boundary
                        .detail
                        .as_deref()
                        .is_some_and(|detail| detail.contains("hostname"))
            }),
            "{hostname}"
        );
    }
    // A hostname holding a slash is refused while the flags are validated, so
    // there is no request to route and nothing left unresolved.
    for hostname in ["bad/host", "bad/host/extra"] {
        let plan = analyze(&[
            "gh",
            "api",
            "--hostname",
            hostname,
            "-X",
            "DELETE",
            "repos/owner/project",
        ]);
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.0.starts_with("network.")),
            "{hostname}"
        );
        assert!(
            plan.boundaries.is_empty(),
            "{hostname}: {:?}",
            plan.boundaries
        );
    }
    for argv in [
        vec!["gh", "api", "-X", "DELETE", "repos/owner/project/issues/42"],
        vec!["glab", "api", "-X", "DELETE", "projects/group/project"],
    ] {
        let plan = analyze(&argv);
        let effects = deletions(&plan);
        assert_eq!(effects.len(), 1, "{argv:?}");
        assert_eq!(
            effects[0].request_assurance,
            effinterp_proto::RequestAssurance::Conservative,
            "{argv:?}"
        );
    }
    for argv in [
        vec![
            "gh",
            "api",
            "--paginate",
            "-X",
            "DELETE",
            "repos/owner/project",
        ],
        vec!["glab", "api", "--paginate", "-X", "DELETE", "projects/123"],
        vec![
            "gh",
            "api",
            "-H",
            "Accept: application/vnd.github+json",
            "-X",
            "DELETE",
            "repos/owner/project",
        ],
        vec![
            "glab",
            "api",
            "-H",
            "Content-Length: 0",
            "-X",
            "DELETE",
            "projects/123",
        ],
        vec![
            "glab",
            "api",
            "--output",
            "ndjson",
            "-X",
            "DELETE",
            "projects/123",
        ],
        vec![
            "glab",
            "api",
            "--paginate=false",
            "--input",
            "/dev/null",
            "-X",
            "DELETE",
            "projects/123",
        ],
        // An empty field name is a query parameter glab sends like any other.
        vec![
            "glab",
            "api",
            "-F",
            "=value",
            "-X",
            "DELETE",
            "projects/123",
        ],
        vec![
            "gh",
            "api",
            "-f",
            "a=1",
            "-f",
            "a=2",
            "-X",
            "DELETE",
            "repos/owner/project",
        ],
    ] {
        let plan = analyze(&argv);
        let effects = deletions(&plan);
        assert_eq!(effects.len(), 1, "{argv:?}");
        assert_eq!(
            effects[0].request_assurance,
            effinterp_proto::RequestAssurance::Exact,
            "{argv:?}"
        );
    }
    // Options the tool refuses while validating flags: no request is made, and
    // nothing about the invocation is left unresolved.
    for argv in [
        // Standard input is one stream, so a second form field reading it is
        // refused before any part of the body is written.
        vec![
            "glab",
            "api",
            "--form",
            "first=@-",
            "--form",
            "second=@-",
            "-X",
            "DELETE",
            "projects/123",
        ],
        // A field value the command reads as JSON and cannot: it never reaches
        // the request. An object, a nested array, a null element and two names
        // addressing one parameter have no query-string rendering, so a query
        // method refuses those too.
        vec![
            "glab",
            "api",
            "-F",
            "data={",
            "-X",
            "DELETE",
            "projects/123",
        ],
        vec![
            "glab",
            "api",
            "-F",
            "data={\"audit\":true}",
            "-X",
            "DELETE",
            "projects/123",
        ],
        vec![
            "glab",
            "api",
            "-F",
            "data=[null]",
            "-X",
            "DELETE",
            "projects/123",
        ],
        vec![
            "glab",
            "api",
            "-F",
            "data=[[1]]",
            "-X",
            "DELETE",
            "projects/123",
        ],
        vec![
            "glab",
            "api",
            "-F",
            "data=[{\"audit\":true}]",
            "-X",
            "DELETE",
            "projects/123",
        ],
        vec![
            "glab",
            "api",
            "-f",
            "ids[]=1",
            "-F",
            "ids=[2,3]",
            "-X",
            "DELETE",
            "projects/123",
        ],
        vec![
            "gh",
            "api",
            "--slurp",
            "-X",
            "DELETE",
            "repos/owner/project",
        ],
        vec![
            "gh",
            "api",
            "--hostname",
            "bad/host",
            "-X",
            "DELETE",
            "repos/owner/project",
        ],
        vec![
            "glab",
            "api",
            "--output",
            "yaml",
            "-X",
            "DELETE",
            "projects/123",
        ],
        vec![
            "glab",
            "api",
            "--form",
            "a=b",
            "--field",
            "c=d",
            "-X",
            "DELETE",
            "projects/123",
        ],
        vec![
            "glab",
            "api",
            "--paginate",
            "--input",
            "body.json",
            "-X",
            "DELETE",
            "projects/123",
        ],
        vec![
            "gh",
            "api",
            "--header",
            ": value",
            "-X",
            "DELETE",
            "repos/owner/project",
        ],
        vec![
            "glab",
            "api",
            "-H",
            "invalid",
            "-X",
            "DELETE",
            "projects/123",
        ],
        vec![
            "glab",
            "api",
            "-H",
            "Content-Length:nope",
            "-X",
            "DELETE",
            "projects/123",
        ],
        vec![
            "gh",
            "api",
            "--silent",
            "--verbose",
            "-X",
            "DELETE",
            "repos/owner/project",
        ],
        vec![
            "gh",
            "api",
            "--jq",
            ".name",
            "--silent",
            "-X",
            "DELETE",
            "repos/owner/project",
        ],
        vec![
            "gh",
            "api",
            "--cache",
            "invalid",
            "-X",
            "DELETE",
            "repos/owner/project",
        ],
        vec![
            "gh",
            "api",
            "--cache",
            "5",
            "-X",
            "DELETE",
            "repos/owner/project",
        ],
        vec![
            "gh",
            "api",
            "--cache",
            "1h.",
            "-X",
            "DELETE",
            "repos/owner/project",
        ],
        // A literal "*" carries no colon, so it is refused like any other
        // malformed field line; the shell-expanded form stays a boundary
        // because the value is not decided here.
        vec![
            "gh",
            "api",
            "-X",
            "DELETE",
            "repos/owner/project",
            "--header",
            "*",
        ],
    ] {
        let plan = analyze(&argv);
        assert!(deletions(&plan).is_empty(), "{argv:?}");
        if argv.contains(&"--cache") {
            assert!(
                plan.boundaries.iter().any(|gap| gap
                    .detail
                    .as_deref()
                    .is_some_and(|detail| detail.contains("--cache"))),
                "{argv:?}"
            );
        } else {
            assert!(
                plan.boundaries.is_empty(),
                "{argv:?}: {:?}",
                plan.boundaries
            );
        }
    }
    for template in [
        "{{break}}",
        "{{08}}",
        "{{else}}",
        "{{. | unknownfunc}}",
        "{{. |}}",
        "{{0x}}",
        "{{1__2}}",
        "{{(.)}}",
        "{{printf (.}}",
        "{{$missing}}",
        "{{printf \"%s\" \"\\/\"}}",
        "{{printf \"%s\" \"\\uD800\\uDC00\"}}",
        "{{'\n'}}",
        "{{18446744073709551616}}",
        "{{0x1.fp9999999}}",
        "{{\u{a0}.\u{a0}}}",
        "{{\u{b}.\u{b}}}",
    ] {
        let plan = analyze(&[
            "gh",
            "api",
            "--template",
            template,
            "-X",
            "DELETE",
            "repos/owner/project",
        ]);
        assert!(deletions(&plan).is_empty(), "{template}");
        assert!(
            plan.boundaries
                .iter()
                .any(|boundary| boundary.reason.as_str() == "unrecognized_arguments"),
            "{template}: {:?}",
            plan.boundaries
        );
    }
    // gh rejects a field without a `key=` separator before sending, unless
    // its last key component is empty.
    for fields in [
        &["-f", "invalid"][..],
        &["-F", "invalid"],
        &["-F", "a[b]"],
        &["-F", "a.b"],
    ] {
        let mut argv = vec!["gh", "api"];
        argv.extend(fields);
        argv.extend(["-X", "DELETE", "repos/owner/project"]);
        let plan = analyze(&argv);
        assert!(deletions(&plan).is_empty(), "{argv:?}");
        assert!(
            plan.boundaries
                .iter()
                .any(|boundary| boundary.reason.as_str() == "unrecognized_arguments"),
            "{argv:?}: {:?}",
            plan.boundaries
        );
    }
    // A field whose last key component is empty (`a[]`) is an empty array
    // and needs no value, so the DELETE is still sent.
    for fields in [
        &["-f", "a[]"][..],
        &["-F", "a[]"],
        &["-F", "a[b][]"],
        &["-F", "[]"],
    ] {
        let mut argv = vec!["gh", "api"];
        argv.extend(fields);
        argv.extend(["-X", "DELETE", "repos/owner/project"]);
        let plan = analyze(&argv);
        assert!(!deletions(&plan).is_empty(), "{argv:?}");
    }
    for source in [
        r#"gh api -X DELETE "$ENDPOINT""#,
        r#"glab api --method "$METHOD" projects/123"#,
        r#"gh api --hostname "$HOST" -X DELETE repos/owner/project"#,
        r#"glab api -F "data=$VALUE" -X DELETE projects/123"#,
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/work".into()),
                context: Default::default(),
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        assert!(deletions(&plan).is_empty(), "{source}");
        assert!(plan.boundaries.iter().any(|boundary| {
            boundary.reason.as_str() == "unrecognized_arguments"
                && boundary.class == effinterp_proto::BoundaryClass::Unresolved
        }));
    }
}

#[test]
fn confirmed_hosted_deletes_require_effective_confirmation_and_complete_grammar() {
    use effinterp_proto::{Modality, RequestAssurance};

    for prefix in [
        vec!["gh", "repo", "delete", "owner/repo"],
        vec!["glab", "project", "delete", "group/repo"],
        vec!["glab", "release", "delete", "v1"],
    ] {
        for (suffix, must) in [
            (vec![], false),
            (vec!["--yes"], true),
            (vec!["--yes=true"], true),
            (vec!["--yes=false"], false),
            (vec!["--yes", "--yes=false"], false),
            (vec!["--yes=false", "--yes"], true),
        ] {
            let argv: Vec<_> = prefix.iter().chain(&suffix).copied().collect();
            let plan = analyze(&argv);
            let requests = deletions(&plan);
            assert_eq!(requests.len(), 1, "{argv:?}");
            assert_eq!(requests[0].operation.0, "network.delete_request");
            assert_eq!(requests[0].request_assurance, RequestAssurance::Exact);
            assert_eq!(
                requests[0].modality,
                if must {
                    Modality::MustOnSuccess
                } else {
                    Modality::May
                },
                "{argv:?}"
            );
            assert!(matches!(
                requests[0].resource,
                ResourceExpr::Unresolved { .. }
            ));
        }
        for suffix in [vec!["--yes", "--help"], vec!["--yes", "extra"]] {
            let argv: Vec<_> = prefix.iter().chain(&suffix).copied().collect();
            assert!(deletions(&analyze(&argv)).is_empty(), "{argv:?}");
        }
        // None of these commands defines --dry-run; an option or value the
        // command refuses keeps the request the known words state.
        for suffix in [
            vec!["--yes", "--dry-run"],
            vec!["--yes", "--unknown"],
            vec!["--yes=invalid"],
        ] {
            let argv: Vec<_> = prefix.iter().chain(&suffix).copied().collect();
            let plan = analyze(&argv);
            let requests = deletions(&plan);
            assert!(!requests.is_empty(), "{argv:?}");
            assert!(
                requests
                    .iter()
                    .all(|request| request.request_assurance == RequestAssurance::Exact),
                "{argv:?}"
            );
            assert!(
                plan.boundaries
                    .iter()
                    .any(|boundary| boundary.reason.as_str() == "unrecognized_arguments"),
                "{argv:?}"
            );
        }
    }
    for argv in [
        vec!["gh", "repo", "delete", "--yes"],
        vec!["gh", "repo", "delete"],
    ] {
        let plan = analyze(&argv);
        assert_eq!(deletions(&plan)[0].modality, Modality::May, "{argv:?}");
    }
    for argv in [
        vec!["glab", "repo", "delete", "-y"],
        vec!["glab", "release", "delete", "v1", "-y"],
    ] {
        let plan = analyze(&argv);
        assert_eq!(
            deletions(&plan)[0].modality,
            Modality::MustOnSuccess,
            "{argv:?}"
        );
    }
    // gh asks before deleting a release or one of its assets only when stdin
    // and stdout are terminals, and fails when the answer is no, so a
    // successful command deleted it whatever --yes says.
    for prefix in [
        vec!["gh", "release", "delete", "v1"],
        vec!["gh", "release", "delete-asset", "v1", "app.tgz"],
    ] {
        // An option the model does not know keeps the deletion too.
        for suffix in [
            vec![],
            vec!["-y"],
            vec!["--yes=false"],
            vec!["--yes", "--unknown"],
            vec!["--slurp"],
        ] {
            let argv: Vec<_> = prefix.iter().chain(&suffix).copied().collect();
            exact_deletion(&argv, "resource", Modality::MustOnSuccess);
        }
        for suffix in [vec!["--yes", "--help"], vec!["--yes", "extra"]] {
            let argv: Vec<_> = prefix.iter().chain(&suffix).copied().collect();
            assert!(deletions(&analyze(&argv)).is_empty(), "{argv:?}");
        }
    }
    for argv in [
        &["gh", "release", "delete", "v1", "--all=false"][..],
        &["gh", "cache", "delete", "key", "--user=false"],
        &["gh", "repo", "delete", "owner/repo", "-y=maybe"],
    ] {
        let plan = analyze(argv);
        assert_eq!(deletions(&plan).len(), 1, "{argv:?}");
        assert!(
            plan.boundaries
                .iter()
                .any(|gap| gap.reason.as_str() == "unrecognized_arguments"),
            "{argv:?}"
        );
    }
    // After `--`, `--help` is the tag to delete.
    exact_deletion(
        &["gh", "release", "delete", "--", "--help"],
        "resource",
        Modality::MustOnSuccess,
    );
    let release = analyze(&[
        "gh",
        "release",
        "delete",
        "--discussion-category",
        "v1",
        "--yes",
    ]);
    assert!(
        release
            .effects
            .iter()
            .any(|effect| effect.operation.as_str() == "artifact.delete")
    );
    assert!(deletions(&analyze(&["gh", "release", "delete-asset", "v1"])).is_empty());
    exact_deletion(
        &[
            "gh",
            "release",
            "delete-asset",
            "v1",
            "app.tgz",
            "--cleanup-tag",
        ],
        "resource",
        Modality::MustOnSuccess,
    );
    let conditional = Engine::new()
        .analyze(&Subject::Shell {
            source: "test -e marker && gh repo delete owner/repo --yes".into(),
            cwd: Some("/work".into()),
            context: Default::default(),
        })
        .unwrap();
    validate_plan(&conditional).unwrap();
    assert!(
        deletions(&conditional)
            .iter()
            .all(|effect| effect.condition.is_some())
    );
}

fn exact_deletion(argv: &[&str], kind: &str, modality: effinterp_proto::Modality) {
    let plan = analyze(argv);
    let effects = deletions(&plan);
    assert_eq!(effects.len(), 1, "{argv:?}: {:?}", plan.boundaries);
    assert_eq!(effects[0].operation.0, "network.delete_request", "{argv:?}");
    assert_eq!(
        effects[0].request_assurance,
        effinterp_proto::RequestAssurance::Exact,
        "{argv:?}"
    );
    assert_eq!(effects[0].modality, modality, "{argv:?}");
    assert_eq!(
        effects[0].attributes.get("hosted_target_kind"),
        Some(&AttrValue::String(kind.into())),
        "{argv:?}"
    );
}

#[test]
fn api_method_last_occurrence_selects_the_request() {
    use effinterp_proto::Modality::MustOnSuccess;

    for argv in [
        vec![
            "gh",
            "api",
            "--method",
            "GET",
            "-X",
            "DELETE",
            "repos/owner/project",
        ],
        vec![
            "gh",
            "api",
            "-iiiX",
            "GET",
            "-XDELETE",
            "repos/owner/project",
        ],
        vec![
            "glab",
            "api",
            "-X",
            "GET",
            "--method",
            "DELETE",
            "projects/123",
        ],
    ] {
        exact_deletion(&argv, "repository", MustOnSuccess);
    }
    for argv in [
        vec![
            "gh",
            "api",
            "-X",
            "DELETE",
            "--method",
            "GET",
            "repos/owner/project",
        ],
        vec!["glab", "api", "-X", "DELETE", "-X", "GET", "projects/123"],
    ] {
        assert!(deletions(&analyze(&argv)).is_empty(), "{argv:?}");
    }
}

#[test]
fn api_resource_delete_routes_are_exact() {
    use effinterp_proto::Modality::MustOnSuccess;

    for route in [
        "repos/owner/project/keys/123",
        "repos/owner/project/actions/secrets/DEPLOY_TOKEN",
        "repos/owner/project/actions/variables/API_ORIGIN",
        "repos/owner/project/environments/production",
        "user/keys/123",
    ] {
        exact_deletion(
            &["gh", "api", "-X", "DELETE", route],
            "resource",
            MustOnSuccess,
        );
        exact_deletion(
            &["gh", "--example-option", "api", "-X", "DELETE", route],
            "resource",
            MustOnSuccess,
        );
    }
    for route in [
        "projects/123/releases/v1.2.3",
        "projects/group%2Fproject/hooks/123",
        "projects/123/protected_branches/main",
        "/projects/123/deploy_keys/456",
    ] {
        exact_deletion(
            &["glab", "api", "-X", "DELETE", route],
            "resource",
            MustOnSuccess,
        );
    }
    // A key route needs a numeric id; anything else stays a conservative request.
    let plan = analyze(&["gh", "api", "-X", "DELETE", "user/keys/latest"]);
    assert_eq!(
        deletions(&plan)[0].request_assurance,
        effinterp_proto::RequestAssurance::Conservative
    );
}

#[test]
fn prompted_verb_deletions_are_guaranteed_when_gh_would_not_refuse_them() {
    use effinterp_proto::Modality::{May, MustOnSuccess};

    for (prefix, object) in [
        (vec!["gh", "gist", "delete", "0123456789abcdef"], "gist"),
        (
            vec!["gh", "gpg-key", "delete", "3AA5C34371567BD2"],
            "gpg_key",
        ),
        (vec!["gh", "ssh-key", "delete", "42"], "ssh_key"),
    ] {
        // Without a terminal these gh verbs refuse unless --yes is given, so
        // an unconfirmed request only deletes after a human said yes.
        for (suffix, modality) in [
            (vec!["--yes"], MustOnSuccess),
            (vec!["--yes=false"], May),
            (vec![], May),
        ] {
            let argv: Vec<_> = prefix.iter().chain(&suffix).copied().collect();
            exact_deletion(&argv, "resource", modality);
            assert_eq!(
                deletions(&analyze(&argv))[0]
                    .attributes
                    .get("hosted_object_kind"),
                Some(&AttrValue::String(object.into())),
                "{argv:?}"
            );
        }
    }
    // gh ssh-key delete's --confirm and -y/--yes set one option, the last
    // occurrence winning across all three aliases in the selected command.
    for (suffix, modality) in [
        (vec!["--confirm", "--yes=false"], May),
        (vec!["--confirm", "-y=false"], May),
        (vec!["--confirm=false", "--yes"], MustOnSuccess),
        (vec!["--yes=false", "--confirm"], MustOnSuccess),
        (vec!["-y=false", "--confirm"], MustOnSuccess),
        (vec!["--yes", "--confirm=false"], May),
    ] {
        let argv: Vec<_> = ["gh", "ssh-key", "delete", "42"]
            .iter()
            .chain(&suffix)
            .copied()
            .collect();
        exact_deletion(&argv, "resource", modality);
    }
    for (suffix, modality) in [
        (vec!["--yes=false", "--confirm"], MustOnSuccess),
        (vec!["--yes", "--confirm=false"], May),
    ] {
        let argv: Vec<_> = ["gh", "gpg-key", "delete", "ABCDEF"]
            .iter()
            .chain(&suffix)
            .copied()
            .collect();
        exact_deletion(&argv, "resource", modality);
    }
    exact_deletion(&["gh", "cache", "delete", "-a"], "resource", MustOnSuccess);
    exact_deletion(
        &["gh", "secret", "delete", "KEY", "-a", "actions"],
        "resource",
        MustOnSuccess,
    );
    // gh issue delete asks only when stdin and stdout are terminals and fails
    // when the answer does not match, so a successful one deleted the issue
    // whatever --yes says.
    for suffix in [
        vec![],
        vec!["--yes"],
        vec!["--confirm"],
        vec!["--yes=false"],
        vec!["--yes", "--yes=false"],
    ] {
        let argv: Vec<_> = ["gh", "issue", "delete", "42", "-R", "owner/project"]
            .iter()
            .chain(&suffix)
            .copied()
            .collect();
        exact_deletion(&argv, "resource", MustOnSuccess);
        assert_eq!(
            deletions(&analyze(&argv))[0]
                .attributes
                .get("hosted_object_kind"),
            Some(&AttrValue::String("issue".into())),
            "{argv:?}"
        );
    }
    for argv in [
        vec!["gh", "issue", "delete", "42", "--help"],
        vec!["gh", "issue", "delete", "42", "43"],
        vec!["gh", "issue", "delete", "42", "-q", "."],
    ] {
        assert!(deletions(&analyze(&argv)).is_empty(), "{argv:?}");
    }
    // The reading without a foreign flag still requests the prompted deletion.
    for option in ["-y", "--slurp"] {
        exact_deletion(
            &["gh", "issue", "delete", "42", option],
            "resource",
            MustOnSuccess,
        );
    }
    exact_deletion(
        &["gh", "gist", "delete", "0123456789abcdef", "-y"],
        "resource",
        May,
    );
    // With no selector gh gist delete picks the gist interactively.
    exact_deletion(&["gh", "gist", "delete", "--yes"], "resource", May);
}

#[test]
fn unprompted_verb_deletions_are_guaranteed() {
    use effinterp_proto::Modality::MustOnSuccess;

    for argv in [
        vec!["gh", "variable", "delete", "API_ORIGIN", "--org", "example"],
        vec![
            "gh",
            "repo",
            "deploy-key",
            "delete",
            "789",
            "-R",
            "owner/project",
        ],
        vec![
            "glab",
            "variable",
            "delete",
            "DEPLOY_ENV",
            "--scope",
            "production",
        ],
        vec!["glab", "variable", "remove", "GROUP_TOKEN", "-g", "example"],
        vec!["glab", "deploy-key", "delete", "456", "-R", "group/project"],
    ] {
        exact_deletion(&argv, "resource", MustOnSuccess);
    }
    for argv in [
        vec!["gh", "repo", "deploy-key", "delete", "latest"],
        vec!["glab", "deploy-key", "delete", "latest"],
    ] {
        let plan = analyze(&argv);
        assert!(deletions(&plan).is_empty(), "{argv:?}");
        assert!(
            plan.boundaries
                .iter()
                .any(|boundary| boundary.reason.as_str() == "unrecognized_arguments"),
            "{argv:?}"
        );
    }
}

#[test]
fn bare_repository_name_resolves_against_the_signed_in_owner() {
    use effinterp_proto::Modality::{May, MustOnSuccess};

    exact_deletion(&["gh", "repo", "delete", "project"], "repository", May);
    exact_deletion(
        &["gh", "repo", "delete", "my.project-1_x", "--yes"],
        "repository",
        MustOnSuccess,
    );
    let plan = analyze(&["gh", "repo", "delete", "..", "--yes"]);
    assert!(deletions(&plan).is_empty());
    assert!(!plan.boundaries.is_empty());
}

#[test]
fn api_form_fields_keep_the_delete_request() {
    use effinterp_proto::Modality::MustOnSuccess;

    for form in [
        vec!["--form", "a=b"],
        vec!["--form", "body=@-", "--form", "c=d"],
    ] {
        let argv: Vec<_> = ["glab", "api"]
            .into_iter()
            .chain(form)
            .chain(["-X", "DELETE", "projects/123"])
            .collect();
        exact_deletion(&argv, "repository", MustOnSuccess);
    }
    // A field without '=' breaks the multipart body, and glab refuses a
    // second field reading standard input.
    for form in [
        vec!["--form", "a"],
        vec!["--form", "a=@-", "--form", "b=@-"],
    ] {
        let argv: Vec<_> = ["glab", "api"]
            .into_iter()
            .chain(form)
            .chain(["-X", "DELETE", "projects/123"])
            .collect();
        assert!(deletions(&analyze(&argv)).is_empty(), "{argv:?}");
    }
}

#[test]
fn hosted_ref_writes_state_the_push_they_request() {
    fn push_requests(plan: &Plan) -> Vec<&Effect> {
        plan.effects
            .iter()
            .filter(|effect| effect.operation.as_str() == "git.push_request")
            .collect()
    }
    let flag = |effect: &Effect, key: &str| match effect.attributes.get(key) {
        Some(AttrValue::Bool(value)) => Some(*value),
        _ => None,
    };
    // (argv, exact, explicit force, deleted, destination)
    for (argv, exact, force, deleted, destination) in [
        (
            &[
                "gh",
                "--example-option",
                "api",
                "-iXPATCH",
                "repos/o/r/git/refs/heads/main",
                "-f",
                "sha=abc",
                "-F",
                "force=true",
            ][..],
            true,
            Some(true),
            Some(false),
            Some("main"),
        ),
        (
            &[
                "gh",
                "api",
                "--method",
                "DELETE",
                "repos/o/r/git/refs/tags/v1",
            ],
            true,
            Some(false),
            Some(true),
            Some("refs/tags/v1"),
        ),
        // A string `force` or a body from `--input` may still force.
        (
            &[
                "gh",
                "api",
                "-X",
                "PATCH",
                "repos/o/r/git/refs/heads/main",
                "-f",
                "force=true",
            ],
            false,
            None,
            Some(false),
            Some("main"),
        ),
        (
            &[
                "gh",
                "api",
                "-X",
                "PATCH",
                "repos/o/r/git/refs/heads/main",
                "--input",
                "body.json",
                "-F",
                "force=false",
            ],
            false,
            None,
            Some(false),
            Some("main"),
        ),
        (
            &[
                "gh",
                "api",
                "-X",
                "PATCH",
                "repos/o/r/git/refs/heads/main?x=1",
                "-F",
                "force=true",
            ],
            false,
            Some(true),
            Some(false),
            None,
        ),
        // gh's option parser strips `=` after a short option.
        (
            &["gh", "api", "-X=DELETE", "repos/o/r/git/refs/heads/old"],
            true,
            Some(false),
            Some(true),
            Some("old"),
        ),
        (
            &[
                "gh",
                "api",
                "-X",
                "PATCH",
                "repos/o/r/git/refs/heads/main",
                "-F=force=true",
            ],
            true,
            Some(true),
            Some(false),
            Some("main"),
        ),
        // A fast-forward update is a non-forced push, which the
        // protected-branch guard still decides. An empty `--input` names no
        // body, so the fields still state `force`.
        (
            &[
                "gh",
                "api",
                "-iX=PATCH",
                "repos/o/r/git/refs/heads/main",
                "-F=force=false",
            ],
            true,
            Some(false),
            Some(false),
            Some("main"),
        ),
        (
            &[
                "gh",
                "api",
                "-X",
                "PATCH",
                "repos/o/r/git/refs/heads/main",
                "-f",
                "sha=abc",
            ],
            true,
            Some(false),
            Some(false),
            Some("main"),
        ),
        (
            &[
                "gh",
                "api",
                "-X",
                "PATCH",
                "repos/o/r/git/refs/heads/main",
                "-F",
                "force=false",
                "--input",
                "body.json",
                "--input=",
            ],
            true,
            Some(false),
            Some(false),
            Some("main"),
        ),
        // gh sends an absolute URL as written: GitHub's REST root, or the
        // Enterprise root of the `--hostname` host.
        (
            &[
                "gh",
                "api",
                "-X",
                "DELETE",
                "https://api.github.com/repos/o/r/git/refs/heads/old",
            ],
            true,
            Some(false),
            Some(true),
            Some("old"),
        ),
        (
            &[
                "gh",
                "api",
                "--hostname",
                "ghe.example",
                "-X",
                "PATCH",
                "https://ghe.example/api/v3/repos/o/r/git/refs/heads/main",
                "-F",
                "force=true",
            ],
            true,
            Some(true),
            Some(false),
            Some("main"),
        ),
        // A remote fork syncs through the API. Its forced reset only follows
        // a failed merge-upstream, so the request is `may`.
        (
            &["gh", "repo", "sync", "owner/fork", "--force", "-b", "main"],
            true,
            Some(true),
            Some(false),
            Some("main"),
        ),
    ] {
        let plan = analyze(argv);
        let requests = push_requests(&plan);
        let [request] = requests.as_slice() else {
            panic!("{argv:?}: {requests:?}");
        };
        assert_eq!(
            request.request_assurance == effinterp_proto::RequestAssurance::Exact,
            exact,
            "{argv:?}"
        );
        assert_eq!(flag(request, "explicit_force"), force, "{argv:?}");
        // A ref write joins its one destination, named as a push names it,
        // to whether it is deleted. The declarative `gh repo sync` model
        // states its branch as `destination_0`.
        if argv.contains(&"api") {
            assert_eq!(
                request.attributes.get("deleted_destinations"),
                destination
                    .zip(deleted)
                    .map(|(name, deleted)| AttrValue::List(if deleted {
                        vec![AttrValue::String(name.into())]
                    } else {
                        vec![]
                    }))
                    .as_ref(),
                "{argv:?}"
            );
        } else {
            assert_eq!(flag(request, "deleted_0"), deleted, "{argv:?}");
            assert_eq!(
                request.attributes.get("destination_0"),
                destination
                    .map(|value| AttrValue::String(value.into()))
                    .as_ref(),
                "{argv:?}"
            );
        }
        assert_eq!(
            plan.boundaries.is_empty(),
            exact && destination.is_some() && !argv.contains(&"--example-option"),
            "{argv:?}: {:?}",
            plan.boundaries
        );
    }
    // A read, another route, a URL on a host that is not a GitHub API root,
    // a sync without force and the local sync request no remote push.
    for argv in [
        &["gh", "api", "repos/o/r/git/refs/heads/main"][..],
        &[
            "gh",
            "api",
            "-X",
            "PATCH",
            "repos/o/r/pulls/1",
            "-F",
            "force=true",
        ],
        &[
            "gh",
            "api",
            "-X",
            "DELETE",
            "https://evil.example/repos/o/r/git/refs/heads/old",
        ],
        &[
            "gh",
            "api",
            "-X",
            "DELETE",
            "https://ghe.example/api/v3/repos/o/r/git/refs/heads/old",
        ],
        &["gh", "repo", "sync", "owner/fork"],
        &["gh", "repo", "sync", "--force"],
    ] {
        let plan = analyze(argv);
        assert!(push_requests(&plan).is_empty(), "{argv:?}");
    }
    // The local forced sync hard-resets the checked-out branch when it is the
    // synced branch and has diverged; gh's dirty check can miss untracked
    // files, so the reset stays possible and unresolved.
    let plan = analyze(&["gh", "repo", "sync", "--force"]);
    assert!(
        plan.effects.iter().any(|effect| {
            effect.operation.as_str() == "git.reset_request"
                && effect.attributes.get("reset_mode") == Some(&AttrValue::String("hard".into()))
        }),
        "{:?}",
        plan.effects
    );
    assert!(
        plan.boundaries
            .iter()
            .any(|boundary| boundary.domains.iter().any(|domain| domain.0 == "git")),
        "{:?}",
        plan.boundaries
    );
}
