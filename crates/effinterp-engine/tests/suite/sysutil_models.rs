//! Tests for the system-utility, transfer, and package-manager models.

use effinterp_engine::Engine;
use effinterp_proto::{
    AttrValue, HostContext, OsDialect, Plan, ResourceExpr, ResourceIdentity, ResourcePattern,
    Subject, validate_plan,
};

fn plan(argv: &[&str]) -> Plan {
    let p = Engine::new()
        .analyze(&Subject::Exec {
            argv: argv.iter().map(|s| s.to_string()).collect(),
            cwd: Some("/w".to_string()),
            context: Default::default(),
        })
        .unwrap();
    validate_plan(&p).unwrap();
    p
}

fn context_plan(argv: &[&str]) -> Plan {
    let p = Engine::new()
        .analyze(&Subject::Exec {
            argv: argv.iter().map(|s| s.to_string()).collect(),
            cwd: Some("/w".to_string()),
            context: HostContext {
                env: [("UNRELATED".to_string(), "value".to_string())]
                    .into_iter()
                    .collect(),
                ..Default::default()
            },
        })
        .unwrap();
    validate_plan(&p).unwrap();
    p
}

fn env_plan(argv: &[&str], name: &str, value: &str) -> Plan {
    let p = Engine::new()
        .analyze(&Subject::Exec {
            argv: argv.iter().map(|s| s.to_string()).collect(),
            cwd: Some("/w".to_string()),
            context: HostContext {
                env: [(name.to_string(), value.to_string())]
                    .into_iter()
                    .collect(),
                ..Default::default()
            },
        })
        .unwrap();
    validate_plan(&p).unwrap();
    p
}

fn fs_path(e: &effinterp_proto::Effect) -> Option<&str> {
    resource_fs_path(&e.resource)
}

fn resource_fs_path(resource: &ResourceExpr) -> Option<&str> {
    match resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => Some(path),
        _ => None,
    }
}

fn has(plan: &Plan, op: &str, path: &str) -> bool {
    plan.effects
        .iter()
        .any(|e| e.operation.0 == op && fs_path(e) == Some(path))
}

fn has_op(plan: &Plan, op: &str) -> bool {
    plan.effects.iter().any(|e| e.operation.0 == op)
}

// --- find ---

#[test]
fn find_delete_applies_selectors_to_the_deleted_set() {
    let p = plan(&["find", "/data", "-name", "*.log", "-delete"]);
    assert!(has(&p, "filesystem.read", "/data"));
    let del = p
        .effects
        .iter()
        .find(|e| e.operation.0 == "filesystem.delete")
        .expect("delete");
    assert!(matches!(
        &del.resource,
        ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. }
        } if glob == "/data/**/*.log"
    ));
    assert!(!del.attributes.contains_key("recursive"));

    let p = plan(&["find", "/data", "-mindepth", "1", "-delete"]);
    let mut globs = Vec::new();
    for effect in p
        .effects
        .iter()
        .filter(|e| e.operation.0 == "filesystem.delete")
    {
        let ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
        } = &effect.resource
        else {
            panic!("find must exclude the start path at depth zero");
        };
        globs.push(glob.as_str());
        assert_eq!(
            effect.attributes.get("recursive"),
            Some(&AttrValue::Bool(true))
        );
    }
    assert_eq!(globs, ["/data/*", "/data/.*"]);

    let p = plan(&["find", "-mindepth", "1", "-delete"]);
    let targets: Vec<_> = p
        .effects
        .iter()
        .filter(|effect| effect.operation.0 == "filesystem.delete")
        .map(fs_path)
        .collect();
    assert_eq!(targets, [Some("/w")]);

    // A later `-delete` reaches what the expression before it leaves, which
    // the model does not compute: it may delete the start path's tree, and
    // the boundary says the selection may be narrower. Its own `-o` branch
    // selecting every file is that tree too.
    for test in [
        &["-mtime", "+7"][..],
        &["-size", "+1M"],
        &["-empty"],
        &["-type", "f"],
    ] {
        let mut argv = vec!["find", "/data", "-name", "*.log", "-delete", "-o"];
        argv.extend(test);
        argv.push("-delete");
        let p = plan(&argv);
        let delete = p
            .effects
            .iter()
            .find(|e| e.operation.0 == "filesystem.delete" && fs_path(e) == Some("/data"))
            .unwrap_or_else(|| panic!("{argv:?}: {:?}", p.effects));
        assert_eq!(
            delete.attributes.get("recursive"),
            Some(&AttrValue::Bool(true))
        );
        assert!(
            p.boundaries
                .iter()
                .any(|boundary| boundary.reason == effinterp_proto::BoundaryReason::MODEL_COVERAGE),
            "{argv:?}: {:?}",
            p.boundaries
        );
    }

    // A branch whose entry type the model applies keeps that narrowing, as
    // the same tests before a lone `-delete` do, not the whole tree. `.` is
    // a directory, so `-type l` or `-type s` cannot select the start path.
    for (kind, narrowed) in [
        ("l", effinterp_proto::FsEntryKind::Symlink),
        ("s", effinterp_proto::FsEntryKind::Other),
    ] {
        let argv = [
            "find", ".", "-name", "*.log", "-delete", "-o", "-type", kind, "-delete",
        ];
        let p = plan(&argv);
        let deletes: Vec<_> = p
            .effects
            .iter()
            .filter(|e| e.operation.0 == "filesystem.delete")
            .collect();
        assert!(
            deletes.iter().all(|e| fs_path(e) != Some("/w")),
            "{argv:?}: {deletes:?}"
        );
        assert!(
            deletes.iter().any(|e| matches!(
                &e.resource,
                ResourceExpr::Pattern {
                    pattern: ResourcePattern::FsPath { glob, narrowing },
                } if glob == "/w/**" && narrowing.kinds == [narrowed]
            )),
            "{argv:?}: {deletes:?}"
        );
    }
}

#[test]
fn find_large_partial_cleanup_keeps_each_path_visible_to_guards() {
    use effinterp_engine::{ObservationBudget, ObservationResolver};
    use effinterp_proto::{
        Fact, ListingFact, ObservationOutcome, ObservationQuery, ObservationRefusal, PathFact,
        PathKind, PathTarget,
    };

    struct ListedFiles(Vec<String>);
    impl ObservationResolver for ListedFiles {
        fn observe(&self, query: &ObservationQuery, _: ObservationBudget) -> ObservationOutcome {
            match query {
                ObservationQuery::Path { path } if path == "/w/cache" => {
                    ObservationOutcome::Path(PathFact {
                        entry: path.clone(),
                        kind: PathKind::Directory,
                        followed: Fact::Known(PathTarget {
                            path: path.clone(),
                            kind: Fact::Known(PathKind::Directory),
                        }),
                        link_text: None,
                        executable: None,
                        folds_case: None,
                    })
                }
                ObservationQuery::Listing { path, depth } if path == "/w/cache" => {
                    ObservationOutcome::Listing(
                        ListingFact::of_files(path, self.0.iter().map(String::as_str), *depth)
                            .unwrap(),
                    )
                }
                _ => ObservationOutcome::Refused(ObservationRefusal::Unobserved),
            }
        }
    }

    let selected: Vec<_> = (0..64)
        .map(|n| format!("/w/cache/part-{n:02}.o"))
        .chain(["/w/cache/late.a".to_owned()])
        .collect();
    let files = std::sync::Arc::new(ListedFiles(
        selected
            .iter()
            .cloned()
            .chain(["/w/cache/keep".into()])
            .collect(),
    ));
    for action in ["-delete", "-exec rm -f {} +"] {
        let subject = Subject::Shell {
            source: format!(r"find cache \( -name '*.o' -o -name late.a \) {action}"),
            cwd: Some("/w".into()),
            context: HostContext::default(),
        };
        let plan = Engine::new()
            .analyze_with_observations(&subject, None, None, Some(files.clone()))
            .unwrap();
        validate_plan(&plan).unwrap();
        let paths: std::collections::BTreeSet<_> = plan
            .effects
            .iter()
            .filter(|effect| effect.operation.as_str() == "filesystem.delete")
            .map(|effect| fs_path(effect).expect("each selected path has its own delete"))
            .collect();
        assert_eq!(
            paths,
            selected.iter().map(String::as_str).collect(),
            "{action}"
        );
    }
}

#[test]
fn find_rejected_options_keep_roots_and_selectors() {
    let original = plan(&["find", "/data", "-name", "--pattern", "-delete"]);
    assert!(has(&original, "filesystem.delete", "/data/--pattern"));
    assert!(
        !original
            .effects
            .iter()
            .any(|effect| effect.attributes.contains_key("argument_rejection"))
    );
    for argv in [
        [
            "find",
            "--bad-option",
            "/data",
            "-name",
            "--pattern",
            "-delete",
        ],
        [
            "find",
            "/data",
            "-name",
            "--pattern",
            "-delete",
            "--bad-option",
        ],
    ] {
        let p = plan(&argv);
        assert!(has(&p, "filesystem.read", "/data"));
        assert!(has(&p, "filesystem.delete", "/data/--pattern"));
        assert!(!has(&p, "filesystem.delete", "/data"));
        assert!(
            p.effects
                .iter()
                .any(|effect| effect.operation.0 == "process.exec"
                    && effect.attributes.contains_key("argument_rejection"))
        );
    }
}

#[test]
fn cryptsetup_erase_writes_the_device_keyslots() {
    let p = plan(&["cryptsetup", "erase", "/dev/sda"]);
    let write = p
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "filesystem.write")
        .expect("device write");
    assert_eq!(fs_path(write), Some("/dev/sda"));
    assert_eq!(write.attributes["raw_device"], AttrValue::Bool(true));
    assert_eq!(write.attributes["keyslots_erased"], AttrValue::Bool(true));
    assert!(p.boundaries.is_empty());
}

#[test]
fn find_without_delete_only_reads() {
    let p = plan(&["find", "/etc", "-type", "f"]);
    assert!(has(&p, "filesystem.read", "/etc"));
    assert!(!has_op(&p, "filesystem.delete"));
    assert!(!has_op(&p, "filesystem.write"));
}

#[test]
fn find_output_file_actions_write_the_file_they_name() {
    for action in ["-fprint", "-fprint0", "-fls"] {
        let p = plan(&["find", "/srv", "-name", "*.log", action, "/out/list"]);
        assert!(has(&p, "filesystem.write", "/out/list"), "{action}");
        assert!(has(&p, "filesystem.read", "/srv"), "{action}");
    }
    // The format after the file is neither written nor read as a test.
    let p = plan(&["find", "/srv", "-fprintf", "/out/list", "%p\\n", "-delete"]);
    assert!(has(&p, "filesystem.write", "/out/list"));
    assert!(has(&p, "filesystem.delete", "/srv"));
    let writes = p
        .effects
        .iter()
        .filter(|e| e.operation.0 == "filesystem.write");
    assert_eq!(writes.count(), 1);

    // Parsing can truncate one output file before find rejects a predicate.
    let rejected = find_for_platform(
        OsDialect::Linux,
        &[
            "/usr/bin/find",
            "/srv",
            "-fprint",
            "/out/before",
            "-type",
            "z",
            "-delete",
            "-fprint",
            "/out/after",
        ],
    );
    assert!(find_rejection(&rejected));
    assert!(has(&rejected, "filesystem.write", "/out/before"));
    assert!(has(&rejected, "filesystem.write", "/out/after"));
    assert!(has(&rejected, "filesystem.read", "/srv"));
    assert!(has_op(&rejected, "filesystem.delete"));
}

#[test]
fn find_exec_nests_the_command_with_root_and_descendant_matches() {
    let malformed = [
        "/usr/bin/find",
        "/tmp",
        "-delete",
        "-exec",
        "rm",
        "-rf",
        "/",
        "{}",
    ];
    for platform in [OsDialect::Macos, OsDialect::Linux] {
        let p = find_for_platform(platform, &malformed);
        assert!(find_rejection(&p), "{platform:?}");
        assert!(has(&p, "filesystem.delete", "/"));
        assert!(has(&p, "filesystem.read", "/tmp"));

        let symbolic = Engine::new()
            .analyze(&Subject::Shell {
                source: "/usr/bin/find /tmp -exec /bin/rm -rf \"$TARGET\"".into(),
                cwd: Some("/w".into()),
                context: HostContext {
                    os_dialect: platform,
                    ..Default::default()
                },
            })
            .unwrap();
        validate_plan(&symbolic).unwrap();
        assert!(!find_rejection(&symbolic), "{platform:?}");
        assert!(has_op(&symbolic, "filesystem.delete"), "{platform:?}");
    }
    let unknown = plan(&malformed);
    assert!(!find_rejection(&unknown));
    assert!(has(&unknown, "filesystem.read", "/tmp"));
    assert!(has_op(&unknown, "filesystem.delete"));
    let p = context_plan(&["find", "/tmp", "-type", "f", "-exec", "rm", "-f", "{}", ";"]);
    assert!(has_op(&p, "filesystem.delete"));
    let del = p
        .effects
        .iter()
        .find(|e| e.operation.0 == "filesystem.delete")
        .unwrap();
    let ResourceExpr::Union { alternatives } = &del.resource else {
        panic!("find match must include the root and its descendants");
    };
    assert!(
        alternatives
            .iter()
            .any(|resource| resource_fs_path(resource) == Some("/tmp"))
    );
    assert!(alternatives.iter().any(
        |resource| matches!(resource, ResourceExpr::Pattern { pattern: effinterp_proto::ResourcePattern::FsPath { glob: pattern, .. } } if pattern == "/tmp/**")
    ));
    assert!(p.execution_graph.nodes.iter().any(|n| matches!(
        &n.subject,
        Subject::Exec { argv, .. } if argv.first().map(String::as_str) == Some("rm")
    )));
    for child_arg in ["--help", "--review-input"] {
        let p = context_plan(&["gfind", "/data", "-exec", "echo", "+", child_arg, "{}", ";"]);
        assert!(has(&p, "filesystem.read", "/data"));
        assert!(p.execution_graph.nodes.iter().any(|node| matches!(
            &node.subject,
            Subject::Exec { argv, .. } if argv.starts_with(&["echo".into(), "+".into(), child_arg.into()])
        )));
        assert!(
            p.effects
                .iter()
                .all(|effect| !effect.attributes.contains_key("argument_rejection"))
        );
    }

    // GNU 4.10 requires a standalone placeholder before '+'. The rejected
    // spelling still leaves the independent child and traversal effects.
    for replacement in ["{}", "item={}"] {
        let p = find_for_platform(
            OsDialect::Linux,
            &["/usr/bin/find", "/tmp", "-exec", "echo", replacement, "+"],
        );
        assert_eq!(find_rejection(&p), replacement != "{}");
        assert!(has(&p, "filesystem.read", "/tmp"));
        assert!(p.effects.iter().any(|effect| matches!(
            &effect.resource,
            ResourceExpr::Concrete { identity: ResourceIdentity::Process { executable, .. } }
                if effect.operation.0 == "process.exec" && executable == "echo"
        )));
    }

    let p = Engine::new()
        .analyze(&Subject::Shell {
            source: r"find cache* ! -name '*.o' -exec rm -f {} \;".into(),
            cwd: Some("/w".into()),
            context: HostContext::default(),
        })
        .unwrap();
    validate_plan(&p).unwrap();
    let targets: Vec<_> = p
        .effects
        .iter()
        .filter(|effect| effect.operation.0 == "filesystem.delete")
        .map(|effect| &effect.resource)
        .collect();
    assert!(matches!(
        targets.as_slice(),
        [ResourceExpr::Unresolved { .. }]
    ));
}

fn find_for_platform(platform: OsDialect, argv: &[&str]) -> Plan {
    let p = Engine::new()
        .analyze(&Subject::Exec {
            argv: argv.iter().map(|s| s.to_string()).collect(),
            cwd: Some("/w".to_string()),
            context: HostContext {
                os_dialect: platform,
                ..Default::default()
            },
        })
        .unwrap();
    validate_plan(&p).unwrap();
    p
}

fn find_rejection(plan: &Plan) -> bool {
    plan.effects.iter().any(|effect| {
        effect.operation.0 == "process.exec"
            && effect.attributes.get("find_arguments")
                == Some(&AttrValue::String("rejected".into()))
    })
}

#[test]
fn find_argument_rejection_does_not_remove_traversal() {
    // Apple ignores explicit AND; GNU needs its right-hand expression.
    // Apple accepts a size suffix even when more text follows that suffix.
    // GNU accepts an unknown -D debug flag with a warning.
    for (platform, args, rejects) in [
        (OsDialect::Macos, vec!["/srv", "-delete", "-a"], false),
        (OsDialect::Linux, vec!["/srv", "-delete", "-a"], true),
        (
            OsDialect::Macos,
            vec!["/srv", "-size", "1kextra", "-delete"],
            false,
        ),
        (
            OsDialect::Linux,
            vec!["/srv", "-size", "1kextra", "-delete"],
            true,
        ),
        (
            OsDialect::Linux,
            vec!["-D", "unrecognized", "/srv", "-delete"],
            false,
        ),
        (OsDialect::Linux, vec!["-D", "", "/srv", "-delete"], true),
        (
            OsDialect::Macos,
            vec!["/srv", "-name", "-type", "-delete"],
            false,
        ),
        (
            OsDialect::Linux,
            vec!["/srv", "-name", "-type", "-delete"],
            false,
        ),
        (
            OsDialect::Linux,
            vec!["/srv", "-mtime", "0.5", "-delete"],
            false,
        ),
        (
            OsDialect::Macos,
            vec!["/srv", "-mtime", "1h30m", "-delete"],
            false,
        ),
        (
            OsDialect::Linux,
            vec![
                "/srv",
                "-regextype",
                "posix-extended",
                "-regex",
                "[",
                "-delete",
            ],
            true,
        ),
    ] {
        let mut argv = vec!["/usr/bin/find"];
        argv.extend(args);
        let p = find_for_platform(platform, &argv);
        assert_eq!(find_rejection(&p), rejects, "{platform:?} {argv:?}");
        assert!(has_op(&p, "filesystem.read"), "{platform:?} {argv:?}");
    }

    // If an unmatched glob disappears, -s can become a valid leading option.
    for (source, rejects) in [
        (
            "/usr/bin/find /stand-in/roots/* -maxdepth 1 -printf '%p' -delete",
            true,
        ),
        (
            "/usr/bin/find /stand-in/roots/* -s /stand-in/target -delete",
            false,
        ),
    ] {
        let p = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/w".into()),
                context: HostContext {
                    os_dialect: OsDialect::Macos,
                    ..Default::default()
                },
            })
            .unwrap();
        validate_plan(&p).unwrap();
        assert_eq!(find_rejection(&p), rejects, "{source}");
        assert!(has_op(&p, "filesystem.read"), "{source}");
    }
}

#[test]
fn find_keeps_parse_time_io_and_reads_only_the_dialect_roots() {
    use OsDialect::{Linux, Macos};
    let apple = find_for_platform(
        Macos,
        &[
            "/usr/bin/find",
            "-EPf./left",
            "-f",
            "./right",
            "./third",
            "-fprint",
            "./output",
            "-delete",
        ],
    );
    assert!(has(&apple, "filesystem.read", "/w/left"));
    assert!(has(&apple, "filesystem.read", "/w/right"));
    assert!(has(&apple, "filesystem.delete", "/w/left"));
    assert!(!has_op(&apple, "filesystem.write"));
    assert!(!has(&apple, "filesystem.read", "/w/output"));
    for info in ["--help", "--version", "-help", "-version"] {
        let recovered = find_for_platform(
            Macos,
            &["/usr/bin/find", info, "-f./left", "./right", "-print"],
        );
        assert!(has(&recovered, "filesystem.read", "/w/left"), "{info}");
        assert!(has(&recovered, "filesystem.read", "/w/right"), "{info}");
        assert!(!has(&recovered, "filesystem.read", "/w"), "{info}");
    }

    let gnu = find_for_platform(
        Linux,
        &[
            "/usr/bin/find",
            ".",
            "-newer",
            "./reference",
            "-fprint",
            "./before",
            "--help",
            "-fprint",
            "./after",
        ],
    );
    assert!(has(&gnu, "filesystem.read", "/w/reference"));
    assert!(has(&gnu, "filesystem.write", "/w/before"));
    assert!(!has(&gnu, "filesystem.read", "/w"));
    assert!(!has(&gnu, "filesystem.write", "/w/after"));
    let debug_help = find_for_platform(
        Linux,
        &[
            "/usr/bin/find",
            "-D",
            "tree,help",
            ".",
            "-fprint",
            "./output",
        ],
    );
    assert!(!has_op(&debug_help, "filesystem.write"));
    assert!(!has_op(&debug_help, "filesystem.read"));
    let quit = find_for_platform(
        Linux,
        &[
            "/usr/bin/find",
            ".",
            "-quit",
            "-delete",
            "-fprintf",
            "./output",
            "-version",
        ],
    );
    assert!(has(&quit, "filesystem.write", "/w/output"));
    assert!(!has_op(&quit, "filesystem.delete"));
    let execdir = find_for_platform(
        Linux,
        &[
            "/usr/bin/find",
            ".",
            "-maxdepth",
            "0",
            "-execdir",
            "cat",
            "notes",
            ";",
        ],
    );
    assert!(has(&execdir, "filesystem.read", "/w/notes"));
    let multiple = find_for_platform(
        Linux,
        &[
            "/usr/bin/find",
            ".",
            "-name",
            "*.tmp",
            "-delete",
            ",",
            "-name",
            "*.bak",
            "-delete",
        ],
    );
    assert!(!has(&multiple, "filesystem.delete", "/w"));
    for suffix in [".tmp", ".bak"] {
        assert!(multiple.effects.iter().any(|effect| {
            matches!(
                &effect.resource,
                ResourceExpr::Pattern {
                    pattern: ResourcePattern::FsPath { glob, .. },
                } if effect.operation.as_str() == "filesystem.delete" && glob.ends_with(suffix)
            )
        }));
    }
    let from_list = find_for_platform(
        Linux,
        &[
            "/usr/bin/find",
            "-files0-from",
            "roots",
            "-exec",
            "/bin/cat",
            "notes",
            ";",
        ],
    );
    assert!(has(&from_list, "filesystem.read", "/w/roots"));
    assert!(has(&from_list, "filesystem.read", "/w/notes"));
    assert!(!has(&from_list, "filesystem.read", "/w"));
}

#[test]
fn find_stops_traversal_at_quit_and_keeps_synchronous_action_order() {
    use effinterp_engine::{ObservationBudget, ObservationResolver};
    use effinterp_proto::{
        Fact, ObservationOutcome, ObservationQuery, ObservationRefusal, PathFact, PathKind,
        PathTarget,
    };
    use std::sync::Arc;

    struct FindEntries;
    impl ObservationResolver for FindEntries {
        fn observe(&self, query: &ObservationQuery, _: ObservationBudget) -> ObservationOutcome {
            let ObservationQuery::Path { path } = query else {
                return ObservationOutcome::Refused(ObservationRefusal::Unobserved);
            };
            let kind = if matches!(path.as_str(), "/w" | "/w/tree") {
                PathKind::Directory
            } else {
                PathKind::File
            };
            ObservationOutcome::Path(PathFact {
                entry: path.clone(),
                kind,
                followed: Fact::Known(PathTarget {
                    path: path.clone(),
                    kind: Fact::Known(kind),
                }),
                link_text: None,
                executable: None,
                folds_case: None,
            })
        }
    }
    let plan = |args: &[&str]| {
        Engine::new()
            .analyze_with_observations(
                &Subject::Exec {
                    argv: std::iter::once("/usr/bin/find")
                        .chain(args.iter().copied())
                        .map(str::to_owned)
                        .collect(),
                    cwd: Some("/w".into()),
                    context: HostContext {
                        os_dialect: OsDialect::Linux,
                        ..Default::default()
                    },
                },
                None,
                None,
                Some(Arc::new(FindEntries)),
            )
            .unwrap()
    };
    let stopped = plan(&[
        "notes",
        "tree",
        "-maxdepth",
        "1",
        "-print",
        "-quit",
        "-delete",
    ]);
    assert!(has(&stopped, "filesystem.read", "/w/notes"));
    assert!(!has(&stopped, "filesystem.read", "/w/tree"));
    assert!(!has_op(&stopped, "filesystem.delete"));
    let batch = plan(&["notes", "tree", "-exec", "/bin/cat", "{}", "+", "-quit"]);
    assert!(!has(&batch, "filesystem.read", "/w/tree"));
    assert_eq!(
        batch
            .effects
            .iter()
            .filter(|effect| {
                effect.operation.as_str() == "filesystem.read"
                    && fs_path(effect) == Some("/w/notes")
            })
            .count(),
        2,
    );
    let conditional = plan(&[
        "tree", "-name", "*.old", "-fprint", "list", "-quit", "-exec", "/bin/cat", "notes", ";",
    ]);
    assert!(has(&conditional, "filesystem.write", "/w/list"));
    assert!(!has(&conditional, "filesystem.read", "/w/notes"));
    let alternative = plan(&[
        "tree", "-name", "*.old", "-quit", "-o", "-exec", "/bin/cat", "notes", ";",
    ]);
    assert!(has(&alternative, "filesystem.read", "/w/notes"));
    let ordered = plan(&[
        "notes",
        "-maxdepth",
        "0",
        "-exec",
        "/bin/cat",
        "{}",
        ";",
        "-delete",
    ]);
    let child_read = ordered
        .effects
        .iter()
        .position(|effect| {
            effect.operation.as_str() == "filesystem.read"
                && effect.attributes.get("follow_links") == Some(&AttrValue::Bool(true))
                && fs_path(effect) == Some("/w/notes")
        })
        .unwrap();
    let delete = ordered
        .effects
        .iter()
        .position(|effect| {
            effect.operation.as_str() == "filesystem.delete" && fs_path(effect) == Some("/w/notes")
        })
        .unwrap();
    assert!(child_read < delete);
}

#[test]
fn find_checks_depth_permission_and_regex_type_operands() {
    for platform in [OsDialect::Macos, OsDialect::Linux] {
        for (primary, operand, rejects) in [
            ("-maxdepth", "-1", true),
            ("-mindepth", "-1", true),
            ("-maxdepth", "0", false),
            ("-perm", "0999", true),
            ("-perm", "u=z", true),
            ("-perm", "+644", false),
            ("-perm", "u=rw,g=u", false),
        ] {
            let p = find_for_platform(
                platform,
                &["/usr/bin/find", "/srv", primary, operand, "-delete"],
            );
            assert_eq!(
                find_rejection(&p),
                rejects,
                "{platform:?} {primary} {operand}"
            );
            assert!(has_op(&p, "filesystem.read"));
        }
    }
    for (primary, operand, rejects) in [
        ("-perm", "+x=644", false),
        ("-perm", "/000", false),
        ("-regextype", "typo", true),
        ("-regextype", "findutils-default", false),
    ] {
        let p = find_for_platform(
            OsDialect::Linux,
            &["/usr/bin/find", "/srv", primary, operand, "-delete"],
        );
        assert_eq!(find_rejection(&p), rejects, "{primary} {operand}");
        assert!(has_op(&p, "filesystem.read"));
    }
}

#[test]
fn find_regex_rejection_uses_the_dialect_at_that_primary() {
    for (platform, args, rejects) in [
        (OsDialect::Macos, vec![".", "-regex", "("], false),
        (OsDialect::Macos, vec!["-EL", ".", "-regex", "("], true),
        (OsDialect::Macos, vec![".", "-iregex", r"\("], true),
        (OsDialect::Macos, vec![".", "-regex", r"base\)"], true),
        (OsDialect::Linux, vec![".", "-regex", r"\("], true),
        (OsDialect::Linux, vec![".", "-regex", r"base\)"], true),
        (
            OsDialect::Linux,
            vec![".", "-regex", "(", "-regextype", "posix-extended"],
            false,
        ),
        (
            OsDialect::Linux,
            vec![".", "-regextype", "posix-extended", "-regex", "("],
            true,
        ),
        (
            OsDialect::Linux,
            vec![".", "-regextype", "posix-extended", "-regex", "base)"],
            false,
        ),
        (OsDialect::Linux, vec![".", "-regex", "[]]"], false),
        (
            OsDialect::Linux,
            vec![".", "-regextype", "awk", "-regex", r"[a\]"],
            true,
        ),
        (
            OsDialect::Linux,
            vec![".", "-regextype", "posix-basic", "-regex", r"[a\]"],
            false,
        ),
    ] {
        let mut argv = vec!["/usr/bin/find"];
        argv.extend(args);
        let plan = find_for_platform(platform, &argv);
        assert_eq!(find_rejection(&plan), rejects, "{platform:?}: {argv:?}");
        assert!(has_op(&plan, "filesystem.read"));
    }
}

#[test]
fn find_regex_checks_patterns_past_named_classes_and_distinguishes_intervals() {
    for (platform, args, rejects) in [
        (
            OsDialect::Macos,
            vec![".", "-iregex", "[[:digit:]]/x["],
            true,
        ),
        (
            OsDialect::Linux,
            vec![".", "-iregex", "[[:digit:]]/x["],
            true,
        ),
        (
            OsDialect::Linux,
            vec![".", "-iregex", "[[:digit:]]/x[]]"],
            false,
        ),
        (OsDialect::Linux, vec![".", "-iregex", "[[:digit:]"], false),
        (
            OsDialect::Macos,
            vec!["-E", ".", "-regex", "[[:digit:]]{5,2}"],
            true,
        ),
        (
            OsDialect::Macos,
            vec![".", "-regex", r"report\{05,02\}"],
            true,
        ),
        (OsDialect::Macos, vec![".", "-regex", "report{5,2}"], false),
        (
            OsDialect::Macos,
            vec!["-E", ".", "-regex", "report{2,5}"],
            false,
        ),
        (
            OsDialect::Macos,
            vec!["-E", ".", "-regex", "report|{5,2}"],
            false,
        ),
    ] {
        let mut argv = vec!["/usr/bin/find"];
        argv.extend(args);
        let plan = find_for_platform(platform, &argv);
        assert_eq!(find_rejection(&plan), rejects, "{platform:?}: {argv:?}");
        assert!(has_op(&plan, "filesystem.read"));
    }
}

#[test]
fn find_start_point_conflicts_keep_writes_and_recovered_actions() {
    for args in [
        vec!["/srv", "-files0-from", "./roots"],
        vec!["-files0-from", "-", "-ok", "echo", "{}", ";"],
        vec!["-okdir", "echo", "{}", ";", "-files0-from", "-"],
    ] {
        let mut argv = vec!["/usr/bin/find"];
        let confirms = args.iter().any(|arg| matches!(*arg, "-ok" | "-okdir"));
        argv.extend(args);
        argv.extend(["-fprint", "/out/list", "-delete"]);
        let p = find_for_platform(OsDialect::Linux, &argv);
        assert!(find_rejection(&p), "{argv:?}");
        assert!(has(&p, "filesystem.write", "/out/list"));
        assert!(has_op(&p, "filesystem.read"));
        assert!(has_op(&p, "filesystem.delete"));
        assert_eq!(
            p.effects.iter().any(|effect| matches!(
                &effect.resource,
                ResourceExpr::Concrete { identity: ResourceIdentity::Process { executable, .. } }
                    if effect.operation.0 == "process.exec" && executable == "echo"
            )),
            confirms
        );
    }
    let p = find_for_platform(
        OsDialect::Linux,
        &[
            "/usr/bin/find",
            "-files0-from",
            "-",
            "-ok",
            "echo",
            "{}",
            ";",
            "-files0-from",
            "./roots",
        ],
    );
    assert!(!find_rejection(&p));
    assert!(has_op(&p, "filesystem.read"));
}

#[test]
fn find_rejection_depends_on_the_prefix_in_its_own_launch() {
    for platform in [OsDialect::Macos, OsDialect::Linux] {
        for (source, rejects) in [
            (
                r#"/usr/bin/./find /stand-in -maxdepth bad -name "$(date)" -delete"#,
                true,
            ),
            (
                r#"/usr/bin/find /stand-in -maxdepth bad -name *.tmp -delete"#,
                true,
            ),
            (
                r#"if maybe; then primary=-true; else primary=-invalid; fi; /usr/bin/find /stand-in "$primary" -delete"#,
                false,
            ),
        ] {
            let p = Engine::new()
                .analyze(&Subject::Shell {
                    source: source.into(),
                    cwd: Some("/w".into()),
                    context: HostContext {
                        os_dialect: platform,
                        ..Default::default()
                    },
                })
                .unwrap();
            validate_plan(&p).unwrap();
            assert_eq!(find_rejection(&p), rejects, "{platform:?} {source}");
            assert!(has_op(&p, "filesystem.read"));
            if source.contains("$(date)") {
                assert!(p.effects.iter().any(|effect| matches!(
                    &effect.resource,
                    ResourceExpr::Concrete { identity: ResourceIdentity::Process { executable, .. } }
                        if effect.operation.0 == "process.exec" && executable == "date"
                )));
            }
        }
    }
}

#[test]
fn find_rejection_keeps_actions_after_unrecognized_primaries_and_values() {
    for platform in [OsDialect::Macos, OsDialect::Linux] {
        for expression in [
            &["-unfamiliar", "-delete"][..],
            &["-type", "z", "-delete"][..],
            &["-type", "-delete"][..],
            &["-unfamiliar", "-exec", "rm", "-f", "/out/file", ";"][..],
        ] {
            let mut argv = vec!["/usr/bin/find", "/out/file"];
            argv.extend(expression);
            let p = find_for_platform(platform, &argv);
            assert!(find_rejection(&p), "{platform:?} {expression:?}");
            assert!(
                has(&p, "filesystem.delete", "/out/file"),
                "{platform:?} {expression:?}"
            );
        }
        let p = find_for_platform(
            platform,
            &["/usr/bin/find", "/out/file", "-name", "-delete"],
        );
        assert!(!find_rejection(&p));
        assert!(!has_op(&p, "filesystem.delete"));
    }
    let p = find_for_platform(
        OsDialect::Macos,
        &["/usr/bin/find", "/out/file", "-printf", "-delete"],
    );
    assert!(find_rejection(&p));
    assert!(has(&p, "filesystem.delete", "/out/file"));
}

#[test]
fn find_uses_the_current_directory_only_when_no_start_path_is_given() {
    let p = context_plan(&["find", "-exec", "rm", "-f", "{}", ";"]);
    let del = p
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "filesystem.delete")
        .unwrap();
    let ResourceExpr::Union { alternatives } = &del.resource else {
        panic!("default find match must include cwd and its descendants");
    };
    assert!(
        alternatives
            .iter()
            .any(|resource| resource_fs_path(resource) == Some("/w"))
    );
    assert!(alternatives.iter().any(
        |resource| matches!(resource, ResourceExpr::Pattern { pattern: effinterp_proto::ResourcePattern::FsPath { glob: pattern, .. } } if pattern == "/w/**")
    ));

    let empty_path = context_plan(&["find", "", "-delete"]);
    assert!(!empty_path.effects.iter().any(|effect| {
        effect.operation.0 == "filesystem.delete" || effect.operation.0 == "filesystem.read"
    }));
}

#[test]
fn find_leading_options_precede_the_start_paths() {
    // Only -L descends through symbolic links, so only it leaves the matches
    // below a start path uncertain.
    for (option, follows) in [("-L", true), ("-P", false)] {
        let p = plan(&[
            "find", option, "/etc", "-name", "passwd", "-exec", "rm", "-rf", "{}", "+",
        ]);
        assert!(has(&p, "filesystem.delete", "/etc/passwd"), "{option}");
        assert!(!has(&p, "filesystem.read", "/w"), "{option}");
        assert_eq!(
            p.boundaries.iter().any(|boundary| {
                boundary.reason == effinterp_proto::BoundaryReason::OBSERVATION_UNAVAILABLE
            }),
            follows,
            "{option}"
        );
    }
}

#[test]
fn find_scope_does_not_depend_on_unrelated_environment() {
    for argv in [
        &["find", "/tmp", "-exec", "rm", "-f", "{}", ";"][..],
        &["find", "-exec", "rm", "-f", "{}", ";"][..],
    ] {
        let plain = plan(argv);
        let contextual = context_plan(argv);
        let delete = plain
            .effects
            .iter()
            .find(|effect| effect.operation.0 == "filesystem.delete")
            .unwrap();
        assert!(matches!(delete.resource, ResourceExpr::Union { .. }));
        assert_eq!(
            delete.resource,
            contextual
                .effects
                .iter()
                .find(|effect| effect.operation.0 == "filesystem.delete")
                .unwrap()
                .resource
        );
    }
}

// --- kill family ---

#[test]
fn kill_pid_signals_an_opaque_process() {
    let p = plan(&["kill", "-9", "1234"]);
    let sig = p
        .effects
        .iter()
        .find(|e| e.operation.0 == "process.signal")
        .expect("signal");
    assert!(matches!(sig.resource, ResourceExpr::Unresolved { .. }));
    assert_eq!(
        sig.attributes["force"],
        effinterp_proto::AttrValue::Bool(true)
    );
}

#[test]
fn kill_signal_option_value_is_not_a_process_target() {
    let p = plan(&["kill", "-s", "TERM", "1234"]);
    let signals = p
        .effects
        .iter()
        .filter(|effect| effect.operation.0 == "process.signal")
        .collect::<Vec<_>>();
    assert_eq!(signals.len(), 1);
    assert!(matches!(
        signals[0].resource,
        ResourceExpr::Unresolved { .. }
    ));
    assert!(!signals[0].attributes.contains_key("force"));
}

#[test]
fn killall_signals_a_named_executable() {
    let p = plan(&["killall", "nginx"]);
    let sig = p
        .effects
        .iter()
        .find(|e| e.operation.0 == "process.signal")
        .unwrap();
    assert!(matches!(
        &sig.resource,
        ResourceExpr::Concrete { identity: ResourceIdentity::Process { executable, .. } } if executable == "nginx"
    ));
}

// --- mount ---

#[test]
fn mount_targets_the_mountpoint() {
    let p = plan(&["mount", "-t", "ext4", "/dev/sdb1", "/mnt/data"]);
    assert!(has(&p, "filesystem.mount", "/mnt/data"));
}

#[test]
fn umount_targets_the_mountpoint() {
    let p = plan(&["umount", "/mnt/data"]);
    assert!(has(&p, "filesystem.unmount", "/mnt/data"));
}

// --- zip family ---

#[test]
fn unzip_reads_archive_and_writes_into_dir() {
    for argv in [
        vec!["unzip", "/tmp/a.zip", "-d", "/out"],
        vec!["unzip", "-o-l", "/tmp/a.zip", "-d", "/out"],
        vec!["unzip", "-l", "--l", "/tmp/a.zip", "-d", "/out"],
        vec!["unzip", "-l", "--v", "/tmp/a.zip", "-d", "/out"],
        vec!["unzip", "-v", "---l", "/tmp/a.zip", "-d", "/out"],
        vec!["unzip", "-l", "--xl", "/tmp/a.zip", "-d", "/out"],
        vec!["unzip", "-Pl", "/tmp/a.zip", "-d", "/out"],
        vec!["unzip", "-P", "l", "/tmp/a.zip", "-d", "/out"],
        vec!["unzip", "-od/out", "/tmp/a.zip"],
        vec!["unzip", "/tmp/a.zip", "-x", "-l", "-d", "/out"],
        vec!["unzip", "/tmp/a.zip", "settings.json", "-v", "-d", "/out"],
        vec![
            "unzip",
            "-d",
            "/out",
            "/tmp/a.zip",
            "-x",
            "-d",
            "/elsewhere",
        ],
    ] {
        let p = plan(&argv);
        assert!(has(&p, "filesystem.read", "/tmp/a.zip"), "{argv:?}");
        assert!(p.effects.iter().any(|e| e.operation.0 == "filesystem.write"
            && matches!(&e.resource, ResourceExpr::Pattern { pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. } } if glob == "/out/**")), "{argv:?}");
    }
}

#[test]
fn unzip_list_reads_the_archive_and_does_not_write() {
    for options in [
        vec!["-l"],
        vec!["-ll", "--l"],
        vec!["-l", "--l", "-l"],
        vec!["-q-q", "-l"],
        vec!["-l", "-Pl"],
        vec!["-v", "--l"],
        vec!["---ql"],
        vec!["-l", "/tmp/a.zip", "-x", "-l"],
        vec!["-Z", "-1"],
        vec!["-Z1"],
        vec!["--qq-wrong", "-Z1"],
    ] {
        let mut argv = vec!["unzip"];
        argv.extend(options);
        argv.extend(["/tmp/a.zip", "-d", "/out"]);
        let p = Engine::new()
            .analyze(&Subject::Exec {
                argv: argv.iter().map(|arg| arg.to_string()).collect(),
                cwd: Some("/w".into()),
                context: HostContext {
                    env_unset: [
                        "UNZIP".into(),
                        "UNZIPOPT".into(),
                        "ZIPINFO".into(),
                        "ZIPINFOOPT".into(),
                    ]
                    .into(),
                    ..Default::default()
                },
            })
            .unwrap();
        assert!(has(&p, "filesystem.read", "/tmp/a.zip"));
        assert!(
            p.effects
                .iter()
                .all(|effect| effect.operation.0 != "filesystem.write"),
            "{argv:?}"
        );
        assert_eq!(
            p.effects
                .iter()
                .any(|effect| effect.operation.0 == "process.exec"
                    && effect.attributes.contains_key("argument_rejection")),
            argv[1] == "--qq-wrong"
        );
    }
}

#[test]
fn unzip_unknown_long_option_retains_an_unresolved_extraction() {
    for (options, variable) in [
        (vec!["--catalog-option"], None),
        (vec!["--novel"], None),
        (vec!["-l", "--catalog-option"], None),
        (vec!["-l"], Some("--catalog-option=example")),
    ] {
        let mut context = HostContext {
            env_unset: ["UNZIP".into(), "UNZIPOPT".into()].into(),
            ..Default::default()
        };
        if let Some(variable) = variable {
            context.env_unset.remove("UNZIP");
            context.env.insert("UNZIP".into(), variable.into());
        }
        let p = Engine::new()
            .analyze(&Subject::Exec {
                argv: ["unzip"]
                    .into_iter()
                    .chain(options)
                    .chain(["/workspace/example.zip", "-d", "out"])
                    .map(str::to_string)
                    .collect(),
                cwd: Some("/workspace".into()),
                context,
            })
            .unwrap();
        validate_plan(&p).unwrap();
        assert!(has(&p, "filesystem.read", "/workspace/example.zip"));
        let write = p
            .effects
            .iter()
            .find(|e| e.operation.0 == "filesystem.write")
            .unwrap();
        assert!(matches!(&write.resource, ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. }
        } if glob == "/workspace/out/**"));
        assert_eq!(
            write.attributes.get("archive_extraction"),
            Some(&AttrValue::Bool(true))
        );
        assert!(!write.attributes.contains_key("extracts_archive"));
        assert!(
            p.boundaries
                .iter()
                .any(|b| b.reason == effinterp_proto::BoundaryReason::UNRECOGNIZED_ARGUMENTS)
        );
    }
}

#[test]
fn unzip_rejection_keeps_the_named_member_and_destination() {
    for (first, rejects) in [("--qq-wrong", true), ("-d", false)] {
        let argv = if rejects {
            vec!["unzip", first, "a.zip", "member", "-d", "--qq-wrong"]
        } else {
            vec!["unzip", first, "--qq-wrong", "a.zip", "member"]
        };
        let p = Engine::new()
            .analyze(&Subject::Exec {
                argv: argv.into_iter().map(str::to_owned).collect(),
                cwd: Some("/w".into()),
                context: HostContext {
                    env_unset: ["UNZIP".into(), "UNZIPOPT".into()].into(),
                    ..Default::default()
                },
            })
            .unwrap();
        validate_plan(&p).unwrap();
        assert!(has(&p, "filesystem.read", "/w/a.zip"));
        assert!(has(&p, "filesystem.write", "/w/--qq-wrong/member"));
        assert_eq!(
            p.effects
                .iter()
                .any(|effect| effect.operation.0 == "process.exec"
                    && effect.attributes.contains_key("argument_rejection")),
            rejects
        );
    }
    for (program, rejects) in [("unzip", true), ("/usr/bin/unzip", false)] {
        let p = Engine::new()
            .analyze(&Subject::Exec {
                argv: [program, "a.zip", "--qq-wrong", "-d", "out"]
                    .map(str::to_owned)
                    .into(),
                cwd: Some("/w".into()),
                context: HostContext {
                    os_dialect: effinterp_proto::OsDialect::Macos,
                    env_unset: ["UNZIP".into(), "UNZIPOPT".into()].into(),
                    ..Default::default()
                },
            })
            .unwrap();
        validate_plan(&p).unwrap();
        assert!(has(&p, "filesystem.write", "/w/out/--qq-wrong"));
        assert_eq!(
            p.effects
                .iter()
                .any(|effect| effect.operation.0 == "process.exec"
                    && effect.attributes.contains_key("argument_rejection")),
            rejects
        );
    }
}

#[test]
fn unzip_environment_defaults_precede_argv_and_unknown_values_keep_writes() {
    for (primary, alternate, writes) in [
        (Some("--"), None, true),
        (None, Some("--"), true),
        (Some("  "), Some("--"), true),
        (Some("-q"), Some("--"), false),
        (Some("\"--\""), None, true),
        (Some("-P \"-l\""), None, false),
    ] {
        let mut context = HostContext {
            env_unset: ["UNZIP".into(), "UNZIPOPT".into()].into(),
            ..Default::default()
        };
        for (name, value) in [("UNZIP", primary), ("UNZIPOPT", alternate)] {
            if let Some(value) = value {
                context.env_unset.remove(name);
                context.env.insert(name.into(), value.into());
            }
        }
        let p = Engine::new()
            .analyze(&Subject::Exec {
                argv: ["unzip", "-l", "/tmp/a.zip", "-d", "/out"]
                    .map(str::to_string)
                    .into(),
                cwd: Some("/w".into()),
                context,
            })
            .unwrap();
        validate_plan(&p).unwrap();
        assert_eq!(
            has_op(&p, "filesystem.write"),
            writes,
            "UNZIP={primary:?} UNZIPOPT={alternate:?}"
        );
    }
    let unknown = plan(&["unzip", "-l", "/tmp/a.zip", "-d", "/out"]);
    assert!(has_op(&unknown, "filesystem.write"));
    assert!(
        unknown
            .boundaries
            .iter()
            .any(|b| b.reason == effinterp_proto::BoundaryReason::UNRECOGNIZED_ARGUMENTS)
    );
}

#[test]
fn cpio_listing_respects_the_host_dialect_and_retains_unknown_alternatives() {
    for (options, gnu_writes) in [
        (vec!["-ift"], false),
        (vec!["-i", "-f", "-t"], false),
        (vec!["-i", "--passphrase", "-t"], false),
        (vec!["-i", "settings.json", "-t"], true),
        (vec!["-i", "*", "-t"], true),
        (vec!["-i", "settings.json", "-D", "/out"], true),
        (vec!["-Wextract"], false),
        (vec!["-Wext"], false),
        (vec!["-W", "e"], false),
    ] {
        for (dialect, writes) in [
            (effinterp_proto::OsDialect::Linux, gnu_writes),
            (effinterp_proto::OsDialect::Macos, true),
            (effinterp_proto::OsDialect::Unknown, true),
        ] {
            let p = Engine::new()
                .analyze(&Subject::Exec {
                    argv: std::iter::once("cpio")
                        .chain(options.iter().copied())
                        .map(str::to_string)
                        .collect(),
                    cwd: Some("/w".into()),
                    context: HostContext {
                        os_dialect: dialect,
                        ..Default::default()
                    },
                })
                .unwrap();
            validate_plan(&p).unwrap();
            assert_eq!(
                has_op(&p, "filesystem.write"),
                writes,
                "{dialect:?} {options:?}"
            );
            if writes {
                assert!(p.effects.iter().filter(|effect| effect.operation.0 == "filesystem.write")
                    .all(|effect| matches!(&effect.resource, ResourceExpr::Pattern { pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. } } if glob == "/w/**")), "{dialect:?} {options:?}");
            }
        }
    }
    let p = plan(&["cpio", "-i", "-f", "-D", "/out"]);
    for target in ["/w/**", "/out/**"] {
        assert!(p.effects.iter().any(|effect| effect.operation.0 == "filesystem.write"
            && matches!(&effect.resource, ResourceExpr::Pattern { pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. } } if glob == target)), "{target}");
    }
}

#[test]
fn cpio_extract_writes_the_directory() {
    for (options, partial) in [
        (vec!["-id"], false),
        (vec!["-i", "-H", "newc"], false),
        (vec!["-i", "--direc", "/out"], false),
        (vec!["-fdi", "*.txt"], false),
        (vec!["-i", "-M", "-t"], false),
        (vec!["-i", "--quiet"], true),
        (vec!["-idm", "--no-absolute-filenames"], true),
        (vec!["-i", "--frobnicate"], true),
        (vec!["-i", "--li"], true),
        (vec!["-i", "--list=value"], true),
    ] {
        let mut argv = vec!["cpio", "-D", "/out"];
        argv.extend(options);
        let p = plan(&argv);
        assert!(p.effects.iter().any(|effect| {
            effect.operation.0 == "filesystem.write"
                && matches!(&effect.resource, ResourceExpr::Pattern { pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. } } if glob == "/out/**")
        }), "{argv:?}");
        assert_eq!(
            p.boundaries.iter().any(|boundary| boundary.reason
                == effinterp_proto::BoundaryReason::UNRECOGNIZED_ARGUMENTS),
            partial,
            "{argv:?}"
        );
    }
    let p = plan(&[
        "cpio",
        "-i",
        "-I",
        "/tmp/a.cpio",
        "-E",
        "/tmp/pat",
        "-D",
        "/out",
    ]);
    assert!(has(&p, "filesystem.read", "/tmp/a.cpio"));
    assert!(has(&p, "filesystem.read", "/tmp/pat"));
    for list in ["-t", "--list", "--lis"] {
        let listed = plan(&["cpio", "-i", list, "-H", "newc", "-D", "/out"]);
        assert!(!has_op(&listed, "filesystem.write"), "{list}");
    }
}

#[test]
fn tar_listing_requires_a_supported_spelling_for_its_dialect() {
    for (argv, writes) in [
        (&["tar", "--list", "-f", "example.tar"][..], false),
        (
            &["tar", "-xf", "example.tar", "-C", "out", "--lis"][..],
            true,
        ),
        (&["bsdtar", "--lis", "-f", "example.tar"][..], false),
    ] {
        let p = plan(argv);
        assert!(has(&p, "filesystem.read", "/w/example.tar"), "{argv:?}");
        assert_eq!(has_op(&p, "filesystem.write"), writes, "{argv:?}");
    }
    for program in ["tar", "bsdtar"] {
        let invalid = plan(&[program, "-xf", "example.tar", "--list=value"]);
        assert!(!has(&invalid, "filesystem.read", "/w/example.tar"));
        assert!(!has_op(&invalid, "filesystem.write"));
        assert!(invalid.boundaries.iter().any(|boundary| {
            boundary.reason == effinterp_proto::BoundaryReason::MODEL_COVERAGE
                && boundary
                    .detail
                    .as_deref()
                    .is_some_and(|detail| detail.contains("--list"))
        }));
    }
}

#[test]
fn rsync_recursive_destination_write_carries_the_flag() {
    let p = plan(&["rsync", "-a", "/tmp/payload/", "/out"]);
    let write = p
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "filesystem.write")
        .expect("destination write");
    assert_eq!(
        write.attributes.get("recursive"),
        Some(&AttrValue::Bool(true))
    );
}

#[test]
fn gzip_models_input_and_derived_output_identity() {
    let p = plan(&["gzip", "/tmp/big.log"]);
    let environment = p
        .effects
        .iter()
        .find(|effect| {
            effect.operation.0 == "environment.read"
                && matches!(
                    &effect.resource,
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::EnvironmentVariable { name }
                    } if name == "GZIP"
                )
        })
        .expect("gzip environment dependency");
    assert_eq!(
        environment.request_assurance,
        effinterp_proto::RequestAssurance::Conservative
    );
    assert_eq!(environment.modality, effinterp_proto::Modality::May);
    assert!(has(&p, "filesystem.read", "/tmp/big.log"));
    assert!(has(&p, "filesystem.write", "/tmp/big.log.gz"));
    assert!(has(&p, "filesystem.delete", "/tmp/big.log"));
    assert_eq!(
        p.effects
            .iter()
            .find(|effect| effect.operation.0 == "filesystem.read")
            .unwrap()
            .attributes["access_purpose"],
        effinterp_proto::AttrValue::String("program_input".into())
    );

    let custom = plan(&["gzip", "-kS.packed", "/tmp/big.log"]);
    assert!(has(&custom, "filesystem.read", "/tmp/big.log"));
    assert!(has(&custom, "filesystem.write", "/tmp/big.log.packed"));
    assert!(!has_op(&custom, "filesystem.delete"));

    let gunzip = plan(&["gunzip", "/tmp/archive.tgz"]);
    assert!(has(&gunzip, "filesystem.read", "/tmp/archive.tgz"));
    assert!(has(&gunzip, "filesystem.write", "/tmp/archive.tar"));
    assert!(has(&gunzip, "filesystem.delete", "/tmp/archive.tgz"));

    let restored = plan(&["gunzip", "--no-name", "-N", "/tmp/carrier.gz"]);
    assert!(has(&restored, "filesystem.read", "/tmp/carrier.gz"));
    assert!(!has_op(&restored, "filesystem.write"));
    assert!(has(&restored, "filesystem.delete", "/tmp/carrier.gz"));
    assert!(!restored.boundaries.is_empty());

    let suffix_named = plan(&["gunzip", "--name", "-n", "-k", "/tmp/carrier.gz"]);
    assert!(has(&suffix_named, "filesystem.read", "/tmp/carrier.gz"));
    assert!(has(&suffix_named, "filesystem.write", "/tmp/carrier"));
    assert!(!has_op(&suffix_named, "filesystem.delete"));
}

#[test]
fn gzip_stdout_and_nontransforming_modes_do_not_mutate_inputs() {
    for argv in [
        &["gzip", "-c", "/tmp/big.log"][..],
        &["gunzip", "-c", "/tmp/big.log.gz"],
        &["gzip", "-l", "/tmp/big.log.gz"],
        &["gzip", "-t", "/tmp/big.log.gz"],
    ] {
        let p = plan(argv);
        assert!(has_op(&p, "filesystem.read"), "{argv:?}");
        assert!(!has_op(&p, "filesystem.write"), "{argv:?}");
        assert!(!has_op(&p, "filesystem.delete"), "{argv:?}");
    }
}

#[test]
fn gzip_refuses_to_invent_outputs_for_unresolved_grammars() {
    for argv in [
        &["gzip", "-S", "/bad", "/tmp/big.log"][..],
        &["gzip", "-Z", "/tmp/big.log"],
    ] {
        let p = plan(argv);
        assert!(!has_op(&p, "filesystem.write"), "{argv:?}");
        assert!(!has_op(&p, "filesystem.delete"), "{argv:?}");
        assert!(!p.boundaries.is_empty(), "{argv:?}");
    }
    for argv in [
        &["gzip", "--quiet=garbage", "/tmp/big.log"][..],
        &["gzip", "--future", "value", "/tmp/big.log"],
    ] {
        let p = plan(argv);
        assert!(has(&p, "filesystem.read", "/tmp/big.log"), "{argv:?}");
        assert!(has(&p, "filesystem.write", "/tmp/big.log.gz"), "{argv:?}");
        assert!(has(&p, "filesystem.delete", "/tmp/big.log"), "{argv:?}");
        assert!(
            p.boundaries
                .iter()
                .any(|b| b.reason.as_str() == "unrecognized_arguments")
        );
    }

    let recursive = plan(&["gzip", "-r", "/tmp/tree"]);
    assert!(has(&recursive, "filesystem.read", "/tmp/tree"));
    assert!(!has_op(&recursive, "filesystem.write"));
    assert!(!has_op(&recursive, "filesystem.delete"));
    assert!(!recursive.boundaries.is_empty());

    for argv in [
        &["gunzip", "/tmp/plain"][..],
        &["gunzip", "-c", "/tmp/plain"],
    ] {
        let suffix_search = plan(argv);
        assert!(!has_op(&suffix_search, "filesystem.read"), "{argv:?}");
        assert!(!has_op(&suffix_search, "filesystem.write"), "{argv:?}");
        assert!(!has_op(&suffix_search, "filesystem.delete"), "{argv:?}");
        assert!(!suffix_search.boundaries.is_empty(), "{argv:?}");
    }

    let inherited = env_plan(&["gzip", "-k", "/tmp/big.log"], "GZIP", "-d -S .old");
    let read = inherited
        .effects
        .iter()
        .find(|effect| {
            effect.operation.0 == "filesystem.read" && fs_path(effect) == Some("/tmp/big.log")
        })
        .expect("conservative possible read");
    assert!(!read.attributes.contains_key("access_purpose"));
    assert!(!has_op(&inherited, "filesystem.write"));
    assert!(!has_op(&inherited, "filesystem.delete"));
    assert!(!has_op(&inherited, "process.stream_transform"));
    assert!(!inherited.boundaries.is_empty());
}

#[test]
fn stream_decoders_state_every_file_they_read_write_or_remove() {
    // LZ4 removes its input after decoding, even to stdout, unless a later
    // `-k` keeps it; Zstandard ignores `--rm` when it writes to stdout.
    let removed = plan(&["lz4", "-dc", "--rm", "/w/a.lz4"]);
    assert!(has(&removed, "filesystem.delete", "/w/a.lz4"));
    let kept = plan(&["lz4", "-dc", "--rm", "-k", "/w/a.lz4"]);
    assert!(!has_op(&kept, "filesystem.delete"));
    let to_stdout = plan(&["zstd", "-dc", "--rm", "/w/a.zst"]);
    assert!(!has_op(&to_stdout, "filesystem.delete"));

    // A native output argument receives the decoded bytes.
    for (argv, output) in [
        (
            &["zstd", "-d", "--rm", "-o", "/w/out", "/w/a.zst"][..],
            "/w/out",
        ),
        (&["lz4", "-d", "/w/a.lz4", "/w/out"], "/w/out"),
    ] {
        let p = plan(argv);
        assert!(has(&p, "filesystem.write", output), "{argv:?}");
        assert!(has_op(&p, "process.stream_transform"), "{argv:?}");
    }
    assert!(has(
        &plan(&["zstd", "-d", "--rm", "-o", "/w/out", "/w/a.zst"]),
        "filesystem.delete",
        "/w/a.zst"
    ));

    // A dictionary and a member list are files the decode reads.
    assert!(has(
        &plan(&["zstd", "-dc", "-D", "/w/dict", "/w/a.zst"]),
        "filesystem.read",
        "/w/dict"
    ));
    for argv in [
        &["7z", "x", "-so", "/w/a.7z", "@/w/list"][..],
        &["7z", "x", "-so", "/w/a.7z", "-i@/w/list"],
    ] {
        assert!(has(&plan(argv), "filesystem.read", "/w/list"), "{argv:?}");
    }

    let list = plan(&["lz4cat", "--list", "/w/a.lz4"]);
    assert!(!has_op(&list, "process.stream_transform"));
}

#[test]
fn argument_rejection_retains_explicit_stream_decode() {
    for (argv, path) in [
        (&["7z", "x", "-so", "-zinvented", "/w/a.7z"][..], "/w/a.7z"),
        (&["7z", "e", "-i@", "/w/a.7z", "-so"][..], "/w/a.7z"),
        (&["7z", "x", "-so", "/w/a.7z", "@"], "/w/a.7z"),
        (&["zstdcat", "--invented", "/w/a.zst"], "/w/a.zst"),
        (&["zstdcat", "-Z", "--", "/w/a.zst"], "/w/a.zst"),
        (&["zstd", "-dc", "--invented=value", "/w/a.zst"], "/w/a.zst"),
    ] {
        let p = plan(argv);
        assert!(has_op(&p, "process.stream_transform"), "{argv:?}");
        assert!(has(&p, "filesystem.read", path), "{argv:?}");
        assert!(
            p.boundaries
                .iter()
                .any(|b| b.reason.as_str() == "unrecognized_arguments"),
            "{argv:?}"
        );
    }
}

#[test]
fn argument_rejection_keeps_decoder_display_modes_out_of_data_flow() {
    for argv in [
        &["xzcat", "--long-help", "sample.xz"][..],
        &["lzcat", "--info-memory", "sample.lzma"],
        &["xzcat", "--robot", "--info-memory", "sample.xz"],
        &["7z", "x", "-h", "-so", "sample.7z"],
        &["7z", "e", "-so", "sample.7z", "-?"],
        &["7za", "x", "--help", "-so", "sample.7z"],
    ] {
        let p = plan(argv);
        assert!(!has_op(&p, "filesystem.read"), "{argv:?}");
        assert!(!has_op(&p, "process.stream_transform"), "{argv:?}");
    }
    for argv in [
        &["xzcat", "--", "--long-help"][..],
        &["xzcat", "--info-memory=invalid", "sample.xz"],
        &["7z", "x", "-so", "--", "-h"],
    ] {
        let p = plan(argv);
        assert!(has_op(&p, "filesystem.read"), "{argv:?}");
        assert!(has_op(&p, "process.stream_transform"), "{argv:?}");
    }
}

// --- chattr ---

#[test]
fn chattr_is_a_metadata_change_not_a_mode_write() {
    let p = plan(&["chattr", "+i", "/etc/passwd"]);
    assert!(has(&p, "filesystem.metadata", "/etc/passwd"));
    assert!(p.effects.iter().any(|effect| {
        effect.operation.as_str() == "filesystem.metadata"
            && effect.attributes.get("action") == Some(&AttrValue::String("chattr".into()))
    }));
    // The +i spec is not itself a path.
    assert!(!p.effects.iter().any(|e| fs_path(e) == Some("/w/+i")));
}

#[test]
fn install_directory_effect_carries_its_explicit_mode() {
    for argv in [
        &["install", "-d", "-m", "600", "dir"][..],
        &["install", "--directory", "--mode=600", "dir"][..],
    ] {
        let p = plan(argv);
        let directory = p
            .effects
            .iter()
            .find(|effect| {
                effect.operation.0 == "filesystem.create" && fs_path(effect) == Some("/w/dir")
            })
            .unwrap();
        assert_eq!(
            directory.attributes.get("directory"),
            Some(&AttrValue::Bool(true))
        );
        assert_eq!(
            directory.attributes.get("mode"),
            Some(&AttrValue::String("600".into()))
        );
    }
}

#[test]
fn setfacl_specs_are_not_metadata_targets_and_edits_are_permission_changes() {
    for argv in [
        &["setfacl", "-m", "u:alice:rwx", "/srv/data"][..],
        &["setfacl", "-x", "u:bob", "/srv/data"],
        &["setfacl", "--set", "u::rw,g::r,o::-", "/srv/data"],
        &["setfacl", "-Rm", "u:alice:rwx", "/srv/data"],
        &["setfacl", "-dm", "u:alice:rwx", "/srv/data"],
        &["setfacl", "-nm", "u:alice:rwx", "/srv/data"],
        &["setfacl", "-Rx", "u:bob", "/srv/data"],
    ] {
        let p = plan(argv);
        let targets = p
            .effects
            .iter()
            .filter(|effect| effect.operation.0 == "filesystem.metadata")
            .filter_map(fs_path)
            .collect::<Vec<_>>();
        assert_eq!(targets, vec!["/srv/data"], "{argv:?}");
        assert!(p.effects.iter().any(|effect| {
            effect.operation.as_str() == "filesystem.metadata"
                && effect.attributes.get("action") == Some(&AttrValue::String("chmod".into()))
                && effect.attributes.get("acl_edit") == Some(&AttrValue::Bool(true))
                && effect.request_assurance == effinterp_proto::RequestAssurance::Exact
        }));
    }
    // `--test` only lists the ACLs an edit would produce.
    for argv in [
        &["setfacl", "--test", "-R", "-m", "u:alice:rwx", "/etc"][..],
        &["setfacl", "-tm", "u:alice:rwx", "/srv/data"],
    ] {
        let p = plan(argv);
        assert!(
            p.effects
                .iter()
                .all(|effect| effect.operation.0 != "filesystem.metadata"),
            "{argv:?}"
        );
    }
    // Regression: an `other` entry granting write was never a world-write
    // fact, so fs-permission-weaken missed `setfacl -m o::rwx`. Default
    // entries, a later entry that takes write back, and a `--set` that omits
    // `other` grant nothing on the target.
    let data: &[&str] = &["/srv/data"];
    for (argv, granted) in [
        (&["setfacl", "-m", "o::rwx", "/srv/data"][..], data),
        (&["setfacl", "-m", "u:alice:r,other:rw", "/srv/data"], data),
        (&["setfacl", "--set", "u::rw,g::r,o::7", "/srv/data"], data),
        (&["setfacl", "-m", "o::rwx", "-m", "o::r", "/srv/data"], &[]),
        (
            &["setfacl", "-m", "o::rwx", "--set", "u::rw", "/srv/data"],
            &[],
        ),
        (&["setfacl", "-m", "d:o::rwx", "/srv/data"], &[]),
        (&["setfacl", "-dm", "o::rwx", "/srv/data"], &[]),
        (&["setfacl", "--set", "u::rw,g::r,o::-", "/srv/data"], &[]),
        // Regression: the file name after -M was parsed as the ACL itself.
        (&["setfacl", "-M", "o::rw", "/srv/data"], &[]),
        (
            &["setfacl", "-m", "o::rwx", "-X", "o::rw", "/srv/data"],
            &[],
        ),
        // Regression: one result for the whole command was applied to every
        // file. setfacl applies options in order: -d only promotes later
        // entries, each file gets the changes given since the previous one,
        // and a --set of default entries leaves the access ACL alone.
        (
            &["setfacl", "-m", "o::rwx", "-d", "-m", "o::r-x", "/srv/data"],
            data,
        ),
        (
            &[
                "setfacl",
                "-m",
                "o::rwx",
                "/srv/data",
                "-m",
                "o::r-x",
                "/srv/other",
            ],
            data,
        ),
        (
            &[
                "setfacl",
                "-m",
                "o::r-x",
                "/srv/other",
                "-m",
                "o::rwx",
                "/srv/data",
            ],
            data,
        ),
        (
            &[
                "setfacl",
                "-m",
                "o::rwx",
                "--set",
                "d:u::rwx,d:g::r-x,d:o::r-x",
                "/srv/data",
            ],
            data,
        ),
        // Regression: --version and --help exit where they appear, but the
        // files after them were still changed.
        (&["setfacl", "--version", "-m", "o::rwx", "/srv/data"], &[]),
        (&["setfacl", "-m", "o::rwx", "--help", "/srv/data"], &[]),
        (
            &[
                "setfacl",
                "-m",
                "o::rwx",
                "/srv/data",
                "--help",
                "/srv/other",
            ],
            data,
        ),
    ] {
        let p = plan(argv);
        let targets: Vec<_> = p
            .effects
            .iter()
            .filter(|effect| {
                effect.operation.as_str() == "filesystem.metadata"
                    && effect.attributes.get("world_write") == Some(&AttrValue::Bool(true))
            })
            .filter_map(fs_path)
            .collect();
        assert_eq!(targets, granted, "{argv:?}");
    }
}

/// The `(target, action, recursive, world_write)` of each metadata change.
fn metadata_changes(p: &Plan) -> Vec<(String, String, bool, bool)> {
    let flag = |effect: &effinterp_proto::Effect, key: &str| {
        effect.attributes.get(key) == Some(&AttrValue::Bool(true))
    };
    p.effects
        .iter()
        .filter(|effect| effect.operation.0 == "filesystem.metadata")
        .map(|effect| {
            let action = match effect.attributes.get("action") {
                Some(AttrValue::String(action)) => action.clone(),
                _ => String::new(),
            };
            (
                fs_path(effect).unwrap_or_default().to_string(),
                action,
                flag(effect, "recursive"),
                flag(effect, "world_write"),
            )
        })
        .collect()
}

#[test]
fn apple_chmod_keeps_acl_targets_at_the_option_boundary() {
    // A rejected leading option used to hide the entire permission grant.
    // After the ACL and its entry, a dashed word is a file.
    let plan = Engine::new()
        .analyze(&Subject::Exec {
            argv: [
                "/bin/chmod",
                "--unknown",
                "+a",
                "everyone allow write",
                "--help",
            ]
            .map(str::to_owned)
            .to_vec(),
            cwd: Some("/w".into()),
            context: effinterp_proto::HostContext {
                os_dialect: effinterp_proto::OsDialect::Macos,
                ..Default::default()
            },
        })
        .unwrap();
    assert_eq!(
        metadata_changes(&plan),
        vec![("/w/--help".into(), "chmod".into(), false, true)]
    );
    assert!(plan.effects.iter().any(|effect| {
        effect.operation.0 == "process.exec" && effect.attributes.contains_key("argument_rejection")
    }));
}

#[test]
fn macos_chmod_acl_edits_are_permission_changes() {
    // Regression: `chmod +a` failed chmod's mode grammar, so an ACL entry
    // granting everyone write never reached fs-permission-weaken.
    for (argv, world_write) in [
        (&["chmod", "+a", "everyone allow write", "/p/f"][..], true),
        (
            &["chmod", "+a#", "0", "group:everyone allow add_file", "/p/f"],
            true,
        ),
        (
            &[
                "chmod",
                "=a#",
                "1",
                "everyone allow read,writesecurity",
                "/p/f",
            ],
            true,
        ),
        (&["chmod", "+ai", "everyone allow append", "/p/f"], true),
        // chmod_acl.c's `parse_entry` splits on `:` when the entry holds
        // one, skips empty permission fields, and reads one entry per line.
        (&["chmod", "+a", "everyone:allow:write", "/p/f"], true),
        (&["chmod", "+a", "group:everyone:allow write", "/p/f"], true),
        (&["chmod", "+a", "everyone allow write,read,", "/p/f"], true),
        (
            &[
                "chmod",
                "+a",
                "staff allow read\n\neveryone allow write",
                "/p/f",
            ],
            true,
        ),
        (
            &[
                "chmod",
                "+aii#",
                "0x1",
                "everyone allow write,inherited",
                "/p/f",
            ],
            true,
        ),
        (
            &["chmod", "+a#", " +2", "everyone allow write", "/p/f"],
            true,
        ),
        (&["chmod", "+a#", "", "everyone allow write", "/p/f"], true),
        (&["chmod", "-h", "+a", "everyone allow write", "/p/f"], true),
        (&["chmod", "+a", "staff allow write", "/p/f"], false),
        (&["chmod", "+a", "everyone deny write", "/p/f"], false),
        (
            &["chmod", "+a", "everyone allow read,execute", "/p/f"],
            false,
        ),
        (
            &["chmod", "+a", "everyone allow write,only_inherit", "/p/f"],
            false,
        ),
        (&["chmod", "-a", "everyone allow write", "/p/f"], false),
        (&["chmod", "-a#", "0", "/p/f"], false),
    ] {
        let p = plan(argv);
        assert_eq!(
            metadata_changes(&p),
            vec![("/p/f".into(), "chmod".into(), false, world_write)],
            "{argv:?}"
        );
        assert!(p.boundaries.is_empty(), "{argv:?}");
    }
    let p = plan(&["chmod", "-R", "+a", "everyone allow write", "/p", "/q"]);
    assert_eq!(
        metadata_changes(&p),
        vec![
            ("/p".into(), "chmod".into(), true, true),
            ("/q".into(), "chmod".into(), true, true),
        ]
    );
    // An entry chmod may reject still keeps the change, with its gap.
    for argv in [
        &["chmod", "+a", "everyone allow everything", "/p/f"][..],
        &["chmod", "+a", "everyone allow read, write", "/p/f"],
        &["chmod", "+a", "everyone allow ,", "/p/f"],
        &["chmod", "-a", "everyone", "/p/f"],
    ] {
        let p = plan(argv);
        assert_eq!(
            metadata_changes(&p),
            vec![("/p/f".into(), "chmod".into(), false, false)],
            "{argv:?}"
        );
        assert!(
            p.boundaries
                .iter()
                .any(|boundary| boundary.reason.as_str() == "unrecognized_arguments"),
            "{argv:?}"
        );
    }
    // Regression: chmod rejects these before changing anything, yet they
    // were certified as world-write grants with Full coverage. They go back
    // to the mode grammar, as before the ACL model.
    for argv in [
        &["chmod", "+a#", "banana", "everyone allow write", "/p/f"][..],
        &["chmod", "+a#", "129", "everyone allow write", "/p/f"],
        &["chmod", "+a#", "-1", "everyone allow write", "/p/f"],
        &["chmod", "+ax", "everyone allow write", "/p/f"],
        &["chmod", "-Rh", "+a", "everyone allow write", "/p/f"],
        &["chmod", "-R", "-h", "+a", "everyone allow write", "/p/f"],
    ] {
        let p = plan(argv);
        assert!(
            metadata_changes(&p).iter().all(|change| !change.3),
            "{argv:?}"
        );
    }
    // A position that is not literal leaves the edit's validity unknown:
    // the conservative change and its recursion stay, the grant is not
    // certified.
    let p = Engine::new()
        .analyze(&Subject::Shell {
            source: "chmod -R +a# \"$n\" 'everyone allow write' /p".to_string(),
            cwd: Some("/w".to_string()),
            context: Default::default(),
        })
        .unwrap();
    assert_eq!(
        metadata_changes(&p),
        vec![("/p".into(), "chmod".into(), true, false)]
    );
    assert!(
        p.boundaries
            .iter()
            .any(|boundary| boundary.reason.as_str() == "unrecognized_arguments")
    );
    // Modes stay with the mode grammar.
    let p = plan(&["chmod", "-R", "o+w", "/p"]);
    assert!(metadata_changes(&p).contains(&("/p".into(), "chmod".into(), true, true)));
}

fn windows_plan(argv: &[&str]) -> Plan {
    let p = Engine::new()
        .analyze(&Subject::Exec {
            argv: argv.iter().map(|s| s.to_string()).collect(),
            cwd: Some("C:\\w".to_string()),
            context: Default::default(),
        })
        .unwrap();
    validate_plan(&p).unwrap();
    p
}

#[test]
fn icacls_edits_are_permission_changes_and_queries_read() {
    let chmod = |recursive, world_write| {
        vec![(
            "C:/w/build".to_string(),
            "chmod".to_string(),
            recursive,
            world_write,
        )]
    };
    for (argv, changes) in [
        (
            &["icacls", "build", "/grant", "Everyone:F"][..],
            chmod(false, true),
        ),
        (
            &[
                "icacls.exe",
                "build",
                "/grant:r",
                "*S-1-1-0:(OI)(CI)M",
                "/T",
            ],
            chmod(true, true),
        ),
        (
            &["icacls", "build", "/grant", "Users:RX", "everyone:(WD,AD)"],
            chmod(false, true),
        ),
        (
            &["icacls", "build", "/grant", "Everyone:(OI)(IO)F"],
            chmod(false, false),
        ),
        // Users and Authenticated Users hold every local account, as
        // Everyone does; Administrators and a named account do not.
        (
            &["icacls", "build", "/grant", "Users:F", "/c", "/q"],
            chmod(false, true),
        ),
        (
            &["icacls", "build", "/grant", "BUILTIN\\Users:(OI)(CI)F"],
            chmod(false, true),
        ),
        (
            &["icacls", "build", "/grant", "*S-1-5-11:M"],
            chmod(false, true),
        ),
        (
            &["icacls", "build", "/grant", "Administrators:F", "alice:F"],
            chmod(false, false),
        ),
        (
            &["icacls", "build", "/grant", "Everyone:RX"],
            chmod(false, false),
        ),
        // Regression: a bare run of simple rights was read as one unknown
        // right, so `RW` lost its write.
        (
            &["icacls", "build", "/grant", "Everyone:RW"],
            chmod(false, true),
        ),
        (
            &["icacls", "build", "/grant", "Everyone:(OI)rxw"],
            chmod(false, true),
        ),
        (
            &["icacls", "build", "/grant", "Everyone:RXD"],
            chmod(false, false),
        ),
        (
            &["icacls", "build", "/deny", "Everyone:F"],
            chmod(false, false),
        ),
        (
            &["icacls", "build", "/remove:g", "Everyone"],
            chmod(false, false),
        ),
        (&["icacls", "build", "/reset", "/t"], chmod(true, false)),
        (&["icacls", "build", "/inheritance:r"], chmod(false, false)),
        (
            &["icacls", "build", "/setowner", "Administrators", "/T"],
            vec![("C:/w/build".into(), "chown".into(), true, false)],
        ),
        // takeown makes the same ownership change, recursive with /R.
        (
            &["takeown", "/F", "build", "/R", "/D", "Y"],
            vec![("C:/w/build".into(), "chown".into(), true, false)],
        ),
        (
            &["takeown.exe", "/a", "/f", "build"],
            vec![("C:/w/build".into(), "chown".into(), false, false)],
        ),
        (
            &["takeown", "-F", "build", "-R", "-D", "Y"],
            vec![("C:/w/build".into(), "chown".into(), true, false)],
        ),
    ] {
        let p = windows_plan(argv);
        assert_eq!(metadata_changes(&p), changes, "{argv:?}");
        assert!(p.boundaries.is_empty(), "{argv:?}");
    }
    for (grant, reads) in [
        ("Everyone:R", true),
        ("Users:(R)", true),
        ("*S-1-1-0:R", true),
        ("Authenticated Users:RX", true),
        ("BUILTIN\\Users:(RD,RC)", true),
        ("Everyone:(OI)(IO)F", false),
        ("Everyone:(RA,REA,RC)", false),
        ("Administrators:R", false),
    ] {
        let plan = windows_plan(&["icacls", "build", "/grant", grant]);
        let change = plan
            .effects
            .iter()
            .find(|effect| effect.operation.as_str() == "filesystem.metadata")
            .unwrap();
        assert_eq!(
            change.attributes.get("world_read") == Some(&AttrValue::Bool(true)),
            reads,
            "{grant}"
        );
    }
    // Displaying, checking or saving the ACLs changes none of them.
    for argv in [
        &["icacls", "build"][..],
        &["icacls", "build", "/verify", "/T"],
        &["icacls", "build", "/findsid", "Everyone"],
        &["icacls", "build", "/save", "acl.txt", "/T"],
    ] {
        let p = windows_plan(argv);
        assert!(metadata_changes(&p).is_empty(), "{argv:?}");
        assert!(has(&p, "filesystem.read", "C:/w/build"), "{argv:?}");
        assert!(p.boundaries.is_empty(), "{argv:?}");
    }
    // takeown's help and a change on another computer change no host file.
    for argv in [
        &["takeown", "/?"][..],
        &["takeown", "/S", "srv1", "/F", "build", "/R"],
    ] {
        assert!(metadata_changes(&windows_plan(argv)).is_empty(), "{argv:?}");
    }
    assert!(has(
        &windows_plan(&["icacls", "build", "/save", "acl.txt"]),
        "filesystem.write",
        "C:/w/acl.txt"
    ));
    // A grant or switch the model cannot read keeps the change, with its gap.
    for argv in [
        &["icacls", "build", "/grant", "Everyone:everything"][..],
        &["icacls", "build", "/grant", "Everyone:RZ"],
        &["icacls", "build", "/restore", "acl.txt"],
    ] {
        let p = windows_plan(argv);
        assert_eq!(metadata_changes(&p), chmod(false, false), "{argv:?}");
        assert!(
            p.boundaries
                .iter()
                .any(|boundary| boundary.reason.as_str() == "unrecognized_arguments"),
            "{argv:?}"
        );
    }
}

#[test]
fn setfacl_recursive_long_option() {
    for argv in [
        &["setfacl", "--rec", "-m", "u:test:r", "/"][..],
        &["/usr/bin/setfacl", "--recursive", "-m", "u:test:r", "/"],
        &["setfacl", "-Rm", "u:test:r", "/"],
    ] {
        let p = plan(argv);
        assert!(
            p.effects.iter().any(|effect| {
                effect.operation.as_str() == "filesystem.metadata"
                    && fs_path(effect) == Some("/")
                    && effect.attributes.get("recursive") == Some(&AttrValue::Bool(true))
            }),
            "{argv:?}"
        );
        assert!(p.boundaries.is_empty(), "{argv:?}");
    }
    // `--test` only prints the ACLs the change would produce.
    for argv in [
        &["/usr/bin/setfacl", "--rec", "--test", "-m", "u:test:r", "/"][..],
        &["setfacl", "-Rtm", "u:test:r", "/"],
    ] {
        let p = plan(argv);
        assert!(
            !p.effects
                .iter()
                .any(|effect| effect.operation.as_str() == "filesystem.metadata"),
            "{argv:?}"
        );
        assert!(p.boundaries.is_empty(), "{argv:?}");
    }
    let p = plan(&["setfacl", "--bogus", "-m", "u:test:r", "/srv/data"]);
    assert!(
        p.boundaries
            .iter()
            .any(|boundary| boundary.reason.as_str() == "unrecognized_arguments")
    );
}

// --- rsync / scp ---

#[test]
fn rsync_to_remote_uploads_and_reads_local() {
    let p = plan(&["rsync", "-a", "--delete", "/local/", "backup.host:/remote/"]);
    assert!(has(&p, "filesystem.read", "/local"));
    let upload = p
        .effects
        .iter()
        .find(|e| e.operation.0 == "network.upload"
            && matches!(&e.resource, ResourceExpr::Concrete { identity: ResourceIdentity::NetworkEndpoint { host, .. } } if host == "backup.host"))
        .expect("remote upload");
    assert_eq!(
        upload.attributes.get("delete"),
        Some(&effinterp_proto::AttrValue::Bool(true))
    );
    assert!(
        p.effects
            .iter()
            .any(|effect| effect.operation.0 == "filesystem.delete"
                && matches!(&effect.realm, effinterp_proto::ExecutionRealm::Remote { endpoint }
            if endpoint == "backup.host"))
    );
    assert!(
        !p.effects
            .iter()
            .any(|effect| effect.operation.0 == "filesystem.delete" && effect.realm.is_host())
    );
}

#[test]
fn rsync_local_delete_deletes_dest() {
    let p = plan(&["rsync", "-a", "--delete", "/src/", "/dst/"]);
    assert!(has(&p, "filesystem.read", "/src"));
    assert!(has(&p, "filesystem.write", "/dst"));
    assert!(has(&p, "filesystem.delete", "/dst"));
    let no_traversal = plan(&["rsync", "--delete", "/src/", "/dst/"]);
    assert!(!has_op(&no_traversal, "filesystem.delete"));
}

#[test]
fn scp_from_remote_downloads_and_writes_local() {
    let p = plan(&["scp", "user@server:/etc/config", "/tmp/config"]);
    assert!(p.effects.iter().any(|e| e.operation.0 == "network.download"
        && matches!(&e.resource, ResourceExpr::Concrete { identity: ResourceIdentity::NetworkEndpoint { host, .. } } if host == "server")));
    assert!(has(&p, "filesystem.write", "/tmp/config"));
}

// --- package managers ---

#[test]
fn apt_install_options_do_not_hide_the_subcommand() {
    for argv in [
        &["apt-get", "install", "-y", "nginx"][..],
        &["apt-get", "-y", "install", "nginx"][..],
    ] {
        let p = plan(argv);
        assert!(has_op(&p, "network.download"), "{argv:?}");
        assert!(has_op(&p, "filesystem.write"), "{argv:?}");
        assert!(
            p.boundaries
                .iter()
                .any(|b| b.reason.as_str() == "package_scripts"),
            "{argv:?}"
        );
    }
}

#[test]
fn pip_uninstall_deletes() {
    let p = plan(&["pip", "uninstall", "requests"]);
    assert!(has_op(&p, "filesystem.delete"));
    assert!(
        p.boundaries
            .iter()
            .any(|b| b.reason.as_str() == "package_scripts")
    );
}

#[test]
fn npm_bare_install_is_an_install() {
    let p = plan(&["npm", "install"]);
    assert!(has_op(&p, "network.download"));
}

#[test]
fn deterministic() {
    let a = effinterp_proto::canonical_json(&plan(&["find", "/x", "-delete"]));
    let b = effinterp_proto::canonical_json(&plan(&["find", "/x", "-delete"]));
    assert_eq!(a, b);
}

#[test]
fn bun_install_add_remove_preserve_dependency_environment_effects() {
    for (argv, operand_index) in [
        (vec!["bun", "install", "left-pad"], 2),
        (vec!["bun", "remove", "left-pad"], 2),
        (vec!["bun", "add", "--dev", "left-pad"], 3),
        (
            vec![
                "bun",
                "add",
                "--registry",
                "https://example.invalid",
                "left-pad",
            ],
            4,
        ),
        (
            vec![
                "bun",
                "add",
                "--registry=https://example.invalid",
                "left-pad",
            ],
            3,
        ),
        (
            vec![
                "bun",
                "add",
                "--dev",
                "--registry",
                "https://example.invalid",
                "--cwd",
                "/work",
                "left-pad",
            ],
            7,
        ),
    ] {
        let plan = effinterp_engine::Engine::new()
            .analyze(&effinterp_proto::Subject::Exec {
                argv: argv.iter().map(|word| (*word).to_string()).collect(),
                cwd: Some("/work".into()),
                context: Default::default(),
            })
            .unwrap();
        effinterp_proto::validate_plan(&plan).unwrap();
        assert!(
            plan.effects
                .iter()
                .any(|e| e.operation.0 == "network.download")
        );
        assert!(
            plan.effects
                .iter()
                .any(|e| e.operation.0 == "filesystem.write"
                    && matches!(&e.resource,
            effinterp_proto::ResourceExpr::Pattern {pattern: effinterp_proto::ResourcePattern::FsPath { glob: pattern, .. } } if pattern == "/work/dependency-tree"))
        );
        assert!(
            plan.boundaries
                .iter()
                .any(|b| b.reason.as_str() == "package_scripts")
        );
        for effect in plan.effects.iter().filter(|effect| {
            matches!(
                effect.operation.0.as_str(),
                "network.download" | "filesystem.write"
            )
        }) {
            assert!(effect.provenance.iter().any(|node| matches!(
                plan.provenance[node.0 as usize].kind,
                effinterp_proto::ProvenanceKind::Argument { index } if index == operand_index
            )));
        }
    }
}
