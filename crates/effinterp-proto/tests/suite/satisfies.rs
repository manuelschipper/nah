// The fixture loader reads frozen documents from disk; the crate itself stays pure.
#![allow(clippy::disallowed_methods)]

use effinterp_proto::*;

#[test]
fn satisfies_conformance_replay() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/satisfies-v1");
    for directory in ["valid", "invalid"] {
        for entry in std::fs::read_dir(root.join(directory)).unwrap() {
            let path = entry.unwrap().path();
            let input = std::fs::read_to_string(&path).unwrap();
            let result = SatisfiesCase::from_canonical_json(&input);
            assert_eq!(
                result.is_ok(),
                directory == "valid",
                "{}: {result:?}",
                path.display()
            );
        }
    }
}

#[test]
fn direct_relation_limits_are_deterministic() {
    let point = QualifiedIdentity {
        realm: ExecutionRealm::Host,
        identity: ResourceIdentity::FsPath { path: "/x".into() },
    };
    let bindings = Bindings::none(PathPlatform::Posix);
    let mut deep = ResourceExpr::Literal { value: "/x".into() };
    for _ in 0..RELATION_DEPTH_LIMIT {
        deep = ResourceExpr::Join { parts: vec![deep] };
    }
    let artifact = ResourceExpr::Concrete {
        identity: ResourceIdentity::Artifact {
            ecosystem: ArtifactEcosystem::Oci,
            endpoint: Box::new(ResourceExpr::Literal {
                value: "registry.example".into(),
            }),
            name: Box::new(ResourceExpr::Literal {
                value: "app".into(),
            }),
            reference: Box::new(ArtifactReference::Tag {
                value: deep.clone(),
            }),
        },
    };
    let infrastructure = ResourceExpr::Concrete {
        identity: ResourceIdentity::ManagedInfrastructure {
            tool: "terraform".into(),
            configuration_root: Box::new(deep.clone()),
            workspace: Box::new(ResourceExpr::Literal {
                value: "default".into(),
            }),
            resource_type: None,
            address: None,
            instance: Box::new(ResourceExpr::Literal {
                value: "one".into(),
            }),
        },
    };
    let expressions = [
        infrastructure,
        artifact,
        ResourceExpr::Pattern {
            pattern: ResourcePattern::ArtifactField {
                glob: "?".repeat(RELATION_BYTE_LIMIT),
            },
        },
        deep,
        ResourceExpr::Union {
            alternatives: vec![ResourceExpr::Literal { value: "/x".into() }; 100_000],
        },
        ResourceExpr::Pattern {
            pattern: ResourcePattern::FsPath {
                glob: "?".repeat(RELATION_BYTE_LIMIT),
                narrowing: Default::default(),
            },
        },
    ];
    for expr in expressions {
        let point = if let ResourceExpr::Concrete {
            identity: identity @ ResourceIdentity::ManagedInfrastructure { .. },
        } = &expr
        {
            QualifiedIdentity {
                realm: ExecutionRealm::Host,
                identity: identity.clone(),
            }
        } else if resource_domain(&expr) == Some("artifact") {
            QualifiedIdentity {
                realm: ExecutionRealm::Host,
                identity: ResourceIdentity::Artifact {
                    ecosystem: ArtifactEcosystem::Oci,
                    endpoint: Box::new(ResourceExpr::Literal {
                        value: "registry.example".into(),
                    }),
                    name: Box::new(ResourceExpr::Literal {
                        value: "app".into(),
                    }),
                    reference: Box::new(ArtifactReference::Tag {
                        value: ResourceExpr::Literal { value: "v2".into() },
                    }),
                },
            }
        } else {
            point.clone()
        };
        let expr = QualifiedExpr {
            realm: ExecutionRealm::Host,
            expr,
        };
        for _ in 0..2 {
            assert_eq!(
                satisfies(&point, &expr, &bindings),
                Match::Indeterminate {
                    reason: MatchReason::Limit
                }
            );
        }
    }
    let mut bindings = bindings;
    bindings.env.insert(
        "DIR".into(),
        Binding {
            value: format!("/{}", "x".repeat(8192)),
            source: BindingSource::Declared,
        },
    );
    let expr = QualifiedExpr {
        realm: ExecutionRealm::Host,
        expr: ResourceExpr::Union {
            alternatives: vec![ResourceExpr::Environment { name: "DIR".into() }; 100],
        },
    };
    for _ in 0..2 {
        assert_eq!(
            satisfies(&point, &expr, &bindings),
            Match::Indeterminate {
                reason: MatchReason::Limit
            }
        );
    }
}

#[test]
fn nested_identity_depth_and_glob_work_share_relation_limits() {
    let bindings = Bindings::none(PathPlatform::Posix);
    let mut nested = ResourceExpr::Literal {
        value: "/work".into(),
    };
    for _ in 0..RELATION_DEPTH_LIMIT {
        nested = ResourceExpr::Concrete {
            identity: ResourceIdentity::Process {
                executable: "p".into(),
                path: None,
                argv: vec![],
                cwd: Some(Box::new(nested)),
            },
        };
    }
    let point = QualifiedIdentity {
        realm: ExecutionRealm::Host,
        identity: ResourceIdentity::Process {
            executable: "p".into(),
            path: None,
            argv: vec![],
            cwd: None,
        },
    };
    let expr = QualifiedExpr {
        realm: ExecutionRealm::Host,
        expr: nested,
    };
    assert_eq!(
        satisfies(&point, &expr, &bindings),
        Match::Indeterminate {
            reason: MatchReason::Limit
        }
    );
    let point = QualifiedIdentity {
        realm: ExecutionRealm::Host,
        identity: ResourceIdentity::FsPath {
            path: format!("/{}", "x".repeat(1100)),
        },
    };
    let expr = QualifiedExpr {
        realm: ExecutionRealm::Host,
        expr: ResourceExpr::Pattern {
            pattern: ResourcePattern::FsPath {
                glob: format!("/{}", "?".repeat(1100)),
                narrowing: Default::default(),
            },
        },
    };
    for _ in 0..2 {
        assert_eq!(
            satisfies(&point, &expr, &bindings),
            Match::Indeterminate {
                reason: MatchReason::Limit
            }
        );
    }
}

/// The batch entry point prepares a filesystem glob once for many paths, so
/// every answer it gives must still be the one `satisfies` gives that path
/// alone: proofs, unbound names, invalid globs and the work and byte limits.
#[test]
fn satisfies_each_answers_each_identity_as_satisfies_does() {
    let globs = [
        "/repo/**/*.py",
        "/repo/**",
        "/repo/**/*",
        "/repo/*.py",
        "/repo/*/Cache",
        "/repo/**/.*",
        "/repo/.*/**",
        "/repo/**/[a-c]*.txt",
        "/repo/**/[!a]*",
        "/repo/**/[[:digit:]]*",
        r"/repo/\*.py",
        r"/repo/a\[1\].py",
        r"/repo/sub\/b.py",
        "/repo/./**/*.py",
        "/repo/sub/../*.py",
        "/repo/*/../a.py",
        "/repo/**/../a.py",
        "/repo/**/*.py/",
        "/repo//**/*.py",
        // Extglob syntax is literal text to this matcher; the bridge reads it elsewhere.
        "/repo/**/@(a|b).py",
        "/repo/[z-a]",
        "/repo/***",
        "/repo/[abc",
        "**/*.py",
        "sub/*.py",
        "../repo/*.py",
        "C:/repo/**/*.py",
        "c:/repo/*.txt",
        r"C:\repo\*.py",
        &format!("/{}", "?".repeat(1100)),
        &format!("/repo/**/{}", "*x".repeat(400)),
    ];
    let long = format!("/{}", "x".repeat(1100));
    let starred = format!("/repo/sub/{}", "x".repeat(3000));
    let oversized = format!("/repo/{}", "y".repeat(RELATION_BYTE_LIMIT / 32));
    let paths = [
        "/repo",
        "/repo/",
        "/repo/a.py",
        "/repo/.hidden.py",
        "/repo/b.txt",
        "/repo/1.txt",
        "/repo/sub/b.py",
        "/repo/sub/.git/config",
        "/repo/sub/deep/c.txt",
        "/repo/sub/Cache",
        "/repo/*.py",
        "/repo/a[1].py",
        "/repo/sub/../a.py",
        "/repo/./a.py",
        "/repo//a.py",
        "/repo/@(a|b).py",
        "/other/a.py",
        "a.py",
        "sub/b.py",
        "",
        "C:/repo/a.py",
        r"C:\repo\sub\b.py",
        "c:/repo/b.txt",
        &long,
        &starred,
        &oversized,
    ];
    let host = |path: &str| QualifiedIdentity {
        realm: ExecutionRealm::Host,
        identity: ResourceIdentity::FsPath { path: path.into() },
    };
    let mut concretes: Vec<_> = paths.iter().map(|path| host(path)).collect();
    // Identities the prepared glob does not cover go to `satisfies` itself.
    concretes.push(QualifiedIdentity {
        realm: ExecutionRealm::Chroot {
            host_root: Some("/jail".into()),
        },
        identity: ResourceIdentity::FsPath {
            path: "/repo/a.py".into(),
        },
    });
    concretes.push(QualifiedIdentity {
        realm: ExecutionRealm::Host,
        identity: ResourceIdentity::EnvironmentVariable {
            name: "HOME".into(),
        },
    });
    let bound = |cwd: &str| Binding {
        value: cwd.into(),
        source: BindingSource::Observed,
    };
    let mut posix_cwd = Bindings::none(PathPlatform::Posix);
    posix_cwd.cwd = Some(bound("/repo"));
    let mut relative_cwd = Bindings::none(PathPlatform::Posix);
    relative_cwd.cwd = Some(bound("repo"));
    let mut windows_cwd = Bindings::none(PathPlatform::Windows);
    windows_cwd.cwd = Some(bound("C:/repo"));
    let mut large_environment = posix_cwd.clone();
    large_environment.env = (0..40)
        .map(|index| (format!("VAR_{index}"), bound(&"v".repeat(64))))
        .collect();
    let bindings = [
        Bindings::none(PathPlatform::Posix),
        posix_cwd,
        relative_cwd,
        Bindings::none(PathPlatform::Windows),
        windows_cwd,
        large_environment,
    ];
    let realms = [
        ExecutionRealm::Host,
        ExecutionRealm::Chroot { host_root: None },
    ];
    let mut expressions: Vec<_> = globs
        .iter()
        .map(|glob| ResourceExpr::Pattern {
            pattern: ResourcePattern::FsPath {
                glob: (*glob).into(),
                narrowing: Default::default(),
            },
        })
        .collect();
    expressions.push(ResourceExpr::Join {
        parts: vec![
            ResourceExpr::Parameter { name: "cwd".into() },
            ResourceExpr::Pattern {
                pattern: ResourcePattern::FsPath {
                    glob: "*.py".into(),
                    narrowing: Default::default(),
                },
            },
        ],
    });
    let mut seen = std::collections::BTreeSet::new();
    for expr in &expressions {
        for realm in &realms {
            let expr = QualifiedExpr {
                realm: realm.clone(),
                expr: expr.clone(),
            };
            for bindings in &bindings {
                // Paths a character either side of where `satisfies` first
                // reaches a limit, so a charge the batch misses or repeats
                // moves that edge.
                let sized = |length: usize| host(&format!("/repo/sub/{}.py", "a".repeat(length)));
                let limited = |length: usize| {
                    satisfies(&sized(length), &expr, bindings)
                        == Match::Indeterminate {
                            reason: MatchReason::Limit,
                        }
                };
                let mut concretes = concretes.clone();
                let swept = matches!(&expr.expr, ResourceExpr::Pattern {
                    pattern: ResourcePattern::FsPath { glob, .. },
                } if ["/repo/**/*.py", "**/*.py", "C:/repo/**/*.py"].contains(&glob.as_str()));
                if swept && !limited(0) && limited(1 << 15) {
                    let (mut below, mut above) = (0, 1 << 15);
                    while above - below > 1 {
                        let middle = (below + above) / 2;
                        if limited(middle) {
                            above = middle;
                        } else {
                            below = middle;
                        }
                    }
                    concretes.extend((above.saturating_sub(8)..above + 8).map(sized));
                }
                let each = satisfies_each(&concretes, &expr, bindings);
                assert_eq!(each.len(), concretes.len());
                for (concrete, answer) in concretes.iter().zip(each) {
                    let alone = satisfies(concrete, &expr, bindings);
                    seen.insert(match &alone {
                        Match::Satisfied { .. } => "satisfied".to_owned(),
                        Match::NotSatisfied => "not-satisfied".to_owned(),
                        Match::Indeterminate { reason } => format!("{reason:?}"),
                    });
                    let short = |value: &dyn std::fmt::Debug| {
                        format!("{value:?}").chars().take(120).collect::<String>()
                    };
                    assert_eq!(
                        answer,
                        alone,
                        "{} {} {}",
                        short(concrete),
                        short(&expr),
                        short(bindings)
                    );
                }
            }
        }
    }
    // The generated cases reach every kind of answer the prepared glob gives.
    for kind in [
        "satisfied",
        "not-satisfied",
        "Limit",
        "InvalidInput",
        r#"Unbound { names: ["cwd"] }"#,
        "UnderqualifiedRealm",
    ] {
        assert!(seen.contains(kind), "{kind} not reached: {seen:?}");
    }
}

/// Counts the heap allocations of the thread that makes them.
struct CountingAllocator;

thread_local! {
    static ALLOCATIONS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

// SAFETY: every call is forwarded unchanged to the system allocator.
unsafe impl std::alloc::GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        let _ = ALLOCATIONS.try_with(|count| count.set(count.get() + 1));
        // SAFETY: the caller upholds `GlobalAlloc::alloc`'s contract.
        unsafe { std::alloc::System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        // SAFETY: the caller upholds `GlobalAlloc::dealloc`'s contract.
        unsafe { std::alloc::System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn allocations() -> u64 {
    ALLOCATIONS.with(std::cell::Cell::get)
}

/// A pattern longer than any match may read is refused before it is parsed,
/// whether matched once or prepared for many paths, so an oversized pattern
/// costs no allocation.
#[test]
fn a_pattern_too_long_to_match_is_never_parsed() {
    let pattern = "a".repeat(65_537);
    let before = allocations();
    assert_eq!(glob_match(&pattern, "ab"), Err(MatchReason::Limit));
    let prepared = FsGlob::new(&pattern);
    assert_eq!(prepared.matches("ab"), Err(MatchReason::Limit));
    assert_eq!(allocations() - before, 0);
}

/// A batch with no identity, as for an extglob selection whose paths another
/// matcher answers, prepares nothing.
#[test]
fn an_empty_batch_prepares_nothing() {
    let expr = QualifiedExpr {
        realm: ExecutionRealm::Host,
        expr: ResourceExpr::Pattern {
            pattern: ResourcePattern::FsPath {
                glob: format!("/repo/**/@({}).py", "a|".repeat(1_000)),
                narrowing: Default::default(),
            },
        },
    };
    let bindings = Bindings::none(PathPlatform::Posix);
    let before = allocations();
    assert!(satisfies_each([], &expr, &bindings).is_empty());
    assert_eq!(allocations() - before, 0);
}

/// A prepared glob answers each path as `glob_match` does, at and past the
/// combined byte limit too.
#[test]
fn a_prepared_glob_matches_each_path_as_glob_match_does() {
    let globs = [
        "/repo/**/*.py".to_owned(),
        "/repo/*".to_owned(),
        "/repo/**/.*".to_owned(),
        "/repo/[a-c]*.txt".to_owned(),
        r"/repo/\*.py".to_owned(),
        "/repo/*/../a.py".to_owned(),
        "/repo/[z-a]".to_owned(),
        "relative/*.py".to_owned(),
        format!("/{}", "a".repeat(65_534)),
        format!("/{}", "a".repeat(65_535)),
        format!("/{}", "a".repeat(65_536)),
    ];
    let paths = [
        "".to_owned(),
        "/".to_owned(),
        "/repo".to_owned(),
        "/repo/a.py".to_owned(),
        "/repo/.hidden".to_owned(),
        "/repo/sub/b.py".to_owned(),
        "/repo/*.py".to_owned(),
        "/repo/b.txt".to_owned(),
        "relative/a.py".to_owned(),
        format!("/{}", "a".repeat(65_534)),
        format!("/repo/sub/{}.py", "x".repeat(70_000)),
    ];
    for glob in &globs {
        let prepared = FsGlob::new(glob);
        for path in &paths {
            assert_eq!(
                prepared.matches(path),
                glob_match(glob, path),
                "{} {}",
                &glob[..glob.len().min(40)],
                &path[..path.len().min(40)]
            );
        }
    }
}
