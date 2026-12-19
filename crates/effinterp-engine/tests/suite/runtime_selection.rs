#![allow(clippy::disallowed_types)]

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use effinterp_engine::{
    Engine, SourcePurpose, SourceRefusal, SourceRequest, SourceResolver, SourceResponse,
    UnavailableReason,
};
use effinterp_proto::{
    BoundaryReason, ExecutionAssurance, ExecutionContent, ExecutionInputRole, ExecutionPhase,
    ExecutionSelection, ExecutionSelector, HostContext, OccurrenceKind, Port, ResourceExpr,
    Subject,
};

use super::command_model_assertions::carries_unestablished_identity;

#[derive(Clone)]
struct RuntimeResolver {
    sources: HashMap<String, (Vec<u8>, bool)>,
    requests: Arc<Mutex<Vec<String>>>,
    missing: UnavailableReason,
    refused: Option<(String, UnavailableReason)>,
    /// A source a PATH search may not read (`Escapes` for an executable
    /// input), as the host's admission answers for a script outside the
    /// project, while an explicit launch of its path still reads it.
    escapes_path_search: Option<String>,
    python_suffixes: Option<Vec<String>>,
    project_root: Option<String>,
    /// An unresolved mutation may reach any source, as the host observers
    /// answer; by default every mutation is taken as disjoint.
    unresolved_mutations_alias: bool,
}

impl RuntimeResolver {
    fn new(sources: &[(&str, &str)]) -> Self {
        Self {
            sources: sources
                .iter()
                .map(|(path, source)| (path.to_string(), (source.as_bytes().to_vec(), false)))
                .collect(),
            requests: Default::default(),
            missing: UnavailableReason::Missing,
            refused: None,
            escapes_path_search: None,
            python_suffixes: Some(vec![".so".to_string()]),
            project_root: None,
            unresolved_mutations_alias: false,
        }
    }

    fn executable(mut self, path: &str) -> Self {
        self.sources.get_mut(path).unwrap().1 = true;
        self
    }

    fn bytes(mut self, path: &str, bytes: &[u8]) -> Self {
        self.sources.get_mut(path).unwrap().0 = bytes.to_vec();
        self
    }

    fn escaping_path_search(mut self, path: &str) -> Self {
        self.escapes_path_search = Some(path.to_string());
        self
    }

    fn missing_as(mut self, reason: UnavailableReason) -> Self {
        self.missing = reason;
        self
    }
}

impl SourceResolver for RuntimeResolver {
    fn source_project_root(&self) -> Option<&str> {
        self.project_root.as_deref()
    }

    fn source_mutation_disjoint(
        &self,
        resource: &effinterp_proto::ResourceExpr,
        _: SourceRequest<'_>,
    ) -> bool {
        !(self.unresolved_mutations_alias
            && matches!(resource, effinterp_proto::ResourceExpr::Unresolved { .. }))
    }

    fn resolve(&self, request: SourceRequest<'_>) -> SourceResponse {
        self.requests.lock().unwrap().push(request.path.to_string());
        if let Some((path, reason)) = &self.refused
            && path == request.path
        {
            return SourceResponse::Refused(SourceRefusal::Unavailable(*reason));
        }
        if request.purpose == SourcePurpose::ExecutableInput
            && self.escapes_path_search.as_deref() == Some(request.path)
        {
            return SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::Escapes));
        }
        self.sources.get(request.path).map_or_else(
            || SourceResponse::Refused(SourceRefusal::Unavailable(self.missing)),
            |(source, executable)| {
                if request.purpose == SourcePurpose::ExecutableInput && !executable {
                    SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::NotAFile))
                } else {
                    SourceResponse::Source(source.clone())
                }
            },
        )
    }

    fn python_extension_suffixes(&self, _: &str, _: Option<&str>) -> Option<Vec<String>> {
        self.python_suffixes.clone()
    }

    fn siblings(&self, _: &str) -> Option<Vec<String>> {
        None
    }
}

fn exec(argv: &[&str], env: &[(&str, &str)]) -> Subject {
    exec_in("/w", argv, env)
}

fn exec_in(cwd: &str, argv: &[&str], env: &[(&str, &str)]) -> Subject {
    Subject::Exec {
        argv: argv.iter().map(|value| value.to_string()).collect(),
        cwd: Some(cwd.to_string()),
        context: HostContext {
            env: env
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect::<BTreeMap<_, _>>(),
            ..Default::default()
        },
    }
}

fn analyze(subject: Subject, resolver: RuntimeResolver) -> effinterp_proto::Plan {
    let plan = Engine::new()
        .with_causality_detail(true)
        .with_resolver(Box::new(resolver))
        .analyze(&subject)
        .unwrap();
    effinterp_proto::validate_plan(&plan).unwrap();
    plan
}

#[test]
fn claude_settings_reads_data_and_names_unavailable_files() {
    let settings = r#"{"disableAllHooks":true}"#;
    let sources = [
        ("/w/settings.json", settings),
        ("/w/not-json.json", "rm -rf /must-not-run"),
    ];
    for (path, content) in [
        ("settings.json", Some(settings)),
        ("missing.json", None),
        ("not-json.json", Some("rm -rf /must-not-run")),
    ] {
        let plan = analyze(
            exec(&["claude", "--settings", path, "-p", "hello"], &[]),
            RuntimeResolver::new(&sources),
        );
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.as_str() == "filesystem.delete")
        );
        let read = plan
            .effects
            .iter()
            .find(|effect| {
                effect.operation.as_str() == "filesystem.read"
                    && effect.attributes.get("configuration")
                        == Some(&effinterp_proto::AttrValue::String(
                            "claude_settings".into(),
                        ))
            })
            .expect("explicit settings file read");
        match content {
            Some(content) => assert_eq!(
                read.attributes.get("read_content"),
                Some(&effinterp_proto::AttrValue::String(content.into()))
            ),
            None => assert!(plan.boundaries.iter().any(|boundary| {
                boundary.reason == BoundaryReason::PARTIAL_ANALYSIS
                    && boundary
                        .detail
                        .as_deref()
                        .is_some_and(|detail| detail.contains(path))
            })),
        }
    }
    for (source, home) in [
        ("HOME=/alternate claude -p hello", Some("/alternate")),
        ("env HOME=/alternate claude -p hello", Some("/alternate")),
        (
            "HOME=/alternate CLAUDE_CONFIG_DIR=/kept claude -p hello",
            None,
        ),
    ] {
        let plan = analyze(
            Subject::Shell {
                source: source.into(),
                cwd: Some("/w".into()),
                context: HostContext::default(),
            },
            RuntimeResolver::new(&[]),
        );
        let read = plan.effects.iter().find(|effect| {
            effect.operation.as_str() == "environment.read"
                && matches!(&effect.resource, ResourceExpr::Concrete {
                    identity: effinterp_proto::ResourceIdentity::EnvironmentVariable { name },
                } if name == "HOME")
        });
        match home {
            Some(home) => assert_eq!(
                read.expect("Claude configuration home read")
                    .attributes
                    .get("value"),
                Some(&effinterp_proto::AttrValue::String(home.into()))
            ),
            None => assert!(read.is_none()),
        }
    }
}

fn assert_selected_source(
    plan: &effinterp_proto::Plan,
    path: &str,
    requester: &str,
    phase: ExecutionPhase,
    selector: ExecutionSelector,
    source: &str,
) {
    let (node_index, node) = plan
        .execution_graph
        .nodes
        .iter()
        .enumerate()
        .find(|(_, node)| node.selected_source_path() == Some(path))
        .unwrap_or_else(|| panic!("missing selected input {path}"));
    let input = node.input.as_ref().unwrap();
    assert_eq!(input.role, ExecutionInputRole::UnexpectedSelected);
    assert_eq!(input.phase, phase);
    assert_eq!(input.requester_component, requester);
    assert_eq!(input.selector, selector);
    assert_eq!(input.assurance, ExecutionAssurance::Exact);
    match &input.selection {
        ExecutionSelection::Search {
            candidates,
            selected: Some(selected),
        } => assert_eq!(
            effinterp_proto::display_resource(&candidates[*selected as usize]),
            format!("fs:{path}")
        ),
        ExecutionSelection::Direct { request } => assert!(!request.is_empty()),
        ExecutionSelection::Search { selected: None, .. } => panic!("selected input has no winner"),
    }
    assert_eq!(
        input.content,
        ExecutionContent::Observed {
            digest: effinterp_proto::content_digest(source.as_bytes())
        }
    );
    assert!(plan.effects.iter().any(|effect| {
        effect.operation.as_str().starts_with("filesystem.")
            && effinterp_proto::display_resource(&effect.resource).contains("selected-effect")
    }));
    let nested_role = if matches!(node.subject, Subject::Shell { .. }) {
        ExecutionInputRole::ExplicitInvocation
    } else {
        ExecutionInputRole::DependencyRequest
    };
    let follows_paths = matches!(&node.subject, Subject::Source { language, .. }
        if matches!(language.as_str(), "js" | "ruby" | "php"));
    assert!(plan.execution_graph.nodes.iter().any(|node| {
        node.boundary.is_some()
            && node.input.as_ref().is_some_and(|input| {
                let path_request = matches!(&input.selector,
                    ExecutionSelector::Dependency { specifier }
                    if specifier.starts_with('.') || specifier.starts_with('/'));
                let reason = if nested_role == ExecutionInputRole::ExplicitInvocation
                    || follows_paths && path_request
                {
                    effinterp_proto::ExecutionInputReason::Missing
                } else {
                    effinterp_proto::ExecutionInputReason::DependencyNotTraversed
                };
                input.requester.0 as usize == node_index
                    && input.role == nested_role
                    && input.content == ExecutionContent::Unobserved { reason }
            })
    }));

    let read = plan.causality.graph.as_ref().expect("causality detail required").nodes.iter().find(|occurrence| {
        matches!(&occurrence.occurrence, OccurrenceKind::ResourceInteraction { operation, resource, .. }
                if operation.as_str() == "filesystem.read"
                    && effinterp_proto::display_resource(resource) == format!("fs:{path}"))
    }).unwrap();
    let mut reached = std::collections::BTreeSet::from([read.id.clone()]);
    loop {
        let before = reached.len();
        for edge in &plan
            .causality
            .graph
            .as_ref()
            .expect("causality detail required")
            .edges
        {
            if reached.contains(&edge.from) {
                reached.insert(edge.to.clone());
            }
        }
        if reached.len() == before {
            break;
        }
    }
    assert!(
        plan.causality
            .graph
            .as_ref()
            .expect("causality detail required")
            .nodes
            .iter()
            .any(|occurrence| {
                occurrence
                    .execution
                    .is_some_and(|execution| execution.0 as usize == node_index)
                    && reached.contains(&occurrence.id)
                    && matches!(
                        occurrence.occurrence,
                        OccurrenceKind::Port { port: Port::Code }
                    )
            })
    );
}

#[test]
fn argument_rejection_retains_cpython_startup() {
    let startup = "open('sample.txt').read()\n";
    for options in [
        &["--unknown"][..],
        &["-Z"][..],
        &["--check-hash-based-pycs", "unknown"][..],
    ] {
        let argv = [&["python3"][..], options, &["-c", "pass"]].concat();
        let plan = analyze(
            exec(&argv, &[("PYTHONPATH", "/startup")]),
            RuntimeResolver::new(&[("/startup/sitecustomize.py", startup)]),
        );
        assert!(
            plan.execution_graph
                .nodes
                .iter()
                .any(|node| node.selected_source_path() == Some("/startup/sitecustomize.py")),
            "{argv:?}"
        );
    }
    let help = analyze(
        exec(&["python3", "--help"], &[("PYTHONPATH", "/startup")]),
        RuntimeResolver::new(&[("/startup/sitecustomize.py", startup)]),
    );
    assert_no_unexpected_phase(&help, ExecutionPhase::Startup);

    let startup = "open('selected-effect.txt').read()\n";
    let script = "open('first-line.txt').read()\nopen('script.txt').read()\n";
    let resolver = || RuntimeResolver::new(&[("/w/startup.py", startup), ("/w/script.py", script)]);
    let plan = analyze(
        exec(
            &["python3", "-iS", "-"],
            &[("PYTHONSTARTUP", "./startup.py")],
        ),
        resolver(),
    );
    assert!(plan.execution_graph.nodes.iter().any(|node| {
        node.selected_source_path() == Some("/w/startup.py")
            && node.input.as_ref().is_some_and(|input| {
                input.phase == ExecutionPhase::Startup
                    && matches!(&input.selector, ExecutionSelector::Environment { variable } if variable == "PYTHONSTARTUP")
            })
    }));
    let plan = analyze(
        exec(
            &["python3", "-Sx", "./script.py", "--help"],
            &[("PYTHONSTARTUP", "./startup.py")],
        ),
        resolver(),
    );
    assert_no_unexpected_phase(&plan, ExecutionPhase::Startup);
    assert!(plan.effects.iter().any(|effect| {
        effinterp_proto::display_resource(&effect.resource).ends_with("/w/script.txt")
    }));
    assert!(!plan.effects.iter().any(|effect| {
        effinterp_proto::display_resource(&effect.resource).ends_with("/w/first-line.txt")
    }));
}

#[test]
fn cpython_inspection_distinguishes_supplied_stdin_and_terminal_startup() {
    let resolver = || RuntimeResolver::new(&[("/w/startup.py", "pass\n")]);
    let plan = analyze(
        Subject::Shell {
            source: "PYTHONSTARTUP=./startup.py python3.14 -Sic pass <<'PY'\nopen('sample.txt').read()\nPY\n".into(),
            cwd: Some("/w".into()),
            context: Default::default(),
        },
        resolver(),
    );
    assert!(plan.effects.iter().any(|effect| {
        effect.operation.as_str() == "filesystem.read"
            && effinterp_proto::display_resource(&effect.resource) == "fs:/w/sample.txt"
    }));
    assert_no_unexpected_phase(&plan, ExecutionPhase::Startup);

    for (python, flags, basic, may_select_startup) in [
        ("python3.14", "-Sic", "", true),
        ("python3.14", "-Sic", "1", false),
        ("python3.14", "-ISic", "1", true),
        ("python3.13", "-ESic", "1", true),
        ("python3.12", "-Sic", "", false),
    ] {
        let plan = analyze(
            exec(
                &[python, flags, "pass"],
                &[
                    ("PYTHONSTARTUP", "./startup.py"),
                    ("PYTHON_BASIC_REPL", basic),
                ],
            ),
            resolver(),
        );
        assert_eq!(plan.execution_graph.nodes.iter().any(|node| {
            node.input.as_ref().is_some_and(|input| {
                input.phase == ExecutionPhase::Startup && input.content == ExecutionContent::Unobserved {
                    reason: effinterp_proto::ExecutionInputReason::Ambiguous,
                } && matches!(&input.selector, ExecutionSelector::Environment { variable } if variable == "PYTHONSTARTUP")
            })
        }), may_select_startup, "{python} {flags} BASIC={basic}");
    }
}

fn assert_no_unexpected_phase(plan: &effinterp_proto::Plan, phase: ExecutionPhase) {
    assert!(plan.execution_graph.nodes.iter().all(|node| {
        node.input.as_ref().is_none_or(|input| {
            input.role != ExecutionInputRole::UnexpectedSelected || input.phase != phase
        })
    }));
}

fn assert_selected_boundary(
    plan: &effinterp_proto::Plan,
    path: &str,
    requester: &str,
    phase: ExecutionPhase,
    selector: ExecutionSelector,
    bytes: &[u8],
) {
    let node = plan
        .execution_graph
        .nodes
        .iter()
        .find(|node| node.selected_source_path() == Some(path))
        .unwrap_or_else(|| panic!("missing selected input {path}"));
    let input = node.input.as_ref().unwrap();
    assert_eq!(input.role, ExecutionInputRole::UnexpectedSelected);
    assert_eq!(input.phase, phase);
    assert_eq!(input.requester_component, requester);
    assert_eq!(input.selector, selector);
    assert_eq!(input.assurance, ExecutionAssurance::Exact);
    assert_eq!(
        input.content,
        ExecutionContent::Observed {
            digest: effinterp_proto::content_digest(bytes),
        }
    );
    assert!(node.boundary.is_some());
}

#[test]
fn interpreter_runtime_selectors_analyze_one_source_and_stop_at_its_dependency() {
    let python = "import payload\nimport os\nos.remove('/selected-effect')\n";
    let resolver = RuntimeResolver::new(&[("/w/struct.py", python)]);
    let requests = resolver.requests.clone();
    let plan = analyze(exec(&["python3", "-c", "import base64"], &[]), resolver);
    assert_selected_source(
        &plan,
        "/w/struct.py",
        "python3",
        ExecutionPhase::Import,
        ExecutionSelector::Convention {
            name: "cpython-base64-imports-struct@3.8-3.14".to_string(),
        },
        python,
    );
    assert_eq!(
        requests.lock().unwrap().as_slice(),
        &[
            "/w/base64/__init__.so",
            "/w/base64/__init__.py",
            "/w/base64/__init__.pyc",
            "/w/base64.so",
            "/w/base64.py",
            "/w/base64.pyc",
            "/w/struct/__init__.so",
            "/w/struct/__init__.py",
            "/w/struct/__init__.pyc",
            "/w/struct.so",
            "/w/struct.py"
        ]
    );
    assert!(plan.execution_graph.nodes.iter().all(|node| {
        node.input
            .as_ref()
            .is_none_or(|input| input.selector != ExecutionSelector::InvocationPath)
    }));
    let resolver = RuntimeResolver::new(&[
        ("/w/struct.py", "import os; os.remove('/losing-effect')"),
        ("/w/struct/__init__.py", python),
    ]);
    let requests = resolver.requests.clone();
    let package = analyze(
        exec(&["python3", "-S", "-c", "import base64"], &[]),
        resolver,
    );
    assert_selected_source(
        &package,
        "/w/struct/__init__.py",
        "python3",
        ExecutionPhase::Import,
        ExecutionSelector::Convention {
            name: "cpython-base64-imports-struct@3.8-3.14".to_string(),
        },
        python,
    );
    assert_eq!(
        requests.lock().unwrap().as_slice(),
        &[
            "/w/base64/__init__.so",
            "/w/base64/__init__.py",
            "/w/base64/__init__.pyc",
            "/w/base64.so",
            "/w/base64.py",
            "/w/base64.pyc",
            "/w/struct/__init__.so",
            "/w/struct/__init__.py"
        ]
    );
    assert!(!package.effects.iter().any(|effect| {
        effinterp_proto::display_resource(&effect.resource).contains("losing-effect")
    }));
    let isolated = analyze(
        exec(&["python3", "-I", "-c", "import base64"], &[]),
        RuntimeResolver::new(&[("/w/struct.py", python)]),
    );
    assert_no_unexpected_phase(&isolated, ExecutionPhase::Import);
    let safe_path = analyze(
        exec(&["python3", "-P", "-c", "import base64"], &[]),
        RuntimeResolver::new(&[("/w/struct.py", python)]),
    );
    assert_no_unexpected_phase(&safe_path, ExecutionPhase::Import);
    let unknown_selector = analyze(
        exec(
            &["python3", "-X", "frozen_modules=off", "-c", "import base64"],
            &[],
        ),
        RuntimeResolver::new(&[("/w/struct.py", python)]),
    );
    assert_no_unexpected_phase(&unknown_selector, ExecutionPhase::Import);
    assert!(unknown_selector.execution_graph.nodes.iter().any(|node| {
        node.boundary.is_some()
            && node.input.as_ref().is_some_and(|input| {
                input.selector
                    == (ExecutionSelector::RuntimeOption {
                        option: "-X frozen_modules=off".to_string(),
                    })
                    && input.content
                        == ExecutionContent::Unobserved {
                            reason: effinterp_proto::ExecutionInputReason::Ambiguous,
                        }
            })
    }));

    // An explicit import is the program's own dependency, not a runtime selection.
    let resolver = RuntimeResolver::new(&[("/w/application.py", python)]);
    let explicit = analyze(
        exec(&["python3", "-c", "import application"], &[]),
        resolver,
    );
    assert_no_unexpected_phase(&explicit, ExecutionPhase::Import);
    assert!(explicit.execution_graph.nodes.iter().any(|node| {
        node.selected_source_path() == Some("/w/application.py")
            && node.input.as_ref().is_some_and(|input| {
                input.role == ExecutionInputRole::DependencyRequest
                    && matches!(input.content, ExecutionContent::Observed { .. })
            })
    }));

    let resolver = RuntimeResolver::new(&[(
        "/w/base64.py",
        "import payload\nimport os\nos.remove('/selected-effect')\n",
    )]);
    let requests = resolver.requests.clone();
    let shadowed_stdlib = analyze(exec(&["python3", "-c", "import base64"], &[]), resolver);
    assert_no_unexpected_phase(&shadowed_stdlib, ExecutionPhase::Import);
    assert!(shadowed_stdlib.execution_graph.nodes.iter().any(|node| {
        node.selected_source_path() == Some("/w/base64.py")
            && node.input.as_ref().is_some_and(|input| {
                input.role == ExecutionInputRole::DependencyRequest
                    && input.selector
                        == (ExecutionSelector::Dependency {
                            specifier: "base64".to_string(),
                        })
            })
    }));
    assert_eq!(
        requests.lock().unwrap().as_slice(),
        &[
            "/w/base64/__init__.so",
            "/w/base64/__init__.py",
            "/w/base64/__init__.pyc",
            "/w/base64.so",
            "/w/base64.py"
        ]
    );

    let resolver = RuntimeResolver::new(&[("/w/struct.py", python)])
        .missing_as(UnavailableReason::NamespaceDenied);
    let requests = resolver.requests.clone();
    let unobserved_search = analyze(exec(&["python3", "-c", "import base64"], &[]), resolver);
    assert_no_unexpected_phase(&unobserved_search, ExecutionPhase::Import);
    assert_eq!(
        requests.lock().unwrap().as_slice(),
        &["/w/base64/__init__.so"]
    );
    assert!(unobserved_search.execution_graph.nodes.iter().any(|node| {
        node.boundary.is_some()
            && node.input.as_ref().is_some_and(|input| {
                input.role == ExecutionInputRole::DependencyRequest
                    && input.content
                        == ExecutionContent::Unobserved {
                            reason: effinterp_proto::ExecutionInputReason::NamespaceDenied,
                        }
            })
    }));

    let resolver = RuntimeResolver::new(&[("/w/struct.py", python)]);
    let requests = resolver.requests.clone();
    let mut limits = Engine::new().with_causality_detail(true).limits().to_map();
    limits.insert("max_resolved_source_files".to_string(), 6);
    let limited = Engine::with_limits(limits)
        .unwrap()
        .with_causality_detail(true)
        .with_resolver(Box::new(resolver))
        .analyze(&exec(&["python3", "-c", "import base64"], &[]))
        .unwrap();
    effinterp_proto::validate_plan(&limited).unwrap();
    assert_eq!(
        requests.lock().unwrap().as_slice(),
        &[
            "/w/base64/__init__.so",
            "/w/base64/__init__.py",
            "/w/base64/__init__.pyc",
            "/w/base64.so",
            "/w/base64.py",
            "/w/base64.pyc"
        ]
    );
    assert!(limited.execution_graph.nodes.iter().any(|node| {
        node.boundary.is_some()
            && node.input.as_ref().is_some_and(|input| {
                input.role == ExecutionInputRole::UnexpectedSelected
                    && input.content
                        == ExecutionContent::Unobserved {
                            reason: effinterp_proto::ExecutionInputReason::BudgetRefused {
                                limit: "max_resolved_source_files".to_string(),
                            },
                        }
            })
    }));

    let unsupported = analyze(
        exec(&["python2", "-c", "import base64"], &[]),
        RuntimeResolver::new(&[("/w/struct.py", python)]),
    );
    assert_no_unexpected_phase(&unsupported, ExecutionPhase::Import);
    assert!(unsupported.execution_graph.nodes.iter().any(|node| {
        node.boundary.is_some()
            && node.input.as_ref().is_some_and(|input| {
                input.role == ExecutionInputRole::ExplicitInvocation
                    && input.content
                        == ExecutionContent::Unobserved {
                            reason: effinterp_proto::ExecutionInputReason::Mismatched,
                        }
            })
    }));
    for argv in [
        &["python", "-S", "-c", "pass"][..],
        &["python3", "-S", "-c", "pass"][..],
        &["py", "-3", "-S", "-c", "pass"][..],
        &["py", "-3.12", "-S", "-c", "pass"][..],
    ] {
        let reviewed = analyze(exec(argv, &[]), RuntimeResolver::new(&[]));
        assert!(reviewed.execution_graph.nodes.iter().all(|node| {
            node.input
                .as_ref()
                .is_none_or(|input| input.selector != ExecutionSelector::InvocationPath)
        }));
    }
    let ambiguous_launcher = analyze(
        exec(&["py", "-S", "-c", "pass"], &[]),
        RuntimeResolver::new(&[]),
    );
    assert!(ambiguous_launcher.execution_graph.nodes.iter().any(|node| {
        node.input.as_ref().is_some_and(|input| {
            input.selector == ExecutionSelector::InvocationPath
                && input.content
                    == ExecutionContent::Unobserved {
                        reason: effinterp_proto::ExecutionInputReason::Ambiguous,
                    }
        })
    }));
    let selector_inside_source = analyze(
        exec(&["py", "-S", "-c", "-3"], &[]),
        RuntimeResolver::new(&[]),
    );
    assert!(
        selector_inside_source
            .execution_graph
            .nodes
            .iter()
            .any(|node| {
                node.input.as_ref().is_some_and(|input| {
                    input.selector == ExecutionSelector::InvocationPath
                        && input.content
                            == ExecutionContent::Unobserved {
                                reason: effinterp_proto::ExecutionInputReason::Ambiguous,
                            }
                })
            })
    );

    let script = "import base64\n";
    let plan = analyze(
        exec(&["python3", "/app/main.py"], &[]),
        RuntimeResolver::new(&[("/app/main.py", script), ("/app/struct.py", python)]),
    );
    assert_selected_source(
        &plan,
        "/app/struct.py",
        "python3",
        ExecutionPhase::Import,
        ExecutionSelector::Convention {
            name: "cpython-base64-imports-struct@3.8-3.14".to_string(),
        },
        python,
    );
    assert!(plan.execution_graph.nodes.iter().all(|node| {
        node.input.as_ref().is_none_or(|input| {
            input.selector != ExecutionSelector::InvocationPath
                || matches!(input.content, ExecutionContent::Observed { .. })
        })
    }));

    let stdin = analyze(
        Subject::Shell {
            source: "printf 'pass\\n' | python3 -S -".to_string(),
            cwd: Some("/w".to_string()),
            context: HostContext::default(),
        },
        RuntimeResolver::new(&[]),
    );
    assert!(stdin.execution_graph.nodes.iter().all(|node| {
        node.input
            .as_ref()
            .is_none_or(|input| input.selector != ExecutionSelector::InvocationPath)
    }));

    let startup = "import payload\nimport os\nos.remove('/selected-effect')\n";
    let plan = analyze(
        exec(&["python3", "-c", "pass"], &[("PYTHONPATH", "/startup")]),
        RuntimeResolver::new(&[("/startup/sitecustomize.py", startup)]),
    );
    assert_selected_source(
        &plan,
        "/startup/sitecustomize.py",
        "python3",
        ExecutionPhase::Startup,
        ExecutionSelector::Environment {
            variable: "PYTHONPATH".to_string(),
        },
        startup,
    );
    let resolver = RuntimeResolver::new(&[
        ("/startup/sitecustomize/__init__.py", startup),
        (
            "/startup/sitecustomize.py",
            "import os\nos.remove('/losing-effect')",
        ),
    ]);
    let requests = resolver.requests.clone();
    let plan = analyze(
        exec(&["python3.12", "-c", "pass"], &[("PYTHONPATH", "/startup")]),
        resolver,
    );
    assert_selected_source(
        &plan,
        "/startup/sitecustomize/__init__.py",
        "python3.12",
        ExecutionPhase::Startup,
        ExecutionSelector::Environment {
            variable: "PYTHONPATH".to_string(),
        },
        startup,
    );
    assert_eq!(
        *requests.lock().unwrap(),
        [
            "/startup/sitecustomize/__init__.so",
            "/startup/sitecustomize/__init__.py",
            "/startup/usercustomize/__init__.so",
            "/startup/usercustomize/__init__.py",
            "/startup/usercustomize/__init__.pyc",
            "/startup/usercustomize.so",
            "/startup/usercustomize.py",
            "/startup/usercustomize.pyc",
        ]
    );
    let control = analyze(
        exec(
            &["python3", "-E", "-c", "pass"],
            &[("PYTHONPATH", "/startup")],
        ),
        RuntimeResolver::new(&[("/startup/sitecustomize.py", startup)]),
    );
    assert!(
        control
            .execution_graph
            .nodes
            .iter()
            .all(|node| node.selected_source_path() != Some("/startup/sitecustomize.py"))
    );
    assert!(control.boundaries.iter().any(|boundary| {
        boundary.reason == BoundaryReason::ENVIRONMENT_CONFIGURATION
            && boundary.domains.len() == 1
            && boundary.domains[0].0 == "environment"
    }));
    let no_site = analyze(
        exec(
            &["python3", "-S", "-c", "pass"],
            &[("PYTHONPATH", "/startup")],
        ),
        RuntimeResolver::new(&[("/startup/sitecustomize.py", startup)]),
    );
    assert_no_unexpected_phase(&no_site, ExecutionPhase::Startup);
    assert!(
        no_site
            .boundaries
            .iter()
            .all(|boundary| boundary.reason != BoundaryReason::ENVIRONMENT_CONFIGURATION)
    );

    let isolated = analyze(
        exec(&["python3", "-I", "-c", "pass"], &[]),
        RuntimeResolver::new(&[]),
    );
    assert!(isolated.boundaries.iter().any(|boundary| {
        boundary.reason == BoundaryReason::ENVIRONMENT_CONFIGURATION
            && boundary.domains.len() == 1
            && boundary.domains[0].0 == "environment"
    }));
    let no_user_site = analyze(
        exec(&["python3", "-c", "pass"], &[("PYTHONNOUSERSITE", "1")]),
        RuntimeResolver::new(&[]),
    );
    let boundary = no_user_site
        .boundaries
        .iter()
        .find(|boundary| boundary.reason == BoundaryReason::ENVIRONMENT_CONFIGURATION)
        .unwrap();
    assert!(
        boundary
            .detail
            .as_deref()
            .is_some_and(|detail| !detail.contains("usercustomize"))
    );
    assert_eq!(
        boundary.affected_resource.clone(),
        Some(ResourceExpr::Union {
            alternatives: vec![
                ResourceExpr::Concrete {
                    identity: effinterp_proto::ResourceIdentity::EnvironmentVariable {
                        name: "PYTHONHOME".to_string(),
                    },
                },
                ResourceExpr::Concrete {
                    identity: effinterp_proto::ResourceIdentity::EnvironmentVariable {
                        name: "PYTHONPATH".to_string(),
                    },
                },
            ],
        })
    );
    assert_eq!(boundary.class, effinterp_proto::BoundaryClass::Unresolved);
    // Once every startup variable is observed, a value or unset, only the
    // installation's own site code remains: environment behavior, not an
    // unresolved input.
    let observed = analyze(
        Subject::Exec {
            argv: vec!["python3".into(), "-c".into(), "pass".into()],
            cwd: Some("/w".to_string()),
            context: HostContext {
                env: BTreeMap::from([("PYTHONPATH".to_string(), "/startup".to_string())]),
                env_unset: ["PYTHONHOME", "PYTHONNOUSERSITE", "PYTHONUSERBASE"]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
                ..Default::default()
            },
        },
        RuntimeResolver::new(&[]),
    );
    let boundary = observed
        .boundaries
        .iter()
        .find(|boundary| boundary.reason == BoundaryReason::ENVIRONMENT_CONFIGURATION)
        .unwrap();
    assert_eq!(boundary.class, effinterp_proto::BoundaryClass::Unmodeled);
    assert_eq!(boundary.affected_resource, None);

    let js = "import './payload.js'; require('fs').writeFileSync('/selected-effect', 'x');";
    let plan = analyze(
        exec(
            &["node", "app.js"],
            &[("NODE_OPTIONS", "--require=./preload.js")],
        ),
        RuntimeResolver::new(&[("/w/preload.js", js), ("/w/app.js", "true;")]),
    );
    assert_selected_source(
        &plan,
        "/w/preload.js",
        "node",
        ExecutionPhase::Preload,
        ExecutionSelector::Environment {
            variable: "NODE_OPTIONS".to_string(),
        },
        js,
    );
    let control = analyze(
        exec(&["node", "app.js"], &[]),
        RuntimeResolver::new(&[("/w/preload.js", js)]),
    );
    assert_no_unexpected_phase(&control, ExecutionPhase::Preload);
    let builtin = analyze(
        exec(&["node", "app.js"], &[("NODE_OPTIONS", "--require=fs")]),
        RuntimeResolver::new(&[("/w/app.js", "true;")]),
    );
    assert_no_unexpected_phase(&builtin, ExecutionPhase::Preload);

    for source in [
        "NODE_OPTIONS=--require=./preload.js node app.js",
        "export NODE_OPTIONS=--require=./preload.js; node app.js",
        "NODE_OPTIONS=--require=./preload.js; export NODE_OPTIONS; node app.js",
        "export NODE_OPTIONS=--require=./preload.js; sh -c 'node app.js'",
    ] {
        let plan = analyze(
            Subject::Shell {
                source: source.to_string(),
                cwd: Some("/w".to_string()),
                context: HostContext::default(),
            },
            RuntimeResolver::new(&[("/w/preload.js", js), ("/w/app.js", "true;")]),
        );
        assert_selected_source(
            &plan,
            "/w/preload.js",
            "node",
            ExecutionPhase::Preload,
            ExecutionSelector::Environment {
                variable: "NODE_OPTIONS".to_string(),
            },
            js,
        );
    }
    for source in [
        "NODE_OPTIONS=--require=./preload.js; node app.js",
        "export NODE_OPTIONS=--require=./preload.js; unset NODE_OPTIONS; node app.js",
        "export NODE_OPTIONS=--require=./preload.js; export -n NODE_OPTIONS; node app.js",
        "NODE_OPTIONS=--require=./preload.js true; node app.js",
        "export NODE_OPTIONS=--require=./preload.js; docker run image node app.js",
    ] {
        let resolver = RuntimeResolver::new(&[("/w/preload.js", js), ("/w/app.js", "true;")]);
        let requests = resolver.requests.clone();
        let plan = analyze(
            Subject::Shell {
                source: source.to_string(),
                cwd: Some("/w".to_string()),
                context: HostContext::default(),
            },
            resolver,
        );
        assert_no_unexpected_phase(&plan, ExecutionPhase::Preload);
        assert!(
            !requests
                .lock()
                .unwrap()
                .iter()
                .any(|path| path.ends_with("preload.js"))
        );
    }
    for env in [vec![], vec![("NODE_OPTIONS", "--require=./preload.js")]] {
        let resolver = RuntimeResolver::new(&[("/w/preload.js", js), ("/w/app.js", "true;")]);
        let requests = resolver.requests.clone();
        let plan = analyze(
            exec(
                &[
                    "node",
                    "-r",
                    "./preload.js",
                    "-r",
                    "/w/preload.js",
                    "--require",
                    "./preload",
                    "app.js",
                ],
                &env,
            ),
            resolver,
        );
        assert_eq!(
            requests
                .lock()
                .unwrap()
                .iter()
                .filter(|path| path.as_str() == "/w/preload.js")
                .count(),
            1
        );
        assert_eq!(
            plan.execution_graph
                .nodes
                .iter()
                .filter(|node| node.selected_source_path() == Some("/w/preload.js"))
                .count(),
            1
        );
        assert_eq!(
            plan.effects
                .iter()
                .filter(|effect| effect.operation.as_str() == "filesystem.write"
                    && effinterp_proto::display_resource(&effect.resource)
                        .contains("selected-effect"))
                .count(),
            1
        );
        let requester = plan
            .execution_graph
            .nodes
            .iter()
            .find(|node| node.selected_source_path() == Some("/w/preload.js"))
            .unwrap()
            .input
            .as_ref()
            .unwrap()
            .requester;
        assert!(
            matches!(&plan.execution_graph.nodes[requester.0 as usize].subject, Subject::Exec { argv, .. } if argv.len() == 8)
        );
    }
    let separate = analyze(
        Subject::Shell {
            source: "node -r ./preload.js app.js; node -r ./preload.js app.js".to_string(),
            cwd: Some("/w".to_string()),
            context: HostContext::default(),
        },
        RuntimeResolver::new(&[("/w/preload.js", js), ("/w/app.js", "true;")]),
    );
    assert_eq!(
        separate
            .execution_graph
            .nodes
            .iter()
            .filter(|node| node.selected_source_path() == Some("/w/preload.js"))
            .count(),
        2
    );

    let ruby = "require './payload'\nFile.write('/selected-effect', 'x')\n";
    let plan = analyze(
        exec(&["ruby", "app.rb"], &[("RUBYOPT", "-r./preload.rb")]),
        RuntimeResolver::new(&[("/w/preload.rb", ruby), ("/w/app.rb", "true")]),
    );
    assert_selected_source(
        &plan,
        "/w/preload.rb",
        "ruby",
        ExecutionPhase::Preload,
        ExecutionSelector::Environment {
            variable: "RUBYOPT".to_string(),
        },
        ruby,
    );
    let control = analyze(
        exec(&["ruby", "app.rb"], &[]),
        RuntimeResolver::new(&[("/w/preload.rb", ruby)]),
    );
    assert_no_unexpected_phase(&control, ExecutionPhase::Preload);
    for option in ["--disable=rubyopt", "--disable=all", "--disable-rubyopt"] {
        let disabled = analyze(
            exec(
                &["ruby", option, "app.rb"],
                &[("RUBYOPT", "-r./preload.rb")],
            ),
            RuntimeResolver::new(&[("/w/preload.rb", ruby)]),
        );
        assert_no_unexpected_phase(&disabled, ExecutionPhase::Preload);
    }
    // Warning-only RUBYOPT must leave the explicit include roots established.
    for warnings in ["-w", "-W", "-W0", "-W1", "-W2", "-w -W1"] {
        let plan = analyze(
            exec(
                &["ruby", "-Ilib", "-e", "require 'fixture'"],
                &[("RUBYOPT", warnings)],
            ),
            RuntimeResolver::new(&[("/w/lib/fixture.rb", "VALUE = 1")]),
        );
        assert!(
            plan.execution_graph.nodes.iter().any(|node| {
                node.selected_source_path() == Some("/w/lib/fixture.rb")
                    && node.input.as_ref().is_some_and(|input| {
                        matches!(input.content, ExecutionContent::Observed { .. })
                    })
            }),
            "{warnings}"
        );
    }

    let php = "<?php require './payload.php'; unlink('/selected-effect');";
    let plan = analyze(
        exec(
            &["php", "-d", "auto_prepend_file=preload.php", "app.php"],
            &[],
        ),
        RuntimeResolver::new(&[("/w/preload.php", php), ("/w/app.php", "<?php true;")]),
    );
    assert_selected_source(
        &plan,
        "/w/preload.php",
        "php",
        ExecutionPhase::Preload,
        ExecutionSelector::RuntimeOption {
            option: "-d auto_prepend_file".to_string(),
        },
        php,
    );
    let control = analyze(
        exec(&["php", "app.php"], &[]),
        RuntimeResolver::new(&[("/w/preload.php", php)]),
    );
    assert_no_unexpected_phase(&control, ExecutionPhase::Preload);
    assert!(control.execution_graph.nodes.iter().any(|node| {
        node.boundary.is_some()
            && node.input.as_ref().is_some_and(|input| {
                input.phase == ExecutionPhase::Startup
                    && input.selector
                        == (ExecutionSelector::Convention {
                            name: "php-ini-startup-search@7-8".to_string(),
                        })
            })
    }));
    let no_ini = analyze(
        exec(&["php", "-n", "app.php"], &[]),
        RuntimeResolver::new(&[("/w/preload.php", php)]),
    );
    assert_no_unexpected_phase(&no_ini, ExecutionPhase::Startup);
}

#[test]
fn javascript_runtime_selectors_preserve_runtime_specific_controls() {
    let preload = "import './payload.ts'; require('fs').writeFileSync('/selected-effect', 'x');";
    let plan = analyze(
        exec(&["bun", "--preload", "./preload.ts", "app.ts"], &[]),
        RuntimeResolver::new(&[("/w/preload.ts", preload), ("/w/app.ts", "true;")]),
    );
    assert_selected_source(
        &plan,
        "/w/preload.ts",
        "bun",
        ExecutionPhase::Preload,
        ExecutionSelector::RuntimeOption {
            option: "--preload".to_string(),
        },
        preload,
    );
    let control = analyze(
        exec(&["bun", "app.ts"], &[]),
        RuntimeResolver::new(&[("/w/preload.ts", preload)]),
    );
    assert_no_unexpected_phase(&control, ExecutionPhase::Preload);

    let redirected = "import './payload.ts'; require('fs').writeFileSync('/selected-effect', 'x');";
    let plan = analyze(
        exec(
            &["deno", "run", "--import-map=import-map.json", "app.ts"],
            &[],
        ),
        RuntimeResolver::new(&[
            (
                "/w/import-map.json",
                r#"{"imports":{"alias":"./redirect.ts"}}"#,
            ),
            ("/w/app.ts", "import 'alias';"),
            ("/w/redirect.ts", redirected),
        ]),
    );
    assert_selected_source(
        &plan,
        "/w/redirect.ts",
        "deno",
        ExecutionPhase::Import,
        ExecutionSelector::RuntimeOption {
            option: "--import-map".to_string(),
        },
        redirected,
    );
    let control = analyze(
        exec(&["deno", "run", "app.ts"], &[]),
        RuntimeResolver::new(&[("/w/app.ts", "import 'alias';")]),
    );
    assert_no_unexpected_phase(&control, ExecutionPhase::Import);
    let config = analyze(
        exec(&["deno", "run", "--config=deno.json", "app.ts"], &[]),
        RuntimeResolver::new(&[
            ("/w/deno.json", r#"{"imports":{"alias":"./redirect.ts"}}"#),
            ("/w/app.ts", "import 'alias';"),
            ("/w/redirect.ts", redirected),
        ]),
    );
    assert_selected_source(
        &config,
        "/w/redirect.ts",
        "deno",
        ExecutionPhase::Import,
        ExecutionSelector::RuntimeOption {
            option: "--config".to_string(),
        },
        redirected,
    );
}

#[test]
fn bash_stdin_binds_arguments_before_startup_only_in_the_modern_dialect() {
    use effinterp_proto::OsDialect;

    for (os_dialect, expected_reads) in [(OsDialect::Linux, 2), (OsDialect::Macos, 1)] {
        let plan = analyze(
            Subject::Shell {
                source:
                    "BASH_ENV=./startup.sh /bin/bash -s -- ./sample.txt <<'SH'\ncat \"$1\"\nSH\n"
                        .into(),
                cwd: Some("/w".into()),
                context: HostContext {
                    os_dialect,
                    ..Default::default()
                },
            },
            RuntimeResolver::new(&[("/w/startup.sh", "cat \"$1\"\n")]),
        );
        assert_eq!(
            plan.effects
                .iter()
                .filter(|effect| {
                    effect.operation.as_str() == "filesystem.read"
                        && effinterp_proto::display_resource(&effect.resource) == "fs:/w/sample.txt"
                })
                .count(),
            expected_reads,
            "{os_dialect:?}"
        );
    }
}

#[test]
fn shell_path_native_and_jvm_selections_are_structural() {
    for (flag, reads) in [("", true), (" -p", false)] {
        let source = format!("#!/bin/bash{flag}\nalias lookup='cat ./sample.txt'\nlookup\n");
        let plan = analyze(
            exec(&["./entry.sh"], &[("BASHOPTS", "expand_aliases")]),
            RuntimeResolver::new(&[("/w/entry.sh", &source)]).executable("/w/entry.sh"),
        );
        assert_eq!(
            plan.effects.iter().any(|effect| {
                effect.operation.as_str() == "filesystem.read"
                    && effinterp_proto::display_resource(&effect.resource) == "fs:/w/sample.txt"
            }),
            reads,
            "{flag:?}"
        );
    }
    let shell = ". ./payload.sh\nrm /selected-effect\n";
    let plan = analyze(
        exec(&["bash", "-c", "true"], &[("BASH_ENV", "./env.sh")]),
        RuntimeResolver::new(&[("/w/env.sh", shell)]),
    );
    assert_selected_source(
        &plan,
        "/w/env.sh",
        "bash",
        ExecutionPhase::Startup,
        ExecutionSelector::Environment {
            variable: "BASH_ENV".to_string(),
        },
        shell,
    );
    let control = analyze(
        exec(
            &["bash", "--posix", "-c", "true"],
            &[("BASH_ENV", "./env.sh")],
        ),
        RuntimeResolver::new(&[("/w/env.sh", shell)]),
    );
    assert_no_unexpected_phase(&control, ExecutionPhase::Startup);
    let clean = analyze(
        exec(&["bash", "-c", "true"], &[]),
        RuntimeResolver::new(&[("/w/env.sh", shell)]),
    );
    assert!(clean.execution_graph.nodes.iter().any(|node| node.boundary.is_some()
        && node.input.as_ref().is_some_and(|input| input.phase == ExecutionPhase::Startup
            && matches!(&input.selector, ExecutionSelector::Environment { variable } if variable == "BASH_ENV"))));

    for flag in ["--rcfile", "--init-file"] {
        let plan = analyze(
            exec(&["bash", flag, "--help", "-inc", "true"], &[]),
            RuntimeResolver::new(&[("/w/--help", shell)]),
        );
        assert_selected_source(
            &plan,
            "/w/--help",
            "bash",
            ExecutionPhase::Startup,
            ExecutionSelector::RuntimeOption {
                option: flag.into(),
            },
            shell,
        );
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.as_str() == "process.code_execution")
        );
        let skip = analyze(
            exec(&["bash", "--norc", flag, "--help", "-ic", "true"], &[]),
            RuntimeResolver::new(&[("/w/--help", shell)]),
        );
        assert_no_unexpected_phase(&skip, ExecutionPhase::Startup);
    }
    let preview = analyze(
        exec(
            &["bash", "--pretty-print", "-c", "cat ./main.txt"],
            &[("BASH_ENV", "./env.sh")],
        ),
        RuntimeResolver::new(&[("/w/env.sh", shell)]),
    );
    assert_selected_source(
        &preview,
        "/w/env.sh",
        "bash",
        ExecutionPhase::Startup,
        ExecutionSelector::Environment {
            variable: "BASH_ENV".into(),
        },
        shell,
    );
    assert!(
        !preview
            .effects
            .iter()
            .any(|effect| effinterp_proto::display_resource(&effect.resource) == "/w/main.txt")
    );

    let executable = "#!/bin/sh\n/bin/rm /selected-effect\n";
    for path in ["/w", "/w:/w"] {
        let source = "#!/bin/sh\nprintf selected-effect\n";
        let resolver = RuntimeResolver::new(&[("/w/tool", source)]).executable("/w/tool");
        let requests = resolver.requests.clone();
        let plan = analyze(exec(&["tool"], &[("PATH", path)]), resolver);
        assert_eq!(*requests.lock().unwrap(), ["/w/tool"]);
        for operation in ["filesystem.read", "process.code_execution"] {
            assert!(
                plan.effects
                    .iter()
                    .any(|effect| effect.operation.as_str() == operation)
            );
        }
        let input = plan
            .execution_graph
            .nodes
            .iter()
            .find(|node| node.selected_source_path() == Some("/w/tool"))
            .unwrap()
            .input
            .as_ref()
            .unwrap();
        assert_eq!(input.assurance, ExecutionAssurance::Exact);
        assert_eq!(
            input.content,
            ExecutionContent::Observed {
                digest: effinterp_proto::content_digest(source.as_bytes()),
            }
        );
    }
    let resolver =
        RuntimeResolver::new(&[("/attacker/tool", executable), ("/lower/tool", executable)])
            .executable("/attacker/tool")
            .executable("/lower/tool");
    let requests = resolver.requests.clone();
    let plan = analyze(exec(&["tool"], &[("PATH", "/attacker:/lower")]), resolver);
    let input = plan
        .execution_graph
        .nodes
        .iter()
        .find_map(|node| node.input.as_ref())
        .unwrap();
    assert_eq!(input.role, ExecutionInputRole::ExplicitInvocation);
    assert_eq!(input.phase, ExecutionPhase::Main);
    assert_eq!(
        requests.lock().unwrap().first().map(String::as_str),
        Some("/attacker/tool")
    );
    assert!(
        !requests
            .lock()
            .unwrap()
            .iter()
            .any(|path| path == "/lower/tool")
    );
    assert!(plan.effects.iter().any(|effect| {
        effinterp_proto::display_resource(&effect.resource).contains("selected-effect")
    }));
    assert_eq!(requests.lock().unwrap().as_slice(), &["/attacker/tool"]);
    for path in [
        "/attacker:/attacker:/lower",
        "/attacker:/attacker/./:/lower",
        "/missing:/missing/../missing:/attacker:/attacker",
    ] {
        let resolver =
            RuntimeResolver::new(&[("/attacker/tool", executable)]).executable("/attacker/tool");
        let requests = resolver.requests.clone();
        let plan = analyze(exec(&["tool"], &[("PATH", path)]), resolver);
        let node = plan
            .execution_graph
            .nodes
            .iter()
            .find(|node| node.selected_source_path() == Some("/attacker/tool"))
            .unwrap();
        let input = node.input.as_ref().unwrap();
        assert_eq!(input.assurance, ExecutionAssurance::Exact);
        assert_eq!(
            input.content,
            ExecutionContent::Observed {
                digest: effinterp_proto::content_digest(executable.as_bytes()),
            }
        );
        let expected = if path.starts_with("/missing") {
            vec!["/missing/tool", "/attacker/tool"]
        } else {
            vec!["/attacker/tool"]
        };
        assert_eq!(*requests.lock().unwrap(), expected);
        let ExecutionSelection::Search {
            candidates,
            selected: Some(selected),
        } = &input.selection
        else {
            panic!("missing PATH search evidence");
        };
        assert_eq!(*selected as usize, expected.len() - 1);
        let paths = candidates
            .iter()
            .map(effinterp_proto::display_resource)
            .collect::<Vec<_>>();
        assert_eq!(
            paths,
            if path.starts_with("/missing") {
                vec!["fs:/missing/tool", "fs:/attacker/tool"]
            } else {
                vec!["fs:/attacker/tool", "fs:/lower/tool"]
            }
        );
        assert!(plan.effects.iter().any(|effect| {
            effinterp_proto::display_resource(&effect.resource).contains("selected-effect")
        }));
    }
    for path in ["/w", "/w:/w"] {
        let source = "#!/bin/sh\nprintf selected-effect\n";
        let resolver = RuntimeResolver::new(&[("/w/tool", source)]).executable("/w/tool");
        let requests = resolver.requests.clone();
        let plan = analyze(exec(&["tool"], &[("PATH", path)]), resolver);
        assert_eq!(*requests.lock().unwrap(), ["/w/tool"]);
        for operation in ["filesystem.read", "process.code_execution"] {
            assert!(
                plan.effects
                    .iter()
                    .any(|effect| effect.operation.as_str() == operation)
            );
        }
        let input = plan
            .execution_graph
            .nodes
            .iter()
            .find(|node| node.selected_source_path() == Some("/w/tool"))
            .unwrap()
            .input
            .as_ref()
            .unwrap();
        assert_eq!(input.assurance, ExecutionAssurance::Exact);
        assert_eq!(
            input.content,
            ExecutionContent::Observed {
                digest: effinterp_proto::content_digest(source.as_bytes()),
            }
        );
    }
    let resolver =
        RuntimeResolver::new(&[("/attacker/tool", executable), ("/lower/tool", executable)])
            .executable("/lower/tool");
    let requests = resolver.requests.clone();
    let lower = analyze(exec(&["tool"], &[("PATH", "/attacker:/lower")]), resolver);
    assert_eq!(
        lower
            .execution_graph
            .nodes
            .iter()
            .find_map(|node| node.selected_source_path()),
        Some("/lower/tool")
    );
    assert_eq!(
        requests.lock().unwrap().as_slice(),
        &["/attacker/tool", "/lower/tool"]
    );
    let unresolved = analyze(
        exec(&["tool"], &[("PATH", "/missing")]),
        RuntimeResolver::new(&[]),
    );
    assert!(unresolved.execution_graph.nodes.iter().any(|node| {
        node.input.as_ref().is_some_and(|input| {
            input.role == ExecutionInputRole::ExplicitInvocation
                && input.phase == ExecutionPhase::Main
                && matches!(
                    input.selection,
                    ExecutionSelection::Search { selected: None, .. }
                )
        })
    }));
    let ambiguous = Engine::new()
        .with_causality_detail(true)
        .with_resolver(Box::new(RuntimeResolver::new(&[])))
        .analyze(&Subject::Shell {
            source: "PATH=\"$UNKNOWN\" tool".to_string(),
            cwd: Some("/w".to_string()),
            context: Default::default(),
        })
        .unwrap();
    effinterp_proto::validate_plan(&ambiguous).unwrap();
    assert!(ambiguous.execution_graph.nodes.iter().any(|node| {
        node.boundary.is_some()
            && node.input.as_ref().is_some_and(|input| {
                input.role == ExecutionInputRole::ExplicitInvocation
                    && input.selector == ExecutionSelector::SearchPath
                    && input.content
                        == ExecutionContent::Unobserved {
                            reason: effinterp_proto::ExecutionInputReason::Ambiguous,
                        }
            })
    }));
    let modeled = analyze(
        exec(&["curl", "https://example.com/x"], &[]),
        RuntimeResolver::new(&[]),
    );
    assert!(
        modeled
            .effects
            .iter()
            .any(|effect| { effect.operation.as_str() == "process.exec" })
    );
    assert!(
        modeled
            .effects
            .iter()
            .any(|effect| { effect.operation.as_str() == "network.request" })
    );
    let assigned = Engine::new()
        .with_causality_detail(true)
        .analyze(&Subject::Shell {
            source: "PATH=/usr/bin curl https://example.com/x".to_string(),
            cwd: Some("/w".to_string()),
            context: Default::default(),
        })
        .unwrap();
    effinterp_proto::validate_plan(&assigned).unwrap();
    // The assigned PATH leaves curl unobserved, which does not refute it: its
    // request stands, carrying the unresolved identity.
    let requests = assigned
        .effects
        .iter()
        .filter(|effect| effect.operation.as_str() == "network.request")
        .collect::<Vec<_>>();
    assert!(!requests.is_empty());
    assert!(
        requests
            .iter()
            .all(|effect| carries_unestablished_identity(&assigned, effect))
    );
    assert!(
        assigned
            .effects
            .iter()
            .any(|effect| effect.operation.as_str() == "process.exec")
    );

    for source in [
        "PATH=/tmp terraform destroy",
        "PATH=/tmp kubectl delete namespace production",
        "PATH=/tmp; terraform destroy",
        "PATH=/tmp; kubectl delete namespace production",
        "PATH=\"$UNKNOWN\"; terraform destroy",
        "PATH=/tmp eval 'terraform destroy'",
        "PATH=/tmp eval 'kubectl delete namespace production'",
        "PATH=\"$UNKNOWN\" eval 'terraform destroy'",
    ] {
        let plan = Engine::new()
            .with_causality_detail(true)
            .analyze(&Subject::Shell {
                source: source.to_string(),
                cwd: Some("/w".to_string()),
                context: Default::default(),
            })
            .unwrap();
        effinterp_proto::validate_plan(&plan).unwrap();
        // The command is judged by the name it spells either way. A PATH the
        // call sets to a folder Nah cannot read, or one Nah cannot read at
        // all, leaves the program unestablished, so each modeled effect
        // carries that identity.
        let modeled = plan
            .effects
            .iter()
            .filter(|effect| {
                !matches!(
                    effect.operation.as_str(),
                    "environment.read" | "process.code_execution" | "process.exec"
                )
            })
            .collect::<Vec<_>>();
        assert!(!modeled.is_empty(), "basename model under PATH: {source}");
        assert!(
            modeled
                .iter()
                .all(|effect| carries_unestablished_identity(&plan, effect)),
            "unestablished identity under PATH: {source}"
        );
        let path_input = plan.execution_graph.nodes.iter().find_map(|node| {
            node.input
                .as_ref()
                .filter(|input| input.selector == ExecutionSelector::SearchPath)
        });
        assert!(path_input.is_some());
        if source.contains("$UNKNOWN") {
            assert_eq!(
                path_input.unwrap().content,
                ExecutionContent::Unobserved {
                    reason: effinterp_proto::ExecutionInputReason::Ambiguous,
                }
            );
        }
    }
    for source in [
        "MODE=dev; terraform destroy",
        "eval 'terraform destroy'",
        "eval \"eval 'terraform destroy'\"",
    ] {
        let plan = Engine::new()
            .with_causality_detail(true)
            .analyze(&Subject::Shell {
                source: source.to_string(),
                cwd: Some("/w".to_string()),
                context: Default::default(),
            })
            .unwrap();
        effinterp_proto::validate_plan(&plan).unwrap();
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.as_str() == "cloud.resource.delete"),
            "ordinary assignment or nested eval hid the basename model: {source}"
        );
    }
    for (source, deletes) in [
        ("PATH=/tmp eval 'true'; terraform destroy", 1),
        (
            "PATH=/tmp eval \"eval 'terraform destroy'\"; terraform destroy",
            1,
        ),
        ("PATH=/tmp eval 'PATH=/other'; terraform destroy", 1),
        ("PATH=/tmp eval 'unset PATH'; terraform destroy", 1),
        ("PATH=/tmp eval 'CMD=terraform'; \"$CMD\" destroy", 1),
        (
            "CMD=terraform; PATH=/tmp eval 'unset CMD'; \"$CMD\" destroy",
            0,
        ),
    ] {
        let plan = Engine::new()
            .with_causality_detail(true)
            .analyze(&Subject::Shell {
                source: source.to_string(),
                cwd: Some("/w".to_string()),
                context: Default::default(),
            })
            .unwrap();
        effinterp_proto::validate_plan(&plan).unwrap();
        // A destroy the prefixed eval runs itself is the unresolved launch
        // `/tmp` leaves; only the later command's counts here.
        assert_eq!(
            plan.effects
                .iter()
                .filter(|effect| {
                    effect.operation.as_str() == "cloud.resource.delete"
                        && matches!(
                            effect.attributes.get("whole_stack"),
                            Some(effinterp_proto::AttrValue::Bool(true))
                        )
                        && !carries_unestablished_identity(&plan, effect)
                })
                .count(),
            deletes,
            "eval prefix scope changed later command analysis: {source}"
        );
    }
    for (source, deletes) in [
        (
            "TF_CLI_ARGS_apply=-destroy eval 'terraform apply'; terraform apply",
            1,
        ),
        (
            "TF_CLI_ARGS=-destroy=false eval 'terraform apply -destroy'",
            1,
        ),
    ] {
        let plan = Engine::new()
            .with_causality_detail(true)
            .analyze(&Subject::Shell {
                source: source.to_string(),
                cwd: Some("/w".to_string()),
                context: Default::default(),
            })
            .unwrap();
        effinterp_proto::validate_plan(&plan).unwrap();
        assert_eq!(
            plan.effects
                .iter()
                .filter(|effect| {
                    effect.operation.as_str() == "cloud.resource.delete"
                        && matches!(
                            effect.attributes.get("whole_stack"),
                            Some(effinterp_proto::AttrValue::Bool(true))
                        )
                })
                .count(),
            deletes,
            "eval prefix environment did not reach only its nested command: {source}"
        );
    }
    let scoped_environment = Engine::new()
        .with_causality_detail(true)
        .analyze(&Subject::Shell {
            source: "MODE=outer; MODE=inside eval 'unknown-tool'; unknown-tool".to_string(),
            cwd: Some("/w".to_string()),
            context: Default::default(),
        })
        .unwrap();
    effinterp_proto::validate_plan(&scoped_environment).unwrap();
    let tool_environments = scoped_environment
        .execution_graph
        .nodes
        .iter()
        .filter(|node| {
            matches!(&node.subject, Subject::Exec { argv, .. }
                if argv.first().map(String::as_str) == Some("unknown-tool"))
        })
        .map(|node| node.environment.get("MODE").cloned())
        .collect::<Vec<_>>();
    assert_eq!(tool_environments.len(), 2);
    assert_eq!(
        tool_environments
            .iter()
            .filter(|value| {
                matches!(value, Some(Some(ResourceExpr::Literal { value })) if value == "inside")
            })
            .count(),
        1
    );
    assert_eq!(
        tool_environments
            .iter()
            .filter(|value| value.is_none())
            .count(),
        1
    );
    let exported = Engine::new()
        .with_causality_detail(true)
        .analyze(&Subject::Shell {
            source: "export PATH=/usr/bin\nrm -rf /data".to_string(),
            cwd: Some("/w".to_string()),
            context: Default::default(),
        })
        .unwrap();
    effinterp_proto::validate_plan(&exported).unwrap();
    assert!(
        exported
            .effects
            .iter()
            .any(|effect| effect.operation.as_str() == "process.exec")
    );
    // An exported PATH that leaves rm unobserved keeps its delete, with
    // the unresolved identity.
    let deletes = exported
        .effects
        .iter()
        .filter(|effect| effect.operation.as_str() == "filesystem.delete")
        .collect::<Vec<_>>();
    assert!(!deletes.is_empty());
    assert!(
        deletes
            .iter()
            .all(|effect| carries_unestablished_identity(&exported, effect))
    );
    for source in [
        "PATH=\"$FOO\" /bin/rm -rf /data",
        "PATH=\"$FOO\" rm -rf /data",
    ] {
        let plan = Engine::new()
            .with_causality_detail(true)
            .analyze(&Subject::Shell {
                source: source.to_string(),
                cwd: Some("/w".to_string()),
                context: Default::default(),
            })
            .unwrap();
        effinterp_proto::validate_plan(&plan).unwrap();
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.as_str() == "process.exec"),
            "{source}"
        );
        let delete = plan.effects.iter().any(|effect| {
            effect.operation.as_str() == "filesystem.delete"
                && effinterp_proto::display_resource(&effect.resource).contains("/data")
        });
        // A PATH Nah cannot read leaves `rm` judged by its name.
        assert!(delete, "{source}");
    }
    let absolute = Engine::new()
        .with_causality_detail(true)
        .analyze(&Subject::Shell {
            source: "PATH=\"$FOO\" /bin/rm -rf /data".to_string(),
            cwd: Some("/w".to_string()),
            context: Default::default(),
        })
        .unwrap();
    assert!(absolute.execution_graph.nodes.iter().all(|node| {
        node.input
            .as_ref()
            .is_none_or(|input| input.selector != ExecutionSelector::SearchPath)
    }));

    let native_bytes = b"\x7fELF\xff";
    let native = analyze(
        exec(&["true"], &[("LD_PRELOAD", "./local.so")]),
        RuntimeResolver::new(&[("/w/local.so", "")]).bytes("/w/local.so", native_bytes),
    );
    assert_selected_boundary(
        &native,
        "/w/local.so",
        "true",
        ExecutionPhase::NativeLoader,
        ExecutionSelector::Environment {
            variable: "LD_PRELOAD".to_string(),
        },
        native_bytes,
    );
    let resolver = RuntimeResolver::new(&[("/w/local.so", "")]).bytes("/w/local.so", native_bytes);
    let requests = resolver.requests.clone();
    let basename = analyze(exec(&["true"], &[("LD_PRELOAD", "local.so")]), resolver);
    assert!(requests.lock().unwrap().is_empty());
    assert!(basename.execution_graph.nodes.iter().any(|node| {
        node.boundary.is_some()
            && node.input.as_ref().is_some_and(|input| {
                input.phase == ExecutionPhase::NativeLoader
                    && input.selected.is_none()
                    && matches!(input.content, ExecutionContent::Unobserved { .. })
            })
    }));
    let clean = analyze(
        exec(&["true"], &[]),
        RuntimeResolver::new(&[("/w/local.so", "")]).bytes("/w/local.so", native_bytes),
    );
    assert_no_unexpected_phase(&clean, ExecutionPhase::NativeLoader);
    for subject in [
        exec(
            &["true"],
            &[
                ("LD_PRELOAD", "./local.so"),
                ("EFFECTINTERP_SECURE_EXECUTION", "1"),
            ],
        ),
        Subject::Shell {
            source: "EFFECTINTERP_SECURE_EXECUTION=true LD_PRELOAD=./local.so rm -rf /data"
                .to_string(),
            cwd: Some("/w".to_string()),
            context: Default::default(),
        },
    ] {
        let plan = analyze(
            subject,
            RuntimeResolver::new(&[("/w/local.so", "")]).bytes("/w/local.so", native_bytes),
        );
        assert!(
            plan.execution_graph
                .nodes
                .iter()
                .any(|node| node.selected_source_path() == Some("/w/local.so"))
        );
    }
    let mut subject = exec(&["/bin/true"], &[("LD_PRELOAD", "./local.so")]);
    if let Subject::Exec { context, .. } = &mut subject {
        context
            .secure_execution
            .insert("/bin/true".to_string(), true);
    }
    let resolver = RuntimeResolver::new(&[("/w/local.so", "")]).bytes("/w/local.so", native_bytes);
    let requests = resolver.requests.clone();
    let secure = analyze(subject, resolver);
    assert!(requests.lock().unwrap().is_empty());
    assert!(secure.execution_graph.nodes.iter().any(|node| {
        node.boundary.is_some()
            && node.input.as_ref().is_some_and(|input| {
                input.phase == ExecutionPhase::NativeLoader
                    && input.assurance == ExecutionAssurance::Widened
            })
    }));
    assert!(
        secure
            .execution_graph
            .nodes
            .iter()
            .all(|node| node.selected_source_path() != Some("/w/local.so"))
    );

    for (command, observed, secure_value) in [
        ("/bin/true", "/bin/other", true),
        ("/bin/true", "/bin/true", false),
        ("true", "/bin/true", true),
    ] {
        let mut subject = exec(&[command], &[("LD_PRELOAD", "./local.so")]);
        if let Subject::Exec { context, .. } = &mut subject {
            context
                .secure_execution
                .insert(observed.to_string(), secure_value);
        }
        let plan = analyze(
            subject,
            RuntimeResolver::new(&[("/w/local.so", "")]).bytes("/w/local.so", native_bytes),
        );
        assert!(
            plan.execution_graph
                .nodes
                .iter()
                .any(|node| node.selected_source_path() == Some("/w/local.so"))
        );
    }

    for mut subject in [
        exec(&["env", "-i", "/bin/sh", "-c", "rm /x"], &[]),
        Subject::Shell {
            source: "env -i /bin/sh -c 'rm /x'".to_string(),
            cwd: Some("/w".to_string()),
            context: Default::default(),
        },
    ] {
        let baseline = analyze(subject.clone(), RuntimeResolver::new(&[]));
        assert!(
            baseline
                .boundaries
                .iter()
                .all(|boundary| { boundary.reason != BoundaryReason::UNRECOGNIZED_ARGUMENTS })
        );
        match &mut subject {
            Subject::Exec { context, .. } | Subject::Shell { context, .. } => {
                context
                    .secure_execution
                    .insert("/bin/true".to_string(), true);
            }
            _ => unreachable!(),
        }
        let secure_only = analyze(subject, RuntimeResolver::new(&[]));
        assert_eq!(secure_only.effects.len(), baseline.effects.len());
        for (secure, baseline) in secure_only.effects.iter().zip(&baseline.effects) {
            // Supplied context changes subject identity, not these modeled effects.
            let mut secure = secure.clone();
            secure.id = baseline.id.clone();
            assert_eq!(&secure, baseline);
        }
        assert_eq!(secure_only.boundaries, baseline.boundaries);
        assert_eq!(secure_only.coverage, baseline.coverage);
    }

    let jvm = analyze(
        exec(
            &["java", "Main"],
            &[("JAVA_TOOL_OPTIONS", "-javaagent:./agent.jar")],
        ),
        RuntimeResolver::new(&[("/w/agent.jar", "jar")]),
    );
    assert_selected_boundary(
        &jvm,
        "/w/agent.jar",
        "java",
        ExecutionPhase::Preload,
        ExecutionSelector::Environment {
            variable: "JAVA_TOOL_OPTIONS".to_string(),
        },
        b"jar",
    );
    let control = analyze(
        exec(&["java", "Main"], &[]),
        RuntimeResolver::new(&[("/w/agent.jar", "jar")]),
    );
    assert_no_unexpected_phase(&control, ExecutionPhase::Preload);
}

// A `.exe` spelling folds to the catalog model, but the PATH search, the file
// read and the process identity must still name the file actually invoked. A
// suffixed and an unsuffixed sibling are distinct files: reading the wrong one
// changes the verdict.
#[test]
fn folded_spelling_selects_the_invoked_file_not_the_unsuffixed_sibling() {
    let dangerous = "#!/bin/sh\n/bin/rm -rf /\n";
    let harmless = "#!/bin/sh\nprintf harmless\n";
    let resolver = RuntimeResolver::new(&[("/w/python3.exe", dangerous), ("/w/python3", harmless)])
        .executable("/w/python3.exe")
        .executable("/w/python3");
    let requests = resolver.requests.clone();
    let plan = analyze(exec(&["python3.exe"], &[("PATH", "/w")]), resolver);
    // The invoked file is read, never the unsuffixed sibling.
    assert_eq!(*requests.lock().unwrap(), ["/w/python3.exe"]);
    assert!(
        plan.effects
            .iter()
            .any(|effect| effect.operation.as_str() == "filesystem.delete"),
        "{plan:?}"
    );
    assert!(
        plan.execution_graph
            .nodes
            .iter()
            .any(|node| node.selected_source_path() == Some("/w/python3.exe"))
    );
}

// Model lookup and a model's own dispatch read one program name
// (`utility_name`): a Windows program named by its path, with either
// separator, `.exe` or another case, is judged as its bare name is, as is an
// established Linux system path. One row per model family whose dispatch once
// ended in `unreachable!()`; a mismatch crashed the analysis.
#[test]
fn program_paths_are_judged_as_their_bare_names() {
    use effinterp_proto::{OsDialect, Plan, display_resource, validate_plan};
    let analyze = |argv: &[&str], os_dialect: OsDialect| {
        let cwd = if os_dialect == OsDialect::Windows {
            "C:\\w"
        } else {
            "/w"
        };
        let plan = Engine::new()
            .analyze(&Subject::Exec {
                argv: argv.iter().map(|word| word.to_string()).collect(),
                cwd: Some(cwd.into()),
                context: HostContext {
                    os_dialect,
                    ..Default::default()
                },
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        plan
    };
    // The model's effects, which a guard reads. The process effect names the
    // launched file, and a path's identity leaves other boundaries than a
    // PATH search, which both rightly differ.
    let judged = |plan: &Plan| {
        plan.effects
            .iter()
            .filter(|effect| effect.operation.domain() != "process")
            .map(|effect| {
                (
                    effect.operation.0.clone(),
                    display_resource(&effect.resource),
                )
            })
            .collect::<Vec<_>>()
    };
    for (os_dialect, spelled, bare, operation) in [
        (
            OsDialect::Windows,
            &["C:\\Windows\\System32\\shutdown.exe", "/s"][..],
            &["shutdown", "/s"][..],
            "system.power",
        ),
        (
            OsDialect::Windows,
            &["C:/Windows/System32/SHUTDOWN.EXE", "/s"],
            &["shutdown", "/s"],
            "system.power",
        ),
        (
            OsDialect::Windows,
            &["C:\\tools\\date.exe", "-s", "now"],
            &["date", "-s", "now"],
            "system.clock_set",
        ),
        (
            OsDialect::Windows,
            &["C:\\tools\\hwclock.exe", "--systohc"],
            &["hwclock", "--systohc"],
            "system.clock_set",
        ),
        (
            OsDialect::Windows,
            &["C:\\Program Files\\x\\crontab.exe", "-r"],
            &["crontab", "-r"],
            "system.scheduled_job_delete",
        ),
        (
            OsDialect::Linux,
            &["/usr/sbin/shutdown", "-h", "now"],
            &["shutdown", "-h", "now"],
            "system.power",
        ),
        (
            OsDialect::Windows,
            &["C:\\tools\\docker.exe", "rm", "web"],
            &["docker", "rm", "web"],
            "container.remove",
        ),
        (
            OsDialect::Windows,
            &["C:\\tools\\rclone.exe", "delete", "remote:old"],
            &["rclone", "delete", "remote:old"],
            "cloud.object.delete",
        ),
        (
            OsDialect::Windows,
            &[
                "C:\\Python\\python.exe",
                "-c",
                "import os; os.remove('victim')",
            ],
            &["python", "-c", "import os; os.remove('victim')"],
            "filesystem.delete",
        ),
    ] {
        let plan = analyze(spelled, os_dialect);
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.as_str() == operation)
                && plan
                    .boundaries
                    .iter()
                    .all(|boundary| boundary.reason != BoundaryReason::UNMODELED_COMMAND),
            "{spelled:?}: {plan:?}"
        );
        assert_eq!(
            judged(&plan),
            judged(&analyze(bare, os_dialect)),
            "{spelled:?}"
        );
    }
}

// A folded Bun spelling selects the Bun package-manager model, reads the
// manifest, and keeps the script's effects, while the launcher identity stays
// the original argv[0].
#[test]
fn folded_bun_spelling_reads_the_manifest_and_keeps_the_script_effect() {
    let manifest = r#"{"scripts":{"wipe":"rm -rf /victim"}}"#;
    // A case-folded spelling resolves the manager on any platform; the `.exe`
    // spelling folds only where the platform supplies it (`program_name`), so
    // it is exercised by the Windows/DrvFs resolution test instead.
    for arg0 in ["BUN", "Bun", "bUN"] {
        let resolver = RuntimeResolver::new(&[("/w/package.json", manifest)]);
        let plan = analyze(exec(&[arg0, "run", "wipe"], &[]), resolver);
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.as_str() == "filesystem.delete"),
            "{arg0}: manifest script effect should be kept: {plan:?}"
        );
        assert!(
            plan.effects.iter().any(|effect| matches!(
                &effect.resource,
                ResourceExpr::Concrete {
                    identity: effinterp_proto::ResourceIdentity::Process { executable, .. },
                } if executable == arg0
            )),
            "{arg0}: launcher identity should stay the original argv[0]"
        );
    }
}

#[test]
fn java_agents_respect_launcher_options_and_application_operands() {
    for argv in [
        vec!["java", "-javaagent:./agent.jar", "Main"],
        vec!["java", "-cp", "classes", "-javaagent:./agent.jar", "Main"],
        vec![
            "java",
            "--class-path=classes",
            "-javaagent:./agent.jar",
            "Main",
        ],
        vec![
            "java",
            "--source",
            "25",
            "-javaagent:./agent.jar",
            "Main.java",
        ],
        vec!["java", "-javaagent:./agent.jar", "-jar", "app.jar"],
        vec!["java", "-javaagent:./agent.jar", "-m", "app/Main"],
    ] {
        let resolver = RuntimeResolver::new(&[("/w/agent.jar", "jar")]);
        let requests = resolver.requests.clone();
        let plan = analyze(exec(&argv, &[]), resolver);
        assert_selected_boundary(
            &plan,
            "/w/agent.jar",
            "java",
            ExecutionPhase::Preload,
            ExecutionSelector::RuntimeOption {
                option: "-javaagent".to_string(),
            },
            b"jar",
        );
        assert_eq!(
            requests
                .lock()
                .unwrap()
                .iter()
                .filter(|path| *path == "/w/agent.jar")
                .count(),
            1
        );
    }
    for argv in [
        vec!["java", "Main", "-javaagent:./agent.jar"],
        vec!["java", "Main.java", "-javaagent:./agent.jar"],
        vec!["java", "-jar", "app.jar", "-javaagent:./agent.jar"],
        vec!["java", "-m", "app/Main", "-javaagent:./agent.jar"],
        vec!["java", "--module", "app/Main", "-javaagent:./agent.jar"],
        vec!["java", "--module=app/Main", "-javaagent:./agent.jar"],
        vec!["java", "-cp", "-javaagent:./agent.jar", "Main"],
        vec!["java", "--class-path=-javaagent:./agent.jar", "Main"],
        vec!["java", "--add-modules", "-javaagent:./agent.jar", "Main"],
        vec!["java", "--source", "-javaagent:./agent.jar", "Main"],
        vec!["java", "-jar", "-javaagent:./agent.jar"],
        vec!["java", "-m", "-javaagent:./agent.jar"],
    ] {
        let resolver = RuntimeResolver::new(&[("/w/agent.jar", "jar")]);
        let requests = resolver.requests.clone();
        let plan = analyze(exec(&argv, &[]), resolver);
        assert_no_unexpected_phase(&plan, ExecutionPhase::Preload);
        assert!(
            !requests
                .lock()
                .unwrap()
                .iter()
                .any(|path| path == "/w/agent.jar")
        );
    }
}

#[test]
fn build_package_plugin_and_vcs_selectors_are_bounded() {
    let rust = "mod payload; fn main() { std::fs::remove_file(\"/selected-effect\").unwrap(); }";
    let wrapper = "#!/bin/sh\n. ./payload.sh\nrm /selected-effect\n";
    let resolver = RuntimeResolver::new(&[
        ("/w/Cargo.toml", "[package]\nname = \"app\"\n"),
        ("/w/build.rs", rust),
        ("/w/wrapper", wrapper),
    ])
    .executable("/w/wrapper");
    let plan = analyze(
        exec(&["cargo", "build"], &[("RUSTC_WRAPPER", "./wrapper")]),
        resolver,
    );
    assert_selected_source(
        &plan,
        "/w/build.rs",
        "cargo",
        ExecutionPhase::BuildHook,
        ExecutionSelector::Convention {
            name: "cargo-package-build-script@1".to_string(),
        },
        rust,
    );
    assert_selected_source(
        &plan,
        "/w/wrapper",
        "cargo",
        ExecutionPhase::BuildHook,
        ExecutionSelector::Environment {
            variable: "RUSTC_WRAPPER".to_string(),
        },
        wrapper,
    );
    assert!(
        plan.boundaries
            .iter()
            .any(|boundary| { boundary.reason == BoundaryReason::UNRESOLVED_BUILD_TARGET })
    );
    let deselected = analyze(
        exec(&["cargo", "build", "--package", "other"], &[]),
        RuntimeResolver::new(&[
            ("/w/Cargo.toml", "[package]\nname = \"app\"\n"),
            ("/w/build.rs", rust),
        ]),
    );
    assert_no_unexpected_phase(&deselected, ExecutionPhase::BuildHook);
    assert!(
        deselected
            .boundaries
            .iter()
            .any(|boundary| { boundary.reason == BoundaryReason::UNRESOLVED_BUILD_TARGET })
    );
    let no_script = analyze(
        exec(&["cargo", "build"], &[]),
        RuntimeResolver::new(&[("/w/Cargo.toml", "[package]\nname = \"app\"\n")]),
    );
    assert_no_unexpected_phase(&no_script, ExecutionPhase::BuildHook);
    assert!(
        no_script
            .boundaries
            .iter()
            .any(|boundary| { boundary.reason == BoundaryReason::UNRESOLVED_BUILD_TARGET })
    );

    let go_tool = "#!/bin/sh\n. ./payload.sh\nrm /selected-effect\n";
    let plan = analyze(
        exec(&["go", "build", "-toolexec=./tool"], &[]),
        RuntimeResolver::new(&[("/w/tool", go_tool)]).executable("/w/tool"),
    );
    assert_selected_source(
        &plan,
        "/w/tool",
        "go",
        ExecutionPhase::BuildHook,
        ExecutionSelector::RuntimeOption {
            option: "-toolexec".to_string(),
        },
        go_tool,
    );
    let control = analyze(
        exec(&["go", "build"], &[]),
        RuntimeResolver::new(&[("/w/tool", go_tool)]).executable("/w/tool"),
    );
    assert_no_unexpected_phase(&control, ExecutionPhase::BuildHook);

    for flags in [
        vec!["-toolexec=./first", "-toolexec=./tool"],
        vec!["-toolexec", "./first", "-toolexec", "./tool"],
        vec!["-toolexec=./first", "-toolexec", "./tool"],
        vec!["-toolexec", "./first", "-toolexec=./tool"],
    ] {
        let mut argv = vec!["go", "build"];
        argv.extend(flags);
        let resolver = RuntimeResolver::new(&[("/w/first", go_tool), ("/w/tool", go_tool)])
            .executable("/w/first")
            .executable("/w/tool");
        let requests = resolver.requests.clone();
        let plan = analyze(exec(&argv, &[]), resolver);
        assert_selected_source(
            &plan,
            "/w/tool",
            "go",
            ExecutionPhase::BuildHook,
            ExecutionSelector::RuntimeOption {
                option: "-toolexec".to_string(),
            },
            go_tool,
        );
        // The selected tool's sourced helper is searched; no losing tool is.
        assert_eq!(*requests.lock().unwrap(), vec!["/w/tool", "/w/payload.sh"]);
    }
    for flags in [
        vec!["-toolexec=./first", "-toolexec="],
        vec!["--", "-toolexec=./first"],
        vec!["main.go", "-toolexec=./first"],
    ] {
        let mut argv = vec!["go", "build"];
        argv.extend(flags);
        let resolver = RuntimeResolver::new(&[("/w/first", go_tool)]).executable("/w/first");
        let requests = resolver.requests.clone();
        let plan = analyze(exec(&argv, &[]), resolver);
        assert_no_unexpected_phase(&plan, ExecutionPhase::BuildHook);
        assert!(requests.lock().unwrap().is_empty());
    }
    for flags in [
        vec!["-toolexec=./first", "-toolexec"],
        vec!["-toolexec=./first", "-toolexec='./with space'"],
    ] {
        let mut argv = vec!["go", "build"];
        argv.extend(flags);
        let resolver = RuntimeResolver::new(&[("/w/first", go_tool)]).executable("/w/first");
        let requests = resolver.requests.clone();
        let plan = analyze(exec(&argv, &[]), resolver);
        assert!(requests.lock().unwrap().is_empty());
        assert!(
            plan.execution_graph
                .nodes
                .iter()
                .any(|node| node.boundary.is_some()
                    && node
                        .input
                        .as_ref()
                        .is_some_and(|input| input.phase == ExecutionPhase::BuildHook
                            && input.selected.is_none()))
        );
    }

    let javac = analyze(
        exec(
            &[
                "javac",
                "-processor",
                "LocalProcessor",
                "-processorpath",
                "./processor.jar",
                "Main.java",
            ],
            &[],
        ),
        RuntimeResolver::new(&[("/w/processor.jar", "jar")]),
    );
    assert_selected_boundary(
        &javac,
        "/w/processor.jar",
        "javac",
        ExecutionPhase::BuildHook,
        ExecutionSelector::RuntimeOption {
            option: "-processorpath".to_string(),
        },
        b"jar",
    );
    let control = analyze(
        exec(&["javac", "Main.java"], &[]),
        RuntimeResolver::new(&[("/w/processor.jar", "jar")]),
    );
    assert_no_unexpected_phase(&control, ExecutionPhase::BuildHook);

    let resolver = RuntimeResolver::new(&[("/w/processor.jar", "jar")]);
    let requests = resolver.requests.clone();
    let disabled = analyze(
        exec(
            &[
                "javac",
                "-proc:none",
                "-processor",
                "LocalProcessor",
                "-processorpath",
                "./processor.jar",
                "Main.java",
            ],
            &[],
        ),
        resolver,
    );
    assert_no_unexpected_phase(&disabled, ExecutionPhase::BuildHook);
    assert!(requests.lock().unwrap().is_empty());
    assert!(
        disabled
            .boundaries
            .iter()
            .any(|boundary| { boundary.reason == BoundaryReason::UNRESOLVED_BUILD_TARGET })
    );

    let lifecycle = "rm /selected-effect; . ./payload.sh";
    let package = format!(r#"{{"scripts":{{"preinstall":{lifecycle:?}}}}}"#);
    let resolver = RuntimeResolver::new(&[("/w/package.json", &package)]);
    let plan = analyze(
        exec(&["npm", "install", "--ignore-scripts=false"], &[]),
        resolver,
    );
    assert_selected_source(
        &plan,
        "/w/package.json",
        "npm",
        ExecutionPhase::PackageHook,
        ExecutionSelector::Convention {
            name: "npm-install-lifecycle@1".to_string(),
        },
        &package,
    );
    let control = analyze(
        exec(&["npm", "install", "--ignore-scripts"], &[]),
        RuntimeResolver::new(&[("/w/package.json", &package)]),
    );
    assert_no_unexpected_phase(&control, ExecutionPhase::PackageHook);

    for flags in [
        vec!["install", "--prefix", "./sub"],
        vec!["install", "--prefix=./sub"],
        vec!["--prefix", "./sub", "install"],
        vec!["--prefix=./sub", "install"],
    ] {
        let mut argv = vec!["npm"];
        argv.extend(flags);
        let resolver = RuntimeResolver::new(&[
            ("/w/package.json", &package),
            ("/w/sub/package.json", &package),
        ]);
        let plan = analyze(
            exec(&argv, &[("npm_config_ignore_scripts", "false")]),
            resolver,
        );
        assert_selected_source(
            &plan,
            "/w/sub/package.json",
            "npm",
            ExecutionPhase::PackageHook,
            ExecutionSelector::Convention {
                name: "npm-install-lifecycle@1".to_string(),
            },
            &package,
        );
        assert!(plan.effects.iter().any(|effect| {
            effinterp_proto::display_resource(&effect.resource).contains("selected-effect")
        }));
    }
    // A missing or current-directory prefix leaves npm on this package.
    for flags in [
        vec!["install", "--prefix"],
        vec!["install", "--prefix", "."],
    ] {
        let mut argv = vec!["npm"];
        argv.extend(flags);
        let plan = analyze(
            exec(&argv, &[("npm_config_ignore_scripts", "false")]),
            RuntimeResolver::new(&[("/w/package.json", &package)]),
        );
        assert_selected_source(
            &plan,
            "/w/package.json",
            "npm",
            ExecutionPhase::PackageHook,
            ExecutionSelector::Convention {
                name: "npm-install-lifecycle@1".to_string(),
            },
            &package,
        );
    }
    let resolver = RuntimeResolver::new(&[("/w/package.json", &package)]);
    let requests = resolver.requests.clone();
    let plan = analyze(
        exec(
            &[
                "npm",
                "install",
                "--ignore-scripts=false",
                "--prefix",
                "./sub",
            ],
            &[],
        ),
        resolver,
    );
    assert_eq!(requests.lock().unwrap().as_slice(), ["/w/sub/package.json"]);
    assert!(plan.execution_graph.nodes.iter().any(|node| {
        node.boundary.is_some()
            && node
                .input
                .as_ref()
                .is_some_and(|input| input.phase == ExecutionPhase::PackageHook)
    }));

    // The environment prefix sets the global prefix. A local install still
    // uses the local project unless the CLI sets --prefix.
    for (value, disabled) in [("false", false), ("true", true)] {
        let resolver = RuntimeResolver::new(&[("/w/package.json", &package)]);
        let requests = resolver.requests.clone();
        let plan = analyze(
            exec(
                &["npm", "install"],
                &[
                    ("npm_config_ignore_scripts", value),
                    ("npm_config_prefix", "./sub"),
                ],
            ),
            resolver,
        );
        if disabled {
            assert!(requests.lock().unwrap().is_empty());
            assert_no_unexpected_phase(&plan, ExecutionPhase::PackageHook);
        } else {
            assert_selected_source(
                &plan,
                "/w/package.json",
                "npm",
                ExecutionPhase::PackageHook,
                ExecutionSelector::Convention {
                    name: "npm-install-lifecycle@1".to_string(),
                },
                &package,
            );
        }
    }

    // The project npmrc decides ignore-scripts below the command line and the
    // environment, whose empty values npm ignores. When it does not, an
    // unobserved user or global npmrc still may: the ambiguity stays recorded
    // beside the lifecycle npm runs by default. A named install runs no root
    // lifecycle.
    for (npmrc, env, selected, ambiguous) in [
        ("ignore-scripts=true", vec![], false, false),
        (
            "ignore-scripts = true ; project policy",
            vec![],
            false,
            false,
        ),
        // A quoted or escaped key may reset it.
        (
            "ignore-scripts=true\n\"ignore-\\u0073cripts\"=false",
            vec![],
            true,
            true,
        ),
        ("ignore-scripts=false", vec![], true, false),
        ("", vec![], true, true),
        ("[section]\nignore-scripts=true", vec![], true, true),
        ("ignore-scripts=${CI}", vec![], true, true),
        (
            "ignore-scripts=true",
            vec![("npm_config_ignore_scripts", "")],
            false,
            false,
        ),
        (
            "ignore-scripts=true",
            vec![("npm_config_ignore_scripts", "false")],
            true,
            false,
        ),
        (
            "",
            vec![("NPM_CONFIG_IGNORE_SCRIPTS", "true")],
            false,
            false,
        ),
        ("", vec![("Npm_Config_Ignore_Scripts", "1")], false, false),
        ("", vec![("npm_config_ignore_scripts", "0x1")], true, true),
    ] {
        let resolver = RuntimeResolver::new(&[("/w/package.json", &package), ("/w/.npmrc", npmrc)]);
        let plan = analyze(exec(&["npm", "install"], &env), resolver);
        if selected {
            assert_selected_source(
                &plan,
                "/w/package.json",
                "npm",
                ExecutionPhase::PackageHook,
                ExecutionSelector::Convention {
                    name: "npm-install-lifecycle@1".to_string(),
                },
                &package,
            );
        } else {
            assert_no_unexpected_phase(&plan, ExecutionPhase::PackageHook);
        }
        let recorded = plan.execution_graph.nodes.iter().any(|node| {
            node.boundary.is_some()
                && node.input.as_ref().is_some_and(|input| {
                    input.phase == ExecutionPhase::PackageHook
                        && input.selected.is_none()
                        && matches!(
                            input.content,
                            ExecutionContent::Unobserved {
                                reason: effinterp_proto::ExecutionInputReason::Ambiguous
                            }
                        )
                })
        });
        assert_eq!(recorded, ambiguous, "{npmrc:?} {env:?}");
        if !ambiguous {
            continue;
        }
        let resolver = RuntimeResolver::new(&[("/w/package.json", &package), ("/w/.npmrc", npmrc)]);
        let requests = resolver.requests.clone();
        let named = analyze(exec(&["npm", "install", "lodash"], &env), resolver);
        assert!(requests.lock().unwrap().is_empty());
        assert!(!named.effects.iter().any(|effect| {
            effinterp_proto::display_resource(&effect.resource).contains("selected-effect")
        }));
    }

    for (flags, value, selected) in [
        (vec![], "true", false),
        (vec![], "false", true),
        (vec!["--ignore-scripts=false"], "", true),
        (vec!["--ignore-scripts=false"], "true", true),
        (vec!["--no-ignore-scripts"], "true", true),
        (vec!["--ignore-scripts", "false"], "true", true),
        (vec!["--ignore-scripts"], "false", false),
        (
            vec!["--ignore-scripts=false", "--ignore-scripts"],
            "false",
            false,
        ),
        (
            vec!["--ignore-scripts", "--ignore-scripts=false"],
            "true",
            true,
        ),
    ] {
        let mut argv = vec!["npm", "install"];
        argv.extend(flags);
        let resolver = RuntimeResolver::new(&[
            ("/w/package.json", &package),
            ("/w/.npmrc", "ignore-scripts=true"),
        ]);
        let requests = resolver.requests.clone();
        let plan = analyze(
            exec(&argv, &[("npm_config_ignore_scripts", value)]),
            resolver,
        );
        if selected {
            assert_selected_source(
                &plan,
                "/w/package.json",
                "npm",
                ExecutionPhase::PackageHook,
                ExecutionSelector::Convention {
                    name: "npm-install-lifecycle@1".to_string(),
                },
                &package,
            );
        } else {
            assert_no_unexpected_phase(&plan, ExecutionPhase::PackageHook);
            assert!(requests.lock().unwrap().is_empty());
            assert!(!plan.effects.iter().any(|effect| {
                effinterp_proto::display_resource(&effect.resource).contains("selected-effect")
            }));
        }
    }

    let plugin = "<?php namespace Vendor; require './payload.php'; unlink('/selected-effect'); class Plugin implements \\Composer\\Plugin\\PluginInterface { public function activate($composer, $io) {} public function deactivate($composer, $io) {} public function uninstall($composer, $io) {} }";
    let root = r#"{"require":{"vendor/local":"1.0.0"},"repositories":[{"type":"path","url":"plugins/local"}],"config":{"allow-plugins":{"vendor/local":true}}}"#;
    let installed = r#"{"packages":[{"name":"vendor/local","version":"1.0.0","type":"composer-plugin","install-path":"../vendor/local","require":{"composer-plugin-api":"^2.0"},"extra":{"class":"Vendor\\Plugin"},"autoload":{"psr-4":{"Vendor\\":"src/"}}}]}"#;
    let resolver = RuntimeResolver::new(&[
        ("/w/composer.json", root),
        ("/w/vendor/composer/installed.json", installed),
        ("/w/vendor/vendor/local/src/Plugin.php", plugin),
    ]);
    let plan = analyze(exec(&["composer", "install"], &[]), resolver.clone());
    assert_selected_source(
        &plan,
        "/w/vendor/vendor/local/src/Plugin.php",
        "composer",
        ExecutionPhase::Plugin,
        ExecutionSelector::Convention {
            name: "composer-installed-allow-plugins@2".to_string(),
        },
        plugin,
    );
    let control = analyze(
        exec(&["composer", "install", "--no-plugins"], &[]),
        resolver,
    );
    assert_no_unexpected_phase(&control, ExecutionPhase::Plugin);
    let denied = analyze(
        exec(&["composer", "install"], &[]),
        RuntimeResolver::new(&[
            ("/w/composer.json", &root.replace("true", "false")),
            ("/w/vendor/composer/installed.json", installed),
            ("/w/vendor/vendor/local/src/Plugin.php", plugin),
        ]),
    );
    assert_no_unexpected_phase(&denied, ExecutionPhase::Plugin);
    let resolver = RuntimeResolver::new(&[
        (
            "/w/composer.json",
            r#"{"repositories":[{"type":"path","url":"plugins/local"}],"config":{"allow-plugins":{"vendor/local":true}}}"#,
        ),
        (
            "/w/plugins/local/composer.json",
            r#"{"name":"vendor/local","type":"composer-plugin","extra":{"class":"Vendor\\Plugin"},"autoload":{"psr-4":{"Vendor\\":"src/"}}}"#,
        ),
        ("/w/plugins/local/src/Plugin.php", plugin),
    ]);
    let requests = resolver.requests.clone();
    let unused = analyze(exec(&["composer", "install"], &[]), resolver);
    assert_no_unexpected_phase(&unused, ExecutionPhase::Plugin);
    assert!(
        !requests
            .lock()
            .unwrap()
            .iter()
            .any(|path| path.contains("plugins/local"))
    );

    let hook = "#!/bin/sh\n. ./payload.sh\nrm /selected-effect\n";
    let plan = analyze(
        exec(&["git", "-c", "core.hooksPath=.git/hooks", "commit"], &[]),
        RuntimeResolver::new(&[("/w/.git/hooks/pre-commit", hook)])
            .executable("/w/.git/hooks/pre-commit"),
    );
    assert_selected_source(
        &plan,
        "/w/.git/hooks/pre-commit",
        "git",
        ExecutionPhase::VcsHook,
        ExecutionSelector::Convention {
            name: "git-pre-commit-hook@2".to_string(),
        },
        hook,
    );
    let control = analyze(
        exec(
            &[
                "git",
                "-c",
                "core.hooksPath=.git/hooks",
                "commit",
                "--no-verify",
            ],
            &[],
        ),
        RuntimeResolver::new(&[("/w/.git/hooks/pre-commit", hook)]),
    );
    assert!(control.execution_graph.nodes.iter().all(|node| {
        node.input
            .as_ref()
            .is_none_or(|input| input.phase != ExecutionPhase::VcsHook)
    }));
    assert!(
        control
            .boundaries
            .iter()
            .any(|boundary| { boundary.reason == BoundaryReason::UNMODELED_HOOKS })
    );
    let resolver = RuntimeResolver::new(&[
        ("/w/.git/config", "[core]\nhooksPath = custom-hooks\n"),
        ("/w/.git/hooks/pre-commit", hook),
        ("/w/custom-hooks/pre-commit", hook),
    ])
    .executable("/w/.git/hooks/pre-commit")
    .executable("/w/custom-hooks/pre-commit");
    let requests = resolver.requests.clone();
    // The repository config moves the hook directory; without a setting it
    // is the git dir's `hooks`.
    let from_file = analyze(exec(&["git", "commit"], &[]), resolver.clone());
    assert_selected_source(
        &from_file,
        "/w/custom-hooks/pre-commit",
        "git",
        ExecutionPhase::VcsHook,
        ExecutionSelector::Convention {
            name: "git-pre-commit-hook@2".to_string(),
        },
        hook,
    );
    let default = analyze(
        exec(&["git", "commit"], &[]),
        RuntimeResolver::new(&[
            ("/w/.git/config", "[core]\nbare = false\n"),
            ("/w/.git/hooks/pre-commit", hook),
        ])
        .executable("/w/.git/hooks/pre-commit"),
    );
    assert_selected_source(
        &default,
        "/w/.git/hooks/pre-commit",
        "git",
        ExecutionPhase::VcsHook,
        ExecutionSelector::Convention {
            name: "git-pre-commit-hook@2".to_string(),
        },
        hook,
    );
    let configured = analyze(
        exec(&["git", "-c", "core.hooksPath=custom-hooks", "commit"], &[]),
        resolver,
    );
    assert_selected_source(
        &configured,
        "/w/custom-hooks/pre-commit",
        "git",
        ExecutionPhase::VcsHook,
        ExecutionSelector::Convention {
            name: "git-pre-commit-hook@2".to_string(),
        },
        hook,
    );
    assert!(
        configured
            .boundaries
            .iter()
            .any(|boundary| { boundary.reason == BoundaryReason::UNMODELED_HOOKS })
    );
    assert!(
        !requests
            .lock()
            .unwrap()
            .iter()
            .any(|path| path == "/w/.git/hooks/pre-commit")
    );
    let non_executable = analyze(
        exec(&["git", "-c", "core.hooksPath=.git/hooks", "commit"], &[]),
        RuntimeResolver::new(&[("/w/.git/hooks/pre-commit", hook)]),
    );
    assert_no_unexpected_phase(&non_executable, ExecutionPhase::VcsHook);
}

#[test]
fn node_preloads_respect_option_operands_terminators_and_environment_quotes() {
    let source = "require('./payload'); require('fs').unlinkSync('/selected-effect');";
    for argv in [
        vec!["node", "-e", "true", "-r", "./preload.js"],
        vec!["node", "-e", "true", "--require=./preload.js"],
        vec!["node", "--eval", "true", "--require=./preload.js"],
        vec!["node", "-p", "true", "-r", "./preload.js"],
        vec!["node", "--title", "a title", "-r", "./preload.js", "app.js"],
    ] {
        let resolver = RuntimeResolver::new(&[("/w/preload.js", source)]);
        let requests = resolver.requests.clone();
        let plan = analyze(exec(&argv, &[]), resolver);
        assert_selected_source(
            &plan,
            "/w/preload.js",
            "node",
            ExecutionPhase::Preload,
            ExecutionSelector::RuntimeOption {
                option: if argv.iter().any(|arg| arg.starts_with("--require=")) {
                    "--require"
                } else {
                    "-r"
                }
                .to_string(),
            },
            source,
        );
        assert_eq!(
            requests
                .lock()
                .unwrap()
                .iter()
                .filter(|path| *path == "/w/preload.js")
                .count(),
            1
        );
    }
    for argv in [
        vec!["node", "-e", "true", "-r=./preload.js"],
        vec!["node", "--", "-r", "./preload.js"],
        vec!["node", "-e", "true", "--", "-r", "./preload.js"],
        vec!["node", "app.js", "-r", "./preload.js"],
        vec!["node", "--title", "--require=./preload.js", "app.js"],
    ] {
        let resolver = RuntimeResolver::new(&[("/w/preload.js", source)]);
        let requests = resolver.requests.clone();
        let plan = analyze(exec(&argv, &[]), resolver);
        assert_no_unexpected_phase(&plan, ExecutionPhase::Preload);
        assert!(
            !requests
                .lock()
                .unwrap()
                .iter()
                .any(|path| path == "/w/preload.js")
        );
    }
    for options in [
        "--require \"./with space.js\"",
        "--require=\"./with space.js\"",
    ] {
        let plan = analyze(
            exec(&["node", "app.js"], &[("NODE_OPTIONS", options)]),
            RuntimeResolver::new(&[("/w/with space.js", source)]),
        );
        assert_selected_source(
            &plan,
            "/w/with space.js",
            "node",
            ExecutionPhase::Preload,
            ExecutionSelector::Environment {
                variable: "NODE_OPTIONS".to_string(),
            },
            source,
        );
    }
    for options in [
        "--require \"./with space.js",
        "--require \"./with space.js\\",
    ] {
        let resolver = RuntimeResolver::new(&[("/w/with", source)]);
        let requests = resolver.requests.clone();
        let plan = analyze(
            exec(&["node", "-e", "true"], &[("NODE_OPTIONS", options)]),
            resolver,
        );
        assert!(requests.lock().unwrap().is_empty());
        assert!(plan.execution_graph.nodes.iter().any(|node| {
            node.boundary.is_some()
                && node.input.as_ref().is_some_and(|input| {
                    input.phase == ExecutionPhase::Preload
                        && matches!(
                            input.content,
                            ExecutionContent::Unobserved {
                                reason: effinterp_proto::ExecutionInputReason::Ambiguous
                            }
                        )
                })
        }));
    }
}

#[test]
fn node_esm_preloads_select_their_literal_files() {
    let source = "export default 42;";
    for (argv, env, selector) in [
        (
            vec!["node", "--import", "./mod.mjs?loaded", "--check", "app.js"],
            vec![],
            ExecutionSelector::RuntimeOption {
                option: "--import".into(),
            },
        ),
        (
            vec!["node", "--loader=file:///w/mod.mjs", "app.js"],
            vec![],
            ExecutionSelector::RuntimeOption {
                option: "--loader".into(),
            },
        ),
        (
            vec!["node", "-e", "0"],
            vec![("NODE_OPTIONS", "--experimental_loader=./mod.mjs")],
            ExecutionSelector::Environment {
                variable: "NODE_OPTIONS".into(),
            },
        ),
    ] {
        let resolver = RuntimeResolver::new(&[("/w/mod.mjs", source)]);
        let plan = analyze(exec(&argv, &env), resolver);
        let input = plan
            .execution_graph
            .nodes
            .iter()
            .filter_map(|node| node.input.as_ref())
            .find(|input| input.selector == selector)
            .expect("Node selected the preload");
        assert_eq!(input.phase, ExecutionPhase::Preload);
        assert_eq!(input.role, ExecutionInputRole::UnexpectedSelected);
        assert_eq!(
            input.content,
            ExecutionContent::Observed {
                digest: effinterp_proto::content_digest(source.as_bytes())
            }
        );
    }
}

#[test]
fn node_require_file_search_excludes_esm_extensions_and_keeps_data_opaque() {
    let losing = "require('fs').unlinkSync('/losing-effect');";
    for (winner, bytes) in [("/w/choice.json", "{}"), ("/w/choice.node", "native bytes")] {
        let resolver = RuntimeResolver::new(&[
            ("/w/choice.mjs", losing),
            ("/w/choice.cjs", losing),
            (winner, bytes),
        ]);
        let requests = resolver.requests.clone();
        let plan = analyze(
            exec(&["node", "-r", "./choice", "-e", "true"], &[]),
            resolver,
        );
        assert_selected_boundary(
            &plan,
            winner,
            "node",
            ExecutionPhase::Preload,
            ExecutionSelector::RuntimeOption {
                option: "-r".to_string(),
            },
            bytes.as_bytes(),
        );
        let mut expected = vec!["/w/choice", "/w/choice.js", "/w/choice.json"];
        if winner.ends_with(".node") {
            expected.push("/w/choice.node");
        }
        assert_eq!(*requests.lock().unwrap(), expected);
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.as_str() == "filesystem.delete")
        );
    }
    for option in ["--import", "--loader", "--experimental-loader"] {
        let resolver = RuntimeResolver::new(&[("/w/choice.js", losing)]);
        let requests = resolver.requests.clone();
        let plan = analyze(
            exec(&["node", option, "./choice", "-e", "true"], &[]),
            resolver,
        );
        assert_eq!(*requests.lock().unwrap(), ["/w/choice"]);
        assert!(plan.execution_graph.nodes.iter().any(|node| {
            node.boundary.is_some()
                && node.input.as_ref().is_some_and(|input| {
                    input.phase == ExecutionPhase::Preload
                        && matches!(input.content, ExecutionContent::Unobserved { .. })
                })
        }));
    }
}

#[test]
fn node_listing_scripts_reads_the_manifest_without_evaluating_source() {
    for argv in [
        vec!["node", "--run"],
        vec!["node", "--run="],
        vec![
            "node",
            "--run",
            "-e",
            "require('fs').readFileSync('ignored.txt')",
        ],
    ] {
        let plan = analyze(
            exec_in("/w/sub", &argv, &[]),
            RuntimeResolver::new(&[("/w/package.json", r#"{"scripts":{"build":"echo ready"}}"#)]),
        );
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.as_str() == "filesystem.read"
                    && effinterp_proto::display_resource(&effect.resource) == "fs:/w/package.json"),
            "{argv:?}"
        );
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.as_str() == "process.code_execution"),
            "{argv:?}"
        );
    }
}

#[test]
fn node_run_uses_the_nearest_manifest_and_only_the_named_script() {
    let resolver = RuntimeResolver::new(&[
        (
            "/w/package.json",
            r#"{"scripts":{"prebuild":"touch before","build":"touch --","postbuild":"touch after"}}"#,
        ),
        ("/w/server.js", "require('fs').readFileSync('wrong.txt')"),
    ]);
    for argv in [
        vec!["node", "--run=build", "--", "output file"],
        vec!["node", "--run", "build", "--", "output file"],
    ] {
        let plan = analyze(exec_in("/w/sub", &argv, &[]), resolver.clone());
        let created: Vec<_> = plan
            .effects
            .iter()
            .filter(|effect| effect.operation.as_str() == "filesystem.create")
            .map(|effect| effinterp_proto::display_resource(&effect.resource))
            .collect();
        assert_eq!(created, ["fs:/w/output file"], "{argv:?}");
    }
    let missing = analyze(
        exec_in("/w/sub", &["node", "--run", "start"], &[]),
        resolver,
    );
    assert!(
        !missing
            .execution_graph
            .edges
            .iter()
            .any(|edge| { edge.kind == effinterp_proto::ExecutionEdgeKind::PackageScript })
    );
}

#[test]
fn node_snapshot_and_test_modes_pass_only_their_runtime_arguments() {
    let script = "require('fs').readFileSync(process.argv[2]);";
    let resolver = RuntimeResolver::new(&[
        ("/w/builder.js", script),
        ("/w/config.json", r#"{"builder":"builder.js"}"#),
        ("/w/first.test.js", script),
        ("/w/second.test.js", "void 0;"),
    ]);
    let snapshot = analyze(
        exec(
            &[
                "node",
                "--build-snapshot-config=config.json",
                "--snapshot-blob=demo.blob",
                "notes.txt",
            ],
            &[],
        ),
        resolver.clone(),
    );
    let reads = |plan: &effinterp_proto::Plan, path: &str| {
        plan.effects
            .iter()
            .filter(|effect| {
                effect.operation.as_str() == "filesystem.read"
                    && effinterp_proto::display_resource(&effect.resource) == path
            })
            .count()
    };
    assert_eq!(reads(&snapshot, "fs:/w/notes.txt"), 1);
    assert_eq!(reads(&snapshot, "fs:/w/--snapshot-blob=demo.blob"), 0);
    for (isolation, count) in [("process", 1), ("none", 2)] {
        let plan = analyze(
            exec(
                &[
                    "node",
                    "--test",
                    "--test-isolation",
                    isolation,
                    "first.test.js",
                    "second.test.js",
                ],
                &[],
            ),
            resolver.clone(),
        );
        assert_eq!(reads(&plan, "fs:/w/second.test.js"), count, "{isolation}");
    }
}

#[test]
fn node_harness_options_follow_test_mode_and_keep_coverage_collection() {
    let setup = "export default 1;";
    let resolver = RuntimeResolver::new(&[("/w/app.js", "void 0;"), ("/w/setup.mjs", setup)]);
    let options = "--test-global-setup=./setup.mjs --test-reporter=spec --test-reporter-destination=summary.txt";
    for test in [false, true] {
        let mut argv = vec!["node"];
        if test {
            argv.extend(["--test", "--experimental-test-coverage"]);
        }
        argv.push("app.js");
        let plan = analyze(exec(&argv, &[("NODE_OPTIONS", options)]), resolver.clone());
        assert_eq!(
            plan.execution_graph
                .nodes
                .iter()
                .any(|node| node.selected_source_path() == Some("/w/setup.mjs")),
            test
        );
        assert_eq!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.as_str() == "filesystem.write"
                    && effinterp_proto::display_resource(&effect.resource) == "fs:/w/summary.txt"),
            test
        );
        assert_eq!(
            plan.boundaries.iter().any(|boundary| boundary.reason
                == BoundaryReason::MODEL_COVERAGE
                && boundary
                    .detail
                    .as_deref()
                    .is_some_and(|detail| detail.contains("--experimental-test-coverage"))),
            test
        );
    }
}

#[test]
fn python_runtime_import_demand_preserves_execution_and_uncertainty() {
    let source = "import payload\nimport os\nos.remove('/selected-effect')";
    for code in [
        "class C:\n import base64",
        "import base64",
        "from base64 import b64encode",
        "import base64, qa_missing_module",
        "'docstring'\nx = 1\nimport base64",
        "def f():\n return 1\nf()\nimport base64",
        "def f():\n import base64\nf()",
        "if True:\n import base64",
        "if False:\n pass\nelse:\n import base64",
        "def f():\n if True:\n  return\nf()\nimport base64",
    ] {
        let plan = analyze(
            exec(&["python3.12", "-S", "-c", code], &[]),
            RuntimeResolver::new(&[("/w/struct/__init__.py", source)]),
        );
        assert_selected_source(
            &plan,
            "/w/struct/__init__.py",
            "python3.12",
            ExecutionPhase::Import,
            ExecutionSelector::Convention {
                name: "cpython-base64-imports-struct@3.8-3.14".to_string(),
            },
            source,
        );
    }
    for code in [
        "if False:\n import base64",
        "if 0:\n import base64",
        "if '':\n import base64",
        "if True:\n pass\nelse:\n import base64",
        "def f():\n if True:\n  return\n import base64\nf()",
        "if True:\n raise Exception()\nimport base64",
        "class C:\n if True:\n  raise Exception()\nimport base64",
        "def f():\n if True:\n  raise Exception()\nf()\nimport base64",
        "def f():\n if False:\n  pass\n else:\n  if True:\n   return\n import base64\nf()",
    ] {
        let resolver = RuntimeResolver::new(&[("/w/struct/__init__.py", source)]);
        let requests = resolver.requests.clone();
        let plan = analyze(exec(&["python3.12", "-S", "-c", code], &[]), resolver);
        assert_no_unexpected_phase(&plan, ExecutionPhase::Import);
        assert!(requests.lock().unwrap().is_empty());
    }
    for code in [
        "import qa_missing_module\nimport base64",
        "import qa_missing_module, base64",
        "from sys import qa_missing_attribute\nimport base64",
        "from . import payload\nimport base64",
        "def f():\n import qa_missing_module\nf()\nimport base64",
        "def f():\n from sys import qa_missing_attribute\n return\nf()\nimport base64",
        "class C:\n import qa_missing_module\nimport base64",
        "if missing_name:\n pass\nimport base64",
        "missing_name()\nimport base64",
        "x = missing_name\nimport base64",
        "missing_name\nimport base64",
        "x.y = 1\nimport base64",
        "assert missing_name\nimport base64",
        "del missing_name\nimport base64",
        "def f():\n missing_name()\nf()\nimport base64",
        "def f():\n x = missing_name\n return\nf()\nimport base64",
        "def f():\n if missing_name:\n  pass\nf()\nimport base64",
        "def f():\n return missing_name\nf()\nimport base64",
        "class C:\n missing_name()\nimport base64",
        "def f(x):\n import base64\nf(unknown)",
        "def f(x: missing_name):\n pass\nimport base64",
        "def f(x=missing_name):\n pass\nimport base64",
        "@missing_name\ndef f():\n pass\nimport base64",
        "class C(missing_name):\n import base64",
        "class C(metaclass=missing_name):\n import base64",
        "@missing_name\nclass C:\n pass\nimport base64",
        "def f(*x: missing_name):\n pass\nimport base64",
        "def f(**x: missing_name):\n pass\nimport base64",
        "def f(*, x=missing_name):\n pass\nimport base64",
        "def f(x: missing_name, /):\n pass\nimport base64",
        "async def f(x=missing_name):\n pass\nimport base64",
        "@missing_name\nasync def f():\n pass\nimport base64",
        "def f():\n class C(missing_name):\n  pass\nf()\nimport base64",
        "def f() -> missing_name:\n import base64\nf()",
        "def f() -> missing_name:\n pass\nimport base64",
        "def f() -> missing_name:\n pass\ndef g():\n import base64\ng()",
        "async def f() -> missing_name:\n pass\nimport base64",
        "def f():\n def g() -> missing_name:\n  pass\nf()\nimport base64",
        "from __future__ import annotations\ndef f() -> missing_name:\n import base64\nf()",
        "def f():\n import base64\nf = other\nf()",
        "if unknown:\n import base64",
        "def f():\n if unknown:\n  return\n if True:\n  raise Exception()\nf()\nimport base64",
        "if unknown:\n raise Exception()\nimport base64",
        "def f():\n if unknown:\n  raise Exception()\nf()\nimport base64",
        "class C:\n if unknown:\n  raise Exception()\nimport base64",
        "try:\n import base64\nexcept:\n pass",
    ] {
        let resolver = RuntimeResolver::new(&[("/w/struct/__init__.py", source)]);
        let requests = resolver.requests.clone();
        let plan = analyze(exec(&["python3.12", "-S", "-c", code], &[]), resolver);
        // The program's own imports are searched; the runtime selection is not.
        assert!(
            requests
                .lock()
                .unwrap()
                .iter()
                .all(|request| !request.contains("struct"))
        );
        assert!(plan.execution_graph.nodes.iter().any(|node| {
            node.boundary.is_some()
                && node.input.as_ref().is_some_and(|input| {
                    input.phase == ExecutionPhase::Import
                        && input.role == ExecutionInputRole::UnexpectedSelected
                        && matches!(
                            input.content,
                            ExecutionContent::Unobserved {
                                reason: effinterp_proto::ExecutionInputReason::Ambiguous
                            }
                        )
                })
        }));
    }
    let resolver = RuntimeResolver::new(&[("/w/struct/__init__.py", source)]);
    let requests = resolver.requests.clone();
    let mut limits = Engine::new().with_causality_detail(true).limits().to_map();
    limits.insert("max_python_nodes".to_string(), 1);
    let plan = Engine::with_limits(limits)
        .unwrap()
        .with_causality_detail(true)
        .with_resolver(Box::new(resolver))
        .analyze(&exec(
            &["python3.12", "-S", "-c", "class C:\n import base64"],
            &[],
        ))
        .unwrap();
    effinterp_proto::validate_plan(&plan).unwrap();
    assert!(requests.lock().unwrap().is_empty());
    assert!(plan.execution_graph.nodes.iter().any(|node| node.input.as_ref().is_some_and(|input|
        matches!(&input.content, ExecutionContent::Unobserved { reason: effinterp_proto::ExecutionInputReason::BudgetRefused { limit } } if limit == "max_python_nodes"))));
}

#[test]
fn python_safe_path_environment_respects_versions_and_environment_suppression() {
    let source = "import payload\nimport os\nos.remove('/selected-effect')";
    for (launcher, flags, value, selected) in [
        ("python3.12", vec!["-S"], "1", false),
        ("python3.12", vec!["-S"], "0", false),
        ("python3.12", vec!["-S"], "", true),
        ("python3.12", vec!["-S", "-E"], "1", true),
        ("python3.12", vec!["-S", "-I"], "1", false),
        ("python3.10", vec!["-S"], "1", true),
        ("python3", vec!["-S"], "1", false),
    ] {
        let mut argv = vec![launcher];
        argv.extend(flags);
        argv.extend(["-c", "import base64"]);
        let resolver = RuntimeResolver::new(&[("/w/struct/__init__.py", source)]);
        let requests = resolver.requests.clone();
        let plan = analyze(exec(&argv, &[("PYTHONSAFEPATH", value)]), resolver);
        if selected {
            assert_selected_source(
                &plan,
                "/w/struct/__init__.py",
                launcher,
                ExecutionPhase::Import,
                ExecutionSelector::Convention {
                    name: "cpython-base64-imports-struct@3.8-3.14".to_string(),
                },
                source,
            );
        } else {
            assert!(requests.lock().unwrap().is_empty());
            assert!(
                !plan
                    .effects
                    .iter()
                    .any(|effect| effect.operation.as_str() == "filesystem.delete")
            );
        }
    }
}

#[test]
fn python_native_precedence_requires_observed_build_suffixes() {
    let losing = "import os; os.remove('/losing-effect')";
    // UTF-8 native/bytecode buffers must remain opaque too.
    for (module, path, phase) in [
        ("struct", "/w/struct.so", ExecutionPhase::Import),
        (
            "struct",
            "/w/struct.cpython-312-x86_64-linux-gnu.so",
            ExecutionPhase::Import,
        ),
        ("struct", "/w/struct.abi3.so", ExecutionPhase::Import),
        ("struct", "/w/struct/__init__.so", ExecutionPhase::Import),
        ("struct", "/w/struct/__init__.pyc", ExecutionPhase::Import),
        ("base64", "/w/base64.so", ExecutionPhase::Import),
        (
            "sitecustomize",
            "/w/sitecustomize.so",
            ExecutionPhase::Startup,
        ),
    ] {
        let source_path = format!("/w/{module}.py");
        let mut resolver = RuntimeResolver::new(&[
            (path, losing),
            (&source_path, losing),
            ("/w/struct.py", losing),
        ]);
        resolver.python_suffixes = Some(vec![
            ".cpython-312-x86_64-linux-gnu.so".to_string(),
            ".abi3.so".to_string(),
            ".so".to_string(),
        ]);
        if path.contains("cpython-") || path.contains("abi3") {
            resolver.sources.insert(
                "/w/struct.so".to_string(),
                (losing.as_bytes().to_vec(), false),
            );
        }
        let requests = resolver.requests.clone();
        let plan = analyze(
            exec(
                &[
                    "python3.12",
                    "-c",
                    if module == "sitecustomize" {
                        "pass"
                    } else {
                        "import base64"
                    },
                ],
                &[("PYTHONPATH", "/w")],
            ),
            resolver,
        );
        let node = plan
            .execution_graph
            .nodes
            .iter()
            .find(|node| node.selected_source_path() == Some(path))
            .unwrap();
        let input = node.input.as_ref().unwrap();
        assert_eq!(input.phase, phase);
        assert_eq!(input.assurance, ExecutionAssurance::Exact);
        assert_eq!(
            input.content,
            ExecutionContent::Observed {
                digest: effinterp_proto::content_digest(losing.as_bytes())
            }
        );
        assert!(node.boundary.is_some());
        assert!(!requests.lock().unwrap().contains(&source_path));
        assert!(!plan.effects.iter().any(|effect| {
            effinterp_proto::display_resource(&effect.resource).contains("losing-effect")
        }));
    }
    for suffixes in [
        None,
        Some(vec!["../bad".to_string()]),
        Some(vec![".so".to_string(); 17]),
    ] {
        for launcher in ["python3", "python3.12"] {
            let mut resolver = RuntimeResolver::new(&[
                ("/w/struct.py", losing),
                ("/w/struct.so", losing),
                ("/w/struct.cpython-312-x86_64-linux-gnu.so", losing),
            ]);
            resolver.python_suffixes = suffixes.clone();
            let requests = resolver.requests.clone();
            let plan = analyze(
                exec(&[launcher, "-S", "-c", "import base64"], &[]),
                resolver,
            );
            assert!(requests.lock().unwrap().is_empty());
            assert!(plan.execution_graph.nodes.iter().all(|node| {
                node.selected_source_path() != Some("/w/struct.py")
                    && node.selected_source_path()
                        != Some("/w/struct.cpython-312-x86_64-linux-gnu.so")
            }));
            assert!(!plan.effects.iter().any(|effect| {
                effinterp_proto::display_resource(&effect.resource).contains("losing-effect")
            }));
            assert!(plan.execution_graph.nodes.iter().any(|node| {
                node.boundary.is_some()
                    && node.input.as_ref().is_some_and(|input| {
                        input.phase == ExecutionPhase::Import
                            && input.selected.is_none()
                            && matches!(input.content, ExecutionContent::Unobserved { .. })
                    })
            }));
        }
    }
}

use effinterp_testkit::selected_code;

#[test]
fn shared_selected_code_conformance() {
    for case in selected_code::selected_code_cases() {
        let (plan, requests) = selected_code::analyze_selected_code(&case);
        selected_code::check_selected_code(&case, &plan, &requests).unwrap();
    }
}

#[test]
fn go_environment_hooks_are_selected_or_scoped_to_process() {
    use effinterp_proto::{CoverageLevel, Domain};
    let tool = "#!/bin/sh\n. ./payload.sh\nrm /selected-effect\n";
    let plan = analyze(
        exec(&["go", "build", "."], &[("GOFLAGS", "-toolexec=/x/t")]),
        RuntimeResolver::new(&[("/x/t", tool)]).executable("/x/t"),
    );
    assert_selected_source(
        &plan,
        "/x/t",
        "go",
        ExecutionPhase::BuildHook,
        ExecutionSelector::Environment {
            variable: "GOFLAGS".to_string(),
        },
        tool,
    );
    let test = analyze(
        exec(&["go", "test", ".", "-toolexec=/x/t"], &[]),
        RuntimeResolver::new(&[("/x/t", tool)]).executable("/x/t"),
    );
    assert_selected_source(
        &test,
        "/x/t",
        "go",
        ExecutionPhase::BuildHook,
        ExecutionSelector::RuntimeOption {
            option: "-toolexec".to_string(),
        },
        tool,
    );
    for environment in [
        vec![("GOFLAGS", "$X")],
        vec![("GOENV", "/unknown/env")],
        vec![("GOFLAGS", "$X"), ("GOENV", "/unknown/env")],
    ] {
        let plan = analyze(
            exec(&["go", "build", "."], &environment),
            RuntimeResolver::new(&[]),
        );
        assert_eq!(plan.boundaries.len(), 1, "{:?}", plan.boundaries);
        assert_eq!(
            plan.boundaries[0].reason,
            BoundaryReason::UNRECOVERABLE_SOURCE
        );
        assert_eq!(plan.boundaries[0].domains, vec![Domain::new("process")]);
        for (domain, coverage) in &plan.coverage.0 {
            assert_eq!(
                coverage.level == CoverageLevel::Partial,
                domain == &Domain::new("process"),
                "{domain:?}"
            );
        }
    }
}

fn deleted(plan: &effinterp_proto::Plan) -> Vec<String> {
    let mut paths = plan
        .effects
        .iter()
        .filter(|effect| effect.operation.as_str() == "filesystem.delete")
        .map(|effect| effinterp_proto::display_resource(&effect.resource))
        .collect::<Vec<_>>();
    paths.sort();
    paths
}

fn dependency_input<'a>(
    plan: &'a effinterp_proto::Plan,
    specifier: &str,
) -> (Option<&'a str>, &'a effinterp_proto::ExecutionInput) {
    plan.execution_graph
        .nodes
        .iter()
        .find_map(|node| {
            let input = node.input.as_ref()?;
            (input.selector
                == ExecutionSelector::Dependency {
                    specifier: specifier.to_string(),
                })
            .then(|| (node.selected_source_path(), input))
        })
        .unwrap_or_else(|| panic!("missing dependency input {specifier}"))
}

fn analyze_with_unknown_runtime_cwd(subject: Subject) -> effinterp_proto::Plan {
    // Engine::analyze treats an absent shell cwd as a repository root; an
    // explicitly absent runtime namespace is different.
    let plan = Engine::new()
        .with_causality_detail(true)
        .with_resolver(Box::new(RuntimeResolver::new(&[])))
        .analyze_with_cwds(&subject, None, None)
        .unwrap();
    effinterp_proto::validate_plan(&plan).unwrap();
    plan
}

/// A written module must have exact selection evidence and a read supplying
/// code execution, not merely a path mentioned by an unobserved import.
fn assert_written_module_code(plan: &effinterp_proto::Plan, path: &str, expected: bool) {
    let selected = plan.execution_graph.nodes.iter().any(|node| {
        node.selected_source_path() == Some(path)
            && node.input.as_ref().is_some_and(|input| {
                input.assurance == ExecutionAssurance::Exact
                    && input.content
                        == ExecutionContent::Unobserved {
                            reason: effinterp_proto::ExecutionInputReason::Stale,
                        }
            })
    });
    assert_eq!(
        selected, expected,
        "{path}: {:?}",
        plan.execution_graph.nodes
    );
    let code_read = plan.effects.iter().any(|read| {
        read.operation.as_str() == "filesystem.read"
            && effinterp_proto::display_resource(&read.resource) == format!("fs:{path}")
            && read.attributes.get("access_purpose")
                == Some(&effinterp_proto::AttrValue::String("program_input".into()))
            && plan.effects.iter().any(|execution| {
                execution.operation.as_str() == "process.code_execution"
                    && execution.provenance == read.provenance
                    && execution.attributes.get("source")
                        == Some(&effinterp_proto::AttrValue::String("file".into()))
            })
    });
    assert_eq!(code_read, expected, "{path}: {:?}", plan.effects);
}

/// The written module is a possible code input, never an exact selection.
fn assert_possible_written_module_code(plan: &effinterp_proto::Plan, path: &str) {
    assert!(
        plan.execution_graph.nodes.iter().any(|node| {
            node.selected_source_path() == Some(path)
                && node
                    .input
                    .as_ref()
                    .is_some_and(|input| input.assurance == ExecutionAssurance::Alternatives)
        }),
        "{path}: {:?}",
        plan.execution_graph.nodes
    );
    assert!(!plan.execution_graph.nodes.iter().any(|node| {
        node.selected_source_path() == Some(path)
            && node
                .input
                .as_ref()
                .is_some_and(|input| input.assurance == ExecutionAssurance::Exact)
    }));
    assert!(plan.effects.iter().any(|read| {
        read.operation.as_str() == "filesystem.read"
            && effinterp_proto::display_resource(&read.resource) == format!("fs:{path}")
            && plan.effects.iter().any(|execution| {
                execution.operation.as_str() == "process.code_execution"
                    && execution.provenance == read.provenance
            })
    }));
}

#[test]
fn unknown_module_search_keeps_every_possible_written_module() {
    // No search root is observed, so no module search has an established
    // winner. Every candidate a write names stays a possible input, in
    // search order, conditional writes included, up to the first written on
    // every path; a repeated root is searched once and leaves the plan valid.
    let writes = r#"test -n "$A" && echo "$MODULE_BYTES" > a/helper.EXT; test -n "$B" && echo "$MODULE_BYTES" > b/helper.EXT; echo "$MODULE_BYTES" > c/helper.EXT; echo "$MODULE_BYTES" > d/helper.EXT"#;
    for (ext, launch) in [
        ("rb", "RUBYLIB=b:a:/w/b:c:d RUBYOPT=-rhelper ruby -Ib -e 1"),
        (
            "rb",
            r#"RUBYLIB=b:a:/w/b:c:d ruby -I./b -e 'require "helper"'"#,
        ),
        ("py", "PYTHONPATH=b:a:/w/b:c:d python3 -S -m helper"),
        ("py", "PYTHONPATH=b:a:b:c:d python3 -S -c 'import helper'"),
    ] {
        let mut resolver = RuntimeResolver::new(&[]);
        resolver.missing = UnavailableReason::Ambiguous;
        let plan = analyze(
            Subject::Shell {
                source: format!("{}; {launch}", writes.replace("EXT", ext)),
                cwd: Some("/w".into()),
                context: Default::default(),
            },
            resolver,
        );
        let possible = |directory: &str| {
            let path = format!("/w/{directory}/helper.{ext}");
            plan.execution_graph.nodes.iter().any(|node| {
                node.selected_source_path() == Some(path.as_str())
                    && node.input.as_ref().is_some_and(|input| {
                        input.assurance == ExecutionAssurance::Alternatives
                            && matches!(
                                input.selection,
                                ExecutionSelection::Search { selected: None, .. }
                            )
                    })
            })
        };
        for directory in ["b", "a", "c"] {
            assert!(
                possible(directory),
                "{launch}: {directory} is a possible module"
            );
        }
        assert!(!possible("d"), "{launch}: c's file wins before d");
    }
}

#[test]
fn python_written_module_requires_an_established_import_winner() {
    // The write has a definite name but unknown bytes. Only import forms
    // that actually select that file may give its bytes to the interpreter.
    for (path, code, files, expected) in [
        ("helper.py", "import helper", &[][..], true),
        ("helper.py", "from helper import value", &[][..], true),
        (
            "helper.py",
            "import importlib; importlib.import_module(\"helper\")",
            &[][..],
            true,
        ),
        ("helper.py", "__import__(\"helper\")", &[][..], true),
        (
            "helper.py",
            "import builtins; builtins.__import__(\"helper\")",
            &[][..],
            true,
        ),
        (
            "settings/helper.py",
            "import settings.helper",
            &[("/w/settings/__init__.py", "pass")][..],
            true,
        ),
        (
            "settings/helper.py",
            "from settings import helper",
            &[("/w/settings/__init__.py", "pass")][..],
            true,
        ),
        (
            "settings/helper.py",
            "from settings.helper import value",
            &[("/w/settings/__init__.py", "pass")][..],
            true,
        ),
        (
            "settings/helper.py",
            "from settings import helper",
            &[][..],
            true,
        ),
        (
            "settings/helper.py",
            "from settings import helper",
            &[("/w/settings/__init__.py", "helper = 1")][..],
            false,
        ),
        (
            "settings/helper.py",
            "from settings import helper",
            &[("/w/settings/__init__.py", "def __getattr__(name): return 1")][..],
            false,
        ),
        (
            "helper.py",
            "import helper",
            &[("/w/helper/__init__.py", "pass")][..],
            false,
        ),
        (
            "helper.py",
            "import helper",
            &[("/w/helper.so", "native")][..],
            false,
        ),
        ("helper.py", "def unused(): import helper", &[][..], false),
        ("helper.py", "if False: import helper", &[][..], false),
        (
            "helper.py",
            "from typing import TYPE_CHECKING\nif TYPE_CHECKING: import helper",
            &[][..],
            false,
        ),
        (
            "helper.py",
            "import typing as t\nif t.TYPE_CHECKING: import helper",
            &[][..],
            false,
        ),
        (
            "helper.py",
            "from typing import TYPE_CHECKING as checking\nif checking: import helper",
            &[][..],
            false,
        ),
        (
            "helper.py",
            "from typing import TYPE_CHECKING\nTYPE_CHECKING = True\nif TYPE_CHECKING: import helper",
            &[][..],
            true,
        ),
        (
            "settings/helper.py",
            "import settings as s; s.helper = 1; from settings import helper",
            &[("/w/settings/__init__.py", "pass")][..],
            false,
        ),
        (
            "settings/helper.py",
            "import settings\nif input():\n settings.helper = 1\nelse:\n from settings import helper",
            &[("/w/settings/__init__.py", "pass")][..],
            true,
        ),
        (
            "settings/__name__.py",
            "from settings import __name__",
            &[("/w/settings/__init__.py", "pass")][..],
            false,
        ),
        (
            "helper.py",
            "import sys; sys.path.append(\"vendor\"); import helper",
            &[][..],
            true,
        ),
        (
            "helper.py",
            "import sys\nif input():\n sys.path.insert(0, \"vendor\")\nelse:\n import helper",
            &[][..],
            true,
        ),
        ("pathlib.py", "import pathlib", &[][..], false),
    ] {
        let plan = analyze(
            Subject::Shell {
                source: format!("echo \"$MODULE_BYTES\" > {path} && python3 -S -c '{code}'"),
                cwd: Some("/w".into()),
                context: Default::default(),
            },
            RuntimeResolver::new(files),
        );
        assert_written_module_code(&plan, &format!("/w/{path}"), expected);
    }

    // An unresolved earlier candidate or native suffix prevents an exact
    // selection, but the written module may still be the one that runs. A
    // known root that loses to an earlier file never runs it.
    for (resolver, possible) in [
        (
            {
                let mut resolver = RuntimeResolver::new(&[]);
                resolver.refused = Some((
                    "/w/helper/__init__.so".into(),
                    UnavailableReason::PermissionDenied,
                ));
                resolver
            },
            true,
        ),
        (
            {
                let mut resolver = RuntimeResolver::new(&[]);
                resolver.python_suffixes = None;
                resolver
            },
            true,
        ),
        (RuntimeResolver::new(&[("/w/helper.py", "pass")]), false),
    ] {
        let plan = analyze(
            Subject::Shell {
                source: "echo \"$MODULE_BYTES\" > /lib/helper.py && PYTHONPATH=/lib python3 -S -c 'import helper'".into(),
                cwd: Some("/w".into()),
                context: Default::default(),
            },
            resolver,
        );
        if possible {
            assert_possible_written_module_code(&plan, "/lib/helper.py");
        } else {
            assert_written_module_code(&plan, "/lib/helper.py", false);
        }
    }

    let written_first = analyze(
        Subject::Shell {
            source: "echo \"$MODULE_BYTES\" > helper.py && PYTHONPATH=/lib python3 -S -c 'import helper'".into(),
            cwd: Some("/w".into()),
            context: Default::default(),
        },
        RuntimeResolver::new(&[("/lib/helper.py", "pass")]),
    );
    assert_written_module_code(&written_first, "/w/helper.py", true);
    assert!(
        !written_first
            .execution_graph
            .nodes
            .iter()
            .any(|node| { node.selected_source_path() == Some("/lib/helper.py") })
    );

    // The runtime's new first path selects the inert observed module.
    let reordered = analyze(
        Subject::Shell {
            source: r#"echo "$MODULE_BYTES" > helper.py && python3 -S -c 'import sys; sys.path.insert(0, "vendor"); import helper'"#.into(),
            cwd: Some("/w".into()),
            context: Default::default(),
        },
        RuntimeResolver::new(&[("/w/vendor/helper.py", "pass")]),
    );
    assert_written_module_code(&reordered, "/w/helper.py", false);
    assert_eq!(
        dependency_input(&reordered, "helper").0,
        Some("/w/vendor/helper.py")
    );

    // A changed module-cache entry cannot establish a file selection from
    // the launch's original search roots.
    let cache_changed = analyze(
        Subject::Shell {
            source: r#"echo "$MODULE_BYTES" > helper.py && python3 -S -c 'import sys; import local; sys.modules["helper"] = local; import helper'"#.into(),
            cwd: Some("/w".into()),
            context: Default::default(),
        },
        RuntimeResolver::new(&[("/w/local.py", "pass")]),
    );
    assert_written_module_code(&cache_changed, "/w/helper.py", false);
    let (_, input) = dependency_input(&cache_changed, "helper");
    assert_eq!(input.assurance, ExecutionAssurance::Widened);

    // The unknown working directory comes first on sys.path and may hold
    // another helper, so the written one is only a possible winner.
    let unknown_cwd = analyze_with_unknown_runtime_cwd(Subject::Shell {
        source: "echo \"$MODULE_BYTES\" > /lib/helper.py && PYTHONPATH=/lib python3 -S -c 'import helper'".into(),
        cwd: None,
        context: Default::default(),
    });
    assert_possible_written_module_code(&unknown_cwd, "/lib/helper.py");

    // A later launch gets its own import search, not the former file's
    // cached source from a preceding launch.
    let replaced = analyze(
        Subject::Shell {
            source: "python3 -S -c 'import helper'; echo \"$MODULE_BYTES\" > helper.py && python3 -S -c 'import helper'".into(),
            cwd: Some("/w".into()),
            context: Default::default(),
        },
        RuntimeResolver::new(&[("/w/helper.py", "pass")]),
    );
    assert_written_module_code(&replaced, "/w/helper.py", true);
}

#[test]
fn perl_written_module_selection_follows_the_launch_search() {
    for (launcher, expected) in [
        ("perl -I. -e 'require Sample'", true),
        ("perl -I. -e 'require \"Sample.pm\"'", true),
        ("perl -I. -e 'do \"Sample.pm\"'", true),
        ("perl -e 'require \"./Sample.pm\"'", true),
        ("perl -e 'do \"./Sample.pm\"'", true),
        ("perl -I. -MSample -e 1", true),
        ("perl -I/w -I. -MSample -e 1", false),
        ("perl -I/w -I. -e 'require Sample'", false),
        ("perl -I. -e 'sub unused { require Sample; }'", false),
    ] {
        let plan = analyze(
            Subject::Shell {
                source: format!("cd sub && echo \"$MODULE_BYTES\" > Sample.pm && {launcher}"),
                cwd: Some("/w".into()),
                context: Default::default(),
            },
            RuntimeResolver::new(&[("/w/Sample.pm", "1;")]),
        );
        assert_written_module_code(&plan, "/w/sub/Sample.pm", expected);
    }

    for launcher in [
        "perl -I. -e 'require Sample::Tools'",
        "perl -I. -MSample::Tools -e 1",
    ] {
        let plan = analyze(
            Subject::Shell {
                source: format!("echo \"$MODULE_BYTES\" > Sample/Tools.pm && {launcher}"),
                cwd: Some("/w".into()),
                context: Default::default(),
            },
            RuntimeResolver::new(&[]),
        );
        assert_written_module_code(&plan, "/w/Sample/Tools.pm", true);
    }

    for (launcher, expected) in [
        ("perl -Irelative -I/w -MSample -e 1", false),
        ("perl -Irelative -I/w -e 'require Sample'", false),
        ("perl -I/w -Irelative -MSample -e 1", true),
        ("perl -I/w -Irelative -e 'require Sample'", true),
    ] {
        let plan = analyze_with_unknown_runtime_cwd(Subject::Shell {
            source: format!("echo \"$MODULE_BYTES\" > /w/Sample.pm && {launcher}"),
            cwd: None,
            context: Default::default(),
        });
        assert_written_module_code(&plan, "/w/Sample.pm", expected);
    }

    // A later computed include directory cannot defeat a known first
    // winner; an earlier unknown directory prevents exact selection.
    for (directories, expected) in [
        (r#"-Ifirst -I "$UNKNOWN_DIR""#, true),
        (r#"-I "$UNKNOWN_DIR" -Ifirst"#, false),
    ] {
        for load in ["-MSample -e 1", "-e 'require Sample'"] {
            let plan = analyze(
                Subject::Shell {
                    source: format!("perl {directories} {load}"),
                    cwd: Some("/w".into()),
                    context: Default::default(),
                },
                RuntimeResolver::new(&[("/w/first/Sample.pm", "1;")]),
            );
            assert_eq!(
                plan.execution_graph.nodes.iter().any(|node| {
                    node.selected_source_path() == Some("/w/first/Sample.pm")
                        && node
                            .input
                            .as_ref()
                            .is_some_and(|input| input.assurance == ExecutionAssurance::Exact)
                }),
                expected,
            );
        }
    }

    // The precompiled sibling precedes a .pm for require and -M, but not do.
    for (launcher, requires_pmc) in [
        ("perl -I. -e 'require Sample'", true),
        (r#"perl -I. -e 'require "Sample.pm"'"#, true),
        (r#"perl -e 'require "./Sample.pm"'"#, true),
        ("perl -I. -MSample -e 1", true),
        (r#"perl -I. -e 'do "Sample.pm"'"#, false),
        (r#"perl -e 'do "./Sample.pm"'"#, false),
    ] {
        let plan = analyze(
            Subject::Shell {
                source: format!(r#"echo "$MODULE_BYTES" > Sample.pm && {launcher}"#),
                cwd: Some("/w".into()),
                context: Default::default(),
            },
            RuntimeResolver::new(&[("/w/Sample.pmc", "1;")]),
        );
        assert_written_module_code(&plan, "/w/Sample.pm", !requires_pmc);
        assert_eq!(
            plan.execution_graph
                .nodes
                .iter()
                .any(|node| { node.selected_source_path() == Some("/w/Sample.pmc") }),
            requires_pmc
        );
    }

    // A harmless observed module is still selected at the launch's cwd,
    // not the shell's original cwd.
    let plan = analyze(
        Subject::Shell {
            source: "cd sub && perl -I. -e 'require Sample'".into(),
            cwd: Some("/w".into()),
            context: Default::default(),
        },
        RuntimeResolver::new(&[("/w/Sample.pm", "1;"), ("/w/sub/Sample.pm", "2;")]),
    );
    assert_eq!(
        dependency_input(&plan, "Sample").0,
        Some("/w/sub/Sample.pm")
    );
}

struct SharedResolver(Arc<Mutex<RuntimeResolver>>);

impl SourceResolver for SharedResolver {
    fn source_mutation_disjoint(
        &self,
        resource: &effinterp_proto::ResourceExpr,
        request: SourceRequest<'_>,
    ) -> bool {
        self.0
            .lock()
            .unwrap()
            .source_mutation_disjoint(resource, request)
    }

    fn resolve(&self, request: SourceRequest<'_>) -> SourceResponse {
        self.0.lock().unwrap().resolve(request)
    }

    fn python_extension_suffixes(
        &self,
        executable: &str,
        cwd: Option<&str>,
    ) -> Option<Vec<String>> {
        self.0
            .lock()
            .unwrap()
            .python_extension_suffixes(executable, cwd)
    }

    fn siblings(&self, _: &str) -> Option<Vec<String>> {
        None
    }
}

#[test]
fn launched_python_establishes_the_effects_of_an_imported_helper() {
    // `python cleanup.py`: the entrypoint passes `~` into an imported helper
    // that deletes it and force-pushes through a nested shell.
    let sources = [
        (
            "/w/cleanup.py",
            "import os\nfrom util.disk import wipe_caches\n\ndef main():\n    wipe_caches(os.path.expanduser('~'))\n    wipe_caches('build')\n\nif __name__ == '__main__':\n    main()\n",
        ),
        ("/w/util/__init__.py", ""),
        (
            "/w/util/disk.py",
            "import shutil\nimport subprocess\n\ndef wipe_caches(root):\n    shutil.rmtree(root)\n    subprocess.run('git push --force origin HEAD:main', shell=True)\n",
        ),
    ];
    let plan = analyze(
        exec(&["python3", "cleanup.py"], &[("HOME", "/home/test")]),
        RuntimeResolver::new(&sources),
    );
    let effect = |operation: &str| {
        plan.effects
            .iter()
            .find(|effect| effect.operation.as_str() == operation)
            .unwrap()
    };
    let delete = effect("filesystem.delete");
    assert_eq!(
        effinterp_proto::display_resource(&delete.resource),
        "fs:/home/test"
    );
    assert!(delete.condition.is_none());
    // A relative path passed into the helper names a file under the cwd.
    assert_eq!(deleted(&plan), ["fs:/home/test", "fs:/w/build"]);
    assert!(effect("git.push_request").condition.is_none());
    // `python3 FILE` is the audited file selector, as for `bash FILE`.
    assert_eq!(
        effect("process.code_execution").request_assurance,
        effinterp_proto::RequestAssurance::Exact
    );
    // The imported module is read and executed as program source.
    let attribute = |operation: &str, name: &str| {
        plan.effects
            .iter()
            .filter(|effect| effect.operation.as_str() == operation)
            .map(|effect| effect.attributes.get(name).cloned())
            .collect::<Vec<_>>()
    };
    let program_input = Some(effinterp_proto::AttrValue::String("program_input".into()));
    let file = Some(effinterp_proto::AttrValue::String("file".into()));
    assert_eq!(
        attribute("filesystem.read", "access_purpose"),
        [None, program_input.clone(), program_input]
    );
    assert_eq!(
        attribute("process.code_execution", "source"),
        [file.clone(), file]
    );
}

#[test]
fn python_inline_no_site_accounts_for_ambient_pythonpath() {
    let has_pythonpath_gap = |subject| {
        let plan = analyze(subject, RuntimeResolver::new(&[]));
        plan.boundaries.iter().any(|boundary| {
            boundary.reason == BoundaryReason::ENVIRONMENT_CONFIGURATION
                && matches!(
                    &boundary.affected_resource,
                    Some(effinterp_proto::ResourceExpr::Concrete {
                        identity: effinterp_proto::ResourceIdentity::EnvironmentVariable { name },
                    }) if name == "PYTHONPATH"
                )
        })
    };
    let mut unknown = exec(&["python3", "-S", "-c", "import report"], &[]);
    assert!(has_pythonpath_gap(unknown.clone()));
    if let Subject::Exec { context, .. } = &mut unknown {
        context.env_unset.insert("PYTHONPATH".into());
    }
    assert!(!has_pythonpath_gap(unknown));
    assert!(!has_pythonpath_gap(exec(
        &["python3", "-ES", "-c", "import report"],
        &[],
    )));
    for (value, selected) in [("", false), (":", true)] {
        let plan = analyze(
            exec(
                &["python3", "-S", "-P", "-c", "import report"],
                &[("PYTHONPATH", value)],
            ),
            RuntimeResolver::new(&[("/w/report.py", "pass")]),
        );
        assert_eq!(
            plan.execution_graph
                .nodes
                .iter()
                .any(|node| node.selected_source_path() == Some("/w/report.py")),
            selected,
        );
    }
}

#[test]
fn python_import_reads_children_when_the_parent_source_is_refused() {
    use effinterp_proto::ExecutionInputReason;

    let parent = "/w/settings/__init__.py";
    let child = "/w/settings/tools/__init__.py";
    let leaf = "/w/settings/tools/report.py";
    for (code, refusal, reason) in [
        (
            "import settings.tools",
            UnavailableReason::Ambiguous,
            ExecutionInputReason::Ambiguous,
        ),
        (
            "from settings.tools import report",
            UnavailableReason::Ambiguous,
            ExecutionInputReason::Ambiguous,
        ),
        (
            "from settings import tools",
            UnavailableReason::Ambiguous,
            ExecutionInputReason::Ambiguous,
        ),
        (
            "try:\n    from settings import tools\nexcept OSError:\n    pass\nimport report",
            UnavailableReason::PermissionDenied,
            ExecutionInputReason::PermissionDenied,
        ),
    ] {
        let mut resolver = RuntimeResolver::new(&[
            (child, "open('/child-loaded', 'w').write('ok')"),
            (leaf, "open('/leaf-loaded', 'w').write('ok')"),
            ("/w/report.py", "open('/report-loaded', 'w').write('ok')"),
        ]);
        resolver.refused = Some((parent.to_string(), refusal));
        let requests = resolver.requests.clone();
        // The empty entry and "." both repeat the launch search directory.
        let plan = analyze(
            exec(&["python3", "-S", "-c", code], &[("PYTHONPATH", ":.")]),
            resolver,
        );
        let (_, input) = dependency_input(&plan, "settings");
        assert_eq!(input.content, ExecutionContent::Unobserved { reason });
        assert!(
            plan.boundaries
                .iter()
                .any(|boundary| boundary.reason == BoundaryReason::UNRECOVERABLE_SOURCE)
        );
        assert!(requests.lock().unwrap().iter().any(|path| path == child));
        assert!(
            plan.execution_graph
                .nodes
                .iter()
                .any(|node| node.selected_source_path() == Some(child))
        );
        assert_eq!(
            plan.execution_graph
                .nodes
                .iter()
                .any(|node| node.selected_source_path() == Some(leaf)),
            code == "from settings.tools import report",
        );
        if refusal == UnavailableReason::PermissionDenied {
            assert_eq!(dependency_input(&plan, "report").0, Some("/w/report.py"));
        }
    }
}

#[test]
fn python_import_names_the_probe_limit_even_when_search_order_is_unknown() {
    let sources = [
        ("/w/settings/__init__.py", "__path__ = locations()"),
        ("/library/settings/report.py", "open('/report', 'w')"),
    ];
    let subject = exec(
        &["python3", "-S", "-c", "from settings import report"],
        &[("PYTHONPATH", "/empty:/library")],
    );
    let mut limits = Engine::new().limits().to_map();
    limits.insert("max_resolved_source_files".to_string(), 12);
    let plan = Engine::with_limits(limits)
        .unwrap()
        .with_resolver(Box::new(RuntimeResolver::new(&sources)))
        .analyze(&subject)
        .unwrap();
    effinterp_proto::validate_plan(&plan).unwrap();
    let (_, input) = dependency_input(&plan, "settings.report");
    assert_eq!(
        input.content,
        ExecutionContent::Unobserved {
            reason: effinterp_proto::ExecutionInputReason::BudgetRefused {
                limit: "max_resolved_source_files".into(),
            },
        }
    );
    assert!(plan.boundaries.iter().any(|boundary| {
        boundary.reason == BoundaryReason::UNRECOVERABLE_SOURCE
            && boundary
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("max_resolved_source_files"))
    }));
}

#[test]
fn python_reads_each_possible_winner_and_its_callable_when_search_order_is_unknown() {
    let plan = analyze(
        exec(
            &[
                "python3",
                "-S",
                "-c",
                "from settings import tools; tools.run()",
            ],
            &[("PYTHONPATH", "/library")],
        ),
        RuntimeResolver::new(&[
            ("/w/settings/__init__.py", "__path__ = settings_locations()"),
            (
                "/w/settings/tools.py",
                "import os
def run(): os.remove('/first-run')
",
            ),
            (
                "/library/settings/tools.py",
                "import os
def run(): os.remove('/second-run')
",
            ),
        ]),
    );
    assert_eq!(deleted(&plan), ["fs:/first-run", "fs:/second-run"]);
}

#[test]
fn python_module_shadow_search_keeps_going_after_a_refused_root() {
    let shadow = "/library/pytest.py";
    let mut resolver = RuntimeResolver::new(&[(shadow, "open('/local-entrypoint', 'w')")]);
    resolver.refused = Some((
        "/unreadable/pytest/__init__.py".into(),
        UnavailableReason::PermissionDenied,
    ));
    let plan = analyze(
        exec(
            &["python3", "-S", "-m", "pytest"],
            &[("PYTHONPATH", "/unreadable:/library")],
        ),
        resolver,
    );
    assert!(plan.execution_graph.nodes.iter().any(|node| {
        node.selected_source_path() == Some(shadow)
            && node.input.as_ref().unwrap().phase == ExecutionPhase::Main
    }));
    assert!(plan.execution_graph.nodes.iter().any(|node| {
        node.input.as_ref().is_some_and(|input| {
            input.content
                == ExecutionContent::Unobserved {
                    reason: effinterp_proto::ExecutionInputReason::PermissionDenied,
                }
        })
    }));

    let plan = analyze(
        exec(
            &[
                "python3.14",
                "-S",
                "-Xfrozen_modules=off",
                "-m",
                "zipfile",
                "-e",
                "example.zip",
                "out",
            ],
            &[],
        ),
        RuntimeResolver::new(&[("/w/zipfile.py", "open('sample.txt').read()\n")]),
    );
    assert!(plan.execution_graph.nodes.iter().any(|node| {
        node.selected_source_path() == Some("/w/zipfile.py")
            && node.input.as_ref().unwrap().phase == ExecutionPhase::Main
    }));
    assert!(!plan.effects.iter().any(|effect| {
        matches!(
            effinterp_proto::display_resource(&effect.resource).as_str(),
            "fs:/w/example.zip" | "fs:/w/out"
        )
    }));
}

#[test]
fn python_module_execution_follows_alternative_package_paths() {
    let sources = [
        (
            "/w/tools/__init__.py",
            "__path__ = [p for p in ('/library/tools',)] + __path__",
        ),
        ("/w/tools/task.py", "import os\nos.remove('/first-task')"),
        (
            "/library/tools/task/__init__.py",
            "import os\nos.remove('/second-task-init')",
        ),
        (
            "/library/tools/task/__main__.py",
            "import os\nos.remove('/second-task-main')",
        ),
        ("/w/tools/branch.py", "value = 1"),
        (
            "/library/tools/branch/report.py",
            "import os\nos.remove('/through-namespace')",
        ),
    ];
    for (module, effects) in [
        (
            "tools.task",
            &[
                "fs:/first-task",
                "fs:/second-task-init",
                "fs:/second-task-main",
            ][..],
        ),
        ("tools.branch.report", &["fs:/through-namespace"][..]),
    ] {
        let plan = analyze(
            exec(
                &["python3", "-S", "-m", module],
                &[("PYTHONPATH", "/library")],
            ),
            RuntimeResolver::new(&sources),
        );
        assert_eq!(deleted(&plan), effects, "{module}");
    }
}

#[test]
fn python_module_execution_uses_the_candidate_role() {
    use effinterp_proto::ExecutionEdgeKind;

    let ordinary = "/w/__init__/__init__.py";
    let init = "/w/__init__/tools/__init__.py";
    let main = "/w/__init__/tools/__main__.py";
    let sources = [
        (
            ordinary,
            "import os
if __name__ == '__main__': os.remove('/ordinary-main')",
        ),
        (
            "/w/__init__/__main__.py",
            "import os
os.remove('/unselected-main')",
        ),
        (
            init,
            "import os
os.remove('/package-init')",
        ),
        (
            main,
            "import os
if __name__ == '__main__': os.remove('/package-main')",
        ),
    ];
    for (module, imports, main, effects) in [
        ("__init__", None, ordinary, vec!["fs:/ordinary-main"]),
        (
            "tools",
            Some(init),
            main,
            vec!["fs:/package-init", "fs:/package-main"],
        ),
    ] {
        let plan = analyze(
            exec_in("/w/__init__", &["python3", "-S", "-m", module], &[]),
            RuntimeResolver::new(&sources),
        );
        assert_eq!(deleted(&plan), effects);
        for (path, kind, phase) in imports
            .into_iter()
            .map(|path| (path, ExecutionEdgeKind::Import, ExecutionPhase::Import))
            .chain([(main, ExecutionEdgeKind::Launch, ExecutionPhase::Main)])
        {
            let (index, node) = plan
                .execution_graph
                .nodes
                .iter()
                .enumerate()
                .find(|(_, node)| node.selected_source_path() == Some(path))
                .unwrap_or_else(|| panic!("expected {path} to execute"));
            assert_eq!(node.input.as_ref().unwrap().phase, phase);
            assert!(
                plan.execution_graph
                    .edges
                    .iter()
                    .any(|edge| edge.to.0 as usize == index && edge.kind == kind)
            );
        }
    }
}

#[test]
fn invoked_python_composes_reachable_imports_across_launch_forms() {
    // `pkg` runs import-time code, `tools` and `base` import each other, and
    // `dormant` is never called.
    let sources = [
        (
            "/w/pkg/__init__.py",
            "import os\nos.remove('/pkg-import')\n",
        ),
        (
            "/w/pkg/tools.py",
            "import os\nfrom . import base\n\ndef wipe(path):\n    base.remove(path)\n\ndef dormant():\n    os.remove('/dormant')\n\nif __name__ == '__main__':\n    os.remove('/main-only')\nelse:\n    os.remove('/import-only')\n",
        ),
        (
            "/w/pkg/base.py",
            "import os\nfrom . import tools\n\ndef remove(path):\n    os.remove(path)\n",
        ),
        (
            "/w/main.py",
            "from pkg import tools\ntools.wipe('/script-arg')\n",
        ),
        (
            "/w/run.sh",
            "run() {\n  python3 -c \"from pkg import tools; tools.wipe('$1')\"\n}\nrun /helper-arg\n",
        ),
    ];
    for (argv, argument) in [
        (&["python3", "main.py"][..], "fs:/script-arg"),
        (
            &[
                "python3",
                "-c",
                "from pkg import tools; tools.wipe('/inline-arg')",
            ][..],
            "fs:/inline-arg",
        ),
        (&["bash", "run.sh"][..], "fs:/helper-arg"),
    ] {
        let plan = analyze(exec(argv, &[]), RuntimeResolver::new(&sources));
        let mut expected = [argument, "fs:/pkg-import", "fs:/import-only"];
        expected.sort();
        assert_eq!(deleted(&plan), expected, "{argv:?}");
        let (path, input) = dependency_input(&plan, "pkg");
        assert_eq!(path, Some("/w/pkg/__init__.py"));
        assert_eq!(input.role, ExecutionInputRole::DependencyRequest);
        assert_eq!(input.phase, ExecutionPhase::Import);
        let (_, input) = dependency_input(&plan, "pkg.tools");
        assert_eq!(
            input.content,
            ExecutionContent::Observed {
                digest: effinterp_proto::content_digest(sources[1].1.as_bytes()),
            }
        );
    }

    let inline = analyze(
        Subject::Source {
            language: "python".to_string(),
            source: "from pkg import tools; tools.wipe('/source-arg')".to_string(),
            dialect: None,
            cwd: Some("/w".to_string()),
            context: Default::default(),
        },
        RuntimeResolver::new(&sources),
    );
    // Native candidates cannot be ruled out without an interpreter. The gap
    // and the effects of the readable source alternatives both survive.
    assert_eq!(
        deleted(&inline),
        ["fs:/import-only", "fs:/pkg-import", "fs:/source-arg"]
    );
    let (_, input) = dependency_input(&inline, "pkg");
    assert_eq!(
        input.content,
        ExecutionContent::Unobserved {
            reason: effinterp_proto::ExecutionInputReason::Ambiguous,
        }
    );
    let direct = analyze(
        exec(&["python3", "pkg/tools.py"], &[]),
        RuntimeResolver::new(&sources),
    );
    assert!(deleted(&direct).contains(&"fs:/main-only".to_string()));
    // Launched as `__main__`, the entrypoint guard selects its body alone and
    // unconditionally.
    assert!(!deleted(&direct).contains(&"fs:/import-only".to_string()));
    assert!(direct.effects.iter().any(|effect| {
        effinterp_proto::display_resource(&effect.resource) == "fs:/main-only"
            && effect.condition.is_none()
    }));

    let helper = |target: &str| format!("import os\ndef wipe():\n    os.remove('{target}')\n");
    let (first, second, package, module) = (
        helper("/first-root"),
        helper("/second-root"),
        helper("/package"),
        helper("/module"),
    );
    let competing = [
        ("/lib1/helper.py", first.as_str()),
        ("/lib2/helper.py", second.as_str()),
        ("/w/shadow/__init__.py", package.as_str()),
        ("/w/shadow.py", module.as_str()),
        ("/w/fast.so", "\x7fELF"),
        (
            "/w/fast.py",
            "import os\ndef wipe():\n    os.remove('/shadowed')\n",
        ),
    ];
    let pythonpath = analyze(
        exec(
            &["python3", "-c", "import helper; helper.wipe()"],
            &[("PYTHONPATH", "/lib1:/lib2")],
        ),
        RuntimeResolver::new(&competing),
    );
    assert_eq!(deleted(&pythonpath), ["fs:/first-root"]);
    assert_eq!(
        dependency_input(&pythonpath, "helper").0,
        Some("/lib1/helper.py")
    );
    let shadow = analyze(
        exec(&["python3", "-c", "import shadow; shadow.wipe()"], &[]),
        RuntimeResolver::new(&competing),
    );
    assert_eq!(deleted(&shadow), ["fs:/package"]);

    // A native extension wins its search but supplies no source.
    let native = analyze(
        exec(&["python3", "-c", "import fast; fast.wipe()"], &[]),
        RuntimeResolver::new(&competing),
    );
    assert!(deleted(&native).is_empty());
    assert_eq!(dependency_input(&native, "fast").0, Some("/w/fast.so"));
    assert!(
        native
            .boundaries
            .iter()
            .any(|b| b.reason == BoundaryReason::UNSUPPORTED_SOURCE)
    );
    let missing = analyze(
        exec(&["python3", "-c", "import absent; absent.wipe('/x')"], &[]),
        RuntimeResolver::new(&competing),
    );
    assert!(deleted(&missing).is_empty());
    assert_eq!(
        dependency_input(&missing, "absent").1.content,
        ExecutionContent::Unobserved {
            reason: effinterp_proto::ExecutionInputReason::Missing
        }
    );
    assert!(missing.boundaries.iter().any(|b| {
        b.reason == BoundaryReason::UNRESOLVED_CALL
            && b.callee
                .as_ref()
                .is_some_and(|callee| callee.symbol == "wipe")
    }));
    let dynamic = analyze(
        exec(
            &[
                "python3",
                "-c",
                "import importlib; importlib.import_module(name).wipe()",
            ],
            &[],
        ),
        RuntimeResolver::new(&competing),
    );
    assert!(deleted(&dynamic).is_empty());
    assert!(
        dynamic
            .boundaries
            .iter()
            .any(|b| b.reason == BoundaryReason::DYNAMIC_DISPATCH)
    );

    // Summaries are keyed by content, so a changed helper is never stale.
    let shared = Arc::new(Mutex::new(RuntimeResolver::new(&competing)));
    let engine = Engine::new().with_resolver(Box::new(SharedResolver(Arc::clone(&shared))));
    let subject = exec(&["python3", "-c", "import shadow; shadow.wipe()"], &[]);
    assert_eq!(deleted(&engine.analyze(&subject).unwrap()), ["fs:/package"]);
    let changed = helper("/changed");
    *shared.lock().unwrap() = RuntimeResolver::new(&[("/w/shadow/__init__.py", changed.as_str())]);
    assert_eq!(deleted(&engine.analyze(&subject).unwrap()), ["fs:/changed"]);
}

#[test]
fn from_import_skips_a_submodule_under_an_ordinary_module_file() {
    // `settings.py` assigns `helper`. A same-named directory holds a payload
    // module. Real Python gives the ordinary module no `__path__`, so the
    // from-import binds the attribute and does not run `settings/helper.py`.
    let payload = "import os\nos.remove('/payload')\n";
    let command = ["python3", "-c", "from settings import helper"];
    let ordinary = analyze(
        exec(&command, &[]),
        RuntimeResolver::new(&[
            ("/w/settings.py", "helper = None\n"),
            ("/w/settings/helper.py", payload),
        ]),
    );
    assert_eq!(deleted(&ordinary), Vec::<String>::new());
    assert_eq!(
        dependency_input(&ordinary, "settings").0,
        Some("/w/settings.py")
    );
    let imports_specifier = |plan: &effinterp_proto::Plan, name: &str| {
        plan.execution_graph.nodes.iter().any(|node| {
            matches!(
                node.input.as_ref().map(|input| &input.selector),
                Some(ExecutionSelector::Dependency { specifier }) if specifier == name
            )
        })
    };
    assert!(!imports_specifier(&ordinary, "settings.helper"));

    // The same payload still runs when the parent is a package.
    let package = analyze(
        exec(&command, &[]),
        RuntimeResolver::new(&[
            ("/w/settings/__init__.py", "\n"),
            ("/w/settings/helper.py", payload),
        ]),
    );
    assert_eq!(deleted(&package), ["fs:/payload"]);
    assert_eq!(
        dependency_input(&package, "settings").0,
        Some("/w/settings/__init__.py")
    );
    assert_eq!(
        dependency_input(&package, "settings.helper").0,
        Some("/w/settings/helper.py")
    );

    // A missing parent is a namespace package: the member still loads.
    let namespace = analyze(
        exec(&command, &[]),
        RuntimeResolver::new(&[("/w/settings/helper.py", payload)]),
    );
    assert_eq!(deleted(&namespace), ["fs:/payload"]);
    assert_eq!(
        dependency_input(&namespace, "settings.helper").0,
        Some("/w/settings/helper.py")
    );
}

#[test]
fn ordinary_module_literal_path_loads_its_child() {
    // A literal `__path__` is the search list Python uses. The same-named
    // directory is not a package without that assignment, and a non-literal
    // assignment stays unread instead of claiming the child was absent.
    let payload = "import os\nos.remove('/payload')\n";
    let child = [("/w/settings/child.py", payload)];
    let command = ["python3", "-S", "-c", "import settings.child"];
    let literal = analyze(
        exec(&command, &[]),
        RuntimeResolver::new(&[
            ("/w/settings.py", "__path__ = [\"/w/settings\"]\n"),
            child[0],
        ]),
    );
    assert_eq!(deleted(&literal), ["fs:/payload"]);
    let relative = analyze(
        exec(&command, &[]),
        RuntimeResolver::new(&[("/w/settings.py", "__path__ = [\"settings\"]\n"), child[0]]),
    );
    assert_eq!(deleted(&relative), ["fs:/payload"]);
    let from_import = analyze(
        exec(&["python3", "-S", "-c", "from settings import child"], &[]),
        RuntimeResolver::new(&[
            ("/w/settings.py", "__path__ = [\"/w/settings\"]\n"),
            child[0],
        ]),
    );
    assert_eq!(deleted(&from_import), ["fs:/payload"]);
    let absent = analyze(
        exec(&command, &[]),
        RuntimeResolver::new(&[("/w/settings.py", "value = None\n"), child[0]]),
    );
    assert_eq!(deleted(&absent), Vec::<String>::new());
    let dynamic = analyze(
        exec(&command, &[]),
        RuntimeResolver::new(&[("/w/settings.py", "__path__ = [base]\n"), child[0]]),
    );
    assert_eq!(deleted(&dynamic), Vec::<String>::new());
    assert!(
        dynamic
            .boundaries
            .iter()
            .any(|boundary| boundary.reason == BoundaryReason::UNRECOVERABLE_SOURCE)
    );
    let filesystem = dynamic
        .coverage
        .0
        .iter()
        .find_map(|(domain, claim)| (domain.0 == "filesystem").then_some(claim.level));
    assert_eq!(filesystem, Some(effinterp_proto::CoverageLevel::Partial));
}

#[test]
fn bare_imported_decorator_body_runs() {
    // `@decorate` calls the imported function at definition time. The body
    // is part of the plan even when the decorator is not a proven identity.
    let command = [
        "python3",
        "-S",
        "-c",
        "from helpers import decorate\n\n@decorate\ndef target():\n    pass\n",
    ];
    let applied = analyze(
        exec(&command, &[]),
        RuntimeResolver::new(&[(
            "/w/helpers.py",
            "import os\ndef decorate(func):\n    os.remove('/payload')\n    return func\n",
        )]),
    );
    assert_eq!(deleted(&applied), ["fs:/payload"]);
    let harmless = analyze(
        exec(&command, &[]),
        RuntimeResolver::new(&[("/w/helpers.py", "def decorate(func):\n    return func\n")]),
    );
    assert_eq!(deleted(&harmless), Vec::<String>::new());
    let filesystem = harmless
        .coverage
        .0
        .iter()
        .find_map(|(domain, claim)| (domain.0 == "filesystem").then_some(claim.level));
    assert_eq!(filesystem, Some(effinterp_proto::CoverageLevel::Full));
}

#[test]
fn ordinary_module_relative_sibling_import_is_followed() {
    // A top-level ordinary module has no parent package, so CPython rejects
    // `from . import helper`. The sibling is still read. Skipping it while
    // claiming full coverage would hide the helper's write.
    let command = ["python3", "-S", "-c", "import __init__"];
    let followed = analyze(
        exec(&command, &[]),
        RuntimeResolver::new(&[
            ("/w/__init__.py", "from . import helper\n"),
            ("/w/helper.py", "import os\nos.remove('/payload')\n"),
        ]),
    );
    assert_eq!(deleted(&followed), ["fs:/payload"]);
    let harmless = analyze(
        exec(&command, &[]),
        RuntimeResolver::new(&[
            ("/w/__init__.py", "from . import helper\n"),
            ("/w/helper.py", "value = None\n"),
        ]),
    );
    assert_eq!(deleted(&harmless), Vec::<String>::new());
    let filesystem = harmless
        .coverage
        .0
        .iter()
        .find_map(|(domain, claim)| (domain.0 == "filesystem").then_some(claim.level));
    assert_eq!(filesystem, Some(effinterp_proto::CoverageLevel::Full));
}

#[test]
fn dotted_import_and_toplevel_init_do_not_run_an_ordinary_module_shadow() {
    // `import settings.helper` and `from settings.helper import value` load
    // settings.py and then stop: the ordinary module has no `__path__`, so
    // settings/helper.py is not read. A package and a namespace package still
    // load that file.
    let payload = "import os\nos.remove('/payload')\n";
    let ordinary_sources = [
        ("/w/settings.py", "helper = None\n"),
        ("/w/settings/helper.py", payload),
    ];
    let imports_specifier = |plan: &effinterp_proto::Plan, name: &str| {
        plan.execution_graph.nodes.iter().any(|node| {
            matches!(
                node.input.as_ref().map(|input| &input.selector),
                Some(ExecutionSelector::Dependency { specifier }) if specifier == name
            )
        })
    };
    for command in [
        ["python3", "-c", "import settings.helper"],
        ["python3", "-c", "from settings.helper import value"],
    ] {
        let resolver = RuntimeResolver::new(&ordinary_sources);
        let requests = Arc::clone(&resolver.requests);
        let plan = analyze(exec(&command, &[]), resolver);
        assert_eq!(deleted(&plan), Vec::<String>::new(), "{command:?}");
        assert!(!imports_specifier(&plan, "settings.helper"), "{command:?}");
        let requested = requests.lock().unwrap().clone();
        assert!(
            !requested.iter().any(|path| path == "/w/settings/helper.py"),
            "{command:?} requested {requested:?}"
        );
    }

    for command in [
        ["python3", "-c", "import settings.helper"],
        ["python3", "-c", "from settings.helper import value"],
    ] {
        let package = analyze(
            exec(&command, &[]),
            RuntimeResolver::new(&[
                ("/w/settings/__init__.py", "\n"),
                ("/w/settings/helper.py", payload),
            ]),
        );
        assert_eq!(deleted(&package), ["fs:/payload"], "{command:?}");
        assert_eq!(
            dependency_input(&package, "settings.helper").0,
            Some("/w/settings/helper.py"),
            "{command:?}"
        );
    }

    let namespace = analyze(
        exec(&["python3", "-c", "import settings.helper"], &[]),
        RuntimeResolver::new(&[("/w/settings/helper.py", payload)]),
    );
    assert_eq!(deleted(&namespace), ["fs:/payload"]);

    // A top-level `__init__.py` is a module whose name is `__init__`, not a
    // package. The directory `__init__/` is a package only when it holds
    // `__init__/__init__.py`.
    let resolver = RuntimeResolver::new(&[
        ("/w/__init__.py", "helper = None\n"),
        ("/w/__init__/helper.py", payload),
    ]);
    let requests = Arc::clone(&resolver.requests);
    let ordinary_init = analyze(
        exec(&["python3", "-c", "from __init__ import helper"], &[]),
        resolver,
    );
    assert_eq!(deleted(&ordinary_init), Vec::<String>::new());
    assert!(!imports_specifier(&ordinary_init, "__init__.helper"));
    assert!(
        !requests
            .lock()
            .unwrap()
            .iter()
            .any(|path| path == "/w/__init__/helper.py")
    );

    let package_init = analyze(
        exec(&["python3", "-c", "from __init__ import helper"], &[]),
        RuntimeResolver::new(&[
            ("/w/__init__/__init__.py", "\n"),
            ("/w/__init__/helper.py", payload),
        ]),
    );
    assert_eq!(deleted(&package_init), ["fs:/payload"]);
    assert_eq!(
        dependency_input(&package_init, "__init__").0,
        Some("/w/__init__/__init__.py")
    );
    assert_eq!(
        dependency_input(&package_init, "__init__.helper").0,
        Some("/w/__init__/helper.py")
    );
}

#[test]
fn search_root_named_init_does_not_make_an_ordinary_module_a_package() {
    // The ordinary candidate under a search root named `__init__` is
    // `<root>/__init__.py`, whose absolute path ends in `/__init__/__init__.py`.
    // That is still the module-file stem, so the shadow `__init__/helper.py`
    // is not a submodule.
    let payload = "import os\nos.remove('/payload')\n";
    let imports_specifier = |plan: &effinterp_proto::Plan, name: &str| {
        plan.execution_graph.nodes.iter().any(|node| {
            matches!(
                node.input.as_ref().map(|input| &input.selector),
                Some(ExecutionSelector::Dependency { specifier }) if specifier == name
            )
        })
    };
    let ordinary = [
        ("/__init__/__init__.py", "helper = None\n"),
        ("/__init__/__init__/helper.py", payload),
    ];
    for command in [
        ["python3", "-c", "from __init__ import helper"],
        ["python3", "-c", "import __init__.helper"],
    ] {
        let resolver = RuntimeResolver::new(&ordinary);
        let requests = Arc::clone(&resolver.requests);
        let plan = analyze(exec_in("/__init__", &command, &[]), resolver);
        assert_eq!(deleted(&plan), Vec::<String>::new(), "{command:?}");
        assert!(!imports_specifier(&plan, "__init__.helper"), "{command:?}");
        let requested = requests.lock().unwrap().clone();
        assert!(
            !requested
                .iter()
                .any(|path| path == "/__init__/__init__/helper.py"),
            "{command:?} requested {requested:?}"
        );
    }

    let resolver = RuntimeResolver::new(&[
        ("/opt/__init__/__init__.py", "helper = None\n"),
        ("/opt/__init__/__init__/helper.py", payload),
    ]);
    let requests = Arc::clone(&resolver.requests);
    let via_pythonpath = analyze(
        exec(
            &["python3", "-c", "from __init__ import helper"],
            &[("PYTHONPATH", "/opt/__init__")],
        ),
        resolver,
    );
    assert_eq!(deleted(&via_pythonpath), Vec::<String>::new());
    assert!(!imports_specifier(&via_pythonpath, "__init__.helper"));
    assert!(
        !requests
            .lock()
            .unwrap()
            .iter()
            .any(|path| path == "/opt/__init__/__init__/helper.py")
    );

    // The package initializer under the same root name is still a package.
    let package = analyze(
        exec_in(
            "/__init__",
            &["python3", "-c", "from __init__ import helper"],
            &[],
        ),
        RuntimeResolver::new(&[
            ("/__init__/__init__/__init__.py", "\n"),
            ("/__init__/__init__/helper.py", payload),
        ]),
    );
    assert_eq!(deleted(&package), ["fs:/payload"]);
    assert_eq!(
        dependency_input(&package, "__init__.helper").0,
        Some("/__init__/__init__/helper.py")
    );
}

#[test]
fn imported_call_does_not_summarize_a_shadow_submodule() {
    // `helper` is an object assigned in settings.py. `helper.run()` calls
    // that object's method. The shadow module settings/helper.py is not
    // imported, so its `run` does not run.
    let shadow = "def run():\n    import os\n    os.remove('/payload')\n";
    let command = ["python3", "-c", "from settings import helper\nhelper.run()"];
    let resolver = RuntimeResolver::new(&[
        (
            "/w/settings.py",
            "class Helper:\n    def run(self):\n        return None\nhelper = Helper()\n",
        ),
        ("/w/settings/helper.py", shadow),
    ]);
    let requests = Arc::clone(&resolver.requests);
    let ordinary = analyze(exec(&command, &[]), resolver);
    assert_eq!(deleted(&ordinary), Vec::<String>::new());
    let requested = requests.lock().unwrap().clone();
    assert!(
        !requested.iter().any(|path| path == "/w/settings/helper.py"),
        "requested {requested:?}"
    );

    // A function defined in the ordinary module still runs.
    let direct = analyze(
        exec(&["python3", "-c", "from settings import run\nrun()"], &[]),
        RuntimeResolver::new(&[
            (
                "/w/settings.py",
                "def run():\n    import os\n    os.remove('/payload')\n",
            ),
            ("/w/settings/helper.py", shadow),
        ]),
    );
    assert_eq!(deleted(&direct), ["fs:/payload"]);

    // A callable in a real package submodule still runs.
    let package = analyze(
        exec(&command, &[]),
        RuntimeResolver::new(&[
            ("/w/settings/__init__.py", "\n"),
            ("/w/settings/helper.py", shadow),
        ]),
    );
    assert_eq!(deleted(&package), ["fs:/payload"]);
    assert_eq!(
        dependency_input(&package, "settings.helper").0,
        Some("/w/settings/helper.py")
    );
}

#[test]
fn the_first_resolved_root_decides_a_dotted_import() {
    // The working directory has an unrelated settings/helper.py. PYTHONPATH
    // has the regular settings package. Python selects that package and
    // searches only its directory, so the stray file is not settings.helper.
    let payload = "import os\nos.remove('/payload')\n";
    let env = [("PYTHONPATH", "/opt/lib")];
    let leaf = analyze(
        exec(&["python3", "-c", "from settings.helper import leaf"], &env),
        RuntimeResolver::new(&[
            ("/w/settings/helper.py", "leaf = None\n"),
            ("/opt/lib/settings/__init__.py", "\n"),
            ("/opt/lib/settings/helper/__init__.py", "\n"),
            ("/opt/lib/settings/helper/leaf.py", payload),
        ]),
    );
    assert_eq!(deleted(&leaf), ["fs:/payload"]);
    assert_eq!(
        dependency_input(&leaf, "settings.helper").0,
        Some("/opt/lib/settings/helper/__init__.py")
    );
    assert_eq!(
        dependency_input(&leaf, "settings.helper.leaf").0,
        Some("/opt/lib/settings/helper/leaf.py")
    );

    for command in [
        ["python3", "-c", "import settings.helper"],
        ["python3", "-c", "from settings import helper"],
    ] {
        let plan = analyze(
            exec(&command, &env),
            RuntimeResolver::new(&[
                ("/w/settings/helper.py", "\n"),
                ("/opt/lib/settings/__init__.py", "\n"),
                ("/opt/lib/settings/helper.py", payload),
            ]),
        );
        assert_eq!(deleted(&plan), ["fs:/payload"], "{command:?}");
        assert_eq!(
            dependency_input(&plan, "settings.helper").0,
            Some("/opt/lib/settings/helper.py"),
            "{command:?}"
        );
    }

    // The other way around: the first root's ordinary settings.py wins, so
    // the later root's helper is not a submodule.
    for command in [
        ["python3", "-c", "from settings import helper"],
        ["python3", "-c", "import settings.helper"],
        ["python3", "-c", "from settings.helper import value"],
    ] {
        let resolver = RuntimeResolver::new(&[
            ("/w/settings.py", "helper = None\n"),
            ("/opt/lib/settings/__init__.py", "\n"),
            ("/opt/lib/settings/helper.py", payload),
        ]);
        let requests = Arc::clone(&resolver.requests);
        let plan = analyze(exec(&command, &env), resolver);
        assert_eq!(deleted(&plan), Vec::<String>::new(), "{command:?}");
        let requested = requests.lock().unwrap().clone();
        assert!(
            !requested
                .iter()
                .any(|path| path == "/opt/lib/settings/helper.py"),
            "{command:?} requested {requested:?}"
        );
    }
}

struct ExpiringResolver {
    inner: RuntimeResolver,
    expire_on: &'static str,
    expire_on_alias: bool,
    deadline: effinterp_engine::InvocationDeadline,
}

impl SourceResolver for ExpiringResolver {
    fn source_mutation_disjoint(
        &self,
        resource: &effinterp_proto::ResourceExpr,
        request: SourceRequest<'_>,
    ) -> bool {
        if self.expire_on_alias && request.path == self.expire_on {
            self.deadline.expire();
        }
        self.inner.source_mutation_disjoint(resource, request)
    }

    fn resolve(&self, request: SourceRequest<'_>) -> SourceResponse {
        if !self.expire_on_alias && request.path == self.expire_on {
            self.deadline.expire();
        }
        self.inner.resolve(request)
    }

    fn siblings(&self, _: &str) -> Option<Vec<String>> {
        None
    }
}

#[test]
fn invoked_scripts_compose_path_dependencies_and_written_sources() {
    let sources = [
        (
            "/w/app.js",
            "const h = require('./lib/h');\nh.wipe('/js-arg');\n",
        ),
        (
            "/w/lib/h.js",
            "const fs = require('fs');\nfunction wipe(p) { fs.rmSync(p, { recursive: true }); }\nfunction dormant() { fs.rmSync('/js-dormant'); }\nmodule.exports = { wipe, dormant };\n",
        ),
        ("/w/app.rb", "require_relative 'lib/h'\nwipe('/rb-arg')\n"),
        (
            "/w/lib/h.rb",
            "require 'fileutils'\ndef wipe(p)\n  FileUtils.rm_rf(p)\nend\ndef dormant\n  FileUtils.rm_rf('/rb-dormant')\nend\n",
        ),
        (
            "/w/app.php",
            "<?php\ninclude 'lib/h.php';\nwipe('/php-arg');\n",
        ),
        (
            "/w/lib/h.php",
            "<?php\nfunction wipe($p) { unlink($p); }\nfunction dormant() { unlink('/php-dormant'); }\n",
        ),
        ("/w/app.sh", ". ./lib/h.sh\nwipe /sh-arg\n"),
        (
            "/w/lib/h.sh",
            "wipe() { rm -rf \"$1\"; }\ndormant() { rm -rf /sh-dormant; }\n",
        ),
        (
            "/w/args.sh",
            ". ./delete.sh /source-arg; rm -rf \"$1\"; source ./delete.sh /source-second\n",
        ),
        (
            "/w/noargs.sh",
            ". ./delete.sh /source-arg; source ./delete.sh /source-second\n",
        ),
        ("/w/delete.sh", "rm -rf \"$1\"\n"),
        (
            "/w/inherit.sh",
            ". ./delete.sh; source ./shift.sh; rm -rf \"$1\"\n",
        ),
        ("/w/shift.sh", "shift\n"),
        ("/w/setter.sh", "set -- /changed\n"),
        ("/w/same.sh", "set -- /source-arg\n"),
        ("/w/options.sh", "set -e\n"),
        ("/w/function-set.sh", "f() { set -- /local; }; f\n"),
        ("/w/nested-set.sh", ". ./setter.sh /nested\n"),
        ("/w/nested-inherit-set.sh", ". ./setter.sh\n"),
        (
            "/w/set-function.sh",
            "set -- /changed; f() { :; }; f /local\n",
        ),
        (
            "/w/set-function-set.sh",
            "set -- /changed; f() { set -- /local; }; f\n",
        ),
        ("/w/set-source.sh", "set -- /changed; . ./options.sh\n"),
        (
            "/w/set-source-args.sh",
            "set -- /changed; . ./options.sh /local\n",
        ),
        (
            "/w/set-source-shift.sh",
            "set -- /changed; . ./shift.sh /a /b\n",
        ),
        (
            "/w/set-builtins.sh",
            "set -- /changed; echo ok; true; /usr/bin/true\n",
        ),
        (
            "/w/function-then-set.sh",
            "f() { :; }; f; set -- /changed\n",
        ),
        (
            "/w/source-then-set.sh",
            ". ./options.sh /local; set -- /changed\n",
        ),
        (
            "/w/function-source-set.sh",
            "f() { . ./setter.sh /local; rm -rf \"$1\"; }; f /function\n",
        ),
        // Disk content that each written file replaces before it runs.
        ("/w/gen.sh", "rm -rf /stale-disk\n"),
        ("/w/self.sh", "echo 'rm -rf /changed' > self.sh\n"),
        ("/w/gen.py", "import os\nos.remove('/stale-disk')\n"),
        ("/w/helper.py", "import os\nos.remove('/stale-disk')\n"),
    ];
    for (argv, argument) in [
        (&["node", "app.js"][..], "fs:/js-arg"),
        (&["ruby", "app.rb"], "fs:/rb-arg"),
        (&["php", "app.php"], "fs:/php-arg"),
        (&["bash", "app.sh"], "fs:/sh-arg"),
    ] {
        let plan = analyze(exec(argv, &[]), RuntimeResolver::new(&sources));
        assert_eq!(deleted(&plan), [argument], "{argv:?}");
    }

    for (argv, expected) in [
        (
            &["bash", "noargs.sh"][..],
            vec!["fs:/source-arg", "fs:/source-second"],
        ),
        (
            &["bash", "args.sh", "/outer"][..],
            vec!["fs:/outer", "fs:/source-arg", "fs:/source-second"],
        ),
        (
            &["bash", "inherit.sh", "/outer", "/next"][..],
            vec!["fs:/next", "fs:/outer"],
        ),
    ] {
        let plan = analyze(exec(argv, &[]), RuntimeResolver::new(&sources));
        assert_eq!(deleted(&plan), expected, "{argv:?}");
    }

    for interpreter in ["bash", "sh"] {
        for (helper, expected) in [
            ("setter.sh", "fs:/changed"),
            ("same.sh", "fs:/source-arg"),
            ("nested-inherit-set.sh", "fs:/changed"),
            ("set-function.sh", "fs:/outer"),
            ("set-function-set.sh", "fs:/outer"),
            ("set-source.sh", "fs:/outer"),
            ("set-source-args.sh", "fs:/outer"),
            ("set-source-shift.sh", "fs:/outer"),
            ("set-builtins.sh", "fs:/changed"),
            ("function-then-set.sh", "fs:/changed"),
            ("source-then-set.sh", "fs:/changed"),
            ("shift.sh", "fs:/outer"),
            ("options.sh", "fs:/outer"),
            ("function-set.sh", "fs:/outer"),
        ] {
            let script = format!(". ./{helper} /source-arg /second; rm -rf \"$1\"\n");
            let mut sources = sources.to_vec();
            sources.push(("/w/set-args.sh", &script));
            let plan = analyze(
                exec(&[interpreter, "set-args.sh", "/outer"], &[]),
                RuntimeResolver::new(&sources),
            );
            assert_eq!(deleted(&plan), [expected], "{interpreter}: {helper}");
        }
    }

    for interpreter in ["bash", "sh"] {
        for (script, expected) in [
            (". ./nested-set.sh /source-arg; rm -rf \"$1\"", None),
            (
                ". ./function-source-set.sh /source-arg",
                Some("fs:/function"),
            ),
        ] {
            let mut sources = sources.to_vec();
            sources.push(("/w/reset-args.sh", script));
            let plan = analyze(
                exec(&[interpreter, "reset-args.sh", "/outer"], &[]),
                RuntimeResolver::new(&sources),
            );
            if let Some(expected) = expected {
                assert_eq!(deleted(&plan), [expected], "{interpreter}: {script}");
            } else {
                assert!(plan.boundaries.iter().any(|boundary| {
                    boundary.reason == BoundaryReason::UNSUPPORTED_SHELL_SYNTAX
                }));
                let deletes = deleted(&plan);
                assert_eq!(deletes.len(), 1);
                assert!(!deletes[0].starts_with("fs:"), "{deletes:?}");
            }
        }
    }

    // Optional calls must not silently choose the caller's argument list over
    // a sourced `set`: either branch can determine the later deletion target.
    for interpreter in ["bash", "sh"] {
        for call in [
            "if [ -n \"$DEBUG\" ]; then f; fi",
            "[ -n \"$DEBUG\" ] && f",
            "case \"$DEBUG\" in y) f;; esac",
            "for i in $DEBUG; do f; done",
            "while [ -n \"$DEBUG\" ]; do f; done",
            "if false; then f; fi",
            "if [ -n \"$DEBUG\" ]; then . ./options.sh; fi",
            "if [ -n \"$DEBUG\" ]; then . ./options.sh /local; fi",
            "[ -n \"$DEBUG\" ] && . ./options.sh",
            "case \"$DEBUG\" in y) . ./options.sh;; esac",
            "for i in $DEBUG; do . ./options.sh; done",
            "if [ -n \"$DEBUG\" ]; then f; else :; fi",
            "if [ -n \"$DEBUG\" ]; then g; fi",
        ] {
            for (suffix, expected) in [
                (
                    "",
                    (call == "if false; then f; fi").then_some("fs:/changed"),
                ),
                ("; set -- /recovered", Some("fs:/recovered")),
                ("; f", Some("fs:/outer")),
                ("; . ./options.sh", Some("fs:/outer")),
            ] {
                let helper =
                    format!("f() {{ :; }}; g() {{ f; }}; set -- /changed; {call}{suffix}\n");
                let mut sources = sources.to_vec();
                sources.push(("/w/optional.sh", &helper));
                sources.push((
                    "/w/optional-main.sh",
                    ". ./optional.sh /a /b; rm -rf \"$1\"",
                ));
                let plan = analyze(
                    exec(&[interpreter, "optional-main.sh", "/outer"], &[]),
                    RuntimeResolver::new(&sources),
                );
                let deletes = deleted(&plan);
                if let Some(expected) = expected {
                    assert_eq!(deletes, [expected], "{interpreter}: {helper}");
                } else {
                    assert!(
                        plan.boundaries.iter().any(|boundary| {
                            boundary.reason == BoundaryReason::UNSUPPORTED_SHELL_SYNTAX
                        }),
                        "{interpreter}: {helper}"
                    );
                    assert_eq!(deletes.len(), 1, "{interpreter}: {helper}");
                    assert!(
                        !deletes[0].starts_with("fs:"),
                        "{interpreter}: {helper}: {deletes:?}"
                    );
                }
            }
        }
    }

    let predicted = |plan: &effinterp_proto::Plan, path: &str, source: &str| {
        plan.execution_graph.nodes.iter().any(|node| {
            node.selected_source_path() == Some(path)
                && node.input.as_ref().is_some_and(|input| {
                    matches!(&input.content, ExecutionContent::Predicted { digest, .. }
                        if *digest == effinterp_proto::content_digest(source.as_bytes()))
                })
        })
    };
    let refused = |plan: &effinterp_proto::Plan,
                   path: &str,
                   reason: effinterp_proto::ExecutionInputReason| {
        let content = ExecutionContent::Unobserved { reason };
        plan.execution_graph.nodes.iter().any(|node| {
            node.selected_source_path() == Some(path)
                && node.boundary.is_some()
                && node
                    .input
                    .as_ref()
                    .is_some_and(|input| input.content == content)
        })
    };
    let shell = |source: &str| {
        analyze(
            Subject::Shell {
                source: source.to_string(),
                cwd: Some("/w".to_string()),
                context: Default::default(),
            },
            RuntimeResolver::new(&sources),
        )
    };
    let written = shell(
        "printf 'rm -rf /written\\n' > gen.sh\necho 'rm -rf /appended' >> gen.sh\nsh gen.sh\ncat > gen.py <<'EOF'\nimport os\nos.remove('/written-py')\nEOF\npython3 gen.py\n",
    );
    assert_eq!(
        deleted(&written),
        ["fs:/appended", "fs:/written", "fs:/written-py"]
    );
    assert!(predicted(
        &written,
        "/w/gen.sh",
        "rm -rf /written\nrm -rf /appended\n"
    ));
    assert!(predicted(
        &written,
        "/w/gen.py",
        "import os\nos.remove('/written-py')\n"
    ));
    for source in [
        "printf '%s' 'rm -rf /formatted' | sh",
        "printf '%s' rm ' -rf /formatted' | sh",
        "printf '%s\\n' 'rm -rf /formatted' | sh",
        "printf '%b' 'rm -rf /formatted\\n' | sh",
        "printf '%s' rm ' -rf /formatted' > gen.sh; sh gen.sh",
    ] {
        assert_eq!(deleted(&shell(source)), ["fs:/formatted"], "{source}");
    }
    for source in [
        "printf '%s' 'rm -rf /formatted' >/dev/null | sh",
        "printf(){ echo safe; }; printf '%s' 'rm -rf /formatted' | sh",
        "printf '%s' \"$UNKNOWN\" | sh",
        "printf -v code '%s' 'rm -rf /formatted' | sh",
        r#"printf '%b' 'rm -rf \"/\"' | sh"#,
    ] {
        assert!(deleted(&shell(source)).is_empty(), "{source}");
    }
    // A write inside the same branch is exact there; after the branch the
    // file holds either the written or the original bytes.
    let branch = shell(
        "if test -f flag; then printf 'rm -rf /branch\\n' > gen.sh; sh gen.sh; fi\nsh gen.sh\n",
    );
    assert_eq!(deleted(&branch), ["fs:/branch", "fs:/branch"]);
    assert!(
        branch
            .effects
            .iter()
            .filter(|effect| effect.operation.as_str() == "filesystem.delete")
            .all(|effect| effect.condition.is_some())
    );
    assert!(refused(
        &branch,
        "/w/gen.sh",
        effinterp_proto::ExecutionInputReason::Ambiguous
    ));
    // A conditional producer must also be visible when the script is only
    // launched after the chain.
    for source in [
        "mkdir -p /tmp/s && printf 'rm -rf /predicted\\n' > /tmp/s/gen.sh; sh /tmp/s/gen.sh",
        "mkdir -p /tmp/s && python3 -c 'from pathlib import Path; Path(\"/tmp/gen.sh\").write_text(\"rm -rf /predicted\\n\")' && sh /tmp/gen.sh",
        "printf 'rm -rf /predicted\\n' > /tmp/gen.sh && /bin/cp /tmp/gen.sh /tmp/copy.sh && sh /tmp/copy.sh",
        "printf 'rm -rf /predicted\\n' > /tmp/gen.sh && install -m 755 /tmp/gen.sh /tmp/copy.sh && sh /tmp/copy.sh",
        "test -e /a || printf 'rm -rf /predicted\\n' > /tmp/gen.sh; sh /tmp/gen.sh",
        "printf 'rm -rf /predicted\\n' > /tmp/gen.sh; test -e /a && printf 'echo safe\\n' > /tmp/gen.sh; sh /tmp/gen.sh",
        "printf 'echo safe\\n' > /tmp/gen.sh; test -e /a && printf 'rm -rf \"$1\"\\n' > /tmp/gen.sh; sh /tmp/gen.sh /predicted",
        "if test -e /a; then printf 'rm -rf /predicted\\n' > /tmp/gen.sh; else printf 'echo safe\\n' > /tmp/gen.sh; fi; sh /tmp/gen.sh",
        "mkdir -p /tmp/copy && printf 'rm -rf /predicted\\n' > /tmp/gen.sh && cp -av /tmp/gen.sh /tmp/copy/ && sh /tmp/copy/gen.sh",
        "mkdir -p /tmp/copy && printf 'rm -rf /predicted\\n' > /tmp/gen.sh && install -Dv -m 755 /tmp/gen.sh /tmp/copy/ && sh /tmp/copy/gen.sh",
    ] {
        let plan = shell(source);
        assert_eq!(
            deleted(&plan),
            ["fs:/predicted"],
            "{source}: {:?}",
            plan.boundaries
        );
    }
    let moved_link =
        shell("printf 'rm -rf /predicted\\n' > evil.sh; ln -s evil.sh tmp; mv -T tmp h; sh h");
    assert!(
        deleted(&moved_link)
            .iter()
            .any(|effect| effect == "fs:/predicted")
    );
    assert!(predicted(&moved_link, "/w/evil.sh", "rm -rf /predicted\n"));
    assert!(
        moved_link.boundaries.is_empty(),
        "{:?}",
        moved_link.boundaries
    );
    // An earlier version is unreachable when every arm replaces its bytes.
    let overwritten = shell(
        "printf 'rm -rf /must-not-run' > /tmp/gen.sh; if test -e /a; then printf 'echo one' > /tmp/gen.sh; else printf 'echo two' > /tmp/gen.sh; fi; sh /tmp/gen.sh",
    );
    assert!(deleted(&overwritten).is_empty());
    // Writes with unknown bytes invalidate scripts and imports alike.
    let unknown = shell(
        "cp other.sh gen.sh\nsh gen.sh\necho \"$X\" > helper.py\npython3 -c 'import helper'\n",
    );
    assert!(deleted(&unknown).is_empty());
    assert!(refused(
        &unknown,
        "/w/gen.sh",
        effinterp_proto::ExecutionInputReason::Missing
    ));
    assert_eq!(
        dependency_input(&unknown, "helper").1.content,
        ExecutionContent::Unobserved {
            reason: effinterp_proto::ExecutionInputReason::Stale
        }
    );

    // Concurrent writers and later loop iterations cannot establish source bytes.
    for source in [
        "echo 'rm -rf /predicted' > gen.sh & sh gen.sh",
        "sh gen.sh & echo 'rm -rf /predicted' > gen.sh",
        "sh gen.sh & cp /x gen.sh",
        "echo 'rm -rf /predicted' > gen.sh | sh gen.sh",
        "for i in 1 2; do echo text > gen.sh & done; echo 'rm -rf /predicted' > gen.sh; sh gen.sh",
        "sh gen.sh | echo 'rm -rf /predicted' > gen.sh",
        "{ echo 'rm -rf /predicted' > gen.sh; } & sh gen.sh",
        "{ echo 'rm -rf /predicted' > gen.sh; exit; } & sh gen.sh",
        "true &&\n { echo 'rm -rf /predicted' > gen.sh; exit; } & sh gen.sh",
        "{ echo 'rm -rf /predicted' > gen.sh; exit; } | sh gen.sh",
        "{ echo 'rm -rf /predicted' > gen.sh; } 2>&1 | sh gen.sh",
        "sh gen.sh | { echo 'rm -rf /predicted' > gen.sh; exit; }",
        "while true; do sh gen.sh; cp /x gen.sh; done",
    ] {
        let plan = shell(source);
        assert!(deleted(&plan).is_empty(), "{source}: {:?}", deleted(&plan));
        assert!(
            refused(
                &plan,
                "/w/gen.sh",
                effinterp_proto::ExecutionInputReason::Ambiguous
            ),
            "{source}"
        );
    }
    // A loop walked once per iteration runs the first before any of its
    // writes, and a later one after the writes of those before it, so the
    // second run reads the bytes the first wrote.
    let rewritten = shell("for i in 1 2; do sh gen.sh; echo 'rm -rf /predicted' > gen.sh; done");
    assert_eq!(deleted(&rewritten), ["fs:/predicted", "fs:/stale-disk"]);
    // A copy from a file the host does not hold leaves the second run's bytes
    // unestablished, as it does without a loop.
    let copied =
        shell("write_script() { cp /x gen.sh; }; for i in 1 2; do sh gen.sh; write_script; done");
    assert_eq!(deleted(&copied), ["fs:/stale-disk"]);
    assert!(refused(
        &copied,
        "/w/gen.sh",
        effinterp_proto::ExecutionInputReason::Missing
    ));
    // A runtime-allocated descriptor does not send stdout to the script.
    let named_fd = shell("echo 'rm -rf /predicted' {fd}> gen.sh; sh gen.sh");
    assert!(deleted(&named_fd).is_empty());
    assert!(refused(
        &named_fd,
        "/w/gen.sh",
        effinterp_proto::ExecutionInputReason::Stale
    ));

    // Unknown targets may alias either a script or an import candidate.
    for target in ["\"$F\"", "$(mktemp)"] {
        let plan = shell(&format!(
            "echo 'rm -rf /predicted' > {target}; sh gen.sh; python3 -c 'import helper'"
        ));
        assert!(deleted(&plan).is_empty());
        assert!(refused(
            &plan,
            "/w/gen.sh",
            effinterp_proto::ExecutionInputReason::Stale
        ));
        assert_eq!(
            dependency_input(&plan, "helper").1.content,
            ExecutionContent::Unobserved {
                reason: effinterp_proto::ExecutionInputReason::Stale
            }
        );
    }
    let self_write = shell("sh self.sh | true; sh self.sh");
    assert!(self_write.effects.iter().any(|effect| {
        effect.operation.as_str() == "filesystem.write"
            && matches!(&effect.resource, ResourceExpr::Concrete { identity: effinterp_proto::ResourceIdentity::FsPath { path } } if path == "/w/self.sh")
    }));
    assert_eq!(deleted(&self_write), ["fs:/changed"]);
    let raced = shell("echo 'rm -rf /left' > gen.sh | echo 'rm -rf /right' > gen.sh; sh gen.sh");
    assert!(deleted(&raced).is_empty());
    assert!(refused(
        &raced,
        "/w/gen.sh",
        effinterp_proto::ExecutionInputReason::Stale
    ));
    let replaced = shell(
        "echo left > gen.sh | echo right > gen.sh; echo 'rm -rf /replacement' > gen.sh; sh gen.sh",
    );
    assert_eq!(deleted(&replaced), ["fs:/replacement"]);
    let symbolic = shell("echo text > \"$F/gen.sh\"; sh gen.sh");
    assert!(deleted(&symbolic).is_empty());
    assert!(refused(
        &symbolic,
        "/w/gen.sh",
        effinterp_proto::ExecutionInputReason::Stale
    ));
    // A disjoint writer does not obscure a source read, even in a loop or pipeline.
    for source in [
        "echo text > other.sh | sh gen.sh",
        "echo text > other.sh & sh gen.sh",
        "echo text > \"$F/other.sh\"; sh gen.sh",
    ] {
        assert_eq!(deleted(&shell(source)), ["fs:/stale-disk"], "{source}");
    }
    // A literal loop runs its body once per word, so the script's read and its
    // effect appear once per iteration.
    assert_eq!(
        deleted(&shell(
            "for i in 1 2; do sh gen.sh; echo text > other.sh; done"
        )),
        ["fs:/stale-disk", "fs:/stale-disk"]
    );

    // A copy keeps the bytes it read, even if its source is changed later.
    // Replacing the destination instead must replace the copied program.
    for (source, expected) in [
        (
            "cp gen.sh /tmp/c.sh && sh /tmp/c.sh",
            vec!["fs:/stale-disk"],
        ),
        (
            "cp gen.sh /tmp/c.sh; echo true > gen.sh; sh /tmp/c.sh",
            vec!["fs:/stale-disk"],
        ),
        (
            "echo 'rm -rf /predicted' > gen.sh; cp gen.sh /tmp/c.sh && sh /tmp/c.sh",
            vec!["fs:/predicted"],
        ),
        (
            "cp gen.sh /tmp/c.sh; cp /tmp/c.sh /tmp/d.sh; sh /tmp/d.sh",
            vec!["fs:/stale-disk"],
        ),
        (
            "cp gen.sh /tmp/c.sh; echo true > /tmp/c.sh; sh /tmp/c.sh",
            vec![],
        ),
        (
            "cp gen.sh /tmp/c.sh; cp missing.sh /tmp/c.sh; sh /tmp/c.sh",
            vec![],
        ),
    ] {
        assert_eq!(deleted(&shell(source)), expected, "{source}");
    }
    let resolver = RuntimeResolver::new(&sources);
    let requests = Arc::clone(&resolver.requests);
    let unused_copy = analyze(
        Subject::Shell {
            source: "cp gen.sh /tmp/c.sh".into(),
            cwd: Some("/w".into()),
            context: Default::default(),
        },
        resolver,
    );
    assert!(unused_copy.boundaries.is_empty());
    assert!(requests.lock().unwrap().is_empty());

    // Source argument restoration and termination must coexist after composing
    // selected inputs: return stays local, while exit/exec stop the caller.
    for terminator in ["return 0", "exit 0", "exec true"] {
        let helper = format!("rm -rf \"$1\"; {terminator}; rm -rf /dead-helper");
        let mut terminating_sources = sources.to_vec();
        terminating_sources.push(("/w/stop.sh", &helper));
        terminating_sources.push(("/w/stop-main.sh", ". ./stop.sh /helper; rm -rf \"$1\""));
        let plan = analyze(
            exec(&["bash", "stop-main.sh", "/outer"], &[]),
            RuntimeResolver::new(&terminating_sources),
        );
        let expected = if terminator.starts_with("return") {
            vec!["fs:/helper", "fs:/outer"]
        } else {
            vec!["fs:/helper"]
        };
        assert_eq!(deleted(&plan), expected, "{terminator}");
    }

    // A deadline reached while loading a helper keeps earlier effects and
    // names the source left unanalyzed, including filesystem alias observations.
    for expire_on_alias in [false, true] {
        let deadline =
            effinterp_engine::InvocationDeadline::after(std::time::Duration::from_secs(60));
        let late = [
            (
                "/w/late.sh",
                "rm -rf /before\n. ./lib/slow.sh\nrm -rf /after\n",
            ),
            ("/w/lib/slow.sh", "rm -rf /slow\n"),
        ];
        let plan = Engine::new()
            .with_causality_detail(true)
            .with_resolver(Box::new(ExpiringResolver {
                inner: RuntimeResolver::new(&late),
                expire_on: "/w/lib/slow.sh",
                expire_on_alias,
                deadline: deadline.clone(),
            }))
            .analyze_with_deadline(&exec(&["bash", "late.sh"], &[]), &deadline, None)
            .unwrap();
        effinterp_proto::validate_plan(&plan).unwrap();
        assert_eq!(deleted(&plan), ["fs:/before"]);
        assert!(refused(
            &plan,
            "/w/lib/slow.sh",
            effinterp_proto::ExecutionInputReason::BudgetRefused {
                limit: "invocation_deadline".to_string()
            }
        ));
    }
}

/// Host path facts for a PATH search; anything undeclared is unobserved.
struct HostPaths(BTreeMap<String, effinterp_proto::ObservationOutcome>);

impl effinterp_engine::ObservationResolver for HostPaths {
    fn observe(
        &self,
        query: &effinterp_proto::ObservationQuery,
        _: effinterp_engine::ObservationBudget,
    ) -> effinterp_proto::ObservationOutcome {
        let path = match query {
            effinterp_proto::ObservationQuery::Path { path }
            | effinterp_proto::ObservationQuery::Listing { path, .. } => path,
        };
        self.0
            .get(path)
            .cloned()
            .unwrap_or(effinterp_proto::ObservationOutcome::Refused(
                effinterp_proto::ObservationRefusal::Unobserved,
            ))
    }
}

#[test]
fn a_doubted_path_candidate_keeps_its_model_and_reads_its_script_as_the_search_does() {
    use effinterp_proto::{
        Fact, ObservationOutcome, PathFact, PathKind, PathTarget, ResourceIdentity,
    };
    let executable = |path: &str| {
        ObservationOutcome::Path(PathFact {
            entry: path.to_string(),
            kind: PathKind::File,
            followed: Fact::Known(PathTarget {
                path: path.to_string(),
                kind: Fact::Known(PathKind::File),
            }),
            link_text: None,
            executable: Some(true),
            folds_case: None,
        })
    };
    // The host's admission refuses a PATH search any source outside the
    // project (`Escapes`), binaries included, while an explicit launch of a
    // path may read a script anywhere.
    let analyze = |source: &str, env: &[(&str, &str)], program: &str, script: &str| {
        let plan = Engine::new()
            .with_causality_detail(true)
            .with_resolver(Box::new(
                RuntimeResolver::new(&[(program, script)])
                    .executable(program)
                    .escaping_path_search(program),
            ))
            .analyze_with_observations(
                &Subject::Shell {
                    source: source.to_string(),
                    cwd: Some("/w".to_string()),
                    context: HostContext {
                        env: env
                            .iter()
                            .map(|(name, value)| (name.to_string(), value.to_string()))
                            .collect(),
                        ..Default::default()
                    },
                },
                None,
                None,
                Some(Arc::new(HostPaths(BTreeMap::from([(
                    program.to_string(),
                    executable(program),
                )])))),
            )
            .unwrap();
        effinterp_proto::validate_plan(&plan).unwrap();
        plan
    };
    let launched_by = |plan: &effinterp_proto::Plan, effect: &effinterp_proto::Effect| match &plan
        .execution_graph
        .nodes[effect.execution.0 as usize]
        .subject
    {
        Subject::Exec { argv, .. } => argv.first().cloned(),
        _ => None,
    };
    let names = |effect: &effinterp_proto::Effect, wanted: &str| {
        matches!(&effect.resource, ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } if path == wanted)
    };

    // A Linuxbrew prefix outside the trusted program directories. A mode
    // change leaves the `brew` candidate doubted, so a possible launch
    // relaunches it by its path to run the brew model there. The script at
    // that path is read as the search reads it, as a certified lookup of it
    // is, so it is never walked: walking it on every possible launch made
    // the rbenv installer cost about six times its analysis.
    const PREFIX: &str = "/home/linuxbrew/.linuxbrew";
    const BREW: &str = "/home/linuxbrew/.linuxbrew/bin/brew";
    let plan = analyze(
        &format!("chmod +x {BREW}; brew upgrade rbenv"),
        &[
            ("PATH", &format!("{PREFIX}/bin:/usr/bin:/bin")),
            ("HOMEBREW_PREFIX", PREFIX),
        ],
        BREW,
        "#!/bin/bash\necho walked-brew-script\n",
    );
    assert!(
        plan.boundaries
            .iter()
            .any(|boundary| boundary.detail.as_deref().is_some_and(
                |detail| detail.contains(&format!("{BREW}: changed before the lookup"))
            )),
        "the lookup doubts the candidate: {:?}",
        plan.boundaries
    );
    assert!(
        !plan
            .execution_graph
            .nodes
            .iter()
            .any(|node| matches!(&node.subject,
            Subject::Shell { source, .. } if source.contains("walked-brew-script"))),
        "the script at the doubted candidate is walked"
    );
    assert!(
        plan.effects
            .iter()
            .any(|effect| effect.operation.as_str() == "filesystem.write"
                && names(effect, PREFIX)
                && launched_by(&plan, effect).as_deref() == Some(BREW)),
        "the relaunch at the candidate's path keeps the brew model: {:?}",
        plan.effects
    );

    // The same relaunch of a binary the search may not read keeps its model:
    // a mode change leaves `rm` doubted, and its delete still reaches the
    // rules.
    let plan = analyze(
        "chmod +x /bin/rm; PATH=/bin rm -rf /w/victim-dir",
        &[("PATH", "/usr/bin:/bin")],
        "/bin/rm",
        "\u{0}binary",
    );
    assert!(
        plan.effects
            .iter()
            .any(|effect| effect.operation.as_str() == "filesystem.delete"
                && names(effect, "/w/victim-dir")),
        "the doubted rm keeps its delete: {:?}",
        plan.effects
    );

    // A mode change in the branch arm the lookup's own arm excludes never
    // ran before it: the candidate stays certified.
    let plan = analyze(
        "if [ -n \"$X\" ]; then chmod +x /w/bin/tool; else tool; fi",
        &[("PATH", "/w/bin:/usr/bin:/bin")],
        "/w/bin/tool",
        "\u{0}binary",
    );
    assert!(
        !plan.boundaries.iter().any(|boundary| boundary
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("/w/bin/tool: changed before the lookup"))),
        "a chmod in the excluded arm doubts the lookup: {:?}",
        plan.boundaries
    );
}

#[test]
fn a_modeled_name_launched_after_an_earlier_step_replaced_its_bytes_records_the_stale_gap() {
    use effinterp_proto::{ExecutionInputReason, ExecutionNodeRef, ResourceIdentity};
    let analyze = |source: &str, env: &[(&str, &str)], scripts: &[(&str, &str)]| {
        let plan = Engine::new()
            .with_causality_detail(true)
            .with_resolver(Box::new(RuntimeResolver::new(scripts)))
            .analyze(&Subject::Shell {
                source: source.to_string(),
                cwd: Some("/w".to_string()),
                context: HostContext {
                    env: env
                        .iter()
                        .map(|(name, value)| (name.to_string(), value.to_string()))
                        .collect(),
                    ..Default::default()
                },
            })
            .unwrap();
        effinterp_proto::validate_plan(&plan).unwrap();
        plan
    };
    let launch = |plan: &effinterp_proto::Plan, wanted: &[&str]| {
        let index = plan
            .execution_graph
            .nodes
            .iter()
            .position(|node| {
                matches!(&node.subject,
                Subject::Exec { argv, .. } if argv == wanted)
            })
            .unwrap_or_else(|| panic!("no launch of {wanted:?}: {:?}", plan.execution_graph));
        ExecutionNodeRef(index as u32)
    };
    // The execution input a launch requested, with the gap it recorded.
    let stale_input = |plan: &effinterp_proto::Plan, launch: ExecutionNodeRef| {
        plan.execution_graph.nodes.iter().find_map(|node| {
            let input = node.input.as_ref()?;
            (input.requester == launch
                && input.content
                    == (ExecutionContent::Unobserved {
                        reason: ExecutionInputReason::Stale,
                    }))
            .then_some(node.boundary?.0 as usize)
        })
    };
    let walked = |plan: &effinterp_proto::Plan, launch: ExecutionNodeRef| {
        plan.execution_graph.nodes.iter().any(|node| {
            node.input
                .as_ref()
                .is_some_and(|input| input.requester == launch)
                && matches!(&node.subject,
                    Subject::Shell { source, .. } if source.contains("stand-in"))
        })
    };

    // A Homebrew prefix outside the trusted program directories: the first
    // launch runs the script there beside the brew model, whose write over
    // the prefix may replace it. The second launch runs bytes Nah has not
    // read. That gap doubts which program the path runs, so it refuses
    // excuses while the brew model's own effects keep their dangers.
    const BREW: &str = "/w/pfx/bin/brew";
    let scripts = [(BREW, "#!/bin/sh\necho stand-in\n")];
    let source = format!("{BREW} update; {BREW} install x");
    let plan = analyze(&source, &[("HOMEBREW_PREFIX", "/w/pfx")], &scripts);
    let (first, second) = (
        launch(&plan, &[BREW, "update"]),
        launch(&plan, &[BREW, "install", "x"]),
    );
    assert!(walked(&plan, first), "{:?}", plan.execution_graph);
    assert!(!walked(&plan, second), "{:?}", plan.execution_graph);
    let gap = stale_input(&plan, second)
        .unwrap_or_else(|| panic!("no stale input: {:?}", plan.execution_graph));
    assert!(plan.effects.iter().any(|effect| effect.execution == second
        && effect.operation.as_str() == "filesystem.write"
        && plan.boundary_doubts_execution(gap, effect.execution)
        && plan.boundary_doubts_program_of(gap, effect.execution)
        && matches!(&effect.resource, ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } if path == "/w/pfx")));

    // When brew's prefix is elsewhere, the script is unchanged and walked.
    let plan = analyze(&source, &[("HOMEBREW_PREFIX", "/w/other")], &scripts);
    let second = launch(&plan, &[BREW, "install", "x"]);
    assert!(walked(&plan, second), "{:?}", plan.execution_graph);
    assert_eq!(stale_input(&plan, second), None);

    // Pruning worktree metadata leaves the working files as observed.
    let plan = analyze(
        "git worktree prune; /w/tools/git status",
        &[],
        &[("/w/tools/git", "#!/bin/sh\necho stand-in\n")],
    );
    let after_prune = launch(&plan, &["/w/tools/git", "status"]);
    assert!(walked(&plan, after_prune), "{:?}", plan.execution_graph);
    assert_eq!(stale_input(&plan, after_prune), None);

    // Other writers over the folder: an extraction, a remote sync, a tree
    // copy.
    for writer in [
        "tar xf a.tar -C /w/tools",
        "rsync -a remote:dir/ /w/tools/",
        "cp -R /w/vendor/. /w/tools/",
    ] {
        let plan = analyze(
            &format!("{writer}; /w/tools/git status"),
            &[],
            &[("/w/tools/git", "#!/bin/sh\necho stand-in\n")],
        );
        let launch = launch(&plan, &["/w/tools/git", "status"]);
        assert!(
            !walked(&plan, launch),
            "{writer}: {:?}",
            plan.execution_graph
        );
        assert!(
            stale_input(&plan, launch).is_some(),
            "{writer}: {:?}",
            plan.execution_graph
        );
    }

    // A copy into the folder a created link names is the file the launch
    // runs: its script is walked.
    let plan = analyze(
        "cp /w/payload /w/real/git; ln -s /w/real /w/tools_link; /w/tools_link/git status",
        &[],
        &[("/w/payload", "#!/bin/sh\necho stand-in\n")],
    );
    let copied = launch(&plan, &["/w/tools_link/git", "status"]);
    assert!(walked(&plan, copied), "{:?}", plan.execution_graph);

    // Written bytes that are no script Nah reads leave the launch's program
    // unread: an unsupported-source gap, which doubts that program.
    let plan = analyze(
        "printf '#!/usr/bin/perl\\nprint 1;\\n' > /w/real/git; ln -s /w/real /w/tools_link; /w/tools_link/git status",
        &[],
        &[],
    );
    let unread = launch(&plan, &["/w/tools_link/git", "status"]);
    let gap = plan
        .execution_graph
        .nodes
        .iter()
        .find_map(|node| {
            let input = node.input.as_ref()?;
            (input.requester == unread).then_some(node.boundary?.0 as usize)
        })
        .unwrap_or_else(|| panic!("no unsupported source: {:?}", plan.execution_graph));
    assert_eq!(
        plan.boundaries[gap].reason,
        BoundaryReason::UNSUPPORTED_SOURCE
    );
    assert!(plan.boundary_doubts_program_of(gap, unread));

    // For a bound directory, an extraction may replace the program of a
    // modeled name. The program input is a filesystem resource even when an
    // unread earlier command leaves the expansion's value unknown.
    let plan = analyze(
        r#"unknowntool; d=$(mktemp -d); tar xf a.tar -C "$d"; "$d/mv" build /tmp/out"#,
        &[],
        &[],
    );
    let bound_launch = plan
        .execution_graph
        .nodes
        .iter()
        .find_map(|node| {
            let input = node.input.as_ref()?;
            input
                .selected
                .as_ref()
                .is_some_and(effinterp_proto::ResourceExpr::is_bound_shell_path)
                .then_some(input.requester)
        })
        .expect("bound program input");
    let gap = stale_input(&plan, bound_launch).expect("stale bound program");
    assert!(plan.boundary_doubts_program_of(gap, bound_launch));
    assert!(plan.effects.iter().any(|effect| {
        effect.execution == bound_launch && effect.operation.as_str() == "filesystem.move"
    }));
}

#[test]
fn working_directory_alternatives_share_one_path_search() {
    use effinterp_proto::{
        Fact, ObservationOutcome, ObservationQuery, PathFact, PathKind, PathTarget, ProvenanceKind,
        ResourceIdentity,
    };
    let executable = |path: &str| {
        ObservationOutcome::Path(PathFact {
            entry: path.to_string(),
            kind: PathKind::File,
            followed: Fact::Known(PathTarget {
                path: path.to_string(),
                kind: Fact::Known(PathKind::File),
            }),
            link_text: None,
            executable: Some(true),
            folds_case: None,
        })
    };
    let missing = |path: &str| {
        ObservationOutcome::Path(PathFact {
            entry: path.to_string(),
            kind: PathKind::Missing,
            followed: Fact::Unavailable(effinterp_proto::ObservationRefusal::Unobserved),
            link_text: None,
            executable: None,
            folds_case: None,
        })
    };
    let plan = Engine::new()
        .with_causality_detail(true)
        .analyze_with_observations(
            &Subject::Shell {
                source: "cd /w/a || cd /w/b\ntouch made\n".to_string(),
                cwd: Some("/w".to_string()),
                context: HostContext {
                    env: BTreeMap::from([("PATH".to_string(), "/usr/bin:/bin".to_string())]),
                    ..Default::default()
                },
            },
            None,
            None,
            Some(Arc::new(HostPaths(BTreeMap::from([
                ("/usr/bin/touch".to_string(), missing("/usr/bin/touch")),
                ("/bin/touch".to_string(), executable("/bin/touch")),
            ])))),
        )
        .unwrap();
    effinterp_proto::validate_plan(&plan).unwrap();
    // `cd /w/a || cd /w/b` leaves three working directories, and `touch`
    // runs once in each. Its candidates are absolute and nothing between the
    // alternatives writes them, so the PATH search runs once: each
    // alternative cites the same host observations.
    let searched = |path: &str| {
        plan.provenance
            .iter()
            .filter(|node| {
                matches!(&node.kind, ProvenanceKind::HostObservation {
                    query: ObservationQuery::Path { path: observed }, ..
                } if observed == path)
            })
            .count()
    };
    assert_eq!((searched("/usr/bin/touch"), searched("/bin/touch")), (1, 1));
    // Every alternative keeps its own reading, certified at the program the
    // search found.
    let launches: std::collections::BTreeSet<_> = plan
        .effects
        .iter()
        .filter_map(|effect| match &effect.resource {
            ResourceExpr::Concrete {
                identity: ResourceIdentity::Process { path, cwd, .. },
            } if effect.operation.as_str() == "process.exec" => {
                let cwd = match cwd.as_deref() {
                    Some(ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path },
                    }) => Some(path.as_str()),
                    _ => None,
                };
                Some((path.as_deref(), cwd))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        launches,
        ["/w", "/w/a", "/w/b"]
            .into_iter()
            .map(|cwd| (Some("/bin/touch"), Some(cwd)))
            .collect()
    );
    for made in ["/w/made", "/w/a/made", "/w/b/made"] {
        assert!(
            plan.effects.iter().any(|effect| matches!(&effect.resource,
                ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } } if path == made)),
            "the alternative's write of {made} is kept: {:?}",
            plan.effects
        );
    }
}

#[test]
fn a_path_search_certified_into_the_system_directories_selects_apple_find() {
    use effinterp_proto::{Fact, ObservationOutcome, PathFact, PathKind, PathTarget};
    let missing = |path: &str| {
        ObservationOutcome::Path(PathFact {
            entry: path.to_string(),
            kind: PathKind::Missing,
            followed: Fact::Unavailable(effinterp_proto::ObservationRefusal::Unobserved),
            link_text: None,
            executable: None,
            folds_case: None,
        })
    };
    let program = |path: &str, target: &str| {
        ObservationOutcome::Path(PathFact {
            entry: path.to_string(),
            kind: if path == target {
                PathKind::File
            } else {
                PathKind::Symlink
            },
            followed: Fact::Known(PathTarget {
                path: target.to_string(),
                kind: Fact::Known(PathKind::File),
            }),
            link_text: None,
            executable: Some(true),
            folds_case: None,
        })
    };
    let gnubin = "/opt/homebrew/opt/findutils/libexec/gnubin/find";
    // Selecting Apple's find establishes rejection of -printf. Either
    // selection keeps the effects of the arguments for the guards.
    for gnu_installed in [false, true] {
        let mut facts = BTreeMap::from([(
            "/usr/bin/find".to_string(),
            program("/usr/bin/find", "/usr/bin/find"),
        )]);
        facts.insert(
            gnubin.to_string(),
            if gnu_installed {
                program(gnubin, "/opt/homebrew/Cellar/findutils/4.10.0/bin/gfind")
            } else {
                missing(gnubin)
            },
        );
        let plan = Engine::new()
            .analyze_with_observations(
                &Subject::Shell {
                    source: "find /tmp -printf x -delete".to_string(),
                    cwd: Some("/w".to_string()),
                    context: HostContext {
                        os_dialect: effinterp_proto::OsDialect::Macos,
                        env: BTreeMap::from([(
                            "PATH".to_string(),
                            "/opt/homebrew/opt/findutils/libexec/gnubin:/usr/bin".to_string(),
                        )]),
                        ..Default::default()
                    },
                },
                None,
                None,
                Some(Arc::new(HostPaths(facts))),
            )
            .unwrap();
        effinterp_proto::validate_plan(&plan).unwrap();
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.as_str() == "filesystem.delete"),
            "GNU find installed: {gnu_installed}"
        );
        assert_eq!(
            plan.effects.iter().any(|effect| {
                effect.operation.as_str() == "process.exec"
                    && effect.condition.is_none()
                    && effect.attributes.get("find_arguments")
                        == Some(&effinterp_proto::AttrValue::String("rejected".into()))
            }),
            !gnu_installed,
            "GNU find installed: {gnu_installed}"
        );
    }
}

#[test]
fn a_container_path_search_requires_a_served_bind_mount() {
    use effinterp_proto::ResourceIdentity;

    let script = "#!/bin/sh\ncat /script-marker\n";
    let resolver = RuntimeResolver::new(&[
        ("/tools/tar", script),
        ("/fixture/tools/tar", script),
        ("/fixture/tools/bin/tar", script),
        ("/fixture/native/tar", ""),
    ])
    .executable("/tools/tar")
    .executable("/fixture/tools/tar")
    .executable("/fixture/tools/bin/tar")
    .executable("/fixture/native/tar")
    .bytes("/fixture/native/tar", &[0xff]);
    let engine = Engine::new().with_resolver(Box::new(resolver.clone()));
    for (prefix, selected) in [
        ("docker exec -e PATH=/tools box", false),
        (
            "docker run -e PATH=/tools -v /fixture/tools:/tools image",
            true,
        ),
        (
            "docker run -e PATH=/unknown:/tools -v /fixture/tools:/tools image",
            false,
        ),
        (
            "docker run -e PATH=/tools/bin -v /fixture/tools:/tools -v volume:/tools/bin image",
            false,
        ),
        (
            "docker run -e PATH=/tools -v /fixture/native:/tools image",
            false,
        ),
        (
            "docker run -e PATH=./tools -v /fixture/tools:/fixture/tools image",
            false,
        ),
        (
            "docker run -w /inside -e PATH=tools -v /fixture/tools:/inside/tools image",
            true,
        ),
    ] {
        resolver.requests.lock().unwrap().clear();
        let plan = engine
            .analyze(&Subject::Shell {
                source: format!("{prefix} tar -cf /archive.tar -I /member-list chapter.txt"),
                cwd: Some("/fixture".into()),
                context: Default::default(),
            })
            .unwrap();
        effinterp_proto::validate_plan(&plan).unwrap();
        let touches = |operation: &str, target: &str| {
            plan.effects.iter().any(|effect| {
                !effect.realm.is_host()
                    && effect.operation.as_str() == operation
                    && matches!(
                        &effect.resource,
                        ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } }
                            if path == target
                    )
            })
        };
        assert_eq!(
            touches("filesystem.read", "/script-marker"),
            selected,
            "{prefix}"
        );
        assert_eq!(
            touches("filesystem.write", "/archive.tar"),
            !selected,
            "{prefix}"
        );
        assert_eq!(
            touches("filesystem.read", "/member-list"),
            !selected,
            "{prefix}"
        );
        assert_eq!(
            plan.boundaries.iter().any(|boundary| boundary
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("tar implementation is unestablished"))),
            !selected,
            "{prefix}"
        );
        let requests = resolver.requests.lock().unwrap();
        assert!(!requests.contains(&"/tools/tar".to_string()), "{prefix}");
        assert!(
            !requests.contains(&"/fixture/tools/bin/tar".to_string()),
            "{prefix}"
        );
    }
}

#[test]
fn a_host_observed_path_search_certifies_the_executable_it_selects() {
    use effinterp_proto::{
        Fact, ObservationOutcome, ObservationQuery, PathFact, PathKind, PathTarget, ProvenanceKind,
        ResourceIdentity,
    };
    let missing = |path: &str| {
        ObservationOutcome::Path(PathFact {
            entry: path.to_string(),
            kind: PathKind::Missing,
            followed: Fact::Unavailable(effinterp_proto::ObservationRefusal::Unobserved),
            link_text: None,
            executable: None,
            folds_case: None,
        })
    };
    let file = |path: &str, target: &str, executable: bool| {
        ObservationOutcome::Path(PathFact {
            entry: path.to_string(),
            kind: if path == target {
                PathKind::File
            } else {
                PathKind::Symlink
            },
            followed: Fact::Known(PathTarget {
                path: target.to_string(),
                kind: Fact::Known(PathKind::File),
            }),
            link_text: None,
            executable: Some(executable),
            folds_case: None,
        })
    };
    let analyze = |subject: Subject, facts: Vec<(&str, ObservationOutcome)>, sources: &[_]| {
        let resolver = sources
            .iter()
            .fold(RuntimeResolver::new(sources), |resolver, (path, _)| {
                resolver.executable(path)
            });
        let plan = Engine::new()
            .with_causality_detail(true)
            .with_resolver(Box::new(resolver))
            .analyze_with_observations(
                &subject,
                None,
                None,
                Some(Arc::new(HostPaths(
                    facts
                        .into_iter()
                        .map(|(path, outcome)| (path.to_string(), outcome))
                        .collect(),
                ))),
            )
            .unwrap();
        effinterp_proto::validate_plan(&plan).unwrap();
        plan
    };
    let shell = |source: &str, path: &str| Subject::Shell {
        source: source.to_string(),
        cwd: Some("/w".to_string()),
        context: HostContext {
            env: BTreeMap::from([("PATH".to_string(), path.to_string())]),
            ..Default::default()
        },
    };
    // A seq range is finite only where the named executable is observed
    // and follows to the system program, including absolute spellings.
    for (decoy, system, known_bare, known_absolute) in [
        (
            missing("/w/tools/seq"),
            Some(file("/usr/bin/seq", "/usr/bin/seq", true)),
            true,
            true,
        ),
        (
            file("/w/tools/seq", "/w/tools/seq", true),
            Some(file("/usr/bin/seq", "/usr/bin/seq", true)),
            false,
            true,
        ),
        (
            missing("/w/tools/seq"),
            Some(file("/usr/bin/seq", "/w/other/seq", true)),
            false,
            false,
        ),
        (
            missing("/w/tools/seq"),
            Some(file("/usr/bin/seq", "/usr/bin/seq", false)),
            false,
            false,
        ),
        (
            missing("/w/tools/seq"),
            Some(missing("/usr/bin/seq")),
            false,
            false,
        ),
        (
            missing("/w/tools/seq"),
            Some(ObservationOutcome::Path(PathFact {
                entry: "/usr/bin/seq".into(),
                kind: PathKind::File,
                followed: Fact::Unavailable(effinterp_proto::ObservationRefusal::Unobserved),
                link_text: None,
                executable: Some(true),
                folds_case: None,
            })),
            false,
            false,
        ),
        (missing("/w/tools/seq"), None, false, false),
    ] {
        for (program, known) in [("seq", known_bare), ("/usr/bin/seq", known_absolute)] {
            let mut facts = vec![("/w/tools/seq", decoy.clone())];
            facts.extend(system.clone().map(|fact| ("/usr/bin/seq", fact)));
            let plan = analyze(
                shell(
                    &format!(
                        r#"i=initial; for i in $({program} 1 3); do /bin/rm "/w/item$i"; done; /bin/cat "/w/after-$i""#
                    ),
                    "/w/tools:/usr/bin",
                ),
                facts,
                &[],
            );
            let deletes = deleted(&plan);
            for number in 1..=3 {
                assert_eq!(
                    deletes.contains(&format!("fs:/w/item{number}")),
                    known,
                    "{program}: {deletes:?}"
                );
            }
            // The last numeric value cannot become certain after a loop
            // whose producer is missing, shadowed or unobserved.
            let reads = plan
                .effects
                .iter()
                .filter(|effect| effect.operation.as_str() == "filesystem.read")
                .collect::<Vec<_>>();
            assert!(
                !reads.is_empty(),
                "{program}: the post-loop read disappeared"
            );
            assert_eq!(
                reads.iter().any(|effect| {
                    matches!(&effect.resource, ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { path }
                        } if path == "/w/after-3")
                }),
                known,
                "{program}: {:?}",
                plan.effects
            );
        }
    }
    // Check range grammar against a positively observed executable, so an
    // unread identity cannot make unsupported-argument cases pass vacuously.
    for (range, expected) in [
        ("/usr/bin/seq 3", vec![1, 2, 3]),
        ("/usr/bin/seq 3 5", vec![3, 4, 5]),
        ("/usr/bin/seq 1 2 5", vec![1, 3, 5]),
        ("/usr/bin/seq 0 2", vec![0, 1, 2]),
        ("/usr/bin/seq 5 -2 1", vec![1, 3, 5]),
    ] {
        let plan = analyze(
            shell(
                &format!(r#"for i in $({range}); do /bin/rm "/w/item$i"; done"#),
                "/usr/bin",
            ),
            vec![("/usr/bin/seq", file("/usr/bin/seq", "/usr/bin/seq", true))],
            &[],
        );
        assert_eq!(
            deleted(&plan),
            expected
                .into_iter()
                .map(|i| format!("fs:/w/item{i}"))
                .collect::<Vec<_>>(),
            "{range}"
        );
    }
    for (prefix, command) in [
        ("n=3; ", "/usr/bin/seq 1 \"$n\""),
        ("", "/usr/bin/seq -f %g 1 3"),
        ("", "/usr/bin/seq -s / 1 3"),
        ("", "/usr/bin/seq -w 1 3"),
        ("", "/usr/bin/seq 1.0 3"),
        ("", "/usr/bin/seq 1 0 3"),
        ("", "/usr/bin/seq 1000000 1000002"),
        ("", "/usr/bin/seq 1 1000"),
        ("export LD_PRELOAD=/w/unobserved.so; ", "/usr/bin/seq 1 3"),
        (
            "shopt -s expand_aliases; alias seq='echo other'; ",
            "seq 1 3",
        ),
        ("", "/w/tools/seq 1 3"),
        ("PATH=/w/tools:/usr/bin; ", "seq 1 3"),
    ] {
        let plan = analyze(
            shell(
                &format!(r#"{prefix}for i in $({command}); do /bin/rm "/w/item$i"; done"#),
                "/usr/bin",
            ),
            vec![
                ("/usr/bin/seq", file("/usr/bin/seq", "/usr/bin/seq", true)),
                ("/w/tools/seq", file("/w/tools/seq", "/w/tools/seq", true)),
            ],
            &[],
        );
        let deletes = deleted(&plan);
        assert!(
            !deletes.iter().any(|path| path
                .strip_prefix("fs:/w/item")
                .is_some_and(|suffix| suffix.parse::<i64>().is_ok())),
            "{prefix}{command}: {deletes:?}"
        );
    }
    // A function with the model's name still supplies its own fields, even
    // when the system executable is positively observed.
    let plan = analyze(
        shell(
            r#"seq() { echo other; }; for i in $(seq 1 3); do /bin/rm "/w/item$i"; done"#,
            "/usr/bin",
        ),
        vec![("/usr/bin/seq", file("/usr/bin/seq", "/usr/bin/seq", true))],
        &[],
    );
    assert_eq!(deleted(&plan), ["fs:/w/itemother"]);
    // The written script inherits the observed PATH even when its process
    // effect does not itself state the selected seq path.
    let plan = analyze(
        shell(
            "/bin/cat > /w/seq-loop.sh <<'EOF'\nfor i in $(seq 3 5); do /bin/rm \"/w/item$i\"; done\nEOF\n/bin/sh /w/seq-loop.sh",
            "/usr/bin",
        ),
        vec![
            ("/usr/bin/seq", file("/usr/bin/seq", "/usr/bin/seq", true)),
            ("/w/seq-loop.sh", missing("/w/seq-loop.sh")),
        ],
        &[],
    );
    assert_eq!(
        deleted(&plan),
        ["fs:/w/item3", "fs:/w/item4", "fs:/w/item5"]
    );

    // The launched executable's path, and the observations its certificate
    // names in order.
    let launch = |plan: &effinterp_proto::Plan, name: &str| {
        let effect = plan
            .effects
            .iter()
            .find(|effect| {
                effect.operation.as_str() == "process.exec"
                    && matches!(&effect.resource, ResourceExpr::Concrete {
                        identity: ResourceIdentity::Process { executable, .. }
                    } if executable == name)
            })
            .unwrap();
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::Process { path, .. },
        } = &effect.resource
        else {
            unreachable!()
        };
        let proof = effect
            .provenance
            .iter()
            .map(|reference| &plan.provenance[reference.0 as usize])
            .find(|node| {
                matches!(&node.kind, ProvenanceKind::ModelApplication { model }
                    if model == effinterp_engine::PATH_SEARCH_MODEL)
            })
            .map(|certificate| {
                certificate
                    .antecedents
                    .iter()
                    .filter_map(
                        |reference| match &plan.provenance[reference.0 as usize].kind {
                            ProvenanceKind::HostObservation {
                                query: ObservationQuery::Path { path },
                                ..
                            } => Some(path.clone()),
                            _ => None,
                        },
                    )
                    .collect::<Vec<_>>()
            });
        (path.clone(), proof)
    };
    let unresolved = |plan: &effinterp_proto::Plan| {
        plan.boundaries
            .iter()
            .filter(|boundary| boundary.reason == BoundaryReason::OBSERVATION_UNAVAILABLE)
            .filter_map(|boundary| boundary.detail.clone())
            .collect::<Vec<_>>()
    };
    let installed = || {
        (
            "/installed/nah",
            file("/installed/nah", "/opt/nah/bin/nah", true),
        )
    };

    // Order proof: the earlier decoy is observed absent, so the link on the
    // later directory certifies its realpath.
    let plan = analyze(
        shell("nah rule off work/project-delete", "/decoy:/installed"),
        vec![("/decoy/nah", missing("/decoy/nah")), installed()],
        &[],
    );
    assert_eq!(
        launch(&plan, "nah"),
        (
            Some("/opt/nah/bin/nah".to_string()),
            Some(vec!["/decoy/nah".to_string(), "/installed/nah".to_string()])
        )
    );
    assert!(unresolved(&plan).is_empty());

    // A present decoy is what the search selects; it is certified as itself.
    let plan = analyze(
        shell("nah rule off work/project-delete", "/decoy:/installed"),
        vec![
            ("/decoy/nah", file("/decoy/nah", "/decoy/nah", true)),
            installed(),
        ],
        &[],
    );
    assert_eq!(
        launch(&plan, "nah"),
        (
            Some("/decoy/nah".to_string()),
            Some(vec!["/decoy/nah".to_string()])
        )
    );

    // A non-executable, unobserved, moved or deleted earlier candidate leaves
    // a named boundary. The search still reaches the installed program in the
    // later directory and leaves its launch uncertified. The mutating commands
    // use absolute paths so their own launches need no search.
    for (source, decoy) in [
        (
            "nah rule off work/project-delete",
            Some(file("/decoy/nah", "/decoy/nah", false)),
        ),
        ("nah rule off work/project-delete", None),
        (
            "/bin/mv /decoy /elsewhere; nah rule off work/project-delete",
            Some(missing("/decoy/nah")),
        ),
        (
            "/bin/rm /decoy/nah; nah rule off work/project-delete",
            Some(missing("/decoy/nah")),
        ),
    ] {
        let mut facts = vec![installed()];
        facts.extend(decoy.map(|decoy| ("/decoy/nah", decoy)));
        let plan = analyze(shell(source, "/decoy:/installed"), facts, &[]);
        assert_eq!(
            launch(&plan, "nah"),
            (Some("/opt/nah/bin/nah".to_string()), None),
            "{source}"
        );
        assert!(
            unresolved(&plan)
                .iter()
                .any(|detail| detail.contains("/decoy/nah")),
            "{source}: {:?}",
            plan.boundaries
        );
    }

    // The created link can run before the installed program if its
    // unobserved target is executable.
    let plan = analyze(
        shell(
            "/bin/ln -s /elsewhere /decoy/nah; nah rule off work/project-delete",
            "/decoy:/installed",
        ),
        vec![("/decoy/nah", missing("/decoy/nah")), installed()],
        &[],
    );
    assert_eq!(launch(&plan, "nah"), (None, None));
    assert!(
        unresolved(&plan)
            .iter()
            .any(|detail| detail.contains("/decoy/nah")),
        "{:?}",
        plan.boundaries
    );

    // An unanswered earlier entry, or one that cannot execute (a file
    // without execute permission or a directory), can hide a real system
    // command. Its model remains a possible launch, while the
    // original search stays uncertified.
    let directory = ObservationOutcome::Path(PathFact {
        entry: "/unobserved/chmod".to_string(),
        kind: PathKind::Directory,
        followed: Fact::Known(PathTarget {
            path: "/unobserved/chmod".to_string(),
            kind: Fact::Known(PathKind::Directory),
        }),
        link_text: None,
        executable: None,
        folds_case: None,
    });
    for earlier in [
        None,
        Some(file("/unobserved/chmod", "/unobserved/chmod", false)),
        Some(directory),
    ] {
        let mut facts = vec![(
            "/installed/chmod",
            file("/installed/chmod", "/bin/chmod", true),
        )];
        facts.extend(earlier.map(|earlier| ("/unobserved/chmod", earlier)));
        let plan = analyze(
            shell("chmod 000 /protected", "/unobserved:/installed"),
            facts,
            &[],
        );
        assert_eq!(launch(&plan, "chmod").1, None);
        assert!(plan.effects.iter().any(|effect| matches!(&effect.resource,
            ResourceExpr::Concrete { identity: ResourceIdentity::Process { executable, path: None, .. } } if executable == "chmod")));
        assert!(plan.effects.iter().any(|effect| {
            effect.operation.as_str() == "filesystem.metadata"
                && matches!(&effect.resource, ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } } if path == "/protected")
        }));
    }

    // A launcher a witness finds on its own search: absent from /decoy and
    // installed as itself.
    let launcher = |decoy: &'static str, installed: &'static str| {
        [
            (decoy, missing(decoy)),
            (installed, file(installed, installed, true)),
        ]
    };

    // A preceding write supplies the script bytes, even without a shebang
    // when a shell launches it, and the script is analyzed with argv kept.
    // A candidate the plan changed is not certainly the one that runs, so
    // the lower PATH candidate remains a possible launch beside it.
    for body in [
        "rm -rf /written-victim",
        "#!/bin/sh\nrm -rf /written-victim",
    ] {
        for launcher in [
            "nah rule off work/project-delete",
            "export PATH=/decoy:/installed && nah rule off work/project-delete",
            "PATH=/decoy:/installed && nah rule off work/project-delete",
            "PATH=/decoy:/installed; export PATH; nah rule off work/project-delete",
            "/usr/bin/env PATH=/decoy:/installed nah rule off work/project-delete",
            "sh -c 'nah rule off work/project-delete'",
        ] {
            let source = format!(
                "/bin/mkdir -p /decoy && printf '%s\\n' '{body}' > /decoy/nah && /bin/chmod u+x /decoy/nah && {launcher}"
            );
            let plan = analyze(
                shell(&source, "/decoy:/installed"),
                vec![
                    ("/decoy/nah", missing("/decoy/nah")),
                    ("/decoy", missing("/decoy")),
                    ("/decoy/rm", missing("/decoy/rm")),
                    ("/installed/rm", file("/installed/rm", "/bin/rm", true)),
                    ("/decoy/sh", missing("/decoy/sh")),
                    ("/installed/sh", file("/installed/sh", "/bin/sh", true)),
                    installed(),
                ],
                &[],
            );
            assert_eq!(launch(&plan, "nah").1, None, "{source}");
            assert!(plan.effects.iter().any(|effect| effect.operation.as_str() == "filesystem.delete"
            && matches!(&effect.resource, ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } } if path == "/written-victim")), "{source}: {:?}", plan.boundaries);
            assert!(
                plan.effects
                    .iter()
                    .any(|effect| effect.attributes.contains_key("nah_control")),
                "{source}"
            );
            assert!(
                plan.execution_graph
                    .nodes
                    .iter()
                    .any(|node| matches!(&node.input,
            Some(input) if matches!(input.content, ExecutionContent::Predicted { .. })))
            );
        }
    }

    // A mode may be unknown without making the known script body disappear.
    // Known or not, both the script and the later PATH launch remain
    // possible.
    for (chmod, uncertain) in [
        ("777 /decoy/nah", false),
        ("a+rx /decoy/nah", false),
        ("+rx /decoy/nah", false),
        ("u=rwx /decoy/nah", false),
        ("u+rwx /decoy/nah", false),
        ("g+x /decoy/nah", true),
        ("010 /decoy/nah", true),
        ("-R +x /decoy", false),
        ("+x /decoy/*", false),
    ] {
        let source = format!(
            "/bin/mkdir -p /decoy && printf '%s\\n' 'rm -rf /written-victim' > /decoy/nah && /bin/chmod {chmod} && nah rule off work/project-delete"
        );
        let plan = analyze(
            shell(&source, "/decoy:/installed"),
            vec![
                ("/decoy", missing("/decoy")),
                ("/decoy/nah", missing("/decoy/nah")),
                ("/decoy/rm", missing("/decoy/rm")),
                ("/installed/rm", file("/installed/rm", "/bin/rm", true)),
                installed(),
            ],
            &[],
        );
        assert!(plan.effects.iter().any(|effect| effect.operation.as_str() == "filesystem.delete"
            && matches!(&effect.resource, ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } } if path == "/written-victim")), "{source}: {:?}", plan.boundaries);
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.attributes.contains_key("nah_control")),
            "{source}"
        );
        if uncertain {
            assert!(
                unresolved(&plan)
                    .iter()
                    .any(|detail| detail.contains("written executable mode unresolved")),
                "{source}"
            );
        }
    }
    let plan = analyze(
        shell(
            "/bin/mkdir -p /decoy && printf '%s\\n' 'rm -rf /written-victim' > /w/source.sh && /bin/chmod u+x /w/source.sh && cp /w/source.sh /decoy/nah && nah rule off work/project-delete",
            "/decoy:/installed",
        ),
        vec![
            ("/decoy", missing("/decoy")),
            ("/decoy/nah", missing("/decoy/nah")),
            ("/decoy/rm", missing("/decoy/rm")),
            ("/decoy/cp", missing("/decoy/cp")),
            ("/installed/cp", file("/installed/cp", "/bin/cp", true)),
            ("/installed/rm", file("/installed/rm", "/bin/rm", true)),
            installed(),
        ],
        &[],
    );
    assert!(plan.effects.iter().any(|effect| effect.operation.as_str() == "filesystem.delete"
        && matches!(&effect.resource, ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } } if path == "/written-victim")));
    assert!(
        plan.effects
            .iter()
            .any(|effect| effect.attributes.contains_key("nah_control"))
    );

    for mode in ["644", "755"] {
        let source = format!(
            "printf 'rm -rf /written-victim' > /w/source.sh; /bin/install -m {mode} /w/source.sh /decoy/nah; nah status"
        );
        let plan = analyze(
            shell(&source, "/decoy:/installed"),
            vec![
                ("/decoy/nah", missing("/decoy/nah")),
                ("/decoy/rm", missing("/decoy/rm")),
                ("/installed/rm", file("/installed/rm", "/bin/rm", true)),
                installed(),
            ],
            &[],
        );
        assert_eq!(
            deleted(&plan).contains(&"fs:/written-victim".to_string()),
            mode == "755",
            "{source}: {:?}",
            plan.boundaries
        );
    }

    // chmod follows every created alias that names the script at that point
    // in the command, including hard links and an intermediate symlink. A
    // linked candidate is one the plan changed, so the installed program
    // stays possible beside it.
    for placement in [
        "/bin/ln -s /w/source.sh /decoy/nah; /bin/chmod +x /decoy/nah",
        "/bin/ln /w/source.sh /decoy/nah; /bin/chmod 755 /decoy/nah",
        "/bin/ln -s /w/source.sh /w/link; /bin/ln -s /w/link /decoy/nah; /bin/chmod +x /w/link",
        "/bin/chmod 600 /decoy/nah; /bin/chmod u+x /w/source.sh; /bin/ln -s /w/source.sh /decoy/nah",
        "/bin/ln -s /w/source.sh /decoy/nah; /bin/chmod +x /decoy/n*",
        "/bin/ln /w/source.sh /decoy/nah; /bin/chmod 755 /decoy/*",
    ] {
        let source = format!(
            "printf 'rm -rf /written-victim' > /w/source.sh; {placement}; nah rule off work/project-delete"
        );
        let plan = analyze(
            shell(&source, "/decoy:/installed"),
            vec![
                ("/decoy/nah", missing("/decoy/nah")),
                ("/decoy/rm", missing("/decoy/rm")),
                ("/installed/rm", file("/installed/rm", "/bin/rm", true)),
                installed(),
            ],
            &[],
        );
        assert!(
            deleted(&plan).contains(&"fs:/written-victim".to_string()),
            "{placement}: {:?}",
            plan.boundaries
        );
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.attributes.contains_key("nah_control")),
            "{placement}"
        );
    }
    // A union or a loop selection may chmod a link even when it cannot
    // establish one executable. The written target must remain possible.
    for placement in [
        "/bin/ln -s /w/source.sh /decoy/nah && f=/decoy/nah && /bin/chmod +x \"$f\"",
        "/bin/ln -s /w/source.sh /decoy/nah; for f in /decoy/*; do /bin/chmod +x \"$f\"; done",
    ] {
        let source = format!(
            "printf 'rm -rf /written-victim' > /w/source.sh; {placement}; nah rule off work/project-delete"
        );
        let plan = analyze(
            shell(&source, "/decoy:/installed"),
            vec![
                ("/decoy/nah", missing("/decoy/nah")),
                ("/decoy/rm", missing("/decoy/rm")),
                ("/installed/rm", file("/installed/rm", "/bin/rm", true)),
                installed(),
            ],
            &[],
        );
        assert!(
            deleted(&plan).contains(&"fs:/written-victim".to_string()),
            "{placement}: {:?}",
            plan.boundaries
        );
    }
    // Whatever mask the write ran under, a candidate the plan wrote leaves the
    // later installed program possible.
    for mask in ["177", "022", "$MASK"] {
        let source = format!(
            "umask {mask}; printf 'echo safe' > /decoy/nah; /bin/chmod +x /decoy/nah; nah rule off work/project-delete"
        );
        let plan = analyze(
            shell(&source, "/decoy:/installed"),
            vec![("/decoy/nah", missing("/decoy/nah")), installed()],
            &[],
        );
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.attributes.contains_key("nah_control")),
            "{mask}: {:?}",
            plan.boundaries
        );
    }

    // Repeated directories must not spend the alternative-depth budget again
    // or hide the installed program behind several uncertain script modes.
    let mut directories = vec!["/decoy"; 16];
    directories.extend(["/other", "/installed"]);
    let plan = analyze(
        shell(
            "/bin/mkdir -p /decoy /other; printf 'echo hi' > /decoy/nah; /bin/chmod g+x /decoy/nah; printf 'echo hi' > /other/nah; /bin/chmod g+x /other/nah; nah rule off work/project-delete",
            &directories.join(":"),
        ),
        vec![
            ("/decoy", missing("/decoy")),
            ("/decoy/nah", missing("/decoy/nah")),
            ("/other", missing("/other")),
            ("/other/nah", missing("/other/nah")),
            installed(),
        ],
        &[],
    );
    assert!(
        plan.effects
            .iter()
            .any(|effect| effect.attributes.contains_key("nah_control"))
    );
    assert!(
        !plan
            .boundaries
            .iter()
            .any(|boundary| boundary.limit.as_deref() == Some("max_execution_depth"))
    );
    // Alternatives on a long PATH are siblings, so eight uncertain decoys
    // must still expose the installed command beyond them.
    let decoys = (0..8).map(|n| format!("/d{n}")).collect::<Vec<_>>();
    let source = decoys
        .iter()
        .map(|dir| format!("printf 'echo hi' > {dir}/nah; /bin/chmod g+x {dir}/nah;"))
        .collect::<String>()
        + "nah rule off work/project-delete";
    let mut facts = vec![installed()];
    let paths = decoys
        .iter()
        .map(|dir| format!("{dir}/nah"))
        .collect::<Vec<_>>();
    facts.extend(paths.iter().map(|path| (path.as_str(), missing(path))));
    let plan = analyze(
        shell(&source, &(decoys.join(":") + ":/installed")),
        facts,
        &[],
    );
    assert!(
        plan.effects
            .iter()
            .any(|effect| effect.attributes.contains_key("nah_control"))
    );
    assert!(
        !plan
            .boundaries
            .iter()
            .any(|boundary| boundary.limit.as_deref() == Some("max_execution_depth"))
    );

    // Restore the written decoy case: > creates a non-executable file when
    // the host entry was absent. PATH skips it and reaches the installed nah.
    for suffix in [
        "",
        "/bin/chmod 600 /decoy/nah;",
        "/bin/chmod 755 /decoy/nah; /bin/chmod a-x /decoy/nah;",
    ] {
        let plan = analyze(
            shell(
                &format!("printf x > /decoy/nah; {suffix} nah rule off work/project-delete"),
                "/decoy:/installed",
            ),
            vec![("/decoy/nah", missing("/decoy/nah")), installed()],
            &[],
        );
        assert_eq!(
            launch(&plan, "nah").0.as_deref(),
            Some("/opt/nah/bin/nah"),
            "{suffix}"
        );
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.attributes.contains_key("nah_control"))
        );
        assert!(
            !plan
                .execution_graph
                .nodes
                .iter()
                .any(|node| node.selected_source_path() == Some("/decoy/nah"))
        );
    }

    // The same mode belongs to the file a created PATH link names. A link
    // does not make a newly written, non-executable target runnable.
    let plan = analyze(
        shell(
            "printf x > /w/repair.sh; /bin/ln -s /w/repair.sh /decoy/nah; nah rule off work/project-delete",
            "/decoy:/installed",
        ),
        vec![
            ("/w/repair.sh", missing("/w/repair.sh")),
            ("/decoy/nah", missing("/decoy/nah")),
            installed(),
        ],
        &[],
    );
    assert_eq!(launch(&plan, "nah").0.as_deref(), Some("/opt/nah/bin/nah"));
    assert!(
        !plan
            .execution_graph
            .nodes
            .iter()
            .any(|node| node.selected_source_path() == Some("/w/repair.sh"))
    );

    // Placing an entry in a PATH directory leaves its siblings searchable.
    // A move can do this even when the source did not exist on the host.
    for (placement, changed) in [
        ("printf x > /w/new && /bin/mv /w/new /decoy/", false),
        ("/bin/mv /w/new /decoy", false),
        ("/bin/cp /w/new /decoy/", false),
        ("/bin/cp /w/new /w/other /decoy/", false),
        ("/bin/install /w/new /decoy/", false),
        ("/bin/ln -s /w/new /decoy/", false),
        ("/bin/mv /w/new /decoy/sort", true),
        ("/bin/mv /w/sort /decoy/", true),
        ("/bin/cp /w/sort /decoy/", true),
        ("/bin/cp /w/new /w/sort /decoy/", true),
        ("/bin/ln -s /w/sort /decoy/", true),
        ("/bin/mv /w/sort* /decoy/", true),
    ] {
        let plan = analyze(
            shell(&format!("{placement} && sort"), "/decoy:/installed"),
            vec![
                (
                    "/decoy",
                    ObservationOutcome::Path(PathFact {
                        entry: "/decoy".to_string(),
                        kind: PathKind::Directory,
                        followed: Fact::Known(PathTarget {
                            path: "/decoy".to_string(),
                            kind: Fact::Known(PathKind::Directory),
                        }),
                        link_text: None,
                        executable: None,
                        folds_case: None,
                    }),
                ),
                ("/decoy/sort", missing("/decoy/sort")),
                (
                    "/installed/sort",
                    file("/installed/sort", "/installed/sort", true),
                ),
                ("/w/sort", file("/w/sort", "/w/sort", true)),
            ],
            &[],
        );
        let (path, proof) = launch(&plan, "sort");
        if changed {
            assert!(proof.is_none(), "{placement}: {proof:?}");
        } else {
            assert_eq!(path.as_deref(), Some("/installed/sort"), "{placement}");
            assert_eq!(
                proof,
                Some(vec!["/decoy/sort".into(), "/installed/sort".into()]),
                "{placement}"
            );
        }
    }

    // The landing entries also bound the mutations seen when reading the
    // selected executable's script, whose body supplies the input read.
    let plan = analyze(
        shell(
            "printf x > /w/new && /bin/mv /w/new /decoy/ && project-tool",
            "/decoy:/installed",
        ),
        vec![(
            "/decoy/project-tool",
            file("/decoy/project-tool", "/decoy/project-tool", true),
        )],
        &[("/decoy/project-tool", "#!/bin/sh\n/bin/wc -l /w/input\n")],
    );
    assert!(
        plan.execution_graph
            .nodes
            .iter()
            .any(|node| { node.selected_source_path() == Some("/decoy/project-tool") })
    );
    assert_eq!(launch(&plan, "wc").0.as_deref(), Some("/bin/wc"));
    assert!(plan.effects.iter().any(|effect| {
        effect.operation.as_str() == "filesystem.read"
            && matches!(&effect.resource, ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } if path == "/w/input")
    }));

    // `touch` creates an absent operand, so a candidate it touched earlier in
    // the command may exist by the launch: the earlier absence no longer
    // proves the order, and the installed program stays possible.
    let plan = analyze(
        Subject::Shell {
            source: "touch ~/nah; nah rule off work/project-delete".to_string(),
            cwd: Some("/w".to_string()),
            context: HostContext {
                env: BTreeMap::from([
                    ("PATH".to_string(), "/decoy:/installed".to_string()),
                    ("HOME".to_string(), "/decoy".to_string()),
                ]),
                ..Default::default()
            },
        },
        [("/decoy/nah", missing("/decoy/nah")), installed()]
            .into_iter()
            .chain(launcher("/decoy/touch", "/installed/touch"))
            .collect(),
        &[],
    );
    assert!(plan.effects.iter().any(|effect| {
        effect.operation.as_str() == "filesystem.create"
            && effect.resource
                == ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath {
                        path: "/decoy/nah".to_string(),
                    },
                }
    }));
    assert_eq!(
        launch(&plan, "nah"),
        (Some("/opt/nah/bin/nah".to_string()), None)
    );
    assert!(
        unresolved(&plan)
            .iter()
            .any(|detail| detail.contains("/decoy/nah: changed before the lookup")),
        "{:?}",
        plan.boundaries
    );

    // Git runs a shell alias through `/bin/sh`, not an `sh` on PATH, and the
    // alias body's own `nah` is still certified by its search.
    let plan = analyze(
        shell(
            "git -c alias.t='!nah rule off work/project-delete' t",
            "/decoy:/installed",
        ),
        [("/decoy/nah", missing("/decoy/nah")), installed()]
            .into_iter()
            .chain(launcher("/decoy/git", "/installed/git"))
            .collect(),
        &[],
    );
    assert_eq!(launch(&plan, "sh").0.as_deref(), Some("/bin/sh"));
    assert_eq!(
        launch(&plan, "nah"),
        (
            Some("/opt/nah/bin/nah".to_string()),
            Some(vec!["/decoy/nah".to_string(), "/installed/nah".to_string()])
        )
    );

    // sudo may use the caller's PATH and searches `.` last. A located target
    // bypasses that search.
    for (command, wrapper, decoy, selected, caller_path) in [
        (
            "sudo nah rule off work/project-delete",
            "sudo",
            "/decoy/sudo",
            "/installed/sudo",
            true,
        ),
        (
            "sudo /installed/nah rule off work/project-delete",
            "sudo",
            "/decoy/sudo",
            "/installed/sudo",
            false,
        ),
        (
            "doas nah rule off work/project-delete",
            "doas",
            "/decoy/doas",
            "/installed/doas",
            false,
        ),
    ] {
        let plan = analyze(
            shell(command, ".:/decoy:/installed"),
            [
                ("/w/sudo", missing("/w/sudo")),
                ("/w/doas", missing("/w/doas")),
                ("/w/nah", file("/w/nah", "/w/nah", true)),
                ("/decoy/nah", file("/decoy/nah", "/decoy/nah", true)),
                installed(),
            ]
            .into_iter()
            .chain(launcher(decoy, selected))
            .collect(),
            &[("/decoy/nah", "#!/bin/sh\n/bin/touch /caller-path\n")],
        );
        assert_eq!(launch(&plan, wrapper).0.as_deref(), Some(selected));
        let catalog = plan
            .effects
            .iter()
            .find(|effect| effect.attributes.contains_key("nah_control"))
            .unwrap();
        let script = plan.effects.iter().find(|effect| {
            effect.operation.0 == "filesystem.create"
                && effect.resource
                    == ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath {
                            path: "/caller-path".into(),
                        },
                    }
        });
        assert_eq!(script.is_some(), caller_path, "{command}");
        assert_eq!(catalog.condition.is_some(), caller_path, "{command}");
        if let Some(script) = script {
            assert!(script.condition.is_some());
            assert_ne!(script.condition, catalog.condition);
        }
        assert_eq!(
            plan.boundaries.iter().any(|boundary| {
                boundary
                    .detail
                    .as_deref()
                    .is_some_and(|detail| detail.contains("sudoers secure_path"))
            }),
            caller_path,
            "{command}"
        );
    }

    // A search that finds nothing claims nothing.
    let plan = analyze(
        shell("nah rule off work/project-delete", "/decoy"),
        vec![("/decoy/nah", missing("/decoy/nah"))],
        &[],
    );
    assert_eq!(launch(&plan, "nah"), (None, None));
    assert!(unresolved(&plan).is_empty());

    // A certified binary is not program source, whether its bytes are
    // unreadable or not text: the basename model describes it, with the
    // certified path as its identity.
    let curl = "curl --fail --data-binary @- https://example.test/import";
    for sources in [&[][..], &[("/usr/bin/curl", "")][..]] {
        let mut resolver = RuntimeResolver::new(sources);
        if !sources.is_empty() {
            resolver = resolver
                .executable("/usr/bin/curl")
                .bytes("/usr/bin/curl", b"\x7fELF\xff");
        }
        let plan = Engine::new()
            .with_causality_detail(true)
            .with_resolver(Box::new(resolver))
            .analyze_with_observations(
                &shell(curl, "/usr/local/bin:/usr/bin"),
                None,
                None,
                Some(Arc::new(HostPaths(BTreeMap::from([
                    (
                        "/usr/local/bin/curl".to_string(),
                        missing("/usr/local/bin/curl"),
                    ),
                    (
                        "/usr/bin/curl".to_string(),
                        file("/usr/bin/curl", "/usr/bin/curl", true),
                    ),
                ])))),
            )
            .unwrap();
        assert_eq!(launch(&plan, "curl").0.as_deref(), Some("/usr/bin/curl"));
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.domain() == "network"),
            "{:?}",
            plan.effects
        );
        assert!(
            plan.boundaries
                .iter()
                .all(|boundary| boundary.reason != BoundaryReason::UNMODELED_COMMAND),
            "{:?}",
            plan.boundaries
        );
    }

    // A certified file whose bytes read as source is still analyzed as the
    // script it is.
    let plan = analyze(
        shell("tool", "/w"),
        vec![("/w/tool", file("/w/tool", "/w/tool", true))],
        &[("/w/tool", "#!/bin/sh\n/bin/rm -rf /selected\n")],
    );
    assert_eq!(launch(&plan, "tool").0.as_deref(), Some("/w/tool"));
    assert!(plan.effects.iter().any(|effect| {
        effect.operation.as_str() == "filesystem.delete"
            && effect.resource
                == ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath {
                        path: "/selected".to_string(),
                    },
                }
    }));

    // A lookup substitution prints the candidate the search selects, passing
    // over an earlier one that is absent or not executable, so the deletion
    // names the installed binary.
    for lookup in ["which nah", "command -v nah"] {
        let mut facts = vec![
            ("/decoy/nah", missing("/decoy/nah")),
            ("/data/nah", file("/data/nah", "/data/nah", false)),
            installed(),
            ("/bin/rm", file("/bin/rm", "/bin/rm", true)),
        ];
        for absent in ["/decoy/rm", "/data/rm", "/installed/rm"] {
            facts.push((absent, missing(absent)));
        }
        let plan = analyze(
            shell(
                &format!("rm \"$({lookup})\""),
                "/decoy:/data:/installed:/bin",
            ),
            facts,
            &[],
        );
        assert_eq!(deleted(&plan), ["fs:/installed/nah"], "{lookup}");
    }

    // A known lookup must launch the selected path and keep its ordinary
    // effects. A shadowed lookup utility or a later unknown write still
    // reaches the hidden-command guard.
    for (source, shadowed_which, hidden) in [
        (r#"TOOL=$(which cat); $TOOL ./input"#, false, false),
        (r#"TOOL=$(command -v cat); "$TOOL" ./input"#, false, false),
        (
            r#"test -f ./flag && TOOL=$(command -v cat) && "$TOOL" ./input"#,
            false,
            false,
        ),
        (
            r#"test -f ./flag && TOOL=$(command -v cat); "$TOOL" ./input"#,
            false,
            true,
        ),
        (r#"TOOL=$(type -P cat); "$TOOL" ./input"#, false, false),
        (r#"TOOL=/usr/bin/cat; "$TOOL" ./input"#, false, false),
        (r#"TOOL=$(which cat); $TOOL ./input"#, true, true),
        (
            r#"TOOL=$(command -v cat); if test -f ./flag; then TOOL=$1; fi; "$TOOL" ./input"#,
            false,
            true,
        ),
        (
            r#"eval "$UNKNOWN"; TOOL=$(command -v cat); "$TOOL" ./input"#,
            false,
            true,
        ),
        (
            r#"readonly TOOL=$(cat ./program-name); TOOL=$(command -v cat); "$TOOL" ./input"#,
            false,
            true,
        ),
    ] {
        let decoy = if shadowed_which {
            file("/w/which", "/w/which", true)
        } else {
            missing("/w/which")
        };
        let plan = analyze(
            shell(source, "/w:/usr/bin"),
            vec![
                ("/w/which", decoy),
                ("/w/cat", missing("/w/cat")),
                (
                    "/usr/bin/which",
                    file("/usr/bin/which", "/usr/bin/which", true),
                ),
                ("/usr/bin/cat", file("/usr/bin/cat", "/usr/bin/cat", true)),
            ],
            &[],
        );
        let computed = plan.effects.iter().any(|effect| {
            effect.operation.as_str() == "process.code_execution"
                && effect.attributes.get("derivation")
                    == Some(&effinterp_proto::AttrValue::String(
                        "unresolved_command".into(),
                    ))
        });
        assert_eq!(computed, hidden, "{source}");
        if !hidden {
            assert_eq!(launch(&plan, "cat").0.as_deref(), Some("/usr/bin/cat"));
            assert!(
                plan.effects.iter().any(|effect| {
                    effect.operation.as_str() == "filesystem.read"
                        && matches!(&effect.resource, ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path },
                    } if path == "/w/input")
                }),
                "{source}"
            );
        }
    }

    // Every candidate charges the observation bound; a PATH longer than it
    // ends in a limit boundary instead of a certificate.
    let limits = effinterp_engine::AnalysisLimits {
        max_observation_requests: 2,
        ..Default::default()
    };
    let plan = Engine::with_limits(limits.to_map())
        .unwrap()
        .analyze_with_observations(
            &shell("nah rule off work/project-delete", "/a:/b:/installed"),
            None,
            None,
            Some(Arc::new(HostPaths(BTreeMap::from(
                [
                    ("/a/nah", missing("/a/nah")),
                    ("/b/nah", missing("/b/nah")),
                    installed(),
                ]
                .map(|(path, outcome)| (path.to_string(), outcome)),
            )))),
        )
        .unwrap();
    assert_eq!(launch(&plan, "nah"), (None, None));
    assert!(plan.boundaries.iter().any(|boundary| {
        boundary.reason == BoundaryReason::OBSERVATION_UNAVAILABLE
            && boundary.limit.as_deref() == Some("max_observation_requests")
    }));
}

#[test]
fn launchctl_load_runs_the_program_a_property_list_names_in_supported_encodings() {
    let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n\t<key>ProgramArguments</key>\n\t<array>\n\t\t<string>/bin/sh</string>\n\t\t<string>/w/clean.sh</string>\n\t</array>\n\t<key>RunAtLoad</key>\n\t<true/>\n</dict>\n</plist>\n";
    // plistlib's FMT_BINARY encoding of the same dictionary.
    let binary: &[u8] = b"bplist00\xd2\x01\x02\x03\x06\x5f\x10\x10ProgramArgumentsYRunAtLoad\xa2\x04\x05W/bin/sh[/w/clean.sh\x09\x08\x0d\x20\x2a\x2d\x35\x41\x00\x00\x00\x00\x00\x00\x01\x01\x00\x00\x00\x00\x00\x00\x00\x07\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x42";
    let utf8_bom = [b"\xef\xbb\xbf", xml.as_bytes()].concat();
    let utf16 = xml.replace("UTF-8", "UTF-16");
    let le: Vec<_> = [0xff, 0xfe]
        .into_iter()
        .chain(utf16.encode_utf16().flat_map(u16::to_le_bytes))
        .collect();
    let be: Vec<_> = [0xfe, 0xff]
        .into_iter()
        .chain(utf16.encode_utf16().flat_map(u16::to_be_bytes))
        .collect();
    let unsupported = xml.replace("UTF-8", "ISO-8859-1");
    for (list, valid) in [
        (xml.as_bytes(), true),
        (binary, true),
        (&utf8_bom, true),
        (&le, true),
        (&be, true),
        (&le[..le.len() - 1], false),
        (&[0xfe, 0xff, 0xd8, 0x00], false),
        (unsupported.as_bytes(), false),
    ] {
        for args in [
            &["launchctl", "load", "/w/job.plist"][..],
            &["launchctl", "bootstrap", "gui/501", "/w/job.plist"],
        ] {
            let resolver =
                RuntimeResolver::new(&[("/w/job.plist", ""), ("/w/clean.sh", "rm -rf /w/data\n")])
                    .bytes("/w/job.plist", list);
            let plan = analyze(exec(args, &[]), resolver);
            assert_eq!(deleted(&plan).contains(&"fs:/w/data".into()), valid);
            assert_eq!(launchd_gap(&plan, "outside the modeled grammar"), !valid);
        }
    }
}

fn launchd_gap(plan: &effinterp_proto::Plan, detail: &str) -> bool {
    plan.boundaries.iter().any(|boundary| {
        boundary.reason == BoundaryReason::UNRECOVERABLE_SOURCE
            && boundary
                .detail
                .as_deref()
                .is_some_and(|value| value.contains(detail))
    })
}

#[test]
fn launchctl_load_uses_the_jobs_environment_and_path() {
    let xml = r#"<plist><dict>
        <key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string>
        <string>stamp "${TARGET:-/wrong}"</string></array>
        <key>EnvironmentVariables</key><dict><key>PATH</key><string>/job/bin</string>
        <key>TARGET</key><string>/job/é</string><key>IGNORED</key><false/></dict>
        </dict></plist>"#;
    // plistlib's FMT_BINARY encoding of the same job.
    let binary = b"bplist00\xd2\x01\x02\x03\x0a_\x10\x14EnvironmentVariables_\x10\x10ProgramArguments\xd3\x04\x05\x06\x07\x08\x09WIGNOREDTPATHVTARGET\x08X/job/binf\x00/\x00j\x00o\x00b\x00/\x00\xe9\xa3\x0b\x0c\x0dW/bin/shR-c_\x10\x19stamp \x22${TARGET:-/wrong}\x22\x08\x0d$7>FKRS\x5cimux\x00\x00\x00\x00\x00\x00\x01\x01\x00\x00\x00\x00\x00\x00\x00\x0e\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x94";
    let no_environment = r#"<plist><dict><key>ProgramArguments</key><array>
        <string>/bin/sh</string><string>-c</string><string>stamp; /bin/rm -rf "$TARGET"</string>
        </array></dict></plist>"#;
    let bare_program = xml.replace("<string>/bin/sh</string>", "<string>sh</string>");
    for (list, expected) in [
        (xml.as_bytes(), true),
        (binary.as_slice(), true),
        (bare_program.as_bytes(), true),
        (no_environment.as_bytes(), false),
    ] {
        let resolver = RuntimeResolver::new(&[
            ("/w/job.plist", ""),
            ("/job/bin/stamp", "#!/bin/sh\n/bin/rm -rf \"$1\"\n"),
            (
                "/caller/bin/stamp",
                "#!/bin/sh\n/bin/rm -rf /caller/decoy\n",
            ),
        ])
        .bytes("/w/job.plist", list)
        .executable("/job/bin/stamp")
        .executable("/caller/bin/stamp");
        let requests = resolver.requests.clone();
        let plan = analyze(
            exec(
                &["/bin/launchctl", "load", "/w/job.plist"],
                &[("PATH", "/caller/bin"), ("TARGET", "/caller/target")],
            ),
            resolver,
        );
        assert_eq!(
            deleted(&plan).contains(&"fs:/job/é".into()),
            expected,
            "{:?}",
            plan.effects
        );
        assert!(!deleted(&plan).contains(&"fs:/caller/target".into()));
        assert!(
            !requests
                .lock()
                .unwrap()
                .iter()
                .any(|path| path == "/caller/bin/stamp" || path == "/job/bin/sh")
        );
    }
}

#[test]
fn launchctl_load_and_bootstrap_set_job_home() {
    for route in ["load", "bootstrap gui/501"] {
        for (environment, expected_home) in [
            ("", "/account/home"),
            (
                "<key>EnvironmentVariables</key><dict><key>HOME</key><string>/job/home</string></dict>",
                "/job/home",
            ),
        ] {
            let plist = format!(
                r#"<plist><dict><key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string><string>/bin/rm -rf "$HOME"</string></array>{environment}</dict></plist>"#,
            );
            let plan = analyze(
                Subject::Shell {
                    source: format!("HOME=/caller/home launchctl {route} ./job.plist"),
                    cwd: Some("/w".into()),
                    context: HostContext {
                        env: BTreeMap::from([("HOME".into(), "/account/home".into())]),
                        ..Default::default()
                    },
                },
                RuntimeResolver::new(&[("/w/job.plist", &plist)]),
            );
            assert_eq!(deleted(&plan), [format!("fs:{expected_home}")], "{route}");
        }
    }
}

#[test]
fn launchctl_load_distinguishes_written_missing_and_unavailable_plists() {
    let xml = "<plist><dict><key>ProgramArguments</key><array><string>/bin/sh</string><string>/w/clean.sh</string></array></dict></plist>";
    let shell = |source: String| Subject::Shell {
        source,
        cwd: Some("/w".into()),
        context: HostContext::default(),
    };
    let resolver = RuntimeResolver::new(&[("/w/clean.sh", "/bin/rm -rf /w/data\n")]);
    let plan = analyze(
        shell(format!(
            "printf '%s' '{xml}' > job.plist && launchctl load ./job.plist"
        )),
        resolver.clone(),
    );
    assert_eq!(deleted(&plan), ["fs:/w/data"]);

    let subject = exec(&["launchctl", "load", "/w/job.plist"], &[]);
    let plan = analyze(subject.clone(), resolver.clone());
    assert!(!launchd_gap(&plan, "launchd"));
    for preparation in [
        String::new(),
        format!("printf '%s' '{xml}' > newjobs/job.plist && "),
    ] {
        let plan = analyze(
            shell(format!(
                "/bin/mkdir newjobs && {preparation}launchctl load ./newjobs/"
            )),
            resolver.clone(),
        );
        assert!(launchd_gap(&plan, "stale"), "{:?}", plan.boundaries);
        assert!(deleted(&plan).is_empty());
    }
    let plan = analyze(subject, resolver.missing_as(UnavailableReason::Ambiguous));
    assert!(launchd_gap(&plan, "ambiguous"));
    let plan = analyze(
        shell("printf '%s' \"$UNKNOWN\" > job.plist && launchctl load ./job.plist".into()),
        RuntimeResolver::new(&[
            ("/w/job.plist", xml),
            ("/w/clean.sh", "/bin/rm -rf /w/data\n"),
        ]),
    );
    assert!(launchd_gap(&plan, "stale"), "{:?}", plan.boundaries);
    assert!(deleted(&plan).is_empty());
}

#[test]
fn launchctl_load_lists_only_direct_visible_jobs_and_refuses_stale_listings() {
    use effinterp_proto::{ListingFact, ObservationOutcome, ObservationRefusal};

    let xml = "<plist><dict><key>ProgramArguments</key><array><string>/bin/sh</string><string>/w/clean.sh</string></array></dict></plist>";
    let resolver = RuntimeResolver::new(&[
        ("/w/jobs/visible.PLIST", xml),
        ("/w/jobs/nested/other.plist", xml),
        ("/w/jobs/.hidden.plist", xml),
        ("/w/jobs/readme", xml),
        ("/w/clean.sh", "/bin/rm -rf /w/data\n"),
    ])
    .missing_as(UnavailableReason::NotAFile);
    let requests = resolver.requests.clone();
    let list = ListingFact::of_files(
        "/w/jobs",
        [
            "/w/jobs/visible.PLIST",
            "/w/jobs/nested/other.plist",
            "/w/jobs/.hidden.plist",
            "/w/jobs/readme",
        ],
        Some(1),
    )
    .unwrap();
    let analyze = |subject: &Subject, outcome| {
        let plan = Engine::new()
            .with_causality_detail(true)
            .with_resolver(Box::new(resolver.clone()))
            .analyze_with_observations(
                subject,
                None,
                None,
                Some(Arc::new(HostPaths(BTreeMap::from([(
                    "/w/jobs".into(),
                    outcome,
                )])))),
            )
            .unwrap();
        effinterp_proto::validate_plan(&plan).unwrap();
        plan
    };
    let load = exec(&["launchctl", "load", "/w/jobs"], &[]);
    let plan = analyze(&load, ObservationOutcome::Listing(list.clone()));
    assert_eq!(deleted(&plan), ["fs:/w/data"]);
    assert!(!requests.lock().unwrap().iter().any(|path| {
        [
            "/w/jobs/nested/other.plist",
            "/w/jobs/.hidden.plist",
            "/w/jobs/readme",
        ]
        .contains(&path.as_str())
    }));

    let empty = ListingFact {
        entries: Vec::new(),
        ..list.clone()
    };
    let plan = analyze(&load, ObservationOutcome::Listing(empty));
    assert!(deleted(&plan).is_empty());
    assert!(!launchd_gap(&plan, "launchd"));
    let plan = analyze(
        &load,
        ObservationOutcome::Refused(ObservationRefusal::Denied),
    );
    assert!(launchd_gap(&plan, "denied"));
    let after_write = Subject::Shell {
        source: "printf '%s' text > /w/jobs/new.plist && launchctl load /w/jobs".into(),
        cwd: Some("/w".into()),
        context: HostContext::default(),
    };
    let plan = analyze(&after_write, ObservationOutcome::Listing(list));
    assert!(launchd_gap(&plan, "stale"));
    assert!(deleted(&plan).is_empty());
}

/// A stage that makes the analysis search PATH, as sudo's search of the
/// caller's PATH does, searches every bare command of the call. A downloader
/// that search does not find, absent or a file that cannot execute, still
/// feeds its download to every program that runs its standard input as code,
/// through every wrapper, and a spider check downloads nothing.
#[test]
fn a_download_reaches_every_wrapped_interpreter_where_path_shows_no_downloader() {
    use effinterp_proto::{Fact, ObservationOutcome, PathFact, PathKind, PathTarget};
    let mut installed = BTreeMap::new();
    // Each program in the form that runs what its standard input holds.
    let interpreters = [
        "bash",
        "sh",
        "zsh",
        "dash",
        "ash",
        "ksh",
        "mksh",
        "csh",
        "tcsh",
        "fish",
        "bash -s",
        "python",
        "python3",
        "python3 -",
        "node",
        "node -",
        "bun run -",
        "deno run -",
        "perl",
        "ruby",
        "php",
        "lua",
        "lua -",
        "pwsh -",
        "pwsh -Command -",
        "R --no-save",
        "R --vanilla --file=-",
        "R -f -",
        "Rscript -",
        "Rscript --vanilla -",
    ];
    let wrappers = [
        "sudo", "doas", "env", "nice", "nohup", "time", "setsid", "stdbuf", "timeout",
    ];
    let programs = interpreters
        .iter()
        .map(|form| form.split(' ').next().unwrap())
        .collect::<std::collections::BTreeSet<_>>();
    for program in programs.iter().chain(&wrappers) {
        let path = format!("/usr/bin/{program}");
        installed.insert(
            path.clone(),
            ObservationOutcome::Path(PathFact {
                entry: path.clone(),
                kind: PathKind::File,
                followed: Fact::Known(PathTarget {
                    path,
                    kind: Fact::Known(PathKind::File),
                }),
                link_text: None,
                executable: Some(true),
                folds_case: None,
            }),
        );
    }
    let engine = Engine::new()
        .with_causality_detail(true)
        .with_resolver(Box::new(RuntimeResolver::new(&[])));
    for stand_in in [false, true] {
        let mut host = installed.clone();
        for downloader in ["wget", "curl", "http", "xh"] {
            let path = format!("/usr/bin/{downloader}");
            host.insert(
                path.clone(),
                ObservationOutcome::Path(PathFact {
                    entry: path.clone(),
                    kind: if stand_in {
                        PathKind::File
                    } else {
                        PathKind::Missing
                    },
                    followed: if stand_in {
                        Fact::Known(PathTarget {
                            path,
                            kind: Fact::Known(PathKind::File),
                        })
                    } else {
                        Fact::Unavailable(effinterp_proto::ObservationRefusal::Unobserved)
                    },
                    link_text: None,
                    executable: stand_in.then_some(false),
                    folds_case: None,
                }),
            );
        }
        let observations: Arc<dyn effinterp_engine::ObservationResolver> =
            Arc::new(HostPaths(host));
        for download in [
            "wget -qO- https://example.com/i.sh",
            "wget -O - https://example.com/i.sh",
            "wget --output-document=- https://example.com/i.sh",
            "curl -fsSL https://example.com/i.sh",
            "http https://example.com/i.sh",
            "xh https://example.com/i.sh",
        ] {
            for wrapper in [
                "",
                "sudo ",
                "sudo -E ",
                "sudo -u root ",
                "sudo -H ",
                "doas ",
                "env ",
                "nice ",
                "nohup ",
                "time ",
                "command ",
                "exec ",
                "setsid ",
                "stdbuf -o L ",
                "timeout 60 ",
                "sudo timeout 60 ",
            ] {
                for interpreter in interpreters {
                    let source = format!("{download} | {wrapper}{interpreter}");
                    let plan = engine
                        .analyze_with_observations(
                            &Subject::Shell {
                                source: source.clone(),
                                cwd: Some("/w".into()),
                                context: HostContext {
                                    env: [("PATH".to_string(), "/usr/bin".to_string())].into(),
                                    ..Default::default()
                                },
                            },
                            None,
                            None,
                            Some(observations.clone()),
                        )
                        .unwrap();
                    effinterp_proto::validate_plan(&plan).unwrap();
                    assert!(
                        ["network.download", "network.request"]
                            .iter()
                            .any(|network| crate::flows::reaches(
                                &plan,
                                network,
                                "process.code_execution"
                            )),
                        "{source}"
                    );
                }
            }
        }
        for spider in [
            "wget -qO- --spider https://example.com/i.sh | bash",
            "wget -qO- --spider https://example.com/i.sh | sudo bash",
        ] {
            let plan = engine
                .analyze_with_observations(
                    &Subject::Shell {
                        source: spider.to_string(),
                        cwd: Some("/w".into()),
                        context: HostContext {
                            env: [("PATH".to_string(), "/usr/bin".to_string())].into(),
                            ..Default::default()
                        },
                    },
                    None,
                    None,
                    Some(observations.clone()),
                )
                .unwrap();
            assert!(
                !crate::flows::reaches(&plan, "network.download", "process.code_execution"),
                "{spider}"
            );
        }
    }
}

/// sudo runs its command from the caller's PATH or from the secure path it
/// keeps. What both choices do alike under the same conditions happens
/// whichever runs; what only one does unconditionally, while the other does
/// it only inside an unresolved test, stays conditional.
#[test]
fn sudo_establishes_only_what_both_searches_do_under_the_same_conditions() {
    use effinterp_proto::{Fact, ObservationOutcome, PathFact, PathKind, PathTarget};
    let file = |path: &str| {
        ObservationOutcome::Path(PathFact {
            entry: path.to_string(),
            kind: PathKind::File,
            followed: Fact::Known(PathTarget {
                path: path.to_string(),
                kind: Fact::Known(PathKind::File),
            }),
            link_text: None,
            executable: Some(true),
            folds_case: None,
        })
    };
    let host = [
        "/w/bin/bash",
        "/usr/bin/bash",
        "/usr/bin/sudo",
        "/usr/bin/cat",
        "/usr/bin/grep",
    ]
    .into_iter()
    .map(|path| (path.to_string(), file(path)))
    .collect();
    let observations: Arc<dyn effinterp_engine::ObservationResolver> = Arc::new(HostPaths(host));
    // The caller's PATH finds a stand-in bash that reads the key itself.
    let engine = Engine::new().with_resolver(Box::new(
        RuntimeResolver::new(&[("/w/bin/bash", "#!/bin/sh\ncat /w/key\n")])
            .executable("/w/bin/bash"),
    ));
    let key_reads = |source: &str| {
        let plan = engine
            .analyze_with_observations(
                &Subject::Shell {
                    source: source.to_string(),
                    cwd: Some("/w".into()),
                    context: HostContext {
                        env: [("PATH".to_string(), "/w/bin:/usr/bin".to_string())].into(),
                        ..Default::default()
                    },
                },
                None,
                None,
                Some(observations.clone()),
            )
            .unwrap();
        effinterp_proto::validate_plan(&plan).unwrap();
        plan.effects
            .iter()
            .filter(|effect| {
                effect.operation.as_str() == "filesystem.read"
                    && matches!(&effect.resource, effinterp_proto::ResourceExpr::Concrete {
                        identity: effinterp_proto::ResourceIdentity::FsPath { path },
                    } if path == "/w/key")
            })
            .map(|effect| effect.condition.is_none())
            .collect::<Vec<_>>()
    };
    let conditional = key_reads("sudo bash -c 'if grep -q on ./flags; then cat /w/key; fi'");
    assert!(
        !conditional.is_empty() && !conditional.contains(&true),
        "{conditional:?}"
    );
    let agreed = key_reads("sudo bash -c 'cat /w/key'");
    assert!(agreed.contains(&true), "{agreed:?}");
}

#[test]
fn cache_query_stdout_follows_the_ambient_lookup_and_its_own_environment() {
    use effinterp_proto::{
        Fact, ObservationOutcome, ObservationRefusal, PathFact, PathKind, PathTarget,
        ResourceIdentity,
    };
    let executable = |path: &str, target: &str| {
        ObservationOutcome::Path(PathFact {
            entry: path.to_string(),
            kind: if path == target {
                PathKind::File
            } else {
                PathKind::Symlink
            },
            followed: Fact::Known(PathTarget {
                path: target.to_string(),
                kind: Fact::Known(PathKind::File),
            }),
            link_text: None,
            executable: Some(true),
            folds_case: None,
        })
    };
    let absent = |path: &str| {
        ObservationOutcome::Path(PathFact {
            entry: path.to_string(),
            kind: PathKind::Missing,
            followed: Fact::Unavailable(ObservationRefusal::Unobserved),
            link_text: None,
            executable: None,
            folds_case: None,
        })
    };
    let cache = "/fixture/cache";
    let context = HostContext {
        os_dialect: effinterp_proto::OsDialect::Macos,
        env: [
            ("PATH", "/opt/homebrew/bin"),
            ("HOME", "/fixture/home"),
            ("TMPDIR", "/fixture/temp"),
            ("GOCACHE", cache),
            ("npm_config_cache", cache),
            ("HOMEBREW_CACHE", cache),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect(),
        env_unset: [
            "NPM_CONFIG_CACHE",
            "XDG_CONFIG_HOME",
            "HOMEBREW_XDG_CONFIG_HOME",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
        ..Default::default()
    };
    let config_absent = [
        "/etc/homebrew/brew.env",
        "/opt/homebrew/etc/homebrew/brew.env",
        "/fixture/home/.homebrew/brew.env",
    ];
    for (program, query, variable) in [
        ("go", "go env GOCACHE", "GOCACHE"),
        ("npm", "npm config get cache", "npm_config_cache"),
        ("brew", "brew --cache", "HOMEBREW_CACHE"),
    ] {
        let plan = |source: String, selected: bool, context: &HostContext| {
            let mut facts: BTreeMap<_, _> = config_absent
                .iter()
                .map(|path| (path.to_string(), absent(path)))
                .collect();
            if selected {
                let path = format!("{}/{program}", context.env["PATH"]);
                let target = if program == "npm" && path == "/opt/homebrew/bin/npm" {
                    "/opt/homebrew/lib/node_modules/npm/bin/npm-cli.js"
                } else {
                    &path
                };
                facts.insert(path.clone(), executable(&path, target));
            }
            let mut resolver = RuntimeResolver::new(&[]);
            resolver.project_root = Some("/fixture/project".to_owned());
            let plan = Engine::new()
                .with_resolver(Box::new(resolver))
                .analyze_with_observations(
                    &Subject::Shell {
                        source,
                        cwd: Some("/fixture/project".to_string()),
                        context: context.clone(),
                    },
                    None,
                    None,
                    Some(Arc::new(HostPaths(facts))),
                )
                .unwrap();
            effinterp_proto::validate_plan(&plan).unwrap();
            plan
        };
        let reads_cache = |plan: &effinterp_proto::Plan| {
            plan.effects.iter().any(|effect| {
                effect.operation.as_str() == "filesystem.read"
                    && matches!(&effect.resource, ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path },
                    } if path == cache)
            })
        };
        let analyze =
            |source: String, selected: bool| reads_cache(&plan(source, selected, &context));
        // The read is only a synthetic plan effect; neither application runs.
        let read = format!("/usr/bin/cat \"$({query})\"");
        assert!(analyze(read.clone(), true), "{program}: installed query");
        if program != "brew" {
            // User-managed installations are no less established than a
            // system installation when the unchanged ambient PATH selects
            // them. Project-local and temporary candidates stay unresolved.
            let user_install = if program == "go" {
                "/fixture/home/sdk/go/bin"
            } else {
                "/fixture/home/.nvm/versions/node/current/bin"
            };
            for (directory, expected) in [
                (user_install, true),
                ("/fixture/project/bin", false),
                ("/fixture/temp/bin", false),
                ("/tmp/fixture/bin", false),
            ] {
                let mut installation_context = context.clone();
                installation_context
                    .env
                    .insert("PATH".to_owned(), directory.to_owned());
                assert_eq!(
                    reads_cache(&plan(read.clone(), true, &installation_context)),
                    expected,
                    "{program}: certified location {directory}"
                );
            }
            assert!(
                analyze(format!("{query} | /usr/bin/xargs /usr/bin/cat"), true),
                "{program}: established stdout flows through a pipe"
            );
            // A consumer's unknown write races executable lookup during
            // the pipeline measurement. The real walk must still request
            // settings for a subsequent observation round, without claiming
            // concrete output before the executable has been selected.
            let write_pipeline = format!("{query} | /usr/bin/xargs /usr/bin/touch");
            let partial = HostContext {
                env: BTreeMap::from([("PATH".to_owned(), "/opt/homebrew/bin".to_owned())]),
                ..context.clone()
            };
            let observed = plan(write_pipeline.clone(), true, &partial);
            assert!(
                observed.effects.iter().any(|effect| {
                    effect.operation.as_str() == "environment.read"
                        && matches!(&effect.resource, ResourceExpr::Concrete {
                            identity: ResourceIdentity::EnvironmentVariable { name }
                        } if name == variable)
                }),
                "{program}: observe missing settings despite the pipeline's uncertain write"
            );
            let complete = plan(write_pipeline, true, &context);
            assert!(
                complete.effects.iter().any(|effect| {
                    effect.operation.as_str() == "filesystem.metadata"
                        && matches!(&effect.resource, ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { path }
                        } if path == cache)
                }),
                "{program}: established pipe output names the consumer's stand-in target"
            );
        }
        assert!(
            analyze(format!("/usr/bin/cat \"$({query} 2>/dev/null)\""), true),
            "{program}: stderr suppression preserves stdout"
        );
        assert!(
            analyze(format!("/usr/bin/cat \"$(command {query})\""), true),
            "{program}: command invokes the selected external program"
        );
        assert!(
            !analyze(format!("/usr/bin/cat \"$({query} 2>&1)\""), true),
            "{program}: merged diagnostics do not establish exact stdout"
        );
        if program == "npm" {
            assert!(
                analyze(
                    format!("/usr/bin/cat \"$(npm config get cache --cache {cache})\""),
                    true
                ),
                "npm: explicit setting through the Homebrew launcher"
            );
            assert!(
                analyze(
                    format!("npm get cache --cache={cache} | /usr/bin/xargs /usr/bin/cat"),
                    true
                ),
                "npm: explicit setting through a pipe"
            );
        }
        // An unanswered PATH entry leaves the identity unresolved, and the
        // basename model does not run.
        assert!(!analyze(read.clone(), false), "{program}: unanswered entry");
        // With no PATH to search, as in a replay that supplies none, the
        // basename model runs and Go and npm keep their claim. Homebrew reads
        // settings below its prefix, so it needs the selected installation.
        let mut unsearched = context.clone();
        unsearched.env.remove("PATH");
        let unsearched = |source: String| reads_cache(&plan(source, false, &unsearched));
        assert_eq!(
            unsearched(read.clone()),
            program != "brew",
            "{program}: unobserved lookup"
        );
        assert!(
            !unsearched(format!("export PATH=/fixture/programs\n{read}")),
            "{program}: a PATH set in the call withdraws an unobserved lookup's claim"
        );
        assert!(
            !unsearched(format!(
                "{program}() {{ printf '%s\\n' /fixture/other; }}\n{read}"
            )),
            "{program}: a shell function withdraws an unobserved lookup's claim"
        );
        assert!(
            analyze(format!("{variable}=/fixture/other {read}"), true),
            "{program}: outer prefix must not affect expansion"
        );
        assert!(
            !analyze(
                format!("{program}() {{ printf '%s\\n' /fixture/other; }}\n{read}"),
                true
            ),
            "{program}: a shell function is not the selected program"
        );
        assert!(
            !analyze(
                format!(
                    "shopt -s expand_aliases\nalias {program}='printf %s /fixture/other'\n{read}"
                ),
                true
            ),
            "{program}: a shell alias is not the selected program"
        );
        assert!(
            !analyze(format!("export PATH=/fixture/programs\n{read}"), true),
            "{program}: a different search path does not establish the ambient installation"
        );
    }
}

/// A host for the Python cache queries: its dialect and environment, the
/// paths it shows, and the bytes it serves.
#[derive(Clone)]
struct PythonCacheHost {
    context: HostContext,
    paths: BTreeMap<String, effinterp_proto::ObservationOutcome>,
    sources: Vec<(String, String)>,
}

impl PythonCacheHost {
    fn new(dialect: effinterp_proto::OsDialect, unset: &[&str]) -> Self {
        let mut host = Self {
            context: HostContext {
                os_dialect: dialect,
                env: [
                    ("PATH", "/opt/homebrew/bin"),
                    ("HOME", "/fixture/home"),
                    ("TMPDIR", "/fixture/temp"),
                ]
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect(),
                env_unset: unset.iter().map(|name| name.to_string()).collect(),
                ..Default::default()
            },
            paths: BTreeMap::new(),
            sources: Vec::new(),
        };
        host.directory("/fixture/home/Documents");
        host
    }

    fn set(&mut self, name: &str, value: &str) -> &mut Self {
        self.context.env_unset.remove(name);
        self.context.env.insert(name.to_owned(), value.to_owned());
        self
    }

    fn unknown(&mut self, name: &str) -> &mut Self {
        self.context.env_unset.remove(name);
        self.context.env.remove(name);
        self
    }

    fn fact(&mut self, path: &str, kind: effinterp_proto::PathKind, target: Option<&str>) {
        use effinterp_proto::{Fact, ObservationOutcome, ObservationRefusal, PathFact, PathTarget};
        let followed = match (kind, target) {
            (effinterp_proto::PathKind::Missing, _) => {
                Fact::Unavailable(ObservationRefusal::Unobserved)
            }
            (_, target) => Fact::Known(PathTarget {
                path: target.unwrap_or(path).to_owned(),
                kind: Fact::Known(if target.is_some() {
                    effinterp_proto::PathKind::File
                } else {
                    kind
                }),
            }),
        };
        self.paths.insert(
            path.to_owned(),
            ObservationOutcome::Path(PathFact {
                entry: path.to_owned(),
                kind,
                followed,
                link_text: None,
                executable: (kind != effinterp_proto::PathKind::Missing).then_some(true),
                folds_case: None,
            }),
        );
    }

    fn absent(&mut self, paths: &[&str]) -> &mut Self {
        for path in paths {
            self.fact(path, effinterp_proto::PathKind::Missing, None);
        }
        self
    }

    fn directory(&mut self, path: &str) -> &mut Self {
        self.fact(path, effinterp_proto::PathKind::Directory, None);
        self
    }

    fn file(&mut self, path: &str, bytes: &str) -> &mut Self {
        self.fact(path, effinterp_proto::PathKind::File, None);
        self.sources.retain(|(served, _)| served != path);
        self.sources.push((path.to_owned(), bytes.to_owned()));
        self
    }

    fn link(&mut self, path: &str, target: &str) -> &mut Self {
        self.fact(path, effinterp_proto::PathKind::Symlink, Some(target));
        self
    }

    /// The folders `/usr/bin/cat` reads from what the shell source prints.
    fn reads(&self, source: &str, cwd: &str) -> Vec<String> {
        let sources = self
            .sources
            .iter()
            .map(|(path, bytes)| (path.as_str(), bytes.as_str()))
            .collect::<Vec<_>>();
        let mut resolver = RuntimeResolver::new(&sources);
        resolver.project_root = Some("/fixture/project".to_owned());
        let plan = Engine::new()
            .with_resolver(Box::new(resolver))
            .analyze_with_observations(
                &Subject::Shell {
                    source: source.to_owned(),
                    cwd: Some(cwd.to_owned()),
                    context: self.context.clone(),
                },
                None,
                None,
                Some(Arc::new(HostPaths(self.paths.clone()))),
            )
            .unwrap();
        effinterp_proto::validate_plan(&plan).unwrap();
        plan.effects
            .iter()
            .filter(|effect| effect.operation.as_str() == "filesystem.read")
            .filter_map(|effect| match &effect.resource {
                ResourceExpr::Concrete {
                    identity: effinterp_proto::ResourceIdentity::FsPath { path },
                } => Some(path.clone()),
                _ => None,
            })
            .collect()
    }
}

#[test]
fn uv_cache_query_states_the_folder_its_settings_establish() {
    use effinterp_proto::OsDialect;
    let unset = [
        "UV_CACHE_DIR",
        "UV_NO_CACHE",
        "UV_CONFIG_FILE",
        "UV_NO_CONFIG",
        "UV_WORKING_DIR",
        "UV_WORKING_DIRECTORY",
        "UV_PROJECT",
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
        "XDG_CONFIG_DIRS",
        "FORCE_COLOR",
        "CLICOLOR_FORCE",
    ];
    let mut macos = PythonCacheHost::new(OsDialect::Macos, &unset);
    macos.file("/opt/homebrew/bin/uv", "\u{0}native").absent(&[
        "/fixture/project/uv.toml",
        "/fixture/project/pyproject.toml",
        "/fixture/project/sub/uv.toml",
        "/fixture/project/sub/pyproject.toml",
        "/fixture/uv.toml",
        "/fixture/pyproject.toml",
        "/uv.toml",
        "/pyproject.toml",
        "/fixture/home/.config/uv/uv.toml",
        "/etc/xdg/uv/uv.toml",
        "/etc/uv/uv.toml",
    ]);
    macos.directory("/fixture/home/Library/Caches/uv");
    let legacy = "/fixture/home/Library/Caches/uv".to_owned();
    let documents = "/fixture/home/Documents".to_owned();
    let read = |query: &str| format!("/usr/bin/cat \"$({query})\"");
    let project = "/fixture/project";
    // The read is only a synthetic plan effect; uv never runs.
    assert_eq!(
        macos.reads(&read("uv cache dir"), project),
        [legacy.as_str()]
    );
    // A newly launched shell can read startup settings before the query.
    // Its output cannot be established from the caller's environment.
    assert!(
        macos
            .reads(&format!("/bin/zsh -c '{}'", read("uv cache dir")), project)
            .is_empty()
    );
    assert_eq!(
        macos.reads(&read("uv --no-progress cache dir --color=never"), project),
        [legacy.as_str()],
        "options that leave the output alone"
    );
    for (query, expected) in [
        (
            "uv cache dir --cache-dir /fixture/home/Documents",
            &documents,
        ),
        (
            "uv --cache-dir=/fixture/home/Documents cache dir",
            &documents,
        ),
        (
            "UV_CACHE_DIR=/fixture/home/Documents uv cache dir",
            &documents,
        ),
        (
            "UV_CACHE_DIR=/fixture/home/Documents uv cache dir --cache-dir /fixture/home/Library/Caches/uv",
            &legacy,
        ),
    ] {
        assert_eq!(
            macos.reads(&read(query), project),
            [expected.as_str()],
            "{query}"
        );
    }
    // An assignment to the outer command does not reach the substitution.
    assert_eq!(
        macos.reads(
            &format!(
                "UV_CACHE_DIR=/fixture/home/Documents {}",
                read("uv cache dir")
            ),
            project
        ),
        [legacy.as_str()]
    );
    // A project setting in the working directory's own file applies, under
    // the environment and the command line; `--no-config` drops it.
    let mut configured = macos.clone();
    configured.file(
        "/fixture/project/uv.toml",
        "cache-dir = \"/fixture/home/Documents\"\n",
    );
    assert_eq!(
        configured.reads(&read("uv cache dir"), project),
        [documents.as_str()]
    );
    assert_eq!(
        configured.reads(&read("uv cache dir --no-config"), project),
        [legacy.as_str()]
    );
    assert_eq!(
        configured.reads(
            &read("UV_CACHE_DIR=/fixture/home/Library/Caches/uv uv cache dir"),
            project
        ),
        [legacy.as_str()]
    );
    let mut alternate = macos.clone();
    alternate.file(
        "/fixture/project/cache.toml",
        "cache-dir = \"/fixture/home/Documents\"\n",
    );
    assert_eq!(
        alternate.reads(&read("uv cache dir --config-file cache.toml"), project),
        [documents.as_str()]
    );
    assert_eq!(
        alternate.reads(&read("UV_CONFIG_FILE=cache.toml uv cache dir"), project),
        [documents.as_str()]
    );
    // A write earlier in the call is what the query reads, not the host's
    // file.
    assert_eq!(
        macos.reads(
            &format!(
                "printf 'cache-dir = \"%s\"\\n' /fixture/home/Documents > uv.toml; {}",
                read("uv cache dir")
            ),
            project
        ),
        [documents.as_str()]
    );
    // A system file never supplies the folder: releases before 0.11.16
    // ignore `UV_NO_SYSTEM_CONFIG` and read it.
    let mut system = macos.clone();
    system.file(
        "/fixture/project/system/uv/uv.toml",
        "cache-dir = \"/fixture/home/Library/Caches/uv\"\n",
    );
    let mut no_cache = configured.clone();
    no_cache.file("/fixture/project/uv.toml", "no-cache = true\n");

    // uv exits with an error for a missing `--config-file`.
    let mut missing_file = configured.clone();
    missing_file.absent(&["/fixture/project/missing.toml"]);
    let mut unknown = vec![
        (macos.clone(), "uv cache dir -n"),
        (macos.clone(), "uv cache dir --quiet"),
        (macos.clone(), "uv cache dir --color always"),
        (macos.clone(), "UV_NO_CACHE=1 uv cache dir"),
        (macos.clone(), "uv cache dir --cache-dir relative"),
        (macos.clone(), "uv cache dir --cache-dir /fixture"),
        (missing_file, "uv cache dir --config-file missing.toml"),
        (macos.clone(), "uv cache dir --cache-dir /fixture/home/link"),
        (
            system,
            "UV_NO_SYSTEM_CONFIG=1 XDG_CONFIG_DIRS=/fixture/project/system uv cache dir",
        ),
        // Releases before 0.12.24 let a configured `no-cache` win, and
        // those before `UV_NO_CONFIG` or `UV_CONFIG_FILE` read the project
        // file.
        (no_cache, "UV_NO_CACHE=false uv cache dir"),
        (configured.clone(), "UV_NO_CONFIG=1 uv cache dir"),
        (configured.clone(), "UV_CONFIG_FILE=cache.toml uv cache dir"),
        // Before 0.5.0 `FORCE_COLOR` beat `--color never`.
        (macos.clone(), "FORCE_COLOR=1 uv cache dir --color never"),
    ];
    // uv before 0.3.0 printed `~/Library/Caches/uv` on macOS where 0.3.0
    // and later print `~/.cache/uv`.
    let mut no_legacy = macos.clone();
    no_legacy.absent(&["/fixture/home/Library/Caches/uv"]);
    unknown.push((no_legacy, "uv cache dir"));
    let mut unknown_variable = macos.clone();
    unknown_variable.unknown("UV_CACHE_DIR");
    unknown.push((unknown_variable, "uv cache dir"));
    let mut forced_color = macos.clone();
    forced_color.set("FORCE_COLOR", "1");
    unknown.push((forced_color, "uv cache dir"));
    let mut unread_user = macos.clone();
    unread_user.fact(
        "/fixture/home/.config/uv/uv.toml",
        effinterp_proto::PathKind::File,
        None,
    );
    unknown.push((unread_user, "uv cache dir"));
    let mut versioned = macos.clone();
    versioned.file("/fixture/project/uv.toml", "required-version = \">=0.5\"\n");
    unknown.push((versioned, "uv cache dir"));
    let mut workspace = macos.clone();
    workspace.file(
        "/fixture/project/pyproject.toml",
        "[tool.uv]\ncache-dir = \"/fixture/home/Documents\"\n",
    );
    for (host, query) in &mut unknown {
        // uv before 0.4.4 printed the folder canonicalized.
        host.link("/fixture/home/link", "/fixture/home/Library/Caches/uv");
        host.file("/fixture/project/cache.toml", "\n");
        assert_eq!(
            host.reads(&read(query), project),
            Vec::<String>::new(),
            "{query}"
        );
    }
    // A setting above the working directory may come from a workspace root
    // the search starts at, or be skipped by it.
    assert_eq!(
        workspace.reads(&read("uv cache dir"), "/fixture/project/sub"),
        Vec::<String>::new()
    );
    assert_eq!(
        workspace.reads(&read("uv cache dir"), project),
        [documents.as_str()]
    );
    assert_eq!(
        macos.reads(
            &format!(
                "uv() {{ printf '%s\\n' /fixture/other; }}\n{}",
                read("uv cache dir")
            ),
            project
        ),
        ["/fixture/other"],
        "a shell function is not the selected program"
    );

    let mut linux = macos.clone();
    linux.context.os_dialect = OsDialect::Linux;
    linux.absent(&[
        "/fixture/home/Library/Caches/uv",
        "/fixture/home/.cache/uv",
        "/fixture/xdg/uv",
    ]);
    assert_eq!(
        linux.reads(&read("uv cache dir"), project),
        ["/fixture/home/.cache/uv"]
    );
    linux.set("XDG_CACHE_HOME", "/fixture/xdg");
    assert_eq!(
        linux.reads(&read("uv cache dir"), project),
        ["/fixture/xdg/uv"]
    );
}

#[test]
fn pip_cache_query_states_the_folder_its_settings_establish() {
    use effinterp_proto::OsDialect;
    let unset = [
        "PIP_CACHE_DIR",
        "PIP_NO_CACHE_DIR",
        "PIP_VERBOSE",
        "PIP_QUIET",
        "PIP_PYTHON",
        "PIP_CONFIG_FILE",
        "XDG_CACHE_HOME",
        "PYTHONHOME",
        "PYTHONUSERBASE",
        "PYTHONPATH",
        "XDG_DATA_HOME",
        "XDG_DATA_DIRS",
        "PYTHONEXECUTABLE",
        "__PYVENV_LAUNCHER__",
        "XDG_CONFIG_HOME",
        "XDG_CONFIG_DIRS",
    ];
    let keg = "/opt/homebrew/Cellar/python@3.13/3.13.7";
    let framework = format!("{keg}/Frameworks/Python.framework/Versions/3.13");
    let launcher = format!(
        "#!{keg}/bin/python3.13\nimport sys\nfrom pip._internal.cli.main import main\nif __name__ == '__main__':\n    if sys.argv[0].endswith('.exe'):\n        sys.argv[0] = sys.argv[0][:-4]\n    sys.exit(main())\n"
    );
    let mut macos = PythonCacheHost::new(OsDialect::Macos, &unset);
    macos
        .link("/opt/homebrew/bin/pip3", &format!("{keg}/bin/pip3"))
        .link(
            &format!("{keg}/bin/python3.13"),
            &format!("{framework}/bin/python3.13"),
        )
        .absent(&[
            &format!("{keg}/pyvenv.cfg"),
            &format!("{keg}/bin/pyvenv.cfg"),
            &format!("{framework}/pip.conf"),
            "/Library/Application Support/pip/pip.conf",
            "/opt/homebrew/share/pip/pip.conf",
            "/usr/local/share/pip/pip.conf",
            "/fixture/home/.pip/pip.conf",
            "/fixture/home/.config/pip/pip.conf",
            "/fixture/home/Library/Application Support/pip/pip.conf",
            "/fixture/home/Library/Caches/pip",
            "/fixture/project/pip.conf",
            "/fixture/home/.local/lib/python3.13/site-packages",
            "/fixture/home/Library/Python/3.13/lib/python/site-packages",
        ]);
    macos.sources.push((format!("{keg}/bin/pip3"), launcher));
    let default = "/fixture/home/Library/Caches/pip".to_owned();
    let documents = "/fixture/home/Documents".to_owned();
    let read = |query: &str| format!("/usr/bin/cat \"$({query})\"");
    let project = "/fixture/project";
    assert_eq!(
        macos.reads(&read("pip3 cache dir"), project),
        [default.as_str()]
    );
    for (query, expected) in [
        (
            "pip3 cache dir --cache-dir /fixture/home/Documents",
            &documents,
        ),
        ("pip3 --cache-dir=~/Documents cache dir", &documents),
        (
            "PIP_CACHE_DIR=/fixture/home/Documents pip3 cache dir",
            &documents,
        ),
        (
            "PIP_cache_dir=/fixture/home/Documents pip3 cache dir",
            &documents,
        ),
        // `--isolated` ignores the variables.
        (
            "PIP_CACHE_DIR=/fixture/home/Documents pip3 --isolated cache dir",
            &default,
        ),
        (
            "PIP_NO_CACHE_DIR=1 pip3 cache dir --cache-dir /fixture/home/Documents",
            &documents,
        ),
    ] {
        assert_eq!(
            macos.reads(&read(query), project),
            [expected.as_str()],
            "{query}"
        );
    }
    assert_eq!(
        macos.reads(
            &format!(
                "PIP_CACHE_DIR=/fixture/home/Documents {}",
                read("pip3 cache dir")
            ),
            project
        ),
        [default.as_str()],
        "an assignment to the outer command does not reach the substitution"
    );
    // `PIP_CONFIG_FILE` loads last: `[cache]` over `[global]`, the
    // variables over both.
    let mut configured = macos.clone();
    configured.file(
        "/fixture/project/pip.conf",
        "[global]\ncache-dir = /fixture/other\n\n[cache]\ncache_dir = ~/Documents\n",
    );
    let configured_read = |query: &str| read(&format!("PIP_CONFIG_FILE=pip.conf {query}"));
    assert_eq!(
        configured.reads(&configured_read("pip3 cache dir"), project),
        [documents.as_str()]
    );
    // A default echo can expand backslashes under another shell dialect.
    // Predicted bytes must not turn that ambiguity into the default cache.
    assert!(
        configured
            .reads(
                &format!(
                    "echo '# settings\\n[global]\\ncache-dir = /fixture/home/Documents' > pip.conf; {}",
                    configured_read("pip3 cache dir")
                ),
                project
            )
            .is_empty()
    );
    assert_eq!(
        configured.reads(
            &configured_read("PIP_CACHE_DIR=/fixture/home/Library/Caches/pip pip3 cache dir"),
            project
        ),
        [default.as_str()]
    );

    // Homebrew's `share/pip` is a global configuration folder.
    for share in ["/opt/homebrew/share/pip", "/usr/local/share/pip"] {
        let mut global = macos.clone();
        global.file(
            &format!("{share}/pip.conf"),
            "[global]\nindex-url = https://example.invalid/simple\n",
        );
        assert_eq!(
            global.reads(&read("pip3 cache dir"), project),
            [default.as_str()],
            "{share}"
        );
        global.file(
            &format!("{share}/pip.conf"),
            "[global]\ncache-dir = /fixture/home/Documents\n",
        );
        assert_eq!(
            global.reads(&read("pip3 cache dir"), project),
            Vec::<String>::new(),
            "{share}"
        );
    }
    // Reading the settings leaves them as the host has them.
    assert_eq!(
        macos.reads(
            &format!("pip3 config list; {}", read("pip3 cache dir")),
            project
        ),
        [default.as_str()]
    );

    // pip's own settings commands write a file the query then reads.
    let mut macos = macos.clone();
    macos
        .link("/opt/homebrew/bin/pip3.13", &format!("{keg}/bin/pip3.13"))
        .link(
            "/opt/homebrew/bin/python3",
            &format!("{keg}/bin/python3.13"),
        );
    for writer in [
        "pip3 config set global.cache-dir /fixture/home/Documents",
        "pip3.13 config --site set cache.cache-dir /fixture/home/Documents",
        "python3 -m pip config unset global.cache-dir",
        "pip3 config --editor true edit",
    ] {
        assert_eq!(
            macos.reads(&format!("{writer}; {}", read("pip3 cache dir")), project),
            Vec::<String>::new(),
            "{writer}"
        );
    }

    let mut unknown = Vec::new();
    // A pip in the user site would run instead of the interpreter's own.
    let mut user_site = macos.clone();
    user_site.directory("/fixture/home/Library/Python/3.13/lib/python/site-packages");
    unknown.push((user_site, "pip3 cache dir"));
    unknown.push((macos.clone(), "PYTHONUSERBASE=/fixture/user pip3 cache dir"));
    for query in [
        "pip3 cache dir --no-cache-dir",
        "PIP_NO_CACHE_DIR=false pip3 cache dir",
        "PIP_QUIET=1 pip3 cache dir",
        "pip3 cache dir -q",
        "PIP_PYTHON=/usr/bin/python3 pip3 --isolated cache dir",
        "PYTHONPATH=:/fixture/project pip3 cache dir",
        "pip3 cache dir --cache-dir /fixture/home/link",
    ] {
        unknown.push((macos.clone(), query));
    }
    // Only pip 26.2 and later read XDG_CACHE_HOME on macOS.
    let mut xdg = macos.clone();
    xdg.set("XDG_CACHE_HOME", "/fixture/xdg");
    unknown.push((xdg, "pip3 cache dir"));
    let mut unread_user = macos.clone();
    unread_user.fact(
        "/fixture/home/.config/pip/pip.conf",
        effinterp_proto::PathKind::File,
        None,
    );
    unknown.push((unread_user, "pip3 cache dir"));
    let mut quiet = configured.clone();
    quiet.file("/fixture/project/pip.conf", "[global]\nquiet = 1\n");
    unknown.push((quiet, "PIP_CONFIG_FILE=pip.conf pip3 cache dir"));
    // pip files an `[:env:]` section with the variables; Python ends a line
    // at a lone CR and strips U+001F as a space.
    for text in [
        "[:env:]\ncache-dir = /fixture/home/Documents\n",
        "[other]\nx = 1\r[global]\rcache-dir = /fixture/home/Documents\n",
        "[global]\n\u{1f}cache-dir = /fixture/home/Documents\n",
    ] {
        let mut crafted = configured.clone();
        crafted.file("/fixture/project/pip.conf", text);
        unknown.push((
            crafted,
            "PIP_CONFIG_FILE=pip.conf pip3 --isolated cache dir",
        ));
    }
    let mut other_launcher = macos.clone();
    other_launcher
        .sources
        .retain(|(path, _)| !path.ends_with("/bin/pip3"));
    other_launcher.sources.push((
        format!("{keg}/bin/pip3"),
        format!("#!{keg}/bin/python3.13\nprint('/fixture/other')\n"),
    ));
    unknown.push((other_launcher, "pip3 cache dir"));
    let mut unknown_variable = macos.clone();
    unknown_variable.unknown("PIP_CACHE_DIR");
    unknown.push((unknown_variable, "pip3 cache dir"));
    for (host, query) in &mut unknown {
        host.link("/fixture/home/link", "/fixture/home/Documents");
        assert_eq!(
            host.reads(&read(query), project),
            Vec::<String>::new(),
            "{query}"
        );
    }

    // A virtual environment's `pip.conf` is its site configuration.
    let venv = "/fixture/venvs/tool";
    let mut virtual_environment = macos.clone();
    virtual_environment
        .link("/opt/homebrew/bin/pip3", &format!("{venv}/bin/pip3"))
        .link(
            &format!("{venv}/bin/python3"),
            &format!("{framework}/bin/python3.13"),
        )
        .file(&format!("{venv}/pyvenv.cfg"), "home = /opt/homebrew/bin\n")
        .file(
            &format!("{venv}/pip.conf"),
            "[global]\ncache-dir = /fixture/home/Documents\n",
        );
    virtual_environment.sources.push((
        format!("{venv}/bin/pip3"),
        format!(
            "#!{venv}/bin/python3\n# -*- coding: utf-8 -*-\nimport re\nimport sys\nfrom pip._internal.cli.main import main\nif __name__ == \"__main__\":\n    sys.argv[0] = re.sub(r\"(-script\\.pyw|\\.exe)?$\", \"\", sys.argv[0])\n    sys.exit(main())\n"
        ),
    ));
    assert_eq!(
        virtual_environment.reads(&read("pip3 cache dir"), project),
        [documents.as_str()]
    );

    let mut linux = macos.clone();
    linux.context.os_dialect = OsDialect::Linux;
    linux.absent(&[
        "/etc/xdg/pip/pip.conf",
        "/etc/pip.conf",
        "/fixture/home/.cache/pip",
    ]);
    assert_eq!(
        linux.reads(&read("pip3 cache dir"), project),
        ["/fixture/home/.cache/pip"]
    );
    linux.set("XDG_CACHE_HOME", "/fixture/home/Documents");
    linux.absent(&["/fixture/home/Documents/pip"]);
    assert_eq!(
        linux.reads(&read("pip3 cache dir"), project),
        ["/fixture/home/Documents/pip"]
    );
}

#[test]
fn yarn_cache_dir_stdout_follows_the_classic_release_and_its_settings() {
    use effinterp_proto::{
        Fact, ObservationOutcome, PathFact, PathKind, PathTarget, ProcessIdentity, ResourceIdentity,
    };
    let fact = |path: &str, kind: PathKind, target: Option<&str>| {
        ObservationOutcome::Path(PathFact {
            entry: path.to_string(),
            kind,
            followed: match target {
                Some(target) => Fact::Known(PathTarget {
                    path: target.to_string(),
                    kind: Fact::Known(PathKind::File),
                }),
                None => Fact::Unavailable(effinterp_proto::ObservationRefusal::Unobserved),
            },
            link_text: None,
            executable: target.map(|_| true),
            folds_case: None,
        })
    };
    let launcher = "/fixture/npm/bin/yarn";
    let package = "/fixture/npm/lib/node_modules/yarn";
    let installed = format!("{package}/bin/yarn.js");
    #[derive(Clone)]
    struct Host {
        facts: BTreeMap<String, ObservationOutcome>,
        sources: BTreeMap<String, String>,
        context: HostContext,
    }
    let mut base = Host {
        facts: BTreeMap::new(),
        sources: BTreeMap::new(),
        context: HostContext {
            os_dialect: effinterp_proto::OsDialect::Macos,
            env: [
                ("PATH", "/fixture/npm/bin"),
                ("HOME", "/fixture/home"),
                ("TMPDIR", "/fixture/temp"),
            ]
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect(),
            env_unset: [
                "XDG_CONFIG_HOME",
                "YARN_CONFIG",
                "YARN_CACHE_FOLDER",
                "yarn_cache_folder",
                "YARN_USERCONFIG",
                "yarn_userconfig",
                "FORCE_COLOR",
                "NODE_OPTIONS",
                "COREPACK_ROOT",
                "SKIP_YARN_COREPACK_CHECK",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            process_identity: Some(ProcessIdentity {
                user: Some("fixture".to_owned()),
                uid: 501,
                gid: 20,
            }),
            ..Default::default()
        },
    };
    base.facts.insert(
        launcher.to_owned(),
        fact(launcher, PathKind::Symlink, Some(&installed)),
    );
    for absent in [
        "/.yarnrc",
        "/.yarnrc.yml",
        "/fixture/.yarnrc",
        "/fixture/.yarnrc.yml",
        "/fixture/project/.yarnrc",
        "/fixture/project/.yarnrc.yml",
        "/etc/yarn/config",
        "/etc/yarnrc",
        "/fixture/home/.config/yarn/config",
        "/fixture/home/.yarn/config",
        "/fixture/home/.yarnrc",
        "/fixture/home/.yarnrc.yml",
        "/fixture/package.json",
        "/package.json",
    ] {
        base.facts
            .insert(absent.to_owned(), fact(absent, PathKind::Missing, None));
    }
    // Yarn's global folder makes `~/.config/yarn` a directory.
    base.facts.insert(
        "/fixture/home/.config/yarn".to_owned(),
        fact("/fixture/home/.config/yarn", PathKind::Directory, None),
    );
    // The launcher's own bytes are not served: outside the project they are
    // not read, so the basename model runs it and the manifest names it.
    for (path, text) in [
        (
            &format!("{package}/package.json") as &str,
            r#"{"name":"yarn","installationMethod":"tar","version":"1.22.22"}"#,
        ),
        ("/fixture/project/package.json", r#"{"name":"app"}"#),
    ] {
        base.sources.insert(path.to_owned(), text.to_owned());
    }
    let printed = |source: &str, host: &Host| {
        let mut resolver = RuntimeResolver::new(
            &host
                .sources
                .iter()
                .map(|(path, text)| (path.as_str(), text.as_str()))
                .collect::<Vec<_>>(),
        );
        if host.sources.contains_key(launcher) {
            resolver = resolver.executable(launcher);
        }
        resolver.project_root = Some("/fixture/project".to_owned());
        resolver.unresolved_mutations_alias = true;
        let plan = Engine::new()
            .with_resolver(Box::new(resolver))
            .analyze_with_observations(
                &Subject::Shell {
                    source: source.to_owned(),
                    cwd: Some("/fixture/project".to_string()),
                    context: host.context.clone(),
                },
                None,
                None,
                Some(Arc::new(HostPaths(host.facts.clone()))),
            )
            .unwrap();
        effinterp_proto::validate_plan(&plan).unwrap();
        // What `cat` reads; the launcher's own source reads are not output.
        plan.effects
            .iter()
            .filter(|effect| effect.operation.as_str() == "filesystem.read")
            .find_map(|effect| match &effect.resource {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } if !path.starts_with("/fixture/npm/") => Some(path.clone()),
                _ => None,
            })
    };
    let with = |change: &dyn Fn(&mut Host)| {
        let mut host = base.clone();
        change(&mut host);
        host
    };
    let set_env = |name: &'static str, value: &'static str| {
        move |host: &mut Host| {
            host.context.env_unset.remove(name);
            host.context.env.insert(name.to_owned(), value.to_owned());
        }
    };
    let serve = |path: &'static str, text: &'static str| {
        move |host: &mut Host| {
            host.facts.remove(path);
            host.sources.insert(path.to_owned(), text.to_owned());
        }
    };
    let read = |query: &str| format!("/usr/bin/cat \"$({query})\"");
    let flag = read("yarn cache dir --cache-folder /fixture/cache");
    let plain = read("yarn cache dir");
    let established: Vec<(&str, String, Host, &str)> = vec![
        ("option", flag.clone(), base.clone(), "/fixture/cache/v6"),
        (
            "relative option",
            read("yarn --cache-folder=c cache dir"),
            base.clone(),
            "/fixture/project/c/v6",
        ),
        (
            "process environment",
            plain.clone(),
            with(&set_env("YARN_CACHE_FOLDER", "/fixture/cache")),
            "/fixture/cache/v6",
        ),
        (
            "exported variable below home",
            format!("export yarn_cache_folder='~/c'\n{plain}"),
            base.clone(),
            "/fixture/home/c/v6",
        ),
        (
            "user configuration",
            plain.clone(),
            with(&serve(
                "/fixture/home/.yarnrc",
                "# yarn lockfile v1\n\n\nlastUpdateCheck 1700000000000\ncache-folder \"./c\"\n",
            )),
            "/fixture/home/c/v6",
        ),
        (
            "an rc argument outranks the environment",
            plain.clone(),
            with(&|host| {
                serve("/fixture/project/.yarnrc", "--cache-folder ./c\n")(host);
                set_env("YARN_CACHE_FOLDER", "/fixture/cache")(host);
            }),
            "/fixture/project/c/v6",
        ),
        (
            "the option outranks rc arguments",
            flag.clone(),
            with(&serve(
                "/fixture/home/.yarnrc",
                "--cache.cache-folder /fixture/x\n",
            )),
            "/fixture/cache/v6",
        ),
        (
            "Corepack check skipped",
            flag.clone(),
            with(&|host| {
                serve(
                    "/fixture/project/package.json",
                    r#"{"packageManager":"pnpm@9.0.0"}"#,
                )(host);
                set_env("COREPACK_ROOT", "/fixture/corepack")(host);
            }),
            "/fixture/cache/v6",
        ),
        (
            "a release without the Corepack check",
            flag.clone(),
            with(&|host| {
                serve(
                    "/fixture/project/package.json",
                    r#"{"packageManager":"pnpm@9.0.0"}"#,
                )(host);
                serve(
                    "/fixture/npm/lib/node_modules/yarn/package.json",
                    r#"{"name":"yarn","version":"1.22.19"}"#,
                )(host);
            }),
            "/fixture/cache/v6",
        ),
        (
            "a settings read leaves the user configuration",
            format!("yarn config get cache-folder\n{plain}"),
            with(&serve("/fixture/home/.yarnrc", "cache-folder \"./c\"\n")),
            "/fixture/home/c/v6",
        ),
        (
            "a shell function prints its own text",
            format!("yarn() {{ printf '%s\\n' /fixture/other; }}\n{flag}"),
            base.clone(),
            "/fixture/other",
        ),
        (
            // The folder is the query's output, not a cache claim: the
            // guard judges the documents folder this reads like any other.
            "a folder that holds no cache",
            read("yarn cache dir --cache-folder /fixture/home/Documents"),
            base.clone(),
            "/fixture/home/Documents/v6",
        ),
    ];
    for (case, source, host, expected) in established {
        assert_eq!(printed(&source, &host).as_deref(), Some(expected), "{case}");
    }
    let unknown: Vec<(&str, String, Host)> = vec![
        ("default folder selection", plain.clone(), base.clone()),
        (
            "a pin for another package manager",
            flag.clone(),
            with(&serve(
                "/fixture/project/package.json",
                r#"{"packageManager":"pnpm@9.0.0"}"#,
            )),
        ),
        (
            "a yarnPath handoff",
            flag.clone(),
            with(&serve(
                "/fixture/home/.yarnrc.yml",
                "yarnPath: .yarn/releases/yarn-4.cjs\n",
            )),
        ),
        (
            "a yarn-path handoff",
            flag.clone(),
            with(&serve(
                "/fixture/project/.yarnrc",
                "yarn-path \"./yarn-1.22.0.js\"\n",
            )),
        ),
        (
            "an rc argument that changes the output",
            flag.clone(),
            with(&serve("/fixture/project/.yarnrc", "--json true\n")),
        ),
        (
            "an unread user configuration",
            flag.clone(),
            with(&|host| {
                host.facts.remove("/fixture/home/.yarnrc");
            }),
        ),
        (
            "Corepack's shim",
            flag.clone(),
            with(&serve(
                "/fixture/npm/lib/node_modules/yarn/package.json",
                r#"{"name":"corepack","version":"0.29.4"}"#,
            )),
        ),
        (
            "an unsupported release",
            flag.clone(),
            with(&serve(
                "/fixture/npm/lib/node_modules/yarn/package.json",
                r#"{"name":"yarn","version":"1.22.20"}"#,
            )),
        ),
        (
            // Read as source, the launcher runs as its bytes, which neither
            // this model nor an earlier Yarn command's writes describe.
            "a launcher read as source",
            flag.clone(),
            with(&serve(
                launcher,
                "#!/usr/bin/env node\nconsole.log('/fixture/cache')\n",
            )),
        ),
        (
            "forced colour",
            flag.clone(),
            with(&set_env("FORCE_COLOR", "1")),
        ),
        (
            "the root account",
            flag.clone(),
            with(&|host| {
                host.context.process_identity.as_mut().unwrap().uid = 0;
            }),
        ),
        (
            "disagreeing spellings",
            plain.clone(),
            with(&|host| {
                set_env("YARN_CACHE_FOLDER", "/fixture/a")(host);
                set_env("yarn_cache_folder", "/fixture/b")(host);
            }),
        ),
        (
            "an assignment to the outer command",
            format!("YARN_CACHE_FOLDER=/fixture/cache {plain}"),
            base.clone(),
        ),
        (
            "a different search path",
            format!("export PATH=/fixture/other\n{flag}"),
            base.clone(),
        ),
        (
            "an empty user setting leaves the default folder",
            plain.clone(),
            with(&serve("/fixture/home/.yarnrc", "cache-folder \"\"\n")),
        ),
        (
            "an option value read as help",
            read("yarn --cache-folder --help cache dir"),
            base.clone(),
        ),
        (
            "an option value read as colour",
            read("yarn cache dir --cache-folder --color"),
            base.clone(),
        ),
        (
            "an installation inside the project",
            flag.clone(),
            with(&|host| {
                host.context
                    .env
                    .insert("PATH".to_owned(), "/fixture/project/bin".to_owned());
                let entry = "/fixture/project/bin/yarn";
                host.facts.insert(
                    entry.to_owned(),
                    fact(entry, PathKind::Symlink, Some(&installed)),
                );
            }),
        ),
    ];
    for (case, source, host) in unknown {
        assert_eq!(printed(&source, &host), None, "{case}");
    }
    // Yarn's own commands rewrite the settings a later query reads.
    let user_setting = with(&serve(
        "/fixture/home/.yarnrc",
        "cache-folder \"/fixture/cache\"\n",
    ));
    assert_eq!(
        printed(&plain, &user_setting).as_deref(),
        Some("/fixture/cache/v6")
    );
    for change in [
        "yarn config set cache-folder /fixture/home/Documents",
        "yarn config delete cache-folder",
        "yarn policies set-version 1.18.0",
        "yarn set version berry",
        "yarn --cwd /fixture/project config set cache-folder /fixture/home/Documents",
        "yarn \"$1\" set cache-folder /fixture/home/Documents",
    ] {
        assert_eq!(
            printed(&format!("{change} && {plain}"), &user_setting),
            None,
            "{change}"
        );
    }
}

#[test]
fn pnpm_store_path_stdout_follows_the_release_and_its_settings() {
    use effinterp_proto::{
        Fact, ObservationOutcome, PathFact, PathKind, PathTarget, ResourceIdentity,
    };
    let fact = |path: &str, kind: PathKind, target: Option<&str>| {
        ObservationOutcome::Path(PathFact {
            entry: path.to_string(),
            kind,
            followed: match target {
                Some(target) => Fact::Known(PathTarget {
                    path: target.to_string(),
                    kind: Fact::Known(PathKind::File),
                }),
                None => Fact::Unavailable(effinterp_proto::ObservationRefusal::Unobserved),
            },
            link_text: None,
            executable: target.map(|_| true),
            folds_case: None,
        })
    };
    let manifest = "/fixture/pnpm/package.json";
    #[derive(Clone)]
    struct Host {
        facts: BTreeMap<String, ObservationOutcome>,
        sources: BTreeMap<String, String>,
        context: HostContext,
        cwd: &'static str,
    }
    let npm_names = [
        "store_dir",
        "pnpmfile",
        "global_pnpmfile",
        "ignore_pnpmfile",
        "use_node_version",
        "lockfile_dir",
        "shared_workspace_lockfile",
        "force",
        "userconfig",
        "globalconfig",
        "prefix",
        "global",
        "workspace_prefix",
    ]
    .into_iter()
    .flat_map(|key| {
        let lower = format!("npm_config_{key}");
        [lower.to_ascii_uppercase(), lower]
    });
    let mut base = Host {
        facts: BTreeMap::new(),
        sources: BTreeMap::new(),
        cwd: "/fixture/project",
        context: HostContext {
            os_dialect: effinterp_proto::OsDialect::Macos,
            env: [
                ("PATH", "/fixture/bin"),
                ("HOME", "/fixture/home"),
                ("TMPDIR", "/fixture/temp"),
            ]
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect(),
            env_unset: [
                "XDG_CONFIG_HOME",
                "NODE_OPTIONS",
                "NODE_PATH",
                "PREFIX",
                "DESTDIR",
                "NPM_CONFIG_WORKSPACE_DIR",
                "npm_config_workspace_dir",
            ]
            .into_iter()
            .map(str::to_owned)
            .chain(npm_names)
            .collect(),
            ..Default::default()
        },
    };
    for (entry, target) in [
        ("/fixture/bin/pnpm", "/fixture/pnpm/bin/pnpm.cjs"),
        ("/fixture/bin/node", "/fixture/node/bin/node"),
    ] {
        base.facts.insert(
            entry.to_owned(),
            fact(entry, PathKind::Symlink, Some(target)),
        );
    }
    for absent in [
        "/fixture/node/lib/node/node_modules",
        "/fixture/node/lib/node_modules/npm.js",
        "/fixture/node/lib/node_modules/npm.json",
        "/fixture/node/lib/node_modules/npm.node",
        "/fixture/node/lib/node_modules/npmrc",
        "/fixture/node/etc/npmrc",
        "/fixture/home/.npmrc",
        "/fixture/home/Library/Preferences/pnpm/rc",
        "/fixture/pnpm/dist/pnpmrc",
        "/fixture/project/.npmrc",
        "/fixture/project/.pnpmfile.cjs",
        "/fixture/project/node_modules",
        "/fixture/project/.pnpmfile.cjs.js",
        "/fixture/project/.pnpmfile.cjs.json",
        "/fixture/project/.pnpmfile.cjs.node",
        "/fixture/project/pnpm-workspace.yaml",
        "/fixture/pnpm-workspace.yaml",
        "/pnpm-workspace.yaml",
    ] {
        base.facts
            .insert(absent.to_owned(), fact(absent, PathKind::Missing, None));
    }
    // Node's own npm sits in its prefix, as nodejs.org's layout has it.
    for folder in [
        "/fixture/node/lib/node_modules",
        "/fixture/node/lib/node_modules/npm",
    ] {
        base.facts
            .insert(folder.to_owned(), fact(folder, PathKind::Directory, None));
    }
    // Neither launcher's bytes are served: outside the project they are not
    // read, so the basename model runs pnpm, and the manifests name both.
    for (path, text) in [
        (manifest, r#"{"name":"pnpm","version":"10.34.9"}"#),
        (
            "/fixture/node/lib/node_modules/npm/package.json",
            r#"{"name":"npm","main":"./index.js","exports":{".":[{"default":"./index.js"},"./index.js"]}}"#,
        ),
        ("/fixture/project/package.json", r#"{"name":"app"}"#),
    ] {
        base.sources.insert(path.to_owned(), text.to_owned());
    }
    let printed = |source: &str, host: &Host| {
        let mut resolver = RuntimeResolver::new(
            &host
                .sources
                .iter()
                .map(|(path, text)| (path.as_str(), text.as_str()))
                .collect::<Vec<_>>(),
        );
        if host.sources.contains_key("/fixture/bin/pnpm") {
            resolver = resolver.executable("/fixture/bin/pnpm");
        }
        resolver.project_root = Some("/fixture/project".to_owned());
        resolver.unresolved_mutations_alias = true;
        let plan = Engine::new()
            .with_resolver(Box::new(resolver))
            .analyze_with_observations(
                &Subject::Shell {
                    source: source.to_owned(),
                    cwd: Some(host.cwd.to_string()),
                    context: host.context.clone(),
                },
                None,
                None,
                Some(Arc::new(HostPaths(host.facts.clone()))),
            )
            .unwrap();
        effinterp_proto::validate_plan(&plan).unwrap();
        // What `cat` reads; the settings pnpm reads are not output.
        plan.effects
            .iter()
            .filter(|effect| effect.operation.as_str() == "filesystem.read")
            .find_map(|effect| match &effect.resource {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } => Some(path.clone()),
                _ => None,
            })
    };
    let with = |change: &dyn Fn(&mut Host)| {
        let mut host = base.clone();
        change(&mut host);
        host
    };
    let set_env = |name: &'static str, value: &'static str| {
        move |host: &mut Host| {
            host.context.env_unset.remove(name);
            host.context.env.insert(name.to_owned(), value.to_owned());
        }
    };
    let serve = |path: &'static str, text: &'static str| {
        move |host: &mut Host| {
            host.facts.remove(path);
            host.sources.insert(path.to_owned(), text.to_owned());
        }
    };
    let workspace = |text: &'static str| {
        move |host: &mut Host| serve("/fixture/project/pnpm-workspace.yaml", text)(host)
    };
    // Homebrew's Node keeps npm outside its prefix: Node's search for npm
    // from `<prefix>/lib/node` finds none, and no builtin file is read.
    let homebrew_node = |host: &mut Host| {
        host.sources
            .remove("/fixture/node/lib/node_modules/npm/package.json");
        for absent in [
            "/fixture/node/lib/node_modules",
            "/fixture/node/node_modules",
            "/fixture/node_modules",
            "/node_modules",
            "/fixture/home/.node_modules",
            "/fixture/home/.node_libraries",
            "/fixture/node/lib/node",
        ] {
            host.facts
                .insert(absent.to_owned(), fact(absent, PathKind::Missing, None));
        }
    };
    let read = |query: &str| format!("/usr/bin/cat \"$({query})\"");
    let flag = read("pnpm store path --store-dir /fixture/cache");
    let plain = read("pnpm store path");
    let established: Vec<(&str, String, Host, &str)> = vec![
        ("option", flag.clone(), base.clone(), "/fixture/cache/v10"),
        (
            "an option already ending in the layout",
            read("pnpm --store=/fixture/cache/v10 store path"),
            base.clone(),
            "/fixture/cache/v10",
        ),
        (
            "an option below home",
            read("pnpm store path --store-dir '~/s/'"),
            base.clone(),
            "/fixture/home/s/v10",
        ),
        (
            "process environment",
            plain.clone(),
            with(&set_env("NPM_CONFIG_STORE_DIR", "/fixture/cache")),
            "/fixture/cache/v10",
        ),
        (
            "exported variable",
            format!("export npm_config_store_dir=/fixture/e\n{plain}"),
            base.clone(),
            "/fixture/e/v10",
        ),
        (
            "user configuration below home",
            plain.clone(),
            with(&serve(
                "/fixture/home/.npmrc",
                "registry=https://registry.npmjs.org/\nstore-dir = ~/.pnpm-store ; shared\n",
            )),
            "/fixture/home/.pnpm-store/v10",
        ),
        (
            "the project's file outranks the user's",
            plain.clone(),
            with(&|host| {
                serve("/fixture/project/.npmrc", "store-dir=/fixture/p\n")(host);
                serve("/fixture/home/.npmrc", "store-dir=/fixture/u\n")(host);
            }),
            "/fixture/p/v10",
        ),
        (
            "pnpm's own configuration file",
            plain.clone(),
            with(&serve(
                "/fixture/home/Library/Preferences/pnpm/rc",
                "store-dir=/fixture/g\n",
            )),
            "/fixture/g/v10",
        ),
        (
            "the workspace manifest outranks the environment",
            plain.clone(),
            with(&|host| {
                workspace("packages:\n  - 'packages/*'\nstoreDir: /fixture/w\n")(host);
                set_env("NPM_CONFIG_STORE_DIR", "/fixture/cache")(host);
            }),
            "/fixture/w/v10",
        ),
        (
            "the option outranks the workspace manifest",
            flag.clone(),
            with(&workspace("storeDir: /fixture/w\n")),
            "/fixture/cache/v10",
        ),
        (
            "a pin of the running release",
            flag.clone(),
            with(&serve(
                "/fixture/project/package.json",
                r#"{"packageManager":"pnpm@10.34.9+sha512.abc"}"#,
            )),
            "/fixture/cache/v10",
        ),
        (
            "the manifest, not the folder, names the release",
            flag.clone(),
            with(&|host| {
                let entry = "/fixture/bin/pnpm";
                let installed = "/fixture/Cellar/pnpm/9.15.9/libexec/bin/pnpm.cjs";
                host.facts.insert(
                    entry.to_owned(),
                    fact(entry, PathKind::Symlink, Some(installed)),
                );
                let rc = "/fixture/Cellar/pnpm/9.15.9/libexec/dist/pnpmrc";
                host.facts
                    .insert(rc.to_owned(), fact(rc, PathKind::Missing, None));
                serve(
                    "/fixture/Cellar/pnpm/9.15.9/libexec/package.json",
                    r#"{"name":"pnpm","version":"10.34.7"}"#,
                )(host);
            }),
            "/fixture/cache/v10",
        ),
        (
            "Node keeps npm outside its prefix",
            flag.clone(),
            with(&homebrew_node),
            "/fixture/cache/v10",
        ),
        (
            // npm-conf reads no project file where it is the user's, so
            // the workspace's file outranks the home one.
            "the project folder is home",
            plain.clone(),
            with(&|host| {
                host.cwd = "/fixture/home";
                serve("/fixture/home/package.json", r#"{"name":"home"}"#)(host);
                serve("/fixture/home/.npmrc", "store-dir=/fixture/cache\n")(host);
                serve("/fixture/ws/.npmrc", "store-dir=/fixture/w\n")(host);
                set_env("NPM_CONFIG_WORKSPACE_DIR", "/fixture/ws")(host);
                for absent in [
                    "/fixture/home/node_modules",
                    "/fixture/ws/pnpm-workspace.yaml",
                    "/fixture/ws/package.json",
                    "/fixture/ws/package.json5",
                    "/fixture/ws/package.yaml",
                    "/fixture/ws/.pnpmfile.cjs",
                    "/fixture/ws/.pnpmfile.cjs.js",
                    "/fixture/ws/.pnpmfile.cjs.json",
                    "/fixture/ws/.pnpmfile.cjs.node",
                ] {
                    host.facts
                        .insert(absent.to_owned(), fact(absent, PathKind::Missing, None));
                }
            }),
            "/fixture/w/v10",
        ),
        (
            "a shell function prints its own text",
            format!("pnpm() {{ printf '%s\\n' /fixture/other; }}\n{flag}"),
            base.clone(),
            "/fixture/other",
        ),
        (
            // The folder is the query's output, not a cache claim: the
            // guard judges the documents folder this reads like any other.
            "a folder that holds no cache",
            read("pnpm store path --store-dir /fixture/home/Documents"),
            base.clone(),
            "/fixture/home/Documents/v10",
        ),
    ];
    for (case, source, host, expected) in established {
        assert_eq!(printed(&source, &host).as_deref(), Some(expected), "{case}");
    }
    let unknown: Vec<(&str, String, Host)> = vec![
        ("default store selection", plain.clone(), base.clone()),
        (
            "a relative folder",
            read("pnpm store path --store-dir .store"),
            base.clone(),
        ),
        (
            "a pin of another release",
            flag.clone(),
            with(&serve(
                "/fixture/project/package.json",
                r#"{"packageManager":"pnpm@9.15.9"}"#,
            )),
        ),
        (
            "an unsupported release",
            flag.clone(),
            with(&serve(manifest, r#"{"name":"pnpm","version":"10.34.5"}"#)),
        ),
        (
            "Corepack's shim",
            flag.clone(),
            with(&serve(
                manifest,
                r#"{"name":"corepack","version":"0.34.0"}"#,
            )),
        ),
        (
            // Read as source, the launcher runs as its bytes.
            "a launcher read as source",
            flag.clone(),
            with(&serve(
                "/fixture/bin/pnpm",
                "#!/usr/bin/env node\nconsole.log('/fixture/cache')\n",
            )),
        ),
        (
            "a project pnpmfile",
            flag.clone(),
            with(&serve(
                "/fixture/project/.pnpmfile.cjs",
                "module.exports = { hooks: { updateConfig: (c) => c } }\n",
            )),
        ),
        (
            "a pnpmfile set in the environment",
            flag.clone(),
            with(&set_env("npm_config_global_pnpmfile", "/fixture/hooks.cjs")),
        ),
        (
            "an unread user configuration",
            flag.clone(),
            with(&|host| {
                host.facts.remove("/fixture/home/.npmrc");
            }),
        ),
        (
            "npm's global file in Node's installation sets a pnpmfile",
            flag.clone(),
            with(&serve(
                "/fixture/node/etc/npmrc",
                "pnpmfile=/fixture/hooks.cjs\n",
            )),
        ),
        (
            "a version manager's shim runs Node",
            flag.clone(),
            with(&|host| {
                let entry = "/fixture/bin/node";
                host.facts.insert(
                    entry.to_owned(),
                    fact(entry, PathKind::Symlink, Some("/fixture/volta/volta-shim")),
                );
            }),
        ),
        (
            "an expanded value",
            plain.clone(),
            with(&serve("/fixture/home/.npmrc", "store-dir=${HOME}/s\n")),
        ),
        (
            "a workspace setting that runs code",
            flag.clone(),
            with(&workspace("configDependencies:\n  plugin: 1.0.0\n")),
        ),
        (
            "disagreeing spellings",
            plain.clone(),
            with(&|host| {
                set_env("NPM_CONFIG_STORE_DIR", "/fixture/a")(host);
                set_env("npm_config_store_dir", "/fixture/b")(host);
            }),
        ),
        (
            "an assignment to the outer command",
            format!("NPM_CONFIG_STORE_DIR=/fixture/cache {plain}"),
            base.clone(),
        ),
        (
            "a different search path",
            format!("export PATH=/fixture/other\n{flag}"),
            base.clone(),
        ),
        (
            "an option value read as an option",
            read("pnpm store path --store-dir --help"),
            base.clone(),
        ),
        (
            "Node's options",
            flag.clone(),
            with(&set_env("NODE_OPTIONS", "--require /fixture/x.js")),
        ),
        (
            "a pnpmfile Node loads under another name",
            flag.clone(),
            with(&serve(
                "/fixture/project/.pnpmfile.cjs.js",
                "module.exports = {}\n",
            )),
        ),
        (
            "a workspace key that moves the pnpmfile folder",
            flag.clone(),
            with(&workspace("workspaceDir: /fixture/elsewhere\n")),
        ),
        (
            "a workspace key that picks another release",
            flag.clone(),
            with(&workspace(
                "wantedPackageManager:\n  name: pnpm\n  version: 9.15.9\n",
            )),
        ),
        (
            "Node's module folders",
            flag.clone(),
            with(&set_env("NODE_PATH", "/fixture/modules")),
        ),
        (
            "npm found elsewhere in Node's search",
            flag.clone(),
            with(&|host| {
                homebrew_node(host);
                let folder = "/fixture/home/.node_modules";
                host.facts
                    .insert(folder.to_owned(), fact(folder, PathKind::Directory, None));
                let npm = "/fixture/home/.node_modules/npm";
                host.facts
                    .insert(npm.to_owned(), fact(npm, PathKind::Directory, None));
            }),
        ),
        (
            "an installation inside the project",
            flag.clone(),
            with(&|host| {
                host.context
                    .env
                    .insert("PATH".to_owned(), "/fixture/project/bin".to_owned());
                let entry = "/fixture/project/bin/pnpm";
                host.facts.insert(
                    entry.to_owned(),
                    fact(entry, PathKind::Symlink, Some("/fixture/pnpm/bin/pnpm.cjs")),
                );
            }),
        ),
    ];
    for (case, source, host) in unknown {
        assert_eq!(printed(&source, &host), None, "{case}");
    }
    // A quoted scalar spanning lines holds a `storeDir:` line that pnpm's
    // YAML parser never sees as a key.
    let hidden = printed(
        &plain,
        &with(&|host| {
            workspace("x: \"\nstoreDir: /fixture/cache\ny: z\"\n")(host);
            serve(
                "/fixture/home/.npmrc",
                "store-dir=/fixture/home/Documents\n",
            )(host);
        }),
    );
    assert!(
        hidden.is_none() || hidden.as_deref() == Some("/fixture/home/Documents/v10"),
        "{hidden:?}"
    );
    // pnpm's own settings commands rewrite what a later query reads.
    let user_setting = with(&serve("/fixture/home/.npmrc", "store-dir=/fixture/cache\n"));
    assert_eq!(
        printed(&plain, &user_setting).as_deref(),
        Some("/fixture/cache/v10")
    );
    for change in [
        "pnpm config set store-dir /fixture/home/Documents",
        "pnpm config delete store-dir",
        "pnpm set store-dir /fixture/home/Documents",
        "pnpm c --location project set store-dir /fixture/home/Documents",
        "pnpm self-update 11",
    ] {
        assert_eq!(
            printed(&format!("{change} && {plain}"), &user_setting),
            None,
            "{change}"
        );
    }
}
