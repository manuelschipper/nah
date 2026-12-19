//! The Perl frontend: lexes and compiles a program, then publishes its
//! effects in source order. The `perl` launcher model lives in `launcher`.
//! Ordinary Perl case conversion and `/i` use Perl's character rules, not
//! LC_CTYPE. Lexical `use locale` is not a modeled pragma in this frontend.

mod compiler;
mod launcher;
mod token_shapes;
mod tokenize;

pub(crate) use launcher::{Perl, versioned_interpreter};

use std::collections::{BTreeMap, BTreeSet};

use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    Effect, ExecutionAssurance, ExecutionContent, ExecutionInput, ExecutionInputReason,
    ExecutionInputRole, Modality, Operation, ProvenanceKind, ProvenanceRef, RequestAssurance,
    ResourceExpr, ResourceIdentity,
};

use super::source_text::{nest_argv, nest_shell};
use crate::SourcePurpose;
use crate::builder::{KNOWN_DOMAINS, PlanBuilder};
use crate::nest::{Nest, SourceResolution, charge_analysis_bytes, charge_analysis_steps};
use crate::resource_transfer::TransferBinding;
use crate::value::{unresolved_resource, url_endpoint_resource};

use compiler::{PerlPendingStep, compile_perl_program};
use tokenize::tokenize;

/// The modeled modules a Perl program has loaded and the function names it
/// imported from them.
#[derive(Clone, Default)]
pub(crate) struct PerlImports {
    copy_loaded: bool,
    cwd_loaded: bool,
    path_loaded: bool,
    find_loaded: bool,
    http_loaded: bool,
    zlib_loaded: bool,
    base64_loaded: bool,
    socket_loaded: bool,
    io_loaded: bool,
    names: BTreeSet<String>,
    require_search: Option<PerlRequireSearch>,
}

#[derive(Clone)]
struct PerlRequireSearch {
    directories: Vec<Option<String>>,
    boundary: String,
}

/// Known @INC entries form an ordered prefix. An unknown directory or cwd
/// cannot be skipped to select a later file.
fn perl_module_candidates(
    cwd: Option<&str>,
    file: &str,
    prefer_pmc: bool,
    directories: impl Iterator<Item = Option<impl AsRef<str>>>,
) -> Vec<(crate::SourceNamespace, String)> {
    directories
        .map_while(|directory| {
            crate::paths::join_source_path(cwd, &format!("{}/{file}", directory?.as_ref()))
        })
        .flat_map(|candidate| perl_file_candidates(candidate, prefer_pmc))
        .collect()
}

/// require and -M try the precompiled sibling before a .pm in each directory.
/// A do file expression reads its named file directly.
fn perl_file_candidates(
    candidate: (crate::SourceNamespace, String),
    prefer_pmc: bool,
) -> impl Iterator<Item = (crate::SourceNamespace, String)> {
    let cache = (prefer_pmc && candidate.1.ends_with(".pm"))
        .then(|| (candidate.0, format!("{}c", candidate.1)));
    cache.into_iter().chain(std::iter::once(candidate))
}

/// Resolve a literal Perl load only through the established search prefix.
fn record_perl_module_search(
    builder: &mut PlanBuilder,
    nest: &Nest,
    request: &str,
    mut candidates: Vec<(crate::SourceNamespace, String)>,
    input: ExecutionInput,
) {
    let mut seen = BTreeSet::new();
    candidates.retain(|(_, path)| seen.insert(path.clone()));
    if candidates.is_empty() {
        return;
    }
    let (resolved, _) = nest.resolve_execution_search_with(
        builder,
        candidates,
        SourcePurpose::DependencySource,
        input,
        false,
        |_, _| {},
        |builder, path, input| {
            // Preloads retain the runtime-option role and phase. Dependency
            // imports get these same effects from record_input_boundary.
            if input.role == ExecutionInputRole::UnexpectedSelected
                && input.assurance == ExecutionAssurance::Exact
                && matches!(
                    input.content,
                    ExecutionContent::Unobserved {
                        reason: ExecutionInputReason::Stale,
                    }
                )
            {
                builder.module_input_effects(path, Some(&input.requester_component), None);
            }
            nest.record_input_boundary(builder, request, input);
        },
    );
    if let SourceResolution::Source { origin, .. } = resolved {
        // The selected Perl module's body is opaque, but it runs.
        nest.record_unsupported_source(builder, &origin);
    }
}

/// A literal Perl package name becomes a file relative to an @INC directory.
fn perl_module_file(module: &str) -> String {
    format!("{}.pm", module.replace("::", "/"))
}

impl PerlImports {
    /// A `-MModule=a,b` or `-mModule` launcher option.
    fn add(&mut self, value: &str, import: bool) -> Result<(), String> {
        let (module, names) = value
            .split_once('=')
            .map_or((value, None), |(m, n)| (m, Some(n)));
        let names = names.map(|names| names.split(',').collect::<Vec<_>>());
        match names {
            Some(names) => self.import(module, Some(&names)),
            None if import => self.import(module, None),
            None => self.import(module, Some(&[])),
        }
    }

    /// Load `module` and import `names`, or its default export list when None.
    fn import(&mut self, module: &str, names: Option<&[&str]>) -> Result<(), String> {
        // (default exports, names importable on request)
        let (defaults, optional): (&[&str], &[&str]) = match module {
            "File::Copy" => {
                self.copy_loaded = true;
                (&["copy", "move"], &[])
            }
            "Cwd" => {
                self.cwd_loaded = true;
                (&["cwd", "getcwd", "fastcwd", "fastgetcwd"], &["realpath"])
            }
            "File::Path" => {
                self.path_loaded = true;
                (&["mkpath", "rmtree"], &["make_path", "remove_tree"])
            }
            "File::Find" => {
                self.find_loaded = true;
                (&["find", "finddepth"], &[])
            }
            "Fcntl" => (
                &[
                    "O_RDONLY", "O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND", "O_EXCL",
                ],
                &[],
            ),
            // An object-oriented client: it exports nothing.
            "HTTP::Tiny" => {
                self.http_loaded = true;
                (&[], &[])
            }
            "MIME::Base64" => {
                self.base64_loaded = true;
                (
                    &["encode_base64", "decode_base64"],
                    &["encoded_base64_length", "decoded_base64_length"],
                )
            }
            "Compress::Zlib" => {
                self.zlib_loaded = true;
                (&["compress", "uncompress", "memGzip", "memGunzip"], &[])
            }
            "Socket" => {
                self.socket_loaded = true;
                (
                    &[
                        "socket",
                        "connect",
                        "sockaddr_in",
                        "inet_aton",
                        "PF_INET",
                        "SOCK_STREAM",
                    ],
                    &[],
                )
            }
            "IO" => {
                self.io_loaded = true;
                (&[], &[])
            }
            _ => return Err(format!("Perl module import {module:?} is not modeled")),
        };
        let Some(names) = names else {
            self.names
                .extend(defaults.iter().map(|name| (*name).into()));
            return Ok(());
        };
        for name in names {
            if module == "Fcntl" && *name == ":DEFAULT" {
                self.names
                    .extend(defaults.iter().map(|name| (*name).into()));
            } else if defaults.contains(name) || optional.contains(name) {
                self.names.insert((*name).into());
            } else {
                return Err(format!("Perl {module} import {name:?} is not modeled"));
            }
        }
        Ok(())
    }

    /// Whether `name` resolves to the module function it is imported from.
    fn owns(&self, name: &str) -> bool {
        self.names.contains(name)
            || (name == "Cwd::realpath" && self.cwd_loaded)
            || (name.starts_with("File::Copy::") && self.copy_loaded)
            || (name.starts_with("File::Path::") && self.path_loaded)
            || (name.starts_with("File::Find::") && self.find_loaded)
            || (name.starts_with("Compress::Zlib::") && self.zlib_loaded)
            || (name == "MIME::Base64::decode_base64" && self.base64_loaded)
    }
}

/// Why the launcher or compiler stopped. A limit is reported as saturation of
/// that limit; a refusal's detail becomes the source's boundary.
pub(crate) enum PerlFailure {
    /// Decoded strings, or concatenated `-e` source, exceed `max_source_bytes`.
    SourceBytes,
    /// Retained values exceed `max_analysis_bytes`.
    AnalysisBytes,
    /// Compiled statements exceed `max_analysis_steps`.
    AnalysisSteps,
    /// The program is outside the bounded grammar, for the stated reason.
    Refused(String),
}

impl From<String> for PerlFailure {
    fn from(detail: String) -> Self {
        Self::Refused(detail)
    }
}

impl From<&str> for PerlFailure {
    fn from(detail: &str) -> Self {
        Self::Refused(detail.into())
    }
}

/// Endings of the details that name source or input existing only at run
/// time: source or an operand the invocation does not spell out, standard
/// input, an environment value the subject does not carry, and a response
/// body. Every other detail names a construct that is in the source and that
/// the bounded grammar or the launcher model does not read.
const RUN_TIME_DETAILS: [&str; 4] = [
    "source is runtime-selected",
    "selects stdin",
    "is not supplied",
    "of an HTTP response body is not analyzed",
];

/// Record a Perl boundary over every known domain. `detail` states what was
/// not read: run-time source or input is a dynamic source, and a construct
/// the frontend does not read is a frontend gap, not code chosen at run time.
pub(crate) fn perl_boundary(builder: &mut PlanBuilder, node: ProvenanceRef, detail: &str) {
    let run_time = RUN_TIME_DETAILS
        .iter()
        .any(|ending| detail.ends_with(ending));
    builder.boundary(Boundary {
        reason: if run_time {
            BoundaryReason::DYNAMIC_SOURCE
        } else {
            BoundaryReason::FRONTEND_PARTIAL
        },
        class: if run_time {
            BoundaryClass::Unresolved
        } else {
            BoundaryClass::Unsupported
        },
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: KNOWN_DOMAINS
            .iter()
            .map(|domain| Domain::new(*domain))
            .collect(),
        provenance: vec![node],
        limit: None,
        detail: Some(detail.into()),
    });
}

/// Analyze Perl source: lex it, compile it, then publish its effects in
/// source order. `imports` are the modules the launcher loaded with `-M`;
/// `depth` is how deep this source nests inside other analyzed source.
pub(crate) fn analyze(
    builder: &mut PlanBuilder,
    nest: &Nest,
    source: &str,
    cwd: Option<&str>,
    scope: Option<ProvenanceRef>,
    imports: &PerlImports,
    depth: u64,
) {
    analyze_perl_source(builder, nest, source, cwd, cwd, scope, imports, depth);
}

/// Launcher models carry the runtime source namespace separately from the
/// process cwd; an exec nested under a shell may have changed either.
#[allow(clippy::too_many_arguments)]
fn analyze_perl_source(
    builder: &mut PlanBuilder,
    nest: &Nest,
    source: &str,
    cwd: Option<&str>,
    runtime_cwd: Option<&str>,
    scope: Option<ProvenanceRef>,
    imports: &PerlImports,
    depth: u64,
) {
    if source.len() as u64 > nest.limits.max_source_bytes {
        builder.note_saturated_at("max_source_bytes", None);
        return;
    }
    if nest.budget.timed_out() {
        builder.note_deadline();
        return;
    }
    // Charge before allocating tokens, decoded values, and pending effects.
    if !charge_analysis_steps(builder, nest.budget, source.len() as u64, None)
        || !charge_analysis_bytes(
            builder,
            nest.budget,
            (source.len() as u64).saturating_mul(64),
            None,
        )
    {
        return;
    }
    let node = builder.node(
        ProvenanceKind::SourceSpan {
            start: 0,
            end: source.len() as u32,
        },
        scope.as_slice(),
    );
    let mut environment_nodes = Vec::new();
    let mut environment_names = BTreeSet::new();
    // Names the command itself unset. Their absence is established, so a
    // refusal over one is a construct the frontend does not read rather than
    // a value the subject does not carry.
    let unset_names = std::cell::RefCell::new(BTreeSet::new());
    let refused = |detail: &str| {
        unset_names
            .borrow()
            .iter()
            .find(|name: &&String| {
                detail == format!("Perl environment value {name:?} is not supplied")
            })
            .map_or_else(
                || detail.to_string(),
                |name| format!("Perl environment value {name:?} is unset, which is not modeled"),
            )
    };
    let mut env = |name: &str| {
        environment_names.insert(name.to_string());
        if nest.current_environment_unsets().contains(name) {
            unset_names.borrow_mut().insert(name.to_string());
            return None;
        }
        if let Some(node) = nest.current_environment_node(name) {
            environment_nodes.push(node);
        }
        if let Some(value) = nest
            .environments
            .borrow()
            .last()
            .and_then(|values| values.get(name))
        {
            return match value {
                Some(ResourceExpr::Literal { value }) => Some(value.clone()),
                _ => None,
            };
        }
        nest.host_environment_context()
            .and_then(|context| context.env.get(name))
            .cloned()
    };
    // Compile the whole bounded program before publishing any source effects:
    // later declarations or syntax can change the meaning of earlier calls.
    let max_bytes = nest.limits.max_source_bytes as usize;
    let parsed = tokenize(
        source,
        max_bytes,
        imports.require_search.is_some(),
        &mut env,
    )
    .and_then(|(tokens, stop)| {
        compile_perl_program(&tokens, stop, imports, nest.budget, max_bytes, &mut env)
    });
    // Custom module directories can change builtin and import ownership. Only
    // extend the existing analysis to a reached literal file or module load.
    if let Some(search) = &imports.require_search
        && !matches!(&parsed, Ok((steps, _, _)) if steps.iter().any(|step| matches!(step, PerlPendingStep::Load { .. } | PerlPendingStep::SearchLoad { .. })))
    {
        perl_boundary(builder, node, &search.boundary);
        return;
    }
    let mut environment_reads = BTreeMap::new();
    for name in environment_names {
        let mut provenance = vec![node];
        provenance.extend(environment_nodes.iter().copied());
        let read = builder.effect(Effect {
            id: Default::default(),
            operation: Operation::new("environment.read"),
            resource: ResourceExpr::Concrete {
                identity: ResourceIdentity::EnvironmentVariable { name: name.clone() },
            },
            attributes: Default::default(),
            modality: Modality::May,
            request_assurance: RequestAssurance::Exact,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: Default::default(),
            provenance,
        });
        if let Some(read) = read {
            environment_reads.insert(name, read);
        }
        builder.declare_coverage(Domain::new("environment"), CoverageLevel::Full);
    }
    match parsed {
        Ok((steps, transfers, refusals)) => {
            let mut provenance = vec![node];
            provenance.extend(environment_nodes);
            provenance.extend(nest.current_cwd_node());
            let mut slots = Vec::with_capacity(steps.len());
            let mut requests = false;
            for step in steps {
                let pending = match step {
                    PerlPendingStep::Effect(pending) => pending,
                    PerlPendingStep::Shell {
                        command,
                        captured,
                        sockets,
                    } => {
                        let sockets = sockets
                            .into_iter()
                            .map(
                                |(descriptor, endpoint)| crate::nest::InheritedSocketDescriptor {
                                    descriptor,
                                    resource: url_endpoint_resource(&endpoint),
                                    attributes: Default::default(),
                                    provenance: vec![node],
                                },
                            )
                            .collect();
                        let previous_sockets =
                            nest.budget.replace_inherited_socket_descriptors(sockets);
                        nest_shell(builder, nest, command, cwd, node, depth, captured);
                        nest.budget
                            .replace_inherited_socket_descriptors(previous_sockets);
                        slots.push(None);
                        continue;
                    }
                    PerlPendingStep::Argv(argv) => {
                        nest_argv(builder, nest, &argv, cwd, node, depth);
                        slots.push(None);
                        continue;
                    }
                    PerlPendingStep::DecodedCode { shell } => {
                        record_decoded_code(builder, node, shell);
                        slots.push(None);
                        continue;
                    }
                    PerlPendingStep::Request { operation, url } => {
                        requests = true;
                        slots.push(builder.effect(Effect {
                            id: Default::default(),
                            operation: Operation::new(operation),
                            resource: url_endpoint_resource(&url),
                            attributes: Default::default(),
                            modality: Modality::May,
                            request_assurance: RequestAssurance::Exact,
                            realm: effinterp_proto::ExecutionRealm::Host,
                            condition: None,
                            execution: Default::default(),
                            provenance: provenance.clone(),
                        }));
                        continue;
                    }
                    PerlPendingStep::Load { path, prefer_pmc } => {
                        // A direct .pm require still has a possible .pmc
                        // winner, even though it does not consult @INC.
                        if prefer_pmc
                            && path.ends_with(".pm")
                            && let Some(candidate) =
                                crate::paths::join_source_path(runtime_cwd, &path)
                        {
                            let input = nest.source_input(
                                builder,
                                &path,
                                SourcePurpose::DependencySource,
                                ExecutionContent::Unobserved {
                                    reason: ExecutionInputReason::ResolverUnavailable,
                                },
                                &builder.current_execution_component(),
                            );
                            record_perl_module_search(
                                builder,
                                nest,
                                &path,
                                perl_file_candidates(candidate, true).collect(),
                                input,
                            );
                            slots.push(None);
                            continue;
                        }
                        // An explicit file load selects this written source
                        // without consulting @INC.
                        if let Some((_, selected)) =
                            crate::paths::join_source_path(runtime_cwd, &path)
                            && nest.has_named_source_write(builder, &selected)
                        {
                            nest.record_source_boundary(
                                builder,
                                &selected,
                                SourcePurpose::DependencySource,
                                ExecutionContent::Unobserved {
                                    reason: ExecutionInputReason::Stale,
                                },
                                &builder.current_execution_component(),
                            );
                            slots.push(None);
                            continue;
                        }
                        // The execution carries the read's provenance, which
                        // is what binds a file read to the code it supplies.
                        let load = builder.node(
                            ProvenanceKind::ModelApplication {
                                model: "perl/load-file@v0".to_string(),
                            },
                            &[node],
                        );
                        let file = crate::paths::resolve_fs_path_with_cwd(
                            &path,
                            builder.current_execution_cwd().or_else(|| {
                                cwd.map(|cwd| crate::paths::resolve_fs_path(cwd, None))
                            }),
                        );
                        let mut effect = Effect {
                            id: Default::default(),
                            operation: Operation::new("filesystem.read"),
                            resource: file,
                            attributes: [(
                                "access_purpose".to_string(),
                                AttrValue::String("program_input".into()),
                            )]
                            .into_iter()
                            .collect(),
                            modality: Modality::May,
                            request_assurance: RequestAssurance::Conservative,
                            realm: effinterp_proto::ExecutionRealm::Host,
                            condition: None,
                            execution: Default::default(),
                            provenance: vec![load],
                        };
                        let read = builder.effect(effect.clone());
                        effect.operation = Operation::new("process.code_execution");
                        effect.resource = code_runner_process(builder, false);
                        effect.attributes =
                            [("source".to_string(), AttrValue::String("file".into()))]
                                .into_iter()
                                .collect();
                        if let Some(provenance) =
                            read.and_then(|read| builder.effect_provenance(read as usize))
                        {
                            effect.provenance = provenance.to_vec();
                        }
                        let execution = builder.effect(effect);
                        if let (Some(read), Some(execution)) = (read, execution) {
                            builder.transfer_binding(TransferBinding::new(read, execution));
                        }
                        slots.push(None);
                        continue;
                    }
                    PerlPendingStep::SearchLoad {
                        specifier,
                        file,
                        prefer_pmc,
                    } => {
                        let search = imports
                            .require_search
                            .as_ref()
                            .expect("compiled require search");
                        let input = nest.source_input(
                            builder,
                            &specifier,
                            SourcePurpose::DependencySource,
                            ExecutionContent::Unobserved {
                                reason: ExecutionInputReason::ResolverUnavailable,
                            },
                            &builder.current_execution_component(),
                        );
                        record_perl_module_search(
                            builder,
                            nest,
                            &specifier,
                            perl_module_candidates(
                                runtime_cwd,
                                &file,
                                prefer_pmc,
                                search.directories.iter().map(Option::as_deref),
                            ),
                            input,
                        );
                        slots.push(None);
                        continue;
                    }
                    PerlPendingStep::Output(source) => {
                        if let Some(source) = slots.get(source as usize).copied().flatten() {
                            builder.flow_stage(crate::flow::FlowStage {
                                execution: Some(builder.current_execution()),
                                effects: vec![source],
                                bindings: vec![crate::flow::PortBinding {
                                    assurance: effinterp_proto::CausalAssurance::Conservative,
                                    from: crate::flow::BindEnd::Effect(source),
                                    to: crate::flow::BindEnd::Port(effinterp_proto::Port::Stdout),
                                }],
                                provenance: vec![node],
                            });
                        }
                        slots.push(None);
                        continue;
                    }
                    PerlPendingStep::EnvironmentOutput(names) => {
                        let reads: Vec<_> = names
                            .iter()
                            .filter_map(|name| environment_reads.get(name).copied())
                            .collect();
                        for &read in &reads {
                            builder.mark_program_environment_output(read);
                        }
                        crate::flow::effects_to_stdout(
                            builder,
                            reads,
                            effinterp_proto::CausalAssurance::Exact,
                            vec![node],
                        );
                        slots.push(None);
                        continue;
                    }
                    PerlPendingStep::RemoteCode { shell } => {
                        let resource = code_runner_process(builder, shell);
                        slots.push(
                            builder.effect(Effect {
                                id: Default::default(),
                                operation: Operation::new("process.code_execution"),
                                resource,
                                attributes: [(
                                    "source".to_string(),
                                    AttrValue::String("argument".into()),
                                )]
                                .into_iter()
                                .collect(),
                                modality: Modality::May,
                                request_assurance: RequestAssurance::Conservative,
                                realm: effinterp_proto::ExecutionRealm::Host,
                                condition: None,
                                execution: Default::default(),
                                provenance: vec![node],
                            }),
                        );
                        continue;
                    }
                };
                let mut attributes = std::collections::BTreeMap::new();
                if let Some(purpose) = pending.access_purpose {
                    attributes.insert(
                        "access_purpose".to_string(),
                        AttrValue::String(purpose.to_string()),
                    );
                }
                if let Some(disclosure) = pending.disclosure {
                    attributes.insert(
                        "disclosure".to_string(),
                        AttrValue::String(disclosure.to_string()),
                    );
                }
                if let Some(action) = pending.action {
                    attributes.insert("action".to_string(), AttrValue::String(action.to_string()));
                }
                if pending.recursive {
                    attributes.insert("recursive".to_string(), AttrValue::Bool(true));
                }
                if pending.directory {
                    attributes.insert("directory".to_string(), AttrValue::Bool(true));
                }
                for grant in pending.grants {
                    attributes.insert(grant.to_string(), AttrValue::Bool(true));
                }
                let mut provenance = provenance.clone();
                if pending.glob {
                    // The compiler established this glob's complete selection;
                    // its pattern is the request, not an unknown path's bound.
                    let model = builder.node(
                        ProvenanceKind::ModelApplication {
                            model: "perl/filesystem-glob@v0".into(),
                        },
                        &provenance,
                    );
                    provenance.push(model);
                }
                slots.push(builder.effect(Effect {
                    id: Default::default(),
                    operation: Operation::new(pending.operation),
                    resource: {
                        let cwd = builder
                            .current_execution_cwd()
                            .or_else(|| cwd.map(|cwd| crate::paths::resolve_fs_path(cwd, None)));
                        if pending.unresolved {
                            crate::value::unresolved_resource("filesystem")
                        } else if pending.glob {
                            crate::paths::filesystem_glob(
                                &pending.path,
                                cwd,
                                builder.path_platform(),
                            )
                        } else {
                            let path = crate::paths::resolve_fs_path_with_cwd(&pending.path, cwd);
                            if pending.canonical {
                                ResourceExpr::Property {
                                    base: Box::new(path),
                                    name: "realpath".into(),
                                }
                            } else {
                                path
                            }
                        }
                    },
                    attributes,
                    modality: Modality::May,
                    request_assurance: RequestAssurance::Exact,
                    realm: effinterp_proto::ExecutionRealm::Host,
                    condition: None,
                    execution: Default::default(),
                    provenance,
                }));
            }
            for transfer in transfers {
                if let (Some(source), Some(destination)) = (
                    slots.get(transfer.source as usize).copied().flatten(),
                    slots.get(transfer.destination as usize).copied().flatten(),
                ) {
                    builder.transfer_binding(TransferBinding {
                        source,
                        destination,
                        assurance: transfer.assurance,
                    });
                }
            }
            for detail in &refusals {
                perl_boundary(builder, node, &refused(detail));
            }
            if refusals.is_empty() {
                for domain in ["filesystem", "process"] {
                    builder.declare_coverage(Domain::new(domain), CoverageLevel::Full);
                }
                if requests {
                    builder.declare_coverage(Domain::new("network"), CoverageLevel::Full);
                }
            }
        }
        Err(PerlFailure::SourceBytes) => {
            builder.note_saturated_at("max_source_bytes", None);
        }
        Err(PerlFailure::AnalysisBytes) => {
            builder.note_saturated_at("max_analysis_bytes", None);
        }
        Err(PerlFailure::AnalysisSteps) => {
            builder.note_saturated_at("max_analysis_steps", None);
        }
        Err(PerlFailure::Refused(detail)) => perl_boundary(builder, node, &refused(&detail)),
    }
}

/// The process that runs code the program supplies: this interpreter for
/// `eval`, `do` and `require`, or the shell `system` and `exec` hand a string
/// to, whose identity is not established here.
fn code_runner_process(builder: &PlanBuilder, shell: bool) -> ResourceExpr {
    match builder.launching_command() {
        Some(command) if !shell => ResourceExpr::Concrete {
            identity: crate::paths::process_identity_with_cwd(
                &[crate::word::Word::literal(command)],
                builder.current_execution_cwd(),
            ),
        },
        _ => unresolved_resource("process"),
    }
}

/// The decode's output becomes code for Perl or the command it launches.
fn record_decoded_code(builder: &mut PlanBuilder, node: ProvenanceRef, shell: bool) {
    let resource = code_runner_process(builder, false);
    let model = builder.node(
        ProvenanceKind::ModelApplication {
            model: "perl/mime-base64@v0".to_string(),
        },
        &[node],
    );
    let decode = builder.effect(Effect {
        id: Default::default(),
        operation: Operation::new("process.stream_transform"),
        resource: resource.clone(),
        attributes: [("transform".to_string(), AttrValue::String("decode".into()))]
            .into_iter()
            .collect(),
        modality: Modality::May,
        request_assurance: RequestAssurance::Exact,
        realm: effinterp_proto::ExecutionRealm::Host,
        condition: None,
        execution: Default::default(),
        provenance: vec![node, model],
    });
    let execution = builder.effect(Effect {
        id: Default::default(),
        operation: Operation::new("process.code_execution"),
        resource: if shell {
            code_runner_process(builder, true)
        } else {
            resource
        },
        attributes: [("source".to_string(), AttrValue::String("argument".into()))]
            .into_iter()
            .collect(),
        modality: Modality::May,
        request_assurance: RequestAssurance::Conservative,
        realm: effinterp_proto::ExecutionRealm::Host,
        condition: None,
        execution: Default::default(),
        provenance: vec![node],
    });
    if let (Some(decode), Some(execution)) = (decode, execution) {
        builder.flow_stage(crate::flow::FlowStage {
            execution: Some(builder.current_execution()),
            effects: vec![decode, execution],
            bindings: vec![crate::flow::PortBinding {
                assurance: effinterp_proto::CausalAssurance::Exact,
                from: crate::flow::BindEnd::Effect(decode),
                to: crate::flow::BindEnd::Effect(execution),
            }],
            provenance: vec![node],
        });
    }
}
