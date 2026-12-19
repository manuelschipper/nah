//! Helpers shared by command models.

use std::collections::BTreeMap;

use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    Effect, ExecutionAssurance, ExecutionContent, ExecutionEdgeKind, ExecutionInputReason,
    ExecutionInputRole, ExecutionPhase, ExecutionRealm, ExecutionSelection, ExecutionSelector,
    Fact, Modality, ObservationOutcome, ObservationQuery, ObservationRefusal, Operation, PathKind,
    Port, ProvenanceKind, ProvenanceRef, ResourceExpr, ResourceIdentity, SourceDialect, Subject,
};

use crate::SourcePurpose;
use crate::builder::PlanBuilder;
use crate::models::{InvocationCtx, ModelBindingEnd, ModelCausalBinding};
use crate::nest::{SourceResolution, Transition};
use crate::paths::executable_identity;
use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};
use effinterp_model_schema::EffectSelection;

pub(crate) type Attrs = BTreeMap<String, AttrValue>;

/// A list attribute of every value in invocation order, or `None` when any
/// element is unknown. Callers leave an incomplete list unemitted, so a
/// matcher reads its absence as unknown rather than as a shorter list.
pub(crate) fn complete_list(
    values: impl IntoIterator<Item = Option<AttrValue>>,
) -> Option<AttrValue> {
    values
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .map(AttrValue::List)
}

/// Marks a parsed content-file operand without changing unrelated filesystem reads.
pub(crate) fn program_input_attrs() -> Attrs {
    BTreeMap::from([(
        "access_purpose".into(),
        AttrValue::String("program_input".into()),
    )])
}

pub(crate) fn program_output_attrs() -> Attrs {
    BTreeMap::from([("disclosure".into(), AttrValue::String("contents".into()))])
}

/// Evidence for a download whose output names are remote-selected. A directory
/// is retained only when the invocation names it, with the same parent
/// resolution as filesystem effects.
pub(crate) fn unnamed_download_attrs(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    directory: Option<&Word>,
    recursive: bool,
) -> Attrs {
    let mut attrs = Attrs::new();
    if !builder.is_host_realm() {
        return attrs;
    }
    let here = Word::literal(".");
    if let Some(path) = concrete_fs_path(&ctx.resolve_fs_word(directory.unwrap_or(&here))) {
        let pattern = format!("{}/*", path.trim_end_matches('/'));
        let directory = resolved_pattern_name(&builder.budget(), &pattern)
            .and_then(|p| p.strip_suffix("/*").map(str::to_owned))
            .filter(|p| !p.is_empty())
            .unwrap_or(path);
        attrs.insert(
            effinterp_proto::UNNAMED_DOWNLOAD_DIRECTORY.into(),
            AttrValue::String(directory),
        );
        if recursive {
            attrs.insert(
                effinterp_proto::UNNAMED_DOWNLOAD_RECURSIVE.into(),
                AttrValue::Bool(true),
            );
        }
    }
    attrs
}

/// Record bytes written under a directory by a downloader that does not
/// state a local filename. This is an ordinary transfer to an unresolved
/// filesystem resource; resource transitions decide which file it reaches.
pub(crate) fn emit_unnamed_download_write(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    directory: &Word,
    attrs: Attrs,
    download: u32,
) {
    if let Some(write) = fs_arg_effect(
        builder,
        ctx,
        model_node,
        index,
        directory,
        "filesystem.write",
        ResourceExpr::Property {
            base: Box::new(ctx.resolve_fs_word(directory)),
            name: "remote_selected_filename".into(),
        },
        attrs,
    ) {
        builder.transfer_binding(crate::resource_transfer::TransferBinding::new(
            download, write,
        ));
    }
}

/// Derive an unresolved download output from the declarative model's write,
/// retaining its provenance and using the already parsed directory.
pub(crate) fn emit_unnamed_download_from_write(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    download: usize,
    mut write: Effect,
    directory: &Word,
    recursive: bool,
) {
    write.resource = ResourceExpr::Property {
        base: Box::new(ctx.resolve_fs_word(directory)),
        name: "remote_selected_filename".into(),
    };
    write.attributes = unnamed_download_attrs(builder, ctx, Some(directory), recursive);
    if let Some(output) = builder.effect(write) {
        builder.transfer_binding(crate::resource_transfer::TransferBinding::new(
            download as u32,
            output,
        ));
    }
}

/// The output attributes of a write that leaves members of an archive
/// ([`ARCHIVE_MEMBERS`]).
pub(crate) fn archive_member_output_attrs() -> Attrs {
    let mut attributes = program_output_attrs();
    attributes.insert(ARCHIVE_MEMBERS.into(), AttrValue::Bool(true));
    attributes
}

/// Retain a configuration lookup even when its current value is absent, so
/// callers can observe the named input before relying on the analyzed route.
pub(crate) fn environment_input(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    name: &str,
) {
    builder.boundary_with_coverage(
        Boundary {
            reason: BoundaryReason::ENVIRONMENT_CONFIGURATION,
            class: BoundaryClass::Unmodeled,
            scope: BoundaryScope::Environment,
            affected_resource: None,
            callee: None,
            domains: vec![Domain::new("environment")],
            provenance: vec![model_node],
            limit: None,
            detail: Some(
                "Only selected command configuration environment inputs are modeled".into(),
            ),
        },
        CoverageLevel::Partial,
    );
    arg_effect(
        builder,
        ctx,
        model_node,
        0,
        "environment.read",
        ResourceExpr::Concrete {
            identity: ResourceIdentity::EnvironmentVariable { name: name.into() },
        },
        Default::default(),
    );
}

/// The value of `name` this invocation sees: `Some(Some(text))` when it is
/// set to known text, `Some(None)` when it is known unset, and `None` when
/// the host has not said, which an environment read asks it.
pub(crate) fn known_environment_value(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    name: &str,
) -> Option<Option<String>> {
    match ctx.environment_value(name) {
        Some(ResourceExpr::Literal { value }) => return Some(Some(value)),
        Some(_) => return None,
        None => {}
    }
    if ctx.nest.environment_is_closed()
        || ctx.nest.current_environment_unsets().contains(name)
        || ctx
            .nest
            .host_environment_context()
            .is_some_and(|context| context.env_unset.contains(name))
    {
        return Some(None);
    }
    arg_effect(
        builder,
        ctx,
        model_node,
        0,
        "environment.read",
        ResourceExpr::Concrete {
            identity: ResourceIdentity::EnvironmentVariable { name: name.into() },
        },
        Default::default(),
    );
    None
}

/// Frontend used for one runtime-selected byte buffer.
#[derive(Clone, Copy)]
pub(crate) enum RuntimeSourceLanguage {
    Shell,
    /// A shell startup file the shell itself selects, such as a login
    /// shell's `/etc/profile` or `~/.profile`. Like a launched script, its
    /// bytes decide what the launch does wherever it lives.
    StartupShell,
    Python,
    PythonModule,
    JavaScript(SourceDialect),
    Source(&'static str),
    Executable,
    /// A shell also interprets executable text without a shebang after ENOEXEC.
    ShellExecutable,
    Opaque,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuntimeSourceOutcome {
    Selected,
    Missing,
    Boundary,
}

impl RuntimeSourceLanguage {
    fn purpose(self) -> SourcePurpose {
        if matches!(self, Self::Executable | Self::ShellExecutable) {
            SourcePurpose::ExecutableInput
        } else if matches!(self, Self::StartupShell) {
            SourcePurpose::LaunchedScript
        } else {
            SourcePurpose::InvocationInput
        }
    }
}

/// Resolve and analyze one directly named runtime-selected source.
#[allow(clippy::too_many_arguments)]
pub(crate) fn runtime_selected_source(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    request: &str,
    role: ExecutionInputRole,
    phase: ExecutionPhase,
    selector: ExecutionSelector,
    language: RuntimeSourceLanguage,
) -> bool {
    let component = runtime_component(ctx);
    let purpose = language.purpose();
    let mut input = ctx.nest.source_input(
        builder,
        request,
        purpose,
        ExecutionContent::Unobserved {
            reason: ExecutionInputReason::ResolverUnavailable,
        },
        &component,
    );
    input.role = role;
    input.phase = phase;
    input.selector = selector;
    input.selection = ExecutionSelection::Direct {
        request: request.to_string(),
    };
    let Some((namespace, path)) = crate::paths::join_source_path(ctx.runtime_cwd, request) else {
        input.selected = None;
        input.assurance = ExecutionAssurance::Widened;
        input.content = ExecutionContent::Unobserved {
            reason: ExecutionInputReason::NamespaceDenied,
        };
        ctx.nest.record_input_boundary(builder, request, input);
        return false;
    };
    input.selected = Some(ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path: path.clone() },
    });
    let resolved =
        ctx.nest
            .resolve_execution_input(builder, path.clone(), namespace, purpose, input);
    if phase_runs_before_program(phase)
        && !matches!(
            resolved,
            SourceResolution::Source { .. } | SourceResolution::AlreadySelected
        )
    {
        unobserved_code_sink(builder, ctx, model_node, path);
    }
    analyze_runtime_source(builder, ctx, model_node, phase, language, resolved)
}

/// The phases in which the invocation itself names the file the runtime runs
/// before the program: a preload option or a startup variable.
fn phase_runs_before_program(phase: ExecutionPhase) -> bool {
    matches!(phase, ExecutionPhase::Preload | ExecutionPhase::Startup)
}

/// A file the invocation names to run before the program runs as code whether
/// or not its content can be read: a file downloaded earlier in the command
/// is stale here. The read and the execution it supplies are recorded as they
/// are for a selection whose content is observed, so a flow into the file
/// reaches a code sink.
fn unobserved_code_sink(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    path: String,
) {
    let read = builder.effect(Effect {
        request_assurance: effinterp_proto::RequestAssurance::Conservative,
        id: Default::default(),
        operation: Operation::new("filesystem.read"),
        resource: ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        },
        attributes: program_input_attrs(),
        modality: Modality::May,
        realm: effinterp_proto::ExecutionRealm::Host,
        condition: None,
        execution: effinterp_proto::ExecutionNodeRef(0),
        provenance: vec![model_node],
    });
    file_code_execution(builder, ctx, model_node, read);
}

/// The execution of the code a file read supplies. The execution carries the
/// read's provenance, which is what binds a file read to the code it
/// supplies.
pub(crate) fn file_code_execution(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    read: Option<u32>,
) {
    let provenance = read
        .and_then(|read| builder.effect_provenance(read as usize))
        .map_or_else(|| vec![model_node], <[ProvenanceRef]>::to_vec);
    builder.effect(Effect {
        request_assurance: effinterp_proto::RequestAssurance::Conservative,
        id: Default::default(),
        operation: Operation::new("process.code_execution"),
        resource: code_execution_resource(ctx),
        attributes: Attrs::from([("source".to_string(), AttrValue::String("file".into()))]),
        modality: Modality::May,
        realm: effinterp_proto::ExecutionRealm::Host,
        condition: None,
        execution: effinterp_proto::ExecutionNodeRef(0),
        provenance,
    });
}

/// Resolve an ordered runtime search and analyze its first observed winner.
#[allow(clippy::too_many_arguments)]
pub(crate) fn runtime_searched_source(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    request: &str,
    candidates: Vec<String>,
    role: ExecutionInputRole,
    phase: ExecutionPhase,
    selector: ExecutionSelector,
    language: RuntimeSourceLanguage,
    record_missing: bool,
) -> RuntimeSourceOutcome {
    let foreign_path = !builder.is_host_realm() && selector == ExecutionSelector::SearchPath;
    let component = runtime_component(ctx);
    let windows_path = selector == ExecutionSelector::SearchPath
        && ctx.os_dialect(builder) == effinterp_proto::OsDialect::Windows;
    let purpose = if windows_path {
        SourcePurpose::LaunchedExecutable
    } else {
        language.purpose()
    };
    let mut input = ctx.nest.source_input(
        builder,
        request,
        purpose,
        ExecutionContent::Unobserved {
            reason: ExecutionInputReason::ResolverUnavailable,
        },
        &component,
    );
    input.role = role;
    input.phase = phase;
    input.selector = selector;
    let mut seen = std::collections::BTreeSet::new();
    let mut unmapped = false;
    let candidates = candidates
        .into_iter()
        .map(|candidate| {
            if foreign_path {
                ctx.executable_source_location(builder, &candidate)
            } else if windows_path {
                // The executable search already resolved these Windows
                // candidates to absolute host paths in the launcher's syntax.
                Some((crate::SourceNamespace::Host, candidate))
            } else {
                crate::paths::join_source_path(ctx.runtime_cwd, &candidate)
            }
        })
        // A candidate outside the served namespace might exist. It prevents
        // a later candidate from being selected as the first executable.
        .take_while(|candidate| {
            unmapped = foreign_path && candidate.is_none();
            !unmapped
        })
        .flatten()
        .filter(|(_, path)| seen.insert(path.clone()))
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        if !record_missing {
            return RuntimeSourceOutcome::Missing;
        }
        input.selected = None;
        input.assurance = ExecutionAssurance::Widened;
        input.content = ExecutionContent::Unobserved {
            reason: ExecutionInputReason::NamespaceDenied,
        };
        ctx.nest.record_input_boundary(builder, request, input);
        return RuntimeSourceOutcome::Boundary;
    }
    // A candidate this command wrote earlier is the one an unobserved search
    // stopped at: the host has no file to offer before it.
    let written = candidates.iter().find_map(|(_, path)| {
        match builder.written_executable_source(path, |resource, path| {
            ctx.nest.source_mutation_may_alias(resource, path)
        }) {
            crate::builder::WrittenSource::Host => None,
            crate::builder::WrittenSource::Stale {
                named_path: Some(written),
                ..
            } => Some(written),
            _ => Some(path.clone()),
        }
    });
    let (resolved, exhausted) = ctx.nest.resolve_execution_search(
        builder,
        candidates,
        purpose,
        input,
        record_missing && !unmapped,
    );
    if exhausted {
        if unmapped {
            runtime_unobserved_input(
                builder,
                ctx,
                request,
                role,
                phase,
                ExecutionSelector::SearchPath,
                ExecutionInputReason::NamespaceDenied,
            );
            return RuntimeSourceOutcome::Boundary;
        }
        return RuntimeSourceOutcome::Missing;
    }
    match resolved {
        SourceResolution::Source { ref source, .. } => {
            // A mounted executable's bytes can establish a script. Opaque
            // bytes do not establish which implementation of the tool runs.
            let opaque = foreign_path
                && crate::exec::executable_subject(
                    source,
                    ctx.cwd,
                    matches!(language, RuntimeSourceLanguage::ShellExecutable),
                )
                .is_none();
            analyze_runtime_source(builder, ctx, model_node, phase, language, resolved);
            if opaque {
                RuntimeSourceOutcome::Boundary
            } else {
                RuntimeSourceOutcome::Selected
            }
        }
        SourceResolution::UnsupportedEncoding if foreign_path => RuntimeSourceOutcome::Boundary,
        SourceResolution::UnsupportedEncoding | SourceResolution::AlreadySelected => {
            RuntimeSourceOutcome::Selected
        }
        SourceResolution::Refused(_) | SourceResolution::Unavailable => {
            if (phase_runs_before_program(phase) || purpose == SourcePurpose::LaunchedExecutable)
                && let Some(path) = written
            {
                unobserved_code_sink(builder, ctx, model_node, path);
            }
            RuntimeSourceOutcome::Boundary
        }
    }
}

/// A runtime module search stopped at `requests[stopped]`, a candidate it
/// could not establish. A candidate from there on that a write of this call
/// names may still be the file the runtime runs: record those as possible
/// code inputs.
#[allow(clippy::too_many_arguments)]
pub(crate) fn runtime_possible_written_source(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    request: &str,
    requests: &[(crate::SourceNamespace, String)],
    stopped: usize,
    role: ExecutionInputRole,
    phase: ExecutionPhase,
    selector: ExecutionSelector,
) {
    let mut input = ctx.nest.source_input(
        builder,
        request,
        SourcePurpose::InvocationInput,
        ExecutionContent::Unobserved {
            reason: ExecutionInputReason::Stale,
        },
        &runtime_component(ctx),
    );
    input.role = role;
    input.phase = phase;
    input.selector = selector;
    ctx.nest
        .record_possible_written_modules(builder, &requests[stopped..], &input);
}

/// Retain a selector whose winner cannot be observed safely.
pub(crate) fn runtime_unobserved_input(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    request: &str,
    role: ExecutionInputRole,
    phase: ExecutionPhase,
    selector: ExecutionSelector,
    reason: ExecutionInputReason,
) {
    runtime_unobserved_input_scoped(builder, ctx, request, role, phase, selector, reason, None);
}

/// Retain a selector with uncertainty confined to its declared effect domains.
#[allow(clippy::too_many_arguments)]
pub(crate) fn runtime_unobserved_input_scoped(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    request: &str,
    role: ExecutionInputRole,
    phase: ExecutionPhase,
    selector: ExecutionSelector,
    reason: ExecutionInputReason,
    domains: Option<&[&str]>,
) {
    let component = runtime_component(ctx);
    let mut input = ctx.nest.source_input(
        builder,
        request,
        SourcePurpose::InvocationInput,
        ExecutionContent::Unobserved { reason },
        &component,
    );
    input.role = role;
    input.phase = phase;
    input.selector = selector;
    input.selected = None;
    input.assurance = ExecutionAssurance::Widened;
    input.selection = ExecutionSelection::Direct {
        request: request.to_string(),
    };
    ctx.nest
        .record_input_boundary_scoped(builder, request, input, domains);
}

fn runtime_component(ctx: &InvocationCtx<'_>) -> String {
    ctx.argv[0]
        .as_literal()
        .and_then(|command| command.rsplit('/').next())
        .unwrap_or("runtime")
        .to_string()
}

fn analyze_runtime_source(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    phase: ExecutionPhase,
    language: RuntimeSourceLanguage,
    resolved: SourceResolution,
) -> bool {
    if matches!(resolved, SourceResolution::AlreadySelected) {
        return true;
    }
    let SourceResolution::Source { origin, source } = resolved else {
        return false;
    };
    // CommonJS file search can select data or native code, neither of which
    // may be interpreted as JavaScript source.
    if matches!(language, RuntimeSourceLanguage::JavaScript(_))
        && matches!(
            std::path::Path::new(&origin)
                .extension()
                .and_then(|ext| ext.to_str()),
            Some("json" | "node")
        )
    {
        ctx.nest.record_unsupported_source(builder, &origin);
        return true;
    }
    if matches!(language, RuntimeSourceLanguage::PythonModule) && !origin.ends_with(".py") {
        ctx.nest.record_unsupported_source(builder, &origin);
        return true;
    }
    let mut launch_argv = Vec::new();
    let subject = match language {
        RuntimeSourceLanguage::Shell | RuntimeSourceLanguage::StartupShell => Subject::Shell {
            source,
            cwd: ctx.cwd.map(str::to_string),
            context: Default::default(),
        },
        RuntimeSourceLanguage::Python | RuntimeSourceLanguage::PythonModule => Subject::Source {
            dialect: None,
            language: "python".into(),
            source,
            cwd: ctx.cwd.map(str::to_string),
            context: Default::default(),
        },
        RuntimeSourceLanguage::JavaScript(dialect) => Subject::Source {
            language: "js".into(),
            source,
            dialect: Some(dialect),
            cwd: ctx.cwd.map(str::to_string),
            context: Default::default(),
        },
        RuntimeSourceLanguage::Source(language) => Subject::Source {
            dialect: None,
            language: language.to_string(),
            source,
            cwd: ctx.cwd.map(str::to_string),
            context: Default::default(),
        },
        RuntimeSourceLanguage::Executable | RuntimeSourceLanguage::ShellExecutable => {
            let selected = if ctx.os_dialect(builder) == effinterp_proto::OsDialect::Windows {
                crate::exec::windows_executable_subject(
                    &origin,
                    &source,
                    ctx.cwd,
                    matches!(language, RuntimeSourceLanguage::ShellExecutable),
                )
            } else {
                crate::exec::executable_subject(
                    &source,
                    ctx.cwd,
                    matches!(language, RuntimeSourceLanguage::ShellExecutable),
                )
            };
            let Some((subject, _, interpreter)) = selected else {
                ctx.nest.record_unsupported_source(builder, &origin);
                return true;
            };
            launch_argv.push(ResourceExpr::Literal { value: interpreter });
            launch_argv.extend(ctx.argv.iter().map(crate::nest::word_resource));
            subject
        }
        RuntimeSourceLanguage::Opaque => {
            ctx.nest.record_unsupported_source(builder, &origin);
            return true;
        }
    };
    let mut launch_evidence = vec![model_node];
    if !launch_argv.is_empty() {
        launch_evidence
            .extend((0..ctx.argv.len()).map(|index| arg_node(builder, ctx, index as u32)));
    }
    let shell_launch = matches!(subject, Subject::Shell { .. }) && phase == ExecutionPhase::Main;
    if shell_launch {
        *ctx.nest.shell_arguments.borrow_mut() = Some(shell_launch_arguments(builder, ctx, 0));
    }
    {
        let source_cwd = crate::models::source_parent(&origin).to_string();
        ctx.nest.nest(
            builder,
            Transition::file(subject)
                .executable_source(
                    matches!(
                        language,
                        RuntimeSourceLanguage::Executable | RuntimeSourceLanguage::ShellExecutable
                    )
                    .then_some(matches!(language, RuntimeSourceLanguage::ShellExecutable)),
                )
                .argv(launch_argv)
                .origin(origin)
                .kind(runtime_selection_edge(phase))
                .source_cwd(Some(&source_cwd))
                .runtime_cwd(ctx.runtime_cwd)
                .cwd(ctx.cwd_resource.clone(), ctx.cwd_node),
            &launch_evidence,
            ctx.depth,
        );
    };
    if shell_launch {
        ctx.nest.shell_arguments.borrow_mut().take();
    }
    true
}

fn runtime_selection_edge(phase: ExecutionPhase) -> ExecutionEdgeKind {
    match phase {
        ExecutionPhase::Main => ExecutionEdgeKind::Launch,
        ExecutionPhase::Startup => ExecutionEdgeKind::Startup,
        ExecutionPhase::Preload => ExecutionEdgeKind::Preload,
        ExecutionPhase::Import => ExecutionEdgeKind::Import,
        ExecutionPhase::NativeLoader => ExecutionEdgeKind::NativeLoader,
        ExecutionPhase::BuildHook => ExecutionEdgeKind::BuildHook,
        ExecutionPhase::PackageHook => ExecutionEdgeKind::PackageHook,
        ExecutionPhase::VcsHook => ExecutionEdgeKind::VcsHook,
        ExecutionPhase::Plugin => ExecutionEdgeKind::Plugin,
    }
}

pub(crate) fn stdin_stdout_binding() -> ModelCausalBinding {
    ModelCausalBinding {
        assurance: effinterp_proto::CausalAssurance::Conservative,
        from: ModelBindingEnd::Port(Port::Stdin),
        to: ModelBindingEnd::Port(Port::Stdout),
    }
}

pub(crate) fn filesystem_read_stdout_binding() -> ModelCausalBinding {
    ModelCausalBinding {
        assurance: effinterp_proto::CausalAssurance::Conservative,
        from: ModelBindingEnd::Effect {
            operation: "filesystem.read".to_string(),
            selection: EffectSelection::All,
        },
        to: ModelBindingEnd::Port(Port::Stdout),
    }
}

pub(crate) fn operands_read_stdin(operands: &[(u32, &Word)]) -> bool {
    operands.is_empty()
        || operands
            .iter()
            .any(|(_, operand)| operand.as_literal() == Some("-"))
}

/// Lower a symbolic command operand without assigning it to a concrete
/// resource identity.
pub(crate) fn symbolic_expr(word: &Word, family: &str) -> ResourceExpr {
    let mut parts = word
        .parts
        .iter()
        .map(|part| match part {
            WordPart::Literal(value) => ResourceExpr::Literal {
                value: value.clone(),
            },
            WordPart::Env(name) => ResourceExpr::Environment { name: name.clone() },
            WordPart::Value(value) => value.clone(),
            WordPart::Glob(_) | WordPart::Union(_) | WordPart::Unknown => {
                unresolved_resource(family)
            }
        })
        .collect::<Vec<_>>();
    if parts.len() == 1 {
        parts.pop().unwrap()
    } else {
        ResourceExpr::Join { parts }
    }
}

/// Build a remote network endpoint while preserving symbolic host parts.
pub(crate) fn remote_endpoint(host_parts: Vec<WordPart>, scheme: &str) -> ResourceExpr {
    let host = Word::new(host_parts);
    if let Some(host) = host.as_literal() {
        return ResourceExpr::Concrete {
            identity: ResourceIdentity::NetworkEndpoint {
                host: host.rsplit('@').next().unwrap_or(host).to_string(),
                scheme: Some(scheme.to_string()),
                port: None,
                path: None,
            },
        };
    }
    let mut parts = vec![ResourceExpr::Literal {
        value: format!("{scheme}://"),
    }];
    match symbolic_expr(&host, "network") {
        ResourceExpr::Join { parts: host_parts } => parts.extend(host_parts),
        host => parts.push(host),
    }
    ResourceExpr::Join { parts }
}

/// Whether a word contains text that cannot safely be rendered for a shell to
/// parse again.
pub(crate) fn has_unknown(word: &Word) -> bool {
    word.parts.iter().any(|part| {
        matches!(
            part,
            WordPart::Value(_) | WordPart::Union(_) | WordPart::Unknown
        )
    })
}

/// Analyze source handed to a remote shell without resolving its paths or
/// environment against the local host.
pub(crate) fn nest_remote_shell(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    provenance: &[ProvenanceRef],
    source: String,
    endpoint: String,
) {
    ctx.nest.nest(
        builder,
        Transition::file(Subject::Shell {
            source,
            cwd: None,
            context: Default::default(),
        })
        .kind(ExecutionEdgeKind::Launch)
        .realm(ExecutionRealm::Remote { endpoint })
        .source_cwd(None)
        .runtime_cwd(None)
        .cwd(Some(ResourceExpr::Parameter { name: "cwd".into() }), None),
        provenance,
        ctx.depth,
    );
}

/// Whether a leading symbolic operand has no literal evidence that fixes it
/// to one side of a transfer.
pub(crate) fn leading_symbolic_without(word: &Word, separators: &[char]) -> bool {
    word.parts
        .first()
        .is_some_and(|part| !matches!(part, WordPart::Literal(_)))
        && !word
            .parts
            .iter()
            .any(|part| matches!(part, WordPart::Literal(value) if value.contains(separators)))
}

pub(crate) fn credential_full(builder: &mut PlanBuilder) {
    builder.declare_coverage(Domain::new("credential"), CoverageLevel::Full);
}

pub(crate) fn system_full(builder: &mut PlanBuilder) {
    builder.declare_coverage(Domain::new("system"), CoverageLevel::Full);
}

/// Whether the program `argv0` runs is established to be in the system
/// program directories, which on macOS hold Apple's own tools: `argv0` is a
/// path there, or it is a bare name whose `PATH` search the host
/// observation certified to one there. Otherwise a bare name may find a GNU
/// tool (Homebrew's gnubin) first, so a claim that Apple's tool does less
/// does not hold.
pub(crate) fn system_directory_program(builder: &PlanBuilder, argv0: &Word) -> bool {
    let Some(spelled) = argv0.as_literal() else {
        return false;
    };
    let path = if spelled.contains('/') {
        spelled
    } else {
        match builder.certified_executable.as_deref() {
            Some(path) => path,
            None => return false,
        }
    };
    path.rsplit_once('/').is_some_and(|(directory, _)| {
        effinterp_proto::system_program_directory(
            if directory.is_empty() { "/" } else { directory },
            false,
        )
    })
}

pub(crate) fn fs_full_no_spawn(builder: &mut PlanBuilder) {
    builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
    builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
}

/// Shell launch arguments starting with `$0`, retaining each word's provenance.
pub(crate) fn shell_launch_arguments(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    start: usize,
) -> Vec<(Word, ProvenanceRef)> {
    ctx.argv[start..]
        .iter()
        .enumerate()
        .map(|(offset, word)| {
            let index = start + offset;
            let provenance = if let Some(computation) =
                ctx.nest.budget.argv_request_computation(ctx.argv, index)
            {
                let mut origins = ctx.arg_antecedents(index as u32);
                if !origins.contains(&computation) {
                    origins.push(computation);
                }
                builder.node(
                    ProvenanceKind::Argument {
                        index: index as u32,
                    },
                    &origins,
                )
            } else {
                arg_node(builder, ctx, index as u32)
            };
            (word.clone(), provenance)
        })
        .collect()
}

/// Apply initial-state path evidence to one filesystem resource whose
/// operation reaches the file its final path component points at: a
/// redirection, or a command that consumes the operand's contents.
///
/// Only a concrete absolute host path names one entry to ask about; a
/// symbolic, patterned or relative resource does not. A known identity
/// replaces the lexical spelling *before* the effect is recorded, so every
/// later keying — flow frontiers, transfer pairing, effect identity — sees one
/// resource for one file. An unanswered demand keeps the operand's own
/// evidence, marks physical identity unresolved, and never erases the effect.
///
/// Two kinds of evidence answer here, in order. A path this invocation
/// created as a link is not in the host's initial snapshot at all, so the
/// plan's own creation evidence follows it. An exact move carries the source's
/// observed identity without asking the host about the now-obsolete source or
/// destination state. Everything else is the host's to answer.
///
/// Returns the invocation evidence used and the observation node when one was
/// minted.
pub(crate) fn follow_final_link(
    builder: &mut PlanBuilder,
    resource: &mut ResourceExpr,
    use_site: &[ProvenanceRef],
) -> Vec<ProvenanceRef> {
    let (reach, mut nodes, observe_host) = builder.follow_created_content_identity(resource);
    if let Some(reach) = reach {
        nodes.extend(builder.created_link_provenance(reach));
    }
    if !observe_host {
        return nodes;
    }
    let budget = builder.budget();
    // No channel: the engine asks nothing, claims no identity, and leaves the
    // plan the byte-only entry points produce. Other realms are not this
    // host's namespace, so their paths are not askable either.
    if budget.observations.is_none() || !builder.is_host_realm() {
        return nodes;
    }
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = &*resource
    else {
        return nodes;
    };
    if !path.starts_with('/') {
        return nodes;
    }
    let path = path.clone();
    let outcome = budget.observe_path(&path);
    let node = builder.node(
        ProvenanceKind::HostObservation {
            query: ObservationQuery::Path { path: path.clone() },
            outcome: outcome.clone(),
        },
        use_site,
    );
    let unavailable = match &outcome {
        ObservationOutcome::Refused(refusal) => Some(refusal),
        // A listing never answers a path query.
        ObservationOutcome::Listing(_) => Some(&ObservationRefusal::Invalid),
        ObservationOutcome::Path(fact) => {
            let identity = match &fact.followed {
                Fact::Known(target) => Some(target.path.as_str()),
                // Only a link has a final component to follow. For every other
                // entry the observed entry identity is the identity, so an
                // absent target component leaves nothing this use needed
                // unanswered — and the ancestors the host already resolved are
                // exactly the uncertainty the lexical spelling carried before.
                Fact::Unavailable(_) if fact.kind != PathKind::Symlink => Some(fact.entry.as_str()),
                Fact::Unavailable(_) => None,
            };
            match identity {
                Some(identity) => {
                    if identity != path {
                        builder.note_renamed_entry();
                        *resource = ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath {
                                path: identity.to_string(),
                            },
                        };
                    }
                    None
                }
                None => match &fact.followed {
                    Fact::Unavailable(refusal) => Some(refusal),
                    Fact::Known(_) => None,
                },
            }
        }
    };
    // What the read reaches stays unanswered, and the boundary below says
    // so. The file is still named as every other effect on it is, by its
    // entry, so a write this invocation made to it joins this read.
    if unavailable.is_some()
        && let Some(entry) = resolved_entry_name(&budget, &path)
        && entry != path
    {
        builder.note_renamed_entry();
        *resource = ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path: entry },
        };
    }
    if let Some(refusal) = unavailable {
        let (class, limit) = match refusal {
            // A bound that saturated is not a denial, and its real name is the
            // one the host or the engine charged.
            ObservationRefusal::Limit { limit } => (BoundaryClass::Limit, Some(limit.clone())),
            _ => (BoundaryClass::Unresolved, None),
        };
        let detail = format!("path identity unobserved: {}", refusal.code());
        builder.boundary_with_coverage(
            Boundary {
                reason: BoundaryReason::OBSERVATION_UNAVAILABLE,
                class,
                scope: BoundaryScope::Invocation,
                domains: vec![Domain::new("filesystem")],
                affected_resource: Some(resource.clone()),
                callee: None,
                provenance: vec![node],
                limit,
                detail: Some(detail),
            },
            CoverageLevel::Partial,
        );
    }
    nodes.push(node);
    nodes
}

/// The attribute a filesystem effect carries when its resource was renamed
/// from the path the command spelled ([`resolved_entry_name`]): that spelling.
pub(crate) const SPELLED_PATH: &str = "spelled_path";

/// Marks a write that leaves members of an archive the extraction reads,
/// whatever the extractor: each entry it writes holds the bytes of one member,
/// not the archive's own bytes. Set on every write an extraction makes, its
/// directory-wide write and a write of one named member alike.
pub(crate) const ARCHIVE_MEMBERS: &str = "archive_members";

/// Marks an archive extraction's directory-wide write whose every member the
/// command names and the model states as a write of its own: the directory
/// gains no entry beyond those.
pub(crate) const MEMBERS_STATED: &str = "members_stated";

/// Names the local archive file whose every member an extraction's
/// directory-wide write puts below the directory, at the member's own name.
pub(crate) const EXTRACTS_ARCHIVE: &str = "extracts_archive";

/// Names the local archive file some of whose members an extraction's
/// directory-wide write puts below the directory, at their own names: those
/// the command selects by a pattern or a list. Its members bound what the
/// write puts there, though not which of them it writes.
pub(crate) const EXTRACTS_FROM_ARCHIVE: &str = "extracts_from_archive";

/// How a member can land outside the extraction directory. "absolute"
/// preserves rooted names and "parent" allows climbing relative names.
/// Both keep the directory as the base for relative members.
pub(crate) const ARCHIVE_PATH_MODE: &str = "archive_path_mode";

/// Marks an [`EXTRACTS_ARCHIVE`] write that puts each member at its last
/// component, as `unzip -j` does.
pub(crate) const JUNK_PATHS: &str = "junk_paths";

/// The number of leading components an [`EXTRACTS_ARCHIVE`] or
/// [`EXTRACTS_FROM_ARCHIVE`] write strips from each member's name
/// (`tar --strip-components`); a member with no more components is not
/// extracted.
pub(crate) const STRIP_COMPONENTS: &str = "strip_components";

/// bsdtar's `-s` rules, as spelled, that an [`EXTRACTS_ARCHIVE`] or
/// [`EXTRACTS_FROM_ARCHIVE`] write applies to each member's name before it
/// strips components.
pub(crate) const MEMBER_SUBSTITUTIONS: &str = "member_substitutions";

/// Marks an [`EXTRACTS_ARCHIVE`] write whose extractor reads only a ZIP file
/// the way the member listing does: 7-Zip unpacks a gzip file as the one file
/// it compresses, not as the tar archive inside.
pub(crate) const LISTS_ZIP_ONLY: &str = "lists_zip_only";

/// The members of an [`EXTRACTS_ARCHIVE`] or [`EXTRACTS_FROM_ARCHIVE`]
/// write's archive that it leaves out, by their exact listed names: the
/// literal exclusion patterns of `tar --exclude` or `unzip -x`, each of
/// which drops at least the member of its own name. A pattern that drops
/// more is not widened, so a member left listed may still be dropped.
pub(crate) const EXCLUDED_MEMBERS: &str = "excluded_members";

/// Stored names selected by the extractor, before it rewrites their paths.
/// The selection's match mode also describes whether wildcards cross slashes
/// and whether matching a directory selects the names below it.
pub(crate) const ARCHIVE_MEMBER_INCLUDES: &str = "archive_member_includes";
pub(crate) const ARCHIVE_MEMBER_EXCLUDES: &str = "archive_member_excludes";
pub(crate) const ARCHIVE_MEMBER_MATCH: &str = "archive_member_match";

/// The path of a concrete filesystem resource.
pub(crate) fn concrete_fs_path(resource: &ResourceExpr) -> Option<String> {
    match resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => Some(path.clone()),
        _ => None,
    }
}

/// `path` named by its entry: every parent directory resolved, the final
/// component kept as spelled. `None` when the host establishes no such name.
///
/// A write, create, delete, move or metadata operation names the entry
/// itself, so this is the name it shares with a content read
/// [`follow_final_link`] renamed: on macOS a download to `/tmp/p.sh` and a
/// later read of it both name `/private/tmp/p.sh`.
///
/// The host is asked about the directory, not the entry: the entries of one
/// directory then cost one question between them, and a step that changed
/// the entry leaves the answer standing. Where a modeled step changed the
/// directory itself, its fact is refused, and the nearest directory above
/// that the host still answers for is resolved with the rest of the path
/// joined beneath it as spelled: `/tmp/d/f` after `mkdir /tmp/d` is
/// `/private/tmp/d/f`. The components joined that way are as uncertain as
/// the spelling was, and a link this invocation created among them was
/// already followed from the plan's own evidence
/// (`PlanBuilder::follow_created_parent_links`).
///
/// A refusal all the way up is no evidence either way: the caller keeps the
/// spelled name and raises no boundary, since nothing it claims depended on
/// the answer.
pub(crate) fn resolved_entry_name(budget: &crate::nest::Budget, path: &str) -> Option<String> {
    if budget.observations.is_none()
        || !path.starts_with('/')
        || crate::process_paths::is_per_process(path)
    {
        return None;
    }
    resolved_beneath_directory(budget, path, path.trim_end_matches('/').rfind('/')?)
}

/// A glob named as [`resolved_entry_name`] names a path, so `/tmp/out/**`
/// selects the entries a read of `/private/tmp/out/install.sh` names. The
/// directory its literal text spells before the first pattern segment is
/// resolved and the rest kept. The matches lie beneath that directory, so a
/// link there is followed too.
pub(crate) fn resolved_pattern_name(budget: &crate::nest::Budget, glob: &str) -> Option<String> {
    if budget.observations.is_none()
        || !glob.starts_with('/')
        || crate::process_paths::is_per_process(glob)
    {
        return None;
    }
    let pattern = glob.find(['*', '?', '[', '{', '\\'])?;
    resolved_beneath_directory(budget, glob, glob[..pattern].rfind('/')?)
}

/// `path` with the nearest directory the host answers for resolved, looking
/// no deeper than the separator at `deepest`, and the rest joined as spelled.
fn resolved_beneath_directory(
    budget: &crate::nest::Budget,
    path: &str,
    deepest: usize,
) -> Option<String> {
    for (split, _) in path.rmatch_indices('/') {
        if split > deepest || split == 0 {
            continue;
        }
        let fact = match budget.observe_directory_for_naming(&path[..split]) {
            ObservationOutcome::Path(fact) => fact,
            // Out of requests: the path keeps its spelling. A directory
            // further up may still be answered from memory, and naming this
            // path through it while its neighbours stay spelled would name
            // one directory's entries two ways.
            ObservationOutcome::Refused(ObservationRefusal::Limit { .. }) => return None,
            _ => continue,
        };
        let directory = match &fact.followed {
            Fact::Known(target) => target.path.as_str(),
            Fact::Unavailable(_) if fact.kind != PathKind::Symlink => fact.entry.as_str(),
            Fact::Unavailable(_) => return None,
        };
        return Some(format!(
            "{}/{}",
            directory.trim_end_matches('/'),
            &path[split + 1..]
        ));
    }
    None
}

/// The canonical path of an existing absolute `path`, every link followed,
/// with the observation node that establishes it; `None` when the host does
/// not establish it or shows nothing there.
pub(crate) fn observed_canonical_path(
    builder: &mut PlanBuilder,
    path: &str,
    use_site: &[ProvenanceRef],
) -> Option<(String, ProvenanceRef)> {
    if !path.starts_with('/') || builder.budget().observations.is_none() || !builder.is_host_realm()
    {
        return None;
    }
    let outcome = builder.budget().observe_path(path);
    let ObservationOutcome::Path(fact) = &outcome else {
        return None;
    };
    let canonical = match (&fact.followed, fact.kind) {
        (Fact::Known(target), _) if !matches!(target.kind, Fact::Known(PathKind::Missing)) => {
            target.path.clone()
        }
        (_, PathKind::Missing | PathKind::Symlink) => return None,
        _ => fact.entry.clone(),
    };
    let node = builder.node(
        ProvenanceKind::HostObservation {
            query: ObservationQuery::Path {
                path: path.to_string(),
            },
            outcome,
        },
        use_site,
    );
    Some((canonical, node))
}

/// The physical path of the directory `cwd` names, as `pwd -P` prints it: the
/// host's resolved entry, through a final link to its target. When the host
/// cannot answer, the lexical spelling may hide a link, so the value is
/// unresolved and a boundary says why. So is a path the host shows is not a
/// directory: a `cd` there failed or searched `CDPATH`, and either way the
/// shell is elsewhere.
pub(crate) fn physical_directory(
    builder: &mut PlanBuilder,
    cwd: &ResourceExpr,
    use_site: &[ProvenanceRef],
) -> ResourceExpr {
    let path = match cwd {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } if path.starts_with('/') => Some(path.clone()),
        _ => None,
    };
    let observed = path
        .as_ref()
        .filter(|_| builder.budget().observations.is_some() && builder.is_host_realm())
        .map(|path| (path.clone(), builder.budget().observe_path(path)));
    // `None` when the host answered that the path is not a directory.
    let (refusal, provenance) = match observed {
        Some((path, outcome)) => {
            let node = builder.node(
                ProvenanceKind::HostObservation {
                    query: ObservationQuery::Path { path },
                    outcome: outcome.clone(),
                },
                use_site,
            );
            match outcome {
                ObservationOutcome::Path(fact) => match (fact.kind, fact.followed) {
                    (PathKind::Symlink, Fact::Known(target)) => {
                        return ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { path: target.path },
                        };
                    }
                    (PathKind::Symlink, Fact::Unavailable(refusal)) => (Some(refusal), vec![node]),
                    (PathKind::Directory, _) => {
                        return ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { path: fact.entry },
                        };
                    }
                    _ => (None, vec![node]),
                },
                ObservationOutcome::Refused(refusal) => (Some(refusal), vec![node]),
                // A listing never answers a path query.
                ObservationOutcome::Listing(_) => (Some(ObservationRefusal::Invalid), vec![node]),
            }
        }
        None => (Some(ObservationRefusal::Unobserved), use_site.to_vec()),
    };
    let (class, limit) = match &refusal {
        Some(ObservationRefusal::Limit { limit }) => (BoundaryClass::Limit, Some(limit.clone())),
        _ => (BoundaryClass::Unresolved, None),
    };
    let detail = match &refusal {
        Some(refusal) => format!("physical working directory unobserved: {}", refusal.code()),
        None => "physical working directory is not a directory".to_string(),
    };
    builder.boundary_with_coverage(
        Boundary {
            reason: BoundaryReason::OBSERVATION_UNAVAILABLE,
            class,
            scope: BoundaryScope::Invocation,
            domains: vec![Domain::new("filesystem")],
            affected_resource: Some(cwd.clone()),
            callee: None,
            provenance,
            limit,
            detail: Some(detail),
        },
        CoverageLevel::Partial,
    );
    unresolved_resource("filesystem")
}

/// What the host shows at a path a `cd` may enter.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirectoryEntry {
    /// A directory, or a link to one. Access can still prevent entry.
    Directory,
    /// Missing, or not a directory: a change there fails.
    NotDirectory,
    /// No channel, another realm, a non-concrete path, or a refused question.
    Unknown,
}

/// Ask the host whether `path` names a directory. Only a
/// concrete absolute host path is askable, as for [`physical_directory`]. A
/// path this command created or moved is refused as stale, so it stays
/// unknown rather than taking the initial snapshot's answer.
pub(crate) fn directory_entry(
    builder: &mut PlanBuilder,
    path: &ResourceExpr,
    use_site: &[ProvenanceRef],
) -> DirectoryEntry {
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = path
    else {
        return DirectoryEntry::Unknown;
    };
    if !path.starts_with('/') || builder.budget().observations.is_none() || !builder.is_host_realm()
    {
        return DirectoryEntry::Unknown;
    }
    // An entry this call moved there is what its source was when the
    // invocation began, found by the spelling or by the entry's resolved
    // name, as a move into `/tmp/` names `/private/tmp/x`.
    let moved_from = {
        let budget = builder.budget();
        budget.has_moved_entries().then(|| {
            budget.moved_entry_source(path).or_else(|| {
                resolved_entry_name(&budget, path)
                    .and_then(|entry| budget.moved_entry_source(&entry))
            })
        })
    }
    .flatten();
    if let Some(source) = moved_from {
        return match builder.budget().observe_initial_path(&source) {
            ObservationOutcome::Path(fact) if fact.kind == PathKind::Directory => {
                DirectoryEntry::Directory
            }
            ObservationOutcome::Path(fact)
                if !matches!(fact.kind, PathKind::Symlink | PathKind::Missing) =>
            {
                DirectoryEntry::NotDirectory
            }
            _ => DirectoryEntry::Unknown,
        };
    }
    // A link this call made or moved to the name is not in the host's
    // answer: entering it enters wherever the link leads.
    if builder
        .follow_created_links(&mut crate::value::fs_path_resource(path), true)
        .is_some()
    {
        return DirectoryEntry::Unknown;
    }
    let outcome = builder.budget().observe_path(path);
    let ObservationOutcome::Path(fact) = &outcome else {
        return DirectoryEntry::Unknown;
    };
    let directory = match (fact.kind, &fact.followed) {
        (PathKind::Directory, _) => true,
        (PathKind::Symlink, Fact::Known(target)) => match target.kind {
            Fact::Known(kind) => kind == PathKind::Directory,
            Fact::Unavailable(_) => return DirectoryEntry::Unknown,
        },
        (PathKind::Symlink, Fact::Unavailable(_)) => return DirectoryEntry::Unknown,
        _ => false,
    };
    // An earlier extraction or recursive copy may have made the directory
    // the host did not show, as `tar -xzf src.tar.gz && cd src` and
    // `cp -r src /tmp/s && cd /tmp/s` enter it.
    if !directory
        && (builder.budget().may_be_extracted(path) || builder.budget().may_be_copied(path))
    {
        return DirectoryEntry::Unknown;
    }
    // The plan records the fact its cwd rests on, so the observation manifest
    // re-checks it.
    builder.node(
        ProvenanceKind::HostObservation {
            query: ObservationQuery::Path { path: path.clone() },
            outcome,
        },
        use_site,
    );
    if directory {
        DirectoryEntry::Directory
    } else {
        DirectoryEntry::NotDirectory
    }
}

/// [`follow_parent_links`] for an operand of `operation`. A delete takes the
/// entry as the host showed it or, where an earlier step removed it,
/// nothing: a removal never makes an entry, so the host's facts that a
/// removal leaves standing still bound what the delete reaches (as for
/// `find`'s start path, [`crate::nest::Budget::through_removals`]).
pub(crate) fn follow_operand_links(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    operation: &str,
    operand: &Word,
    resource: &mut ResourceExpr,
    use_site: &[ProvenanceRef],
) -> bool {
    if operation == "filesystem.delete" {
        builder
            .budget()
            .through_removals(|| follow_parent_links(builder, ctx, operand, resource, use_site))
    } else {
        follow_parent_links(builder, ctx, operand, resource, use_site)
    }
}

/// Resolve the `..` components of an absolute literal operand through the
/// host's links. `link/..` names the parent of the link's target, not the
/// directory that holds the link, so the lexical collapse the path resolver
/// performs is exact only when the component a `..` cancels is not a link.
/// Each cancelled component is asked about, after any link or move this
/// command made earlier at that path; a link continues from its target. A
/// directory this command made with `mkdir` is answered by the host's fact
/// from before the call (`Budget::observe_created_directory`): a name the
/// host showed missing is now a real directory.
///
/// A trailing slash makes the final component a directory to resolve, so a
/// link there is followed too (POSIX pathname resolution): `rm -r link/`
/// empties the directory the link points at, not the link.
///
/// Returns false when the host shows a cancelled component cannot be
/// traversed: a file, a missing entry, or a link to either fails the lookup
/// (ENOTDIR or ENOENT), so the operand names nothing and the caller models
/// no effect on it. An unanswered demand leaves the operand's identity
/// unresolved rather than claiming the lexical spelling.
///
/// The observation nodes it mints answer questions about the operand's
/// ancestors, not about its own path, so they stay out of the effect's
/// provenance: the bridge reads the last path observation there as the one
/// made of the effect's resource.
pub(crate) fn follow_parent_links(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    operand: &Word,
    resource: &mut ResourceExpr,
    use_site: &[ProvenanceRef],
) -> bool {
    let Some(text) = operand.as_literal() else {
        return true;
    };
    // A Git Bash drive mount such as `/c/dir/` already resolved to its drive,
    // which the component walk below, over `/`-rooted paths, does not model.
    if matches!(resource, ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } if !path.starts_with('/'))
    {
        return true;
    }
    let Some(spelled) = absolute_operand_spelling(ctx, text) else {
        return true;
    };
    let trailing_slash = trailing_slash_follows_link(text);
    if !(cancels_component(&spelled) || trailing_slash)
        || !host_answers_parent_walk(builder, &spelled)
        || !matches!(
            resource,
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { .. }
            }
        )
    {
        return true;
    }
    let (walk, steps) = walk_parent_links(builder, &spelled);
    let mut nodes = Vec::new();
    for step in steps {
        match step {
            ParentWalkStep::Created(created) => nodes.extend(created),
            ParentWalkStep::Observed { path, outcome } => nodes.push(builder.node(
                ProvenanceKind::HostObservation {
                    query: ObservationQuery::Path { path },
                    outcome,
                },
                use_site,
            )),
        }
    }
    let refusal = match walk {
        ParentWalk::Physical(path) => {
            if matches!(&*resource, ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path: lexical }
            } if *lexical != path)
            {
                *resource = ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                };
            }
            if trailing_slash {
                follow_final_link(builder, resource, use_site);
            }
            return true;
        }
        ParentWalk::NotTraversable => return false,
        ParentWalk::Unavailable(refusal) => refusal,
    };
    let (class, limit) = match &refusal {
        ObservationRefusal::Limit { limit } => (BoundaryClass::Limit, Some(limit.clone())),
        _ => (BoundaryClass::Unresolved, None),
    };
    builder.boundary_with_coverage(
        Boundary {
            reason: BoundaryReason::OBSERVATION_UNAVAILABLE,
            class,
            scope: BoundaryScope::Invocation,
            domains: vec![Domain::new("filesystem")],
            affected_resource: Some(resource.clone()),
            callee: None,
            provenance: nodes,
            limit,
            detail: Some(format!(
                "parent traversal identity unobserved: {}",
                refusal.code()
            )),
        },
        CoverageLevel::Partial,
    );
    // A limit says nothing about the host: the spelled path, collapsed as it
    // is without a host to ask, stays one reading beside the unknown one.
    *resource = if matches!(refusal, ObservationRefusal::Limit { .. }) {
        ResourceExpr::Union {
            alternatives: vec![resource.clone(), unresolved_resource("filesystem")],
        }
    } else {
        unresolved_resource("filesystem")
    };
    true
}

/// The physical path a literal operand names, as [`follow_parent_links`]
/// resolves its `..` components through the host's links and as effect
/// emission then follows a link this call made above it
/// ([`surely_linked_parents`]), without recording either in the plan.
/// `None` where the operand names nothing (a cancelled component that is a
/// file or missing), no host answers its identity
/// ([`physical_spelled_path`]), or a link the call may have made above it
/// is not surely made or leads somewhere the host has not answered; an
/// operand with neither keeps its lexical path. A reader that judges what an operand holds
/// (`stream_decode::names_file_on_disk`) asks this, so it never names a
/// file the command's own read may not reach: after `ln -s /dev d && cd
/// d`, `stdin` is `/dev/stdin`.
pub(crate) fn physical_operand_path(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    operand: &Word,
) -> Option<ResourceExpr> {
    let lexical = ctx.resolve_fs_word(operand);
    let resource = match operand
        .as_literal()
        .and_then(|text| absolute_operand_spelling(ctx, text))
    {
        Some(spelled) => match physical_spelled_path(builder, &spelled)? {
            Some(path) => crate::value::fs_path_resource(&path),
            None => lexical,
        },
        None => lexical,
    };
    match resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => surely_linked_parents(builder, path).map(|path| crate::value::fs_path_resource(&path)),
        resource => {
            let mut followed = resource.clone();
            builder
                .follow_created_parent_links(&mut followed)
                .is_none()
                .then_some(resource)
        }
    }
}

/// `path` with every link this call surely made above it replaced by where
/// that link leads, its stored spelling resolved by
/// [`physical_spelled_path`] as `stream_decode::linked_file_on_disk`
/// resolves a link at the path itself. `None` where a link the call may
/// have made above it is not surely made, or its spelling has no answer
/// the host gave: an excuse check never takes the likeliest target that
/// [`link_target_resource`] gives a danger check.
fn surely_linked_parents(builder: &PlanBuilder, mut path: String) -> Option<String> {
    // Each step consumes one link; a chain longer than this stays unknown.
    for _ in 0..8 {
        let mut probe = crate::value::fs_path_resource(&path);
        if builder.follow_created_parent_links(&mut probe).is_none() {
            return Some(path);
        }
        let (split, link) = path
            .match_indices('/')
            .map(|(index, _)| index)
            .filter(|index| *index > 0)
            .rev()
            .find_map(|index| Some((index, builder.surely_created_link(&path[..index])?)))?;
        let target = match physical_spelled_path(builder, link.spelling.as_deref()?)? {
            Some(target) => target,
            None => link.target,
        };
        path = format!("{}/{}", target.trim_end_matches('/'), &path[split + 1..]);
    }
    None
}

/// The physical path of an absolute spelling (`/w/p/../t.tar.gz`), through
/// the host's links as [`follow_parent_links`] walks it: `Some(Some(path))`
/// once resolved, `Some(None)` where the spelling cancels no component (the
/// lexical path stands), and `None` where it names nothing or no host
/// answers the walk. A spelling the host cannot be asked about counts as
/// unanswered, never as its lexical collapse: a path below `/dev/fd/` or
/// `/proc/self/` resolves in the process that opens it
/// (`/dev/fd/../../self/fd/0` is that process's stdin), and a realm other
/// than the host's, or a plan with no host to observe, says nothing about
/// what a component links to.
pub(crate) fn physical_spelled_path(
    builder: &PlanBuilder,
    spelled: &str,
) -> Option<Option<String>> {
    if !cancels_component(spelled) {
        return Some(None);
    }
    if !host_answers_parent_walk(builder, spelled) {
        return None;
    }
    match walk_parent_links(builder, spelled).0 {
        ParentWalk::Physical(path) => Some(Some(path)),
        ParentWalk::NotTraversable | ParentWalk::Unavailable(_) => None,
    }
}

/// What a link's stored text spelled from the root (`/w/p/../t`, as
/// `resource_transfer::created_link_target_spelling` gives it) names, as the kernel
/// resolves it when the link is used: each component a `..` cancels is
/// asked about through the host's links and the links this call made
/// earlier ([`walk_parent_links`]). `None` where the spelling names
/// nothing: a cancelled component is a file or missing, so the link
/// dangles. Where the host leaves such a component unanswered, or cannot
/// be asked at all (no host, another realm, a per-process path), the
/// lexical collapse stands as the likeliest target, so a danger check still
/// meets it (`ln -s ../.env a && cat a`). An excuse check never rests on
/// that guess: file-on-disk standing resolves the spelling itself with
/// [`physical_spelled_path`], which answers `None` there.
pub(crate) fn link_target_resource(builder: &PlanBuilder, spelled: &str) -> Option<ResourceExpr> {
    let lexical = || Some(crate::paths::resolve_fs_path(spelled, None));
    if !(cancels_component(spelled) && host_answers_parent_walk(builder, spelled)) {
        return lexical();
    }
    match walk_parent_links(builder, spelled).0 {
        ParentWalk::Physical(path) => Some(crate::value::fs_path_resource(&path)),
        ParentWalk::NotTraversable => None,
        ParentWalk::Unavailable(_) => lexical(),
    }
}

/// A literal operand spelled from the root: as written when absolute, else
/// joined to a concrete absolute working directory. `None` where the
/// working directory is unknown or not rooted.
fn absolute_operand_spelling(ctx: &InvocationCtx, text: &str) -> Option<String> {
    if text.starts_with('/') {
        return Some(text.to_string());
    }
    match ctx.cwd_resource() {
        Some(ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        }) if path.starts_with('/') => Some(format!("{path}/{text}")),
        _ => None,
    }
}

/// Whether an absolute spelling has a `..` that cancels a named component,
/// so its lexical collapse may differ from the path the kernel resolves.
fn cancels_component(spelled: &str) -> bool {
    spelled
        .split('/')
        .scan(0usize, |depth, component| {
            Some(match component {
                "" | "." => false,
                ".." => std::mem::replace(depth, depth.saturating_sub(1)) > 0,
                _ => {
                    *depth += 1;
                    false
                }
            })
        })
        .any(|cancels| cancels)
}

/// Whether the host can be asked about the components of `spelled`: the
/// plan has a host to observe, runs in it, and the path does not resolve
/// per process ([`crate::process_paths::is_per_process`]).
fn host_answers_parent_walk(builder: &PlanBuilder, spelled: &str) -> bool {
    !crate::process_paths::is_per_process(spelled)
        && builder.budget().observations.is_some()
        && builder.is_host_realm()
}

/// Where [`walk_parent_links`] ends.
enum ParentWalk {
    /// The physical path the spelling names.
    Physical(String),
    /// A cancelled component is a file, missing, or a link to either: the
    /// lookup fails (ENOTDIR or ENOENT).
    NotTraversable,
    /// The host left a cancelled component unanswered.
    Unavailable(ObservationRefusal),
}

/// One piece of evidence [`walk_parent_links`] used, in walk order: the
/// provenance of a name this command changed, or a host path observation
/// the caller records.
enum ParentWalkStep {
    Created(Vec<ProvenanceRef>),
    Observed {
        path: String,
        outcome: ObservationOutcome,
    },
}

/// Walk an absolute spelling component by component, asking the host about
/// each component a `..` cancels, after any link or move this command made
/// earlier at that path; a link continues from its target. A directory this
/// command made with `mkdir` is answered by the host's fact from before the
/// call (`Budget::observe_created_directory`). It records nothing in the
/// plan: the steps say what it read.
fn walk_parent_links(builder: &PlanBuilder, spelled: &str) -> (ParentWalk, Vec<ParentWalkStep>) {
    let components = |path: &str| -> Vec<String> {
        path.split('/')
            .filter(|component| !component.is_empty())
            .map(str::to_string)
            .collect()
    };
    let budget = builder.budget();
    let mut steps = Vec::new();
    let mut physical: Vec<String> = Vec::new();
    for component in spelled.split('/') {
        match component {
            "" | "." => {}
            ".." if physical.is_empty() => {}
            ".." => {
                let mut entry = ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath {
                        path: format!("/{}", physical.join("/")),
                    },
                };
                use crate::builder::CreatedLinkReach;
                let (reach, mut created, observe_host) =
                    builder.follow_created_content_identity(&mut entry);
                if let Some(
                    CreatedLinkReach::Followed {
                        provenance: nodes, ..
                    }
                    | CreatedLinkReach::Unbounded(nodes),
                ) = reach
                {
                    created.extend(nodes);
                }
                steps.push(ParentWalkStep::Created(created));
                let entry = match entry {
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path },
                    } if observe_host && path.starts_with('/') => path,
                    // Content this command moved here, or a created link to
                    // no absolute path: the host's answer predates it.
                    _ => return (ParentWalk::Unavailable(ObservationRefusal::Stale), steps),
                };
                physical = components(&entry);
                // A directory this command moved here is what its source
                // was, whatever the host shows at the new name.
                if budget.moved_entry_source(&entry).is_some_and(|source| {
                    matches!(budget.observe_initial_path(&source),
                        ObservationOutcome::Path(fact) if fact.kind == PathKind::Directory)
                }) {
                    physical.pop();
                    continue;
                }
                let mut outcome = budget.observe_path(&entry);
                // A directory this command made with `mkdir` is a real
                // directory, unless the name already held an entry, which
                // `mkdir` leaves as the host showed it.
                let mut made_directory = false;
                let stale_or_missing = match &outcome {
                    ObservationOutcome::Refused(ObservationRefusal::Stale) => true,
                    ObservationOutcome::Path(fact) => fact.kind == PathKind::Missing,
                    _ => false,
                };
                if stale_or_missing && let Some(initial) = budget.observe_created_directory(&entry)
                {
                    made_directory = true;
                    outcome = initial;
                }
                steps.push(ParentWalkStep::Observed {
                    path: entry.clone(),
                    outcome: outcome.clone(),
                });
                let fact = match outcome {
                    ObservationOutcome::Path(fact) => fact,
                    ObservationOutcome::Refused(refusal) => {
                        return (ParentWalk::Unavailable(refusal), steps);
                    }
                    // A listing never answers a path query.
                    ObservationOutcome::Listing(_) => {
                        return (ParentWalk::Unavailable(ObservationRefusal::Invalid), steps);
                    }
                };
                match (fact.kind, fact.followed) {
                    // The lexical collapse is exact beneath a directory.
                    (PathKind::Directory, _) => {}
                    // A recursive copy may have put a directory, or a link
                    // it copied, where the host showed nothing.
                    (PathKind::Missing, _) if budget.may_be_copied(&entry) => {
                        return (ParentWalk::Unavailable(ObservationRefusal::Stale), steps);
                    }
                    (PathKind::Missing, _) if made_directory => {}
                    (PathKind::Symlink, Fact::Known(target)) => match target.kind {
                        Fact::Known(PathKind::Directory) => physical = components(&target.path),
                        Fact::Known(_) => return (ParentWalk::NotTraversable, steps),
                        Fact::Unavailable(refusal) => {
                            return (ParentWalk::Unavailable(refusal), steps);
                        }
                    },
                    (PathKind::Symlink, Fact::Unavailable(refusal)) => {
                        return (ParentWalk::Unavailable(refusal), steps);
                    }
                    _ => return (ParentWalk::NotTraversable, steps),
                }
                physical.pop();
            }
            component => physical.push(component.to_string()),
        }
    }
    (
        ParentWalk::Physical(format!("/{}", physical.join("/"))),
        steps,
    )
}

/// Whether a path ends in a slash after a named final component, which makes
/// pathname resolution follow a link there to the directory it points at.
pub(crate) fn trailing_slash_follows_link(path: &str) -> bool {
    path.ends_with('/')
        && !matches!(
            path.trim_end_matches('/').rsplit('/').next(),
            Some("" | "." | "..")
        )
}

/// Whether this effect consumes the operand's contents, which reaches the
/// file the final path component points at. A transfer that explicitly does
/// not follow links reads the directory entry itself even when it marks that
/// entry as program input.
pub(crate) fn reads_operand_contents(effect: &Effect) -> bool {
    effect.operation.as_str() == "filesystem.read"
        && (effect.attributes.get("follow_links") != Some(&AttrValue::Bool(false))
            || effect.attributes.get("follow_final_link") == Some(&AttrValue::Bool(true)))
        && matches!(
            effect.attributes.get("access_purpose"),
            Some(AttrValue::String(purpose)) if purpose == "program_input"
        )
}

/// One filesystem read of an operand whose contents the command consumes.
/// Like [`operand_effect`], with the operand's observed identity resolved
/// before the effect is recorded.
pub(crate) fn content_read_effect(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    operand: &Word,
    attributes: Attrs,
) -> Option<u32> {
    let arg = fs_arg_node(builder, ctx, index, operand);
    let mut resource = ctx.resolve_fs_word(operand);
    let observation = follow_final_link(builder, &mut resource, &[arg, model_node]);
    let mut provenance = vec![arg, model_node];
    provenance.extend(observation);
    builder.effect(Effect {
        request_assurance: effinterp_proto::RequestAssurance::Conservative,
        id: Default::default(),
        operation: Operation::new("filesystem.read"),
        resource,
        attributes,
        modality: Modality::May,
        realm: effinterp_proto::ExecutionRealm::Host,
        condition: None,
        execution: effinterp_proto::ExecutionNodeRef(0),
        provenance,
    })
}

/// The model-application provenance node of a handwritten model: the `source`
/// its grammar was reviewed against, over the model node and every argument.
/// Analysis never fetches that source.
pub(crate) fn reviewed_source_node(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    source: &str,
) -> ProvenanceRef {
    let mut provenance = vec![node];
    for index in 1..ctx.argv.len() {
        provenance.push(arg_node(builder, ctx, index as u32));
    }
    builder.node(
        ProvenanceKind::ModelApplication {
            model: source.into(),
        },
        &provenance,
    )
}

/// Provenance node for one argv position of this invocation.
pub(crate) fn arg_node(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    index: u32,
) -> ProvenanceRef {
    let antecedents = ctx.arg_antecedents(index);
    let producers = builder.environment_value_producers(&antecedents);
    let source_values = builder.nested_source_value_producers(&antecedents);
    let node = builder.node(ProvenanceKind::Argument { index }, &antecedents);
    builder.register_environment_value_producers(node, &producers);
    builder.register_argument_source_values(node, &source_values);
    node
}

/// Provenance for a filesystem argument, including the directory that
/// anchored a relative operand.
pub(crate) fn fs_arg_node(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    index: u32,
    word: &Word,
) -> ProvenanceRef {
    let mut antecedents = ctx.arg_antecedents(index);
    if crate::paths::fs_word_uses_cwd(word, ctx.nest.path_platform) {
        antecedents.extend(ctx.cwd_node);
    }
    builder.node(ProvenanceKind::Argument { index }, &antecedents)
}

/// An effect on an explicit resource, attributed to one argv position and
/// the model application.
/// An effect on an explicit resource resolved from the operand at `index`. The
/// returned slot lets a transfer emitter pair the endpoint it just produced.
pub(crate) fn arg_effect(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    operation: &str,
    resource: ResourceExpr,
    attributes: Attrs,
) -> Option<u32> {
    let arg = arg_node(builder, ctx, index);
    builder.effect(Effect {
        request_assurance: effinterp_proto::RequestAssurance::Conservative,
        id: Default::default(),
        operation: Operation::new(operation),
        resource,
        attributes,
        modality: Modality::May,
        realm: effinterp_proto::ExecutionRealm::Host,
        condition: None,
        execution: effinterp_proto::ExecutionNodeRef(0),
        provenance: vec![arg, model_node],
    })
}

/// A filesystem effect on an explicit resource resolved from an operand. The
/// returned slot lets a transfer emitter pair the endpoint it just produced.
#[allow(clippy::too_many_arguments)]
pub(crate) fn fs_arg_effect(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    operand: &Word,
    operation: &str,
    resource: ResourceExpr,
    attributes: Attrs,
) -> Option<u32> {
    let arg = fs_arg_node(builder, ctx, index, operand);
    let attributes = with_operand_cwd_spelling(builder, ctx, operand, &resource, attributes);
    let effect = Effect {
        request_assurance: effinterp_proto::RequestAssurance::Conservative,
        id: Default::default(),
        operation: Operation::new(operation),
        resource,
        attributes,
        modality: Modality::May,
        realm: effinterp_proto::ExecutionRealm::Host,
        condition: None,
        execution: effinterp_proto::ExecutionNodeRef(0),
        provenance: vec![arg, model_node],
    };
    builder.path_operand_effect(effect, operand)
}

/// Filesystem effects for an operand word resolved against cwd. The returned
/// slot lets a transfer emitter pair the endpoint it just produced.
pub(crate) fn operand_effect(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    operand: &Word,
    operation: &str,
    attributes: Attrs,
) -> Option<u32> {
    let (resource, provenance, unwalked) =
        operand_resource(builder, ctx, model_node, index, operand, operation)?;
    emit_operand_effect(
        builder,
        operand,
        operation,
        resource,
        provenance,
        with_unwalked_spelling(attributes, unwalked),
    )
}

/// The read of a file the invocation runs as a program: a launch by an
/// explicit path, or a script an interpreter is handed (`sh out/run`,
/// `python3 r`). It is stated as [`operand_effect`] states an operand read,
/// with every link this call made on the way followed as `execve` and
/// `open` follow it ([`PlanBuilder::launched_alias_path`]): the final
/// component too, which an ordinary read follows only when it states it
/// reads the contents at emission. The code execution of the same operand
/// may name no path to follow; `effects_share_argument` pairs the two
/// whatever link evidence each carries.
pub(crate) fn executed_file_read(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    operand: &Word,
    attributes: Attrs,
) -> Option<u32> {
    let operation = "filesystem.read";
    let (mut resource, mut provenance, unwalked) =
        operand_resource(builder, ctx, model_node, index, operand, operation)?;
    let attributes = with_unwalked_spelling(attributes, unwalked);
    if let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = &resource
        && let Some((target, nodes)) = builder.launched_alias_path(path)
    {
        resource = target;
        provenance.extend(nodes);
    }
    emit_operand_effect(
        builder, operand, operation, resource, provenance, attributes,
    )
}

/// The resource an operand names for `operation`, its `..` resolved through
/// the host's links ([`follow_operand_links`]), the provenance of its use,
/// and, where that walk left the path unresolved, its
/// [`unwalked_spelling_of`]; `None` where the operand names nothing.
fn operand_resource(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    operand: &Word,
    operation: &str,
) -> Option<(ResourceExpr, Vec<ProvenanceRef>, Option<String>)> {
    let arg = fs_arg_node(builder, ctx, index, operand);
    let mut resource = if matches!(operation, "filesystem.read" | "filesystem.write") {
        ctx.resolve_fs_content_word(operand)
    } else {
        ctx.resolve_fs_word(operand)
    };
    if operation == "filesystem.read"
        && resource.is_bound_shell_path()
        && !builder.has_bound_shell_write(&resource)
    {
        resource = ctx.resolve_fs_word(operand);
    }
    let provenance = vec![arg, model_node];
    let spelled_concrete = matches!(
        &resource,
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { .. }
        }
    );
    if !follow_operand_links(builder, ctx, operation, operand, &mut resource, &provenance) {
        return None;
    }
    let unwalked = if spelled_concrete {
        matches!(resource, ResourceExpr::Unresolved { .. })
            .then(|| unwalked_spelling_of(builder, ctx, operand.as_literal()?))
            .flatten()
    } else {
        operand_cwd_spelling(builder, ctx, operand, &resource)
    };
    Some((resource, provenance, unwalked))
}

/// `attributes` with [`effinterp_proto::UNWALKED_SPELLING`] set to
/// `unwalked`, when there is one.
pub(crate) fn with_unwalked_spelling(mut attributes: Attrs, unwalked: Option<String>) -> Attrs {
    if let Some(unwalked) = unwalked {
        attributes.insert(
            effinterp_proto::UNWALKED_SPELLING.into(),
            AttrValue::String(unwalked),
        );
    }
    attributes
}

/// The [`effinterp_proto::unwalked_spelling`] of the literal path `text`
/// whose `..` walk the host left unanswered ([`follow_parent_links`]): its
/// absolute spelling, the working directory a relative one was resolved
/// from (the `cd` that entered it, which every later `cd` replaces), and
/// the link changes the plan stated before it. `None` where the text
/// cancels no component, so its walk could not have been the cause.
pub(crate) fn unwalked_spelling_of(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    text: &str,
) -> Option<String> {
    unwalked_spelling_at(
        builder,
        ctx,
        &absolute_operand_spelling(ctx, text)?,
        !text.starts_with('/'),
    )
}

/// [`unwalked_spelling_of`] for an absolute spelling the caller built,
/// `relative` when it was joined to the working directory or a folder
/// below it.
pub(crate) fn unwalked_spelling_at(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    spelled: &str,
    relative: bool,
) -> Option<String> {
    if !cancels_component(spelled) {
        return None;
    }
    let cwd = if relative {
        ctx.cwd_node
            .map_or_else(|| "entry".to_string(), |node| node.0.to_string())
    } else {
        "absolute".to_string()
    };
    Some(effinterp_proto::unwalked_spelling(
        &cwd,
        builder.link_change_count(),
        spelled,
    ))
}

/// [`PlanBuilder::unknown_cwd_spelling`] of the literal relative path `text`
/// from this invocation's working directory.
pub(crate) fn unknown_cwd_spelling(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    text: &str,
) -> Option<String> {
    builder.unknown_cwd_spelling(
        ctx.cwd_resource.as_ref(),
        ctx.cwd_node,
        ctx.nest.path_platform,
        text,
    )
}

/// [`PlanBuilder::unknown_cwd_spelling`] of an operand a model resolved to
/// `resource`, when it resolved it from the invocation's working directory
/// (not from an option's folder such as curl's `--output-dir`). Every model
/// path that emits a filesystem effect for an operand word asks this, so
/// `curl -o run.sh`, `tee run.sh` and `sh run.sh` from one unknown working
/// directory carry one spelling.
pub(crate) fn operand_cwd_spelling(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    operand: &Word,
    resource: &ResourceExpr,
) -> Option<String> {
    let text = operand.as_literal()?;
    if *resource != ctx.resolve_fs_word(operand)
        && *resource != ctx.resolve_fs_content_word(operand)
    {
        return None;
    }
    unknown_cwd_spelling(builder, ctx, text)
}

/// `attributes` of a filesystem effect on `resource` for `operand`, with its
/// [`operand_cwd_spelling`] unless they already carry an unwalked spelling.
pub(crate) fn with_operand_cwd_spelling(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    operand: &Word,
    resource: &ResourceExpr,
    attributes: Attrs,
) -> Attrs {
    if attributes.contains_key(effinterp_proto::UNWALKED_SPELLING) {
        return attributes;
    }
    let spelling = operand_cwd_spelling(builder, ctx, operand, resource);
    with_unwalked_spelling(attributes, spelling)
}

fn emit_operand_effect(
    builder: &mut PlanBuilder,
    operand: &Word,
    operation: &str,
    resource: ResourceExpr,
    provenance: Vec<ProvenanceRef>,
    attributes: Attrs,
) -> Option<u32> {
    let effect = Effect {
        request_assurance: effinterp_proto::RequestAssurance::Conservative,
        id: Default::default(),
        operation: Operation::new(operation),
        resource,
        attributes,
        modality: Modality::May,
        realm: effinterp_proto::ExecutionRealm::Host,
        condition: None,
        execution: effinterp_proto::ExecutionNodeRef(0),
        provenance,
    };
    builder.path_operand_effect(effect, operand)
}

/// A syntax-check mode reads a file operand without executing it.
pub(crate) fn syntax_check_operand(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: usize,
) {
    let Some(script) = ctx.argv.get(index) else {
        return;
    };
    if script.as_literal() == Some("-") {
        return;
    }
    builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
    operand_effect(
        builder,
        ctx,
        model_node,
        index as u32,
        script,
        "filesystem.read",
        BTreeMap::new(),
    );
}

/// The input an invocation model selects as a program, rather than as data.
pub(crate) enum CodeInput {
    Argument(u32),
    File(Option<u32>),
    Stdin,
    /// Build control files may select code elsewhere in the project.
    Project {
        argument: u32,
        read: Option<u32>,
    },
}

/// Declare that the selected input supplies code, even when its bytes cannot
/// be recovered. The flow planner binds the selected argument, read or stdin
/// to the execution, and the policy decides which sources are trusted.
pub(crate) fn declare_code_input(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    input: CodeInput,
) {
    let (source, argument) = match input {
        CodeInput::File(read) => return file_code_execution(builder, ctx, model_node, read),
        CodeInput::Argument(index) => ("argument", Some(index)),
        CodeInput::Stdin => ("stdin", None),
        CodeInput::Project { argument, read } => {
            let execute = arg_effect(
                builder,
                ctx,
                model_node,
                argument,
                "process.code_execution",
                code_execution_resource(ctx),
                [("source".into(), AttrValue::String("project".into()))].into(),
            );
            if let (Some(read), Some(execute)) = (read, execute) {
                builder.transfer_binding(crate::resource_transfer::TransferBinding::new(
                    read, execute,
                ));
            }
            return;
        }
    };
    code_execution(
        effinterp_proto::RequestAssurance::Conservative,
        builder,
        ctx,
        model_node,
        argument,
        source,
        Attrs::new(),
    );
}

pub(crate) fn code_execution(
    request_assurance: effinterp_proto::RequestAssurance,
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    argument: Option<u32>,
    source: &str,
    mut attributes: Attrs,
) {
    attributes.insert("source".to_string(), AttrValue::String(source.to_string()));
    let resource = code_execution_resource(ctx);
    let provenance = argument.map_or_else(
        || vec![model_node],
        |index| vec![arg_node(builder, ctx, index), model_node],
    );
    builder.effect(Effect {
        request_assurance,
        id: Default::default(),
        operation: Operation::new("process.code_execution"),
        resource,
        attributes,
        modality: Modality::May,
        realm: effinterp_proto::ExecutionRealm::Host,
        condition: None,
        execution: effinterp_proto::ExecutionNodeRef(0),
        provenance,
    });
}

/// The interpreter process identity shared by every code-execution model.
pub(crate) fn code_execution_resource(ctx: &InvocationCtx) -> ResourceExpr {
    match ctx.argv.first().and_then(Word::as_literal) {
        Some(name) if !name.is_empty() => ResourceExpr::Concrete {
            identity: executable_identity(name, ctx.cwd),
        },
        _ => unresolved_resource("process"),
    }
}

/// True when a word whose text is not recoverable still begins with one of an
/// interpreter's inline-source options (`python3 -c"$(curl …)"`). The code is
/// then an unrecoverable argument, never the script path operand it would
/// otherwise be mistaken for.
pub(crate) fn is_attached_inline_source(word: &Word, flags: &[&str]) -> bool {
    word.as_literal().is_none()
        && flags
            .iter()
            .any(|flag| word.literal_prefix().starts_with(flag))
}

pub(crate) fn dynamic_source(builder: &mut PlanBuilder, model_node: ProvenanceRef, detail: &str) {
    builder.boundary(Boundary {
        reason: BoundaryReason::DYNAMIC_SOURCE,
        class: BoundaryClass::Unresolved,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: ["environment", "filesystem", "network", "process"]
            .iter()
            .map(|domain| Domain::new(*domain))
            .collect(),
        provenance: vec![model_node],
        limit: None,
        detail: Some(detail.to_string()),
    });
}

pub(crate) fn attrs(pairs: &[(&str, bool)]) -> Attrs {
    pairs
        .iter()
        .filter(|(_, on)| *on)
        .map(|(k, _)| (k.to_string(), AttrValue::Bool(true)))
        .collect()
}

/// Boundary for arguments the model did not recognize: a dashed token may
/// consume the next token in the real tool, so operand attribution beyond
/// this point is unreliable, and an extra operand is one the tool rejects or
/// the model does not run. The detail names each kind the way registry
/// models do.
pub(crate) fn unrecognized_arguments_boundary(
    builder: &mut PlanBuilder,
    model_node: ProvenanceRef,
    domains: &[&str],
    unknown: &[(u32, String)],
) {
    if unknown.is_empty() {
        return;
    }
    for (index, name) in unknown {
        if name.starts_with('-') {
            builder.reject_argument(model_node, *index);
        }
    }
    let (flags, operands): (Vec<&str>, Vec<&str>) = unknown
        .iter()
        .map(|(_, name)| name.as_str())
        .partition(|name| name.starts_with('-'));
    let mut details = Vec::new();
    if !flags.is_empty() {
        details.push(format!("unrecognized flags: {}", flags.join(", ")));
    }
    if !operands.is_empty() {
        details.push(format!("unrecognized operands: {}", operands.join(", ")));
    }
    boundary(
        builder,
        model_node,
        BoundaryReason::UNRECOGNIZED_ARGUMENTS,
        BoundaryClass::Unmodeled,
        domains,
        &details.join("; "),
    );
}

/// Record the options a model proved its program rejects, at their argv
/// positions (`exec::rejected_words` reads the command without them).
pub(super) fn record_rejected_options(
    builder: &mut PlanBuilder,
    model_node: ProvenanceRef,
    rejected: &[(u32, String)],
) {
    if !rejected.is_empty() {
        for (index, _) in rejected {
            builder.reject_argument(model_node, *index);
        }
        builder.argument_rejection(
            model_node,
            &format!(
                "unknown options: {}",
                rejected
                    .iter()
                    .map(|(_, word)| word.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    }
}

/// Record a model-level gap without changing the model's coverage declarations.
pub(crate) fn boundary(
    builder: &mut PlanBuilder,
    model_node: ProvenanceRef,
    reason: BoundaryReason,
    class: BoundaryClass,
    domains: &[&str],
    detail: &str,
) {
    scoped_boundary(
        builder,
        model_node,
        reason,
        class,
        BoundaryScope::Invocation,
        domains,
        detail,
    );
}

/// Record what the environment does once the invocation runs, which the
/// model states in full as far as the invocation goes.
pub(crate) fn environment_boundary(
    builder: &mut PlanBuilder,
    model_node: ProvenanceRef,
    reason: BoundaryReason,
    class: BoundaryClass,
    domains: &[&str],
    detail: &str,
) {
    scoped_boundary(
        builder,
        model_node,
        reason,
        class,
        BoundaryScope::Environment,
        domains,
        detail,
    );
}

fn scoped_boundary(
    builder: &mut PlanBuilder,
    model_node: ProvenanceRef,
    reason: BoundaryReason,
    class: BoundaryClass,
    scope: BoundaryScope,
    domains: &[&str],
    detail: &str,
) {
    builder.boundary(Boundary {
        reason,
        class,
        scope,
        affected_resource: None,
        callee: None,
        domains: domains.iter().map(|domain| Domain::new(*domain)).collect(),
        provenance: vec![model_node],
        limit: None,
        detail: Some(detail.to_string()),
    });
}

/// Unrecoverable executable source leaves both a dynamic-source gap and a source gap.
pub(crate) fn opaque_source(builder: &mut PlanBuilder, model_node: ProvenanceRef, detail: &str) {
    const DOMAINS: &[&str] = &["environment", "filesystem", "network", "process"];
    opaque_source_with_provenance(builder, &[model_node], DOMAINS, detail);
}

pub(crate) fn opaque_source_with_provenance(
    builder: &mut PlanBuilder,
    provenance: &[ProvenanceRef],
    domains: &[&str],
    detail: &str,
) {
    for domain in domains {
        builder.declare_coverage(Domain::new(*domain), CoverageLevel::Partial);
    }
    for reason in [
        BoundaryReason::DYNAMIC_SOURCE,
        BoundaryReason::UNRECOVERABLE_SOURCE,
    ] {
        builder.boundary(Boundary {
            reason,
            class: BoundaryClass::Unresolved,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: domains.iter().map(|domain| Domain::new(*domain)).collect(),
            provenance: provenance.to_vec(),
            limit: None,
            detail: Some(detail.to_string()),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(name: &str) -> WordPart {
        WordPart::Env(name.to_string())
    }

    fn literal(value: &str) -> WordPart {
        WordPart::Literal(value.to_string())
    }

    #[test]
    fn symbolic_expr_maps_word_parts_to_the_requested_family() {
        assert_eq!(
            symbolic_expr(
                &Word::new(vec![
                    literal("ssh://"),
                    env("HOST"),
                    WordPart::Glob("*".into()),
                    WordPart::Union(vec![Word::literal("a"), Word::literal("b")]),
                    WordPart::Unknown,
                ]),
                "network",
            ),
            ResourceExpr::Join {
                parts: vec![
                    ResourceExpr::Literal {
                        value: "ssh://".into(),
                    },
                    ResourceExpr::Environment {
                        name: "HOST".into(),
                    },
                    unresolved_resource("network"),
                    unresolved_resource("network"),
                    unresolved_resource("network"),
                ],
            }
        );
        assert_eq!(
            symbolic_expr(&Word::new(vec![env("DEST")]), "cloud"),
            ResourceExpr::Environment {
                name: "DEST".into(),
            }
        );
    }

    #[test]
    fn leading_symbolic_without_distinguishes_ambiguous_and_local_shapes() {
        for word in [
            Word::new(vec![env("DEST")]),
            Word::new(vec![env("A"), env("B")]),
            Word::new(vec![WordPart::Unknown]),
            Word::new(vec![env("DEST"), literal("-bak")]),
        ] {
            assert!(leading_symbolic_without(&word, &[':', '/']));
        }
        for word in [
            Word::new(vec![literal("backup-"), env("DATE")]),
            Word::new(vec![env("HOME"), literal("/x")]),
            Word::new(vec![literal("./d/"), env("N")]),
        ] {
            assert!(!leading_symbolic_without(&word, &[':', '/']));
        }
    }
}
