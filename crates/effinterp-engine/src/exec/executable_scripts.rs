use crate::program_roles::{
    ProgramCapability, ProgramMode, interpreter_mode, shell_has_capability, wrapper_has_capability,
};
use effinterp_proto::{
    BoundaryClass, BoundaryReason, ExecutionEdgeKind, ProvenanceKind, ProvenanceRef, ResourceExpr,
    Subject,
};

use crate::SourcePurpose;
use crate::builder::{KNOWN_DOMAINS, PlanBuilder};
use crate::models::common::{code_execution, executed_file_read, shell_launch_arguments};
use crate::models::{InvocationCtx, source_refusal_detail};
use crate::nest::{SourceResolution, Transition};

use super::command_boundaries::{command_boundary, unmodeled};

/// An explicit path launch consumes the file even when its source is unavailable.
/// The read and execution describe the launch itself.
#[allow(clippy::too_many_arguments)]
pub(super) fn analyze_explicit_path_launch(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    arg0: ProvenanceRef,
    path: &str,
    name: &str,
    dialect: effinterp_proto::OsDialect,
    ignores_execute_bit: bool,
    shell_text_executable: bool,
) {
    let purpose = builder.budget().launched_source_purpose(path);
    let selector_node = path_launch_effects(builder, ctx, arg0);
    for_created_launch_target(builder, ctx, path, |builder, path| {
        analyze_explicit_launch_source(
            builder,
            ctx,
            [arg0, selector_node],
            path,
            name,
            purpose,
            dialect,
            ignores_execute_bit,
            shell_text_executable,
        );
    });
}

/// Visit each file an explicit program path could open, with a disjoint
/// condition for each source so their resulting writes stay independent.
fn for_created_launch_target(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    path: &str,
    mut analyze: impl FnMut(&mut PlanBuilder, &str),
) {
    let Some((crate::SourceNamespace::Host, absolute)) =
        ctx.executable_source_location(builder, path)
    else {
        analyze(builder, path);
        return;
    };
    let Some(alternatives) = builder.created_source_alternatives(&absolute) else {
        analyze(builder, path);
        return;
    };
    builder.for_created_source_target(&absolute, &alternatives, |builder, target| {
        analyze(builder, target.unwrap_or(path));
    });
}

#[allow(clippy::too_many_arguments)]
fn analyze_explicit_launch_source(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    [arg0, selector_node]: [ProvenanceRef; 2],
    path: &str,
    name: &str,
    purpose: SourcePurpose,
    dialect: effinterp_proto::OsDialect,
    ignores_execute_bit: bool,
    shell_text_executable: bool,
) {
    if execute_bit_denied(builder, ctx, path, dialect, ignores_execute_bit) {
        unmodeled(
            builder,
            arg0,
            &format!("no model for command {name:?}: no execute bit, so the launch fails"),
        );
        return;
    }
    match ctx.resolve_source_operand(builder, path, purpose) {
        SourceResolution::Source { origin, source } => {
            if !nest_path_script(
                builder,
                ctx,
                [arg0, selector_node],
                &origin,
                &source,
                shell_text_executable,
            ) {
                ctx.nest.record_unsupported_source(builder, &origin);
                unmodeled(builder, arg0, &format!("no model for command {name:?}"));
            }
        }
        SourceResolution::Refused(refusal) => {
            if let Some(detail) =
                source_refusal_detail(builder, refusal, &format!("no model for command {name:?}"))
            {
                command_boundary(
                    builder,
                    arg0,
                    BoundaryReason::UNMODELED_COMMAND,
                    BoundaryClass::Unresolved,
                    &KNOWN_DOMAINS,
                    &detail,
                );
                if let Some(command) = crate::models::framework::dispatcher("python", path) {
                    crate::models::framework::dispatch_entry_script(
                        builder, ctx, arg0, 0, 1, command,
                    );
                }
            }
        }
        SourceResolution::UnsupportedEncoding => command_boundary(
            builder,
            arg0,
            BoundaryReason::UNMODELED_COMMAND,
            BoundaryClass::Unresolved,
            &KNOWN_DOMAINS,
            "directly executed source is not valid UTF-8",
        ),
        SourceResolution::AlreadySelected => {}
        SourceResolution::Unavailable => {
            unmodeled(builder, arg0, &format!("no model for command {name:?}"));
            // An unreadable `./manage.py` is taken for Django's
            // generated script, as `python manage.py` is.
            if let Some(command) = crate::models::framework::dispatcher("python", path) {
                crate::models::framework::dispatch_entry_script(builder, ctx, arg0, 0, 1, command);
            }
        }
    }
}

/// A path outside the system program directories can hold a wrapper with the
/// same basename as a modeled tool. Analyze the script beside the model, read
/// as an explicit launch reads it, or as the PATH search does for a possible
/// launch of a candidate (`Budget::launched_source_purpose`). A file an
/// earlier step of the call rewrote, or may have extracted, runs the bytes
/// that step left, which may be a script whatever the host holds now: its
/// launch is recorded and resolved, so stated bytes are walked and unstated
/// ones record the execution-input gap. That gap is doubt about which
/// program the path runs (`Plan::boundary_doubts_program_of`): it refuses
/// every excuse, while the model's own dangers stand.
pub(super) fn analyze_model_path_script(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    arg0: ProvenanceRef,
    path: &str,
    dialect: effinterp_proto::OsDialect,
    ignores_execute_bit: bool,
    shell_text_executable: bool,
) {
    let purpose = builder.budget().launched_source_purpose(path);
    // An extraction may also have set the execute bit the host lacks now.
    let extracted = crate::models::common::concrete_fs_path(&ctx.resolve_fs_word(&ctx.argv[0]))
        .is_some_and(|path| builder.budget().may_be_extracted(&path));
    for_created_launch_target(builder, ctx, path, |builder, path| {
        if !extracted
            && (execute_bit_denied(builder, ctx, path, dialect, ignores_execute_bit)
                || !readable_script(builder, ctx, path, purpose, shell_text_executable)
                    && !rewritten_by_call(builder, ctx, path))
        {
            return;
        }
        let selector_node = path_launch_effects(builder, ctx, arg0);
        // Bytes that are no script Nah reads are the launch's program, still
        // unread: they record the unsupported source as an explicit launch's
        // do.
        if let SourceResolution::Source { origin, source } =
            ctx.resolve_source_operand(builder, path, purpose)
            && !nest_path_script(
                builder,
                ctx,
                [arg0, selector_node],
                &origin,
                &source,
                shell_text_executable,
            )
        {
            ctx.nest.record_unsupported_source(builder, &origin);
        }
    });
}

/// Record the file read, launch and stale execution input when a prior write
/// reaches the program through its bound shell path. A file written into
/// that directory may supply the program even when its directory is unknown.
pub(super) fn launch_bound_shell_script(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    arg0: ProvenanceRef,
) {
    let Some(path) = launched_bound_path(ctx).filter(|path| builder.has_bound_shell_write(path))
    else {
        return;
    };
    path_launch_effects(builder, ctx, arg0);
    let component = builder.current_execution_component();
    let mut input = ctx.nest.source_input(
        builder,
        &component,
        SourcePurpose::LaunchedExecutable,
        effinterp_proto::ExecutionContent::Unobserved {
            reason: effinterp_proto::ExecutionInputReason::Stale,
        },
        &component,
    );
    input.selected = Some(path);
    ctx.nest.record_input_boundary(builder, &component, input);
}

/// The bound shell path of the program a launch spells with an unread
/// expansion and a slash (`"$d/git"`): the identity the call's writes of
/// that file, or into its folder, carry.
pub(super) fn launched_bound_path(ctx: &InvocationCtx<'_>) -> Option<ResourceExpr> {
    let head = &ctx.argv[0];
    let spells_path = head.parts.iter().any(
        |part| matches!(part, crate::word::WordPart::Literal(text) if text.contains(['/', '\\'])),
    );
    if !spells_path || head.as_literal().is_some() {
        return None;
    }
    crate::paths::bound_shell_path(head, ctx.cwd_resource.as_ref())
}

/// Record the program file read and code execution under one selector.
fn path_launch_effects(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    arg0: ProvenanceRef,
) -> ProvenanceRef {
    let selector_node = builder.node(
        ProvenanceKind::ModelApplication {
            model: "process/executable-file@v0".to_string(),
        },
        &[arg0],
    );
    executed_file_read(
        builder,
        ctx,
        selector_node,
        0,
        &ctx.argv[0],
        Default::default(),
    );
    code_execution(
        if ctx.argv.iter().all(|word| word.as_literal().is_some()) {
            effinterp_proto::RequestAssurance::Exact
        } else {
            effinterp_proto::RequestAssurance::Conservative
        },
        builder,
        ctx,
        selector_node,
        Some(0),
        "file",
        Default::default(),
    );
    selector_node
}

/// Whether launching `path` directly fails because the file has no execute
/// bit, as the plan leaves it or else as the host reports it. A Windows host
/// runs files by extension, and a launcher that reads the file itself (sbatch)
/// runs it whatever its mode.
fn execute_bit_denied(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    path: &str,
    dialect: effinterp_proto::OsDialect,
    ignores_execute_bit: bool,
) -> bool {
    if ignores_execute_bit || dialect == effinterp_proto::OsDialect::Windows {
        return false;
    }
    let Some((crate::SourceNamespace::Host, path)) = ctx.executable_source_location(builder, path)
    else {
        return false;
    };
    let mode = builder
        .written_executable_mode(&path, &mut Vec::new())
        .unwrap_or_else(|| match builder.budget().observe_path(&path) {
            effinterp_proto::ObservationOutcome::Path(fact)
                if fact.kind != effinterp_proto::PathKind::Missing =>
            {
                fact.executable
            }
            _ => None,
        });
    mode == Some(false)
}

/// Whether `path` holds script text a launch would run, observed without
/// recording it as an execution input.
fn readable_script(
    builder: &PlanBuilder,
    ctx: &InvocationCtx<'_>,
    path: &str,
    purpose: SourcePurpose,
    shell_text_executable: bool,
) -> bool {
    let Some(candidate) = ctx.executable_source_location(builder, path) else {
        return false;
    };
    matches!(
        ctx.nest.observe_source_search(builder, &[candidate], purpose),
        crate::nest::SourceSearchObservation::Found { bytes, .. }
            if std::str::from_utf8(&bytes).is_ok_and(|source| {
                executable_subject(source, ctx.cwd, shell_text_executable).is_some()
            })
    )
}

/// Whether an earlier step of the call decides the bytes a launch of `path`
/// runs ([`crate::nest::Nest::source_rewritten_by_call`]).
fn rewritten_by_call(builder: &PlanBuilder, ctx: &InvocationCtx<'_>, path: &str) -> bool {
    ctx.executable_source_location(builder, path)
        .is_some_and(|(namespace, path)| {
            ctx.nest.source_rewritten_by_call(builder, &path, namespace)
        })
}

/// Analyze the script a launch by its explicit path runs, from `source` read
/// at `origin`. False when the bytes are no script a launch would run.
fn nest_path_script(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    [arg0, selector_node]: [ProvenanceRef; 2],
    origin: &str,
    source: &str,
    shell_text_executable: bool,
) -> bool {
    let subject = if ctx.os_dialect(builder) == effinterp_proto::OsDialect::Windows {
        windows_executable_subject(origin, source, ctx.cwd, shell_text_executable)
    } else {
        executable_subject(source, ctx.cwd, shell_text_executable)
    };
    let Some((subject, kind, interpreter)) = subject else {
        return false;
    };
    let shell_launch = matches!(subject, Subject::Shell { .. });
    // The script's shell is its interpreter, not the script.
    let shell = shell_launch.then(|| crate::builder::RuntimeShell::Program(interpreter.clone()));
    let mut launch_argv = vec![ResourceExpr::Literal { value: interpreter }];
    launch_argv.extend(ctx.argv.iter().map(crate::nest::word_resource));
    let launch_evidence = [arg0, selector_node]
        .into_iter()
        .chain(
            (1..ctx.argv.len())
                .map(|index| crate::models::common::arg_node(builder, ctx, index as u32)),
        )
        .collect::<Vec<_>>();
    if shell_launch {
        *ctx.nest.shell_arguments.borrow_mut() = Some(shell_launch_arguments(builder, ctx, 0));
    }
    let source_cwd = crate::models::source_parent(origin).to_string();
    ctx.nest.nest(
        builder,
        Transition::file(subject)
            .executable_source(Some(shell_text_executable))
            .runtime_shell(shell)
            .argv(launch_argv)
            .origin(origin.to_string())
            .kind(kind)
            .source_cwd(Some(&source_cwd))
            .runtime_cwd(ctx.runtime_cwd)
            .cwd(ctx.cwd_resource.clone(), ctx.cwd_node),
        &launch_evidence,
        ctx.depth,
    );
    if shell_launch {
        ctx.nest.shell_arguments.borrow_mut().take();
    }
    true
}

/// Interpreter named by the first line, including an env shebang wrapper.
pub(crate) fn shebang_interpreter(source: &str) -> Option<&str> {
    let shebang = source.lines().next()?.strip_prefix("#!")?.trim();
    let mut words = shebang.split_whitespace();
    let mut interpreter = words.next()?;
    if wrapper_has_capability(interpreter.rsplit('/').next()?, ProgramCapability::Shebang) {
        interpreter = words.find(|word| !word.starts_with('-'))?;
    }
    Some(interpreter)
}

/// A shebang selects a subject only when its interpreter has a supported frontend.
pub(crate) fn shebang_subject(
    source: &str,
    cwd: Option<&str>,
) -> Option<(Subject, ExecutionEdgeKind, String)> {
    use effinterp_proto::{ExecutionEdgeKind, SourceDialect};

    let interpreter = shebang_interpreter(source)?;
    let cwd = cwd.map(str::to_string);
    let name = interpreter.rsplit('/').next()?;
    let subject = if shell_has_capability(name, ProgramCapability::BourneSource) {
        Subject::Shell {
            source: source.to_string(),
            cwd,
            context: Default::default(),
        }
    } else {
        let mode = interpreter_mode(name, ProgramCapability::ScriptShebang)?;
        let (language, dialect) = match mode {
            ProgramMode::Python | ProgramMode::Python2 => ("python", None),
            ProgramMode::Node | ProgramMode::Bun | ProgramMode::Deno => {
                ("js", Some(SourceDialect::Js))
            }
            ProgramMode::Typescript => ("js", Some(SourceDialect::Ts)),
            ProgramMode::Php => ("php", None),
            ProgramMode::Ruby => ("ruby", None),
            _ => return None,
        };
        Subject::Source {
            language: language.into(),
            source: source.to_string(),
            dialect,
            cwd,
            context: Default::default(),
        }
    };
    let kind = if matches!(subject, Subject::Shell { .. }) {
        ExecutionEdgeKind::Script
    } else {
        ExecutionEdgeKind::Interpreter
    };
    Some((subject, kind, interpreter.to_string()))
}

/// A shell may run executable text without a shebang. An unsupported shebang stays unresolved.
pub fn executable_subject(
    source: &str,
    cwd: Option<&str>,
    shell_text_executable: bool,
) -> Option<(Subject, ExecutionEdgeKind, String)> {
    shebang_subject(source, cwd).or_else(|| {
        (shell_text_executable && !source.starts_with("#!") && !source.contains('\0')).then(|| {
            (
                Subject::Shell {
                    source: source.to_string(),
                    cwd: cwd.map(str::to_string),
                    context: Default::default(),
                },
                ExecutionEdgeKind::Script,
                "/bin/sh".to_string(),
            )
        })
    })
}

/// The Windows batch and PowerShell script extensions select the corresponding
/// existing frontends even when the file has no shebang.
pub(crate) fn windows_executable_subject(
    origin: &str,
    source: &str,
    cwd: Option<&str>,
    shell_text_executable: bool,
) -> Option<(Subject, ExecutionEdgeKind, String)> {
    let name = origin.rsplit(['/', '\\']).next().unwrap_or(origin);
    let language = if crate::models::windows_batch_stem(name).is_some() {
        "cmd"
    } else if name.to_ascii_lowercase().ends_with(".ps1") {
        "powershell"
    } else {
        return executable_subject(source, cwd, shell_text_executable);
    };
    Some((
        Subject::Source {
            language: language.into(),
            dialect: None,
            source: source.into(),
            cwd: cwd.map(str::to_string),
            context: Default::default(),
        },
        ExecutionEdgeKind::Script,
        language.into(),
    ))
}
