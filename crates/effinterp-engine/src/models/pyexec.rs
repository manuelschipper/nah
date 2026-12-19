//! The python/python3 command model: inline `-c` source is analyzed as a
//! nested Python subject; local `-m module` entrypoints and script paths nest
//! source supplied by a repository resolver. Reviewed `-m` entrypoints without
//! a local shadow delegate to their command models. The `py` launcher takes
//! the same arguments behind its own version selector. `ipython -c` source
//! is one IPython cell.

mod options;

pub use options::{PythonLaunchSource, python_launch_source};

use std::collections::{BTreeMap, BTreeSet};

use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    ExecutionAssurance, ExecutionContent, ExecutionInput, ExecutionInputReason, ExecutionInputRole,
    ExecutionPhase, ExecutionSelector, ProvenanceRef, ResourceExpr, ResourceIdentity, Subject,
};

use crate::builder::PlanBuilder;
use crate::models::common::{
    RuntimeSourceLanguage, RuntimeSourceOutcome, arg_node, boundary, code_execution,
    executed_file_read, opaque_source, operand_effect, runtime_searched_source,
    runtime_selected_source, runtime_unobserved_input,
};
use crate::models::registry::launcher::{LauncherBoundary, LauncherInvocation, ipython_option};
use crate::models::{InvocationCtx, source_refusal_detail};
use crate::nest::{Nest, SourceResolution, SourceSearchObservation};
use crate::python::{PackageDirs, PythonImportSearch, package_dirs};
use crate::word::Word;
use crate::{SourcePurpose, SourceRefusal};

use self::options::{PythonProgram, is_cpython_3, python_minor, python_options};

pub(crate) fn apply(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    invocation: &LauncherInvocation,
) {
    if is_ipython(ctx.argv) {
        ipython(builder, ctx, model_node, invocation);
        return;
    }
    let cpython = is_cpython_3(ctx.argv);
    let (program, controls) = if cpython {
        python_options(builder, ctx, model_node)
    } else {
        legacy_python_options(builder, ctx, model_node, invocation)
    };
    if matches!(program, PythonProgram::Exit) {
        return;
    }
    let (reviewed_runtime, runtime_issue) = python_reviewed_runtime(ctx);
    if let Some(reason) = runtime_issue {
        python_runtime_boundary(builder, ctx, reason);
    }
    if reviewed_runtime && (cpython || controls.unknown_code_selector.is_none()) {
        python_startup_inputs(builder, ctx, model_node, &controls);
    }
    let inspect_after_program = controls.inspect && !matches!(program, PythonProgram::Stdin(_));
    run_python_program(
        builder,
        ctx,
        model_node,
        program,
        &controls,
        reviewed_runtime,
        cpython,
    );
    if inspect_after_program {
        python_inspect_after_program(builder, ctx, model_node, &controls, reviewed_runtime);
    }
    for option in [
        controls.unknown_code_selector.as_deref(),
        controls
            .frozen_modules_off
            .then_some("-X frozen_modules=off"),
    ]
    .into_iter()
    .flatten()
    {
        runtime_unobserved_input(
            builder,
            ctx,
            option,
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::Startup,
            if option == "PYTHONSAFEPATH" {
                ExecutionSelector::Environment {
                    variable: option.to_string(),
                }
            } else {
                ExecutionSelector::RuntimeOption {
                    option: option.to_string(),
                }
            },
            ExecutionInputReason::Ambiguous,
        );
    }
    for option in &controls.boundaries {
        boundary(
            builder,
            model_node,
            BoundaryReason::MODEL_COVERAGE,
            BoundaryClass::Unmodeled,
            &["filesystem", "process"],
            option,
        );
    }
    if controls.optimize != 0 {
        boundary(
            builder,
            model_node,
            BoundaryReason::MODEL_COVERAGE,
            BoundaryClass::Unmodeled,
            &["process"],
            "Python -O changes assertions and __debug__ branches",
        );
    }
}

fn run_python_program(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    program: PythonProgram,
    controls: &PythonControls,
    reviewed_runtime: bool,
    cpython: bool,
) {
    match program {
        PythonProgram::Exit => unreachable!(),
        PythonProgram::Module(source) => {
            delegate_module(
                builder,
                ctx,
                model_node,
                source.index as usize,
                Some(&source.word),
                controls,
                reviewed_runtime,
            );
        }
        PythonProgram::Inline(source) => {
            code_execution(
                effinterp_proto::RequestAssurance::Conservative,
                builder,
                ctx,
                model_node,
                Some(source.index),
                "argument",
                controls.program_attributes(),
            );
            let Some(code) = source.word.as_literal() else {
                opaque_source(builder, model_node, "python -c with non-literal source");
                return;
            };
            if controls.unknown_code_selector.is_none() && reviewed_runtime {
                python_path_input(builder, ctx, model_node, controls);
                python_base64_struct_import_inputs(
                    builder,
                    ctx,
                    model_node,
                    code,
                    controls,
                    ctx.runtime_cwd,
                );
            }
            let arg = arg_node(builder, ctx, source.index);
            nest_python_program(ctx, controls, reviewed_runtime, ctx.runtime_cwd, || {
                ctx.nest_subject(
                    builder,
                    Subject::Source {
                        dialect: None,
                        language: "python".into(),
                        source: code.to_string(),
                        cwd: ctx.cwd.map(str::to_string),
                        context: Default::default(),
                    },
                    &[model_node, arg],
                )
            });
        }
        PythonProgram::File(script) => {
            nest_script(
                builder,
                ctx,
                model_node,
                script.index as usize,
                Some(&script.word),
                controls,
                reviewed_runtime,
            );
        }
        PythonProgram::Stdin(argument) => {
            if reviewed_runtime
                && (controls.inspect
                    || argument.is_none()
                        && if cpython {
                            ctx.stdin.is_none()
                        } else {
                            controls.unknown_code_selector.is_none()
                        })
            {
                python_interactive_startup(builder, ctx, model_node, controls);
            }
            stdin_program(
                builder,
                ctx,
                model_node,
                argument,
                if argument.is_some() {
                    "python reads program from stdin"
                } else {
                    "python interactive interpreter"
                },
                controls,
                reviewed_runtime,
            );
        }
    }
}

/// `ipython -c CELL` runs the cell, with IPython's shell escapes and magics,
/// after Python's own startup and the IPython profile's configuration and
/// startup files. Only the `-c` cell is modeled; a script or an interactive
/// session stays opaque.
fn ipython(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    invocation: &LauncherInvocation,
) {
    if invocation.options.iter().any(|option| {
        matches!(
            option.name.as_str(),
            "-h" | "--help" | "--help-all" | "-V" | "--version"
        )
    }) {
        return;
    }
    for boundary in &invocation.boundaries {
        if let LauncherBoundary::UnreviewedOption(option) = boundary {
            let name = option.word.render_raw();
            let detail = if !name.contains('=')
                && ctx
                    .argv
                    .get(option.index as usize + 1)
                    .is_some_and(|word| !ipython_option(word))
            {
                format!(
                    "IPython launcher option {name} may take argument {}",
                    option.index + 1
                )
            } else {
                format!("unrecognized IPython launcher option: {name}")
            };
            crate::models::common::boundary(
                builder,
                model_node,
                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                BoundaryClass::Unmodeled,
                &["filesystem", "process"],
                &detail,
            );
        }
    }
    if invocation.options.iter().any(|option| {
        option.value.is_none()
            && matches!(
                option.class,
                effinterp_model_schema::LauncherOptionClassDeclaration::InlineSource
                    | effinterp_model_schema::LauncherOptionClassDeclaration::ModuleSelector
                    | effinterp_model_schema::LauncherOptionClassDeclaration::Value
            )
    }) {
        builder.argument_rejection(model_node, "IPython option requires a value");
        if invocation.inline_source.is_none() && invocation.module.is_none() {
            return;
        }
    }
    let controls = PythonControls::default();
    python_startup_inputs(builder, ctx, model_node, &controls);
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
                "IPython startup may execute the profile's configuration, startup files, and PYTHONSTARTUP"
                    .to_string(),
            ),
        },
        CoverageLevel::Partial,
    );
    if let Some(module) = &invocation.module {
        code_execution(
            effinterp_proto::RequestAssurance::Conservative,
            builder,
            ctx,
            model_node,
            Some(module.index),
            "module",
            BTreeMap::new(),
        );
        opaque_source(builder, model_node, "IPython module launch is not modeled");
    }
    let Some(source) = &invocation.inline_source else {
        if invocation.module.is_some() {
            return;
        }
        let (argument, kind, detail) = match &invocation.script {
            Some(script) => (
                Some(script.index),
                "file",
                "ipython script launch is not modeled",
            ),
            None => (None, "stdin", "ipython interactive session"),
        };
        code_execution(
            effinterp_proto::RequestAssurance::Conservative,
            builder,
            ctx,
            model_node,
            argument,
            kind,
            BTreeMap::new(),
        );
        opaque_source(builder, model_node, detail);
        return;
    };
    code_execution(
        effinterp_proto::RequestAssurance::Conservative,
        builder,
        ctx,
        model_node,
        Some(source.index),
        "argument",
        BTreeMap::new(),
    );
    let Some(code) = source.word.as_literal() else {
        opaque_source(builder, model_node, "ipython -c with non-literal source");
        return;
    };
    let arg = arg_node(builder, ctx, source.index);
    nest_python_program(ctx, &controls, true, ctx.runtime_cwd, || {
        ctx.nest_subject(
            builder,
            Subject::Source {
                dialect: Some(effinterp_proto::SourceDialect::Ipython),
                language: "python".into(),
                source: code.to_string(),
                cwd: ctx.cwd.map(str::to_string),
                context: Default::default(),
            },
            &[model_node, arg],
        )
    });
}

pub(crate) fn is_ipython(argv: &[Word]) -> bool {
    matches!(
        argv.first()
            .and_then(Word::as_literal)
            .and_then(|command| command.rsplit('/').next()),
        Some("ipython" | "ipython3")
    )
}

fn python_reviewed_runtime(ctx: &InvocationCtx<'_>) -> (bool, Option<ExecutionInputReason>) {
    let component = ctx.argv[0]
        .as_literal()
        .and_then(|command| command.rsplit('/').next())
        .unwrap_or("python");
    if matches!(
        component,
        "python" | "python3" | "pypy3" | "ipython" | "ipython3"
    ) {
        return (true, None);
    }
    if component.strip_prefix("python3.").is_some_and(|minor| {
        minor
            .parse::<u8>()
            .is_ok_and(|minor| (8..=14).contains(&minor))
    }) {
        return (true, None);
    }
    if component == "py" {
        return match ctx
            .argv
            .get(1)
            .and_then(Word::as_literal)
            .and_then(launcher_version)
        {
            Some((3, None)) => (true, None),
            Some((3, Some(minor))) if (8..=14).contains(&minor) => (true, None),
            Some(_) => (false, Some(ExecutionInputReason::Mismatched)),
            None => (false, Some(ExecutionInputReason::Ambiguous)),
        };
    }
    (false, Some(ExecutionInputReason::Mismatched))
}

fn python_runtime_boundary(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    reason: ExecutionInputReason,
) {
    let component = ctx.argv[0]
        .as_literal()
        .and_then(|command| command.rsplit('/').next())
        .unwrap_or("python");
    runtime_unobserved_input(
        builder,
        ctx,
        component,
        ExecutionInputRole::ExplicitInvocation,
        ExecutionPhase::Main,
        ExecutionSelector::InvocationPath,
        reason,
    );
}

#[derive(Default)]
struct PythonControls {
    isolated: bool,
    ignore_environment: bool,
    no_user_site: bool,
    no_site: bool,
    safe_path: bool,
    optimize: i64,
    inspect: bool,
    skip_first_line: bool,
    no_bytecode: bool,
    warnings: bool,
    frozen_modules_off: bool,
    boundaries: Vec<String>,
    rejected_option: bool,
    unknown_code_selector: Option<String>,
}

impl PythonControls {
    fn program_attributes(&self) -> BTreeMap<String, AttrValue> {
        let mut attrs = BTreeMap::new();
        if self.optimize != 0 {
            attrs.insert("python_optimization".into(), AttrValue::Int(self.optimize));
        }
        if self.inspect {
            attrs.insert("python_inspect".into(), AttrValue::Bool(true));
        }
        if self.warnings {
            attrs.insert("python_warning_filters".into(), AttrValue::Bool(true));
        }
        if self.no_bytecode {
            attrs.insert("python_write_bytecode".into(), AttrValue::Bool(false));
        }
        attrs
    }
}

fn legacy_python_options(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    invocation: &LauncherInvocation,
) -> (PythonProgram, PythonControls) {
    use effinterp_model_schema::LauncherOptionClassDeclaration::{InlineSource, ModuleSelector};
    let controls = python_controls(ctx);
    let source = invocation
        .options
        .iter()
        .find(|option| matches!(option.class, InlineSource | ModuleSelector));
    let end = source
        .map(|option| option.index)
        .or_else(|| invocation.script.as_ref().map(|script| script.index))
        .unwrap_or(u32::MAX);
    let preceding = || {
        invocation
            .options
            .iter()
            .filter(|option| option.index < end)
    };
    if preceding().any(|option| {
        matches!(
            option.name.as_str(),
            "-h" | "-?"
                | "--help"
                | "--help-env"
                | "--help-xoptions"
                | "--help-all"
                | "-V"
                | "-VV"
                | "--version"
        )
    }) {
        return (PythonProgram::Exit, controls);
    }
    if preceding().any(|option| {
        matches!(
            option.name.as_str(),
            "-W" | "-X" | "--check-hash-based-pycs"
        ) && option.value.is_none()
    }) || source.is_some_and(|option| option.value.is_none())
    {
        builder.argument_rejection(model_node, "Python option requires an argument");
        return (PythonProgram::Exit, controls);
    }
    if controls.rejected_option
        || preceding().any(|option| {
            option.name == "--check-hash-based-pycs"
                && option
                    .value
                    .as_ref()
                    .and_then(|arg| arg.word.as_literal())
                    .is_some_and(|value| !matches!(value, "default" | "always" | "never"))
        })
    {
        builder.argument_rejection(model_node, "Python may reject an interpreter option");
    }
    let python2 = ctx.argv[0]
        .as_literal()
        .and_then(|name| name.rsplit('/').next())
        .is_some_and(|name| name == "python2" || name.starts_with("python2."));
    let q = preceding().find(|option| option.name == "-Q");
    let program = match source {
        _ if python2 && q.is_some_and(|option| option.value.is_none()) => PythonProgram::Exit,
        Some(option) if option.class == ModuleSelector => {
            PythonProgram::Module(option.value.clone().unwrap())
        }
        Some(option) => PythonProgram::Inline(option.value.clone().unwrap()),
        None => {
            let script = if !python2 && q.is_some() {
                q.and_then(|option| option.value.as_ref())
            } else {
                invocation.script.as_ref()
            };
            PythonProgram::operand(script.cloned())
        }
    };
    (program, controls)
}

fn python_controls(ctx: &InvocationCtx<'_>) -> PythonControls {
    let mut controls = PythonControls::default();
    let launcher = is_py_launcher(ctx);
    let mut index = 1;
    while let Some(argument) = ctx.argv.get(index).and_then(Word::as_literal) {
        if argument == "--" || argument == "-" || !argument.starts_with('-') {
            break;
        }
        if launcher && launcher_version_selector(argument) {
            index += 1;
            continue;
        }
        if matches!(argument, "-c" | "-m")
            || argument.starts_with("-c")
            || argument.starts_with("-m")
        {
            break;
        }
        if matches!(argument, "-W" | "--check-hash-based-pycs") {
            index += 2;
            continue;
        }
        if argument.starts_with("-W") {
            index += 1;
            continue;
        }
        if argument == "-X" {
            let Some(value) = ctx.argv.get(index + 1).and_then(Word::as_literal) else {
                controls.unknown_code_selector = Some(argument.to_string());
                break;
            };
            if python_inert_xoption(value) {
                index += 2;
                continue;
            }
            controls
                .unknown_code_selector
                .get_or_insert_with(|| format!("-X {value}"));
            index += 2;
            continue;
        }
        if let Some(value) = argument.strip_prefix("-X") {
            if python_inert_xoption(value) {
                index += 1;
                continue;
            }
            controls
                .unknown_code_selector
                .get_or_insert_with(|| argument.to_string());
            index += 1;
            continue;
        }
        if argument.starts_with("--")
            && !matches!(
                argument,
                "--help" | "--help-env" | "--help-xoptions" | "--help-all" | "--version"
            )
        {
            controls.rejected_option = true;
            index += 1;
            continue;
        }
        let mut source_selected = false;
        for option in argument.trim_start_matches('-').chars() {
            match option {
                // `c` and `m` consume the rest of the cluster as the program
                // text or the module name.
                'c' | 'm' => {
                    source_selected = true;
                    break;
                }
                'I' => {
                    // CPython defines isolated mode as implying -E, -P, and -s,
                    // but not -S: global site startup still runs under -I.
                    controls.isolated = true;
                    controls.ignore_environment = true;
                    controls.no_user_site = true;
                    controls.safe_path = true;
                }
                'E' => controls.ignore_environment = true,
                'S' => controls.no_site = true,
                'P' => controls.safe_path = true,
                's' => controls.no_user_site = true,
                'b' | 'B' | 'd' | 'i' | 'O' | 'q' | 'u' | 'v' | 'x' | 'V' | 'h' | '?' => {}
                _ => {
                    controls.rejected_option = true;
                    break;
                }
            }
        }
        if source_selected {
            break;
        }
        index += 1;
    }
    apply_python_environment(ctx, &mut controls);
    controls
}

fn apply_python_environment(ctx: &InvocationCtx<'_>, controls: &mut PythonControls) {
    if !controls.ignore_environment {
        if matches!(
            ctx.environment_value("PYTHONNOUSERSITE"),
            Some(ResourceExpr::Literal { value }) if !value.is_empty()
        ) {
            controls.no_user_site = true;
        }
        let minor = ctx.argv[0]
            .as_literal()
            .and_then(|command| command.rsplit('/').next())
            .and_then(|command| command.strip_prefix("python3."))
            .and_then(|minor| minor.parse::<u8>().ok());
        match ctx.environment_value("PYTHONSAFEPATH") {
            Some(ResourceExpr::Literal { value }) if value.is_empty() => {}
            Some(_) if minor.is_some_and(|minor| (8..=10).contains(&minor)) => {}
            Some(ResourceExpr::Literal { .. })
                if minor.is_some_and(|minor| (11..=14).contains(&minor)) =>
            {
                controls.safe_path = true
            }
            Some(_) => {
                controls
                    .unknown_code_selector
                    .get_or_insert_with(|| "PYTHONSAFEPATH".to_string());
            }
            None => {}
        }
    }
}

fn python_inert_xoption(value: &str) -> bool {
    matches!(value.split('=').next().unwrap_or(value), "dev" | "utf8")
}

fn python_startup_inputs(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    controls: &PythonControls,
) {
    // CPython's -S is the control that suppresses `site`. -E only ignores
    // PYTHON* variables, while -s suppresses the user site but not global site.
    if controls.no_site {
        return;
    }
    if !controls.isolated && !controls.ignore_environment {
        match ctx.environment_value("PYTHONPATH") {
            Some(ResourceExpr::Literal { value }) => {
                if let Some(candidates) = python_module_candidates(
                    builder,
                    ctx.nest,
                    ctx.argv[0].as_literal(),
                    ctx.runtime_cwd,
                    &python_path_entries(&value, ctx.runtime_cwd),
                    "sitecustomize",
                ) {
                    runtime_searched_source(
                        builder,
                        ctx,
                        model_node,
                        "sitecustomize",
                        candidates,
                        ExecutionInputRole::UnexpectedSelected,
                        ExecutionPhase::Startup,
                        ExecutionSelector::Environment {
                            variable: "PYTHONPATH".to_string(),
                        },
                        RuntimeSourceLanguage::PythonModule,
                        false,
                    );
                }
                if !controls.no_user_site
                    && let Some(candidates) = python_module_candidates(
                        builder,
                        ctx.nest,
                        ctx.argv[0].as_literal(),
                        ctx.runtime_cwd,
                        &python_path_entries(&value, ctx.runtime_cwd),
                        "usercustomize",
                    )
                {
                    runtime_searched_source(
                        builder,
                        ctx,
                        model_node,
                        "usercustomize",
                        candidates,
                        ExecutionInputRole::UnexpectedSelected,
                        ExecutionPhase::Startup,
                        ExecutionSelector::Environment {
                            variable: "PYTHONPATH".to_string(),
                        },
                        RuntimeSourceLanguage::PythonModule,
                        false,
                    );
                }
            }
            Some(_) => python_environment_boundary(
                builder,
                model_node,
                "PYTHONPATH",
                "Python startup module search depends on an unobserved PYTHONPATH",
            ),
            None => {}
        }
    }
    python_site_startup_boundary(builder, ctx, model_node, controls);
}

fn python_environment_boundary(
    builder: &mut PlanBuilder,
    model_node: ProvenanceRef,
    name: &str,
    detail: &str,
) {
    builder.boundary_with_coverage(
        Boundary {
            reason: BoundaryReason::ENVIRONMENT_CONFIGURATION,
            class: BoundaryClass::Unresolved,
            scope: BoundaryScope::Invocation,
            affected_resource: Some(ResourceExpr::Concrete {
                identity: ResourceIdentity::EnvironmentVariable {
                    name: name.to_string(),
                },
            }),
            callee: None,
            domains: vec![Domain::new("environment")],
            provenance: vec![model_node],
            limit: None,
            detail: Some(detail.to_string()),
        },
        CoverageLevel::Partial,
    );
}

fn python_path_input(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    controls: &PythonControls,
) {
    // -S suppresses site startup, which would normally request PYTHONPATH.
    // The module finder still uses it for both -c imports and -m selection.
    if !controls.no_site || controls.ignore_environment || controls.isolated {
        return;
    }
    match ctx.environment_value("PYTHONPATH") {
        Some(ResourceExpr::Literal { .. }) => {}
        None if ctx.nest.environment_is_closed()
            || ctx.nest.current_environment_unsets().contains("PYTHONPATH") => {}
        _ => python_environment_boundary(
            builder,
            model_node,
            "PYTHONPATH",
            "Python module search depends on an unobserved PYTHONPATH",
        ),
    }
}

/// CPython's `site` import may run `.pth` files, `sitecustomize`, and
/// `usercustomize` from the installation's site directories. Which directories
/// those are depends on the PYTHON* variables below: each one this launch has
/// not observed is named in the affected resource, so a caller can observe it,
/// and leaves the boundary unresolved. Once every one is observed (a value or
/// unset), what remains is the installation's own startup code, which is
/// environment behavior beyond the invocation.
fn python_site_startup_boundary(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    controls: &PythonControls,
) {
    let detail = if controls.no_user_site {
        "CPython site startup may execute global .pth files and sitecustomize; startup paths are unobserved"
    } else {
        "CPython site startup may execute .pth files, sitecustomize, and usercustomize; startup paths are unobserved"
    };
    let unobserved: Vec<ResourceExpr> = [
        Some("PYTHONHOME"),
        Some("PYTHONPATH"),
        (!controls.no_user_site).then_some("PYTHONNOUSERSITE"),
        (!controls.no_user_site).then_some("PYTHONUSERBASE"),
    ]
    .into_iter()
    .flatten()
    .filter(|_| !controls.ignore_environment)
    .filter(|name| {
        !matches!(
            ctx.environment_value(name),
            Some(ResourceExpr::Literal { .. })
        ) && !ctx.nest.current_environment_unsets().contains(*name)
    })
    .map(|name| ResourceExpr::Concrete {
        identity: ResourceIdentity::EnvironmentVariable {
            name: name.to_string(),
        },
    })
    .collect();
    // The installation's own startup code is environment behavior; startup
    // paths an unobserved variable selects leave the invocation unresolved.
    let (class, scope) = if unobserved.is_empty() {
        (BoundaryClass::Unmodeled, BoundaryScope::Environment)
    } else {
        (BoundaryClass::Unresolved, BoundaryScope::Invocation)
    };
    builder.boundary_with_coverage(
        Boundary {
            reason: BoundaryReason::ENVIRONMENT_CONFIGURATION,
            class,
            scope,
            affected_resource: (!unobserved.is_empty()).then_some(ResourceExpr::Union {
                alternatives: unobserved,
            }),
            callee: None,
            domains: vec![Domain::new("environment")],
            provenance: vec![model_node],
            limit: None,
            detail: Some(detail.to_string()),
        },
        CoverageLevel::Partial,
    );
}

fn python_interactive_startup(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    controls: &PythonControls,
) {
    if controls.isolated || controls.ignore_environment {
        return;
    }
    match ctx.environment_value("PYTHONSTARTUP") {
        Some(ResourceExpr::Literal { value }) if !value.is_empty() => {
            runtime_selected_source(
                builder,
                ctx,
                model_node,
                &value,
                ExecutionInputRole::UnexpectedSelected,
                ExecutionPhase::Startup,
                ExecutionSelector::Environment {
                    variable: "PYTHONSTARTUP".to_string(),
                },
                RuntimeSourceLanguage::Python,
            );
        }
        Some(ResourceExpr::Literal { .. }) | None => {}
        Some(_) => runtime_unobserved_input(
            builder,
            ctx,
            "$PYTHONSTARTUP",
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::Startup,
            ExecutionSelector::Environment {
                variable: "PYTHONSTARTUP".to_string(),
            },
            ExecutionInputReason::Ambiguous,
        ),
    }
}

/// CPython's post-main REPL runs supplied stdin with the standard reader.
/// On a usable terminal, PyREPL can read PYTHONSTARTUP itself, even in -E or
/// -I mode. This differs from the C startup reader for an initial stdin run.
fn python_inspect_after_program(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    controls: &PythonControls,
    reviewed_runtime: bool,
) {
    let detail = "Python -i selects stdin after the program";
    let recovered = if ctx.stdin.is_some() {
        stdin_program(
            builder,
            ctx,
            model_node,
            None,
            detail,
            controls,
            reviewed_runtime,
        )
    } else {
        opaque_source(builder, model_node, detail);
        false
    };
    let nonterminal = recovered
        || ctx
            .stdin
            .is_some_and(|stdin| stdin.piped || stdin.file.is_none());
    let basic = !controls.ignore_environment
        && matches!(ctx.environment_value("PYTHON_BASIC_REPL"),
                    Some(ResourceExpr::Literal { value }) if !value.is_empty());
    if !nonterminal
        && !basic
        && python_minor(ctx.argv).is_none_or(|minor| minor >= 13)
        && ctx.environment_value("PYTHONSTARTUP").is_some_and(
            |value| !matches!(value, ResourceExpr::Literal { value } if value.is_empty()),
        )
    {
        runtime_unobserved_input(
            builder,
            ctx,
            "Python -i PyREPL $PYTHONSTARTUP",
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::Startup,
            ExecutionSelector::Environment {
                variable: "PYTHONSTARTUP".into(),
            },
            ExecutionInputReason::Ambiguous,
        );
    }
}

/// The reviewed CPython convention that importing the standard `base64` module
/// also imports `struct`, so a `struct.py` on the search path runs. Other
/// imports are not handled here; the Python walk resolves them. A `base64`
/// found on the search path shadows the standard module, so `struct` is only
/// searched when no `base64` candidate exists, and an import demand that is not
/// definite, or a search whose native-extension candidates cannot be
/// excluded, stays ambiguous.
fn python_base64_struct_import_inputs(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    source: &str,
    controls: &PythonControls,
    launch_root: Option<&str>,
) {
    // This convention was reviewed with the normal frozen import set. The
    // ordinary import search still uses the same filesystem roots with -X off.
    if controls.frozen_modules_off {
        return;
    }
    let imports = match crate::python::runtime_imports(source, ctx.nest.limits.max_python_nodes) {
        Ok(imports) => imports,
        Err(reason) => {
            runtime_unobserved_input(
                builder,
                ctx,
                "python-runtime-imports",
                ExecutionInputRole::UnexpectedSelected,
                ExecutionPhase::Import,
                ExecutionSelector::Convention {
                    name: "python-runtime-import-demand".to_string(),
                },
                reason,
            );
            return;
        }
    };
    let search_roots = python_import_search(ctx, controls, launch_root).roots;
    for (module, definite) in imports {
        if module.is_empty() || module.starts_with('.') {
            continue;
        }
        let root = module.split('.').next().unwrap_or(&module);
        if root != "base64" {
            continue;
        }
        if !definite {
            runtime_unobserved_input(
                builder,
                ctx,
                "struct",
                ExecutionInputRole::UnexpectedSelected,
                ExecutionPhase::Import,
                ExecutionSelector::Convention {
                    name: "cpython-base64-imports-struct@3.8-3.14".to_string(),
                },
                ExecutionInputReason::Ambiguous,
            );
            continue;
        }
        let Some(candidates) = python_module_candidates(
            builder,
            ctx.nest,
            ctx.argv[0].as_literal(),
            ctx.runtime_cwd,
            &search_roots,
            root,
        ) else {
            runtime_unobserved_input(
                builder,
                ctx,
                "struct",
                ExecutionInputRole::UnexpectedSelected,
                ExecutionPhase::Import,
                ExecutionSelector::Convention {
                    name: "cpython-base64-imports-struct@3.8-3.14".to_string(),
                },
                ExecutionInputReason::Ambiguous,
            );
            continue;
        };
        let base64 = runtime_searched_source(
            builder,
            ctx,
            model_node,
            root,
            candidates,
            ExecutionInputRole::DependencyRequest,
            ExecutionPhase::Import,
            ExecutionSelector::Dependency {
                specifier: root.to_string(),
            },
            RuntimeSourceLanguage::Opaque,
            false,
        );
        if base64 != RuntimeSourceOutcome::Missing {
            continue;
        }
        let Some(candidates) = python_module_candidates(
            builder,
            ctx.nest,
            ctx.argv[0].as_literal(),
            ctx.runtime_cwd,
            &search_roots,
            "struct",
        ) else {
            runtime_unobserved_input(
                builder,
                ctx,
                "struct",
                ExecutionInputRole::UnexpectedSelected,
                ExecutionPhase::Import,
                ExecutionSelector::Convention {
                    name: "cpython-base64-imports-struct@3.8-3.14".to_string(),
                },
                ExecutionInputReason::Ambiguous,
            );
            continue;
        };
        runtime_searched_source(
            builder,
            ctx,
            model_node,
            "struct",
            candidates,
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::Import,
            ExecutionSelector::Convention {
                name: "cpython-base64-imports-struct@3.8-3.14".to_string(),
            },
            RuntimeSourceLanguage::PythonModule,
            false,
        );
    }
}

/// The `sys.path` roots a launched main program is observed to import from:
/// its launch root unless safe-path mode, then literal `PYTHONPATH` entries
/// unless isolated or environment-ignoring mode.
fn python_import_search(
    ctx: &InvocationCtx<'_>,
    controls: &PythonControls,
    launch_root: Option<&str>,
) -> PythonImportSearch {
    let mut roots = Vec::new();
    if !controls.safe_path {
        // A relative entry with no runtime cwd cannot be observed. Keep it
        // in order rather than claiming a later PYTHONPATH file wins.
        roots.push(launch_root.unwrap_or(".").to_string());
    }
    if !controls.isolated
        && !controls.ignore_environment
        && let Some(ResourceExpr::Literal { value }) = ctx.environment_value("PYTHONPATH")
    {
        roots.extend(python_path_entries(&value, ctx.runtime_cwd.or(Some("."))));
    }
    PythonImportSearch::new(roots, ctx.argv[0].as_literal().map(str::to_string), None)
}

/// Nest a Python main program with its import search handed to its walk.
/// Launches with an unreviewed runtime or unknown code selector keep imports
/// as dependency-request boundaries.
fn nest_python_program(
    ctx: &InvocationCtx<'_>,
    controls: &PythonControls,
    reviewed_runtime: bool,
    launch_root: Option<&str>,
    nest: impl FnOnce(),
) {
    if controls.unknown_code_selector.is_none() && reviewed_runtime {
        *ctx.nest.python_import_search.borrow_mut() =
            Some(python_import_search(ctx, controls, launch_root));
    }
    nest();
    ctx.nest.python_import_search.borrow_mut().take();
}

pub(crate) fn python_path_entries(value: &str, cwd: Option<&str>) -> Vec<String> {
    // CPython ignores an empty variable but treats empty list entries as cwd.
    if value.is_empty() {
        return Vec::new();
    }
    value
        .split(':')
        .filter_map(|entry| {
            if entry.is_empty() {
                cwd.map(str::to_string)
            } else {
                Some(entry.to_string())
            }
        })
        .collect()
}

fn python_extension_suffixes(
    nest: &Nest<'_>,
    executable: Option<&str>,
    runtime_cwd: Option<&str>,
    search_roots: &[String],
) -> Option<Vec<String>> {
    if nest.budget.timed_out() {
        return None;
    }
    if search_roots.is_empty() {
        return Some(Vec::new());
    }
    let suffixes = nest
        .resolver?
        .python_extension_suffixes(executable?, runtime_cwd)?;
    // Bound exact build metadata before constructing demanded candidate paths.
    if suffixes.len() > 16
        || suffixes.iter().any(|suffix| {
            !suffix.starts_with('.')
                || suffix.len() < 2
                || suffix.len() > 128
                || !suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
                || matches!(suffix.as_str(), ".py" | ".pyc")
        })
    {
        return None;
    }
    Some(suffixes)
}

/// Ordered FileFinder candidates for a dotted module across launch search roots.
/// None means native-extension candidates could not be excluded, so a source
/// winner would be ambiguous.
pub(crate) fn python_module_candidates(
    builder: &PlanBuilder,
    nest: &Nest<'_>,
    executable: Option<&str>,
    runtime_cwd: Option<&str>,
    search_roots: &[String],
    module: &str,
) -> Option<Vec<String>> {
    python_module_candidate_roles(builder, nest, executable, runtime_cwd, search_roots, module)
        .map(|candidates| candidates.into_iter().map(|(path, _)| path).collect())
}

/// The same candidates as [`python_module_candidates`], each marked with the
/// role FileFinder gave it. True means the package-initializer stem
/// (`{module}/__init__`); false means the module-file stem (`{module}`).
/// The search root's basename is not part of that role.
pub(crate) fn python_module_candidate_roles(
    builder: &PlanBuilder,
    nest: &Nest<'_>,
    executable: Option<&str>,
    runtime_cwd: Option<&str>,
    search_roots: &[String],
    module: &str,
) -> Option<Vec<(String, bool)>> {
    let module = module.replace('.', "/");
    let suffixes = match python_extension_suffixes(nest, executable, runtime_cwd, search_roots) {
        Some(suffixes) => suffixes,
        None => {
            if !builder.is_host_realm()
                || nest.source_resolution_disabled.get()
                || search_roots.len() as u64 > nest.limits.max_resolved_source_files
            {
                return None;
            }
            let mut stems = Vec::new();
            for root in search_roots {
                for stem in [
                    python_search_path(root, &format!("{module}/__init__")),
                    python_search_path(root, &module),
                ] {
                    stems.push(crate::paths::join_source_path(runtime_cwd, &stem)?);
                }
            }
            // The resolver answers from the host's directories, never from
            // the walk's writes, so its answer holds for every launch: a loop
            // that starts the interpreter once per member lists each stem once.
            stems.retain(|stem| !nest.python_imports.native_candidates_absent(stem));
            if !stems.is_empty() && !nest.budget.try_charge_steps(stems.len() as u64 * 256) {
                return None;
            }
            for (namespace, path) in stems {
                let resolver = nest.resolver?;
                if nest.budget.timed_out()
                    || !resolver.python_native_candidates_absent(crate::SourceRequest {
                        path: &path,
                        namespace,
                        purpose: crate::SourcePurpose::InvocationInput,
                        requester_language: None,
                    })
                {
                    return None;
                }
                nest.python_imports
                    .record_native_candidates_absent(namespace, path);
            }
            Vec::new()
        }
    };
    Some(python_candidates_with_suffixes(
        search_roots,
        &module,
        &suffixes,
    ))
}

/// A path beneath one `sys.path` root; the empty root is the namespace root.
pub(crate) fn python_search_path(root: &str, relative: &str) -> String {
    if root.is_empty() {
        relative.to_string()
    } else {
        format!("{}/{relative}", root.trim_end_matches('/'))
    }
}

pub(crate) fn python_candidates_with_suffixes(
    search_roots: &[String],
    module: &str,
    suffixes: &[String],
) -> Vec<(String, bool)> {
    let mut candidates = Vec::new();
    for root in search_roots {
        // FileFinder checks regular packages before files, and extension loaders
        // before source and sourceless bytecode within each group. The role is
        // which stem this is, not whether the absolute path looks like a
        // package: a search root named `__init__` makes the module-file
        // candidate `{root}/__init__.py` end in `/__init__/__init__.py`.
        for (stem, package) in [
            (
                python_search_path(root, &format!("{module}/__init__")),
                true,
            ),
            (python_search_path(root, module), false),
        ] {
            for suffix in suffixes.iter().map(String::as_str).chain([".py", ".pyc"]) {
                let candidate = format!("{stem}{suffix}");
                if candidates.iter().all(|(path, _)| path != &candidate) {
                    candidates.push((candidate, package));
                }
            }
        }
    }
    candidates
}

fn stdin_program(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    argument: Option<u32>,
    unavailable_detail: &str,
    controls: &PythonControls,
    reviewed_runtime: bool,
) -> bool {
    let mut attributes = controls.program_attributes();
    if ctx.stdin.is_some_and(|stdin| stdin.spelled) {
        attributes.insert(
            "source_from_subject".to_string(),
            effinterp_proto::AttrValue::Bool(true),
        );
    }
    code_execution(
        effinterp_proto::RequestAssurance::Conservative,
        builder,
        ctx,
        model_node,
        argument,
        "stdin",
        attributes,
    );
    if let Some(code) = ctx.stdin_source(builder) {
        if controls.unknown_code_selector.is_none() && reviewed_runtime {
            python_base64_struct_import_inputs(
                builder,
                ctx,
                model_node,
                &code,
                controls,
                ctx.runtime_cwd,
            );
        }
        let mut provenance = vec![model_node];
        provenance.extend(ctx.stdin.unwrap().provenance.iter().copied());
        nest_python_program(ctx, controls, reviewed_runtime, ctx.runtime_cwd, || {
            ctx.nest_subject(
                builder,
                Subject::Source {
                    dialect: None,
                    language: "python".into(),
                    source: code.to_string(),
                    cwd: ctx.cwd.map(str::to_string),
                    context: Default::default(),
                },
                &provenance,
            )
        });
        true
    } else {
        opaque_source(
            builder,
            model_node,
            if ctx.stdin.is_some() && !controls.inspect {
                "stdin program is not statically recoverable"
            } else {
                unavailable_detail
            },
        );
        false
    }
}

fn delegate_module(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    module_index: usize,
    module: Option<&Word>,
    controls: &PythonControls,
    reviewed_runtime: bool,
) {
    let Some(module) = module else {
        return;
    };
    code_execution(
        effinterp_proto::RequestAssurance::Conservative,
        builder,
        ctx,
        model_node,
        Some(module_index as u32),
        "file",
        controls.program_attributes(),
    );
    let command = module.as_literal().and_then(module_command);
    let mut shadow_refusal = None;
    let local = if let Some(module) = module.as_literal()
        && controls.unknown_code_selector.is_none()
        && reviewed_runtime
        && ctx.nest.resolver.is_some()
    {
        python_path_input(builder, ctx, model_node, controls);
        let search = python_import_search(ctx, controls, ctx.runtime_cwd);
        // A local package or module shadows even a reviewed installed entrypoint.
        let mut local = command.is_none();
        if !local {
            let first = module.split('.').next().unwrap();
            for root in &search.roots {
                let candidates =
                    python_candidates_with_suffixes(std::slice::from_ref(root), first, &[])
                        .into_iter()
                        .filter_map(|(path, _)| {
                            crate::paths::join_source_path(ctx.runtime_cwd, &path)
                        })
                        .collect::<Vec<_>>();
                match ctx.nest.observe_source_search(
                    builder,
                    &candidates,
                    SourcePurpose::InvocationInput,
                ) {
                    SourceSearchObservation::Found { .. } => {
                        local = true;
                        break;
                    }
                    SourceSearchObservation::Refused(refusal) => {
                        if source_search_limit(refusal) {
                            shadow_refusal = Some((module, refusal));
                            break;
                        }
                        shadow_refusal.get_or_insert((module, refusal));
                    }
                    SourceSearchObservation::ResolverUnavailable => break,
                    SourceSearchObservation::Missing => {}
                }
            }
        }
        local.then_some((module, search))
    } else {
        None
    };

    let mut gaps = Vec::new();
    if let Some((module, search)) = local {
        if !nest_local_module(
            builder,
            ctx,
            model_node,
            module_index,
            module,
            &search,
            controls,
            &mut gaps,
        ) {
            opaque_source(builder, model_node, "python module source unavailable");
        }
    } else if command == Some("zipfile") {
        let tail = &ctx.argv[module_index + 1..];
        if let [mode, archive, target] = tail
            && matches!(mode.as_literal(), Some("-e" | "--extract"))
        {
            super::archive::emit_whole_archive_extraction(
                builder,
                ctx,
                model_node,
                (module_index as u32 + 2, archive),
                (module_index as u32 + 3, target),
                true,
                Default::default(),
            );
        } else {
            opaque_source(builder, model_node, "unmodeled zipfile module arguments");
        }
    } else if let Some(command) = command {
        let module_arg = arg_node(builder, ctx, module_index as u32);
        let tail_start = module_index + 1;
        let mut argv = Vec::with_capacity(1 + ctx.argv.len().saturating_sub(tail_start));
        argv.push(Word::literal(command));
        argv.extend_from_slice(&ctx.argv[tail_start..]);

        let mut argv_provenance = Vec::with_capacity(argv.len());
        argv_provenance.push(vec![model_node, module_arg]);
        argv_provenance.extend(
            (tail_start..ctx.argv.len()).map(|index| vec![arg_node(builder, ctx, index as u32)]),
        );
        let startup_environment = &ctx.nest.python_ignores_startup_environment;
        let previous = startup_environment.replace(controls.ignore_environment);
        ctx.delegate_command_model(
            builder,
            &argv,
            Some(&argv_provenance),
            &[model_node, module_arg],
        );
        startup_environment.set(previous);
    } else {
        let name = module.as_literal().unwrap_or("-m");
        let reason = if module.as_literal().is_some() {
            ExecutionInputReason::ResolverUnavailable
        } else {
            ExecutionInputReason::Ambiguous
        };
        gaps.push((name.into(), python_module_gap(builder, ctx, name, reason)));
    }
    // A possible shadow or search gap must not stale the observations of a
    // readable candidate or of the installed model.
    if let Some((module, refusal)) = shadow_refusal {
        let gap = python_module_gap(
            builder,
            ctx,
            module,
            crate::nest::source_refusal_reason(refusal),
        );
        if !gaps.iter().any(|(_, input)| input.content == gap.content) {
            gaps.push((module.to_string(), gap));
        }
    }
    for (path, input) in gaps {
        ctx.nest.record_input_boundary(builder, &path, input);
    }
}

fn source_search_limit(refusal: SourceRefusal) -> bool {
    matches!(
        refusal,
        SourceRefusal::Limit { limit } if limit != "max_source_bytes"
    )
}

fn python_module_gap(
    builder: &PlanBuilder,
    ctx: &InvocationCtx<'_>,
    module: &str,
    reason: ExecutionInputReason,
) -> ExecutionInput {
    let mut input = ctx.nest.source_input(
        builder,
        module,
        SourcePurpose::InvocationInput,
        ExecutionContent::Unobserved { reason },
        ctx.argv[0]
            .as_literal()
            .and_then(|path| path.rsplit('/').next())
            .unwrap_or("python"),
    );
    input.selected = None;
    input.assurance = ExecutionAssurance::Widened;
    input.selector = ExecutionSelector::RuntimeOption {
        option: "-m".into(),
    };
    input
}

/// Resolve `-m` in search order. Each parent package is imported before its
/// child, and a regular or namespace package runs its `__main__`.
#[allow(clippy::too_many_arguments)]
fn nest_local_module(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    module_index: usize,
    module: &str,
    search: &PythonImportSearch,
    controls: &PythonControls,
    gaps: &mut Vec<(String, ExecutionInput)>,
) -> bool {
    let Some(cwd) = ctx.runtime_cwd else {
        return false;
    };
    let mut components = module.split('.').collect::<Vec<_>>();
    if components
        .iter()
        .any(|part| part.is_empty() || part.contains(['/', '\\']))
    {
        return false;
    }
    if search.roots.is_empty() {
        return false;
    }
    let mut directories = PackageDirs {
        roots: search.roots.clone(),
        unordered: false,
    };
    let mut index = 0;
    let mut analyzed_main = false;
    while index < components.len() {
        let component = components[index];
        let specifier = components[..=index].join(".");
        let final_component = index + 1 == components.len();
        let main_component = component == "__main__";
        let mut input = ctx.nest.source_input(
            builder,
            module,
            SourcePurpose::InvocationInput,
            ExecutionContent::Unobserved {
                reason: ExecutionInputReason::ResolverUnavailable,
            },
            "python",
        );
        input.selector = ExecutionSelector::RuntimeOption {
            option: "-m".into(),
        };
        if !final_component {
            input.role = ExecutionInputRole::DependencyRequest;
            input.phase = ExecutionPhase::Import;
            input.selector = ExecutionSelector::Dependency {
                specifier: module.into(),
            };
        }

        // Read the possible winners before analyzing any of them. An effect
        // of one candidate cannot change the file another candidate will run.
        let mut resolved = Vec::new();
        let mut probed_roots = BTreeSet::new();
        let mut namespaces = PackageDirs::default();
        let gaps_at_entry = gaps.len();
        let mut exhausted = false;
        for root in &directories.roots {
            let Some((_, root)) = crate::paths::join_source_path(ctx.runtime_cwd, root) else {
                gaps.push((
                    module.to_string(),
                    python_module_gap(
                        builder,
                        ctx,
                        module,
                        ExecutionInputReason::ResolverUnavailable,
                    ),
                ));
                continue;
            };
            if !probed_roots.insert(root.clone()) {
                continue;
            }
            if ctx.nest.budget.timed_out() {
                gaps.push((
                    module.to_string(),
                    python_module_gap(
                        builder,
                        ctx,
                        module,
                        ExecutionInputReason::BudgetRefused {
                            limit: "invocation_deadline".into(),
                        },
                    ),
                ));
                exhausted = true;
                break;
            }
            let Some(candidates) = python_module_candidate_roles(
                builder,
                ctx.nest,
                search.executable.as_deref(),
                ctx.runtime_cwd,
                std::slice::from_ref(&root),
                component,
            ) else {
                if gaps.len() == gaps_at_entry {
                    gaps.push((
                        module.to_string(),
                        python_module_gap(builder, ctx, module, ExecutionInputReason::Ambiguous),
                    ));
                }
                // A native extension may win here, but a source file this
                // call writes may be the one that runs.
                let sources =
                    python_candidates_with_suffixes(std::slice::from_ref(&root), component, &[])
                        .into_iter()
                        .filter_map(|(path, _)| {
                            crate::paths::join_source_path(ctx.runtime_cwd, &path)
                        })
                        .collect::<Vec<_>>();
                if ctx
                    .nest
                    .record_possible_written_modules(builder, &sources, &input)
                {
                    break;
                }
                namespaces.roots.push(python_search_path(&root, component));
                continue;
            };
            let (candidates, roles): (Vec<_>, Vec<_>) = candidates
                .into_iter()
                .filter_map(|(path, package)| {
                    crate::paths::join_source_path(ctx.runtime_cwd, &path)
                        .map(|request| (request, package))
                })
                .unzip();
            let mut package = false;
            let searched = candidates.clone();
            let (candidate, _) = ctx.nest.resolve_execution_search_with(
                builder,
                candidates,
                SourcePurpose::InvocationInput,
                input.clone(),
                false,
                |winner, input| {
                    package = roles[winner];
                    if final_component && package {
                        input.role = ExecutionInputRole::DependencyRequest;
                        input.phase = ExecutionPhase::Import;
                        input.selector = ExecutionSelector::Dependency {
                            specifier: module.into(),
                        };
                    }
                },
                |_, path, input| gaps.push((path.to_string(), input)),
            );
            if matches!(
                candidate,
                SourceResolution::Unavailable | SourceResolution::Refused(_)
            ) {
                // The search stopped short of a winner; a candidate this call
                // writes may still be the module that runs, and one written on
                // every path leaves no later root a chance.
                if ctx
                    .nest
                    .record_possible_written_modules(builder, &searched, &input)
                {
                    break;
                }
            }
            match candidate {
                SourceResolution::Unavailable => {
                    namespaces.roots.push(python_search_path(&root, component));
                }
                SourceResolution::Refused(refusal) => {
                    if source_search_limit(refusal) {
                        exhausted = true;
                        break;
                    }
                    namespaces.roots.push(python_search_path(&root, component));
                }
                _ => {
                    resolved.push((candidate, package));
                    if !directories.unordered {
                        break;
                    }
                }
            }
        }

        let unobserved = gaps.len() != gaps_at_entry;
        let mut children = PackageDirs {
            roots: Vec::new(),
            unordered: directories.unordered || unobserved,
        };
        if resolved.is_empty() {
            if exhausted {
                return true;
            }
            if final_component && main_component {
                if !unobserved {
                    gaps.push((
                        module.to_string(),
                        python_module_gap(builder, ctx, module, ExecutionInputReason::Missing),
                    ));
                }
                return analyzed_main;
            }
            // With no regular winner, directories of this name can be
            // namespace portions. A package entry point is its __main__.
            children.include_portions(&directories, component);
        } else {
            if directories.unordered && !main_component {
                // An unknown path can exclude the roots with regular winners,
                // leaving only the namespace portions to supply children.
                children.merge(namespaces);
            }
            let arms = resolved.len() as u32 + 1;
            let mut found_package = false;
            for (arm, (candidate, package)) in resolved.into_iter().enumerate() {
                let (origin, source) = match candidate {
                    SourceResolution::Source { origin, source } => (origin, source),
                    SourceResolution::AlreadySelected | SourceResolution::UnsupportedEncoding => {
                        analyzed_main |= final_component;
                        continue;
                    }
                    // The search above keeps only winners; a stopped search
                    // that got here stays unmodeled rather than crashing.
                    SourceResolution::Unavailable | SourceResolution::Refused(_) => {
                        crate::exec::unmodeled(
                            builder,
                            model_node,
                            &format!("no Python module source selected for {module:?}"),
                        );
                        analyzed_main |= final_component;
                        continue;
                    }
                };
                if !origin.ends_with(".py") {
                    ctx.nest.record_unsupported_source(builder, &origin);
                    analyzed_main |= final_component;
                    continue;
                }
                if package && main_component {
                    continue;
                }

                let main = !package && final_component;
                let source_cwd = crate::paths::parent_dir(&origin);
                let mut search = search.clone();
                search.package = (package || index > 0).then(|| source_cwd.clone());
                if package {
                    found_package = true;
                    let mut package_children = package_dirs(
                        builder,
                        ctx.nest,
                        &directories,
                        search.executable.as_deref(),
                        &specifier,
                        Some(&source_cwd),
                        &source,
                    );
                    if package_children.unordered {
                        package_children.include_portions(&directories, component);
                        if !directories.unordered && !unobserved {
                            gaps.push((
                                module.to_string(),
                                python_module_gap(
                                    builder,
                                    ctx,
                                    module,
                                    ExecutionInputReason::Ambiguous,
                                ),
                            ));
                        }
                    }
                    children.merge(package_children);
                    search.package_name = Some(specifier.clone());
                } else if index > 0 {
                    search.package_name = Some(components[..index].join("."));
                }

                let uncertain = directories.unordered || unobserved;
                if uncertain {
                    builder.push_condition(builder.source_condition_path(
                        effinterp_proto::Condition::from_source(
                            &specifier,
                            effinterp_proto::ByteSpan {
                                start: 0,
                                end: specifier.len() as u32,
                            },
                            effinterp_proto::ConditionKind::UnresolvedExecution,
                            arm as u32,
                            arms,
                            false,
                            false,
                        ),
                    ));
                }
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    module_index as u32,
                    &Word::literal(&origin),
                    "filesystem.read",
                    BTreeMap::new(),
                );
                python_base64_struct_import_inputs(
                    builder,
                    ctx,
                    model_node,
                    &source,
                    controls,
                    Some(cwd),
                );
                *ctx.nest.python_import_search.borrow_mut() = Some(search);
                let arg = arg_node(builder, ctx, module_index as u32);
                let mut argv = vec![
                    crate::nest::word_resource(&ctx.argv[0]),
                    crate::value::fs_path_resource(&origin),
                ];
                argv.extend(
                    ctx.argv[module_index + 1..]
                        .iter()
                        .map(crate::nest::word_resource),
                );
                ctx.nest.nest(
                    builder,
                    crate::nest::Transition::file(Subject::Source {
                        dialect: None,
                        language: "python".into(),
                        source,
                        cwd: ctx.cwd.map(str::to_string),
                        context: Default::default(),
                    })
                    .kind(if main {
                        effinterp_proto::ExecutionEdgeKind::Launch
                    } else {
                        effinterp_proto::ExecutionEdgeKind::Import
                    })
                    .argv(argv)
                    .origin(origin)
                    .source_cwd(Some(&source_cwd))
                    .runtime_cwd(ctx.runtime_cwd)
                    .cwd(ctx.cwd_resource(), ctx.cwd_node),
                    &[model_node, arg],
                    ctx.depth,
                );
                ctx.nest.python_import_search.borrow_mut().take();
                if uncertain {
                    builder.pop_condition();
                }
                analyzed_main |= main;
            }
            if exhausted || !found_package && children.roots.is_empty() {
                return exhausted || analyzed_main;
            }
        }
        directories = children;
        index += 1;
        if final_component {
            components.push("__main__");
        }
    }
    analyzed_main
}

fn module_command(module: &str) -> Option<&'static str> {
    match module {
        // `django/__main__.py` runs `management.execute_from_command_line()`.
        "django" => Some("django-admin"),
        "keyring" => Some("keyring"),
        "pip" => Some("pip"),
        "twine" => Some("twine"),
        "uv" => Some("uv"),
        "poetry" => Some("poetry"),
        "flit" => Some("flit"),
        "hatch" => Some("hatch"),
        "pytest" => Some("pytest"),
        "venv" => Some("venv"),
        "build" => Some("build"),
        "playwright" => Some("playwright"),
        "http.server" => Some("http.server"),
        "zipfile" => Some("zipfile"),
        _ => None,
    }
}

fn is_py_launcher(ctx: &InvocationCtx<'_>) -> bool {
    ctx.argv[0]
        .as_literal()
        .and_then(|command| command.rsplit('/').next())
        == Some("py")
}

/// `py -3` and `py -3.12`: the launcher's own version selector, which it
/// consumes before handing every remaining argument to the interpreter it
/// picks. CPython itself has no such option.
fn launcher_version_selector(argument: &str) -> bool {
    launcher_version(argument).is_some()
}

fn launcher_version(argument: &str) -> Option<(u8, Option<u8>)> {
    let version = argument.strip_prefix('-')?;
    let mut components = version.split('.');
    let major = components.next()?.parse().ok()?;
    let minor = components.next().map(str::parse).transpose().ok()?;
    components.next().is_none().then_some((major, minor))
}

// Narrow proof for the file selector whose request assurance is audited, as
// for `bash FILE` and `node FILE`: the operand after the interpreter is the
// program file CPython reads.
fn accepted_python_file(argv: &[Word]) -> Option<usize> {
    let python = argv
        .first()
        .and_then(Word::as_literal)
        .map(|name| name.rsplit('/').next().unwrap());
    if !matches!(python, Some("python" | "python3"))
        || argv.iter().any(|word| word.as_literal().is_none())
    {
        return None;
    }
    let script = argv.get(1).and_then(Word::as_literal)?;
    (!script.is_empty() && !script.starts_with('-')).then_some(1)
}

fn nest_script(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: usize,
    script: Option<&Word>,
    controls: &PythonControls,
    reviewed_runtime: bool,
) {
    let Some(script) = script else {
        return;
    };
    code_execution(
        if accepted_python_file(ctx.argv) == Some(index) {
            effinterp_proto::RequestAssurance::Exact
        } else {
            effinterp_proto::RequestAssurance::Conservative
        },
        builder,
        ctx,
        model_node,
        Some(index as u32),
        "file",
        controls.program_attributes(),
    );
    executed_file_read(
        builder,
        ctx,
        model_node,
        index as u32,
        script,
        BTreeMap::new(),
    );
    ctx.for_launched_script_source(
        builder,
        ctx.script_operand_path(script).as_deref(),
        |builder, resolved| match resolved {
            SourceResolution::Source {
                origin: path,
                mut source,
            } => {
                if controls.skip_first_line {
                    // CPython keeps the newline to preserve source line numbers.
                    let start = source.find('\n').unwrap_or(source.len());
                    source.drain(..start);
                }
                if controls.unknown_code_selector.is_none() && reviewed_runtime {
                    python_base64_struct_import_inputs(
                        builder,
                        ctx,
                        model_node,
                        &source,
                        controls,
                        Some(&crate::paths::parent_dir(&path)),
                    );
                }
                let arg = arg_node(builder, ctx, index as u32);
                let launch_root = crate::paths::parent_dir(&path);
                nest_python_program(ctx, controls, reviewed_runtime, Some(&launch_root), || {
                    ctx.nest_script_subject(
                        builder,
                        Subject::Source {
                            dialect: None,
                            language: "python".into(),
                            source,
                            cwd: ctx.cwd.map(str::to_string),
                            context: Default::default(),
                        },
                        &[model_node, arg],
                        path,
                        index,
                    )
                });
            }
            SourceResolution::Refused(refusal) => {
                if let Some(detail) =
                    source_refusal_detail(builder, refusal, "python script source unavailable")
                {
                    opaque_source(builder, model_node, &detail);
                    unobserved_entry_script(builder, ctx, model_node, index, script);
                }
            }
            SourceResolution::UnsupportedEncoding => opaque_source(
                builder,
                model_node,
                "python script source is not valid UTF-8",
            ),
            SourceResolution::AlreadySelected => (),
            SourceResolution::Unavailable => {
                opaque_source(builder, model_node, "python script source unavailable");
                unobserved_entry_script(builder, ctx, model_node, index, script);
            }
        },
    );
}

/// A `manage.py` Nah cannot read is taken for Django's generated script,
/// which hands its arguments to `django-admin`'s dispatcher. A readable one
/// is analyzed instead, and its `execute_from_command_line` call dispatches.
fn unobserved_entry_script(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: usize,
    script: &Word,
) {
    if let Some(command) = script
        .as_literal()
        .and_then(|path| crate::models::framework::dispatcher("python", path))
    {
        crate::models::framework::dispatch_entry_script(
            builder,
            ctx,
            model_node,
            index,
            index + 1,
            command,
        );
    }
}
