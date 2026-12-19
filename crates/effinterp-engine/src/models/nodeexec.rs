//! Node.js launcher models: `node -e "code"` runs inline JavaScript analyzed
//! as a nested Js subject; a script-path operand nests source supplied by a
//! repository resolver and otherwise remains an explicit boundary.

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    ExecutionInputReason, ExecutionInputRole, ExecutionPhase, ExecutionSelector, ProvenanceRef,
    ResourceExpr, SourceDialect, Subject,
};

use crate::SourcePurpose;
use crate::builder::PlanBuilder;
use crate::models::common::{
    RuntimeSourceLanguage, arg_effect, arg_node, code_execution, code_execution_resource,
    dynamic_source, executed_file_read, runtime_searched_source, runtime_selected_source,
    runtime_unobserved_input, syntax_check_operand, unrecognized_arguments_boundary,
};
use crate::models::registry::launcher::{LauncherArgument, LauncherBoundary, LauncherInvocation};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding, source_refusal_detail};
use crate::nest::{SourceResolution, Transition};
use crate::word::Word;

mod launcher;
mod options;

/// The legacy tsx launcher shares the old NODE_OPTIONS preload scan.
const TSX_VALUE_FLAGS: &[&str] = &[
    "--allow-fs-read",
    "--allow-fs-write",
    "--require",
    "-r",
    "--import",
    "--loader",
    "--experimental-loader",
    "--experimental-default-type",
    "--conditions",
    "--cpu-prof-dir",
    "--cpu-prof-interval",
    "--cpu-prof-name",
    "--debug-port",
    "--diagnostic-dir",
    "--disable-proto",
    "--disable-warning",
    "--dns-result-order",
    "--env-file",
    "--env-file-if-exists",
    "--experimental-test-isolation",
    "--experimental-test-tag-filter",
    "--heap-prof-dir",
    "--heap-prof-interval",
    "--heap-prof-name",
    "--heapsnapshot-near-heap-limit",
    "--heapsnapshot-signal",
    "--input-type",
    "--icu-data-dir",
    "--inspect-port",
    "--inspect-publish-uid",
    "--localstorage-file",
    "--max-http-header-size",
    "--max-old-space-size-percentage",
    "--network-family-autoselection-attempt-timeout",
    "--openssl-config",
    "--redirect-warnings",
    "--report-dir",
    "--report-directory",
    "--report-filename",
    "--report-signal",
    "--secure-heap",
    "--secure-heap-min",
    "--snapshot-blob",
    "--test-concurrency",
    "--test-coverage-branches",
    "--test-coverage-exclude",
    "--test-coverage-functions",
    "--test-coverage-include",
    "--test-coverage-lines",
    "--test-global-setup",
    "--test-isolation",
    "--test-name-pattern",
    "--test-random-seed",
    "--test-reporter",
    "--test-reporter-destination",
    "--test-rerun-failures",
    "--test-shard",
    "--test-skip-pattern",
    "--test-timeout",
    "--tls-cipher-list",
    "--tls-keylog",
    "--title",
    "--trace-event-categories",
    "--trace-event-file-pattern",
    "--trace-require-module",
    "--unhandled-rejections",
    "--use-largepages",
    "--v8-pool-size",
    "--watch-kill-signal",
    "--watch-path",
    "-C",
];

// Narrow proof for the file selector whose request assurance is audited.
fn accepted_node_file(argv: &[Word]) -> Option<usize> {
    let node = argv
        .first()
        .and_then(Word::as_literal)
        .map(|name| name.rsplit('/').next().unwrap());
    if node != Some("node") || argv.iter().any(|word| word.as_literal().is_none()) {
        return None;
    }
    let (index, script) = match argv.get(1).and_then(Word::as_literal)? {
        "--" => (2, argv.get(2).and_then(Word::as_literal)?),
        script if !script.starts_with('-') => (1, script),
        _ => return None,
    };
    (!script.is_empty() && script != "-").then_some(index)
}

pub(crate) fn apply(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    invocation: &LauncherInvocation,
) {
    if ctx.model_stack.last() != Some(&"node/tsx@v0") {
        launcher::apply(builder, ctx, model_node);
        return;
    }
    node_preload_inputs(builder, ctx, model_node, invocation);
    let inline_options = || {
        invocation.options.iter().filter(|option| {
            option.class == effinterp_model_schema::LauncherOptionClassDeclaration::InlineSource
        })
    };
    let prints =
        inline_options().any(|option| matches!(option.name.as_str(), "-p" | "--print" | "-pe"));
    let source_option = inline_options()
        .rev()
        .find_map(|option| option.value.as_ref().map(|source| (option, source)));
    if inline_options().any(|option| {
        matches!(option.name.as_str(), "-e" | "--eval" | "-pe") && option.value.is_none()
    }) {
        builder.argument_rejection(model_node, "Node eval option requires source");
        if source_option.is_none() {
            return;
        }
    }
    let source_index = source_option
        .map(|(option, _)| option.index)
        .or_else(|| invocation.script.as_ref().map(|script| script.index))
        .unwrap_or(u32::MAX);
    let preceding = invocation
        .options
        .iter()
        .filter(|option| option.index < source_index)
        .collect::<Vec<_>>();
    let mut stdin_is_code = true;
    let mut script_recovery_uncertain = false;
    for option in preceding {
        if matches!(
            option.name.as_str(),
            "-h" | "--help" | "-v" | "--version" | "--v8-options" | "--completion-bash"
        ) || matches!(
            option.name.as_str(),
            "--prof-process" | "--experimental-sea-config" | "--build-snapshot-config"
        ) {
            return;
        }
        if option.name == "--run" {
            run_package_script(builder, ctx, model_node, option);
            return;
        }
        if matches!(option.name.as_str(), "--build-snapshot" | "--test") {
            stdin_is_code = false;
        }
        // Without a named file, the test runner searches the project for
        // test files and runs each one. Standard input is not among them, so
        // this is a boundary and not a code sink.
        if option.name == "--test" && invocation.script.is_none() {
            dynamic_source(
                builder,
                model_node,
                "node --test runs the test files it discovers",
            );
        }
        if matches!(
            option.class,
            effinterp_model_schema::LauncherOptionClassDeclaration::Value
                | effinterp_model_schema::LauncherOptionClassDeclaration::Preload
        ) && option.value.is_none()
        {
            builder.argument_rejection(model_node, "Node option requires an argument");
            return;
        }
        if option.class == effinterp_model_schema::LauncherOptionClassDeclaration::Unreviewed {
            let argument = invocation
                .boundaries
                .iter()
                .find_map(|boundary| match boundary {
                    LauncherBoundary::UnreviewedOption(argument)
                        if argument.index == option.index =>
                    {
                        Some(argument)
                    }
                    LauncherBoundary::UnreviewedOption(_)
                    | LauncherBoundary::UnexpectedOperand(_) => None,
                });
            if let Some(argument) = argument
                && !inert_node_option(argument.word.as_literal().unwrap_or_default())
            {
                unrecognized_arguments_boundary(
                    builder,
                    model_node,
                    &["filesystem", "process"],
                    &[(argument.index, argument.word.render_raw())],
                );
                if let Some(spelling) = argument.word.as_literal() {
                    builder.argument_rejection(model_node, "Node may reject an unreviewed option");
                    // Without a source selector, an unknown option can take
                    // the following bare operand as its own value.
                    script_recovery_uncertain |= !spelling.contains('=');
                } else {
                    script_recovery_uncertain = true;
                }
            }
        }
    }

    if let Some((option, source)) = source_option {
        if source.word.as_literal() == Some("")
            && matches!(option.name.as_str(), "--eval" | "--print")
        {
            return;
        }
        inline_program(
            builder,
            ctx,
            model_node,
            source,
            invocation.program_arguments.iter().map(|arg| &arg.word),
            prints,
        );
        return;
    }

    let stdin_arguments = Some((
        invocation.script.as_ref().map(|arg| arg.index as usize),
        invocation
            .program_arguments
            .first()
            .map_or(ctx.argv.len(), |arg| arg.index as usize),
    ));
    if prints && invocation.script.is_none() {
        if stdin_is_code {
            stdin_program(
                builder,
                ctx,
                model_node,
                stdin_arguments,
                "node interactive interpreter",
            );
        }
        return;
    }

    if let Some(check) = invocation.options.iter().find(|option| {
        option.index < source_index && matches!(option.name.as_str(), "-c" | "--check")
    }) {
        if !script_recovery_uncertain {
            syntax_check_operand(builder, ctx, model_node, check.index as usize + 1);
        }
        return;
    }
    if let Some(script) = invocation.script.as_ref() {
        if script.word.as_literal() == Some("-") && stdin_is_code {
            stdin_program(
                builder,
                ctx,
                model_node,
                stdin_arguments,
                "node program is read from stdin",
            );
        } else if !script_recovery_uncertain {
            node_script(
                builder,
                ctx,
                model_node,
                script.index as usize,
                &script.word,
            );
        }
        return;
    }
    // An unreviewed option can obscure a file operand without selecting one.
    // In the reading where no file is named, stdin remains the code source.
    if stdin_is_code {
        stdin_program(
            builder,
            ctx,
            model_node,
            stdin_arguments,
            "node interactive interpreter",
        );
    }
}

fn inline_program<'a>(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'a>,
    model_node: ProvenanceRef,
    source: &LauncherArgument,
    arguments: impl Iterator<Item = &'a Word>,
    prints: bool,
) {
    code_execution(
        effinterp_proto::RequestAssurance::Conservative,
        builder,
        ctx,
        model_node,
        Some(source.index),
        "argument",
        Default::default(),
    );
    if let Some(code) = source.word.as_literal() {
        let arg = arg_node(builder, ctx, source.index);
        // tsx evaluates TypeScript; node evaluates JavaScript.
        let tsx = ctx
            .argv
            .first()
            .and_then(Word::as_literal)
            .is_some_and(|command| command.rsplit('/').next() == Some("tsx"));
        // Inline code sees its operands from `process.argv[1]` on.
        let argv = std::iter::once(&ctx.argv[0])
            .chain(arguments)
            .map(crate::nest::word_resource)
            .collect();
        ctx.nest.nest(
            builder,
            Transition::file(Subject::Source {
                language: "js".into(),
                source: code.to_string(),
                dialect: Some(if tsx {
                    SourceDialect::Ts
                } else {
                    SourceDialect::Js
                }),
                cwd: ctx.cwd.map(str::to_string),
                context: Default::default(),
            })
            .argv(argv)
            .source_cwd(ctx.runtime_cwd)
            .runtime_cwd(ctx.runtime_cwd)
            .cwd(builder.current_execution_cwd(), ctx.cwd_node)
            .prints_completion(prints),
            &[model_node, arg],
            ctx.depth,
        );
    } else {
        node_source_unavailable(builder, model_node, "node -e with non-literal source");
    }
}

fn inert_node_option(option: &str) -> bool {
    option.starts_with("-C=")
        || option.starts_with("-r=")
        || option.starts_with("--experimental-")
        || option.starts_with("--no-experimental-")
        || option.starts_with("--harmony-")
}

fn node_script(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: usize,
    script: &Word,
) {
    node_script_with_argv(
        builder,
        ctx,
        model_node,
        index,
        script,
        ctx.argv.iter().enumerate().skip(index),
    );
}

fn node_script_with_argv<'a>(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: usize,
    script: &Word,
    program_argv: impl Iterator<Item = (usize, &'a Word)>,
) {
    code_execution(
        if accepted_node_file(ctx.argv) == Some(index) {
            effinterp_proto::RequestAssurance::Exact
        } else {
            effinterp_proto::RequestAssurance::Conservative
        },
        builder,
        ctx,
        model_node,
        Some(index as u32),
        "file",
        Default::default(),
    );
    executed_file_read(
        builder,
        ctx,
        model_node,
        index as u32,
        script,
        Default::default(),
    );
    let Some(path) = ctx.script_operand_path(script) else {
        node_source_unavailable(builder, model_node, "node script target is dynamic");
        return;
    };
    let program_argv = program_argv.collect::<Vec<_>>();
    ctx.for_launched_script_source(builder, Some(&path), |builder, resolved| match resolved {
        SourceResolution::Source {
            origin: path,
            source,
        } => {
            let script_arg = arg_node(builder, ctx, index as u32);
            let executable_arg = arg_node(builder, ctx, 0);
            let mut provenance = vec![model_node, script_arg];
            if executable_arg != script_arg {
                provenance.push(executable_arg);
            }
            let argv = std::iter::once(crate::nest::word_resource(&ctx.argv[0]))
                .chain(program_argv.iter().copied().map(|(index, word)| {
                    let arg = arg_node(builder, ctx, index as u32);
                    if !provenance.contains(&arg) {
                        provenance.push(arg);
                    }
                    crate::nest::word_resource(word)
                }))
                .collect();
            let source_cwd = crate::models::source_parent(&path).to_string();
            ctx.nest.nest(
                builder,
                Transition::file(Subject::Source {
                    language: "js".into(),
                    source,
                    dialect: Some(js_dialect(&path)),
                    cwd: ctx.cwd.map(str::to_string),
                    context: Default::default(),
                })
                .argv(argv)
                .origin(path)
                .source_cwd(Some(&source_cwd))
                .runtime_cwd(ctx.runtime_cwd)
                .cwd(builder.current_execution_cwd(), ctx.cwd_node),
                &provenance,
                ctx.depth,
            );
        }
        SourceResolution::Refused(refusal) => {
            if let Some(detail) =
                source_refusal_detail(builder, refusal, "node script source is unavailable")
            {
                node_source_unavailable(builder, model_node, &detail);
            }
        }
        SourceResolution::UnsupportedEncoding => {
            node_source_unavailable(builder, model_node, "node script source is not valid UTF-8")
        }
        SourceResolution::AlreadySelected => (),
        SourceResolution::Unavailable => {
            node_source_unavailable(builder, model_node, "node script source is unavailable")
        }
    });
}

/// The argv index of the code `bun -e CODE` (also `--eval`, `-p`, `--print`)
/// runs. Only the leading form is recognized; other runtime options before
/// it stay with the package-manager model.
pub(crate) fn bun_eval_source(ctx: &InvocationCtx<'_>) -> Option<usize> {
    matches!(
        ctx.argv.get(1)?.as_literal()?,
        "-e" | "--eval" | "-p" | "--print"
    )
    .then_some(2)
    .filter(|index| *index < ctx.argv.len())
}

/// `bun run` switches that take no value
/// (https://bun.sh/docs/cli/run).
const BUN_RUN_SWITCHES: &[&str] = &[
    "--silent",
    "--if-present",
    "--bun",
    "-b",
    "--smol",
    "--expose-gc",
    "--no-deprecation",
    "--throw-deprecation",
    "--zero-fill-buffers",
    "--no-addons",
    "--watch",
    "--hot",
    "--no-clear-screen",
    "--no-install",
    "-i",
    "--prefer-offline",
    "--prefer-latest",
    "--preserve-symlinks",
    "--preserve-symlinks-main",
    "--no-macros",
    "--use-system-ca",
    "--use-openssl-ca",
    "--use-bundled-ca",
];

/// Whether the invocation is `bun run [SWITCHES] -`, which "reads
/// JavaScript, TypeScript, TSX, or JSX from stdin and executes it"
/// (https://bun.sh/docs/cli/run). A bare `bun -` is not documented.
pub(crate) fn bun_stdin_program(ctx: &InvocationCtx<'_>) -> bool {
    ctx.argv.get(1).and_then(Word::as_literal) == Some("run")
        && ctx.argv[2..]
            .iter()
            .map(Word::as_literal)
            .find(|word| !word.is_some_and(|word| BUN_RUN_SWITCHES.contains(&word)))
            == Some(Some("-"))
}

pub(crate) fn bun_runtime_inputs(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
) {
    if bun_stdin_program(ctx) {
        stdin_program(
            builder,
            ctx,
            model_node,
            None,
            "bun program from stdin is unavailable",
        );
        return;
    }
    // Bun transpiles evaluated code as TypeScript, with Node's modules and
    // its own `Bun` global.
    if let Some(index) = bun_eval_source(ctx) {
        code_execution(
            effinterp_proto::RequestAssurance::Conservative,
            builder,
            ctx,
            model_node,
            Some(index as u32),
            "argument",
            Default::default(),
        );
        match ctx.argv[index].as_literal() {
            Some(code) => {
                let arg = arg_node(builder, ctx, index as u32);
                ctx.nest.nest(
                    builder,
                    Transition::file(Subject::Source {
                        language: "js".into(),
                        source: code.to_string(),
                        dialect: Some(SourceDialect::Ts),
                        cwd: ctx.cwd.map(str::to_string),
                        context: Default::default(),
                    })
                    .source_cwd(ctx.runtime_cwd)
                    .runtime_cwd(ctx.runtime_cwd)
                    .cwd(builder.current_execution_cwd(), ctx.cwd_node)
                    .prints_completion(matches!(ctx.argv[1].as_literal(), Some("-p" | "--print"))),
                    &[model_node, arg],
                    ctx.depth,
                );
            }
            None => node_source_unavailable(builder, model_node, "bun -e with non-literal source"),
        }
        return;
    }
    if ctx
        .argv
        .get(1)
        .and_then(|word| word.as_literal())
        .is_some_and(|subcommand| {
            matches!(
                subcommand,
                "add" | "install" | "link" | "pm" | "remove" | "update"
            )
        })
    {
        return;
    }
    let mut index = 1;
    let mut selected_preload = false;
    while index < ctx.argv.len() {
        match ctx.argv[index].as_literal() {
            Some("--preload" | "-r") => {
                let Some(path) = ctx.argv.get(index + 1).and_then(|word| word.as_literal()) else {
                    if ctx.argv.get(index + 1).is_none() {
                        return;
                    }
                    runtime_unobserved_input(
                        builder,
                        ctx,
                        "$PRELOAD",
                        ExecutionInputRole::UnexpectedSelected,
                        ExecutionPhase::Preload,
                        ExecutionSelector::RuntimeOption {
                            option: "--preload".into(),
                        },
                        ExecutionInputReason::Ambiguous,
                    );
                    return;
                };
                node_selected_module(
                    builder,
                    ctx,
                    model_node,
                    path,
                    ExecutionSelector::RuntimeOption {
                        option: "--preload".to_string(),
                    },
                    true,
                );
                selected_preload = true;
                index += 2;
            }
            Some(option) if option.starts_with("--preload=") => {
                node_selected_module(
                    builder,
                    ctx,
                    model_node,
                    option.trim_start_matches("--preload="),
                    ExecutionSelector::RuntimeOption {
                        option: "--preload".to_string(),
                    },
                    true,
                );
                selected_preload = true;
                index += 1;
            }
            Some("run") => index += 1,
            Some("--") => {
                index += 1;
                break;
            }
            Some(option) if option.starts_with('-') => index += 1,
            _ => break,
        }
    }
    if !selected_preload {
        return;
    }
    let Some(path) = ctx.argv.get(index).and_then(|word| word.as_literal()) else {
        return;
    };
    runtime_selected_source(
        builder,
        ctx,
        model_node,
        path,
        ExecutionInputRole::ExplicitInvocation,
        ExecutionPhase::Main,
        ExecutionSelector::InvocationPath,
        RuntimeSourceLanguage::JavaScript(js_dialect(path)),
    );
}

pub(crate) fn deno_runtime_inputs(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
) {
    let parsed = deno_run_script(ctx.argv);
    if let Some(program) = parsed.eval {
        deno_eval(builder, ctx, model_node, program);
        return;
    }
    let Some((option, map_path)) = parsed
        .import_map
        .map(|(_, value)| ("--import-map", value))
        .or(parsed.config.map(|value| ("--config", value)))
    else {
        return;
    };
    let Some(map_path) = map_path else {
        runtime_unobserved_input(
            builder,
            ctx,
            "$CONFIG",
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::Import,
            ExecutionSelector::RuntimeOption {
                option: option.into(),
            },
            ExecutionInputReason::Ambiguous,
        );
        return;
    };
    let Some((index, path)) = parsed.operand else {
        return;
    };
    ctx.for_launched_script_source(builder, Some(path), |builder, resolved| {
        let SourceResolution::Source {
            origin,
            source: main_source,
        } = resolved
        else {
            node_source_unavailable(builder, model_node, "deno main source is unavailable");
            return;
        };
        if !deno_http_url(map_path)
            && let SourceResolution::Source {
                origin: map_origin,
                source: map_source,
            } = ctx.resolve_source_operand(builder, map_path, SourcePurpose::InvocationInput)
            && let Ok(map) = serde_json::from_str::<serde_json::Value>(&map_source)
            && let Some(imports) = map.get("imports").and_then(|imports| imports.as_object())
        {
            for specifier in
                crate::js::runtime_imports(&main_source, js_dialect(path)).unwrap_or_default()
            {
                let Some(target) = imports.get(&specifier).and_then(|target| target.as_str())
                else {
                    continue;
                };
                let target = crate::paths::join_relative_file(
                    Some(&crate::paths::parent_dir(&map_origin)),
                    target,
                )
                .unwrap_or_else(|| target.to_string());
                runtime_selected_source(
                    builder,
                    ctx,
                    model_node,
                    &target,
                    ExecutionInputRole::UnexpectedSelected,
                    ExecutionPhase::Import,
                    ExecutionSelector::RuntimeOption {
                        option: option.to_string(),
                    },
                    RuntimeSourceLanguage::JavaScript(js_dialect(&target)),
                );
            }
        }
        let arg = arg_node(builder, ctx, index as u32);
        ctx.nest_script_subject(
            builder,
            Subject::Source {
                language: "js".into(),
                source: main_source,
                dialect: Some(js_dialect(path)),
                cwd: ctx.cwd.map(str::to_string),
                context: Default::default(),
            },
            &[model_node, arg],
            origin,
            index,
        );
    });
}

/// `deno eval` options that take no value, as the deno model declares them.
const DENO_EVAL_SWITCHES: &[&str] = &[
    "-p",
    "--print",
    "-q",
    "--quiet",
    "--no-check",
    "--cached-only",
    "--no-remote",
    "--no-npm",
];

struct DenoEvalProgram {
    index: usize,
    dialect: SourceDialect,
    prints: bool,
}

enum DenoEvalInput {
    Program(DenoEvalProgram),
    Help,
}

/// Read the eval option prefix, up to the source operand or a display exit.
fn deno_eval_input(argv: &[Word], start: usize) -> Option<DenoEvalInput> {
    let mut dialect = SourceDialect::Js;
    let mut prints = false;
    let mut index = start;
    while let Some(word) = argv.get(index) {
        let word = word.as_literal()?;
        if deno_displays_help(word) {
            return Some(DenoEvalInput::Help);
        }
        if word == "--" {
            index += 1;
            break;
        }
        let extension = match word {
            "--ext" => {
                index += 1;
                Some(argv.get(index).and_then(Word::as_literal))
            }
            _ => word.strip_prefix("--ext=").map(Some),
        };
        match extension {
            Some(extension) => {
                dialect = match extension {
                    Some("js" | "jsx" | "mjs" | "cjs") => SourceDialect::Js,
                    Some("ts" | "tsx" | "mts" | "cts") => SourceDialect::Ts,
                    _ => return None,
                };
            }
            None if DENO_EVAL_SWITCHES.contains(&word) => {
                prints |= matches!(word, "-p" | "--print");
            }
            // An attached value cannot consume the next word. The
            // declarative owner still reports the unrecognized option.
            None if word.starts_with("--") && word.contains('=') => {}
            None if word.starts_with('-') => return None,
            None => break,
        }
        index += 1;
    }
    argv.get(index)?;
    Some(DenoEvalInput::Program(DenoEvalProgram {
        index,
        dialect,
        prints,
    }))
}

/// Deno evaluates CODE as a module, in the dialect its options selected.
fn deno_eval(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    DenoEvalProgram {
        index,
        dialect,
        prints,
    }: DenoEvalProgram,
) {
    let code = &ctx.argv[index];
    let Some(code) = code.as_literal() else {
        node_source_unavailable(builder, model_node, "deno eval with non-literal source");
        return;
    };
    let arg = arg_node(builder, ctx, index as u32);
    ctx.nest.nest(
        builder,
        Transition::file(Subject::Source {
            language: "js".into(),
            // Deno prints an expression (`console.log(CODE)`), rather than
            // the completion of an arbitrary sequence of statements.
            source: if prints {
                format!("({code})")
            } else {
                code.to_string()
            },
            dialect: Some(dialect),
            cwd: ctx.cwd.map(str::to_string),
            context: Default::default(),
        })
        .source_cwd(ctx.runtime_cwd)
        .runtime_cwd(ctx.runtime_cwd)
        .cwd(builder.current_execution_cwd(), ctx.cwd_node)
        .prints_completion(prints),
        &[model_node, arg],
        ctx.depth,
    );
}

fn node_preload_inputs(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    invocation: &LauncherInvocation,
) {
    if let Some(value) = ctx.environment_value("NODE_OPTIONS") {
        match value {
            ResourceExpr::Literal { value } => {
                let Some(words) = node_option_words(&value) else {
                    runtime_unobserved_input(
                        builder,
                        ctx,
                        "$NODE_OPTIONS",
                        ExecutionInputRole::UnexpectedSelected,
                        ExecutionPhase::Preload,
                        ExecutionSelector::Environment {
                            variable: "NODE_OPTIONS".to_string(),
                        },
                        ExecutionInputReason::Ambiguous,
                    );
                    return;
                };
                let mut index = 0;
                while index < words.len() {
                    let option = words[index].as_str();
                    let (name, attached) = option
                        .split_once('=')
                        .map_or((option, None), |(name, value)| (name, Some(value)));
                    if matches!(
                        name,
                        "--require" | "-r" | "--import" | "--loader" | "--experimental-loader"
                    ) {
                        let path = attached.or_else(|| words.get(index + 1).map(String::as_str));
                        let Some(path) = path else {
                            break;
                        };
                        node_preload_module(
                            builder,
                            ctx,
                            model_node,
                            path,
                            ExecutionSelector::Environment {
                                variable: "NODE_OPTIONS".to_string(),
                            },
                            name,
                        );
                        if attached.is_none() {
                            index += 1;
                        }
                    } else if attached.is_none() && TSX_VALUE_FLAGS.contains(&name) {
                        index += 1;
                    }
                    index += 1;
                }
            }
            _ => runtime_unobserved_input(
                builder,
                ctx,
                "$NODE_OPTIONS",
                ExecutionInputRole::UnexpectedSelected,
                ExecutionPhase::Preload,
                ExecutionSelector::Environment {
                    variable: "NODE_OPTIONS".to_string(),
                },
                ExecutionInputReason::Ambiguous,
            ),
        }
    }
    for option in &invocation.options {
        let (name, path) =
            if option.class == effinterp_model_schema::LauncherOptionClassDeclaration::Preload {
                let Some(path) = option.value.as_ref() else {
                    return;
                };
                (option.name.as_str(), path.word.as_literal())
            } else {
                let Some(path) = option
                    .raw
                    .as_literal()
                    .and_then(|raw| raw.strip_prefix("-r="))
                else {
                    continue;
                };
                ("-r", Some(path))
            };
        let Some(path) = path else {
            runtime_unobserved_input(
                builder,
                ctx,
                "$PRELOAD",
                ExecutionInputRole::UnexpectedSelected,
                ExecutionPhase::Preload,
                ExecutionSelector::RuntimeOption {
                    option: name.to_string(),
                },
                ExecutionInputReason::Ambiguous,
            );
            return;
        };
        node_preload_module(
            builder,
            ctx,
            model_node,
            path,
            ExecutionSelector::RuntimeOption {
                option: name.to_string(),
            },
            name,
        );
    }
    if invocation.options.iter().all(|option| {
        option.class != effinterp_model_schema::LauncherOptionClassDeclaration::EndOfOptions
    }) && invocation
        .script
        .as_ref()
        .is_some_and(|script| script.word.as_literal().is_none())
    {
        runtime_unobserved_input(
            builder,
            ctx,
            "$OPTION",
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::Preload,
            ExecutionSelector::RuntimeOption {
                option: "unresolved argument".into(),
            },
            ExecutionInputReason::Ambiguous,
        );
    }
}

fn node_preload_module(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    request: &str,
    selector: ExecutionSelector,
    option: &str,
) {
    if !matches!(option, "--require" | "-r") {
        runtime_unobserved_input(
            builder,
            ctx,
            request,
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::Preload,
            selector,
            ExecutionInputReason::ResolverUnavailable,
        );
        return;
    }
    node_selected_module(builder, ctx, model_node, request, selector, false);
}

fn node_selected_module(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    request: &str,
    selector: ExecutionSelector,
    typescript: bool,
) {
    if crate::js::is_node_builtin_module(request) {
        return;
    }
    if !(request.starts_with('.') || request.starts_with('/')) {
        runtime_unobserved_input(
            builder,
            ctx,
            request,
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::Preload,
            selector,
            ExecutionInputReason::ResolverUnavailable,
        );
        return;
    }
    let dialect = if typescript || matches!(js_dialect(request), SourceDialect::Ts) {
        SourceDialect::Ts
    } else {
        SourceDialect::Js
    };
    if std::path::Path::new(request).extension().is_some() {
        runtime_selected_source(
            builder,
            ctx,
            model_node,
            request,
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::Preload,
            selector,
            if request.ends_with(".node") || request.ends_with(".json") {
                RuntimeSourceLanguage::Opaque
            } else {
                RuntimeSourceLanguage::JavaScript(dialect)
            },
        );
    } else {
        runtime_searched_source(
            builder,
            ctx,
            model_node,
            request,
            ["", ".js", ".json", ".node"]
                .into_iter()
                .map(|suffix| format!("{request}{suffix}"))
                .collect(),
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::Preload,
            selector,
            RuntimeSourceLanguage::JavaScript(dialect),
            true,
        );
    }
}

/// `node --run NAME [-- ARGS]` runs the `package.json` script NAME as `npm run`
/// does, so it is read through that model. npm also runs the script's `pre`
/// and `post` hooks, which node skips: the plan may hold those two extra
/// scripts, never fewer.
fn run_package_script(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    option: &crate::models::registry::launcher::LauncherOption,
) {
    // The launcher grammar declares `--run` without a value, so the script
    // name is read here: attached as `--run=NAME`, or the next word.
    let attached = option
        .raw
        .as_literal()
        .and_then(|raw| raw.strip_prefix("--run="));
    let (index, script) = match attached {
        Some(name) => (option.index as usize, Word::literal(name)),
        None => {
            let index = option.index as usize + 1;
            let Some(script) = ctx.argv.get(index) else {
                return;
            };
            (index, script.clone())
        }
    };
    let mut argv = vec![Word::literal("npm"), Word::literal("run"), script];
    argv.extend_from_slice(&ctx.argv[index + 1..]);
    let script_arg = arg_node(builder, ctx, index as u32);
    ctx.delegate_command_model(builder, &argv, None, &[model_node, script_arg]);
}

// NODE_OPTIONS uses double quotes and backslash escapes inside quoted strings,
// not shell tokenization (single quotes are ordinary characters).
fn node_option_words(value: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    let mut started = false;
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                quoted = !quoted;
            }
            '\\' if quoted => {
                word.push(chars.next()?);
                started = true;
            }
            ' ' if !quoted => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            _ => {
                word.push(ch);
                started = true;
            }
        }
    }
    if quoted {
        return None;
    }
    if started {
        words.push(word);
    }
    Some(words)
}

pub(crate) fn js_dialect(path: &str) -> SourceDialect {
    if path.ends_with(".ts")
        || path.ends_with(".mts")
        || path.ends_with(".cts")
        || path.ends_with(".tsx")
    {
        SourceDialect::Ts
    } else {
        SourceDialect::Js
    }
}

fn stdin_program(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    node_arguments: Option<(Option<usize>, usize)>,
    unavailable_detail: &str,
) {
    let script = node_arguments.and_then(|(script, _)| script);
    code_execution(
        effinterp_proto::RequestAssurance::Conservative,
        builder,
        ctx,
        model_node,
        script.map(|index| index as u32),
        "stdin",
        Default::default(),
    );
    if let Some(code) = ctx.stdin_source(builder) {
        let mut provenance = vec![model_node];
        provenance.extend(ctx.stdin.unwrap().provenance.iter().copied());
        // Node exposes the explicit '-' before script arguments. Implicit
        // stdin has only the executable. Bun has separate argv conventions.
        let argv = node_arguments
            .into_iter()
            .flat_map(|(_, arguments)| {
                std::iter::once(&ctx.argv[0])
                    .chain(script.map(|index| &ctx.argv[index]))
                    .chain(&ctx.argv[arguments..])
            })
            .map(crate::nest::word_resource)
            .collect();
        ctx.nest.nest(
            builder,
            Transition::file(Subject::Source {
                language: "js".into(),
                source: code,
                dialect: Some(SourceDialect::Js),
                cwd: ctx.cwd.map(str::to_string),
                context: Default::default(),
            })
            .argv(argv)
            .source_cwd(ctx.runtime_cwd)
            .runtime_cwd(ctx.runtime_cwd)
            .cwd(builder.current_execution_cwd(), ctx.cwd_node),
            &provenance,
            ctx.depth,
        );
    } else if ctx.stdin.is_some() {
        node_source_unavailable(
            builder,
            model_node,
            "stdin program is not statically recoverable",
        );
    } else {
        node_source_unavailable(builder, model_node, unavailable_detail);
    }
}

fn node_source_unavailable(builder: &mut PlanBuilder, model_node: ProvenanceRef, detail: &str) {
    const DOMAINS: [&str; 4] = ["environment", "filesystem", "network", "process"];
    for domain in DOMAINS {
        builder.declare_coverage(Domain::new(domain), CoverageLevel::Partial);
    }
    dynamic_source(builder, model_node, detail);
    builder.boundary(Boundary {
        reason: BoundaryReason::UNRECOVERABLE_SOURCE,
        class: BoundaryClass::Unresolved,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: DOMAINS.iter().map(|d| Domain::new(*d)).collect(),
        provenance: vec![model_node],
        limit: None,
        detail: Some(detail.to_string()),
    });
}

/// `deno run` options that take no value; the permission and resolution
/// switches among them also accept an attached `=VALUE`
/// (https://docs.deno.com/runtime/reference/cli/run/).
const DENO_RUN_SWITCHES: &[&str] = &[
    "-A",
    "--allow-all",
    "--allow-read",
    "--allow-write",
    "--allow-net",
    "--allow-env",
    "--allow-sys",
    "--allow-run",
    "--allow-ffi",
    "--allow-import",
    "--deny-read",
    "--deny-write",
    "--deny-net",
    "--deny-env",
    "--deny-sys",
    "--deny-run",
    "--deny-ffi",
    "--deny-import",
    "-R",
    "-W",
    "-N",
    "-E",
    "-S",
    "-r",
    "--reload",
    "--watch",
    "--hmr",
    "--inspect",
    "--inspect-brk",
    "--inspect-wait",
    "--coverage",
    "--unsafely-ignore-certificate-errors",
    "--no-clear-screen",
    "--no-code-cache",
    "--frozen-lockfile",
    "--allow-scripts",
    "--use-env-proxy",
    "--no-prompt",
    "-q",
    "--quiet",
    "--check",
    "--no-check",
    "--cached-only",
    "--no-remote",
    "--no-npm",
    "--no-config",
    "--lock",
    "--no-lock",
    "--node-modules-dir",
    "--vendor",
    "--env-file",
    "--v8-flags",
];

/// `deno run` options whose value is the next argument.
const DENO_RUN_VALUE_FLAGS: &[&str] = &[
    "-c",
    "--config",
    "--import-map",
    "--cert",
    "--location",
    "--seed",
    "--ext",
    "-L",
    "--log-level",
    "--conditions",
    "--preload",
    "--require",
    "--watch-exclude",
    "--node-modules-linker",
    "--min-dep-age",
];

/// Letters of the no-value short switches deno accepts clustered, as in `-Ar`.
const DENO_RUN_SHORT_SWITCHES: &str = "ARWNESqr";

/// The code `deno run [OPTIONS] SCRIPT [ARGS...]` fetches or reads from its
/// input. Options end at SCRIPT; every later word is the script's own
/// argument.
enum DenoScript {
    /// An `http(s)` URL: deno fetches the module and runs it
    /// (https://docs.deno.com/runtime/getting_started/command_line_interface/).
    /// With no permission flags the module is sandboxed, but deno prompts to
    /// grant access when interactive, and `-A` turns the sandbox off
    /// (https://docs.deno.com/runtime/fundamentals/security/).
    Remote(usize),
    /// `-`: the program is read from stdin.
    Stdin,
    /// A local file path.
    Local(usize),
    /// A local file whose bytes the walk cannot name: one the shell
    /// supplies, such as `<(curl URL)`, or one written earlier in the call.
    Unread(usize),
    /// A selected run whose program the model cannot analyze.
    Unmodeled,
    /// Help or version output ends the invocation before any script runs.
    Display,
}

fn deno_http_url(value: &str) -> bool {
    value.starts_with("http://") || value.starts_with("https://")
}

fn deno_displays_help(word: &str) -> bool {
    matches!(word, "-h" | "--help" | "--help=full" | "--help=unstable")
}

#[derive(Default)]
struct DenoRunArguments<'a> {
    script: Option<DenoScript>,
    eval: Option<DenoEvalProgram>,
    operand: Option<(usize, &'a str)>,
    import_map: Option<(u32, Option<&'a str>)>,
    config: Option<Option<&'a str>>,
    preloads: Vec<(u32, &'a str, &'a str)>,
    no_remote: bool,
    cached_only: bool,
    unknown: Vec<(u32, String)>,
}

impl<'a> DenoRunArguments<'a> {
    fn value_option(&mut self, name: &'a str, index: u32, value: Option<&'a str>) {
        match name {
            "--import-map" => self.import_map = Some((index, value)),
            "-c" | "--config" => self.config = Some(value),
            "--preload" | "--require" => {
                if let Some(value) = value {
                    self.preloads.push((index, name, value));
                }
            }
            _ => {}
        }
    }
}

fn deno_run_script(argv: &[Word]) -> DenoRunArguments<'_> {
    let mut parsed = DenoRunArguments::default();
    let mut index = 1;
    let mut explicit = false;
    while let Some(argument) = argv.get(index) {
        let Some(word) = argument.as_literal() else {
            // An attached symbolic value still belongs to its option.
            if let Some((name, _)) = argument.literal_prefix().split_once('=')
                && (DENO_RUN_VALUE_FLAGS.contains(&name) || DENO_RUN_SWITCHES.contains(&name))
            {
                parsed.value_option(name, index as u32, None);
                index += 1;
                continue;
            }
            break;
        };
        if word == "run" && !explicit {
            explicit = true;
        } else if word == "eval" && !explicit {
            match deno_eval_input(argv, index + 1) {
                Some(DenoEvalInput::Program(program)) => parsed.eval = Some(program),
                Some(DenoEvalInput::Help) => parsed.script = Some(DenoScript::Display),
                None => {}
            }
            return parsed;
        } else if word == "--" {
            index += 1;
            break;
        } else if deno_displays_help(word)
            || word == "--v8-flags=--help"
            || !explicit && matches!(word, "-V" | "-v" | "--version")
        {
            parsed.script = Some(DenoScript::Display);
            return parsed;
        } else if word.starts_with('-') && word != "-" {
            let (name, attached) = word
                .split_once('=')
                .map_or((word, None), |(name, value)| (name, Some(value)));
            if DENO_RUN_VALUE_FLAGS.contains(&name) {
                let value = if let Some(value) = attached {
                    Some(value)
                } else {
                    index += 1;
                    argv.get(index).and_then(Word::as_literal)
                };
                parsed.value_option(name, index as u32, value);
            } else if !DENO_RUN_SWITCHES.contains(&name)
                && !word.starts_with("--unstable")
                && !word.strip_prefix('-').is_some_and(|letters| {
                    letters.len() > 1
                        && letters.chars().all(|c| DENO_RUN_SHORT_SWITCHES.contains(c))
                })
            {
                parsed.unknown.push((index as u32, word.to_owned()));
            }
            parsed.no_remote |= word == "--no-remote";
            parsed.cached_only |= word == "--cached-only";
        } else {
            break;
        }
        index += 1;
    }
    // Deno 2 runs a bare `deno SCRIPT` as `deno run SCRIPT`.
    // An extension distinguishes a local file from another subcommand.
    let Some(script) = argv.get(index).and_then(Word::as_literal) else {
        parsed.script = explicit.then_some(if index < argv.len() {
            DenoScript::Unread(index)
        } else {
            DenoScript::Unmodeled
        });
        return parsed;
    };
    parsed.operand = Some((index, script));
    parsed.script = match script {
        "-" if explicit => Some(DenoScript::Stdin),
        script if deno_http_url(script) => Some(DenoScript::Remote(index)),
        script
            if !script.contains(':')
                && (explicit
                    || [".ts", ".js", ".mts", ".mjs", ".cts", ".cjs", ".tsx", ".jsx"]
                        .iter()
                        .any(|extension| script.ends_with(extension))) =>
        {
            Some(DenoScript::Local(index))
        }
        script if explicit || script.starts_with("npm:") || script.starts_with("jsr:") => {
            Some(DenoScript::Unmodeled)
        }
        _ => None,
    };
    parsed
}

pub(crate) fn with_deno_run(owner: Box<dyn CommandModel>) -> Box<dyn CommandModel> {
    Box::new(DenoRun { owner })
}

/// The declarative deno model with `deno run`, whose script operand ends
/// option parsing, which the declarative grammar cannot express.
struct DenoRun {
    owner: Box<dyn CommandModel>,
}

impl CommandModel for DenoRun {
    fn id(&self) -> &'static str {
        self.owner.id()
    }

    fn command_names(&self) -> &'static [&'static str] {
        self.owner.command_names()
    }

    fn domains(&self) -> &'static [&'static str] {
        self.owner.domains()
    }

    fn declaration_digest(&self) -> Option<&str> {
        self.owner.declaration_digest()
    }

    fn matches_subcommand(&self, argv: &[Word], name: &str) -> bool {
        self.owner.matches_subcommand(argv, name)
    }

    fn records_process(&self) -> bool {
        self.owner.records_process()
    }

    fn stdout_value_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        self.owner.stdout_value_bindings(argv)
    }

    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        match deno_run_script(argv).script {
            Some(_) => Vec::new(),
            None => self.owner.causal_bindings(argv),
        }
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let parsed = deno_run_script(ctx.argv);
        let Some(script) = parsed.script else {
            self.owner.apply(builder, ctx, model_node);
            return;
        };
        if !parsed.unknown.is_empty() {
            unrecognized_arguments_boundary(
                builder,
                model_node,
                &["filesystem", "network", "process"],
                &parsed.unknown,
            );
            builder.argument_rejection(
                model_node,
                "an unknown Deno option may take the following word",
            );
        }
        if !matches!(script, DenoScript::Display) {
            if !parsed.no_remote
                && !parsed.cached_only
                && let Some((index, Some(url))) = parsed.import_map
                && deno_http_url(url)
            {
                arg_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    "network.download",
                    crate::value::url_endpoint_resource(url),
                    Default::default(),
                );
            }
            for (index, option, modules) in parsed.preloads {
                for module in modules.split(',') {
                    if option == "--preload" && deno_http_url(module) {
                        if !parsed.no_remote {
                            deno_remote_module(
                                builder,
                                ctx,
                                model_node,
                                index,
                                module,
                                parsed.cached_only,
                            );
                        }
                    } else {
                        runtime_unobserved_input(
                            builder,
                            ctx,
                            module,
                            ExecutionInputRole::UnexpectedSelected,
                            ExecutionPhase::Preload,
                            ExecutionSelector::RuntimeOption {
                                option: option.into(),
                            },
                            ExecutionInputReason::ResolverUnavailable,
                        );
                    }
                }
            }
        }
        let conservative = effinterp_proto::RequestAssurance::Conservative;
        let script = match script {
            DenoScript::Local(index) if written_earlier(builder, ctx, index) => {
                DenoScript::Unread(index)
            }
            script => script,
        };
        match script {
            DenoScript::Display => {}
            DenoScript::Remote(index) if !parsed.no_remote => {
                deno_remote_module(
                    builder,
                    ctx,
                    model_node,
                    index as u32,
                    ctx.argv[index]
                        .as_literal()
                        .expect("selected literal Deno URL"),
                    parsed.cached_only,
                );
            }
            DenoScript::Remote(_) => {}
            DenoScript::Stdin => {
                code_execution(
                    conservative,
                    builder,
                    ctx,
                    model_node,
                    None,
                    "stdin",
                    Default::default(),
                );
                node_source_unavailable(
                    builder,
                    model_node,
                    "deno program from stdin is not analyzed",
                );
            }
            // Deno reads the file and runs it, as `node FILE` does; its bytes
            // are whatever the earlier write or the shell left, which the
            // walk cannot name.
            DenoScript::Unread(index) => {
                code_execution(
                    conservative,
                    builder,
                    ctx,
                    model_node,
                    Some(index as u32),
                    "file",
                    Default::default(),
                );
                executed_file_read(
                    builder,
                    ctx,
                    model_node,
                    index as u32,
                    &ctx.argv[index],
                    Default::default(),
                );
                node_source_unavailable(
                    builder,
                    model_node,
                    "deno script written earlier in the call or supplied by the shell is not analyzed",
                );
            }
            DenoScript::Local(_) | DenoScript::Unmodeled => {
                // This scan owns the run's options even when its program
                // is unavailable. The fallback model does not know them.
                node_source_unavailable(builder, model_node, "deno run module is not analyzed");
            }
        }
    }
}

fn deno_remote_module(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    index: u32,
    url: &str,
    cached_only: bool,
) {
    builder.declare_coverage(Domain::new("network"), CoverageLevel::Full);
    let download = if cached_only {
        None
    } else {
        arg_effect(
            builder,
            ctx,
            model_node,
            index,
            "network.download",
            crate::value::url_endpoint_resource(url),
            Default::default(),
        )
    };
    let execution = arg_effect(
        builder,
        ctx,
        model_node,
        index,
        "process.code_execution",
        code_execution_resource(ctx),
        [(
            "source".to_string(),
            effinterp_proto::AttrValue::String("file".into()),
        )]
        .into_iter()
        .collect(),
    );
    if let (Some(download), Some(execution)) = (download, execution) {
        builder.flow_stage(crate::flow::FlowStage {
            execution: Some(builder.current_execution()),
            effects: vec![download, execution],
            bindings: vec![crate::flow::PortBinding {
                assurance: effinterp_proto::CausalAssurance::Exact,
                from: crate::flow::BindEnd::Effect(download),
                to: crate::flow::BindEnd::Effect(execution),
            }],
            provenance: vec![model_node],
        });
    }
    node_source_unavailable(builder, model_node, "deno remote module is not analyzed");
}

/// Whether an earlier write in this call replaced the script at `index` with
/// bytes the walk cannot name.
fn written_earlier(builder: &PlanBuilder, ctx: &InvocationCtx, index: usize) -> bool {
    let Some((_, path)) = ctx.argv[index]
        .as_literal()
        .and_then(|script| crate::paths::join_source_path(ctx.runtime_cwd, script))
    else {
        return false;
    };
    matches!(
        builder.written_source(&path, |resource, path| {
            ctx.nest.source_mutation_may_alias(resource, path)
        }),
        crate::builder::WrittenSource::JsonFields(_)
            | crate::builder::WrittenSource::Stale { .. }
            | crate::builder::WrittenSource::Ambiguous
    )
}
