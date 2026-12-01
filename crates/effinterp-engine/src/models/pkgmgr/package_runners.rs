use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain, ProvenanceRef,
};

use super::npm_project::{NpmDirectory, npm_projects};
use super::package_binary::package_binary_launch;
use super::package_install::package_runner_install;
use super::package_scripts::{
    package_script_subject, run_configured_package_command, unresolved_package_script,
    yarn_run_script,
};
use super::remote_package::{remote_package_execution, remote_package_spec};
use super::yarn_generation::{YarnGeneration, yarn_generation};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::artifact::{NpmSetting, npm_options};
use crate::models::common::{arg_node, unrecognized_arguments_boundary};
use crate::nest::Transition;
use crate::value::unresolved_resource;
use crate::word::Word;

/// The child a package runner's exec mode starts.
#[derive(Clone)]
enum RunnerChild {
    /// A package's binary. Without `packages` the command's first word is the
    /// package the binary is selected from; with them it is an explicit
    /// command, lowered through npx's model.
    Launch { packages: Vec<String> },
    /// A command run by name, with the project's `node_modules/.bin` ahead of
    /// PATH.
    Exec,
    /// A shell body: the command words joined by spaces, as Node's
    /// `spawn(..., { shell: true })` joins them. With `package`, the argv
    /// index of the first package option, the runner installs packages
    /// before it runs the body.
    Shell {
        package: Option<usize>,
        body: Option<String>,
    },
}

struct RunnerLowering {
    child: RunnerChild,
    /// Indices in the runner's argv of the words the child receives.
    words: Vec<usize>,
    /// A workspace selector runs the child in workspace directories Nah
    /// cannot name, possibly more than once.
    workspace: bool,
    /// The directory the runner starts the child in and the word that names it.
    cwd: Option<(usize, Word)>,
}

/// `npm exec`, `yarn dlx`, `yarn exec` and `pnpm exec` start a child process
/// that inherits the runner's environment. A form outside the literal option
/// surface parsed here keeps the manager's unmodeled boundary.
pub(super) fn package_runner_dispatch(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    mgr: &str,
) -> bool {
    let subcommand = ctx.argv.get(1).and_then(Word::as_literal);
    // Only Yarn Berry has `dlx`; Classic runs it as the project script `dlx`.
    // A pin names the intended generation but not the yarn that runs, so it
    // adds its generation's reading and never removes the package launch.
    let generation = (mgr == "yarn" && subcommand == Some("dlx"))
        .then(|| yarn_generation(builder, ctx))
        .flatten();
    if generation == Some(YarnGeneration::Classic) {
        yarn_run_script(builder, ctx, model_node);
    }
    let lowering = match (mgr, subcommand) {
        ("npm", _) => return npm_exec_dispatch(builder, ctx, model_node),
        ("yarn", Some("dlx")) => yarn_dlx(builder, ctx, model_node),
        ("yarn", Some("exec")) => yarn_exec(builder, ctx, model_node),
        ("pnpm", _) => pnpm_exec(builder, ctx, model_node),
        _ => None,
    };
    let Some(lowering) = lowering else {
        return false;
    };
    run_child(builder, ctx, model_node, mgr, lowering, generation);
    true
}

fn run_child(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    mgr: &str,
    lowering: RunnerLowering,
    generation: Option<YarnGeneration>,
) {
    let unknown_cwd;
    let moved_cwd;
    let moved_ctx;
    let ctx = if lowering.workspace {
        unresolved_package_script(
            builder,
            model_node,
            "workspace/lifecycle selection is not modeled".to_string(),
        );
        unknown_cwd = InvocationCtx {
            argv: ctx.argv,
            stdin: ctx.stdin,
            argv_provenance: ctx.argv_provenance,
            cwd: None,
            cwd_resource: Some(unresolved_resource("filesystem")),
            runtime_cwd: None,
            scope: ctx.scope,
            cwd_node: None,
            nest: ctx.nest,
            depth: ctx.depth,
            model_stack: ctx.model_stack.clone(),
        };
        &unknown_cwd
    } else if let Some((index, directory)) = &lowering.cwd {
        moved_cwd = ctx.command_cwd(builder, Some((*index as u32, directory)));
        let (cwd, cwd_resource, runtime_cwd, cwd_node) = &moved_cwd;
        moved_ctx = InvocationCtx {
            argv: ctx.argv,
            stdin: ctx.stdin,
            argv_provenance: ctx.argv_provenance,
            cwd: cwd.as_deref(),
            cwd_resource: cwd_resource.clone(),
            runtime_cwd: runtime_cwd.as_deref(),
            scope: ctx.scope,
            cwd_node: *cwd_node,
            nest: ctx.nest,
            depth: ctx.depth,
            model_stack: ctx.model_stack.clone(),
        };
        &moved_ctx
    } else {
        ctx
    };
    let command = lowering
        .words
        .iter()
        .map(|&index| ctx.argv[index].clone())
        .collect::<Vec<_>>();
    let npm = (mgr == "npm").then(|| npm_options(ctx, 1));
    let ignore_scripts = npm
        .as_ref()
        .is_some_and(|options| options.setting("ignore-scripts") == NpmSetting::Proven);
    if let RunnerChild::Shell {
        package: Some(index),
        ..
    } = lowering.child
    {
        package_runner_install(builder, ctx, model_node, index as u32, ignore_scripts);
    }
    if !matches!(lowering.child, RunnerChild::Launch { .. }) {
        let detail = if matches!(
            lowering.child,
            RunnerChild::Shell {
                package: Some(_),
                ..
            }
        ) {
            format!(
                "{mgr} puts the installed packages' binaries, which are not observed, ahead of PATH"
            )
        } else {
            format!("{mgr} exec searches node_modules/.bin, which is not observed, before PATH")
        };
        builder.declare_coverage(Domain::new("process"), CoverageLevel::Partial);
        builder.boundary(Boundary {
            reason: BoundaryReason::MODEL_COVERAGE,
            class: BoundaryClass::Unmodeled,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: vec![Domain::new("process")],
            provenance: vec![model_node],
            limit: None,
            detail: Some(detail),
        });
    }
    // npm runs a call with its `script-shell` setting, which a `.npmrc` can
    // set to any program.
    if matches!(lowering.child, RunnerChild::Shell { .. })
        && npm
            .as_ref()
            .is_some_and(|options| !options.names("script-shell"))
    {
        builder.boundary(Boundary {
            reason: BoundaryReason::ENVIRONMENT_CONFIGURATION,
            class: BoundaryClass::Unmodeled,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: vec![Domain::new("process")],
            provenance: vec![model_node],
            limit: None,
            detail: Some(
                "npm exec runs the call with npm's script-shell setting, which npm configuration can change and is not observed"
                    .to_string(),
            ),
        });
    }
    match lowering.child {
        RunnerChild::Launch { packages } if packages.is_empty() => {
            let establish = mgr != "yarn" || generation == Some(YarnGeneration::Berry);
            package_binary_launch(
                builder,
                ctx,
                model_node,
                &lowering.words,
                &command,
                establish,
                npm.as_ref(),
            );
        }
        RunnerChild::Launch { packages }
            if ignore_scripts
                || npm
                    .as_ref()
                    .is_some_and(|options| options.selects_script_shell()) =>
        {
            let index = lowering.words[0];
            package_runner_install(builder, ctx, model_node, index as u32, ignore_scripts);
            for spec in packages.iter().filter(|spec| remote_package_spec(spec)) {
                remote_package_execution(builder, model_node, spec);
            }
            let arg = arg_node(builder, ctx, index as u32);
            if !run_configured_package_command(
                builder,
                ctx,
                npm.as_ref(),
                Some(&command),
                &[model_node, arg],
            ) {
                let provenance = lowering
                    .words
                    .iter()
                    .map(|&index| ctx.argv_provenance_at(builder, index))
                    .collect::<Vec<_>>();
                ctx.nest_exec(
                    builder,
                    &command,
                    ctx.runtime_cwd,
                    Some(&provenance),
                    &[model_node],
                );
            }
        }
        RunnerChild::Launch { packages } => {
            let mut argv = vec![Word::literal("npx")];
            argv.extend(
                packages
                    .iter()
                    .map(|package| Word::literal(format!("--package={package}"))),
            );
            argv.push(Word::literal("--"));
            argv.extend(command);
            ctx.delegate_command_model(builder, &argv, None, &[model_node]);
        }
        RunnerChild::Exec => {
            let provenance = lowering
                .words
                .iter()
                .map(|&index| ctx.argv_provenance_at(builder, index))
                .collect::<Vec<_>>();
            ctx.nest_exec(
                builder,
                &command,
                ctx.runtime_cwd,
                Some(&provenance),
                &[model_node],
            );
        }
        RunnerChild::Shell { body, .. } => {
            let arg = arg_node(builder, ctx, lowering.words[0] as u32);
            let source = body.unwrap_or_else(|| {
                command
                    .iter()
                    .map(|word| word.as_literal().unwrap())
                    .collect::<Vec<_>>()
                    .join(" ")
            });
            let Some(subject) = package_script_subject(builder, ctx, npm.as_ref(), source) else {
                return;
            };
            ctx.nest.nest(
                builder,
                Transition::file(subject)
                    .source_cwd(ctx.runtime_cwd)
                    .runtime_cwd(ctx.runtime_cwd)
                    .cwd(ctx.cwd_resource.clone(), ctx.cwd_node),
                &[model_node, arg],
                ctx.depth,
            );
        }
    }
}

/// `bun x` is Bun's documented alias of `bunx`. Only leading flags known
/// to take no value are skipped, so an option's value is never read as
/// `x`; `--bun` also selects the runtime for `bunx`.
pub(super) fn bun_x_dispatch(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
) -> bool {
    let mut argv = vec![Word::literal("bunx")];
    let mut index = 1;
    while let Some(word @ ("--bun" | "--silent")) = ctx.argv.get(index).and_then(Word::as_literal) {
        if word == "--bun" {
            argv.push(ctx.argv[index].clone());
        }
        index += 1;
    }
    if ctx.argv.get(index).and_then(Word::as_literal) == Some("x") {
        argv.extend_from_slice(&ctx.argv[index + 1..]);
        ctx.delegate_command_model(builder, &argv, None, &[model_node]);
        return true;
    }
    false
}

/// npm's configuration parser owns options on both sides of the subcommand,
/// up to `--`. The remaining operands go to the selected package or program.
fn npm_exec_dispatch(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
) -> bool {
    let parsed = npm_options(ctx, 1);
    let Some((subcommand, _)) = parsed.select(ctx, 1, &["exec", "x"]) else {
        return false;
    };
    if parsed.prints_only() {
        return true;
    }
    let words = parsed
        .operands
        .iter()
        .copied()
        .filter(|index| *index > subcommand)
        .collect::<Vec<_>>();
    let (child, words) = if let Some((_, index, body)) = &parsed.call {
        // npm refuses operands alongside --call.
        if !words.is_empty() {
            return false;
        }
        let Some(body) = body.as_literal() else {
            return false;
        };
        (
            RunnerChild::Shell {
                package: parsed.packages.first().map(|(index, _, _)| *index),
                body: Some(body.to_string()),
            },
            vec![*index],
        )
    } else {
        if words.is_empty()
            || words
                .iter()
                .any(|index| ctx.argv[*index].as_literal().is_none())
        {
            return false;
        }
        let Some(packages) = parsed
            .packages
            .iter()
            .map(|(_, _, word)| word.as_literal().map(str::to_string))
            .collect::<Option<Vec<_>>>()
        else {
            return false;
        };
        (RunnerChild::Launch { packages }, words)
    };
    let workspace = parsed.selects_workspaces();
    let projects = if workspace {
        npm_projects(builder, ctx, model_node, subcommand, &parsed)
    } else {
        // An explicit prefix changes npm's binary search, not exec's runPath.
        vec![NpmDirectory::Invocation]
    };
    for directory in projects {
        let project = directory.context(ctx);
        run_child(
            builder,
            &project,
            model_node,
            "npm",
            RunnerLowering {
                child: child.clone(),
                words: words.clone(),
                workspace: matches!(directory, NpmDirectory::Unresolved),
                cwd: None,
            },
            None,
        );
    }
    parsed.report_unresolved(builder, model_node);
    true
}

/// `yarn dlx [-p <package>]... [-q] <command> [args...]`, Yarn Berry: options
/// end at the first operand.
fn yarn_dlx(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
) -> Option<RunnerLowering> {
    let mut packages = Vec::new();
    let mut index = 2;
    loop {
        let word = ctx.argv.get(index)?.as_literal()?;
        match word {
            "-p" | "--package" => {
                packages.push(ctx.argv.get(index + 1)?.as_literal()?.to_string());
                index += 1;
            }
            "-q" | "--quiet" => {}
            _ if word.starts_with("--package=") => {
                packages.push(word["--package=".len()..].to_string());
            }
            "--help" | "-h" => return None,
            "--" => {
                index += 1;
                break;
            }
            _ if word.starts_with('-') => runner_option_gap(builder, model_node, ctx, index),
            _ => break,
        }
        index += 1;
    }
    if ctx.argv[index..]
        .iter()
        .any(|word| word.as_literal().is_none())
    {
        return None;
    }
    Some(RunnerLowering {
        child: RunnerChild::Launch { packages },
        words: (index..ctx.argv.len()).collect(),
        workspace: false,
        cwd: None,
    })
}

/// `yarn exec <command> [args...]`, Yarn Classic 1.22. Classic's CLI parser
/// reads every option-shaped word before the first `--` as its own, and an
/// unknown option takes the word after it as its value; the words after
/// `--` reach the command verbatim. Only a tail with no option before `--`
/// has a known child argv: its words before and after the separator.
fn yarn_exec(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
) -> Option<RunnerLowering> {
    let mut words = Vec::new();
    let mut index = 2;
    while let Some(word) = ctx.argv.get(index) {
        let word = word.as_literal()?;
        match word {
            "--" => {
                words.extend(index + 1..ctx.argv.len());
                break;
            }
            "-h" | "--help" | "-v" | "--version" => return None,
            "-s" | "--silent" | "--verbose" | "--no-progress" | "--non-interactive" => {}
            _ if word.starts_with('-') => {
                runner_option_gap(builder, model_node, ctx, index);
                // Classic can consume an adjacent operand as the value.
                // In that case the argv the child receives is unresolved.
                if !word.contains('=')
                    && ctx
                        .argv
                        .get(index + 1)
                        .is_some_and(|word| !word.literal_prefix().starts_with('-'))
                {
                    return None;
                }
            }
            _ => words.push(index),
        }
        index += 1;
    }
    words.first()?;
    Some(RunnerLowering {
        child: RunnerChild::Exec,
        words,
        workspace: false,
        cwd: None,
    })
}

/// `pnpm [-c | -r | --filter <selector> | -C <dir>]... exec [--] <command>
/// [args...]`, pnpm 9 and 10. Runner options precede `exec`; everything after
/// it, less one leading `--`, is the command. A recursive or filtered exec
/// runs in each selected workspace; `-C`/`--dir` runs it in `<dir>`.
///
/// `pnpm --package <package>... -c dlx <command> [args...]` installs the
/// packages and runs the command words as a shell body. Without `-c` or
/// `--package`, `dlx` keeps the package-launch lowering.
fn pnpm_exec(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    node: ProvenanceRef,
) -> Option<RunnerLowering> {
    let mut workspace = false;
    let mut shell = false;
    let mut packages = Vec::new();
    let mut package = None;
    let mut cwd = None;
    let mut unknown = Vec::new();
    let mut index = 1;
    let dlx = loop {
        let option = ctx.argv.get(index)?;
        if let Some(("--dir" | "-C", directory)) = option.split_assignment() {
            cwd = Some((index, directory));
            index += 1;
            continue;
        }
        let word = option.as_literal()?;
        match word {
            "exec" => break false,
            "dlx" => break true,
            "-c" | "--shell-mode" => shell = true,
            "-r" | "--recursive" => workspace = true,
            "-F" | "--filter" => {
                ctx.argv.get(index + 1)?;
                workspace = true;
                index += 1;
            }
            "-C" | "--dir" => {
                index += 1;
                cwd = Some((index, ctx.argv.get(index)?.clone()));
            }
            "--package" => {
                packages.push(ctx.argv.get(index + 1)?.as_literal()?.to_string());
                package.get_or_insert(index);
                index += 1;
            }
            "-s" | "--silent" => {}
            // A different registry can change which packages dlx installs.
            "--registry" => return None,
            "-w" | "--workspace-root" | "-h" | "--help" | "-v" | "--version" | "--" => return None,
            _ if word.starts_with("--filter=") => workspace = true,
            _ if word.starts_with("--package=") => {
                packages.push(word["--package=".len()..].to_string());
                package.get_or_insert(index);
            }
            _ if word.starts_with("--registry=") => return None,
            _ if word.starts_with('-') => unknown.push(index),
            _ => return None,
        }
        index += 1;
    };
    if !dlx && package.is_some() || dlx && shell && package.is_none() {
        return None;
    }
    index += 1;
    // Keep the audit's reading with rejected options removed. The first
    // known runner option, separator, or child program ends this scan.
    while let Some(word) = ctx.argv.get(index).and_then(Word::as_literal) {
        let name = word.split_once('=').map_or(word, |(name, _)| name);
        if !name.starts_with('-')
            || matches!(
                name,
                "-" | "--"
                    | "-c"
                    | "--shell-mode"
                    | "-r"
                    | "--recursive"
                    | "-F"
                    | "--filter"
                    | "--filter-prod"
                    | "-C"
                    | "--dir"
                    | "--prefix"
                    | "--package"
                    | "--allow-build"
                    | "--ignore-scripts"
                    | "--registry"
                    | "-s"
                    | "--silent"
                    | "-w"
                    | "--workspace-root"
                    | "-h"
                    | "--help"
                    | "-v"
                    | "--version"
            )
            || name.starts_with("--config.")
        {
            break;
        }
        unknown.push(index);
        index += 1;
    }
    if !dlx && ctx.argv.get(index).and_then(Word::as_literal) == Some("--") {
        index += 1;
    }
    let command = ctx
        .argv
        .get(index..)
        .filter(|command| !command.is_empty())?;
    if command.iter().any(|word| word.as_literal().is_none())
        || dlx && command[0].as_literal()?.starts_with('-')
    {
        return None;
    }
    for option in unknown {
        runner_option_gap(builder, node, ctx, option);
    }
    Some(RunnerLowering {
        child: if shell {
            RunnerChild::Shell {
                package,
                body: None,
            }
        } else if dlx {
            RunnerChild::Launch { packages }
        } else {
            RunnerChild::Exec
        },
        words: (index..ctx.argv.len()).collect(),
        workspace,
        cwd,
    })
}

fn runner_option_gap(
    builder: &mut PlanBuilder,
    node: ProvenanceRef,
    ctx: &InvocationCtx<'_>,
    index: usize,
) {
    unrecognized_arguments_boundary(
        builder,
        node,
        &["filesystem", "network", "process"],
        &[(index as u32, ctx.argv[index].render_raw())],
    );
    builder.argument_rejection(node, "the package runner may reject this option");
}
