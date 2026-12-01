use effinterp_proto::ProvenanceRef;

use crate::builder::PlanBuilder;
use crate::models::common::{boundary, file_code_execution};
use crate::models::{CommandModel, InvocationCtx, artifact, release};
use crate::word::Word;

use super::target_source::unresolved_build_target;

mod build_inputs;
mod install;
mod package_commands;
mod run;

use build_inputs::{cargo_build_inputs, cargo_project_input};
use install::cargo_install_dispatch;
use package_commands::cargo_package_dispatch;
use run::cargo_run;

#[derive(Clone, Copy)]
enum CargoProjectCommand {
    Build,
    Check,
    Run,
    Test,
}

impl CargoProjectCommand {
    fn from_subcommand(word: &Word) -> Option<Self> {
        match word.as_literal()? {
            "build" | "b" => Some(Self::Build),
            "check" | "c" => Some(Self::Check),
            "run" | "r" => Some(Self::Run),
            "test" | "t" => Some(Self::Test),
            _ => None,
        }
    }
}

/// Cargo dispatch prioritizes publication and install effects before resolving a build or run target.
pub(super) struct Cargo;

impl CommandModel for Cargo {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "build/cargo@v3"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["cargo"]
    }

    fn requires_established_identity(&self, ctx: &InvocationCtx) -> bool {
        cargo_subcommand(ctx.argv).is_some_and(|selected| {
            matches!(
                CargoProjectCommand::from_subcommand(&ctx.argv[selected.index]),
                Some(CargoProjectCommand::Run | CargoProjectCommand::Test)
            )
        })
    }

    /// An install or uninstall states the binaries it replaces or removes,
    /// which count wherever `cargo` is likely the program PATH selects.
    fn applies_under_unresolved_identity(&self, ctx: &InvocationCtx) -> bool {
        cargo_subcommand(ctx.argv).is_some_and(|selected| {
            matches!(
                ctx.argv.get(selected.index).and_then(Word::as_literal),
                Some("install" | "uninstall")
            )
        })
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let selected = cargo_subcommand(ctx.argv);
        let package_command = selected.as_ref().filter(|selected| {
            matches!(
                ctx.argv[selected.index].as_literal(),
                Some("package" | "publish")
            )
        });
        if package_command
            .as_ref()
            .is_some_and(|selected| selected.uncertain || selected.rejected_long)
        {
            boundary(
                builder,
                model_node,
                effinterp_proto::BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                effinterp_proto::BoundaryClass::Unmodeled,
                &["filesystem", "process", "artifact", "network"],
                "unrecognized Cargo options before the package subcommand",
            );
            builder.argument_rejection(model_node, "Cargo may reject a global option");
        }
        if artifact::literal_package_dispatch(builder, ctx, model_node)
            || cargo_release_dispatch(builder, ctx, model_node)
            || package_command.is_some_and(|selected| {
                cargo_package_dispatch(builder, ctx, model_node, selected.index)
            })
        {
            return;
        }
        if cargo_install_dispatch(builder, ctx, model_node) {
            return;
        }
        let Some(command) = selected
            .filter(|selected| !selected.uncertain && !selected.rejected_long)
            .map(|selected| selected.index)
        else {
            unresolved_build_target(
                builder,
                model_node,
                "cargo command is not an executable entrypoint",
            );
            return;
        };
        let subcommand = CargoProjectCommand::from_subcommand(&ctx.argv[command]);
        if cargo_package_dispatch(builder, ctx, model_node, command) {
            return;
        }
        if ctx.argv[command + 1..]
            .iter()
            .take_while(|word| word.as_literal() != Some("--"))
            .any(|word| matches!(word.as_literal(), Some("-h" | "--help")))
        {
            return;
        }
        if subcommand.is_some() {
            cargo_project_input(builder, ctx, model_node, command);
        }
        // A command-line configuration or a target runner in the environment
        // can replace the package launch with inline code such as `sh -c env`.
        // Only Cargo's own options count; words after `--` belong to the program.
        let overridden_runner = ctx.argv[1..]
            .iter()
            .take_while(|word| word.as_literal() != Some("--"))
            .any(|word| {
                word.as_literal()
                    .is_none_or(|word| word == "--config" || word.starts_with("--config="))
            })
            || ctx
                .nest
                .environment_names()
                .iter()
                .any(|name| name.starts_with("CARGO_TARGET_") && name.ends_with("_RUNNER"));
        if !overridden_runner
            && matches!(
                subcommand,
                Some(CargoProjectCommand::Run | CargoProjectCommand::Test)
            )
        {
            // Cargo runs the package's stored program or test harness even
            // when its source is unavailable to analysis.
            file_code_execution(builder, ctx, model_node, None);
        }
        if matches!(subcommand, Some(CargoProjectCommand::Build)) {
            cargo_build_inputs(builder, ctx, model_node, command);
            unresolved_build_target(
                builder,
                model_node,
                "cargo build executes unmodeled compiler, dependency build scripts, and proc macros",
            );
            return;
        }
        if matches!(subcommand, Some(CargoProjectCommand::Run)) {
            cargo_run(builder, ctx, model_node, command);
        } else {
            unresolved_build_target(
                builder,
                model_node,
                "cargo command is not an executable entrypoint",
            );
        }
    }
}

/// The cargo-release and cargo-workspaces subcommands that publish crates:
/// `cargo release [LEVEL|VERSION]` and its `publish` step, which act only
/// under `-x`/`--execute`, and `cargo workspaces publish` (alias `ws`).
/// Their other steps and commands stay with the generic cargo reading.
fn cargo_release_dispatch(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
) -> bool {
    let Some(selected) = cargo_subcommand(ctx.argv) else {
        return false;
    };
    let command = selected.index;
    let word = |index: usize| ctx.argv.get(index).and_then(Word::as_literal);
    let release = match word(command) {
        Some("release")
            if !matches!(
                word(command + 1),
                Some(
                    "changes"
                        | "version"
                        | "replace"
                        | "hook"
                        | "commit"
                        | "owner"
                        | "tag"
                        | "push"
                        | "config"
                        | "help"
                )
            ) =>
        {
            release::Release {
                tool: "cargo-release",
                ecosystem: Some("crates.io"),
                start: command + 1,
                uncertain: false,
                options: release::CARGO_RELEASE,
                style: release::CLAP,
                suppressed: release::cargo_release_suppressed,
                source: "https://github.com/crate-ci/cargo-release/blob/master/docs/reference.md",
            }
        }
        Some("workspaces" | "ws") if word(command + 1) == Some("publish") => release::Release {
            tool: "cargo-workspaces",
            ecosystem: Some("crates.io"),
            start: command + 2,
            uncertain: false,
            options: release::CARGO_WORKSPACES_PUBLISH,
            style: release::CLAP,
            suppressed: release::cargo_workspaces_suppressed,
            source: "https://github.com/pksunkara/cargo-workspaces#publish",
        },
        _ => return false,
    };
    release::release_publication(builder, ctx, model_node, &release);
    true
}

pub(in crate::models) struct CargoSubcommand {
    pub(in crate::models) index: usize,
    configured: bool,
    uncertain: bool,
    rejected_long: bool,
}

/// Find the subcommand after Cargo's global options. An option missing its
/// value leaves the next switch available. An informational mode ends that
/// reading of the options.
pub(in crate::models) fn cargo_subcommand(argv: &[Word]) -> Option<CargoSubcommand> {
    let mut toolchain = false;
    let mut configured = false;
    let mut unknown = false;
    let mut rejected_long = false;
    // Each index a reading of the options so far has reached. An option this
    // scan does not know stands alone or takes the next word, so it forks the
    // reading; every fork is kept to the subcommand it reaches.
    let mut readings = vec![1];
    let mut visited = std::collections::BTreeSet::new();
    let mut reached = Vec::new();
    let mut informational = false;
    while let Some(command) = readings.pop() {
        if !visited.insert(command) {
            continue;
        }
        let Some(word) = argv.get(command).and_then(Word::as_literal) else {
            continue;
        };
        let value = || {
            argv.get(command + 1)
                .and_then(Word::as_literal)
                .is_some_and(|word| !word.starts_with('-'))
        };
        match word {
            _ if !toolchain
                && (command == 1 || unknown || rejected_long)
                && word.starts_with('+') =>
            {
                toolchain = true;
                readings.push(command + 1);
            }
            "-h" | "--help" | "-V" | "--version" | "--list" | "--explain" => informational = true,
            _ if word.starts_with("--explain=") => informational = true,
            "-q" | "--quiet" | "-v" | "--verbose" | "--frozen" | "--locked" | "--offline" => {
                readings.push(command + 1);
            }
            // `-C` runs Cargo from another directory, which relative paths
            // then name.
            "--color" | "--config" | "-Z" | "-C" => {
                if value() {
                    configured |= word == "--config";
                    unknown |= word == "-C";
                    readings.push(command + 2);
                } else {
                    unknown = true;
                    readings.push(command + 1);
                }
            }
            _ if word.len() > 2
                && word.strip_prefix('-').is_some_and(|shorts| {
                    shorts
                        .bytes()
                        .all(|short| matches!(short, b'v' | b'q' | b'h' | b'V'))
                }) =>
            {
                if word.contains(['h', 'V']) {
                    informational = true;
                } else {
                    readings.push(command + 1);
                }
            }
            _ if word.starts_with("--color=") || word.starts_with("-Z") && word.len() > 2 => {
                readings.push(command + 1);
            }
            _ if word.starts_with("--config=") => {
                configured = true;
                readings.push(command + 1);
            }
            _ if word.starts_with('-') && word != "--" => {
                rejected_long |= word.starts_with("--");
                unknown |= !word.starts_with("--");
                readings.push(command + 1);
                if !word.contains('=')
                    && argv
                        .get(command + 1)
                        .and_then(Word::as_literal)
                        .is_some_and(|value| !value.starts_with(['-', '+']))
                {
                    readings.push(command + 2);
                }
            }
            "--" => {}
            _ => reached.push(command),
        }
    }
    let first = reached.iter().copied().min();
    // Preserve the install-root analysis when an unknown option could
    // take a value. For publication and packaging use the first command,
    // since a later verb-shaped word can be that command's operand.
    let command = reached
        .iter()
        .copied()
        .filter(|index| {
            matches!(
                argv.get(*index).and_then(Word::as_literal),
                Some("install" | "uninstall")
            )
        })
        .min()
        .or_else(|| {
            first.filter(|index| {
                // An alternate reading can consume this command and see
                // its own help or list flag as global.
                !informational
                    || matches!(
                        argv[*index].as_literal(),
                        Some("package" | "publish" | "release" | "workspaces" | "ws")
                    )
            })
        })?;
    Some(CargoSubcommand {
        index: command,
        configured,
        // A detached word before the selected verb can be an external
        // subcommand in its own right. Keep the install reading, but do
        // not claim its selected binaries under that ambiguity.
        uncertain: unknown || reached.iter().any(|other| *other < command),
        rejected_long,
    })
}
