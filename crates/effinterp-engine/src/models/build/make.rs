use std::collections::BTreeMap;

use effinterp_proto::{
    CoverageLevel, Domain, Effect, ExecutionNodeRef, ExecutionRealm, Modality, Operation,
    PathPlatform, ProvenanceKind, ProvenanceRef,
};

use crate::SourcePurpose;
use crate::builder::PlanBuilder;
use crate::models::common::{CodeInput, arg_node, declare_code_input, operand_effect};
use crate::models::{CommandModel, InvocationCtx};
use crate::nest::SourceResolution;
use crate::process_paths::names_stdin_descriptor;
use crate::word::Word;

use super::target_execution::{BuildTargetContext, nest_build_recipe};
use super::target_source::{
    require_build_source, resolve_build_source, resolve_first_build_source, unresolved_build_target,
};

mod make_recipe;
mod make_variables;

use make_recipe::make_recipe;
use make_variables::{make_assignment_operator, make_variables};

/// Read the Makefile selected by argv, directory search, or stdin before selecting its recipes.
pub(super) struct Make;

impl CommandModel for Make {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "build/make@v10"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["make", "gmake"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let Ok(invocation) = make_invocation(ctx, ctx.utility_dialect(builder)) else {
            unresolved_build_target(
                builder,
                model_node,
                "make options are not statically supported",
            );
            return;
        };
        if invocation.informational {
            crate::models::common::fs_full_no_spawn(builder);
            return;
        }
        crate::models::common::unrecognized_arguments_boundary(
            builder,
            model_node,
            &["filesystem", "process"],
            &invocation.unknown,
        );
        let file_path = invocation
            .file
            .as_ref()
            .and_then(|(_, _, path)| path.as_deref());
        let from_stdin = file_path.is_some_and(|file| {
            file == "-" || names_stdin_descriptor(file, builder.proc_filesystem_here())
        });
        // A makefile operand the shell supplies, such as `<(curl URL)`: make
        // runs whatever bytes it reads there, known or not.
        let descriptor_operand = invocation.file.as_ref().filter(|(_, operand, path)| {
            path.is_none() || ctx.descriptor_content(operand).is_some()
        });
        let files = file_path
            .map(|file| vec![file])
            .unwrap_or_else(|| vec!["GNUmakefile", "makefile", "Makefile"]);
        if from_stdin {
            declare_code_input(builder, ctx, model_node, CodeInput::Stdin);
        } else if let Some((index, operand, _)) = descriptor_operand {
            let read = operand_effect(
                builder,
                ctx,
                model_node,
                *index,
                operand,
                "filesystem.read",
                Default::default(),
            );
            declare_code_input(builder, ctx, model_node, CodeInput::File(read));
        } else {
            let directory = invocation
                .directories
                .iter()
                .fold(ctx.cwd_resource(), |cwd, dir| {
                    Some(effinterp_proto::filesystem_path(
                        dir.as_str(),
                        cwd,
                        ctx.nest.path_platform,
                    ))
                });
            super::unread_build_files(builder, ctx, model_node, &directory, &files);
        }
        let mut build = BuildTargetContext::new(ctx);
        for directory in &invocation.directories {
            if !build.descend(directory) {
                unresolved_build_target(
                    builder,
                    model_node,
                    "make -C directory is not repository-relative",
                );
                return;
            }
        }
        let resolved = if from_stdin {
            ctx.stdin_source(builder)
                .map_or(SourceResolution::Unavailable, |source| {
                    SourceResolution::Source {
                        origin: "make:stdin".to_string(),
                        source,
                    }
                })
        } else if file_path.is_none() && invocation.file.is_some() {
            SourceResolution::Unavailable
        } else {
            // make passes by a name the host shows absent, as it does a
            // missing GNUmakefile, so only the makefile its search settles
            // on is read as its input, and the names before it leave no gap.
            match files
                .iter()
                .map(|file| crate::paths::join_source_path(build.runtime_cwd.as_deref(), file))
                .collect::<Option<Vec<_>>>()
                .filter(|_| builder.is_host_realm())
                .map(|candidates| {
                    ctx.nest.observe_source_search(
                        builder,
                        &candidates,
                        SourcePurpose::InvocationInput,
                    )
                }) {
                Some(crate::nest::SourceSearchObservation::Found { index, .. }) => {
                    resolve_build_source(ctx, builder, build.runtime_cwd.as_deref(), files[index])
                }
                _ => resolve_first_build_source(ctx, builder, build.runtime_cwd.as_deref(), files),
            }
        };
        let Some((origin, source)) =
            require_build_source(builder, model_node, resolved, "makefile is not recoverable")
        else {
            return;
        };
        let arg = arg_node(
            builder,
            ctx,
            invocation
                .targets
                .first()
                .map_or(0, |(index, _)| *index as u32),
        );
        let mut source_provenance = vec![model_node, arg];
        if from_stdin {
            source_provenance.extend(&ctx.stdin.unwrap().provenance);
        }
        let read = builder.node(
            ProvenanceKind::ToolArgument {
                name: origin.clone(),
            },
            &source_provenance,
        );
        if !from_stdin && descriptor_operand.is_none() {
            builder.effect(Effect {
                request_assurance: effinterp_proto::RequestAssurance::Conservative,
                id: Default::default(),
                operation: Operation::new("filesystem.read"),
                resource: effinterp_proto::filesystem_path(
                    file_path.unwrap_or_else(|| origin.rsplit('/').next().unwrap()),
                    build.cwd_resource.clone(),
                    PathPlatform::Posix,
                ),
                attributes: Default::default(),
                modality: Modality::May,
                realm: ExecutionRealm::Host,
                condition: None,
                execution: ExecutionNodeRef(0),
                provenance: vec![model_node, arg, read],
            });
        }
        builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
        if source.lines().any(|line| {
            if line.starts_with('\t') {
                return false;
            }
            let line = line
                .split_once('#')
                .map_or(line, |(before, _)| before)
                .trim();
            let Some((targets, prerequisites)) = line.split_once(':') else {
                return false;
            };
            !prerequisites.trim_start().starts_with('=')
                && targets
                    .split_whitespace()
                    .any(|target| target == ".ONESHELL")
        }) {
            unresolved_build_target(builder, model_node, "make .ONESHELL recipe is not modeled");
            return;
        }

        let targets = if invocation.targets.is_empty() {
            vec![(None, None)]
        } else {
            invocation
                .targets
                .iter()
                .map(|(index, target)| (Some(*index), Some(target.as_str())))
                .collect()
        };
        let variables = make_variables(builder, ctx, model_node, &invocation, &source);
        for (target_index, target) in targets {
            let Some((selected_target, lines)) = make_recipe(&source, target, &variables) else {
                unresolved_build_target(
                    builder,
                    model_node,
                    format!(
                        "make target {:?} is not recoverable",
                        target.unwrap_or("<default>")
                    ),
                );
                continue;
            };
            let identity = builder.node(
                ProvenanceKind::ToolArgument {
                    name: format!("{origin}:{selected_target}"),
                },
                &[read],
            );
            let mut provenance = vec![model_node, arg, read, identity];
            if let Some(index) = target_index {
                provenance.push(arg_node(builder, ctx, index as u32));
            }
            nest_build_recipe(
                builder,
                ctx,
                model_node,
                &provenance,
                &origin,
                &build,
                lines,
                &format!(
                    "make target {:?} contains make expansion or continuation",
                    target.unwrap_or("<default>")
                ),
            );
        }
    }
}

// GNU make's own table includes options that leave a model boundary. They
// still participate in prefix resolution, e.g. --eval versus --environment.
const MAKE_LONG_OPTIONS: &[&str] = &[
    "--always-make",
    "--assume-new",
    "--assume-old",
    "--check-symlink-times",
    "--debug",
    "--directory",
    "--dry-run",
    "--environment-overrides",
    "--eval",
    "--file",
    "--help",
    "--ignore-errors",
    "--include-dir",
    "--jobs",
    "--jobserver-auth",
    "--jobserver-fds",
    "--jobserver-style",
    "--just-print",
    "--keep-going",
    "--load-average",
    "--makefile",
    "--max-load",
    "--new-file",
    "--no-builtin-rules",
    "--no-builtin-variables",
    "--no-keep-going",
    "--no-print-directory",
    "--no-silent",
    "--old-file",
    "--output-sync",
    "--print-data-base",
    "--print-directory",
    "--print-targets",
    "--question",
    "--quiet",
    "--recon",
    "--shuffle",
    "--silent",
    "--stop",
    "--sync-mutex",
    "--temp-stdin",
    "--touch",
    "--trace",
    "--version",
    "--warn",
    "--warn-undefined-variables",
    "--what-if",
];

struct MakeInvocation {
    informational: bool,
    unknown: Vec<(u32, String)>,
    directories: Vec<String>,
    /// Explicit makefile's argument index, operand and resolved spelling;
    /// `None` for an operand Nah cannot spell, such as `<(curl URL)`.
    file: Option<(u32, Word, Option<String>)>,
    targets: Vec<(usize, String)>,
    /// `NAME=VALUE` operands: each overrides the makefile's NAME. `None`
    /// for a value Nah does not expand: `+=`, `!=`, `?=` or one holding `$`.
    assignments: BTreeMap<String, Option<String>>,
    /// `-e`: the environment overrides the makefile's assignments.
    environment_overrides: bool,
    /// `-R`: make defines none of its builtin variables, such as `RM`.
    no_builtin_variables: bool,
}

fn make_invocation(
    ctx: &InvocationCtx<'_>,
    dialect: effinterp_proto::OsDialect,
) -> Result<MakeInvocation, ()> {
    let apple_options;
    let long_options = if dialect == effinterp_proto::OsDialect::Macos {
        apple_options = MAKE_LONG_OPTIONS
            .iter()
            .copied()
            .filter(|name| {
                !matches!(
                    *name,
                    "--eval"
                        | "--jobserver-auth"
                        | "--jobserver-style"
                        | "--no-silent"
                        | "--output-sync"
                        | "--print-targets"
                        | "--shuffle"
                        | "--sync-mutex"
                        | "--temp-stdin"
                        | "--trace"
                        | "--warn"
                )
            })
            .chain(["--NeXT-option"])
            .collect::<Vec<_>>();
        &apple_options
    } else {
        MAKE_LONG_OPTIONS
    };
    let mut out = MakeInvocation {
        informational: false,
        unknown: Vec::new(),
        directories: Vec::new(),
        file: None,
        targets: Vec::new(),
        assignments: BTreeMap::new(),
        environment_overrides: false,
        no_builtin_variables: false,
    };
    let mut index = 1;
    let mut options = true;
    while index < ctx.argv.len() {
        let word = &ctx.argv[index];
        let head = word.literal_prefix();
        let attached = head.split_once('=').and_then(|(name, _)| {
            crate::models::args::resolve_long_option(name, long_options.iter().copied())
                .map(|option| (name.len() + 1, option))
        });
        let attached_file = if head.starts_with("-f") && (head.len() > 2 || word.parts.len() > 1) {
            Some(2)
        } else {
            attached
                .filter(|(_, option)| matches!(*option, "--file" | "--makefile"))
                .map(|(prefix, _)| prefix)
        };
        if options && let Some(prefix) = attached_file {
            let value = crate::models::args::strip_literal_prefix(word, prefix);
            let path = ctx.script_operand_path(&value);
            out.file = Some((index as u32, value, path));
            index += 1;
            continue;
        }
        let raw = word.as_literal().ok_or(())?;
        let canonical =
            options.then(|| crate::models::args::canonical_long_option(raw, long_options));
        let value = canonical.as_deref().unwrap_or(raw);
        if options && value == "--" {
            options = false;
            index += 1;
            continue;
        }
        if options {
            if matches!(value, "-h" | "--help" | "-v" | "--version") {
                out.informational = true;
                return Ok(out);
            }
            if matches!(value, "-C" | "--directory" | "-f" | "--file" | "--makefile") {
                let word = ctx.argv.get(index + 1).ok_or(())?;
                if matches!(value, "-C" | "--directory") {
                    out.directories
                        .push(word.as_literal().ok_or(())?.to_string());
                } else {
                    let path = ctx.script_operand_path(word);
                    out.file = Some(((index + 1) as u32, word.clone(), path));
                }
                index += 2;
                continue;
            }
            if let Some(operand) = value.strip_prefix("--directory=") {
                out.directories.push(operand.to_string());
                index += 1;
                continue;
            }
            if let Some(operand) = value.strip_prefix("-C").filter(|value| !value.is_empty()) {
                out.directories.push(operand.to_string());
                index += 1;
                continue;
            }
            if matches!(
                value,
                "-I" | "--include-dir"
                    | "-o"
                    | "--old-file"
                    | "--assume-old"
                    | "-W"
                    | "--what-if"
                    | "--new-file"
                    | "--assume-new"
                    | "--jobserver-auth"
                    | "--jobserver-fds"
                    | "--output-sync"
            ) {
                ctx.argv
                    .get(index + 1)
                    .and_then(|word| word.as_literal())
                    .ok_or(())?;
                index += 2;
                continue;
            }
            if matches!(value, "-j" | "--jobs" | "-l" | "--load-average" | "-O") {
                index += 1;
                if ctx
                    .argv
                    .get(index)
                    .and_then(|word| word.as_literal())
                    .is_some_and(|operand| operand.parse::<f64>().is_ok())
                {
                    index += 1;
                }
                continue;
            }
            if value.starts_with("-j")
                || value.starts_with("-l")
                || value.starts_with("-O")
                || value.starts_with("-I")
                || value.starts_with("-o")
                || value.starts_with("-W")
                || value.starts_with("--jobs=")
                || value.starts_with("--load-average=")
                || value.starts_with("--output-sync=")
            {
                index += 1;
                continue;
            }
            if matches!(value, "-e" | "--environment-overrides") {
                out.environment_overrides = true;
            }
            if matches!(value, "-R" | "--no-builtin-variables") {
                out.no_builtin_variables = true;
            }
            if matches!(
                value,
                "-B" | "--always-make"
                    | "-d"
                    | "--debug"
                    | "-e"
                    | "--environment-overrides"
                    | "-i"
                    | "--ignore-errors"
                    | "-k"
                    | "--keep-going"
                    | "-r"
                    | "--no-builtin-rules"
                    | "-R"
                    | "--no-builtin-variables"
                    | "-s"
                    | "--silent"
                    | "--quiet"
                    | "-S"
                    | "--no-keep-going"
                    | "--trace"
                    | "-w"
                    | "--print-directory"
                    | "--no-print-directory"
                    | "--warn-undefined-variables"
            ) {
                index += 1;
                continue;
            }
            if matches!(
                value,
                "-n" | "--just-print"
                    | "--dry-run"
                    | "--recon"
                    | "-q"
                    | "--question"
                    | "-t"
                    | "--touch"
                    | "--eval"
            ) {
                return Err(());
            }
            if value.starts_with("--")
                && crate::models::args::resolve_long_option(
                    value.split_once('=').map_or(value, |(name, _)| name),
                    long_options.iter().copied(),
                )
                .is_none()
            {
                out.unknown.push((index as u32, raw.to_string()));
                index += 1;
                continue;
            }
            if value.starts_with('-') {
                return Err(());
            }
        }
        match value.split_once('=') {
            None => out.targets.push((index, value.to_string())),
            Some((left, value)) => {
                let (name, operator) = make_assignment_operator(left);
                let value = (matches!(operator, "" | ":" | "::") && !value.contains('$'))
                    .then(|| value.to_string());
                out.assignments.insert(name.trim().to_string(), value);
            }
        }
        index += 1;
    }
    Ok(out)
}
