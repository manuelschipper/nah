use crate::program_roles::{ProgramCapability, shell_has_capability};
use effinterp_proto::{CoverageLevel, Domain, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan};
use crate::models::common::{
    arg_node, filesystem_read_stdout_binding, fs_full_no_spawn, operand_effect,
    operands_read_stdin, program_input_attrs, stdin_stdout_binding,
    unrecognized_arguments_boundary,
};
use crate::models::subprocess::shell_invocation::nest_inline_shell;
use crate::models::subprocess::{WRAP_DOMAINS, nest_wrapped_command};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::word::Word;

/// `rtk` (rtk-ai/rtk) runs a command and condenses its output for an agent;
/// its agent hook rewrites `git status` to `rtk git status`. A subcommand
/// that is not one of rtk's own runs `SUBCOMMAND args...` as argv: a named
/// wrapper such as `rtk git` forwards its arguments, and an unknown name falls
/// back to raw execution. `proxy`, `run`, `err`, `summary` and `test` take a
/// whole command, and `read`, `json`, `log`, `diff` and `smart` read files in
/// process.
pub(super) struct Rtk;

/// rtk's own commands, which never run their operands as a command.
const RTK_OWN_COMMANDS: &[&str] = &[
    "cc-economics",
    "config",
    "deps",
    "discover",
    "env",
    "gain",
    "help",
    "hook",
    "hook-audit",
    "init",
    "learn",
    "llm-proxy",
    "methods",
    "pipe",
    "pipeline",
    "plugins",
    "recall",
    "rewrite",
    "session",
    "tasks",
    "telemetry",
    "trust",
    "untrust",
    "verify",
];

/// Subcommands that read their file operands and print a condensed form.
const RTK_FILE_READERS: &[&str] = &["read", "json", "log", "diff", "smart"];

const RTK_READ_VALUE_FLAGS: &[&str] = &[
    "-l",
    "--level",
    "-m",
    "--max-lines",
    "--head-lines",
    "--tail-lines",
];

/// The argv index of rtk's subcommand, after the root `-v` count flags and
/// `--skip-env`, which take no value.
fn rtk_subcommand(argv: &[Word]) -> usize {
    let mut index = 1;
    while argv
        .get(index)
        .and_then(Word::as_literal)
        .is_some_and(|flag| {
            flag == "--verbose"
                || flag == "--skip-env"
                || flag.len() > 1 && flag.starts_with('-') && flag[1..].chars().all(|c| c == 'v')
        })
    {
        index += 1;
    }
    index
}

/// A file reader's scan, counting only words after its subcommand.
fn rtk_file_operands(argv: &[Word], subcommand: usize) -> crate::models::args::Scanned<'_> {
    let read = argv[subcommand].as_literal() == Some("read");
    let mut scanned = scan(
        argv,
        &FlagSpec {
            allow_abbreviation: false,
            value_flags: if read { RTK_READ_VALUE_FLAGS } else { &[] },
            known_flags: if read {
                &["-n", "--line-numbers", "--skip-env", "-h", "--help"]
            } else {
                &[]
            },
        },
    );
    scanned
        .operands
        .retain(|(index, _)| *index as usize > subcommand);
    scanned
        .unknown_flags
        .retain(|(index, _)| *index as usize > subcommand);
    scanned
        .flags
        .retain(|flag| flag.index as usize > subcommand);
    scanned
}

#[derive(PartialEq, Eq)]
enum ReadDispatch {
    Files,
    Help,
    External,
}

fn rtk_read_dispatch(argv: &[Word], scanned: &crate::models::args::Scanned<'_>) -> ReadDispatch {
    let unknown = scanned.unknown_flags.first().map(|(index, _)| *index);
    for flag in &scanned.flags {
        if unknown.is_some_and(|index| index < flag.index) {
            return ReadDispatch::External;
        }
        if !RTK_READ_VALUE_FLAGS.contains(&flag.name) {
            if argv[flag.index as usize]
                .as_literal()
                .is_some_and(|word| word.starts_with("--") && word.contains('='))
            {
                return ReadDispatch::External;
            }
            // Clap handles help immediately, even within a short cluster.
            if matches!(flag.name, "-h" | "--help") {
                return ReadDispatch::Help;
            }
            continue;
        }
        let Some(value) = &flag.value else {
            return ReadDispatch::External;
        };
        if value.as_literal().is_some_and(|value| match flag.name {
            "-l" | "--level" => !matches!(
                value.to_ascii_lowercase().as_str(),
                "none" | "minimal" | "aggressive"
            ),
            _ => value.parse::<usize>().is_err(),
        }) {
            return ReadDispatch::External;
        }
    }
    if unknown.is_some() || scanned.operands.is_empty() {
        ReadDispatch::External
    } else {
        ReadDispatch::Files
    }
}

/// A `--shell SHELL` script runs as shell source only through a POSIX
/// shell this analysis reads; other shells' syntax is not analysed.
fn rtk_posix_shell(shell: &Word) -> bool {
    shell
        .as_literal()
        .and_then(|name| name.rsplit('/').next())
        .is_some_and(|name| shell_has_capability(name, ProgramCapability::BourneSource))
}

impl Rtk {
    fn read_files(
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        model_node: ProvenanceRef,
        subcommand: usize,
    ) {
        let scanned = rtk_file_operands(ctx.argv, subcommand);
        if ctx.argv[subcommand].as_literal() == Some("read") {
            match rtk_read_dispatch(ctx.argv, &scanned) {
                ReadDispatch::Files => {}
                ReadDispatch::Help => return,
                ReadDispatch::External => {
                    // The raw runner resolves a program named read.
                    nest_wrapped_command(builder, ctx, model_node, subcommand);
                    if subcommand > 1 {
                        // Older RTK passes the whole argv after its own name.
                        nest_wrapped_command(builder, ctx, model_node, 1);
                    }
                    return;
                }
            }
        }
        if operands_read_stdin(&scanned.operands) && scanned.unknown_flags.is_empty() {
            builder.note_stdin_consumed();
        }
        for (index, operand) in &scanned.operands {
            if operand.as_literal() == Some("-") {
                continue;
            }
            operand_effect(
                builder,
                ctx,
                model_node,
                *index,
                operand,
                "filesystem.read",
                if scanned.unknown_flags.is_empty() {
                    program_input_attrs()
                } else {
                    Default::default()
                },
            );
        }
        fs_full_no_spawn(builder);
        unrecognized_arguments_boundary(
            builder,
            model_node,
            &["filesystem"],
            &scanned.unknown_flags,
        );
    }

    /// `err`, `summary` and `test` run the argv after them, or with
    /// `--shell SHELL` one script string through that shell.
    fn run_command(
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        model_node: ProvenanceRef,
        subcommand: usize,
    ) {
        let start = subcommand + 1;
        if ctx.argv.get(start).and_then(Word::as_literal) == Some("--shell") {
            match ctx.argv.get(start + 1) {
                Some(shell) if rtk_posix_shell(shell) && ctx.argv.len() == start + 3 => {
                    nest_inline_shell(builder, ctx, model_node, start + 2, ctx.argv.get(start + 2));
                }
                _ => unrecognized_arguments_boundary(
                    builder,
                    model_node,
                    &WRAP_DOMAINS,
                    &[(start as u32, "--shell".into())],
                ),
            }
            return;
        }
        if ctx.argv[subcommand].as_literal() != Some("test") {
            nest_wrapped_command(builder, ctx, model_node, start);
            return;
        }
        // `rtk test` strips leading `!` negations, which only invert its exit
        // code, and runs a native expression (`rtk test -f x`) with `test`.
        let mut start = start;
        while ctx.argv.get(start).and_then(Word::as_literal) == Some("!") {
            start += 1;
        }
        match ctx.argv.get(start).map(Word::literal_prefix) {
            Some(prefix) if prefix.starts_with('(') => unrecognized_arguments_boundary(
                builder,
                model_node,
                &WRAP_DOMAINS,
                &[(start as u32, ctx.argv[start].render_raw())],
            ),
            Some(prefix) if prefix.starts_with('-') => {
                let mut words = vec![Word::literal("test")];
                words.extend_from_slice(&ctx.argv[start..]);
                let arg = arg_node(builder, ctx, start as u32);
                let mut argv_provenance = ctx.argv_provenance_range(builder, start..ctx.argv.len());
                argv_provenance.insert(0, vec![model_node]);
                ctx.nest_exec(
                    builder,
                    &words,
                    ctx.cwd,
                    Some(argv_provenance.as_slice()),
                    &[model_node, arg],
                );
            }
            _ => nest_wrapped_command(builder, ctx, model_node, start),
        }
    }

    /// `run -c SCRIPT [--shell SHELL]` runs shell source (sh by default);
    /// `run ARGS...` runs the argv.
    fn run(
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        model_node: ProvenanceRef,
        subcommand: usize,
    ) {
        let mut index = subcommand + 1;
        let mut script = None;
        let mut shell = None;
        while let Some(flag) = ctx.argv.get(index).and_then(Word::as_literal) {
            match flag {
                "-c" | "--command" => script = Some(index + 1),
                "--shell" => shell = Some(index),
                "--" => {
                    index += 1;
                    break;
                }
                _ => break,
            }
            index += 2;
        }
        let posix = shell.is_none_or(|shell| ctx.argv.get(shell + 1).is_some_and(rtk_posix_shell));
        match (script, shell) {
            (Some(script), _) if posix => {
                nest_inline_shell(builder, ctx, model_node, script, ctx.argv.get(script));
            }
            (Some(_), Some(shell)) => unrecognized_arguments_boundary(
                builder,
                model_node,
                &WRAP_DOMAINS,
                &[(shell as u32, "--shell".into())],
            ),
            _ => nest_wrapped_command(builder, ctx, model_node, index),
        }
    }
}

impl CommandModel for Rtk {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "rtk/rtk@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["rtk"]
    }

    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        let subcommand = rtk_subcommand(argv);
        if !argv
            .get(subcommand)
            .and_then(Word::as_literal)
            .is_some_and(|name| RTK_FILE_READERS.contains(&name))
        {
            return Vec::new();
        }
        let scanned = rtk_file_operands(argv, subcommand);
        if argv[subcommand].as_literal() == Some("read")
            && rtk_read_dispatch(argv, &scanned) != ReadDispatch::Files
        {
            return Vec::new();
        }
        let mut bindings = Vec::new();
        if operands_read_stdin(&scanned.operands) {
            bindings.push(stdin_stdout_binding());
        }
        if scanned
            .operands
            .iter()
            .any(|(_, operand)| operand.as_literal() != Some("-"))
        {
            bindings.push(filesystem_read_stdout_binding());
        }
        bindings
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let subcommand = rtk_subcommand(ctx.argv);
        if let Some(flag) = ctx.argv.get(subcommand).and_then(Word::as_literal) {
            if matches!(flag, "-h" | "--help" | "-V" | "--version")
                || flag.strip_prefix('-').is_some_and(|short| {
                    short.chars().all(|c| matches!(c, 'v' | 'h' | 'V'))
                        && short.contains(['h', 'V'])
                })
            {
                return;
            }
            if flag.starts_with('-') && !matches!(flag, "-" | "--") {
                // Recent RTK rejects this prefix. Older releases attempt
                // to run the first original argument as an executable.
                builder
                    .argument_rejection(model_node, "RTK may reject an unrecognized root option");
                nest_wrapped_command(builder, ctx, model_node, 1);
                return;
            }
        }
        let Some(word) = ctx.argv.get(subcommand) else {
            builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
            return;
        };
        let Some(name) = word.as_literal().filter(|name| !name.starts_with('-')) else {
            unrecognized_arguments_boundary(
                builder,
                model_node,
                &WRAP_DOMAINS,
                &[(subcommand as u32, word.render_raw())],
            );
            return;
        };
        match name {
            _ if RTK_FILE_READERS.contains(&name) => {
                Self::read_files(builder, ctx, model_node, subcommand);
            }
            _ if RTK_OWN_COMMANDS.contains(&name) => unrecognized_arguments_boundary(
                builder,
                model_node,
                &WRAP_DOMAINS,
                &[(subcommand as u32, name.to_string())],
            ),
            "proxy" | "bypass" => {
                // One argument with spaces is split into words, quotes
                // respected, without a shell. Reading it as shell source
                // finds every command those words could run.
                let start = subcommand + 1;
                match &ctx.argv[start.min(ctx.argv.len())..] {
                    [command] if command.as_literal().is_some_and(|text| text.contains(' ')) => {
                        nest_inline_shell(builder, ctx, model_node, start, Some(command));
                    }
                    _ => nest_wrapped_command(builder, ctx, model_node, start),
                }
            }
            "run" => Self::run(builder, ctx, model_node, subcommand),
            "err" | "summary" | "test" => Self::run_command(builder, ctx, model_node, subcommand),
            _ => nest_wrapped_command(builder, ctx, model_node, subcommand),
        }
    }
}
