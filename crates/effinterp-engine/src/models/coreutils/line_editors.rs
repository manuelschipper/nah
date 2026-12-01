use effinterp_proto::{BoundaryClass, BoundaryReason, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan_with_value_indices};
use crate::models::common::{
    CodeInput, declare_code_input, fs_full_no_spawn, operand_effect, program_input_attrs,
    unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx};

/// `ed [OPTION]... [FILE]`: loads FILE into a buffer and runs the editing
/// commands it reads from standard input. Any of them may write the buffer
/// back (`w`), touch another file, or run a shell command (`!`), so only a
/// literal script of reviewed buffer commands is interpreted, and standard
/// input is a code input.
pub(super) struct Ed;

/// ed commands, after their line address, that name no other file and run
/// no shell command.
const ED_REVIEWED_COMMANDS: &[&str] = &["", "p", "n", "l", "q", "Q", "w", "wq", "W"];

impl CommandModel for Ed {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "editor/ed@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["ed"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        const SPEC: FlagSpec<'static> = FlagSpec {
            allow_abbreviation: true,
            value_flags: &["-p", "--prompt"],
            known_flags: &[
                "-E",
                "--extended-regexp",
                "-G",
                "--traditional",
                "-l",
                "--loose-exit-status",
                "-q",
                "--quiet",
                "-s",
                "--silent",
                "-r",
                "--restricted",
                "-v",
                "--verbose",
                "-h",
                "--help",
                "-V",
                "--version",
            ],
        };
        let scanned =
            scan_with_value_indices(ctx.argv, &SPEC, ctx.tracks_host_context_environment());
        if scanned.has(&["-h", "--help", "-V", "--version"]) {
            fs_full_no_spawn(builder);
            return;
        }
        declare_code_input(builder, ctx, model_node, CodeInput::Stdin);
        let commands = ctx.stdin_literal().map(|script| {
            script
                .lines()
                .map(|line| {
                    line.trim()
                        .trim_start_matches(|c: char| c.is_ascii_digit() || ",;.$+-".contains(c))
                })
                .collect::<Vec<_>>()
        });
        let reviewed = commands.as_ref().is_some_and(|commands| {
            commands
                .iter()
                .all(|command| ED_REVIEWED_COMMANDS.contains(command))
        });
        let writes = commands.as_ref().is_none_or(|commands| {
            commands
                .iter()
                .any(|command| command.starts_with(['w', 'W']))
        });
        let mut unknown = scanned.unknown_flags.clone();
        for (index, operand) in scanned.operands.iter().skip(1) {
            unknown.push((*index, operand.render_raw()));
        }
        if let Some((index, file)) = scanned.operands.first() {
            if file.literal_prefix().starts_with('!') {
                // `ed !command` edits the command's output, not a file.
                crate::models::common::boundary(
                    builder,
                    model_node,
                    BoundaryReason::UNMODELED_SUBPROCESS,
                    BoundaryClass::Unmodeled,
                    &["process"],
                    "ed reads the output of a shell command",
                );
            } else {
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    *index,
                    file,
                    "filesystem.read",
                    program_input_attrs(),
                );
                if writes {
                    operand_effect(
                        builder,
                        ctx,
                        model_node,
                        *index,
                        file,
                        "filesystem.write",
                        Default::default(),
                    );
                }
            }
        }
        fs_full_no_spawn(builder);
        if !reviewed {
            crate::models::common::boundary(
                builder,
                model_node,
                BoundaryReason::DYNAMIC_SOURCE,
                BoundaryClass::Unresolved,
                &["filesystem", "process"],
                "ed commands from standard input are not statically recoverable",
            );
        }
        unrecognized_arguments_boundary(builder, model_node, &["filesystem", "process"], &unknown);
    }
}

/// `ex [OPTION]... [FILE]...`: Vim started in Ex mode. It reads its file
/// operands and runs the Ex commands given with `-c`/`+` and on standard
/// input; a write command saves the current file, or every file. Each of
/// those is a code input, since `:!CMD` runs a shell command.
pub(super) struct Ex;

impl CommandModel for Ex {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "editor/ex@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["ex"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let mut commands = Vec::new();
        let mut files = Vec::new();
        let mut unknown = Vec::new();
        let mut writes_disabled = false;
        let mut flags = true;
        let mut i = 1;
        while i < ctx.argv.len() {
            let word = &ctx.argv[i];
            let index = i as u32;
            let Some(text) = word.as_literal() else {
                unknown.push((index, word.render_raw()));
                i += 1;
                continue;
            };
            if flags && text == "--" {
                flags = false;
            } else if flags && text.starts_with('+') {
                if text.len() > 1 {
                    declare_code_input(builder, ctx, model_node, CodeInput::Argument(index));
                    commands.push(&text[1..]);
                }
            } else if flags && text.starts_with("--") {
                if !matches!(
                    text,
                    "--clean" | "--noplugin" | "--not-a-term" | "--ttyfail"
                ) {
                    unknown.push((index, text.into()));
                }
            } else if flags && text.len() > 1 && text.starts_with('-') {
                // Vim reads a flag argument one letter at a time, so `-sc wq`
                // is `-s -c wq`; `-c` takes the rest of the word or the next.
                for (position, letter) in text.char_indices().skip(1) {
                    match letter {
                        's' | 'e' | 'E' | 'n' | 'b' | 'l' | 'C' | 'N' | 'D' | 'R' | 'Z' | 'v' => {}
                        'm' | 'M' => writes_disabled = true,
                        'c' => {
                            let rest = &text[position + 1..];
                            if !rest.is_empty() {
                                declare_code_input(
                                    builder,
                                    ctx,
                                    model_node,
                                    CodeInput::Argument(index),
                                );
                                commands.push(rest);
                            } else if let Some(command) = ctx.argv.get(i + 1) {
                                declare_code_input(
                                    builder,
                                    ctx,
                                    model_node,
                                    CodeInput::Argument(index + 1),
                                );
                                match command.as_literal() {
                                    Some(command) => commands.push(command),
                                    None => unknown.push((index + 1, command.render_raw())),
                                }
                                i += 1;
                            } else {
                                unknown.push((index, text.into()));
                            }
                            break;
                        }
                        _ => {
                            unknown.push((index, text.into()));
                            break;
                        }
                    }
                }
            } else {
                files.push((index, word));
            }
            i += 1;
        }

        for (index, file) in &files {
            operand_effect(
                builder,
                ctx,
                model_node,
                *index,
                file,
                "filesystem.read",
                program_input_attrs(),
            );
        }
        declare_code_input(builder, ctx, model_node, CodeInput::Stdin);
        let mut write_current = false;
        let mut write_all = false;
        let mut shell = false;
        for command in commands
            .into_iter()
            .chain(ctx.stdin_literal())
            .flat_map(|source| source.lines().flat_map(|line| line.split('|')))
        {
            let command = command.trim().trim_start_matches(':').trim();
            shell |= command.starts_with('!');
            let command = command.strip_suffix('!').unwrap_or(command);
            match command.to_ascii_lowercase().as_str() {
                "w" | "write" | "wq" | "x" | "xit" | "exit" | "update" => write_current = true,
                "wa" | "wall" | "wqa" | "wqall" | "xa" | "xall" => write_all = true,
                _ => {}
            }
        }
        if !writes_disabled {
            let selected = if write_all {
                files.as_slice()
            } else if write_current {
                &files[..files.len().min(1)]
            } else {
                &[]
            };
            for (index, file) in selected {
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    *index,
                    file,
                    "filesystem.write",
                    Default::default(),
                );
            }
        }
        fs_full_no_spawn(builder);
        if ctx.stdin.is_some() && ctx.stdin_literal().is_none() {
            crate::models::common::boundary(
                builder,
                model_node,
                BoundaryReason::DYNAMIC_SOURCE,
                BoundaryClass::Unresolved,
                &["filesystem", "process"],
                "Ex commands from standard input are not statically recoverable",
            );
        }
        if shell {
            crate::models::common::boundary(
                builder,
                model_node,
                BoundaryReason::UNMODELED_SUBPROCESS,
                BoundaryClass::Unmodeled,
                &["process"],
                "Ex shell commands are not modeled",
            );
        }
        unrecognized_arguments_boundary(builder, model_node, &["filesystem", "process"], &unknown);
    }
}
