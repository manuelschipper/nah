use std::collections::BTreeMap;

use effinterp_proto::{CoverageLevel, Domain, ProvenanceRef};

use super::short_option_cluster::parse_short_option_cluster;
use crate::builder::PlanBuilder;
use crate::models::common::{operand_effect, unrecognized_arguments_boundary};
use crate::models::subprocess::shell_invocation::nest_inline_shell;
use crate::models::subprocess::{WRAP_DOMAINS, nest_wrapped_command};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

/// BSD and util-linux script disagree on how words after the recording file launch a command.
pub(super) struct ScriptTerminalRecorder;

impl CommandModel for ScriptTerminalRecorder {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "util-linux/script@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["script"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let dialect = ctx.os_dialect(builder);
        if dialect == effinterp_proto::OsDialect::Macos {
            bsd_script(builder, ctx, model_node, &BsdScript::parse(ctx.argv));
            return;
        }
        let extra = util_linux_script(builder, ctx, model_node);
        // Without a known host, a BSD `script` would run the operands that
        // util-linux rejects, so the launch is part of the plan too.
        let bsd = BsdScript::parse(ctx.argv);
        if extra
            && dialect == effinterp_proto::OsDialect::Unknown
            && bsd.unknown.is_empty()
            && !bsd.playback
            && let Some(start) = bsd.command
        {
            nest_wrapped_command(builder, ctx, model_node, start);
        }
    }
}

/// `script [-adeFkpqr] [-t time] [-T fmt] [file [command ...]]` as macOS and
/// FreeBSD parse it: getopt(3) with "adeFkpqrT:t:", stopping at the first
/// operand, so every word after the file is the command's argv (script(1):
/// "If the argument command is given, script will run the specified command
/// with an optional argument vector instead of an interactive shell"). `-p`
/// plays back a recorded file and `-T fmt` implies it; playback reads the
/// file and runs nothing.
struct BsdScript {
    unknown: Vec<(u32, String)>,
    playback: bool,
    file: Option<usize>,
    command: Option<usize>,
}

impl BsdScript {
    fn parse(argv: &[Word]) -> Self {
        let mut script = BsdScript {
            unknown: Vec::new(),
            playback: false,
            file: None,
            command: None,
        };
        let mut i = 1;
        while let Some(text) = argv.get(i).and_then(Word::as_literal) {
            if text == "--" {
                i += 1;
                break;
            }
            if text == "-" || !text.starts_with('-') {
                break;
            }
            match parse_short_option_cluster(text, "adeFkpqr", "tT") {
                Some((booleans, value)) => {
                    script.playback |= booleans.contains('p');
                    if let Some((option, attached)) = value {
                        script.playback |= option == 'T';
                        if attached.is_empty() {
                            i += 1;
                        }
                    }
                }
                None => script.unknown.push((i as u32, text.to_string())),
            }
            i += 1;
        }
        if i < argv.len() {
            script.file = Some(i);
        }
        if i + 1 < argv.len() {
            script.command = Some(i + 1);
        }
        script
    }
}

fn bsd_script(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    script: &BsdScript,
) {
    unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &script.unknown);
    let default_output = Word::literal("typescript");
    let (index, file) = script
        .file
        .map(|index| (index as u32, &ctx.argv[index]))
        .unwrap_or((0, &default_output));
    let operation = if script.playback {
        "filesystem.read"
    } else {
        "filesystem.write"
    };
    builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
    operand_effect(
        builder,
        ctx,
        model_node,
        index,
        file,
        operation,
        BTreeMap::new(),
    );
    match script.command {
        // Playback exits before it would run a command.
        Some(start) if script.playback => {
            let extra = ctx.argv[start..]
                .iter()
                .enumerate()
                .map(|(offset, word)| ((start + offset) as u32, word.render_raw()))
                .collect::<Vec<_>>();
            unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &extra);
        }
        Some(start) => nest_wrapped_command(builder, ctx, model_node, start),
        None if script.unknown.is_empty() => {
            builder.declare_coverage(Domain::new("process"), CoverageLevel::Full)
        }
        None => {}
    }
}

/// util-linux `script [options] [file] [-- command [argument ...]]`. Like
/// `ul_find_argv_separator`, the first `--` that is not a required-argument
/// option's value splits argv before getopt_long runs: options and the file
/// come from the words before it, and the words after it are joined with
/// spaces into the command `$SHELL -c` runs, the same path as a `-c` value.
/// Giving both `-c` and a `--` command is a usage error, and so is a second
/// operand before `--`; both are reported rather than modeled. Returns
/// whether a second operand was present.
fn util_linux_script(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
) -> bool {
    const VALUES: &[&str] = &[
        "-c",
        "--command",
        "-E",
        "--echo",
        "-I",
        "--log-in",
        "-O",
        "--log-out",
        "-B",
        "--log-io",
        "-T",
        "--log-timing",
        "-m",
        "--logging-format",
        "-o",
        "--output-limit",
    ];
    const OUTPUTS: &[&str] = &[
        "-I",
        "--log-in",
        "-O",
        "--log-out",
        "-B",
        "--log-io",
        "-T",
        "--log-timing",
    ];
    const BOOLEAN: &[&str] = &[
        "-a",
        "--append",
        "-e",
        "--return",
        "-f",
        "--flush",
        "-q",
        "--quiet",
        "-h",
        "--help",
        "-V",
        "--version",
        "-t",
    ];
    let mut source = None;
    let mut output = None;
    let mut log_files = Vec::new();
    let mut unknown = Vec::new();
    let mut extra = false;
    let mut separator = None;
    let mut i = 1;
    while i < ctx.argv.len() {
        // A `--` that a value option consumes is its value, not the separator.
        if ctx.argv[i].as_literal() == Some("--") {
            separator = Some(i);
            break;
        }
        if let Some((option, value)) = ctx.argv[i].split_assignment() {
            if VALUES.contains(&option) {
                if matches!(option, "-c" | "--command") {
                    source = Some((i, value));
                } else if OUTPUTS.contains(&option) {
                    log_files.push((i as u32, value));
                }
                i += 1;
                continue;
            }
            if option == "-t" {
                log_files.push((i as u32, value));
                i += 1;
                continue;
            }
        }
        match ctx.argv[i].as_literal() {
            Some(flag) if VALUES.contains(&flag) => {
                if let Some(value) = ctx.argv.get(i + 1) {
                    if matches!(flag, "-c" | "--command") {
                        source = Some((i + 1, value.clone()));
                    }
                    if OUTPUTS.contains(&flag) {
                        log_files.push(((i + 1) as u32, value.clone()));
                    }
                }
                i += 2;
                continue;
            }
            Some(flag) if BOOLEAN.contains(&flag) => {
                i += 1;
                continue;
            }
            Some(flag) if flag.starts_with('-') => {
                match parse_short_option_cluster(flag, "aefhqV", "cEIOBTmo") {
                    // A getopt cluster such as `-qec` ends at its one
                    // value option.
                    Some((_, Some((option, attached)))) => {
                        let (index, value) = if attached.is_empty() {
                            i += 1;
                            (i, ctx.argv.get(i).cloned())
                        } else {
                            (i, Some(Word::literal(attached)))
                        };
                        if let Some(value) = value {
                            if option == 'c' {
                                source = Some((index, value));
                            } else if "IOBT".contains(option) {
                                log_files.push((index as u32, value));
                            }
                        }
                    }
                    Some((_, None)) => {}
                    None => unknown.push((i as u32, flag.to_string())),
                }
                i += 1;
                continue;
            }
            _ => {}
        }
        if output.is_none() {
            output = Some((i as u32, ctx.argv[i].clone()));
        } else {
            extra = true;
            unknown.push((i as u32, ctx.argv[i].render_raw()));
        }
        i += 1;
    }
    let command = separator.filter(|separator| separator + 1 < ctx.argv.len());
    if let (Some(separator), Some(_)) = (command, &source) {
        unknown.push((separator as u32, "--".to_string()));
    }
    unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &unknown);
    let default_output = Word::literal("typescript");
    let (output_index, output_word) = output
        .as_ref()
        .map(|(index, word)| (*index, word))
        .unwrap_or((0, &default_output));
    log_files.push((output_index, output_word.clone()));
    builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
    for (index, file) in log_files {
        operand_effect(
            builder,
            ctx,
            model_node,
            index,
            &file,
            "filesystem.write",
            BTreeMap::new(),
        );
    }
    if let Some((index, source)) = source {
        nest_inline_shell(builder, ctx, model_node, index, Some(&source));
    } else if let Some(separator) = command {
        let words = &ctx.argv[separator + 1..];
        let joined = words
            .iter()
            .map(Word::as_literal)
            .collect::<Option<Vec<_>>>()
            .map(|words| Word::literal(words.join(" ")));
        // The joined command runs with no positional parameters, so the
        // launch is anchored at its last word and binds none of them.
        nest_inline_shell(
            builder,
            ctx,
            model_node,
            ctx.argv.len() - 1,
            joined.as_ref(),
        );
    } else if !extra {
        builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
    }
    extra
}
