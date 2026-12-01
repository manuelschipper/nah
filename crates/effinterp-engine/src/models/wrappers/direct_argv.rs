use effinterp_proto::{BoundaryClass, BoundaryReason, CoverageLevel, Domain, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan_with_value_indices};
use crate::models::common::{boundary, operand_effect, unrecognized_arguments_boundary};
use crate::models::subprocess::{WRAP_DOMAINS, nest_wrapped_command};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

/// The POSIX command builtin forwards argv. Its query flags only describe the command.
pub(super) struct PosixCommand;

impl CommandModel for PosixCommand {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "posix/command@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["command"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let mut start = 1;
        while let Some(word) = ctx.argv.get(start) {
            match word.as_literal() {
                // `-p` only chooses the default PATH for the lookup.
                Some("-p") => start += 1,
                Some("--") => {
                    start += 1;
                    break;
                }
                // `-v` and `-V` describe the command instead of running it.
                Some("-v" | "-V") => {
                    builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
                    return;
                }
                Some(argument) if !argument.is_empty() && !argument.starts_with('-') => break,
                _ => {
                    unrecognized_arguments_boundary(
                        builder,
                        model_node,
                        &WRAP_DOMAINS,
                        &[(start as u32, word.render_raw())],
                    );
                    return;
                }
            }
        }
        // The operand keeps its own argv: `command` only suppresses the
        // function and builtin lookup ahead of it.
        nest_wrapped_command(builder, ctx, model_node, start);
    }
}

/// ltrace stops parsing flags at the program and forwards the rest of its argv verbatim.
pub(super) struct Ltrace;

impl CommandModel for Ltrace {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "ltrace/ltrace@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["ltrace"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let scanned = scan_with_value_indices(
            ctx.argv,
            &FlagSpec {
                value_flags: &[
                    "-a",
                    "-A",
                    "-D",
                    "-e",
                    "-F",
                    "-l",
                    "-n",
                    "-o",
                    "-p",
                    "-s",
                    "-u",
                    "-w",
                    "-x",
                    "--align",
                    "--config",
                    "--debug",
                    "--indent",
                    "--library",
                    "--output",
                    "--where",
                ],
                known_flags: &[
                    "-b",
                    "-c",
                    "-C",
                    "-f",
                    "-h",
                    "-i",
                    "-L",
                    "-r",
                    "-S",
                    "-t",
                    "-T",
                    "-V",
                    "--demangle",
                    "--help",
                    "--no-signals",
                    "--version",
                ],
                allow_abbreviation: true,
            },
            true,
        );
        let start = scanned
            .operands
            .first()
            .map_or(ctx.argv.len(), |(index, _)| *index as usize);
        let mut end = start;
        let mut exits = false;
        let mut malformed = Vec::new();
        for flag in scanned
            .flags
            .iter()
            .take_while(|flag| (flag.index as usize) < start)
        {
            if matches!(flag.name, "-h" | "--help" | "-V" | "--version")
                || matches!(flag.name, "-D" | "--debug")
                    && flag
                        .value
                        .as_ref()
                        .and_then(Word::as_literal)
                        .is_some_and(|value| value.starts_with('h'))
            {
                let word = &ctx.argv[flag.index as usize];
                if matches!(flag.name, "--help" | "--version")
                    && word.literal_prefix().contains('=')
                {
                    malformed.push((flag.index, word.render_raw()));
                    continue;
                }
                end = flag.index as usize;
                exits = true;
                break;
            }
            // Output files open during option parsing, even before a help exit.
            if matches!(flag.name, "-o" | "--output")
                && let Some((index, value)) = flag.value_index.zip(flag.value.as_ref())
            {
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    value,
                    "filesystem.write",
                    Default::default(),
                );
            }
        }
        let unknown = scanned
            .unknown_flags
            .iter()
            .filter(|(index, _)| (*index as usize) < end)
            .cloned()
            .chain(malformed)
            .collect::<Vec<_>>();
        if !unknown.is_empty()
            || scanned.flags.iter().any(|flag| {
                (flag.index as usize) < end
                    && matches!(flag.name, "-C" | "--demangle" | "-w" | "--where")
            })
        {
            builder.argument_rejection(model_node, "ltrace may reject a tracing option");
        }
        unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &unknown);
        if exits {
            builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
        } else {
            // Prototype libraries load after the option walk has finished.
            let has_target = start < ctx.argv.len()
                || scanned.flags.iter().any(|flag| {
                    (flag.index as usize) < start && flag.name == "-p" && flag.value.is_some()
                });
            for (index, list) in scanned.values_of(&["-F", "--config"]) {
                if !has_target || index as usize >= start {
                    break;
                }
                if let Some(list) = list.as_literal() {
                    for path in list.split(':').filter(|path| !path.is_empty()) {
                        operand_effect(
                            builder,
                            ctx,
                            model_node,
                            index,
                            &Word::literal(path),
                            "filesystem.read",
                            Default::default(),
                        );
                    }
                } else {
                    boundary(
                        builder,
                        model_node,
                        BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                        BoundaryClass::Unresolved,
                        &["filesystem"],
                        "ltrace config path list is unresolved",
                    );
                }
            }
            // getopt stops at the program; execvp receives its remaining argv intact.
            nest_wrapped_command(builder, ctx, model_node, start);
        }
    }
}

/// `prlimit [--RESOURCE[=LIMITS]]... [--] COMMAND [ARGUMENTS]` runs COMMAND
/// under the given resource limits. A resource option's limits are attached
/// to it, so it never takes the next word. Selecting a PID instead prevents
/// execution of a child command.
pub(super) struct Prlimit;

const PRLIMIT_RESOURCES: &[&str] = &[
    "--as",
    "--core",
    "--cpu",
    "--data",
    "--fsize",
    "--locks",
    "--memlock",
    "--msgqueue",
    "--nice",
    "--nofile",
    "--nproc",
    "--rss",
    "--rtprio",
    "--rttime",
    "--sigpending",
    "--stack",
];
const PRLIMIT_CONTROL: &[&str] = &[
    "--help",
    "--version",
    "--pid",
    "--output",
    "--noheadings",
    "--raw",
    "--verbose",
];

impl CommandModel for Prlimit {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "util-linux/prlimit@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["prlimit"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let mut unknown = Vec::new();
        let mut start = 1;
        let mut pid_mode = false;
        while let Some(text) = ctx.argv.get(start).and_then(Word::as_literal) {
            if text == "--" {
                start += 1;
                break;
            }
            if !text.starts_with('-') || text == "-" {
                break;
            }
            let (spelling, attached) = if text.starts_with("--") {
                text.split_once('=')
                    .map_or((text, false), |(name, _)| (name, true))
            } else {
                let end = text.ceil_char_boundary(2);
                (&text[..end], end < text.len())
            };
            let mut name = spelling;
            if spelling.starts_with("--") {
                let candidates = PRLIMIT_RESOURCES.iter().chain(PRLIMIT_CONTROL).copied();
                if !candidates.clone().any(|candidate| candidate == spelling) {
                    let mut matches =
                        candidates.filter(|candidate| candidate.starts_with(spelling));
                    if let Some(candidate) = matches.next()
                        && matches.next().is_none()
                    {
                        name = candidate;
                    }
                }
            }
            match name {
                "-h" | "--help" | "-V" | "--version" if !text.starts_with("--") || !attached => {
                    builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
                    return;
                }
                "-p" | "--pid" | "-o" | "--output" => {
                    pid_mode |= matches!(name, "-p" | "--pid");
                    start += usize::from(!attached && ctx.argv.get(start + 1).is_some());
                }
                "--noheadings" | "--raw" | "--verbose" if !attached => {}
                name if PRLIMIT_RESOURCES.contains(&name)
                    || name.len() == 2 && "cdefilmnqrstuvxy".contains(&name[1..]) => {}
                _ => unknown.push((start as u32, text.to_string())),
            }
            start += 1;
        }
        unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &unknown);
        if pid_mode {
            boundary(
                builder,
                model_node,
                BoundaryReason::PARTIAL_ANALYSIS,
                BoundaryClass::Unmodeled,
                &["process"],
                "prlimit reads or changes another process's limits",
            );
            return;
        }
        nest_wrapped_command(builder, ctx, model_node, start);
    }
}
