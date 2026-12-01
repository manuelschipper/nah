//! Commands that print clipboard contents whose bytes the invocation did not supply.

use effinterp_proto::{BoundaryClass, BoundaryReason, CausalAssurance, Port, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::flow::{BindEnd, FlowStage, PortBinding};
use crate::models::args::{FlagSpec, basename, scan, scan_detached};
use crate::models::common::{boundary, fs_full_no_spawn};
use crate::models::stream_decode::stream_transform;
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

const PBPASTE: FlagSpec<'_> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &["-pboard", "-Prefer"],
    known_flags: &["-help", "--help"],
};

const XCLIP: FlagSpec<'_> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &[
        "-selection",
        "-d",
        "-display",
        "-t",
        "-target",
        "-l",
        "-loops",
        "-alt-text",
        "-wait",
    ],
    known_flags: &[
        "-i",
        "-in",
        "-o",
        "-out",
        "-h",
        "-help",
        "--help",
        "-version",
        "-f",
        "-filter",
        "-r",
        "-rmlastnl",
        "-silent",
        "-quiet",
        "-verbose",
        "-debug",
        "-noutf8",
        "-sensitive",
    ],
};

const XSEL: FlagSpec<'_> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &[
        "--display",
        "-t",
        "--selectionTimeout",
        "-m",
        "--name",
        "--windowName",
        "-l",
        "--logfile",
    ],
    known_flags: &[
        "-o",
        "--output",
        "-i",
        "--input",
        "-a",
        "--append",
        "-f",
        "--follow",
        "-z",
        "--zeroflush",
        "-c",
        "--clear",
        "-d",
        "--delete",
        "-k",
        "--keep",
        "-x",
        "--exchange",
        "-p",
        "--primary",
        "-s",
        "--secondary",
        "-b",
        "--clipboard",
        "-n",
        "--nodetach",
        "--trim",
        "-v",
        "--verbose",
        "-h",
        "--help",
        "--version",
    ],
};

const WL_PASTE: FlagSpec<'_> = FlagSpec {
    allow_abbreviation: true,
    value_flags: &["-s", "--seat", "-t", "--type", "-w", "--watch"],
    known_flags: &[
        "-n",
        "--no-newline",
        "-p",
        "--primary",
        "-l",
        "--list-types",
        "-h",
        "--help",
        "-v",
        "--version",
    ],
};

pub(super) struct Clipboard;

impl CommandModel for Clipboard {
    fn id(&self) -> &'static str {
        "clipboard/readers@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["pbpaste", "xclip", "xsel", "wl-paste"]
    }

    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let (reads, uncertain) = match ctx.argv[0].as_literal().map(basename) {
            Some("pbpaste") => {
                let args = scan_detached(ctx.argv, &PBPASTE, false);
                (
                    !args.has(&["-help", "--help"]),
                    !args.unknown_flags.is_empty()
                        || !args.operands.is_empty()
                        || args.flags.iter().any(|flag| flag.value.is_none()),
                )
            }
            Some("xclip") => {
                let args = scan_detached(ctx.argv, &XCLIP, false);
                // The last direction option wins. An argument to -target or
                // -selection does not count as a direction.
                (
                    !args.has(&["-h", "-help", "--help", "-version"])
                        && args.value_of(&["-t", "-target"]).and_then(Word::as_literal)
                            != Some("TARGETS")
                        && args
                            .flags
                            .iter()
                            .rev()
                            .find(|flag| matches!(flag.name, "-o" | "-out" | "-i" | "-in"))
                            .is_some_and(|flag| matches!(flag.name, "-o" | "-out")),
                    !args.unknown_flags.is_empty()
                        || args.flags.iter().any(|flag| {
                            XCLIP.value_flags.contains(&flag.name) && flag.value.is_none()
                        }),
                )
            }
            Some("xsel") => {
                let args = scan(ctx.argv, &XSEL);
                (
                    args.has(&["-o", "--output"])
                        && !args.has(&[
                            "-h",
                            "--help",
                            "--version",
                            "-k",
                            "--keep",
                            "-x",
                            "--exchange",
                        ]),
                    !args.unknown_flags.is_empty()
                        || !args.operands.is_empty()
                        || args.flags.iter().any(|flag| {
                            XSEL.value_flags.contains(&flag.name) && flag.value.is_none()
                        }),
                )
            }
            Some("wl-paste") => {
                let args = scan(ctx.argv, &WL_PASTE);
                (
                    !args.has(&[
                        "-l",
                        "--list-types",
                        "-h",
                        "--help",
                        "-v",
                        "--version",
                        "-w",
                        "--watch",
                    ]),
                    !args.unknown_flags.is_empty()
                        || !args.operands.is_empty()
                        || args.flags.iter().any(|flag| {
                            WL_PASTE.value_flags.contains(&flag.name) && flag.value.is_none()
                        }),
                )
            }
            _ => (false, false),
        };
        if reads {
            if uncertain {
                builder.argument_rejection(model_node, "clipboard options may be rejected");
                boundary(
                    builder,
                    model_node,
                    BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                    BoundaryClass::Unmodeled,
                    self.domains(),
                    "clipboard stdout read arguments are not fully modeled",
                );
            }
            clipboard_stdout_with_assurance(
                builder,
                ctx,
                model_node,
                if uncertain {
                    CausalAssurance::Conservative
                } else {
                    CausalAssurance::Exact
                },
            );
        } else {
            boundary(
                builder,
                model_node,
                BoundaryReason::MODEL_COVERAGE,
                BoundaryClass::Unsupported,
                self.domains(),
                "clipboard command outside the modeled stdout read",
            );
        }
    }
}

pub(super) fn powershell_clipboard_stdout(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    source: &str,
) -> bool {
    if !powershell_clipboard_source(source) {
        return false;
    }
    clipboard_stdout(builder, ctx, model_node);
    true
}

/// Whether an explicit invocation of `powershell.exe` spells a clipboard read.
pub(crate) fn windows_powershell_clipboard_command(argv: &[Word]) -> bool {
    match argv {
        [_, source] => source.as_literal().is_some_and(powershell_clipboard_source),
        [_, flag, source, tail @ ..]
            if flag.as_literal().is_some_and(|flag| {
                flag.eq_ignore_ascii_case("-Command") || flag.eq_ignore_ascii_case("-c")
            }) =>
        {
            match tail {
                [] => source.as_literal().is_some_and(powershell_clipboard_source),
                [raw] => {
                    source
                        .as_literal()
                        .is_some_and(|name| name.eq_ignore_ascii_case("Get-Clipboard"))
                        && raw
                            .as_literal()
                            .is_some_and(|flag| flag.eq_ignore_ascii_case("-Raw"))
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn powershell_clipboard_source(source: &str) -> bool {
    let source = source.trim();
    if source.contains(['\n', '\r']) {
        return false;
    }
    let mut words = source.split_ascii_whitespace();
    words
        .next()
        .is_some_and(|word| word.eq_ignore_ascii_case("Get-Clipboard"))
        && words
            .next()
            .is_none_or(|word| word.eq_ignore_ascii_case("-Raw"))
        && words.next().is_none()
}

pub(super) fn clipboard_stdout(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
) {
    clipboard_stdout_with_assurance(builder, ctx, model_node, CausalAssurance::Exact);
}

fn clipboard_stdout_with_assurance(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    assurance: CausalAssurance,
) {
    fs_full_no_spawn(builder);
    if let Some(read) =
        stream_transform(builder, ctx, model_node, &[("transform", "clipboard_read")])
    {
        builder.flow_stage(FlowStage {
            execution: Some(builder.current_execution()),
            effects: vec![read],
            bindings: vec![PortBinding {
                from: BindEnd::Effect(read),
                to: BindEnd::Port(Port::Stdout),
                assurance,
            }],
            provenance: vec![model_node],
        });
    }
}
