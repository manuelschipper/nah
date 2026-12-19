use effinterp_proto::ProvenanceRef;

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, Scanned, scan_with_value_indices};
use crate::models::common::{
    filesystem_read_stdout_binding, fs_full_no_spawn, operand_effect, program_input_attrs,
    stdin_stdout_binding, unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::word::Word;

/// `less`/`more`: pagers that read their file operands. A leading `+` token
/// (`+10`, `+/pattern`) is a jump command, not a file.
pub(super) struct Pager;

/// `less` options. Those taking a value are listed so the value is not read
/// as a file the pager shows.
const LESS_SPEC: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: true,
    value_flags: &[
        "--LOG-FILE",
        "--autosave",
        "--buffers",
        "--cmd",
        "--color",
        "--emouse",
        "--end-prompt",
        "--header",
        "--intr",
        "--jump-target",
        "--lesskey-content",
        "--lesskey-file",
        "--lesskey-src",
        "--line-num-width",
        "--log-file",
        "--match-shift",
        "--max-back-scroll",
        "--max-forw-scroll",
        "--modelines",
        "--pattern",
        "--prompt",
        "--quotes",
        "--rscroll",
        "--search-options",
        "--shift",
        "--status-col-width",
        "--tabs",
        "--tag",
        "--tag-file",
        "--time-file-size",
        "--wheel-lines",
        "--window",
        "-\"",
        "-#",
        "-b",
        "-D",
        "-h",
        "-j",
        "-k",
        "-o",
        "-O",
        "-p",
        "-P",
        "-t",
        "-T",
        "-x",
        "-y",
        "-z",
    ],
    known_flags: &[
        "--auto-buffers",
        "--chop-long-lines",
        "--clear-screen",
        "--dumb",
        "--exit-follow-on-close",
        "--file-size",
        "--follow-name",
        "--force",
        "--form-feed",
        "--help",
        "--hilite-search",
        "--hilite-target",
        "--hilite-unread",
        "--ignore-case",
        "--incsearch",
        "--line-numbers",
        "--long-prompt",
        "--mouse",
        "--no-edit-warn",
        "--no-histdups",
        "--no-init",
        "--no-keypad",
        "--no-lessopen",
        "--no-number-headers",
        "--no-paste",
        "--no-search-header-columns",
        "--no-search-header-lines",
        "--no-search-headers",
        "--no-underline-header",
        "--no-vbell",
        "--no-warn-edit",
        "--old-bot",
        "--past-eof",
        "--proc-backspace",
        "--proc-return",
        "--proc-tab",
        "--quiet",
        "--quit-at-eof",
        "--quit-if-one-screen",
        "--quit-on-intr",
        "--raw-control-chars",
        "--redraw-on-quit",
        "--rmouse",
        "--save-marks",
        "--search-skip-screen",
        "--show-preproc-errors",
        "--silent",
        "--squeeze-blank-lines",
        "--status-column",
        "--status-line",
        "--tilde",
        "--underline-special",
        "--use-backslash",
        "--use-color",
        "--version",
        "--wordwrap",
        "-?",
        "-~",
        "-a",
        "-A",
        "-B",
        "-c",
        "-C",
        "-d",
        "-e",
        "-E",
        "-f",
        "-F",
        "-g",
        "-G",
        "-i",
        "-I",
        "-J",
        "-K",
        "-l",
        "-L",
        "-m",
        "-M",
        "-n",
        "-N",
        "-q",
        "-Q",
        "-r",
        "-R",
        "-s",
        "-S",
        "-u",
        "-U",
        "-V",
        "-w",
        "-W",
        "-X",
    ],
};
/// `more` options, which differ from `less`'s and may be abbreviated.
const MORE_SPEC: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: true,
    value_flags: &["-n", "--lines"],
    known_flags: &[
        "-d",
        "--silent",
        "-f",
        "--logical",
        "-l",
        "--no-pause",
        "-c",
        "--print-over",
        "-p",
        "--clean-print",
        "-e",
        "--exit-on-eof",
        "-s",
        "--squeeze",
        "-u",
        "--plain",
        "-V",
        "--version",
        "-h",
        "--help",
    ],
};

/// The pager's parsed arguments and whether they select an informational exit.
fn pager_options(argv: &[Word], value_indices: bool) -> (Scanned<'_>, bool) {
    let more = argv[0]
        .as_literal()
        .and_then(|name| name.rsplit('/').next())
        == Some("more");
    let mut scanned = scan_with_value_indices(
        argv,
        if more { &MORE_SPEC } else { &LESS_SPEC },
        value_indices,
    );
    if more {
        // util-linux `more -NUM` is the screen size, like `-n NUM`.
        scanned
            .unknown_flags
            .retain(|(_, flag)| !flag[1..].bytes().all(|byte| byte.is_ascii_digit()));
    }
    let exits = scanned.has(&["-V", "--version"]) || more && scanned.has(&["-h", "--help"]);
    (scanned, exits)
}

/// A `+CMD` before the option separator is a start command.
fn pager_files<'a>(scanned: &Scanned<'a>) -> Vec<(u32, &'a Word)> {
    scanned
        .operands
        .iter()
        .filter(|(index, operand)| {
            operand.as_literal() != Some("-")
                && (scanned.dashdash.is_some_and(|separator| *index > separator)
                    || !operand.literal_prefix().starts_with('+'))
        })
        .copied()
        .collect()
}

/// Whether the pager shows its standard input: no file operand, or `-`.
fn pager_reads_stdin(scanned: &Scanned<'_>) -> bool {
    pager_files(scanned).is_empty() && !scanned.has(&["-?", "--help"])
        || scanned
            .operands
            .iter()
            .any(|(_, operand)| operand.as_literal() == Some("-"))
}

/// Windows `more` accepts slash switches before either its file operands or
/// stdin. Its grammar is separate from util-linux `more`: a token such as
/// `/s` squeezes blank lines and never names a file on the current drive.
#[derive(Default)]
struct WindowsMoreArguments<'a> {
    help: bool,
    files: Vec<(u32, &'a Word)>,
    unknown: Vec<(u32, String)>,
}

fn windows_more_arguments(argv: &[Word]) -> WindowsMoreArguments<'_> {
    let mut arguments = WindowsMoreArguments::default();
    for (index, word) in argv.iter().enumerate().skip(1) {
        let Some(text) = word.as_literal() else {
            arguments.files.push((index as u32, word));
            continue;
        };
        let lower = text.to_ascii_lowercase();
        let tab_width = lower.strip_prefix("/t").is_some_and(|width| {
            !width.is_empty() && width.bytes().all(|byte| byte.is_ascii_digit())
        });
        let start_line = lower
            .strip_prefix('+')
            .is_some_and(|line| !line.is_empty() && line.bytes().all(|byte| byte.is_ascii_digit()));
        match lower.as_str() {
            "/?" => arguments.help = true,
            "/c" | "/p" | "/s" => {}
            _ if tab_width || start_line => {}
            _ if lower.starts_with('/') || lower.starts_with('+') => {
                arguments.unknown.push((index as u32, text.to_string()));
            }
            _ => arguments.files.push((index as u32, word)),
        }
    }
    arguments
}

/// Causal bindings for the Microsoft `more` grammar used by cmd.exe.
pub(crate) fn windows_more_causal_bindings(argv: &[Word]) -> Vec<ModelCausalBinding> {
    let arguments = windows_more_arguments(argv);
    if arguments.help || !arguments.unknown.is_empty() {
        return Vec::new();
    }
    if arguments.files.is_empty() {
        vec![stdin_stdout_binding()]
    } else {
        vec![filesystem_read_stdout_binding()]
    }
}

impl CommandModel for Pager {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "util/pager@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["less", "more"]
    }

    /// A pager whose output is not a terminal writes its input through, as
    /// `cat` does, so what it shows reaches the call's standard output. The
    /// binding takes every file the call reads, a lesskey file among them.
    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        let (scanned, exits) = pager_options(argv, false);
        let mut bindings = Vec::new();
        if exits {
            return bindings;
        }
        if pager_reads_stdin(&scanned) {
            bindings.push(stdin_stdout_binding());
        }
        if !pager_files(&scanned).is_empty() {
            bindings.push(filesystem_read_stdout_binding());
        }
        bindings
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        if ctx.utility_dialect(builder) == effinterp_proto::OsDialect::Windows
            && crate::models::utility_name(ctx.argv, effinterp_proto::OsDialect::Windows) == "more"
        {
            let arguments = windows_more_arguments(ctx.argv);
            if arguments.help {
                fs_full_no_spawn(builder);
                return;
            }
            if arguments.files.is_empty() {
                builder.note_stdin_consumed();
            }
            for (index, file) in arguments.files {
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    file,
                    "filesystem.read",
                    program_input_attrs(),
                );
            }
            fs_full_no_spawn(builder);
            unrecognized_arguments_boundary(
                builder,
                model_node,
                &["filesystem"],
                &arguments.unknown,
            );
            return;
        }
        let (scanned, exits) = pager_options(ctx.argv, ctx.tracks_host_context_environment());
        if exits {
            fs_full_no_spawn(builder);
            return;
        }
        for (index, file) in scanned.values_of(&["-k", "--lesskey-file", "--lesskey-src"]) {
            operand_effect(
                builder,
                ctx,
                model_node,
                index,
                file,
                "filesystem.read",
                program_input_attrs(),
            );
        }
        if !builder.stdout_redirected
            && scanned.has(&["-t", "--tag"])
            && pager_files(&scanned).is_empty()
            && let Some(&(index, file)) = scanned.values_of(&["-T", "--tag-file"]).last()
            && !matches!(
                file.as_literal(),
                Some("-" | "GTAGS" | "GRTAGS" | "GSYMS" | "GPATH")
            )
        {
            operand_effect(
                builder,
                ctx,
                model_node,
                index,
                file,
                "filesystem.read",
                program_input_attrs(),
            );
        }
        // When stdout is redirected, less copies input without opening a log.
        if !builder.stdout_redirected {
            for (index, file) in scanned.values_of(&["-o", "-O", "--log-file", "--LOG-FILE"]) {
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    file,
                    "filesystem.write",
                    Default::default(),
                );
            }
        }
        // With no file operand, or `-`, standard input is what the pager
        // shows, so a file redirected onto it is program input as an operand
        // is.
        if pager_reads_stdin(&scanned)
            && (builder.stdout_redirected || !scanned.has(&["-t", "--tag"]))
        {
            builder.note_stdin_consumed();
        }
        for (index, operand) in pager_files(&scanned) {
            operand_effect(
                builder,
                ctx,
                model_node,
                index,
                operand,
                "filesystem.read",
                program_input_attrs(),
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
}
