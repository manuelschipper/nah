use effinterp_proto::{ProvenanceRef, ResourceExpr};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan, scan_with_prefix_table};
use crate::models::common::{
    attrs, fs_full_no_spawn, operand_effect, unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::{Word, WordPart};

const GNU_LS_LONG_OPTIONS: &[&str] = &[
    "--all",
    "--escape",
    "--directory",
    "--dired",
    "--full-time",
    "--group-directories-first",
    "--human-readable",
    "--inode",
    "--kibibytes",
    "--numeric-uid-gid",
    "--no-group",
    "--hide-control-chars",
    "--reverse",
    "--size",
    "--width",
    "--almost-all",
    "--ignore-backups",
    "--classify",
    "--file-type",
    "--si",
    "--dereference-command-line",
    "--dereference-command-line-symlink-to-dir",
    "--hide",
    "--ignore",
    "--indicator-style",
    "--dereference",
    "--literal",
    "--quote-name",
    "--quoting-style",
    "--recursive",
    "--format",
    "--show-control-chars",
    "--sort",
    "--tabsize",
    "--time",
    "--time-style",
    "--zero",
    "--color",
    "--hyperlink",
    "--block-size",
    "--context",
    "--author",
    "--help",
    "--version",
];

/// `ls [FILE]...`: a metadata read of each operand, or of the current
/// directory when none is given.
/// The options `ls` takes, for its own scan and its printed shape.
const LS_FLAG_SPEC: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &[
        "-w",
        "--width",
        "-T",
        "--tabsize",
        "-I",
        "--ignore",
        "--hide",
        "--format",
        "--sort",
        "--time",
        "--time-style",
        "--quoting-style",
        "--block-size",
        "--indicator-style",
    ],
    known_flags: &[
        "-1",
        "-a",
        "--all",
        "-A",
        "--almost-all",
        "-b",
        "--escape",
        "-B",
        "-c",
        "-C",
        "-d",
        "--directory",
        "-f",
        "-F",
        "--classify",
        "-g",
        "-G",
        "--no-group",
        "-h",
        "--human-readable",
        "-H",
        "-i",
        "--inode",
        "-k",
        "-l",
        "-L",
        "--dereference",
        "-m",
        "-n",
        "--numeric-uid-gid",
        "-N",
        "--literal",
        "-o",
        "-p",
        "--file-type",
        "-q",
        "--hide-control-chars",
        "-Q",
        "--quote-name",
        "-r",
        "--reverse",
        "-R",
        "--recursive",
        "-s",
        "--size",
        "-S",
        "--si",
        "-t",
        "-u",
        "-U",
        "-v",
        "-x",
        "-X",
        "-Z",
        "--group-directories-first",
        "--color",
        "--help",
        "--version",
    ],
};

pub(super) struct LsMetadata;

impl CommandModel for LsMetadata {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "coreutils/ls@v1"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["ls"]
    }

    fn may_print_environment(&self) -> bool {
        // ls prints entry names and metadata, not its inherited variables.
        false
    }

    /// `ls [-A] [NAME]` outside a terminal prints NAME's entry names, or
    /// NAME itself when it is a file, one per line: names of one segment.
    /// They start with `.` only under `-A` or when NAME does.
    fn printed_shape(&self, argv: &[Word]) -> Option<crate::models::PrintedShape> {
        let scanned = scan_with_prefix_table(argv, &LS_FLAG_SPEC, false, GNU_LS_LONG_OPTIONS);
        let operand = match scanned.operands.as_slice() {
            [] => ".",
            [(_, operand)] => operand.as_literal()?,
            _ => return None,
        };
        (ls_prints_names_only(&scanned)
            && !scanned.has(&["-d", "--directory"])
            && !operand.trim_end_matches('/').contains('/'))
        .then(|| crate::models::PrintedShape::EntryNames {
            hidden: scanned.has(&["-A", "--almost-all"]) || operand.starts_with('.'),
        })
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let names = if ctx.utility_dialect(builder) == effinterp_proto::OsDialect::Macos {
            &["--color"][..]
        } else {
            GNU_LS_LONG_OPTIONS
        };
        let scanned = scan_with_prefix_table(ctx.argv, &LS_FLAG_SPEC, false, names);
        if scanned.informational(ctx.argv) {
            fs_full_no_spawn(builder);
            return;
        }
        let recursive = scanned.has(&["-R", "--recursive"]);
        let attributes = attrs(&[("metadata", true), ("recursive", recursive)]);
        if scanned.operands.is_empty() {
            let operand = Word::literal(".");
            operand_effect(
                builder,
                ctx,
                model_node,
                0,
                &operand,
                "filesystem.read",
                attributes,
            );
        } else {
            for (index, operand) in &scanned.operands {
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    *index,
                    operand,
                    "filesystem.read",
                    attributes.clone(),
                );
            }
        }
        // Outside a terminal, `ls` prints one name per line. `ls [-A] [DIR]`
        // prints each entry name of the directory: every name but the dot
        // entries with `-A` (`.[!.]*` and `..?*` match those), every name
        // without a leading dot otherwise. A missing DIR prints nothing.
        let listed = match scanned.operands.as_slice() {
            [] => Some(Word::literal(".")),
            [(_, operand)] => Some((*operand).clone()),
            _ => None,
        };
        if ls_prints_names_only(&scanned)
            && !scanned.has(&["-d", "--directory"])
            && let Some(listed) = listed
            && let ResourceExpr::Concrete {
                identity: effinterp_proto::ResourceIdentity::FsPath { path },
            } = ctx.resolve_fs_word(&listed)
        {
            // A second pass may leave the answer ambiguous once the plan
            // mutates below the directory; only an answered other kind
            // (a file prints its own name) rules the listing out.
            let kind =
                crate::models::find::find_observe(builder, &path, model_node).map(|fact| fact.kind);
            let names = match kind {
                Some(effinterp_proto::PathKind::Missing) => Some(Vec::new()),
                None | Some(effinterp_proto::PathKind::Directory) => {
                    let mut names = vec![Word::new(vec![WordPart::Glob("*".into())])];
                    if scanned.has(&["-A", "--almost-all"]) {
                        names.extend(
                            [".[!.]*", "..?*"]
                                .map(|glob| Word::new(vec![WordPart::Glob(glob.into())])),
                        );
                    }
                    Some(names)
                }
                Some(_) => None,
            };
            if let Some(names) = names {
                builder.record_stdout_paths(crate::models::PrintedPaths {
                    paths: names,
                    delimiter: crate::models::PrintedPathDelimiter::Newline,
                    condition: None,
                    under: Some(path),
                    filtered: false,
                });
            }
        }
        // `ls -d NAME...` prints each operand that exists as the shell
        // expanded it, so operands that are each one entry of the working
        // directory (`*/`, `build`) print entry names of it.
        if ls_prints_names_only(&scanned)
            && scanned.has(&["-d", "--directory"])
            && !scanned.operands.is_empty()
            && scanned
                .operands
                .iter()
                .all(|(_, operand)| ls_operand_names_cwd_entry(operand))
            && let ResourceExpr::Concrete {
                identity: effinterp_proto::ResourceIdentity::FsPath { path },
            } = ctx.resolve_fs_word(&Word::literal("."))
        {
            builder.record_stdout_paths(crate::models::PrintedPaths {
                paths: scanned
                    .operands
                    .iter()
                    .map(|(_, operand)| (*operand).clone())
                    .collect(),
                delimiter: crate::models::PrintedPathDelimiter::Newline,
                condition: None,
                under: Some(path),
                filtered: false,
            });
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

/// Whether `ls` with these options prints names alone, one per line outside
/// a terminal: no option but `-A`, `-1` and `-d`.
fn ls_prints_names_only(scanned: &crate::models::args::Scanned<'_>) -> bool {
    scanned.unknown_flags.is_empty()
        && scanned.flags.iter().all(|flag| {
            matches!(
                flag.name,
                "-A" | "--almost-all" | "-1" | "-d" | "--directory"
            )
        })
}

/// Whether an `ls -d` operand names one entry of the working directory: a
/// name or pattern with no `/` but a trailing one, other than `.` and `..`.
fn ls_operand_names_cwd_entry(operand: &Word) -> bool {
    let text = match operand.parts.as_slice() {
        [WordPart::Glob(pattern)] => pattern.as_str(),
        _ => match operand.as_literal() {
            Some(text) => text,
            None => return false,
        },
    };
    let name = text.trim_end_matches('/');
    !name.is_empty() && !name.contains('/') && !name.starts_with('-') && name != "." && name != ".."
}

/// `stat [OPTION]... FILE...`: a metadata read of each file operand.
pub(super) struct StatMetadata;

impl CommandModel for StatMetadata {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "coreutils/stat@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["stat"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        const SPEC: FlagSpec<'static> = FlagSpec {
            allow_abbreviation: false,
            value_flags: &["-c", "--format", "--printf"],
            known_flags: &[
                "-L",
                "--dereference",
                "-f",
                "--file-system",
                "-t",
                "--terse",
                "--help",
                "--version",
            ],
        };
        let scanned = scan(
            ctx.argv,
            &SPEC.with_gnu_prefixes(ctx.utility_dialect(builder)),
        );
        if scanned.informational(ctx.argv) {
            fs_full_no_spawn(builder);
            return;
        }
        for (index, operand) in &scanned.operands {
            operand_effect(
                builder,
                ctx,
                model_node,
                *index,
                operand,
                "filesystem.read",
                attrs(&[("metadata", true)]),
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
