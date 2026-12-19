use effinterp_proto::ProvenanceRef;

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan_with_prefix_table};
use crate::models::common::{
    filesystem_read_stdout_binding, fs_full_no_spawn, operand_effect, operands_read_stdin,
    program_input_attrs, stdin_stdout_binding, unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::word::Word;

/// head and tail read stdin when operands are absent or include a dash.
/// Unrecognized options leave the purpose of file reads unresolved.
pub(super) struct HeadTail;

const HEAD_TAIL_VALUE_FLAGS: &[&str] = &[
    "-n",
    "-c",
    "--lines",
    "--bytes",
    "--pid",
    "-s",
    "--sleep-interval",
];

const HEAD_TAIL_SPEC: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: true,
    value_flags: HEAD_TAIL_VALUE_FLAGS,
    known_flags: &[
        "-q",
        "-v",
        "-f",
        "-F",
        "--follow",
        "-z",
        "--zero-terminated",
        "--help",
        "--version",
        "-r",
    ],
};
const GNU_HEAD_OPTIONS: &[&str] = &[
    "--bytes",
    "--help",
    "--lines",
    "--quiet",
    "--silent",
    "--verbose",
    "--version",
    "--zero-terminated",
];
const GNU_TAIL_OPTIONS: &[&str] = &[
    "--bytes",
    "--follow",
    "--help",
    "--lines",
    "--max-unchanged-stats",
    "--pid",
    "--quiet",
    "--retry",
    "--silent",
    "--sleep-interval",
    "--verbose",
    "--version",
    "--zero-terminated",
];
const BSD_HEAD_OPTIONS: &[&str] = &["--bytes", "--lines"];
const BSD_TAIL_OPTIONS: &[&str] = &[
    "--blocks",
    "--bytes",
    "--lines",
    "--quiet",
    "--silent",
    "--verbose",
];

fn head_tail_scan(
    argv: &[Word],
    dialect: effinterp_proto::OsDialect,
) -> crate::models::args::Scanned<'_> {
    let tail = crate::models::utility_name(argv, dialect) == "tail";
    let names = match (dialect, tail) {
        (effinterp_proto::OsDialect::Macos, false) => BSD_HEAD_OPTIONS,
        (effinterp_proto::OsDialect::Macos, true) => BSD_TAIL_OPTIONS,
        (_, false) => GNU_HEAD_OPTIONS,
        (_, true) => GNU_TAIL_OPTIONS,
    };
    scan_with_prefix_table(argv, &HEAD_TAIL_SPEC, false, names)
}

impl CommandModel for HeadTail {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "coreutils/head-tail@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["head", "tail"]
    }

    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        let scanned = head_tail_scan(argv, effinterp_proto::OsDialect::Unknown);
        if scanned.informational(argv) {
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
        let dialect = ctx.utility_dialect(builder);
        let scanned = head_tail_scan(ctx.argv, dialect);
        if dialect != effinterp_proto::OsDialect::Macos && scanned.informational(ctx.argv) {
            fs_full_no_spawn(builder);
            return;
        }
        // Historic `head -5` numeric flags are harmless; ignore them.
        let unknown: Vec<(u32, String)> = scanned
            .unknown_flags
            .iter()
            .filter(|(_, name)| !name[1..].chars().all(|c| c.is_ascii_digit()))
            .cloned()
            .collect();
        // With no operand, or `-`, standard input is what is printed, so a
        // file redirected onto it is program input as an operand is.
        if operands_read_stdin(&scanned.operands) && unknown.is_empty() {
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
                if unknown.is_empty() {
                    program_input_attrs()
                } else {
                    Default::default()
                },
            );
        }
        fs_full_no_spawn(builder);
        unrecognized_arguments_boundary(builder, model_node, &["filesystem"], &unknown);
    }
}
