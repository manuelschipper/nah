use effinterp_proto::{OsDialect, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan, scan_options_first};
use crate::models::common::{
    filesystem_read_stdout_binding, fs_full_no_spawn, operand_effect, operands_read_stdin,
    program_input_attrs, stdin_stdout_binding, system_directory_program,
    unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::word::Word;

/// `cut [OPTION]... [FILE]...`: reads its file operands. The field/byte
/// selectors and the delimiter take values that are not paths.
pub(super) struct Cut;

const CUT_FLAGS: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &[
        "-b",
        "--bytes",
        "-c",
        "--characters",
        "-d",
        "--delimiter",
        "-f",
        "--fields",
        "--output-delimiter",
    ],
    known_flags: &[
        "-n",
        "-s",
        "--only-delimited",
        "-z",
        "--zero-terminated",
        "--complement",
        "--help",
        "--version",
    ],
};

const APPLE_CUT_FLAGS: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &["-b", "-c", "-d", "-f"],
    known_flags: &["-s", "-n", "-w"],
};

impl CommandModel for Cut {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "coreutils/cut@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["cut"]
    }

    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        let scanned = scan(argv, &CUT_FLAGS.with_gnu_prefixes(OsDialect::Linux));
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
        let spec = CUT_FLAGS.with_gnu_prefixes(dialect);
        // Apple getopt(3) and GNU getopt_long in POSIX mode treat every word
        // after the first file as a file, including words spelled like options.
        let scanned =
            if dialect == OsDialect::Macos && system_directory_program(builder, &ctx.argv[0]) {
                scan_options_first(ctx.argv, &APPLE_CUT_FLAGS)
            } else if ctx.environment_value("POSIXLY_CORRECT").is_some() {
                scan_options_first(ctx.argv, &spec)
            } else {
                scan(ctx.argv, &spec)
            };
        if scanned.informational(ctx.argv) {
            fs_full_no_spawn(builder);
            return;
        }
        // With no operand, or `-`, standard input is what cut selects from,
        // so a file redirected onto it is program input as an operand is.
        if operands_read_stdin(&scanned.operands) {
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
