use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain, OsDialect,
    ProvenanceRef,
};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan_getopt};
use crate::models::common::{
    fs_full_no_spawn, operand_effect, program_input_attrs, record_rejected_options,
    system_directory_program, unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx};

/// Counts file contents; a NUL-delimited file list is read but its selected paths stay unresolved.
pub(super) struct Wc;

impl CommandModel for Wc {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "coreutils/wc@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["wc"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        const SPEC: FlagSpec<'static> = FlagSpec {
            allow_abbreviation: false,
            value_flags: &["--files0-from", "--total"],
            known_flags: &[
                "-c",
                "--bytes",
                "-m",
                "--chars",
                "-l",
                "--lines",
                "-L",
                "--max-line-length",
                "-w",
                "--words",
                "--help",
                "--version",
            ],
        };
        let dialect = ctx.utility_dialect(builder);
        let spec = SPEC.with_gnu_prefixes(dialect);
        let options_first = dialect == OsDialect::Macos
            && system_directory_program(builder, &ctx.argv[0])
            || ctx.environment_value("POSIXLY_CORRECT").is_some();
        let mut scanned = scan_getopt(
            ctx.argv,
            &spec,
            ctx.tracks_host_context_environment(),
            None,
            options_first,
        );
        let rejected = scanned.take_rejected_long_options(ctx.argv, |name| {
            spec.value_flags
                .iter()
                .chain(spec.known_flags)
                .any(|option| option.starts_with(name))
                // GNU --debug and BSD --libxo are accepted outside this model.
                || "--libxo".starts_with(name)
                || "--debug".starts_with(name)
        });
        record_rejected_options(builder, model_node, &rejected);
        if scanned.informational(ctx.argv) {
            fs_full_no_spawn(builder);
            return;
        }
        let files0_from = scanned.values_of(&["--files0-from"]);
        for (index, file) in &files0_from {
            if file.as_literal() == Some("-") {
                continue;
            }
            // wc consumes the list itself and names each entry it cannot open
            // in its diagnostics, so the list's contents reach the output.
            operand_effect(
                builder,
                ctx,
                model_node,
                *index,
                file,
                "filesystem.read",
                if scanned.unknown_flags.is_empty() {
                    program_input_attrs()
                } else {
                    Default::default()
                },
            );
        }
        // Every wc option prints counts, never the bytes it counts, so the
        // operands it reads are not program input the output discloses.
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
                Default::default(),
            );
        }
        fs_full_no_spawn(builder);
        if let Some((_, file)) = files0_from.last() {
            builder.boundary_with_coverage(
                Boundary {
                    reason: BoundaryReason::MODEL_COVERAGE,
                    class: BoundaryClass::Unresolved,
                    scope: BoundaryScope::Invocation,
                    affected_resource: (file.as_literal() != Some("-"))
                        .then(|| ctx.resolve_fs_word(file)),
                    callee: None,
                    domains: vec![Domain::new("filesystem")],
                    provenance: vec![model_node],
                    limit: None,
                    detail: Some(
                        "wc input paths selected by the NUL-delimited file list are not statically recoverable"
                            .into(),
                    ),
                },
                CoverageLevel::Partial,
            );
        }
        unrecognized_arguments_boundary(
            builder,
            model_node,
            &["filesystem"],
            &scanned.unknown_flags,
        );
    }
}
