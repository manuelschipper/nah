use effinterp_proto::{
    BoundaryClass, BoundaryReason, Effect, ExecutionRealm, Modality, Operation, ProvenanceRef,
    RequestAssurance,
};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan};
use crate::models::common::{
    attrs, fs_arg_node, fs_full_no_spawn, unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx};

/// `mkfifo NAME...` and `mknod NAME p` both create a named pipe. mknod's
/// other types make device nodes, which this model does not carry.
pub(super) struct NamedPipeCreation {
    pub(super) mknod: bool,
}

impl CommandModel for NamedPipeCreation {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        if self.mknod {
            "coreutils/mknod@v0"
        } else {
            "coreutils/mkfifo@v0"
        }
    }

    fn command_names(&self) -> &'static [&'static str] {
        if self.mknod { &["mknod"] } else { &["mkfifo"] }
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let mut scanned = scan(
            ctx.argv,
            &FlagSpec {
                allow_abbreviation: ctx.utility_dialect(builder)
                    != effinterp_proto::OsDialect::Macos,
                value_flags: &["-m", "--mode"],
                // --context's optional value is attached; it never consumes a name.
                known_flags: &["-Z", "--context", "--help", "--version"],
            },
        );
        for flag in &scanned.flags {
            if (matches!(flag.name, "-m" | "--mode") && flag.value.is_none())
                || (matches!(flag.name, "--help" | "--version")
                    && ctx.argv[flag.index as usize]
                        .as_literal()
                        .is_some_and(|value| value.contains('=')))
            {
                scanned.unknown_flags.push((flag.index, flag.name.into()));
            }
        }
        fs_full_no_spawn(builder);
        unrecognized_arguments_boundary(
            builder,
            model_node,
            &["filesystem"],
            &scanned.unknown_flags,
        );
        if scanned.flags.iter().any(|flag| {
            matches!(flag.name, "--help" | "--version")
                && !scanned
                    .unknown_flags
                    .iter()
                    .any(|(index, _)| *index == flag.index)
        }) {
            return;
        }
        let assurance = if scanned.unknown_flags.is_empty() {
            RequestAssurance::Exact
        } else {
            builder.argument_rejection(model_node, "named-pipe utility may reject these arguments");
            RequestAssurance::Conservative
        };
        let mut names = scanned.operands;
        if self.mknod {
            if !matches!(&names[..], [_, (_, kind)] if kind.as_literal() == Some("p")) {
                crate::models::common::boundary(
                    builder,
                    model_node,
                    BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                    BoundaryClass::Unmodeled,
                    &["filesystem"],
                    "mknod device nodes are unmodeled",
                );
                return;
            }
            names.truncate(1);
        }
        for (index, operand) in names {
            let arg = fs_arg_node(builder, ctx, index, operand);
            builder.effect(Effect {
                request_assurance: assurance,
                id: Default::default(),
                operation: Operation::new("filesystem.create"),
                resource: ctx.resolve_fs_word(operand),
                attributes: attrs(&[("fifo", true)]),
                modality: Modality::May,
                realm: ExecutionRealm::Host,
                condition: None,
                execution: Default::default(),
                provenance: vec![arg, model_node],
            });
        }
    }
}
