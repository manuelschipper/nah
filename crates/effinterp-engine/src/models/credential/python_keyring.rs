//! Python's `keyring` command reads the system keyring its configuration selects, also as `python -m keyring`.

use super::credential_effects::{
    credential_unmodeled_subcommand, emit_printed_local_secret_read, report_unlisted_store_options,
    state_local_store_metadata_read,
};
use super::credential_read_output::credential_read_output_bindings;
use super::credential_resource::{join_credential_path, selected_item_or_store};
use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, argparse_dashed_positional, scan};
use crate::models::common::fs_full_no_spawn;
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::word::Word;
use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain, ProvenanceRef,
};

// argparse accepts an unambiguous prefix of a long option.
const KEYRING_FLAGS: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: true,
    value_flags: &[
        "--keyring-path",
        "-p",
        "--keyring-backend",
        "-b",
        "--mode",
        "--output",
        "--print-completion",
    ],
    known_flags: &["--list-backends", "--disable", "--help", "-h"],
};

pub(super) struct PythonKeyring;
impl CommandModel for PythonKeyring {
    fn domains(&self) -> &'static [&'static str] {
        &["credential", "process"]
    }
    fn id(&self) -> &'static str {
        "credential/keyring@v0"
    }
    fn command_names(&self) -> &'static [&'static str] {
        &["keyring"]
    }
    fn causal_bindings(&self, _: &[Word]) -> Vec<ModelCausalBinding> {
        credential_read_output_bindings(false)
    }
    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        fs_full_no_spawn(builder);
        let mut args = scan(ctx.argv, &KEYRING_FLAGS);
        // A service or user name may start with a dash.
        args.unknown_flags.retain(|(index, _)| {
            let word = &ctx.argv[*index as usize];
            let positional = word.as_literal().is_some_and(argparse_dashed_positional);
            if positional {
                args.operands.push((*index, word));
            }
            !positional
        });
        args.operands.sort_by_key(|(index, _)| *index);
        // These print and exit before any operation runs.
        if args.has(&["--help", "-h", "--print-completion", "--list-backends"]) {
            state_local_store_metadata_read(builder);
            return;
        }
        let operands: Vec<_> = args.operands.iter().map(|(_, word)| *word).collect();
        let operation = operands.first().and_then(|word| word.as_literal());
        if operation == Some("diagnose") && !args.has(&["--disable"]) {
            state_local_store_metadata_read(builder);
            return;
        }
        // `--mode creds` finds the user name itself and prints it above the
        // password; every other `get` requires one.
        let finds_username = args
            .value_of(&["--mode"])
            .is_some_and(|mode| mode.as_literal() != Some("password"));
        let complete = match operands.len() {
            2 => finds_username || operands[1].as_literal().is_none(),
            3 => true,
            _ => false,
        };
        // `set` and `del` print nothing stored, and `--disable` writes the
        // configuration.
        if operation != Some("get") || args.has(&["--disable"]) || !complete {
            credential_unmodeled_subcommand(builder, node);
            return;
        }
        report_unlisted_store_options(builder, node, self.domains(), &args.unknown_flags);
        if args.has(&["--keyring-path", "-p", "--keyring-backend", "-b"]) {
            // The named backend is Python code, which the request then asks.
            builder.boundary_with_coverage(
                Boundary {
                    reason: BoundaryReason::PARTIAL_ANALYSIS,
                    class: BoundaryClass::Unresolved,
                    scope: BoundaryScope::Invocation,
                    affected_resource: None,
                    callee: None,
                    domains: vec![Domain::new("process")],
                    provenance: vec![node],
                    limit: None,
                    detail: Some("keyring imports the backend the options name".into()),
                },
                CoverageLevel::Partial,
            );
        }
        let item = join_credential_path(Some(operands[1]), operands.get(2).copied())
            .unwrap_or_else(|| operands[1].clone());
        emit_printed_local_secret_read(
            builder,
            ctx,
            node,
            vec![selected_item_or_store("python-keyring", None, &item)],
        );
    }
}
