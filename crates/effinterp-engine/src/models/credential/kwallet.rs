//! KDE's `kwallet-query` reads, lists or writes the entries of one wallet.

use super::credential_effects::{
    credential_unmodeled_subcommand, emit_printed_local_secret_read, report_unlisted_store_options,
    state_local_store_metadata_read,
};
use super::credential_read_output::credential_read_output_bindings;
use super::credential_resource::{join_credential_path, selected_item_or_store};
use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan};
use crate::models::common::fs_full_no_spawn;
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::word::Word;
use effinterp_proto::ProvenanceRef;

const KWALLET_QUERY_FLAGS: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &[
        "--read-password",
        "-r",
        "--write-password",
        "-w",
        "--folder",
        "-f",
    ],
    known_flags: &[
        "--list-entries",
        "-l",
        "--verbose",
        "-v",
        "--help",
        "--help-all",
        "-h",
    ],
};

pub(super) struct KwalletQuery;
impl CommandModel for KwalletQuery {
    fn domains(&self) -> &'static [&'static str] {
        &["credential", "process"]
    }
    fn id(&self) -> &'static str {
        "credential/kwallet-query@v0"
    }
    fn command_names(&self) -> &'static [&'static str] {
        &["kwallet-query"]
    }
    fn causal_bindings(&self, _: &[Word]) -> Vec<ModelCausalBinding> {
        credential_read_output_bindings(false)
    }
    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        fs_full_no_spawn(builder);
        let args = scan(ctx.argv, &KWALLET_QUERY_FLAGS);
        if args.has(&["--help", "--help-all", "-h"]) {
            return;
        }
        let read = args.value_of(&["--read-password", "-r"]);
        let list = args.has(&["--list-entries", "-l"]);
        // Writing wins over reading, which wins over listing. The tool takes
        // exactly one wallet.
        let [(_, wallet)] = args.operands.as_slice() else {
            credential_unmodeled_subcommand(builder, node);
            return;
        };
        if args.has(&["--write-password", "-w"]) || read.is_none() && !list {
            credential_unmodeled_subcommand(builder, node);
            return;
        }
        report_unlisted_store_options(builder, node, self.domains(), &args.unknown_flags);
        let Some(entry) = read else {
            state_local_store_metadata_read(builder);
            return;
        };
        let item = join_credential_path(args.value_of(&["--folder", "-f"]), Some(entry))
            .unwrap_or_else(|| entry.clone());
        emit_printed_local_secret_read(
            builder,
            ctx,
            node,
            vec![selected_item_or_store("kwallet", Some(wallet), &item)],
        );
    }
}
