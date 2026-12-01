//! The Bitwarden password-manager CLI models a unique item lookup and listings of names.

use super::CREDENTIAL_READ;
use super::credential_cli_args::{CredentialArgs, stated_credential_args};
use super::credential_effects::{
    credential_unmodeled_subcommand, emit_credential_effects, emit_credential_metadata_read,
    mark_explicit_credential_value_read,
};
use super::credential_read_output::credential_read_output_bindings;
use super::credential_resource::named_credential_resource;
use crate::builder::PlanBuilder;
use crate::models::common::{Attrs, fs_full_no_spawn};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::word::Word;
use effinterp_proto::{ProvenanceRef, ResourceExpr};

// Global options of the Bitwarden password-manager CLI that do not change what
// `get` prints. `--quiet` silences the output and `--response` wraps it.
const BW_VALUES: &[&str] = &["--session"];
const BW_SWITCHES: &[&str] = &[
    "--raw",
    "--pretty",
    "--response",
    "--nointeraction",
    "--cleanexit",
];

pub(super) struct Bitwarden;
impl CommandModel for Bitwarden {
    fn domains(&self) -> &'static [&'static str] {
        &["credential", "network", "process"]
    }
    fn id(&self) -> &'static str {
        "credential/bw@v0"
    }
    fn command_names(&self) -> &'static [&'static str] {
        &["bw"]
    }
    fn causal_bindings(&self, _: &[Word]) -> Vec<ModelCausalBinding> {
        credential_read_output_bindings(false)
    }
    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        fs_full_no_spawn(builder);
        let args = CredentialArgs::parse(ctx.argv, BW_VALUES);
        if ["--help", "-h", "--version", "-v", "--quiet"]
            .iter()
            .any(|flag| args.flag(flag).is_some())
            || args.verb(0) == Some("help")
        {
            return;
        }
        // `get password|notes` print that field of the matching item; `get
        // item` prints the whole item, login password included. A search term
        // matching several items fails rather than choosing one.
        if !(args.verb(0) == Some("get")
            && matches!(args.verb(1), Some("password" | "notes" | "item")))
        {
            // Folders, collections and organizations are names; `list items`
            // prints whole items.
            let names = args.verb(0) == Some("list")
                && matches!(
                    args.verb(1),
                    Some("folders" | "collections" | "organizations")
                );
            if !(names
                && emit_credential_metadata_read(
                    builder,
                    ctx,
                    node,
                    Some(2..=2),
                    &[BW_VALUES, &["--search"]].concat(),
                    BW_SWITCHES,
                    true,
                ))
            {
                credential_unmodeled_subcommand(builder, node);
            }
            return;
        }
        let mut attrs = Attrs::new();
        mark_explicit_credential_value_read(&mut attrs);
        let target = named_credential_resource("bitwarden", None, args.operands.get(2));
        let exact = args.operands.len() == 3
            && stated_credential_args(builder, node, ctx.argv, BW_VALUES, BW_SWITCHES)
            && !matches!(target, ResourceExpr::Unresolved { .. });
        if !exact {
            credential_unmodeled_subcommand(builder, node);
        }
        emit_credential_effects(
            builder,
            ctx,
            node,
            CREDENTIAL_READ,
            vec![target],
            attrs,
            exact,
        );
    }
}
