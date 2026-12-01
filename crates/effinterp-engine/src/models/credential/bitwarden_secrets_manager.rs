//! Bitwarden Secrets Manager certifies a read only for a single named secret and a printing output format.

use super::CREDENTIAL_READ;
use super::credential_cli_args::{
    CredentialArgs, credential_request_args_matching, strict_credential_args,
};
use super::credential_effects::{
    credential_unmodeled_subcommand, emit_credential_effects, mark_explicit_credential_value_read,
};
use super::credential_read_output::{credential_output_prints, credential_read_output_bindings};
use super::credential_resource::named_credential_resource;
use crate::builder::PlanBuilder;
use crate::models::common::{Attrs, fs_full_no_spawn};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::word::Word;
use effinterp_proto::{ProvenanceRef, ResourceExpr};

// Options of the Bitwarden Secrets Manager CLI that do not change which
// secret `secret get` prints. Its `--output none` prints nothing.
const BWS_VALUES: &[&str] = &[
    "--output",
    "-o",
    "--color",
    "--profile",
    "--access-token",
    "-t",
];
const BWS_PRINTING_FORMATS: &[&str] = &["json", "yaml", "env", "table", "tsv"];

pub(super) struct BitwardenSecretsManager;
impl CommandModel for BitwardenSecretsManager {
    fn domains(&self) -> &'static [&'static str] {
        &["credential", "network", "process"]
    }
    fn id(&self) -> &'static str {
        "credential/bws@v0"
    }
    fn command_names(&self) -> &'static [&'static str] {
        &["bws"]
    }
    fn causal_bindings(&self, _: &[Word]) -> Vec<ModelCausalBinding> {
        credential_read_output_bindings(false)
    }
    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        fs_full_no_spawn(builder);
        let args = CredentialArgs::parse(ctx.argv, BWS_VALUES);
        if (args.verb(0), args.verb(1)) != (Some("secret"), Some("get")) {
            credential_unmodeled_subcommand(builder, node);
            return;
        }
        // The routing options stay in the audit and still keep the request inexact.
        let values = &[BWS_VALUES, &["--config-file", "--server-url", "-f", "-u"]].concat();
        let stated =
            credential_request_args_matching(builder, node, ctx.argv, values, &[], |name| {
                name.starts_with("--") && !matches!(name, "--help" | "--version")
            });
        let mut attrs = Attrs::new();
        mark_explicit_credential_value_read(&mut attrs);
        let target =
            named_credential_resource("bitwarden-secrets-manager", None, args.operands.get(2));
        let exact = args.operands.len() == 3
            && strict_credential_args(&stated, BWS_VALUES, &[])
            && credential_output_prints(&args, &["--output", "-o"], |output| {
                BWS_PRINTING_FORMATS.contains(&output)
            })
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
