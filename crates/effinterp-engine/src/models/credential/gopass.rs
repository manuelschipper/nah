//! Gopass entry reads stay conservative while the store root and mounts are unobserved.

use super::CREDENTIAL_READ;
use super::credential_cli_args::CredentialArgs;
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
use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain, ProvenanceRef,
};

pub(super) struct Gopass;
impl CommandModel for Gopass {
    fn domains(&self) -> &'static [&'static str] {
        &["credential", "network", "process"]
    }
    fn id(&self) -> &'static str {
        "credential/gopass@v0"
    }
    fn command_names(&self) -> &'static [&'static str] {
        &["gopass"]
    }
    fn causal_bindings(&self, _: &[Word]) -> Vec<ModelCausalBinding> {
        credential_read_output_bindings(false)
    }
    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        fs_full_no_spawn(builder);
        let args = CredentialArgs::parse(ctx.argv, &[]);
        // `gopass NAME` shows NAME; no gopass command contains a slash.
        let name = match args.verb(0) {
            Some("show") => args.operands.get(1),
            Some(word) if word.contains('/') && ctx.argv.len() == 2 => args.operands.first(),
            _ => None,
        };
        let Some(name) = name else {
            // The tree of entry names, whole or below a prefix.
            if !(matches!(args.verb(0), Some("ls" | "list"))
                && emit_credential_metadata_read(
                    builder,
                    ctx,
                    node,
                    Some(1..=2),
                    &["--limit", "-l"],
                    &["--flat", "-f", "--folders", "-d", "--strip-prefix", "-s"],
                    true,
                ))
            {
                credential_unmodeled_subcommand(builder, node);
            }
            return;
        };
        // Like pass, gopass lists a folder given its name. Its store root and
        // mounts come from its configuration file, which the engine does not
        // read, so no invocation proves the name is an entry.
        builder.boundary_with_coverage(
            Boundary {
                reason: BoundaryReason::ENVIRONMENT_CONFIGURATION,
                class: BoundaryClass::Unresolved,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: vec![Domain::new("credential")],
                provenance: vec![node],
                limit: None,
                detail: Some("gopass stores and mounts come from its unread configuration".into()),
            },
            CoverageLevel::Partial,
        );
        let mut attrs = Attrs::new();
        mark_explicit_credential_value_read(&mut attrs);
        emit_credential_effects(
            builder,
            ctx,
            node,
            CREDENTIAL_READ,
            vec![named_credential_resource("gopass", None, Some(name))],
            attrs,
            false,
        );
    }
}
