//! An audited credential request adds exact evidence alongside conservative effects.

use super::credential_cli_args::{CredentialArgs, strict_credential_args};
use super::{
    CREDENTIAL_DELETE, CREDENTIAL_DELETE_REQUEST, CREDENTIAL_READ, CREDENTIAL_READ_REQUEST,
};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{Attrs, arg_node, credential_full};
use crate::value::unresolved_resource;
use crate::word::Word;
use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    Effect, Modality, Operation, ProvenanceRef, ResourceExpr,
};

pub(super) fn credential_flag_attr(attrs: &mut Attrs, name: &str) {
    attrs.insert(name.into(), AttrValue::Bool(true));
    if name == "destroy" {
        attrs.insert("deletion".into(), AttrValue::String("permanent".into()));
    }
}
// A delete the provider documents as reversible, so a reader never has to infer
// the mode from the verb the way it can for `destroy`.
pub(super) fn mark_credential_delete_recoverable(attrs: &mut Attrs) {
    attrs.insert("deletion".into(), AttrValue::String("recoverable".into()));
}
/// Emit a credential verb's conservative effects on `targets`, plus the
/// unresolved provider request. `request_exact` is the caller's certification
/// that the command grammar was fully audited: for a read or delete it adds an
/// Exact, MustOnSuccess `credential.read_request`/`credential.delete_request`
/// for each target. Returns that same certification, which cloud dispatch
/// uses for coverage; it does not report whether a request was emitted.
pub(super) fn emit_credential_effects(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    operation: &str,
    targets: Vec<ResourceExpr>,
    attributes: Attrs,
    request_exact: bool,
) -> bool {
    emit_store_effects(
        builder,
        ctx,
        node,
        operation,
        targets,
        attributes,
        request_exact,
        true,
    )
}
/// `emit_credential_effects` for a store the invocation may reach without a
/// provider request: a local store such as `pass` makes none.
#[allow(clippy::too_many_arguments)]
pub(super) fn emit_store_effects(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    operation: &str,
    targets: Vec<ResourceExpr>,
    attributes: Attrs,
    request_exact: bool,
    network: bool,
) -> bool {
    credential_full(builder);
    builder.declare_coverage(Domain::new("network"), CoverageLevel::Full);
    let mut provenance = vec![node];
    provenance.extend((1..ctx.argv.len()).map(|i| arg_node(builder, ctx, i as u32)));
    for (operation, resource, attributes) in targets
        .into_iter()
        .map(|target| (operation, target, attributes.clone()))
        .chain(network.then(|| {
            (
                "network.request",
                unresolved_resource("network"),
                Attrs::new(),
            )
        }))
    {
        if request_exact {
            let request_operation = match operation {
                CREDENTIAL_READ => Some(CREDENTIAL_READ_REQUEST),
                CREDENTIAL_DELETE => Some(CREDENTIAL_DELETE_REQUEST),
                _ => None,
            };
            if let Some(request_operation) = request_operation {
                builder.effect(Effect {
                    request_assurance: effinterp_proto::RequestAssurance::Exact,
                    id: Default::default(),
                    operation: Operation::new(request_operation),
                    resource: resource.clone(),
                    attributes: attributes.clone(),
                    modality: Modality::MustOnSuccess,
                    realm: effinterp_proto::ExecutionRealm::Host,
                    condition: None,
                    execution: effinterp_proto::ExecutionNodeRef(0),
                    provenance: provenance.clone(),
                });
            }
        }
        builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new(operation),
            resource,
            attributes,
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance: provenance.clone(),
        });
    }
    request_exact
}

/// Emits a reviewed verb that reads names or metadata from the store and never
/// a secret value, and returns whether the invocation is one. It is when it
/// has `words` operands (`None` for a verb outside the reviewed set) and only
/// the options listed, each written once with a
/// literal value: an option Nah did not read never rides on the full claim.
/// A value the CLI would read from a file (AWS `file://`, Azure `@file`) is
/// input Nah does not read. Nothing is emitted otherwise.
pub(super) fn emit_credential_metadata_read(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    words: Option<std::ops::RangeInclusive<usize>>,
    values: &[&str],
    switches: &[&str],
    network: bool,
) -> bool {
    let reviewed = words.is_some_and(|words| {
        words.contains(&CredentialArgs::parse(ctx.argv, values).operands.len())
    }) && strict_credential_args(ctx.argv, values, switches)
        && !ctx.argv.iter().filter_map(Word::as_literal).any(|word| {
            let value = word.split_once('=').map_or(word, |(_, value)| value);
            value.starts_with("file://") || value.starts_with("fileb://") || value.starts_with('@')
        });
    if reviewed {
        // No secret is read: only the provider request remains.
        emit_store_effects(
            builder,
            ctx,
            node,
            CREDENTIAL_READ,
            Vec::new(),
            Attrs::new(),
            false,
            network,
        );
    }
    reviewed
}

pub(super) fn credential_unmodeled_subcommand(builder: &mut PlanBuilder, node: ProvenanceRef) {
    builder.boundary(Boundary {
        reason: BoundaryReason::UNMODELED_SUBCOMMAND,
        class: BoundaryClass::Unmodeled,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: vec![Domain::new("credential"), Domain::new("network")],
        provenance: vec![node],
        limit: None,
        detail: None,
    });
    builder.declare_coverage(Domain::new("credential"), CoverageLevel::Partial);
}

/// Mark a value read the invocation asks for by name, as the cloud secret
/// reads do.
pub(super) fn mark_explicit_credential_value_read(attrs: &mut Attrs) {
    attrs.insert("mode".into(), AttrValue::String("value".into()));
    attrs.insert("workflow".into(), AttrValue::String("ordinary".into()));
    attrs.insert("purpose".into(), AttrValue::String("explicit".into()));
}
