//! An audited credential request adds exact evidence alongside conservative effects.

use super::credential_cli_args::{CredentialArgs, strict_credential_args};
use super::{
    CREDENTIAL_DELETE, CREDENTIAL_DELETE_REQUEST, CREDENTIAL_READ, CREDENTIAL_READ_REQUEST,
};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{Attrs, arg_node, credential_full, unrecognized_arguments_boundary};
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

/// Emits a desktop or system secret store's documented read that prints the
/// stored value of each of `targets` on standard output. Such a store answers
/// over local IPC or from a local file, so no network request is stated.
pub(super) fn emit_printed_local_secret_read(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    targets: Vec<ResourceExpr>,
) {
    let mut attributes = Attrs::from([("output".into(), AttrValue::String("stdout".into()))]);
    mark_explicit_credential_value_read(&mut attributes);
    emit_store_effects(
        builder,
        ctx,
        node,
        CREDENTIAL_READ,
        targets,
        attributes,
        true,
        false,
    );
}

/// States a local secret store's command that prints item names or other
/// metadata and no stored value: it reads no secret and makes no request.
pub(super) fn state_local_store_metadata_read(builder: &mut PlanBuilder) {
    credential_full(builder);
    builder.declare_coverage(Domain::new("network"), CoverageLevel::Full);
}

/// Reports options the tool's documented grammar lacks: the tool may reject
/// them, and the request the other words state stays as it is.
pub(super) fn report_unlisted_store_options(
    builder: &mut PlanBuilder,
    node: ProvenanceRef,
    domains: &[&'static str],
    unknown: &[(u32, String)],
) {
    if !unknown.is_empty() {
        unrecognized_arguments_boundary(builder, node, domains, unknown);
        builder.argument_rejection(node, "the secret store's CLI may reject these options");
    }
}

/// Reports a command of a local secret store's CLI outside the modeled ones
/// that may also change files or the system, as importing a profile does.
pub(super) fn unmodeled_local_store_command(builder: &mut PlanBuilder, node: ProvenanceRef) {
    builder.boundary(Boundary {
        reason: BoundaryReason::UNMODELED_SUBCOMMAND,
        class: BoundaryClass::Unmodeled,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: crate::builder::KNOWN_DOMAINS
            .into_iter()
            .map(Domain::new)
            .collect(),
        provenance: vec![node],
        limit: None,
        detail: None,
    });
}

/// The first argument that is not an option, which names the command of a
/// store CLI whose options each belong to one command.
pub(super) fn first_plain_word(argv: &[Word]) -> Option<&str> {
    argv.iter()
        .skip(1)
        .find(|word| !word.literal_prefix().starts_with('-'))?
        .as_literal()
}
