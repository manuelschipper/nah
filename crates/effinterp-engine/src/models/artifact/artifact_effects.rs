use effinterp_proto::{
    ArtifactEcosystem, ArtifactReference, Boundary, BoundaryClass, BoundaryReason, BoundaryScope,
    CoverageLevel, Domain, Effect, ExecutionNodeRef, ExecutionRealm, Modality, Operation,
    ProvenanceRef, ResourceExpr, ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{Attrs, arg_effect, arg_node};
use crate::value::unresolved_resource;

/// Preserve the caller's spelling of a literal artifact field.
pub(super) fn literal_artifact_field(value: &str) -> ResourceExpr {
    ResourceExpr::Literal {
        value: value.into(),
    }
}

/// Use an unresolved artifact expression when the artifact identity is unavailable.
pub(in crate::models) fn unresolved_artifact() -> ResourceExpr {
    unresolved_resource("artifact")
}

/// Record an invocation gap and mark every affected artifact model domain partial.
pub(in crate::models) fn artifact_boundary(
    builder: &mut PlanBuilder,
    node: ProvenanceRef,
    domains: &[&str],
    reason: BoundaryReason,
    detail: &str,
) {
    artifact_scoped_boundary(
        builder,
        node,
        domains,
        reason,
        BoundaryScope::Invocation,
        detail,
    );
}

/// A gap in what the registry, its configuration, or a package's own scripts
/// do once the invocation runs, rather than in the invocation's own input.
pub(in crate::models) fn artifact_environment_boundary(
    builder: &mut PlanBuilder,
    node: ProvenanceRef,
    domains: &[&str],
    reason: BoundaryReason,
    detail: &str,
) {
    artifact_scoped_boundary(
        builder,
        node,
        domains,
        reason,
        BoundaryScope::Environment,
        detail,
    );
}

/// Record the artifact model gap at the scope selected by the caller.
pub(super) fn artifact_scoped_boundary(
    builder: &mut PlanBuilder,
    node: ProvenanceRef,
    domains: &[&str],
    reason: BoundaryReason,
    scope: BoundaryScope,
    detail: &str,
) {
    builder.boundary(Boundary {
        reason,
        class: BoundaryClass::Unmodeled,
        scope,
        affected_resource: None,
        callee: None,
        domains: domains.iter().map(|domain| Domain::new(*domain)).collect(),
        provenance: vec![node],
        limit: None,
        detail: Some(detail.into()),
    });
    for domain in domains {
        builder.declare_coverage(Domain::new(*domain), CoverageLevel::Partial);
    }
}

/// Assemble an artifact identity while preserving uncertainty in each of its fields.
pub(super) fn artifact_resource(
    ecosystem: ArtifactEcosystem,
    endpoint: ResourceExpr,
    name: ResourceExpr,
    reference: ArtifactReference,
) -> ResourceExpr {
    ResourceExpr::Concrete {
        identity: ResourceIdentity::Artifact {
            ecosystem,
            endpoint: Box::new(endpoint),
            name: Box::new(name),
            reference: Box::new(reference),
        },
    }
}

/// Emit an artifact mutation and its transport effects. Request evidence is emitted first.
#[allow(clippy::too_many_arguments)]
pub(in crate::models) fn emit_artifact_mutation(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    manifest: Option<ProvenanceRef>,
    index: usize,
    operation: &str,
    resource: ResourceExpr,
    attrs: Attrs,
    request: Option<effinterp_proto::RequestAssurance>,
) {
    let endpoint = match &resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::Artifact { endpoint, .. },
        } => match endpoint.as_ref() {
            ResourceExpr::Literal { value } => {
                crate::models::net::parse_network_endpoint_operand(value)
                    .map(|identity| ResourceExpr::Concrete { identity })
            }
            _ => None,
        },
        _ => None,
    };
    let arg = arg_node(builder, ctx, index as u32);
    // The model node stays beside the manifest node that supplied the package
    // identity: the builder establishes a request only from a model's own
    // provenance.
    let provenance = [arg, node].into_iter().chain(manifest).collect::<Vec<_>>();
    let request_operation = match operation {
        "artifact.publish" => Some("artifact.publish_request"),
        "artifact.delete" => Some("artifact.remove_request"),
        _ => None,
    };
    if let Some(request_assurance) = request {
        let Some(request_operation) = request_operation else {
            return;
        };
        builder.effect(Effect {
            request_assurance,
            id: Default::default(),
            operation: Operation::new(request_operation),
            resource: resource.clone(),
            attributes: attrs.clone(),
            modality: Modality::MustOnSuccess,
            realm: ExecutionRealm::Host,
            condition: None,
            execution: ExecutionNodeRef(0),
            provenance: provenance.clone(),
        });
    }
    builder.effect(Effect {
        request_assurance: effinterp_proto::RequestAssurance::Conservative,
        id: Default::default(),
        operation: Operation::new(operation),
        resource,
        attributes: attrs,
        modality: Modality::May,
        realm: ExecutionRealm::Host,
        condition: None,
        execution: ExecutionNodeRef(0),
        provenance,
    });
    arg_effect(
        builder,
        ctx,
        manifest.unwrap_or(node),
        index as u32,
        "network.upload",
        endpoint.unwrap_or(unresolved_resource("network")),
        Attrs::new(),
    );
    builder.declare_coverage(Domain::new("artifact"), CoverageLevel::Full);
    artifact_environment_boundary(
        builder,
        node,
        &["network", "filesystem"],
        BoundaryReason::ENVIRONMENT_CONFIGURATION,
        "publication authentication, configuration and transport details are unmodeled",
    );
}
