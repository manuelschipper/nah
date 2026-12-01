use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain, ProvenanceRef,
};

use crate::builder::{KNOWN_DOMAINS, PlanBuilder};

/// An unmodeled command leaves process coverage partial and its downstream domains uncovered.
pub(crate) fn unmodeled(builder: &mut PlanBuilder, arg0: ProvenanceRef, detail: &str) {
    command_boundary(
        builder,
        arg0,
        BoundaryReason::UNMODELED_COMMAND,
        BoundaryClass::Unmodeled,
        &KNOWN_DOMAINS,
        detail,
    );
}

/// Record an invocation boundary and attach it to uncertain execution for the same command.
pub(super) fn command_boundary(
    builder: &mut PlanBuilder,
    arg0: ProvenanceRef,
    reason: BoundaryReason,
    class: BoundaryClass,
    domains: &[&str],
    detail: &str,
) {
    // The unresolved or unmodeled head leaves process partially covered.
    // Any other named domain received no downstream analysis.
    builder.declare_coverage(Domain::new("process"), CoverageLevel::Partial);
    for domain in domains {
        if *domain != "process" {
            builder.declare_coverage(Domain::new(*domain), CoverageLevel::None);
        }
    }
    let boundary = builder.boundary(Boundary {
        reason,
        class,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: domains
            .iter()
            .copied()
            .chain(["dataflow"])
            .map(Domain::new)
            .collect(),
        provenance: vec![arg0],
        limit: None,
        detail: Some(detail.to_string()),
    });
    builder.attach_boundary_to_uncertain_execution(boundary);
}
