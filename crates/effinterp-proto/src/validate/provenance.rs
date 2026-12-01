use super::ValidationError;
use super::blake3_digest::valid_blake3_digest;
use crate::plan::Plan;
use crate::provenance::{ProvenanceKind, ProvenanceNode, ProvenanceRef};

/// Provenance antecedents must precede the node that names them.
pub(super) fn validate_plan_provenance(plan: &Plan, errors: &mut Vec<ValidationError>) {
    let execution_count = plan.execution_graph.nodes.len() as u32;
    for (i, node) in plan.provenance.iter().enumerate() {
        for a in &node.antecedents {
            if a.0 as usize >= i {
                errors.push(ValidationError::ForwardAntecedent {
                    node: i,
                    antecedent: a.0,
                });
            }
        }
        if let ProvenanceKind::SourceInput { path, digest } = &node.kind
            && (path.is_empty() || !valid_blake3_digest(digest))
        {
            errors.push(ValidationError::InvalidSourceInputProvenance { node: i });
        }
        if let ProvenanceKind::HostObservation { query, outcome } = &node.kind
            && !(crate::valid_observation_query(query)
                && crate::valid_observation_outcome(query, outcome))
        {
            errors.push(ValidationError::InvalidHostObservationProvenance { node: i });
        }
        if let ProvenanceKind::Execution { node: execution }
        | ProvenanceKind::CaseInsensitiveMatch { execution, .. }
        | ProvenanceKind::SedPosixModeRequest { execution }
        | ProvenanceKind::SedLineEdits { execution, .. } = node.kind
            && execution >= execution_count
        {
            errors.push(ValidationError::DanglingExecutionRef {
                context: format!("provenance[{i}]"),
                node: execution,
            });
        }
    }
}

/// Provenance references index the plan's own provenance table.
pub(super) fn validate_provenance_refs(
    provenance: &[ProvenanceNode],
    context: String,
    refs: &[ProvenanceRef],
    errors: &mut Vec<ValidationError>,
) {
    let node_count = provenance.len() as u32;
    for r in refs {
        if r.0 >= node_count {
            errors.push(ValidationError::DanglingProvenanceRef {
                context: context.clone(),
                index: r.0,
            });
        }
    }
}
