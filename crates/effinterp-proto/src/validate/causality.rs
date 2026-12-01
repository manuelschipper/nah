use std::collections::BTreeSet;

use super::ValidationError;
use super::provenance::validate_provenance_refs;
use crate::flow::{CausalReason, OccurrenceKind};
use crate::plan::Plan;

/// Causality resource transfer edges must join resource interactions at both ends.
pub(super) fn validate_causality_graph(plan: &Plan, errors: &mut Vec<ValidationError>) {
    let execution_count = plan.execution_graph.nodes.len() as u32;
    if let Some(graph) = &plan.causality.graph {
        let mut occurrence_ids = BTreeSet::new();
        let mut resource_occurrences = BTreeSet::new();
        let mut widened_occurrences = BTreeSet::new();
        for (i, node) in graph.nodes.iter().enumerate() {
            if node.condition.as_ref().is_some_and(|c| {
                !c.is_valid() || (c.is_widened() && node.modality == crate::Modality::MustOnSuccess)
            }) {
                errors.push(ValidationError::InvalidCondition {
                    context: format!("node[{i}]"),
                });
            }
            if node
                .condition
                .as_ref()
                .is_some_and(crate::Condition::is_widened)
            {
                widened_occurrences.insert(&node.id);
            }
            if !occurrence_ids.insert(node.id.clone()) {
                errors.push(ValidationError::DuplicateOccurrenceId {
                    node: i,
                    id: node.id.0.clone(),
                });
            }
            if matches!(node.occurrence, OccurrenceKind::ResourceInteraction { .. }) {
                resource_occurrences.insert(node.id.clone());
            }
            if node.order != i as u32 {
                errors.push(ValidationError::CausalOrder {
                    context: format!("causality.nodes[{i}]"),
                });
            }
            if !causal_cardinality_is_legal(node.modality, node.cardinality) {
                errors.push(ValidationError::InvalidCausalCardinality {
                    context: format!("causality.nodes[{i}]"),
                });
            }
            if let Some(execution) = node.execution {
                if execution.0 >= execution_count {
                    errors.push(ValidationError::DanglingExecutionRef {
                        context: format!("causality.nodes[{i}]"),
                        node: execution.0,
                    });
                } else if node.realm != plan.execution_graph.nodes[execution.0 as usize].realm {
                    errors.push(ValidationError::CausalRealmMismatch { node: i });
                }
            }
            validate_provenance_refs(
                &plan.provenance,
                format!("causality.nodes[{i}]"),
                &node.provenance,
                errors,
            );
        }
        for (i, edge) in graph.edges.iter().enumerate() {
            if edge.condition.as_ref().is_some_and(|c| {
                !c.is_valid() || (c.is_widened() && edge.modality == crate::Modality::MustOnSuccess)
            }) {
                errors.push(ValidationError::InvalidCondition {
                    context: format!("edge[{i}]"),
                });
            }
            if edge.assurance == crate::CausalAssurance::Exact
                && (edge
                    .condition
                    .as_ref()
                    .is_some_and(crate::Condition::is_widened)
                    || widened_occurrences.contains(&edge.from)
                    || widened_occurrences.contains(&edge.to))
            {
                errors.push(ValidationError::InvalidCondition {
                    context: format!("edge[{i}].assurance"),
                });
            }
            for id in [&edge.from, &edge.to] {
                if !occurrence_ids.contains(id) {
                    errors.push(ValidationError::CausalDanglingOccurrence {
                        edge: i,
                        id: id.0.clone(),
                    });
                }
            }
            if edge.order != i as u32 {
                errors.push(ValidationError::CausalOrder {
                    context: format!("causality.edges[{i}]"),
                });
            }
            if edge.reason == CausalReason::ResourceTransfer
                && !(resource_occurrences.contains(&edge.from)
                    && resource_occurrences.contains(&edge.to))
            {
                errors.push(ValidationError::CausalTransferEndpoint { edge: i });
            }
            if !causal_cardinality_is_legal(edge.modality, edge.cardinality) {
                errors.push(ValidationError::InvalidCausalCardinality {
                    context: format!("causality.edges[{i}]"),
                });
            }
            validate_provenance_refs(
                &plan.provenance,
                format!("causality.edges[{i}]"),
                &edge.provenance,
                errors,
            );
        }
    }
}

fn causal_cardinality_is_legal(
    modality: crate::Modality,
    cardinality: crate::CausalCardinality,
) -> bool {
    if cardinality
        .max
        .is_some_and(|max| cardinality.min > max || max == 0)
    {
        return false;
    }
    match modality {
        crate::Modality::May => cardinality.min == 0,
        crate::Modality::MustOnSuccess => cardinality.min > 0,
    }
}
