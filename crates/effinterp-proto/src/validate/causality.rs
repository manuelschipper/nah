use std::collections::BTreeSet;

use super::ValidationError;
use super::provenance::validate_provenance_refs;
use crate::effect_interactions::{InteractionOwnerViolation, interaction_owner_violations};
use crate::flow::{CausalReason, CausalityGraph, OccurrenceKind, OccurrenceNode};
use crate::plan::Plan;
use crate::{Effect, declares_causal_node_limit_loss};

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
        validate_interaction_owners(plan, graph, errors);
    }
}

/// Each resource interaction names the one effect it is the occurrence of and
/// copies its fields; no effect has two. A graph that kept every node gives
/// every effect one.
fn validate_interaction_owners(
    plan: &Plan,
    graph: &CausalityGraph,
    errors: &mut Vec<ValidationError>,
) {
    let complete = !declares_causal_node_limit_loss(
        graph.nodes.len(),
        graph.nodes.iter().map(|node| match &node.occurrence {
            OccurrenceKind::Boundary { limit, .. } => limit.as_deref(),
            _ => None,
        }),
        &plan.analysis.limits,
    );
    let owners = graph
        .nodes
        .iter()
        .enumerate()
        .filter_map(|(position, node)| {
            let effect = node.occurrence.interaction_effect()?;
            let agrees = plan
                .effects
                .get(effect.index())
                .is_some_and(|owner| interaction_copies_effect(node, owner));
            Some((position, effect, agrees))
        });
    for violation in interaction_owner_violations(plan.effects.len(), owners, complete) {
        errors.push(match violation {
            InteractionOwnerViolation::Dangling { node, effect } => {
                ValidationError::CausalInteractionEffectDangling {
                    node,
                    effect: effect.0,
                }
            }
            InteractionOwnerViolation::Duplicate { node, effect } => {
                ValidationError::CausalInteractionEffectDuplicate {
                    node,
                    effect: effect.0,
                }
            }
            InteractionOwnerViolation::Mismatch { node, effect } => {
                ValidationError::CausalInteractionEffectMismatch {
                    node,
                    effect: effect.0,
                }
            }
            InteractionOwnerViolation::Missing { effect } => {
                ValidationError::CausalInteractionMissing { effect }
            }
        });
    }
}

/// Whether an interaction node carries its effect's execution, realm,
/// modality, condition, provenance, operation, resource and attributes.
fn interaction_copies_effect(node: &OccurrenceNode, effect: &Effect) -> bool {
    node.execution == Some(effect.execution)
        && node.realm == effect.realm
        && node.modality == effect.modality
        && node.condition == effect.condition
        && node.provenance == effect.provenance
        && matches!(
            &node.occurrence,
            OccurrenceKind::ResourceInteraction {
                operation,
                resource,
                attributes,
                ..
            } if operation == &effect.operation
                && resource == &effect.resource
                && attributes == &effect.attributes
        )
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
