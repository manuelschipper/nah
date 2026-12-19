use super::{
    REDACTED_SCHEMA_V2, RedactedExecutionSelection, RedactedOccurrenceKind, RedactedPlan,
    RedactedProvenanceKind, RedactedSubjectKind, RedactedValidationError,
};
use crate::effect_interactions::{InteractionOwnerViolation, interaction_owner_violations};
use crate::{
    CausalCardinality, CausalReason, Condition, Modality, ProvenanceRef, RequestAssurance,
};
use std::collections::BTreeSet;

/// Check plan references, ordering, and the evidence required by exact claims across tables.
pub(super) fn check_redacted_plan_references(
    view: &RedactedPlan,
    errors: &mut Vec<RedactedValidationError>,
) {
    let mut require = |valid: bool, context: &str| {
        if !valid {
            errors.push(RedactedValidationError {
                context: context.into(),
            });
        }
    };
    require(view.schema == REDACTED_SCHEMA_V2, "schema");
    let executions = &view.execution_graph.nodes;
    for cut in &view.analysis.command_walk_cuts {
        require(
            cut.span.start < cut.span.end
                && executions
                    .get(cut.execution.0 as usize)
                    .is_some_and(|node| node.subject.kind == RedactedSubjectKind::Shell),
            "analysis.command_walk_cuts",
        );
    }
    let request_selections = crate::execution::exact_request_selections(
        executions.iter().map(|node| node.assurance),
        &view.execution_graph.edges,
    );
    let provenance_count = view.provenance.len();
    let refs_valid =
        |refs: &[ProvenanceRef]| refs.iter().all(|r| (r.0 as usize) < provenance_count);
    let condition_valid =
        |condition: &Option<Condition>| condition.as_ref().is_none_or(|c| c.is_redacted());
    let cardinality_valid = |modality, c: CausalCardinality| {
        c.max.is_none_or(|max| max > 0 && max >= c.min)
            && match modality {
                Modality::May => c.min == 0,
                Modality::MustOnSuccess => c.min > 0,
            }
    };
    let mut ids = BTreeSet::new();
    for effect in &view.effects {
        require(
            effect.request_assurance != RequestAssurance::Exact
                || (request_selections.get(effect.execution.0 as usize) == Some(&true)
                    && !effect.condition.as_ref().is_some_and(Condition::is_widened)
                    && effect.provenance.iter().any(|reference| {
                        view.provenance
                            .get(reference.0 as usize)
                            .is_some_and(|node| {
                                matches!(node.kind, RedactedProvenanceKind::ModelApplication { .. })
                            })
                    })),
            "effect.request_assurance",
        );
        require(
            effect.id.is_well_formed() && ids.insert(&effect.id),
            "effect.id",
        );
        require(
            executions
                .get(effect.execution.0 as usize)
                .is_some_and(|n| n.realm == effect.realm),
            "effect.execution",
        );
        require(refs_valid(&effect.provenance), "effect.provenance");
        require(condition_valid(&effect.condition), "effect.condition");
    }
    for (index, node) in view.provenance.iter().enumerate() {
        require(
            node.antecedents.iter().all(|r| (r.0 as usize) < index),
            "provenance.antecedents",
        );
        if let RedactedProvenanceKind::Execution { node: execution }
        | RedactedProvenanceKind::CaseInsensitiveMatch { execution, .. }
        | RedactedProvenanceKind::SedPosixModeRequest { execution }
        | RedactedProvenanceKind::SedLineEdits { execution, .. } = node.kind
        {
            require(
                (execution as usize) < executions.len(),
                "provenance.execution",
            );
        }
    }
    require(
        (view.execution_graph.entry.0 as usize) < executions.len(),
        "execution_graph.entry",
    );
    let mut incoming = vec![false; executions.len()];
    for (index, node) in executions.iter().enumerate() {
        require(
            node.boundary
                .is_none_or(|r| (r.0 as usize) < view.boundaries.len()),
            "execution.boundary",
        );
        require(refs_valid(&node.evidence), "execution.evidence");
        require(
            node.streams.stdin.is_none() || node.streams.stdin_value.is_none(),
            "execution.stdin",
        );
        if let Some(value) = &node.streams.stdin_value {
            require(refs_valid(&value.provenance), "stdin.provenance");
        }
        for stream in [
            &node.streams.stdin,
            &node.streams.stdout,
            &node.streams.stderr,
        ]
        .into_iter()
        .flatten()
        {
            require((stream.node.0 as usize) < executions.len(), "stream.node");
        }
        if let Some(input) = &node.input {
            require((input.requester.0 as usize) < index, "input.requester");
            if let RedactedExecutionSelection::Search {
                candidates,
                selected,
            } = &input.selection
            {
                require(
                    match selected {
                        Some(index) => candidates
                            .get(*index as usize)
                            .is_some_and(|c| Some(c) == input.selected.as_ref()),
                        None => input.selected.as_ref().is_none_or(|selected| {
                            input.assurance == crate::ExecutionAssurance::Alternatives
                                && candidates.contains(selected)
                        }),
                    },
                    "input.selection",
                );
            }
        }
    }
    for edge in &view.execution_graph.edges {
        require(
            (edge.from.0 as usize) < executions.len() && (edge.to.0 as usize) < executions.len(),
            "execution_edge.reference",
        );
        require(
            if edge.cycle {
                edge.to <= edge.from
            } else {
                edge.to > edge.from
            },
            "execution_edge.order",
        );
        require(refs_valid(&edge.evidence), "execution_edge.evidence");
        if let Some(incoming) = incoming.get_mut(edge.to.0 as usize) {
            *incoming = true;
        }
    }
    for (index, incoming) in incoming.into_iter().enumerate() {
        require(
            index == view.execution_graph.entry.0 as usize || incoming,
            "execution.incoming",
        );
    }
    for boundary in &view.boundaries {
        require(refs_valid(&boundary.provenance), "boundary.provenance");
    }
    for claim in view
        .coverage
        .0
        .values()
        .chain(std::iter::once(&view.causality.coverage))
    {
        require(
            claim
                .gaps
                .iter()
                .all(|r| (r.0 as usize) < view.boundaries.len()),
            "coverage.gaps",
        );
    }
    if let Some(graph) = &view.causality.graph {
        let mut occurrence_ids = BTreeSet::new();
        let mut resource_occurrences = BTreeSet::new();
        let mut widened_occurrences = BTreeSet::new();
        for (index, node) in graph.nodes.iter().enumerate() {
            require(occurrence_ids.insert(&node.id), "occurrence.id");
            if node.condition.as_ref().is_some_and(Condition::is_widened) {
                widened_occurrences.insert(&node.id);
            }
            if matches!(
                node.occurrence,
                RedactedOccurrenceKind::ResourceInteraction { .. }
            ) {
                resource_occurrences.insert(&node.id);
            }
            require(node.order as usize == index, "occurrence.order");
            require(
                cardinality_valid(node.modality, node.cardinality),
                "occurrence.cardinality",
            );
            require(condition_valid(&node.condition), "occurrence.condition");
            require(refs_valid(&node.provenance), "occurrence.provenance");
            require(
                node.execution.is_none_or(|r| {
                    executions
                        .get(r.0 as usize)
                        .is_some_and(|n| n.realm == node.realm)
                }),
                "occurrence.execution",
            );
        }
        for (index, edge) in graph.edges.iter().enumerate() {
            require(
                occurrence_ids.contains(&edge.from) && occurrence_ids.contains(&edge.to),
                "causal_edge.reference",
            );
            require(edge.order as usize == index, "causal_edge.order");
            require(
                edge.assurance != crate::CausalAssurance::Exact
                    || !(edge.condition.as_ref().is_some_and(Condition::is_widened)
                        || widened_occurrences.contains(&edge.from)
                        || widened_occurrences.contains(&edge.to)),
                "causal_edge.assurance",
            );
            require(
                edge.reason != CausalReason::ResourceTransfer
                    || (resource_occurrences.contains(&edge.from)
                        && resource_occurrences.contains(&edge.to)),
                "causal_edge.transfer_endpoint",
            );
            require(
                cardinality_valid(edge.modality, edge.cardinality),
                "causal_edge.cardinality",
            );
            require(condition_valid(&edge.condition), "causal_edge.condition");
            require(refs_valid(&edge.provenance), "causal_edge.provenance");
        }
        check_redacted_interaction_owners(view, graph, errors);
    }
}

/// The redacted graph keeps the effect–interaction relation of its source:
/// each interaction names one effect and agrees with its redacted fields, no
/// effect has two, and a graph without a node-limit loss gives every effect one.
fn check_redacted_interaction_owners(
    view: &RedactedPlan,
    graph: &super::RedactedCausalityGraph,
    errors: &mut Vec<RedactedValidationError>,
) {
    let complete = !crate::declares_causal_node_limit_loss(
        graph.nodes.len(),
        graph.nodes.iter().map(|node| match &node.occurrence {
            RedactedOccurrenceKind::Boundary { limit, .. } => limit.as_deref(),
            _ => None,
        }),
        &view.analysis.limits,
    );
    let owners = graph
        .nodes
        .iter()
        .enumerate()
        .filter_map(|(position, node)| {
            let RedactedOccurrenceKind::ResourceInteraction {
                effect,
                operation,
                resource,
                attributes,
            } = &node.occurrence
            else {
                return None;
            };
            let agrees = view.effects.get(effect.index()).is_some_and(|owner| {
                node.execution == Some(owner.execution)
                    && node.realm == owner.realm
                    && node.modality == owner.modality
                    && node.condition == owner.condition
                    && node.provenance == owner.provenance
                    && *operation == owner.operation
                    && *resource == owner.resource
                    && *attributes == owner.attributes
            });
            Some((position, *effect, agrees))
        });
    for violation in interaction_owner_violations(view.effects.len(), owners, complete) {
        errors.push(RedactedValidationError {
            context: match violation {
                InteractionOwnerViolation::Dangling { .. } => "occurrence.effect",
                InteractionOwnerViolation::Duplicate { .. } => "occurrence.effect_duplicate",
                InteractionOwnerViolation::Mismatch { .. } => "occurrence.effect_mismatch",
                InteractionOwnerViolation::Missing { .. } => "effect.interaction",
            }
            .into(),
        });
    }
}
