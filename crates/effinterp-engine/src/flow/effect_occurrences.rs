use std::collections::BTreeMap;

use effinterp_proto::{
    Boundary, CausalAssurance, CausalReason, Effect, EffectRef, ExecutionGraph, ExecutionRealm,
    Modality, OccurrenceId, OccurrenceKind, Port, Subject,
};

use super::causal_graph::{CausalGraphBuilder, occurrence_origin, occurrence_port_key};
use super::execution_causality::ExecutionOccurrences;

pub(super) struct EffectOccurrences {
    pub(super) effect_nodes: Vec<Option<OccurrenceId>>,
    pub(super) effect_modalities: Vec<Modality>,
    pub(super) effect_inputs: BTreeMap<usize, OccurrenceId>,
    pub(super) effect_outputs: BTreeMap<usize, OccurrenceId>,
}

/// Keep graph-limit refusals in their original effect slots so stage bindings stay indexed.
/// Each interaction names its effect's slot, which is its index in the final
/// plan's `effects`: the builder publishes this list unreordered.
pub(super) fn record_effect_occurrences(
    graph: &mut CausalGraphBuilder<'_>,
    subject: &Subject,
    execution_graph: &ExecutionGraph,
    execution_occurrences: &ExecutionOccurrences,
    effects: &[Effect],
    boundaries: &[Boundary],
) -> EffectOccurrences {
    let ExecutionOccurrences {
        code_nodes,
        argument_nodes,
        ..
    } = execution_occurrences;
    let mut effect_nodes = Vec::with_capacity(effects.len());
    let mut effect_modalities = Vec::with_capacity(effects.len());
    let mut effect_inputs: BTreeMap<usize, OccurrenceId> = BTreeMap::new();
    let mut effect_outputs: BTreeMap<usize, OccurrenceId> = BTreeMap::new();
    for (index, effect) in effects.iter().enumerate() {
        let span = graph.provenance_span(&effect.provenance);
        let node_origin = occurrence_origin(subject, execution_graph, Some(effect.execution));
        let node = graph.add_occurrence(
            node_origin.clone(),
            span,
            format!("resource_interaction:{}", effect.operation.0),
            OccurrenceKind::ResourceInteraction {
                effect: EffectRef(index as u32),
                operation: effect.operation.clone(),
                resource: effect.resource.clone(),
                attributes: effect.attributes.clone(),
            },
            Some(effect.execution),
            effect.realm.clone(),
            effect.modality,
            effect.condition.clone(),
            effect.provenance.clone(),
        );
        if let Some(code) = code_nodes
            .get(effect.execution.0 as usize)
            .and_then(Option::as_ref)
        {
            graph.add_causal_edge(
                Some(code),
                node.as_ref(),
                CausalReason::ControlDependency,
                CausalAssurance::Conservative,
                effect.modality,
                effect.condition.clone(),
                effect.provenance.clone(),
            );
        }
        let typed_port = match effect.operation.0.as_str() {
            "network.upload" => Some((Port::HttpRequestBody, true)),
            operation if operation.starts_with("network.") => Some((Port::HttpResponseBody, false)),
            "database.read" => Some((Port::SqlResult, false)),
            operation if operation.starts_with("database.") => Some((Port::SqlInput, true)),
            _ => None,
        };
        if let Some((port, input)) = typed_port {
            let port_node = graph.add_occurrence(
                node_origin,
                span,
                format!(
                    "resource_interaction:{}:port:{}",
                    effect.operation.0,
                    occurrence_port_key(&port)
                ),
                OccurrenceKind::Port { port },
                Some(effect.execution),
                effect.realm.clone(),
                effect.modality,
                effect.condition.clone(),
                effect.provenance.clone(),
            );
            if input {
                graph.add_causal_edge(
                    port_node.as_ref(),
                    node.as_ref(),
                    CausalReason::ValueDependency,
                    if matches!(
                        effect.operation.as_str(),
                        "network.upload" | "network.download" | "network.request"
                    ) && execution_graph.nodes[effect.execution.0 as usize].assurance
                        == effinterp_proto::ExecutionAssurance::Exact
                    {
                        CausalAssurance::Exact
                    } else {
                        CausalAssurance::Conservative
                    },
                    effect.modality,
                    effect.condition.clone(),
                    effect.provenance.clone(),
                );
                if let Some(port_node) = port_node {
                    for ((execution, _), (_, argument_port)) in argument_nodes {
                        if *execution == effect.execution.0 {
                            graph.add_causal_edge(
                                Some(argument_port),
                                Some(&port_node),
                                CausalReason::ValueDependency,
                                CausalAssurance::Conservative,
                                effect.modality,
                                effect.condition.clone(),
                                effect.provenance.clone(),
                            );
                        }
                    }
                    effect_inputs.insert(index, port_node);
                }
            } else {
                graph.add_causal_edge(
                    node.as_ref(),
                    port_node.as_ref(),
                    CausalReason::ValueDependency,
                    if matches!(
                        effect.operation.as_str(),
                        "network.upload" | "network.download" | "network.request"
                    ) && execution_graph.nodes[effect.execution.0 as usize].assurance
                        == effinterp_proto::ExecutionAssurance::Exact
                    {
                        CausalAssurance::Exact
                    } else {
                        CausalAssurance::Conservative
                    },
                    effect.modality,
                    effect.condition.clone(),
                    effect.provenance.clone(),
                );
                if let Some(port_node) = port_node {
                    effect_outputs.insert(index, port_node);
                }
            }
        }
        effect_nodes.push(node);
        effect_modalities.push(effect.modality);
    }

    for (index, boundary) in boundaries.iter().enumerate() {
        let span = graph.provenance_span(&boundary.provenance);
        graph.add_occurrence(
            occurrence_origin(subject, execution_graph, None),
            span,
            format!("boundary:{}:{index}", boundary.reason.as_str()),
            OccurrenceKind::Boundary {
                reason: boundary.reason.clone(),
                limit: boundary.limit.clone(),
                detail: boundary.detail.clone(),
            },
            None,
            ExecutionRealm::Host,
            Modality::May,
            None,
            boundary.provenance.clone(),
        );
    }

    EffectOccurrences {
        effect_nodes,
        effect_modalities,
        effect_inputs,
        effect_outputs,
    }
}
