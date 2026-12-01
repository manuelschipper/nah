use std::collections::{BTreeMap, BTreeSet};

use effinterp_proto::{
    AttrValue, CausalReason, Effect, ExecutionGraph, Modality, OccurrenceId, OccurrenceKind, Port,
    Subject,
};

use super::causal_graph::{
    CausalGraphBuilder, causal_edge_condition, causal_edge_modality, occurrence_origin,
    occurrence_port_key,
};
use super::effect_occurrences::EffectOccurrences;
use super::execution_causality::ExecutionOccurrences;
use super::{ARGUMENT_OBSERVATION, BindEnd, Flow, FlowStage};

/// Project stage bindings onto occurrences, reusing stream ports only for an owning execution.
#[allow(clippy::too_many_arguments)]
pub(super) fn add_stage_causality(
    graph: &mut CausalGraphBuilder<'_>,
    subject: &Subject,
    execution_graph: &ExecutionGraph,
    execution_occurrences: &mut ExecutionOccurrences,
    effects: &[Effect],
    effect_occurrences: &EffectOccurrences,
    stages: &[FlowStage],
    stage_edges: &[Flow],
) {
    let ExecutionOccurrences {
        code_nodes,
        argument_nodes,
        execution_stream_nodes,
    } = execution_occurrences;
    let EffectOccurrences {
        effect_nodes,
        effect_modalities,
        effect_inputs,
        effect_outputs,
    } = effect_occurrences;
    let mut stage_ports: BTreeMap<(u32, Port), OccurrenceId> = BTreeMap::new();
    for (stage_index, stage) in stages.iter().enumerate() {
        let mut ports = BTreeSet::new();
        let mut observed_arguments = BTreeSet::new();
        for binding in &stage.bindings {
            for end in [&binding.from, &binding.to] {
                if let BindEnd::Port(port) = end {
                    ports.insert(port.clone());
                }
            }
        }
        for edge in stage_edges {
            if edge.from.stage == stage_index as u32 {
                ports.insert(edge.from.port.clone());
            }
            if edge.to.stage == stage_index as u32 {
                ports.insert(edge.to.port.clone());
                if edge.reason.0 == ARGUMENT_OBSERVATION {
                    observed_arguments.insert(edge.to.port.clone());
                }
            }
        }
        let execution = stage.execution.or_else(|| {
            stage
                .effects
                .iter()
                .find_map(|effect| effects.get(*effect as usize).map(|effect| effect.execution))
        });
        let realm = execution
            .and_then(|reference| execution_graph.nodes.get(reference.0 as usize))
            .map(|node| node.realm.clone())
            .unwrap_or_default();
        let span = graph.provenance_span(&stage.provenance);
        for port in ports {
            // Reuse a command's own stream occurrence. Stages without an
            // execution (echo/printf) keep a stage-private port so a
            // redirected write cannot consume the shell's shared stdout.
            let existing = stage.execution.and_then(|reference| match &port {
                // An observed argv value with no modeled consumer ends here.
                // Sharing its port would link it to effects through Code.
                Port::Arg(argument) if !observed_arguments.contains(&port) => argument_nodes
                    .get(&(reference.0, *argument))
                    .map(|(_, port)| port),
                Port::Code => code_nodes
                    .get(reference.0 as usize)
                    .and_then(Option::as_ref),
                Port::Stdin | Port::Stdout | Port::Stderr => {
                    execution_stream_nodes.get(&(reference.0, port.clone()))
                }
                _ => None,
            });
            if let Some(existing) = existing {
                stage_ports.insert((stage_index as u32, port), existing.clone());
                continue;
            }
            let id = graph.add_occurrence(
                occurrence_origin(subject, execution_graph, execution),
                span,
                format!("stage:{stage_index}:port:{}", occurrence_port_key(&port)),
                OccurrenceKind::Port { port: port.clone() },
                execution,
                realm.clone(),
                Modality::May,
                None,
                stage.provenance.clone(),
            );
            if let Some(id) = id {
                // Multiple stages can bind the same execution's descriptors
                // (for example its command and its launcher's socket wiring).
                if let Some(execution) = stage.execution
                    && matches!(port, Port::Stdin | Port::Stdout | Port::Stderr)
                {
                    execution_stream_nodes.insert((execution.0, port.clone()), id.clone());
                }
                stage_ports.insert((stage_index as u32, port), id);
            }
        }
    }

    let binding_node = |stage: u32,
                        end: &BindEnd,
                        stage_ports: &BTreeMap<(u32, Port), OccurrenceId>,
                        effect_nodes: &[Option<OccurrenceId>]| {
        match end {
            BindEnd::Port(port) => stage_ports.get(&(stage, port.clone())).cloned(),
            BindEnd::Effect(effect) => effect_nodes.get(*effect as usize)?.clone(),
        }
    };
    // Socket redirects bind directly to shell streams. Keep that edge instead
    // of routing it through the generic HTTP body port that every network
    // transfer also receives.
    let socket_transfer = |effect: &u32| {
        effects.get(*effect as usize).is_some_and(|effect| {
            matches!(
                effect.operation.0.as_str(),
                "network.download" | "network.upload"
            ) && matches!(
                effect.attributes.get("protocol"),
                Some(AttrValue::String(protocol)) if protocol == "tcp" || protocol == "udp"
            )
        })
    };
    for (stage_index, stage) in stages.iter().enumerate() {
        for binding in &stage.bindings {
            let mut from = binding_node(
                stage_index as u32,
                &binding.from,
                &stage_ports,
                effect_nodes,
            );
            let mut to = binding_node(stage_index as u32, &binding.to, &stage_ports, effect_nodes);
            if let BindEnd::Effect(effect) = &binding.from
                && !(binding.to == BindEnd::Port(Port::Stdin) && socket_transfer(effect))
                && let Some(output) = effect_outputs.get(&(*effect as usize))
            {
                from = Some(output.clone());
            }
            if let BindEnd::Effect(effect) = &binding.to
                && !(matches!(&binding.from, BindEnd::Port(Port::Stdout | Port::Stderr))
                    && socket_transfer(effect))
                && let Some(input) = effect_inputs.get(&(*effect as usize))
            {
                to = Some(input.clone());
            }
            let from_modality = match binding.from {
                BindEnd::Effect(effect) => effect_modalities
                    .get(effect as usize)
                    .copied()
                    .unwrap_or(Modality::May),
                BindEnd::Port(_) => Modality::May,
            };
            let to_modality = match binding.to {
                BindEnd::Effect(effect) => effect_modalities
                    .get(effect as usize)
                    .copied()
                    .unwrap_or(Modality::May),
                BindEnd::Port(_) => Modality::May,
            };
            let from_condition = match binding.from {
                BindEnd::Effect(effect) => effects
                    .get(effect as usize)
                    .and_then(|effect| effect.condition.as_ref()),
                BindEnd::Port(_) => None,
            };
            let to_condition = match binding.to {
                BindEnd::Effect(effect) => effects
                    .get(effect as usize)
                    .and_then(|effect| effect.condition.as_ref()),
                BindEnd::Port(_) => None,
            };
            graph.add_causal_edge(
                from.as_ref(),
                to.as_ref(),
                CausalReason::ValueDependency,
                binding.assurance,
                causal_edge_modality(from_modality, to_modality),
                causal_edge_condition(from_condition, to_condition),
                stage.provenance.clone(),
            );
        }
    }
    for edge in stage_edges {
        graph.add_causal_edge(
            stage_ports.get(&(edge.from.stage, edge.from.port.clone())),
            stage_ports.get(&(edge.to.stage, edge.to.port.clone())),
            CausalReason::ValueDependency,
            edge.assurance,
            Modality::May,
            None,
            edge.provenance.clone(),
        );
    }
}
