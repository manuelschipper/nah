use std::collections::{BTreeMap, BTreeSet};

use effinterp_proto::{
    AttrValue, ByteSpan, CausalAssurance, CausalReason, Effect, ExecutionGraph, ExecutionNodeRef,
    Modality, OccurrenceId, OccurrenceKind, Port, ProvenanceNode, ResourceExpr, ResourceIdentity,
    Subject,
};

use super::causal_graph::{
    CausalGraphBuilder, causal_edge_condition, causal_edge_modality, occurrence_origin,
    occurrence_port_key,
};

pub(super) struct ExecutionOccurrences {
    pub(super) code_nodes: Vec<Option<OccurrenceId>>,
    pub(super) argument_nodes: BTreeMap<(u32, u32), (OccurrenceId, OccurrenceId)>,
    pub(super) execution_stream_nodes: BTreeMap<(u32, Port), OccurrenceId>,
}

/// Allocate execution occurrences before effect or stage ports can refer to them.
pub(super) fn record_execution_occurrences(
    graph: &mut CausalGraphBuilder<'_>,
    subject: &Subject,
    execution_graph: &ExecutionGraph,
    effects: &[Effect],
    provenance: &[ProvenanceNode],
) -> ExecutionOccurrences {
    let mut code_nodes = Vec::with_capacity(execution_graph.nodes.len());
    let mut argument_nodes: BTreeMap<(u32, u32), (OccurrenceId, OccurrenceId)> = BTreeMap::new();
    let mut stream_connections = BTreeMap::new();
    for (index, execution) in execution_graph.nodes.iter().enumerate() {
        let execution_ref = ExecutionNodeRef(index as u32);
        // Resolving the target does not prove that this execution is reached.
        let modality = Modality::May;
        let span = execution
            .source_span
            .unwrap_or(ByteSpan { start: 0, end: 0 });
        let node_origin = occurrence_origin(subject, execution_graph, Some(execution_ref));
        let code = graph.add_occurrence(
            node_origin.clone(),
            span,
            format!("execution:{index}:code"),
            OccurrenceKind::Port { port: Port::Code },
            Some(execution_ref),
            execution.realm.clone(),
            modality,
            None,
            execution.evidence.clone(),
        );
        code_nodes.push(code.clone());
        let code_executions: Vec<_> = effects
            .iter()
            .filter(|effect| {
                effect.execution == execution_ref && effect.operation.0 == "process.code_execution"
            })
            .collect();
        for (arg_index, value) in execution.argv.iter().enumerate() {
            let value_node = graph.add_occurrence(
                node_origin.clone(),
                span,
                format!("execution:{index}:argument:{arg_index}:value"),
                OccurrenceKind::Value {
                    value: value.clone(),
                },
                Some(execution_ref),
                execution.realm.clone(),
                modality,
                None,
                execution.evidence.clone(),
            );
            let port_node = graph.add_occurrence(
                node_origin.clone(),
                span,
                format!("execution:{index}:argument:{arg_index}:port"),
                OccurrenceKind::Port {
                    port: Port::Arg(arg_index as u32),
                },
                Some(execution_ref),
                execution.realm.clone(),
                modality,
                None,
                execution.evidence.clone(),
            );
            graph.add_causal_edge(
                value_node.as_ref(),
                port_node.as_ref(),
                CausalReason::Containment,
                CausalAssurance::Conservative,
                modality,
                None,
                execution.evidence.clone(),
            );
            let selects_code = |source: &str| {
                code_executions.iter().any(|effect| {
                    matches!(
                        effect.attributes.get("source"),
                        Some(AttrValue::String(value)) if value == source
                    ) && effect.provenance.iter().any(|reference| {
                        matches!(
                            provenance.get(reference.0 as usize).map(|node| &node.kind),
                            Some(effinterp_proto::ProvenanceKind::Argument { index })
                                if *index == arg_index as u32
                        )
                    })
                })
            };
            // A selected inline program supplies bytes. A filename only
            // controls which file supplies them. Stdin has its own binding.
            let code_dependency = if code_executions.is_empty() || selects_code("argument") {
                Some(CausalReason::ValueDependency)
            } else if selects_code("file") {
                Some(CausalReason::ControlDependency)
            } else {
                None
            };
            if let Some(reason) = code_dependency {
                graph.add_causal_edge(
                    port_node.as_ref(),
                    code.as_ref(),
                    reason,
                    CausalAssurance::Conservative,
                    modality,
                    None,
                    execution.evidence.clone(),
                );
            }
            if let (Some(value_node), Some(port_node)) = (value_node, port_node) {
                argument_nodes.insert((index as u32, arg_index as u32), (value_node, port_node));
            }
        }
    }

    // Nested commands inherit descriptors before the enclosing pipeline is
    // wired. Route inherited stdout through its immediate execution owner so
    // later pipe connections and redirects apply to the nested producer too.
    let mut stdout_parents: BTreeMap<_, _> = execution_graph
        .edges
        .iter()
        .filter(|edge| !edge.cycle)
        .map(|edge| (edge.to.0, edge.from.0))
        .collect();
    let mut disclosure_owners = BTreeSet::new();
    for effect in effects.iter().filter(|effect| {
        effect.operation.0 == "environment.read"
            && matches!(effect.attributes.get("output"), Some(AttrValue::String(output)) if output == "stdout")
    }) {
        let mut execution = effect.execution.0;
        while disclosure_owners.insert(execution) {
            let Some(parent) = stdout_parents.get(&execution) else { break };
            execution = *parent;
        }
    }
    stdout_parents.retain(|execution, _| disclosure_owners.contains(execution));
    let mut required_stream_ports = BTreeSet::new();
    for (index, execution) in execution_graph.nodes.iter().enumerate() {
        if execution.streams.stdin_value.is_some() {
            required_stream_ports.insert((index as u32, Port::Stdin));
        }
        for (local, reference) in [
            (Port::Stdin, execution.streams.stdin.as_ref()),
            (Port::Stdout, execution.streams.stdout.as_ref()),
            (Port::Stderr, execution.streams.stderr.as_ref()),
        ] {
            let Some(reference) = reference else { continue };
            if local == Port::Stdout
                && reference.stream == effinterp_proto::ExecutionStream::Stdout
                && let Some(parent) = stdout_parents.get(&(index as u32))
            {
                required_stream_ports.insert((*parent, Port::Stdout));
            }
            required_stream_ports.insert((index as u32, local));
            required_stream_ports
                .insert((reference.node.0, execution_stream_port(reference.stream)));
        }
    }
    let mut execution_stream_nodes = BTreeMap::new();
    for (execution_index, port) in required_stream_ports {
        let Some(execution) = execution_graph.nodes.get(execution_index as usize) else {
            continue;
        };
        let execution_ref = ExecutionNodeRef(execution_index);
        // Resolving the target does not prove that this execution is reached.
        let modality = Modality::May;
        let id = graph.add_occurrence(
            occurrence_origin(subject, execution_graph, Some(execution_ref)),
            execution
                .source_span
                .unwrap_or(ByteSpan { start: 0, end: 0 }),
            format!(
                "execution:{execution_index}:stream:{}",
                occurrence_port_key(&port)
            ),
            OccurrenceKind::Port { port: port.clone() },
            Some(execution_ref),
            execution.realm.clone(),
            modality,
            None,
            execution.evidence.clone(),
        );
        if let Some(id) = id {
            execution_stream_nodes.insert((execution_index, port), id);
        }
    }
    for (index, execution) in execution_graph.nodes.iter().enumerate() {
        let Some(value) = &execution.streams.stdin_value else {
            continue;
        };
        let execution_ref = ExecutionNodeRef(index as u32);
        // Resolving the target does not prove that this execution is reached.
        let modality = Modality::May;
        let value_node = graph.add_occurrence(
            occurrence_origin(subject, execution_graph, Some(execution_ref)),
            graph.provenance_span(&value.provenance),
            format!("execution:{index}:stdin:value"),
            OccurrenceKind::Value {
                value: value.value.clone(),
            },
            Some(execution_ref),
            execution.realm.clone(),
            modality,
            None,
            value.provenance.clone(),
        );
        let stdin_node = execution_stream_nodes.get(&(index as u32, Port::Stdin));
        graph.add_causal_edge(
            value_node.as_ref(),
            stdin_node,
            CausalReason::Containment,
            CausalAssurance::Conservative,
            modality,
            None,
            value.provenance.clone(),
        );
    }
    for (index, execution) in execution_graph.nodes.iter().enumerate() {
        for (local, reference) in [
            (Port::Stdin, execution.streams.stdin.as_ref()),
            (Port::Stdout, execution.streams.stdout.as_ref()),
            (Port::Stderr, execution.streams.stderr.as_ref()),
        ] {
            let Some(reference) = reference else { continue };
            let local_id = execution_stream_nodes.get(&(index as u32, local.clone()));
            let remote_execution = if local == Port::Stdout
                && reference.stream == effinterp_proto::ExecutionStream::Stdout
            {
                stdout_parents
                    .get(&(index as u32))
                    .copied()
                    .unwrap_or(reference.node.0)
            } else {
                reference.node.0
            };
            let remote_id = execution_stream_nodes
                .get(&(remote_execution, execution_stream_port(reference.stream)));
            let (from, to) = if local == Port::Stdin {
                (remote_id, local_id)
            } else {
                (local_id, remote_id)
            };
            if let (Some(from), Some(to)) = (from, to) {
                let (evidence, exact) = stream_connections
                    .entry((from.clone(), to.clone()))
                    .or_insert_with(|| (Vec::new(), true));
                evidence.extend(execution.evidence.iter().copied());
                *exact &= execution.assurance == effinterp_proto::ExecutionAssurance::Exact
                    && execution_graph.nodes[remote_execution as usize].assurance
                        == effinterp_proto::ExecutionAssurance::Exact;
            }
        }
    }
    for ((from, to), (mut evidence, exact)) in stream_connections {
        evidence.sort_unstable();
        evidence.dedup();
        graph.add_causal_edge(
            Some(&from),
            Some(&to),
            CausalReason::ValueDependency,
            if exact {
                CausalAssurance::Exact
            } else {
                CausalAssurance::Conservative
            },
            Modality::May,
            None,
            evidence,
        );
    }

    ExecutionOccurrences {
        code_nodes,
        argument_nodes,
        execution_stream_nodes,
    }
}

/// Link a spawn to interpretation within the same execution, even when the resources differ.
pub(super) fn add_spawn_interpretation_edges(
    graph: &mut CausalGraphBuilder<'_>,
    effects: &[Effect],
    effect_nodes: &[Option<OccurrenceId>],
) {
    // A program's spawn is what makes it interpret its code, so within one
    // execution the two occurrences are ordered. Keyed on the execution node
    // rather than on the resource identity, which the spawn carries with an
    // argv the interpretation does not.
    let mut interpretations: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    for (index, effect) in effects.iter().enumerate() {
        if effect.operation.as_str() == "process.code_execution" {
            interpretations
                .entry(effect.execution.0)
                .or_default()
                .push(index);
        }
    }
    for (spawn, effect) in effects.iter().enumerate() {
        if effect.operation.as_str() != "process.exec" {
            continue;
        }
        for &interpretation in interpretations
            .get(&effect.execution.0)
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            graph.add_causal_edge(
                effect_nodes.get(spawn).and_then(Option::as_ref),
                effect_nodes.get(interpretation).and_then(Option::as_ref),
                CausalReason::ControlDependency,
                CausalAssurance::Conservative,
                causal_edge_modality(effect.modality, effects[interpretation].modality),
                causal_edge_condition(
                    effect.condition.as_ref(),
                    effects[interpretation].condition.as_ref(),
                ),
                effects[interpretation].provenance.clone(),
            );
        }
    }
}

/// Link selected-file code and launches using the executions and occurrences already recorded.
pub(super) fn add_execution_source_and_launch_edges(
    graph: &mut CausalGraphBuilder<'_>,
    execution_graph: &ExecutionGraph,
    execution_occurrences: &ExecutionOccurrences,
    effects: &[Effect],
    effect_nodes: &[Option<OccurrenceId>],
) {
    let ExecutionOccurrences {
        code_nodes,
        argument_nodes,
        ..
    } = execution_occurrences;
    // A selected file supplies code to its direct execution. Its raw content
    // identity belongs to the input; causal edges connect the read and effects.
    for (index, execution) in execution_graph.nodes.iter().enumerate() {
        let Some(input) = &execution.input else {
            continue;
        };
        if !matches!(
            input.content,
            effinterp_proto::ExecutionContent::Observed { .. }
                | effinterp_proto::ExecutionContent::Predicted { .. }
        ) {
            continue;
        }
        let Some(path) = execution.selected_source_path() else {
            continue;
        };
        let resource = ResourceExpr::Concrete {
            identity: effinterp_proto::ResourceIdentity::FsPath {
                path: path.to_string(),
            },
        };
        let code = code_nodes.get(index).and_then(Option::as_ref);
        for (effect_index, effect) in effects.iter().enumerate() {
            if effect.execution != input.requester {
                continue;
            }
            let effect_node = effect_nodes.get(effect_index).and_then(Option::as_ref);
            let same_site = !effect.provenance.is_empty()
                && effect
                    .provenance
                    .iter()
                    .all(|reference| execution.evidence.contains(reference));
            if effect.operation.as_str() == "filesystem.read" && effect.resource == resource {
                graph.add_causal_edge(
                    effect_node,
                    code,
                    CausalReason::ValueDependency,
                    CausalAssurance::Conservative,
                    effect.modality,
                    effect.condition.clone(),
                    effect.provenance.clone(),
                );
            } else if effect.operation.as_str() == "process.code_execution"
                && (same_site
                    || (execution.evidence.is_empty()
                        && effect.resource
                            == (ResourceExpr::Concrete {
                                identity: crate::paths::executable_identity(
                                    &input.requester_component,
                                    None,
                                ),
                            })))
            {
                graph.add_causal_edge(
                    code,
                    effect_node,
                    CausalReason::ControlDependency,
                    CausalAssurance::Conservative,
                    effect.modality,
                    effect.condition.clone(),
                    effect.provenance.clone(),
                );
            }
        }
    }

    for edge in &execution_graph.edges {
        let from = code_nodes
            .get(edge.from.0 as usize)
            .and_then(Option::as_ref);
        let to = code_nodes.get(edge.to.0 as usize).and_then(Option::as_ref);
        let modality = Modality::May;
        graph.add_causal_edge(
            from,
            to,
            CausalReason::Launch,
            CausalAssurance::Conservative,
            modality,
            None,
            edge.evidence.clone(),
        );
        let Some(target) = execution_graph.nodes.get(edge.to.0 as usize) else {
            continue;
        };
        for (effect_index, effect) in effects.iter().enumerate() {
            if effect.execution == edge.from && launch_effect_matches(effect, target) {
                graph.add_causal_edge(
                    effect_nodes.get(effect_index).and_then(Option::as_ref),
                    to,
                    CausalReason::Launch,
                    CausalAssurance::Conservative,
                    causal_edge_modality(effect.modality, modality),
                    effect.condition.clone(),
                    edge.evidence.clone(),
                );
                if let ResourceExpr::Concrete {
                    identity: ResourceIdentity::Process { argv, .. },
                } = &effect.resource
                {
                    for (arg_index, value) in argv.iter().enumerate() {
                        if target.argv.get(arg_index + 1) == Some(value) {
                            graph.add_causal_edge(
                                effect_nodes.get(effect_index).and_then(Option::as_ref),
                                argument_nodes
                                    .get(&(edge.to.0, (arg_index + 1) as u32))
                                    .map(|(_, port)| port),
                                CausalReason::Containment,
                                CausalAssurance::Conservative,
                                causal_edge_modality(effect.modality, modality),
                                effect.condition.clone(),
                                edge.evidence.clone(),
                            );
                        }
                    }
                }
            }
        }
    }
}

fn launch_effect_matches(effect: &Effect, target: &effinterp_proto::ExecutionNode) -> bool {
    use effinterp_proto::{ResourceIdentity, Subject};
    match (&effect.resource, &target.subject) {
        (
            ResourceExpr::Concrete {
                identity: ResourceIdentity::Process { executable, .. },
            },
            Subject::Exec { argv, .. },
        ) => argv.first().is_some_and(|value| {
            value == executable || value.rsplit('/').next() == executable.rsplit('/').next()
        }),
        (
            ResourceExpr::Concrete {
                identity:
                    ResourceIdentity::Container {
                        runtime,
                        name,
                        image,
                        ..
                    },
            },
            _,
        ) => matches!(
            &target.realm,
            effinterp_proto::ExecutionRealm::Container { runtime: target_runtime, name: target_name }
                if target_runtime == runtime
                    && (name.as_ref() == Some(target_name) || image.as_ref() == Some(target_name))
        ),
        _ => false,
    }
}

fn execution_stream_port(stream: effinterp_proto::ExecutionStream) -> Port {
    match stream {
        effinterp_proto::ExecutionStream::Stdin => Port::Stdin,
        effinterp_proto::ExecutionStream::Stdout => Port::Stdout,
        effinterp_proto::ExecutionStream::Stderr => Port::Stderr,
    }
}
