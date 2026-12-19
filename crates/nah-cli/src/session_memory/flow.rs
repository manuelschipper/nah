//! Where content flows within one call, read from the engine's causal graph:
//! which effects' bytes reach which others, an interpreter's program, the
//! call's own output or the network. Only edges that carry content are
//! followed (a value dependency, a transfer, an alias); control, launch and
//! containment edges carry none.
//!
//! When a call evaluates several shell launch candidates (Codex `Bash` on
//! Windows), each candidate keeps its own disjoint `PlanFlow` shifted by its
//! cumulative `effect_offset`, so flows inside any candidate stay intact
//! without crossing between candidates.

use std::collections::{BTreeMap, BTreeSet};

use nah_proto::effinterp_proto::{CausalReason, OccurrenceKind, Plan, Port, ResourceExpr};

enum Node {
    Port { port: Port, execution: Option<u32> },
    Effect { operation: String },
    Other,
}

pub(super) struct PlanFlow {
    effect_offset: usize,
    effect_len: usize,
    nodes: Vec<Node>,
    out: Vec<Vec<usize>>,
    /// The occurrence of each plan effect, where the graph holds one.
    effect_node: Vec<Option<usize>>,
    /// Executions that run a selected program: what reaches their code port
    /// is that program.
    interpreters: BTreeSet<u32>,
    entry: u32,
}

impl PlanFlow {
    pub(super) fn of(plan: &Plan, effect_offset: usize) -> Self {
        Self::from_plan(plan, effect_offset, false)
    }

    fn from_plan(plan: &Plan, effect_offset: usize, stored_content: bool) -> Self {
        let mut flow = PlanFlow {
            effect_offset,
            effect_len: plan.effects.len(),
            nodes: Vec::new(),
            out: Vec::new(),
            effect_node: vec![None; plan.effects.len()],
            interpreters: plan
                .execution_graph
                .nodes
                .iter()
                .enumerate()
                .filter(|(_, node)| node.input.is_some())
                .map(|(index, _)| index as u32)
                .collect(),
            entry: plan.execution_graph.entry.0,
        };
        let Some(graph) = &plan.causality.graph else {
            return flow;
        };
        let ids: BTreeMap<_, _> = graph
            .nodes
            .iter()
            .enumerate()
            .map(|(index, node)| (&node.id, index))
            .collect();
        for node in &graph.nodes {
            let execution = node.execution.map(|execution| execution.0);
            flow.nodes.push(match &node.occurrence {
                OccurrenceKind::Port { port } => Node::Port {
                    port: port.clone(),
                    execution,
                },
                OccurrenceKind::ResourceInteraction {
                    effect, operation, ..
                } => {
                    // A validated plan names an in-range effect, each once.
                    flow.effect_node[effect.index()] = Some(flow.nodes.len());
                    Node::Effect {
                        operation: operation.as_str().to_owned(),
                    }
                }
                _ => Node::Other,
            });
        }
        flow.out = vec![Vec::new(); flow.nodes.len()];
        for edge in &graph.edges {
            let carries_value = matches!(
                edge.reason,
                CausalReason::ValueDependency
                    | CausalReason::ResourceTransfer
                    | CausalReason::Alias
            );
            if (carries_value || stored_content && edge.reason == CausalReason::ResourceTransition)
                && let (Some(&from), Some(&to)) = (ids.get(&edge.from), ids.get(&edge.to))
                && (carries_value
                    || matches!(
                        (&flow.nodes[from], &flow.nodes[to]),
                        (
                            Node::Effect { operation: writer },
                            Node::Effect { operation: reader }
                        ) if matches!(writer.as_str(), "filesystem.write" | "filesystem.create")
                            && reader == "filesystem.read"
                    ))
            {
                flow.out[from].push(to);
            }
        }
        flow
    }

    fn local_index(&self, global_effect: usize) -> Option<usize> {
        let local = global_effect.checked_sub(self.effect_offset)?;
        (local < self.effect_len).then_some(local)
    }

    /// Every occurrence the content of local `effects` reaches, themselves
    /// included.
    fn reached(&self, effects: impl IntoIterator<Item = usize>) -> BTreeSet<usize> {
        let mut seen = BTreeSet::new();
        let mut queue: Vec<usize> = effects
            .into_iter()
            .filter_map(|effect| self.effect_node.get(effect).copied().flatten())
            .collect();
        while let Some(node) = queue.pop() {
            if seen.insert(node) {
                queue.extend(&self.out[node]);
            }
        }
        seen
    }

    /// Whether the content of local effect `source` reaches local effect
    /// `target`, through a pipe or a transfer as well.
    pub(super) fn reaches_local(&self, source: usize, target: usize) -> bool {
        !self.reached_effects_local(&[source], &[target]).is_empty()
    }

    pub(super) fn reaches_program_local(&self, local_effect: usize) -> bool {
        self.reached([local_effect])
            .into_iter()
            .any(|node| match &self.nodes[node] {
                Node::Effect { operation } => operation == "process.code_execution",
                Node::Port {
                    port: Port::Code,
                    execution: Some(execution),
                } => self.interpreters.contains(execution),
                _ => false,
            })
    }

    fn reaches_output_local(&self, local_effect: usize) -> bool {
        self.reached([local_effect]).into_iter().any(|node| {
            matches!(
                &self.nodes[node],
                Node::Port { port: Port::Stdout | Port::Stderr, execution: Some(execution) }
                    if *execution == self.entry
            )
        })
    }

    fn reaches_network_local(&self, local_effects: &[usize]) -> bool {
        if local_effects.is_empty() {
            return false;
        }
        self.reached(local_effects.iter().copied())
            .into_iter()
            .any(|node| match &self.nodes[node] {
                Node::Port {
                    port: Port::HttpRequestBody,
                    ..
                } => true,
                Node::Effect { operation } => {
                    operation.starts_with("network.") && operation != "network.listen"
                }
                _ => false,
            })
    }

    fn reached_effects_local(&self, sources: &[usize], targets: &[usize]) -> Vec<usize> {
        if sources.is_empty() || targets.is_empty() {
            return Vec::new();
        }
        let reached = self.reached(sources.iter().copied());
        targets
            .iter()
            .copied()
            .filter(|target| {
                !sources.contains(target)
                    && self
                        .effect_node
                        .get(*target)
                        .copied()
                        .flatten()
                        .is_some_and(|node| reached.contains(&node))
            })
            .collect()
    }
}

pub(super) struct Flow {
    plans: Vec<PlanFlow>,
}

impl Flow {
    pub(super) fn from_plans(plans: Vec<PlanFlow>) -> Self {
        Self { plans }
    }

    /// The filesystem reads that the graph connects to each write or upload.
    /// A file read can carry the bytes an earlier write stored there.
    pub(super) fn read_sources(plan: &Plan) -> BTreeMap<usize, Vec<&ResourceExpr>> {
        let sinks: Vec<usize> = plan
            .effects
            .iter()
            .enumerate()
            .filter_map(|(index, effect)| {
                matches!(
                    effect.operation.as_str(),
                    "filesystem.write" | "filesystem.create" | "network.upload"
                )
                .then_some(index)
            })
            .collect();
        if sinks.is_empty() {
            return BTreeMap::new();
        }
        let flow = PlanFlow::from_plan(plan, 0, true);
        let mut sources: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for (index, read) in plan.effects.iter().enumerate() {
            if read.operation.as_str() != "filesystem.read" {
                continue;
            }
            for sink in flow.reached_effects_local(&[index], &sinks) {
                let reads = sources.entry(sink).or_default();
                if !reads.contains(&&read.resource) {
                    reads.push(&read.resource);
                }
            }
        }
        sources
    }

    /// Whether the effect's content reaches the call's own output, which
    /// the agent reads.
    pub(super) fn reaches_output(&self, effect: usize) -> bool {
        self.plans.iter().any(|plan| {
            plan.local_index(effect)
                .is_some_and(|local| plan.reaches_output_local(local))
        })
    }

    /// Whether the content of any of `effects` reaches a network send.
    pub(super) fn reaches_network(&self, effects: &[usize]) -> bool {
        self.plans.iter().any(|plan| {
            let local: Vec<usize> = effects
                .iter()
                .filter_map(|&effect| plan.local_index(effect))
                .collect();
            plan.reaches_network_local(&local)
        })
    }

    /// The plan effects among `targets` that the content of any of
    /// `sources` reaches.
    pub(super) fn reached_effects(&self, sources: &[usize], targets: &[usize]) -> Vec<usize> {
        let mut reached = Vec::new();
        for plan in &self.plans {
            let local_sources: Vec<usize> = sources
                .iter()
                .filter_map(|&effect| plan.local_index(effect))
                .collect();
            let local_targets: Vec<usize> = targets
                .iter()
                .filter_map(|&effect| plan.local_index(effect))
                .collect();
            for local in plan.reached_effects_local(&local_sources, &local_targets) {
                reached.push(plan.effect_offset + local);
            }
        }
        reached
    }
}

#[cfg(test)]
mod tests {
    use super::super::CallFacts;

    /// Each exported upload names the file its bytes came from, whatever
    /// order the graph lists two uploads in, even when every field the
    /// interactions copy is equal: the plan names each one's effect.
    #[test]
    fn content_sources_follow_named_interactions_through_reordering() {
        let [plan, exchanged, equal_fields] = effinterp_testkit::two_uploads::two_upload_variants();
        let export = |plan| {
            let mut export = serde_json::json!({});
            CallFacts::export_content_sources(plan, &mut export);
            export["content_sources"].clone()
        };
        let sources = export(&plan);
        let read_paths: Vec<_> = sources
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                (
                    row["effect"].clone(),
                    row["reads"][0]["identity"]["path"].clone(),
                )
            })
            .collect();
        assert_eq!(
            read_paths,
            [
                (serde_json::json!(1), serde_json::json!("/fixture/a")),
                (serde_json::json!(3), serde_json::json!("/fixture/b")),
            ]
        );
        assert_eq!(export(&exchanged), sources);
        assert_eq!(export(&equal_fields), sources);
    }
}
