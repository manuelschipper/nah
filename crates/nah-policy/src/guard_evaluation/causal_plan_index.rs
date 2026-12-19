use std::collections::BTreeMap;

use nah_proto::effinterp_proto::{
    CausalEdge, EffectInteractions, OccurrenceId, OccurrenceNode, Plan,
};

/// Causal graph lookups keep the positions of nodes and edges in the original plan.
pub(super) struct CausalPlanIndex<'a> {
    pub(super) plan: &'a Plan,
    /// Causal nodes by id, with their positions in the plan's causal nodes;
    /// a repeated id resolves to its last node.
    nodes: BTreeMap<&'a OccurrenceId, (usize, &'a OccurrenceNode)>,
    outgoing: BTreeMap<&'a OccurrenceId, Vec<(usize, &'a CausalEdge)>>,
    interactions: EffectInteractions<'a>,
    /// [`nah_proto::effinterp_proto::ExecutionGraph::identified_selections`].
    identified: Vec<bool>,
}

impl<'a> CausalPlanIndex<'a> {
    /// Indexes the causal graph once per guard evaluation.
    pub(super) fn new(plan: &'a Plan) -> Self {
        let mut nodes = BTreeMap::new();
        let mut outgoing = BTreeMap::<_, Vec<_>>::new();
        if let Some(graph) = &plan.causality.graph {
            for (position, node) in graph.nodes.iter().enumerate() {
                nodes.insert(&node.id, (position, node));
            }
            for (position, edge) in graph.edges.iter().enumerate() {
                outgoing
                    .entry(&edge.from)
                    .or_default()
                    .push((position, edge));
            }
        }
        Self {
            plan,
            nodes,
            outgoing,
            interactions: EffectInteractions::of_plan(plan),
            identified: plan.execution_graph.identified_selections(),
        }
    }

    /// Whether the program that requests the effect at `effect` is
    /// established: its execution and every launch above it are exact. An
    /// excuse holds only for such an effect; a named launch may be any
    /// program of its name.
    pub(super) fn effect_program_identified(&self, effect: usize) -> bool {
        self.identified
            .get(self.plan.effects[effect].execution.0 as usize)
            == Some(&true)
    }

    /// The resource interaction the plan names as the effect's at `effect`.
    pub(super) fn effect_interaction(&self, effect: usize) -> Option<&'a OccurrenceNode> {
        self.interactions.node(effect)
    }

    /// Returns outgoing edges in plan order.
    pub(super) fn outgoing_edges(&self, id: &OccurrenceId) -> impl Iterator<Item = &'a CausalEdge> {
        self.positioned_outgoing_edges(id).map(|(_, edge)| edge)
    }

    /// Returns the last node with this occurrence ID.
    pub(super) fn causal_node(&self, id: &OccurrenceId) -> Option<&'a OccurrenceNode> {
        self.positioned_causal_node(id).map(|(_, node)| node)
    }

    /// Each outgoing edge with its position in the plan's causal edges.
    pub(super) fn positioned_outgoing_edges(
        &self,
        id: &OccurrenceId,
    ) -> impl Iterator<Item = (usize, &'a CausalEdge)> {
        self.outgoing.get(id).into_iter().flatten().copied()
    }

    /// The causal node with its position in the plan's causal nodes.
    pub(super) fn positioned_causal_node(
        &self,
        id: &OccurrenceId,
    ) -> Option<(usize, &'a OccurrenceNode)> {
        self.nodes.get(id).copied()
    }
}
