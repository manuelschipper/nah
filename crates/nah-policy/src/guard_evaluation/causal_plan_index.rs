use std::collections::BTreeMap;

use nah_proto::effinterp_proto::{CausalEdge, OccurrenceId, OccurrenceNode, Plan};

/// Causal graph lookups keep the positions of nodes and edges in the original plan.
pub(super) struct CausalPlanIndex<'a> {
    pub(super) plan: &'a Plan,
    /// Causal nodes by id, with their positions in the plan's causal nodes;
    /// a repeated id resolves to its last node.
    nodes: BTreeMap<&'a OccurrenceId, (usize, &'a OccurrenceNode)>,
    outgoing: BTreeMap<&'a OccurrenceId, Vec<(usize, &'a CausalEdge)>>,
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
        }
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
