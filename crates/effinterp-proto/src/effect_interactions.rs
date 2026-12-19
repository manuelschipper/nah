//! Which causal resource interaction is the occurrence of which plan effect.
//!
//! The engine states the pairing: each retained `resource_interaction` node
//! carries the [`EffectRef`] of the effect it was emitted from. Validation
//! ([`interaction_owner_violations`]) holds the relation partial and
//! one-to-one, and [`EffectInteractions`] indexes it once per plan so readers
//! look an effect's node up instead of comparing fields to find it. The
//! reverse direction is the node's own reference
//! ([`crate::OccurrenceKind::interaction_effect`]).

use crate::{CAUSAL_GRAPH_LIMIT, EffectRef, Limits, OccurrenceNode, Plan};

/// Each effect's resource-interaction node in a plan's causality graph,
/// indexed once. Built from a plan that passed `validate_plan`, every effect
/// has at most one node; an effect has none when the plan omits causal
/// detail or the graph declares a node-limit loss
/// ([`declares_causal_node_limit_loss`]).
#[derive(Debug, Clone)]
pub struct EffectInteractions<'a> {
    nodes: &'a [OccurrenceNode],
    by_effect: Vec<Option<u32>>,
}

impl<'a> EffectInteractions<'a> {
    /// Indexes the interactions of `plan`'s causality graph by the effect
    /// each names. A reference out of range is skipped, and of two nodes
    /// naming one effect the first is kept; validation rejects both.
    pub fn of_plan(plan: &'a Plan) -> Self {
        let nodes = plan
            .causality
            .graph
            .as_ref()
            .map_or(&[][..], |graph| graph.nodes.as_slice());
        let mut by_effect = vec![None; plan.effects.len()];
        for (position, node) in nodes.iter().enumerate() {
            if let Some(effect) = node.occurrence.interaction_effect()
                && let Some(slot) = by_effect.get_mut(effect.index())
                && slot.is_none()
            {
                *slot = Some(position as u32);
            }
        }
        Self { nodes, by_effect }
    }

    /// The position in `causality.graph.nodes` of the interaction of the
    /// effect at `effect` in `Plan.effects`.
    pub fn position(&self, effect: usize) -> Option<usize> {
        self.by_effect
            .get(effect)
            .copied()
            .flatten()
            .map(|position| position as usize)
    }

    /// The interaction node of the effect at `effect` in `Plan.effects`.
    pub fn node(&self, effect: usize) -> Option<&'a OccurrenceNode> {
        self.position(effect).map(|position| &self.nodes[position])
    }
}

/// Whether a causality graph declares that it refused nodes at the node
/// limit, so effects may lack their interaction: it holds a boundary naming
/// [`CAUSAL_GRAPH_LIMIT`] and more nodes than the plan's `max_causal_nodes`
/// (the boundaries the engine appends after saturating are not charged to the
/// limit). Edge saturation alone names the same limit but leaves every node.
pub fn declares_causal_node_limit_loss<'l>(
    node_count: usize,
    boundary_limits: impl IntoIterator<Item = Option<&'l str>>,
    limits: &Limits,
) -> bool {
    limits
        .get("max_causal_nodes")
        .is_some_and(|max| node_count as u64 > *max)
        && boundary_limits
            .into_iter()
            .any(|limit| limit == Some(CAUSAL_GRAPH_LIMIT))
}

/// A break in the effect–interaction relation, by table position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InteractionOwnerViolation {
    /// The interaction at `node` names an effect the plan does not hold.
    Dangling { node: usize, effect: EffectRef },
    /// The interaction at `node` names an effect an earlier node already names.
    Duplicate { node: usize, effect: EffectRef },
    /// The interaction at `node` disagrees with a field it copies from its effect.
    Mismatch { node: usize, effect: EffectRef },
    /// The effect at `effect` has no interaction in a complete graph.
    Missing { effect: usize },
}

/// Checks the relation from interactions to effects: each named effect exists
/// and agrees with its node, no effect has two nodes, and when `complete`
/// every effect has one. `owners` yields each interaction's node position,
/// named effect, and whether its copied fields equal that effect's (only read
/// for an in-range reference).
pub(crate) fn interaction_owner_violations(
    effect_count: usize,
    owners: impl IntoIterator<Item = (usize, EffectRef, bool)>,
    complete: bool,
) -> Vec<InteractionOwnerViolation> {
    let mut violations = Vec::new();
    let mut owned = vec![false; effect_count];
    for (node, effect, agrees) in owners {
        let Some(claimed) = owned.get_mut(effect.index()) else {
            violations.push(InteractionOwnerViolation::Dangling { node, effect });
            continue;
        };
        if std::mem::replace(claimed, true) {
            violations.push(InteractionOwnerViolation::Duplicate { node, effect });
        }
        if !agrees {
            violations.push(InteractionOwnerViolation::Mismatch { node, effect });
        }
    }
    if complete {
        violations.extend(
            owned
                .iter()
                .enumerate()
                .filter(|(_, owned)| !**owned)
                .map(|(effect, _)| InteractionOwnerViolation::Missing { effect }),
        );
    }
    violations
}
