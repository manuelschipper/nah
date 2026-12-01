//! Attribute a Git hook boundary to the command that runs it.

/// The effects of the Git commands that run the hook the plan's boundary
/// `index` stands for, in plan order; `None` for a boundary that is no
/// hook.
pub(super) fn hook_runners(plan: &effinterp_proto::Plan, index: usize) -> Option<Vec<usize>> {
    let boundary = &plan.boundaries[index];
    if boundary.reason == effinterp_proto::BoundaryReason::UNMODELED_HOOKS {
        return Some(
            plan.effects
                .iter()
                .enumerate()
                .filter(|(_, effect)| {
                    !boundary.provenance.is_empty()
                        && boundary
                            .provenance
                            .iter()
                            .all(|node| effect.provenance.contains(node))
                })
                .map(|(effect_index, _)| effect_index)
                .collect(),
        );
    }
    let (node_index, _) =
        plan.execution_graph
            .nodes
            .iter()
            .enumerate()
            .find(|(_, node)| {
                node.boundary
                    .is_some_and(|boundary| boundary.0 as usize == index)
                    && node.input.as_ref().is_some_and(|input| {
                        input.phase == effinterp_proto::ExecutionPhase::VcsHook
                    })
            })?;
    Some(
        plan.effects
            .iter()
            .enumerate()
            .filter(|(_, effect)| {
                plan.execution_graph
                    .edges
                    .iter()
                    .any(|edge| edge.from == effect.execution && edge.to.0 as usize == node_index)
            })
            .map(|(effect_index, _)| effect_index)
            .collect(),
    )
}

/// Whether the plan's boundary `index` is a hook that the Git command
/// requesting `effect` runs: one Nah does not model, or a hook file whose
/// source it could not read. A hook another command in the call runs is
/// not.
pub(super) fn git_hook_boundary(
    plan: &effinterp_proto::Plan,
    index: usize,
    effect: &effinterp_proto::Effect,
) -> bool {
    let boundary = &plan.boundaries[index];
    if boundary.reason == effinterp_proto::BoundaryReason::UNMODELED_HOOKS {
        return !boundary.provenance.is_empty()
            && boundary
                .provenance
                .iter()
                .all(|node| effect.provenance.contains(node));
    }
    plan.execution_graph
        .nodes
        .iter()
        .enumerate()
        .any(|(node_index, node)| {
            node.boundary
                .is_some_and(|boundary| boundary.0 as usize == index)
                && node
                    .input
                    .as_ref()
                    .is_some_and(|input| input.phase == effinterp_proto::ExecutionPhase::VcsHook)
                && plan
                    .execution_graph
                    .edges
                    .iter()
                    .any(|edge| edge.from == effect.execution && edge.to.0 as usize == node_index)
        })
}
