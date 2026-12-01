use std::collections::BTreeSet;

use nah_proto::effinterp_proto::{
    ExecutionEdgeKind, Plan, ProvenanceKind, RequestAssurance, ResourceExpr,
};
use nah_proto::guard_host::GuardHostFacts;

use crate::filesystem_guards::PROJECT_DELETE_HOST_RULE;

use super::filesystem_host_rule::filesystem_host_rule_holds;

/// Find and xargs can emit several removal batches, including separate
/// patterns for top-level entries and their descendants. When a batch
/// reaches the project root, its siblings from the same action in that
/// project belong to the whole-project rule too.
pub(super) fn covered_by_project_delete(
    plan: &Plan,
    host: &dyn GuardHostFacts,
    effect: usize,
    project: &str,
) -> bool {
    let reaches_root =
        |effect| filesystem_host_rule_holds(plan, host, &PROJECT_DELETE_HOST_RULE, effect);
    if reaches_root(effect) {
        return true;
    }
    let delete = &plan.effects[effect];
    if !matches!(delete.resource, ResourceExpr::Pattern { .. }) {
        return false;
    }
    let edges = &plan.execution_graph.edges;
    let Some(action) = edges.iter().find(|edge| {
        edge.to == delete.execution
            && edge.kind == ExecutionEdgeKind::ToolModel
            && edge.evidence.iter().any(|reference| {
                matches!(
                    plan.provenance.get(reference.0 as usize).map(|node| &node.kind),
                    Some(ProvenanceKind::ModelApplication { model })
                        if matches!(model.as_str(), "findutils/find@v0" | "findutils/xargs@v0")
                )
            })
    }) else {
        return false;
    };
    // The launch evidence identifies the action and the source operands.
    let batches: BTreeSet<_> = edges
        .iter()
        .filter(|edge| {
            edge.from == action.from && edge.kind == action.kind && edge.evidence == action.evidence
        })
        .map(|edge| edge.to)
        .collect();
    plan.effects.iter().enumerate().any(|(sibling, candidate)| {
        sibling != effect
            && candidate.operation.as_str() == "filesystem.delete"
            && candidate.request_assurance == RequestAssurance::Exact
            && batches.contains(&candidate.execution)
            && reaches_root(sibling)
            && host
                .project_delete(sibling)
                .is_some_and(|delete| delete.project == project)
    })
}
