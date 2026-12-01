use nah_proto::effinterp_proto::{
    AttrValue, Effect, ExecutionEdgeKind, ExecutionNodeRef, Plan, ProvenanceKind, ResourceExpr,
    ResourceIdentity, Subject,
};

use super::CallFacts;

impl CallFacts {
    /// A foreground mode-change attempt on a missing file, before an append
    /// opens that same file with create-if-missing. A path observation
    /// describes call entry, so every prior effect must preserve its absence.
    pub(crate) fn export_mode_changes_before_create(
        plan: &Plan,
        value: &mut serde_json::Value,
        preserves_absence: impl Fn(&Effect, &str) -> bool,
    ) {
        use nah_proto::effinterp_proto::{Fact, ObservationOutcome, PathKind};
        let mut entries = Vec::new();
        for (append_index, append) in plan.effects.iter().enumerate().filter(|(_, effect)| {
            effect.realm.is_host()
                && effect.condition.is_none()
                && effect.operation.as_str() == "filesystem.write"
                && effect.attributes.get("append") == Some(&AttrValue::Bool(true))
        }) {
            let ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } = &append.resource
            else {
                continue;
            };
            if !plan.effects[..append_index]
                .iter()
                .all(|effect| preserves_absence(effect, path))
            {
                continue;
            }
            if plan.boundaries.iter().any(|boundary| {
                boundary
                    .domains
                    .iter()
                    .any(|domain| matches!(domain.0.as_str(), "filesystem" | "process"))
                    && !matches!(&boundary.affected_resource,
                        Some(ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } })
                        if path == "/dev/null")
            }) {
                continue;
            }
            let mut provenance = append
                .provenance
                .iter()
                .map(|node| &plan.provenance[node.0 as usize].kind);
            let Some(ProvenanceKind::SourceSpan { start, .. }) = provenance.next() else {
                continue;
            };
            if !provenance.any(|node| {
                matches!(node,
                ProvenanceKind::HostObservation { outcome: ObservationOutcome::Path(fact), .. }
                if fact.kind == PathKind::Missing && matches!(&fact.followed, Fact::Known(target)
                    if target.path == *path && target.kind == Fact::Known(PathKind::Missing)))
            }) {
                continue;
            }
            let shell = append.execution;
            let changes = plan.effects[..append_index].iter().enumerate().filter(|(_, effect)| {
                effect.realm.is_host()
                    && effect.resource == append.resource
                    && effect.condition.is_none()
                    && effect.operation.as_str() == "filesystem.metadata"
                    && effect.attributes.get("action").is_some_and(|action| matches!(action, AttrValue::String(action) if action == "chmod"))
                    && matches!(effect.attributes.get("spec"), Some(AttrValue::String(_)))
            });
            for (index, change) in changes {
                let graph = &plan.execution_graph;
                if !graph.edges.iter().any(|edge| {
                    edge.from == shell
                        && edge.to == change.execution
                        && edge.kind == ExecutionEdgeKind::Launch
                        && !edge.cycle
                }) {
                    continue;
                }
                let Some(span) = graph.nodes[change.execution.0 as usize].source_span else {
                    continue;
                };
                let ordered = |node: ExecutionNodeRef| {
                    let Subject::Shell { source, .. } = &graph.nodes[node.0 as usize].subject
                    else {
                        return true;
                    };
                    nah_effinterp::ShellCommandOrder::parse(source).is_some_and(|order| {
                        !order.may_repeat_or_defer()
                            && !order.has_background_job
                            && !order.runs_indirectly()
                            && order.computed_commands.is_empty()
                            && (node != shell
                                || order
                                    .foreground_completion(span, false)
                                    .is_some_and(|end| end <= *start))
                    })
                };
                if std::iter::successors(Some(shell), |node| {
                    graph
                        .edges
                        .iter()
                        .find(|edge| edge.to == *node && !edge.cycle)
                        .map(|edge| edge.from)
                })
                .all(ordered)
                {
                    entries.push(serde_json::json!({
                        "effect": index, "effect_id": change.id, "path": path,
                        "path_missing": true, "creation_effect": append_index,
                        "creation_effect_id": append.id, "creation_uses_default_mode": true,
                    }));
                }
            }
        }
        if !entries.is_empty() {
            value["mode_changes_before_create"] = serde_json::json!(entries);
        }
    }
}
