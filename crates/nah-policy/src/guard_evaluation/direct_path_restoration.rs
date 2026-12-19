use nah_proto::effects::Reach;
use nah_proto::effinterp_proto::{
    AttrValue, CausalAssurance, CausalReason, Effect, OccurrenceId, OccurrenceKind, Port,
    ResourceExpr, ResourceIdentity,
};
use nah_proto::guard_host::GuardHostFacts;

use super::{Qualification, causal_plan_index::CausalPlanIndex};

/// Direct path restoration starts with a historical `git show REV:PATH` whose output the invocation writes back
/// over the same path in its worktree. Queries cannot state it: it joins the
/// read's `object`, `revision` and `path` attributes into one expected host
/// path and follows the read's stdout through the causal graph to an exact
/// write of that path, which no flow endpoint can name. The write may spell
/// that path as the host does: on Windows with either separator and in any
/// case (`same_path`).
pub(super) fn direct_path_restoration_qualifies(
    index: &CausalPlanIndex<'_>,
    host: &dyn GuardHostFacts,
    effect: &Effect,
) -> Qualification {
    let string_attr = |name: &str| match effect.attributes.get(name) {
        Some(AttrValue::String(value)) => Some(value.as_str()),
        _ => None,
    };
    let (Some(object), Some(revision), Some(path)) = (
        string_attr("object"),
        string_attr("revision"),
        string_attr("path"),
    ) else {
        return Qualification::Indeterminate;
    };
    if object != format!("{revision}:{path}") {
        return Qualification::NoMatch;
    }
    let path = path.trim_start_matches("./");
    if path.is_empty() {
        return Qualification::NoMatch;
    }
    let ResourceExpr::Concrete {
        identity:
            ResourceIdentity::GitRepository {
                worktree: Some(worktree),
                ..
            },
    } = &effect.resource
    else {
        return Qualification::Indeterminate;
    };
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path: worktree },
    } = worktree.as_ref()
    else {
        return Qualification::Indeterminate;
    };
    let expected = nah_proto::labels::join_lexical_path(worktree, path, host.platform());
    let Some(causality) = &index.plan.causality.graph else {
        return Qualification::Indeterminate;
    };
    // A route counts unless the conditions of its stdout, edges, stages and
    // write are proven unable to hold together in one run: an `||` fallback,
    // a branch body or an undecided condition still restores the file, while
    // a blob and a write on mutually exclusive branches form no route.
    let mut pending = causality
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, node)| {
            node.execution == Some(effect.execution)
                && node.realm == effect.realm
                && matches!(node.occurrence, OccurrenceKind::Port { port: Port::Stdout })
        })
        .map(|(position, node)| RestorationRoute {
            at: &node.id,
            nodes: vec![position],
            edges: Vec::new(),
            through_stage: false,
        })
        .collect::<Vec<_>>();
    let saw_stdout = !pending.is_empty();
    // The blob may reach the write through a stage that copies its stdin
    // exactly (`git show REV:PATH | tee PATH`), so exact edges are followed
    // through intermediate stdin and stdout ports.
    while let Some(route) = pending.pop() {
        for (edge_position, edge) in
            index
                .positioned_outgoing_edges(route.at)
                .filter(|(_, edge)| {
                    matches!(
                        edge.reason,
                        CausalReason::ValueDependency | CausalReason::ResourceTransfer
                    ) && edge.assurance == CausalAssurance::Exact
                })
        {
            let Some((node_position, destination)) = index.positioned_causal_node(&edge.to) else {
                continue;
            };
            if !destination.realm.is_host() || route.nodes.contains(&node_position) {
                continue;
            }
            let mut nodes = route.nodes.clone();
            nodes.push(node_position);
            let mut edges = route.edges.clone();
            edges.push(edge_position);
            if host.causal_route_reach(&nodes, &edges) == Reach::No {
                continue;
            }
            match &destination.occurrence {
                OccurrenceKind::Port {
                    port: Port::Stdin | Port::Stdout,
                } => pending.push(RestorationRoute {
                    at: &destination.id,
                    nodes,
                    edges,
                    through_stage: true,
                }),
                // A later stage that appends (`| cat >> PATH`) keeps what
                // the file held, so it restores nothing.
                OccurrenceKind::ResourceInteraction {
                    operation,
                    resource:
                        ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { path },
                        },
                    attributes,
                    ..
                } if operation.as_str() == "filesystem.write"
                    && nah_proto::labels::lexical_path::same_path(
                        path,
                        &expected,
                        host.platform(),
                    )
                    && !(route.through_stage
                        && attributes.get("append") == Some(&AttrValue::Bool(true))) =>
                {
                    return Qualification::Match;
                }
                _ => {}
            }
        }
    }
    if saw_stdout {
        Qualification::NoMatch
    } else {
        Qualification::Indeterminate
    }
}

/// A partial route from a historical blob's stdout toward a write: the
/// positions of the causal nodes and edges it has taken, and whether it has
/// passed through a copying stage.
struct RestorationRoute<'a> {
    at: &'a OccurrenceId,
    nodes: Vec<usize>,
    edges: Vec<usize>,
    through_stage: bool,
}
