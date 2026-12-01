//! Rules and target provenance for recursive deletes with unresolved paths.

use std::collections::{BTreeMap, BTreeSet};

use effinterp_matcher::{Assertion, Query, ResourcePredicate};
use nah_proto::ctx::Guard;
use nah_proto::effects::Domain;
use nah_proto::effinterp_proto::{self, AttrValue};
use nah_proto::guard_host::GuardHostFacts;

use super::filesystem_queries::{established_request_or_execution, host_effect_assertion};
use super::host_path_reach::HostRule;
use crate::guard_evaluation::QueryQualifier;
use crate::registry::{GuardClause, GuardDefinition};

/// A recursive delete of an unresolved target read from another program in the call.
pub(super) fn outside_workspace_delete_program_output() -> GuardDefinition {
    // A recursive delete whose target the engine left unresolved may take
    // any folder, inside the project or out. This rule takes only a
    // target another program in the call prints, part of the rule's
    // intended default change from the 1.x guard that shipped off, whose
    // choice it follows; `-unknown-path` takes any, since frontends also
    // leave unresolved what a script is given, such as a Python
    // program's `sys.argv`.
    unresolved_tree_delete_part(
        "machine/outside-workspace-delete",
        Some("fs-outside-workspace-delete"),
        vec![
            QueryQualifier::UnresolvedTreeDeleted,
            QueryQualifier::TargetFromProgramOutput,
        ],
    )
}

/// A recursive delete of the unresolved previous directory the shell started with.
pub(super) fn outside_workspace_delete_previous_directory() -> GuardDefinition {
    unresolved_tree_delete_part(
        "machine/outside-workspace-delete",
        Some("fs-outside-workspace-delete"),
        vec![
            QueryQualifier::UnresolvedTreeDeleted,
            QueryQualifier::TargetFromPreviousDirectory,
        ],
    )
}

/// The off-by-default part accepts any unresolved tree delete.
pub(super) fn outside_workspace_delete_unknown_path() -> GuardDefinition {
    unresolved_tree_delete_part(
        "machine/outside-workspace-delete-unknown-path",
        None,
        vec![QueryQualifier::UnresolvedTreeDeleted],
    )
}

const UNRESOLVED_DELETE_REASON: &str = "this would delete a folder whose path Nah could not work out. Nah cannot tell what would be lost. Name the path in the command so Nah can judge the delete";

/// A `machine` part of `rule` for a recursive delete whose target the
/// engine left unresolved, with the qualifiers that narrow it.
fn unresolved_tree_delete_part(
    rule: &'static str,
    replaces: Option<&'static str>,
    qualifiers: Vec<QueryQualifier>,
) -> GuardDefinition {
    GuardDefinition {
        rule,
        guard: Guard::Machine,
        replaces,
        reason: UNRESOLVED_DELETE_REASON,
        domain: Domain::Filesystem,
        gap_code: None,
        clauses: vec![GuardClause {
            query: Query::new(Assertion::Any {
                assertions: established_request_or_execution(|request, execution| {
                    host_effect_assertion(
                        "filesystem.delete",
                        ResourcePredicate::Any,
                        vec![],
                        request,
                        execution,
                    )
                }),
            }),
            host: Some(HostRule {
                feasible_condition: true,
                reach: None,
            }),
            qualifiers,
        }],
    }
}

/// Whether the plan effect at `effect` deletes recursively, or removes a whole
/// tree, a target the engine left unresolved: a value the frontend could not
/// name, such as another program's output, a line read from input or an
/// argument the call does not supply, alone or joined with known parts. A
/// variable observed unset is no such value: it expands to nothing. A delete
/// of tracked files only (`git rm`) is left out: Git takes them from its own
/// work tree alone, which `work/project-delete` judges.
pub(crate) fn unresolved_tree_delete(
    plan: &effinterp_proto::Plan,
    host: &dyn GuardHostFacts,
    effect: usize,
) -> bool {
    fn unresolved(expr: &effinterp_proto::ResourceExpr) -> bool {
        use effinterp_proto::ResourceExpr;
        match expr {
            ResourceExpr::Unresolved { .. } => true,
            ResourceExpr::Join { parts } => parts.iter().any(unresolved),
            ResourceExpr::Union { alternatives } => alternatives.iter().any(unresolved),
            ResourceExpr::Property { base, .. } => unresolved(base),
            _ => false,
        }
    }
    let effect_ref = &plan.effects[effect];
    effect_ref.operation.as_str() == "filesystem.delete"
        && effect_ref.attributes.get("tracked_only") != Some(&AttrValue::Bool(true))
        && unresolved(&effect_ref.resource)
        && host.selects_recursively(effect)
}

/// Whether the delete at `effect` traces back to the previous directory the
/// call's shell started with: the engine gives that unknown OLDPWD a host
/// context node of its name, which a delete through `cd -`, `~-` or
/// `$OLDPWD` has among its provenance. An OLDPWD the call's own `cd` set is
/// a value of its own, not this node.
pub(crate) fn delete_target_from_previous_directory(
    plan: &effinterp_proto::Plan,
    effect: usize,
) -> bool {
    let mut seen = BTreeSet::new();
    let mut pending = plan.effects[effect].provenance.clone();
    while let Some(reference) = pending.pop() {
        if !seen.insert(reference) {
            continue;
        }
        let Some(node) = plan.provenance.get(reference.0 as usize) else {
            continue;
        };
        if matches!(&node.kind, effinterp_proto::ProvenanceKind::HostContext { name } if name == "OLDPWD")
        {
            return true;
        }
        pending.extend(node.antecedents.iter().copied());
    }
    false
}

/// Whether the target of the delete at `effect` is the output of another
/// program the call launches: a value path in the causal graph leads back
/// from the delete to the stdout or return value of a launched execution, as
/// for `subprocess.check_output`, or to the stdout of a capture that prints
/// a shell function's output the engine could not establish
/// (`function_output_unestablished`), which is as unknown; or the deleting
/// command is one `xargs`-style tool builds from the stdout of another
/// program it reads. A line read from the call's own input, or an argument
/// the program is never given, is no other program's output. For `rm`, a
/// captured single-file `cat` supplies data whose bytes must establish a target.
pub(crate) fn delete_target_from_program_output(
    plan: &effinterp_proto::Plan,
    effect: usize,
) -> bool {
    use effinterp_proto::{
        CausalReason, ExecutionEdgeKind, ExecutionStream, OccurrenceKind, Port, ResourceExpr,
    };
    let deleted = &plan.effects[effect];
    let graph = &plan.execution_graph;
    let direct_rm = || {
        graph.nodes.get(deleted.execution.0 as usize).is_some_and(
            |node| matches!(node.argv.first(), Some(ResourceExpr::Literal { value }) if value == "rm"),
        ) && !graph.edges.iter().any(|edge| {
            edge.to == deleted.execution && edge.kind == ExecutionEdgeKind::ToolModel
        })
    };
    let launched = |execution: effinterp_proto::ExecutionNodeRef| {
        graph
            .edges
            .iter()
            .any(|edge| edge.to == execution && edge.kind == ExecutionEdgeKind::Launch)
    };
    let unestablished_function_output = |execution: effinterp_proto::ExecutionNodeRef| {
        graph
            .nodes
            .get(execution.0 as usize)
            .is_some_and(|node| node.function_output_unestablished)
    };
    let captured_file = |execution: effinterp_proto::ExecutionNodeRef| {
        graph.nodes.get(execution.0 as usize).is_some_and(|node| {
            matches!(node.argv.as_slice(),
                [ResourceExpr::Literal { value: command }, ResourceExpr::Literal { value: file }]
                if command == "cat" && !file.starts_with('-'))
                && node.streams.stdout.as_ref().is_some_and(|stdout| {
                    stdout.stream == ExecutionStream::Stdout
                        && graph.edges.iter().any(|edge| {
                            edge.to == stdout.node && edge.kind == ExecutionEdgeKind::Script
                        })
                })
        })
    };
    let built_from_output = graph.edges.iter().any(|edge| {
        edge.to == deleted.execution
            && edge.kind == ExecutionEdgeKind::ToolModel
            && graph
                .nodes
                .get(edge.from.0 as usize)
                .and_then(|launcher| launcher.streams.stdin.as_ref())
                .is_some_and(|stdin| stdin.stream == ExecutionStream::Stdout)
    });
    if built_from_output {
        return true;
    }
    let Some(causality) = &plan.causality.graph else {
        return false;
    };
    let mut incoming = BTreeMap::<_, Vec<_>>::new();
    for edge in &causality.edges {
        if matches!(
            edge.reason,
            CausalReason::ValueDependency | CausalReason::Containment | CausalReason::Alias
        ) {
            incoming.entry(&edge.to).or_default().push(&edge.from);
        }
    }
    let nodes = causality
        .nodes
        .iter()
        .map(|node| (&node.id, node))
        .collect::<BTreeMap<_, _>>();
    // The executions that launched the delete, such as the `xargs` that
    // builds it: what they read and pass on is followed to its source, and
    // is not itself another program's output.
    let mut launchers = BTreeSet::from([deleted.execution]);
    let mut pending = vec![deleted.execution];
    while let Some(execution) = pending.pop() {
        for edge in graph.edges.iter().filter(|edge| edge.to == execution) {
            if launchers.insert(edge.from) {
                pending.push(edge.from);
            }
        }
    }
    // The walk starts at the delete and at the arguments of the deleting
    // command that name its target, which carry the value where a tool
    // builds the command (`xargs -a <(...) rm -rf`).
    let arguments = deleted
        .provenance
        .iter()
        .filter_map(|reference| {
            let node = plan.provenance.get(reference.0 as usize)?;
            let effinterp_proto::ProvenanceKind::Argument { index } = node.kind else {
                return None;
            };
            node.antecedents
                .iter()
                .any(|parent| {
                    plan.provenance.get(parent.0 as usize).is_some_and(|parent| {
                    matches!(parent.kind, effinterp_proto::ProvenanceKind::Execution { node }
                        if node == deleted.execution.0)
                })
                })
                .then_some(index)
        })
        .collect::<BTreeSet<_>>();
    let mut frontier = causality
        .nodes
        .iter()
        .filter(|node| {
            node.execution == Some(deleted.execution)
                && match &node.occurrence {
                    OccurrenceKind::ResourceInteraction {
                        operation,
                        resource,
                        ..
                    } => {
                        node.provenance == deleted.provenance
                            && operation == &deleted.operation
                            && resource == &deleted.resource
                    }
                    OccurrenceKind::Port {
                        port: Port::Arg(index),
                    } => arguments.contains(index),
                    _ => false,
                }
        })
        .map(|node| &node.id)
        .collect::<Vec<_>>();
    let mut seen = BTreeSet::new();
    while let Some(id) = frontier.pop() {
        if !seen.insert(id) {
            continue;
        }
        if let Some(node) = nodes.get(id)
            && let OccurrenceKind::Port {
                port: Port::Stdout | Port::Value,
            } = node.occurrence
            && let Some(execution) = node.execution
            && !launchers.contains(&execution)
            && (launched(execution) && !(captured_file(execution) && direct_rm())
                || unestablished_function_output(execution))
        {
            return true;
        }
        frontier.extend(incoming.get(id).into_iter().flatten().copied());
    }
    false
}
