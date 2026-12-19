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

const UNRESOLVED_DELETE_REASON: &str = "this would delete a folder whose path nah could not work out. nah cannot tell what would be lost. Name the path in the command so nah can judge the delete";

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
/// the program is never given, is no other program's output.
///
/// File data is not program output either. A file's bytes reach a delete
/// target however the shell delivers them (`xargs < FILE`, `xargs -a FILE`,
/// `$(< FILE)`, `while read` or `mapfile` over `< FILE`, and a launched
/// `cat FILE` or `cat < FILE`), and the engine resolves the target from
/// bytes the host serves; unread bytes leave it unknown, for `-unknown-path`
/// alone. Of the spellings that launch a program, only one whose model
/// copies a file unchanged to its stdout (`prints_file_data`) supplies file
/// data, and only where that stdout builds the delete whole: the stdin of
/// the `xargs` that builds it, or a capture `rm` is given. Anything that
/// passes the bytes on through another program, such as a subshell, `sh -c`
/// or `<(cat FILE)`, may print more than the file, which the plan does not
/// show. The excuse also needs the program identified
/// (`excuse_established`, which the caller answers from the launch chain
/// and the model's identity): a `./cat` or a `cat` a changed `PATH` finds
/// may print anything.
///
/// A file holds its standing data only until the call writes it. The walk
/// follows a file read back to the writes before it in the call
/// (`ResourceTransition`) and a write to what it copies
/// (`ResourceTransfer`), so a file filled from another program's stdout
/// (`some-tool > FILE`) or from a download (`curl -o FILE`), directly or
/// through a copy, is that output in every spelling that reads it. A file
/// the call writes from literal text or copies from another file stays file
/// data.
pub(crate) fn delete_target_from_program_output(
    plan: &effinterp_proto::Plan,
    effect: usize,
    excuse_established: &dyn Fn(usize) -> bool,
) -> bool {
    use effinterp_proto::{
        CausalReason, ExecutionEdgeKind, ExecutionStream, OccurrenceKind, Port, ResourceExpr,
    };
    let deleted = &plan.effects[effect];
    let graph = &plan.execution_graph;
    let causality = plan.causality.graph.as_ref();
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
    let direct_rm = || {
        graph.nodes.get(deleted.execution.0 as usize).is_some_and(
            |node| matches!(node.argv.first(), Some(ResourceExpr::Literal { value }) if value == "rm"),
        ) && !graph.edges.iter().any(|edge| {
            edge.to == deleted.execution && edge.kind == ExecutionEdgeKind::ToolModel
        })
    };
    // Whether the launched `execution` supplies file data that builds the
    // delete whole: its stdout is the stdin of a launcher of the delete, or
    // a capture the deleting `rm` is given.
    let supplies_file_data = |execution: effinterp_proto::ExecutionNodeRef| {
        let builds_delete = graph
            .nodes
            .get(execution.0 as usize)
            .and_then(|node| node.streams.stdout.as_ref())
            .is_some_and(|stdout| match stdout.stream {
                ExecutionStream::Stdin => launchers.contains(&stdout.node),
                ExecutionStream::Stdout => {
                    direct_rm()
                        && graph.edges.iter().any(|edge| {
                            edge.to == stdout.node && edge.kind == ExecutionEdgeKind::Script
                        })
                }
                ExecutionStream::Stderr => false,
            });
        builds_delete
            && causality.is_some_and(|causality| {
                prints_file_data(plan, causality, execution, excuse_established)
            })
    };
    let built_from_output = graph.edges.iter().any(|edge| {
        edge.to == deleted.execution
            && edge.kind == ExecutionEdgeKind::ToolModel
            && graph
                .nodes
                .get(edge.from.0 as usize)
                .and_then(|launcher| launcher.streams.stdin.as_ref())
                .is_some_and(|stdin| {
                    stdin.stream == ExecutionStream::Stdout && !supplies_file_data(stdin.node)
                })
    });
    if built_from_output {
        return true;
    }
    let Some(causality) = causality else {
        return false;
    };
    let mut incoming = BTreeMap::<_, Vec<_>>::new();
    let mut transitions = BTreeMap::<_, Vec<_>>::new();
    let mut transfers = BTreeMap::<_, Vec<_>>::new();
    for edge in &causality.edges {
        match edge.reason {
            CausalReason::ValueDependency | CausalReason::Containment | CausalReason::Alias => {
                incoming.entry(&edge.to).or_default().push(&edge.from);
            }
            CausalReason::ResourceTransition => {
                transitions.entry(&edge.to).or_default().push(&edge.from);
            }
            CausalReason::ResourceTransfer => {
                transfers.entry(&edge.to).or_default().push(&edge.from);
            }
            _ => {}
        }
    }
    let nodes = causality
        .nodes
        .iter()
        .map(|node| (&node.id, node))
        .collect::<BTreeMap<_, _>>();
    // The walk starts at the delete's own interaction and at the arguments
    // of the deleting command that name its target, which carry the value
    // where a tool builds the command (`xargs -a <(...) rm -rf`).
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
    let interaction_operation = |node: &effinterp_proto::OccurrenceNode| match &node.occurrence {
        OccurrenceKind::ResourceInteraction { effect, .. } => plan
            .effects
            .get(effect.index())
            .map(|effect| effect.operation.as_str()),
        _ => None,
    };
    // Each frontier entry also says whether the walk reached it through a
    // write earlier in the call (`written`): the bytes a file holds when it
    // is read are those the write put there, so a download that supplied
    // them is as much another program's output as a launched program's
    // stdout.
    let mut frontier = causality
        .nodes
        .iter()
        .filter(|node| {
            node.execution == Some(deleted.execution)
                && match &node.occurrence {
                    OccurrenceKind::ResourceInteraction { effect: owner, .. } => {
                        owner.index() == effect
                    }
                    OccurrenceKind::Port {
                        port: Port::Arg(index),
                    } => arguments.contains(index),
                    _ => false,
                }
        })
        .map(|node| (&node.id, false))
        .collect::<Vec<_>>();
    let mut seen = BTreeSet::new();
    while let Some((id, written)) = frontier.pop() {
        if !seen.insert((id, written)) {
            continue;
        }
        let Some(node) = nodes.get(id) else {
            continue;
        };
        if let OccurrenceKind::Port {
            port: Port::Stdout | Port::Value,
        } = node.occurrence
            && let Some(execution) = node.execution
            && !launchers.contains(&execution)
            && (launched(execution) && !supplies_file_data(execution)
                || unestablished_function_output(execution))
        {
            return true;
        }
        let operation = interaction_operation(node);
        if written && operation.is_some_and(|operation| operation.starts_with("network.")) {
            return true;
        }
        frontier.extend(
            incoming
                .get(id)
                .into_iter()
                .flatten()
                .map(|source| (*source, written)),
        );
        // A file read takes the bytes of the writes before it in the call
        // (`some-tool > FILE`, `curl -o FILE`, `mv DOWNLOAD FILE`), and a
        // write takes those of what it copies (`cp`, `curl -o`'s download).
        if operation == Some("filesystem.read") {
            frontier.extend(
                transitions
                    .get(id)
                    .into_iter()
                    .flatten()
                    .filter(|source| {
                        nodes
                            .get(*source)
                            .and_then(|node| interaction_operation(node))
                            .is_some_and(|operation| {
                                matches!(
                                    operation,
                                    "filesystem.write" | "filesystem.create" | "filesystem.move"
                                )
                            })
                    })
                    .map(|source| (*source, true)),
            );
        }
        if written {
            frontier.extend(
                transfers
                    .get(id)
                    .into_iter()
                    .flatten()
                    .map(|source| (*source, true)),
            );
        }
    }
    false
}

/// Whether the launched `execution` prints file data: the only bytes its
/// stdout carries are those of files it reads, or of the file the shell
/// opened as its standard input, each read stating that its model copies
/// the bytes unchanged to stdout (`copied_to_stdout`, as plain `cat FILE`
/// and `cat < FILE` do and `cat -n`, `grep`, `base64` or a script do not), and
/// every effect of it is the program the model describes
/// (`excuse_established`), with no doubt about which program its name runs
/// (`Plan::boundary_doubts_program_of`, such as an unread PATH selection or
/// program file). The binding every
/// launch gets from its own `process.exec` names no bytes; any other source
/// of its stdout, such as standard input or another program's output, makes
/// the output its own.
fn prints_file_data(
    plan: &effinterp_proto::Plan,
    causality: &effinterp_proto::CausalityGraph,
    execution: effinterp_proto::ExecutionNodeRef,
    excuse_established: &dyn Fn(usize) -> bool,
) -> bool {
    use effinterp_proto::{OccurrenceKind, Port};
    let Some(stdout) = causality.nodes.iter().find(|node| {
        node.execution == Some(execution)
            && matches!(node.occurrence, OccurrenceKind::Port { port: Port::Stdout })
    }) else {
        return false;
    };
    fn value_sources<'a>(
        causality: &'a effinterp_proto::CausalityGraph,
        to: &'a effinterp_proto::OccurrenceId,
    ) -> impl Iterator<Item = &'a effinterp_proto::OccurrenceNode> + 'a {
        use effinterp_proto::CausalReason;
        causality
            .edges
            .iter()
            .filter(move |edge| {
                edge.to == *to
                    && matches!(
                        edge.reason,
                        CausalReason::ValueDependency
                            | CausalReason::Containment
                            | CausalReason::Alias
                    )
            })
            .filter_map(|edge| causality.nodes.iter().find(|node| node.id == edge.from))
    }
    let copied_read = |node: &effinterp_proto::OccurrenceNode| match &node.occurrence {
        OccurrenceKind::ResourceInteraction { effect, .. } => {
            plan.effects.get(effect.index()).is_some_and(|source| {
                source.operation.as_str() == "filesystem.read"
                    && source.attributes.get("copied_to_stdout") == Some(&AttrValue::Bool(true))
            })
        }
        _ => false,
    };
    // The execution's standard input carries a file's bytes when the shell
    // opened a file there whose read states the program copies it unchanged
    // (`cat < FILE`, the shell's read of FILE carrying `copied_to_stdout`
    // from the model). The redirect replaces the stream the program would
    // otherwise inherit, so the other ports that feed it are not its input.
    let stdin = causality.nodes.iter().find(|node| {
        node.execution == Some(execution)
            && matches!(node.occurrence, OccurrenceKind::Port { port: Port::Stdin })
    });
    let stdin_copies_file = stdin.is_some_and(|stdin| {
        let mut sources = value_sources(causality, &stdin.id).peekable();
        sources.peek().is_some()
            && value_sources(causality, &stdin.id).any(copied_read)
            && sources.all(|source| {
                copied_read(source) || matches!(source.occurrence, OccurrenceKind::Port { .. })
            })
    });
    let mut copies_file = false;
    for source in value_sources(causality, &stdout.id) {
        if stdin.is_some_and(|stdin| stdin.id == source.id) {
            if !stdin_copies_file {
                return false;
            }
            copies_file = true;
            continue;
        }
        let OccurrenceKind::ResourceInteraction { effect, .. } = &source.occurrence else {
            return false;
        };
        let owned = source.execution == Some(execution);
        // The shell's read of the file it opened as stdin also binds to the
        // program's stdout directly.
        let redirected = stdin_copies_file
            && stdin.is_some_and(|stdin| {
                value_sources(causality, &stdin.id).any(|feeding| feeding.id == source.id)
            });
        if copied_read(source) && (owned || redirected) {
            copies_file = true;
            continue;
        }
        if !owned
            || plan
                .effects
                .get(effect.index())
                .map(|effect| effect.operation.as_str())
                != Some("process.exec")
        {
            return false;
        }
    }
    copies_file
        && !(0..plan.boundaries.len())
            .any(|boundary| plan.boundary_doubts_program_of(boundary, execution))
        && plan
            .effects
            .iter()
            .enumerate()
            .filter(|(_, effect)| effect.execution == execution)
            .all(|(index, _)| excuse_established(index))
}
