//! Prove shell execution order from the scripts that spell the commands.

use effinterp_engine::ShellCommandOrder;
use effinterp_proto::{
    Boundary, BoundaryClass, ByteSpan, Effect, ExecutionEdge, ExecutionEdgeKind, ExecutionNodeRef,
    Plan, ProvenanceKind, ProvenanceRef,
};

use super::gap_classes::GapCheck;
use crate::plan_view::PlanView;

/// The shell walk starts an edge's evidence with the launch site. A node's
/// source span can instead point to the assignment that supplied its argv.
fn edge_source_span(plan: &Plan, edge: &ExecutionEdge) -> Option<ByteSpan> {
    match plan.provenance.get(edge.evidence.first()?.0 as usize)?.kind {
        effinterp_proto::ProvenanceKind::SourceSpan { start, end } => Some(ByteSpan { start, end }),
        _ => None,
    }
}

/// The span of the request's own script that launches `execution`, when the
/// script launches it directly.
pub(super) fn entry_launch_span(
    view: &PlanView<'_>,
    execution: ExecutionNodeRef,
) -> Option<ByteSpan> {
    let plan = view.plan();
    let edge = view.parent_edge(execution)?;
    (edge.from == plan.execution_graph.entry && edge.kind == ExecutionEdgeKind::Launch)
        .then(|| edge_source_span(plan, edge))
        .flatten()
}

/// Excuse check: order proofs fail when any process gap may defer a computed command.
pub(crate) fn parsed_shell_order(
    plan: &Plan,
    shell: ExecutionNodeRef,
) -> Option<ShellCommandOrder> {
    let mut order = ShellCommandOrder::parse(shell_source(plan, shell)?)?;
    if !order.computed_commands.is_empty() {
        // The shell walk resolves expanded command heads, including builtins
        // that emit no effects. A process gap leaves dispatch unknown. A
        // script run by a computed command may be a deferred trap action.
        let unknown = plan
            .boundaries
            .iter()
            .any(|boundary| boundary.domains.iter().any(|domain| domain.0 == "process"));
        let deferred = unknown
            || plan.execution_graph.edges.iter().any(|edge| {
                edge.from == shell
                    && edge.kind == ExecutionEdgeKind::Script
                    && edge_source_span(plan, edge).is_none_or(|span| {
                        order
                            .computed_commands
                            .iter()
                            .any(|command| command.start < span.end && span.start < command.end)
                    })
            });
        if deferred && let Some(start) = order.computed_commands.iter().map(|span| span.start).min()
        {
            order.note_deferred_at(start);
        }
    }
    Some(order)
}

/// Where effects and incomplete analysis can first run in the entry shell.
/// A nested program takes the position of the command that launches it.
pub(crate) struct EntryShellPositions {
    executions: Vec<Option<u32>>,
    provenance: Vec<Option<u32>>,
    boundary_owners: Vec<Option<u32>>,
}

impl EntryShellPositions {
    pub(crate) fn new(view: &PlanView<'_>) -> Self {
        let plan = view.plan();
        let entry = plan.execution_graph.entry;
        let mut executions = Vec::with_capacity(plan.execution_graph.nodes.len());
        for index in 0..plan.execution_graph.nodes.len() {
            let position = view
                .parent_edge(ExecutionNodeRef(index as u32))
                .and_then(|edge| {
                    if edge.from == entry {
                        edge_source_span(plan, edge).map(|span| span.start)
                    } else {
                        executions[edge.from.0 as usize]
                    }
                });
            executions.push(position);
        }
        // A boundary without source provenance can still be owned by an
        // execution, such as a file the launched interpreter could not read.
        // An unplaced owner defeats proof. The sentinel for no owners is
        // beyond the window of every delete.
        let mut boundary_owners = vec![Some(u32::MAX); plan.boundaries.len()];
        for (index, node) in plan.execution_graph.nodes.iter().enumerate() {
            if let Some(boundary) = node.boundary {
                let earliest = &mut boundary_owners[boundary.0 as usize];
                *earliest = earliest
                    .zip(executions[index])
                    .map(|(left, right)| left.min(right));
            }
        }
        let mut positions = Self {
            executions,
            provenance: Vec::with_capacity(plan.provenance.len()),
            boundary_owners,
        };
        for node in &plan.provenance {
            let start = match node.kind {
                ProvenanceKind::Execution { node } => positions.executions[node as usize],
                ProvenanceKind::SourceSpan { start, .. } if node.antecedents.is_empty() => {
                    Some(start)
                }
                // A nested span has its own byte offsets. Its enclosing
                // execution or shell span places it in the entry script.
                _ => positions.earliest(&node.antecedents),
            };
            positions.provenance.push(start);
        }
        positions
    }

    fn earliest(&self, refs: &[ProvenanceRef]) -> Option<u32> {
        refs.iter()
            .filter_map(|reference| self.provenance.get(reference.0 as usize).copied().flatten())
            .min()
    }
}

pub(super) struct AfterDelete<'a> {
    positions: &'a EntryShellPositions,
    entry: ExecutionNodeRef,
    finished: u32,
}

impl AfterDelete<'_> {
    /// Only a command directly launched by the entry shell has a finish
    /// position here. Sourcing after that command can change the rest of the
    /// shell, but cannot run before a command that has already finished.
    pub(super) fn new<'a>(view: &'a PlanView<'_>, delete: &Effect) -> Option<AfterDelete<'a>> {
        let order = view.entry_shell_order()?;
        let finished =
            order.foreground_completion(entry_launch_span(view, delete.execution)?, false)?;
        Some(AfterDelete {
            positions: view.entry_shell_positions(),
            entry: view.plan().execution_graph.entry,
            finished,
        })
    }

    /// What runs after the command an effect of the entry shell itself
    /// belongs to, such as a redirection's write: the command that spans the
    /// source the effect's provenance names, the redirection target.
    pub(super) fn after_entry_effect<'a>(
        view: &'a PlanView<'_>,
        effect: &Effect,
    ) -> Option<AfterDelete<'a>> {
        let plan = view.plan();
        if effect.execution != plan.execution_graph.entry {
            return None;
        }
        let order = view.entry_shell_order()?;
        let finished = effect.provenance.iter().find_map(|reference| {
            let node = plan.provenance.get(reference.0 as usize)?;
            match node.kind {
                ProvenanceKind::SourceSpan { start, .. } if node.antecedents.is_empty() => {
                    order.completion_of_command_at(start)
                }
                _ => None,
            }
        })?;
        Some(AfterDelete {
            positions: view.entry_shell_positions(),
            entry: plan.execution_graph.entry,
            finished,
        })
    }

    pub(super) fn effect(&self, effect: &Effect) -> bool {
        let start = if effect.execution == self.entry {
            self.positions.earliest(&effect.provenance)
        } else {
            self.positions.executions[effect.execution.0 as usize]
        };
        start.is_some_and(|start| start >= self.finished)
    }

    pub(super) fn boundary(&self, index: usize, boundary: &Boundary) -> bool {
        let start = if boundary.provenance.is_empty() {
            self.positions.boundary_owners[index]
        } else {
            self.positions.earliest(&boundary.provenance)
        };
        !matches!(
            boundary.class,
            BoundaryClass::Limit | BoundaryClass::ParseFailure
        ) && start.is_some_and(|start| start >= self.finished && start != u32::MAX)
    }
}

/// Whether `boundary` is one of a program that starts only after the
/// command of the effect at index `delete` has finished, such as the hooks
/// of the `git commit` in `rm -rf docs && git commit`: what it does cannot
/// put work where the delete has already taken it. The boundary is tied to
/// the effects whose provenance holds all of its own. Each of them, and the
/// delete, must be of a separate command the request's own shell script
/// launches, and each must run only on the success of a `&&` list whose
/// left side holds the delete's command. The plan marks neither a loop
/// that repeats without a test (`while true`) nor a background job, which
/// would let the hook run before a later pass of the delete or beside it,
/// so the parsed script must rule out both.
pub(super) fn shell_boundary_runs_after_delete(
    view: &PlanView<'_>,
    boundary: &effinterp_proto::Boundary,
    delete: usize,
) -> bool {
    use effinterp_proto::{Condition, ConditionKind};
    let plan = view.plan();
    let Some(order) = view.entry_shell_order() else {
        return false;
    };
    let deleted = &plan.effects[delete];
    let Some(span) = entry_launch_span(view, deleted.execution) else {
        return false;
    };
    // A condition holds only after the delete's command when one of the
    // atoms it requires is the success of a list around that command.
    fn after(condition: &Condition, span: effinterp_proto::ByteSpan) -> bool {
        match condition {
            Condition::Atom { atom } => {
                atom.origin.kind == ConditionKind::ShortCircuit
                    && atom.polarity == Some(true)
                    && atom.origin.call_instance.is_none()
                    && atom.origin.span.start <= span.start
                    && span.end <= atom.origin.span.end
            }
            Condition::All { conditions } => conditions.iter().any(|each| after(each, span)),
            Condition::Any { .. } | Condition::Widened => false,
        }
    }
    let tied = plan
        .effects
        .iter()
        .enumerate()
        .filter(|(_, effect)| {
            boundary
                .provenance
                .iter()
                .all(|node| effect.provenance.contains(node))
        })
        .collect::<Vec<_>>();
    !boundary.provenance.is_empty()
        && !tied.is_empty()
        && !order.may_repeat_or_defer()
        && !order.has_background_job
        && tied.iter().all(|(index, effect)| {
            *index > delete
                && effect.execution != deleted.execution
                && entry_launch_span(view, effect.execution).is_some()
                && effect
                    .condition
                    .as_ref()
                    .is_some_and(|condition| after(condition, span))
        })
}

/// Whether the boundary at `index` belongs to a program that starts only
/// after the command of `delete` has finished, as the innermost shell script
/// that spells both orders them (`shell_effects_spelled_in_order`), such as
/// the `python` step after `rm` in `bash -c 'rm -rf build && python
/// setup.py build'`. It is placed by the execution it belongs to
/// (`Plan::boundary_execution`); a limit or a parse failure can stand for any
/// part of the script, so it is never placed.
pub(super) fn shell_boundary_spelled_after(plan: &Plan, delete: &Effect, index: usize) -> bool {
    if matches!(
        plan.boundaries[index].class,
        BoundaryClass::Limit | BoundaryClass::ParseFailure
    ) {
        return false;
    }
    let Some(execution) = plan.boundary_execution(index).map(|node| node.0) else {
        return false;
    };
    // An effect of that execution with no spans of its own is placed by
    // the command that launches it.
    let start = Effect {
        execution: ExecutionNodeRef(execution),
        provenance: Vec::new(),
        ..delete.clone()
    };
    start.execution != delete.execution && shell_effects_spelled_in_order(plan, delete, &start)
}

/// Whether the effect `later` starts only after the command of `earlier`
/// has finished, so nothing it does changes what `earlier` found. Both are
/// of separate commands the request's own shell script launches, and
/// `later`'s command is spelled after `earlier`'s in a script that runs its
/// commands one at a time in the order it spells them. The parsed script
/// must rule out repeated, concurrent and indirectly invoked commands.
pub(super) fn runs_after_command(
    view: &PlanView<'_>,
    earlier: &effinterp_proto::Effect,
    later: &effinterp_proto::Effect,
) -> bool {
    let (Some(first), Some(second)) = (
        entry_launch_span(view, earlier.execution),
        entry_launch_span(view, later.execution),
    ) else {
        return false;
    };
    earlier.execution != later.execution
        && first.end <= second.start
        && view.entry_shell_order().is_some_and(|order| {
            !order.may_repeat_or_defer()
                && !order.has_background_job
                && !order.runs_indirectly()
                && order.pipes.is_empty()
        })
}

pub(super) fn clone_precedes_change(view: &PlanView<'_>, clone: &Effect, change: &Effect) -> bool {
    let plan = view.plan();
    let entry = plan.execution_graph.entry;
    runs_after_command(view, clone, change)
        && shell_source(plan, entry)
            .zip(entry_launch_span(view, clone.execution))
            .zip(entry_launch_span(view, change.execution))
            .is_some_and(|((source, clone), change)| {
                ShellCommandOrder::clone_precedes_change(source, clone, change)
            })
}

pub(super) fn successful_command_precedes(
    view: &PlanView<'_>,
    first: &Effect,
    later: &Effect,
) -> bool {
    let plan = view.plan();
    runs_after_command(view, first, later)
        && shell_source(plan, plan.execution_graph.entry)
            .zip(entry_launch_span(view, first.execution))
            .zip(entry_launch_span(view, later.execution))
            .is_some_and(|((source, first), later)| {
                ShellCommandOrder::success_precedes(source, first, later)
            })
}

/// Whether the effect `earlier` has finished before the effect `later`
/// starts, as the innermost shell script that spells both orders them
/// (`common_shell`): the request's own, or one a command it launches runs,
/// such as a script file or `bash -c` text. In that script the command
/// that makes `earlier` ends before the one that makes `later` begins, no
/// pipe between them runs the two side by side, and neither it nor any
/// script that runs it can repeat or defer its part in the sequence. A
/// command the script launches is placed
/// by its own span, and anything it runs in turn by that span too, unless
/// that is itself a shell script spelling both; an effect of the script
/// itself, such as a redirection's write, is placed by the source spans of
/// its provenance.
pub(crate) fn shell_effects_spelled_in_order(
    plan: &effinterp_proto::Plan,
    earlier: &effinterp_proto::Effect,
    later: &effinterp_proto::Effect,
) -> bool {
    shell_effects_in_order(plan, earlier, later, false, GapCheck::Excuse)
}

/// [`shell_effects_spelled_in_order`] for a danger check, one whose answer
/// that `earlier` ran first establishes a dangerous effect of `later`. A file
/// the script sources may define functions that run its commands out of
/// order, which defeats an excuse; for a danger the order the call spells
/// stands, as it does with the `source` left out: a step Nah may not read
/// never makes a later command look safer. Functions the script itself
/// defines still defeat the proof.
pub(super) fn shell_effects_spelled_in_order_for_danger(
    plan: &effinterp_proto::Plan,
    earlier: &effinterp_proto::Effect,
    later: &effinterp_proto::Effect,
) -> bool {
    shell_effects_in_order(plan, earlier, later, false, GapCheck::Danger)
}

/// A checkout in a foreground read loop finishes before a later foreground
/// list item.
pub(super) fn shell_unmerged_checkout_finishes_before(
    plan: &Plan,
    earlier: &effinterp_proto::Effect,
    later: &effinterp_proto::Effect,
) -> bool {
    shell_effects_in_order(plan, earlier, later, true, GapCheck::Excuse)
}

fn shell_effects_in_order(
    plan: &Plan,
    earlier: &effinterp_proto::Effect,
    later: &effinterp_proto::Effect,
    allow_read_loop: bool,
    check: GapCheck,
) -> bool {
    let Some(shell) = common_shell(plan, earlier, later) else {
        return false;
    };
    let (Some(first), Some(second)) = (
        shell_effect_span(plan, earlier, shell),
        shell_effect_span(plan, later, shell),
    ) else {
        return false;
    };
    if first.1 > second.0
        || !parsed_shell_order(plan, shell).is_some_and(|order| {
            (!order.may_repeat_or_defer()
                || allow_read_loop
                    && !order.may_repeat_or_defer
                    && earlier.execution != shell
                    && later.execution != shell
                    && order
                        .foreground_completion(
                            ByteSpan {
                                start: first.0,
                                end: first.1,
                            },
                            true,
                        )
                        .is_some_and(|end| end <= second.0))
                && !order.has_background_job
                && !(order.defines_functions
                    || order.first_source.is_some() && check == GapCheck::Excuse)
                && !order
                    .pipes
                    .iter()
                    .any(|pipe| (first.1..second.0).contains(pipe))
        })
    {
        return false;
    }
    enclosing_scripts_run_once(plan, shell)
}

/// Whether the request spells `later` after `earlier`, in a script that
/// runs both once: no loop, function or pipe can run `later` first. This
/// is the order the two have when typed alone, so a background job or a
/// sourced file elsewhere in the call leaves it standing, where
/// [`shell_effects_spelled_in_order`] fails. A background job holding
/// `earlier` itself can still let `later` run first; a check whose answer
/// takes a danger out of the plan uses this only where its answer for the
/// call typed alone would take the same danger out.
pub(crate) fn shell_effect_spelled_after(
    plan: &Plan,
    earlier: &effinterp_proto::Effect,
    later: &effinterp_proto::Effect,
) -> bool {
    let Some(shell) = common_shell(plan, earlier, later) else {
        return false;
    };
    let (Some(first), Some(second)) = (
        shell_effect_span(plan, earlier, shell),
        shell_effect_span(plan, later, shell),
    ) else {
        return false;
    };
    first.1 <= second.0
        && parsed_shell_order(plan, shell).is_some_and(|order| {
            !order.may_repeat_or_defer()
                && !order.defines_functions
                && !order
                    .pipes
                    .iter()
                    .any(|pipe| (first.1..second.0).contains(pipe))
        })
        && enclosing_scripts_run_once(plan, shell)
}

/// A script that runs again, or whose commands run elsewhere, can run a
/// later step before a second earlier one. One that runs `shell` beside
/// other commands still runs its steps in their order.
fn enclosing_scripts_run_once(plan: &Plan, shell: ExecutionNodeRef) -> bool {
    std::iter::successors(Some(shell), |node| {
        plan.execution_graph
            .edges
            .iter()
            .find(|edge| edge.to == *node && !edge.cycle)
            .map(|edge| edge.from)
    })
    .skip(1)
    .filter(|node| shell_source(plan, *node).is_some())
    .all(|node| {
        parsed_shell_order(plan, node)
            .is_some_and(|order| !order.may_repeat_or_defer() && !order.runs_indirectly())
    })
}

/// The innermost execution that runs a shell script (`shell_source`) and
/// is, or runs, both the calls that make `first` and `second`.
pub(super) fn common_shell(
    plan: &effinterp_proto::Plan,
    first: &effinterp_proto::Effect,
    second: &effinterp_proto::Effect,
) -> Option<effinterp_proto::ExecutionNodeRef> {
    let lineage = |node| {
        std::iter::successors(Some(node), |node| {
            plan.execution_graph
                .edges
                .iter()
                .find(|edge| edge.to == *node && !edge.cycle)
                .map(|edge| edge.from)
        })
        .collect::<Vec<_>>()
    };
    let first = lineage(first.execution);
    lineage(second.execution)
        .into_iter()
        .find(|node| first.contains(node) && shell_source(plan, *node).is_some())
}

/// The text of the shell script the execution `node` runs: the request's
/// own for the entry, or the script file or `-c` text a launched shell
/// runs.
pub(super) fn shell_source(
    plan: &effinterp_proto::Plan,
    node: effinterp_proto::ExecutionNodeRef,
) -> Option<&str> {
    let subject = if node == plan.execution_graph.entry {
        &plan.subject
    } else {
        &plan.execution_graph.nodes.get(node.0 as usize)?.subject
    };
    match subject {
        effinterp_proto::Subject::Shell { source, .. } => Some(source.as_str()),
        _ => None,
    }
}

/// Where in the script the execution `shell` runs the command that makes
/// `effect` is spelled, as `shell_effects_spelled_in_order` places it.
pub(super) fn shell_effect_span(
    plan: &effinterp_proto::Plan,
    effect: &effinterp_proto::Effect,
    shell: effinterp_proto::ExecutionNodeRef,
) -> Option<(u32, u32)> {
    use effinterp_proto::ProvenanceKind;
    let graph = &plan.execution_graph;
    if effect.execution == shell {
        // A launched script's own spans are those its execution anchors;
        // others its provenance reaches lie in the scripts around it.
        let anchored = |antecedents: &[effinterp_proto::ProvenanceRef]| {
            shell == graph.entry
                || antecedents.iter().any(|antecedent| {
                    plan.provenance
                        .get(antecedent.0 as usize)
                        .is_some_and(|node| {
                            node.kind == ProvenanceKind::Execution { node: shell.0 }
                        })
                })
        };
        let mut seen = std::collections::BTreeSet::new();
        let mut queue = effect.provenance.clone();
        let mut span: Option<(u32, u32)> = None;
        while let Some(reference) = queue.pop() {
            if !seen.insert(reference.0) {
                continue;
            }
            let node = plan.provenance.get(reference.0 as usize)?;
            if let ProvenanceKind::SourceSpan { start, end } = node.kind
                && anchored(&node.antecedents)
            {
                span = Some(span.map_or((start, end), |(first, last)| {
                    (first.min(start), last.max(end))
                }));
            }
            queue.extend(node.antecedents.iter().copied());
        }
        return span;
    }
    let mut node = effect.execution;
    loop {
        // An effect in a launched shell can outlive that shell's command.
        // Inspect its own source before placing the effect at the launcher.
        if shell_source(plan, node).is_some()
            && !parsed_shell_order(plan, node).is_some_and(|order| {
                !order.may_repeat_or_defer()
                    && !order.has_background_job
                    && !order.runs_indirectly()
            })
        {
            return None;
        }
        let edge = graph
            .edges
            .iter()
            .find(|edge| edge.to == node && !edge.cycle)?;
        if edge.from == shell {
            if edge.kind != ExecutionEdgeKind::Launch {
                return None;
            }
            let span = edge_source_span(plan, edge)?;
            return Some((span.start, span.end));
        }
        node = edge.from;
    }
}
