//! The execution owner of a plan record: the branch conditions under which
//! an effect or an incomplete-analysis record (a boundary) runs, and
//! whether two records belong to alternatives of the call that exclude each
//! other, such as the two outcomes of the `cd` in `cd build && make; cd ..;
//! rm -rf build`.
//!
//! An effect's owner is its own condition and the launch conditions of
//! every execution above it. A boundary's is the owner of the execution it
//! may belong to (`boundary_executions`). A boundary with no execution has no
//! owner and runs in every alternative, as does anything whose conditions
//! the plan does not state.
//!
//! Two records exclude each other only through the arms of a branch or a
//! short-circuit list of the request's own shell script that run at most
//! once in the call: the script cannot repeat, defer or background a
//! command, defines no function and sources no file, and no other
//! execution runs the same text (whose conditions would name the same
//! constructs). Everything else counts for every alternative.

use effinterp_proto::{Condition, ConditionAtom, ConditionKind, Effect, ExecutionNodeRef};

use super::shell_order::shell_source;
use crate::plan_view::PlanView;

/// The owners of one plan's executions, and the source digest of the entry
/// script whose constructs run at most once.
pub(crate) struct ExecutionOwners {
    /// What each execution's launch requires: the conditions of the
    /// `process.exec` effects that start it, joined, or none. The entry has
    /// none: it is the request.
    launch: Vec<Option<Condition>>,
    /// The one execution that launches each, when exactly one does.
    parent: Vec<Option<ExecutionNodeRef>>,
    once_digest: Option<String>,
}

impl ExecutionOwners {
    pub(crate) fn new(view: &PlanView<'_>) -> Self {
        let plan = view.plan();
        let graph = &plan.execution_graph;
        let mut launches = vec![Vec::new(); graph.nodes.len()];
        for effect in &plan.effects {
            if effect.operation.as_str() == "process.exec"
                && effect.execution != graph.entry
                && launches_own_execution(plan, effect)
            {
                launches[effect.execution.0 as usize].push(effect.condition.as_ref());
            }
        }
        // An execution runs when any of its launches does, so only what
        // every one of them requires holds; an unconditional one requires
        // nothing. The request's own execution always runs.
        let launch = launches
            .into_iter()
            .map(|conditions| {
                conditions
                    .into_iter()
                    .collect::<Option<Vec<_>>>()
                    .and_then(Condition::disjoin)
            })
            .collect();
        let mut incoming = vec![Vec::new(); graph.nodes.len()];
        for edge in graph.edges.iter().filter(|edge| !edge.cycle) {
            incoming[edge.to.0 as usize].push(edge.from);
        }
        let parent = incoming
            .into_iter()
            .map(|from| match from.as_slice() {
                [only] => Some(*only),
                _ => None,
            })
            .collect();
        Self {
            launch,
            parent,
            once_digest: once_run_entry_digest(view),
        }
    }

    /// The conditions every run of `execution` requires, innermost first.
    fn lineage(&self, execution: ExecutionNodeRef) -> Vec<&Condition> {
        let mut seen = vec![false; self.launch.len()];
        std::iter::successors(Some(execution), |node| {
            let parent = self.parent[node.0 as usize]?;
            (!std::mem::replace(&mut seen[parent.0 as usize], true)).then_some(parent)
        })
        .filter_map(|node| self.launch[node.0 as usize].as_ref())
        .collect()
    }

    /// The owner of an effect: its own condition and its execution's.
    fn effect_owner<'a>(&'a self, effect: &'a Effect) -> Vec<&'a Condition> {
        let mut owner = self.lineage(effect.execution);
        owner.extend(effect.condition.as_ref());
        owner
    }

    fn exclusive(&self, left: &[&Condition], right: &[&Condition]) -> bool {
        let Some(digest) = &self.once_digest else {
            return false;
        };
        let once = |atom: &ConditionAtom| {
            atom_eligible_for_once_exclusion(
                atom.origin.kind,
                atom.origin.call_instance.is_some(),
                atom.origin.source_digest == *digest,
            )
        };
        lineages_exclusive(true, left, right, |l, r| l.excludes(r, &once))
    }

    /// Whether the effects at `left` and `right` belong to alternatives
    /// that exclude each other.
    pub(crate) fn effects_exclusive(
        &self,
        plan: &effinterp_proto::Plan,
        left: usize,
        right: usize,
    ) -> bool {
        self.exclusive(
            &self.effect_owner(&plan.effects[left]),
            &self.effect_owner(&plan.effects[right]),
        )
    }

    /// Whether the boundary at `boundary` belongs to an alternative that
    /// excludes the one of the effect at `effect`: every execution it may
    /// belong to does. A boundary with no execution runs in every
    /// alternative.
    /// Excuse checks use it to spare a gap only when it is proven exclusive.
    pub(crate) fn boundary_excludes_effect(
        &self,
        plan: &effinterp_proto::Plan,
        boundary: usize,
        effect: usize,
    ) -> bool {
        let owners = boundary_executions(plan, boundary);
        let effect = self.effect_owner(&plan.effects[effect]);
        boundary_owners_exclude(&owners, |execution| {
            self.exclusive(&self.lineage(*execution), &effect)
        })
    }
}

/// Whether a condition atom belongs to a branch or short-circuit construct of
/// the entry script that runs at most once.
const fn atom_eligible_for_once_exclusion(
    kind: ConditionKind,
    has_call_instance: bool,
    digest_matches: bool,
) -> bool {
    matches!(kind, ConditionKind::Branch | ConditionKind::ShortCircuit)
        && !has_call_instance
        && digest_matches
}

/// Pairwise exclusion between two condition lineages under an optional
/// once-run entry digest.
fn lineages_exclusive<T>(
    has_once_digest: bool,
    left: &[T],
    right: &[T],
    mut excludes: impl FnMut(&T, &T) -> bool,
) -> bool {
    has_once_digest && left.iter().any(|l| right.iter().any(|r| excludes(l, r)))
}

/// A boundary excludes an effect only when it has at least one owning
/// execution and EVERY owning execution excludes the effect.
fn boundary_owners_exclude<T>(owners: &[T], excludes_effect: impl FnMut(&T) -> bool) -> bool {
    !owners.is_empty() && owners.iter().all(excludes_effect)
}

#[cfg(kani)]
mod kani_proofs;

/// Whether the `process.exec` effect starts its own execution: its
/// provenance reaches that execution, as the argv the launch reads does.
fn launches_own_execution(plan: &effinterp_proto::Plan, effect: &Effect) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    let mut pending = effect.provenance.clone();
    while let Some(reference) = pending.pop() {
        if !seen.insert(reference.0) {
            continue;
        }
        let Some(node) = plan.provenance.get(reference.0 as usize) else {
            return false;
        };
        if node.kind
            == (effinterp_proto::ProvenanceKind::Execution {
                node: effect.execution.0,
            })
        {
            return true;
        }
        pending.extend(node.antecedents.iter().copied());
    }
    false
}

/// The executions a boundary may belong to: the graph nodes that carry it,
/// such as a file a launched interpreter could not read, or else every
/// execution its provenance reaches first. `Plan::boundary_execution` takes the
/// nearest one; an owner must hold for each.
fn boundary_executions(plan: &effinterp_proto::Plan, index: usize) -> Vec<ExecutionNodeRef> {
    let carried = (0..plan.execution_graph.nodes.len())
        .filter(|node| {
            plan.execution_graph.nodes[*node]
                .boundary
                .is_some_and(|boundary| boundary.0 as usize == index)
        })
        .map(|node| ExecutionNodeRef(node as u32))
        .collect::<Vec<_>>();
    if !carried.is_empty() {
        return carried;
    }
    let mut executions = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut pending = plan.boundaries[index].provenance.clone();
    while let Some(reference) = pending.pop() {
        if !seen.insert(reference.0) {
            continue;
        }
        let Some(node) = plan.provenance.get(reference.0 as usize) else {
            return Vec::new();
        };
        match node.kind {
            effinterp_proto::ProvenanceKind::Execution { node } => {
                executions.push(ExecutionNodeRef(node));
            }
            _ => pending.extend(node.antecedents.iter().copied()),
        }
    }
    executions
}

/// The source digest that names the constructs of the entry script, when
/// each of them runs at most once in the call.
fn once_run_entry_digest(view: &PlanView<'_>) -> Option<String> {
    let plan = view.plan();
    let entry = plan.execution_graph.entry;
    let source = shell_source(plan, entry)?;
    let order = view.entry_shell_order()?;
    let once =
        !order.may_repeat_or_defer() && !order.has_background_job && !order.runs_indirectly();
    let unique = (0..plan.execution_graph.nodes.len() as u32)
        .map(ExecutionNodeRef)
        .filter(|node| *node != entry)
        .all(|node| shell_source(plan, node) != Some(source));
    (once && unique).then(|| {
        effinterp_proto::stable_hash(effinterp_proto::CONDITION_SOURCE_HASH_DOMAIN, &source)
    })
}
