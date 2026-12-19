//! Required-on-success reachability over a resolved callable graph.

use std::collections::BTreeSet;

use super::exception_handlers::{ExceptionMatch, match_exception_handler};
use super::{
    CallContract, ControlExit, ControlFact, ControlFlow, ControlNode, Exn, FACT_BYTES, NODE_BYTES,
};

/// What a callable guarantees to the construct that ran it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requirements {
    /// Facts reached on every exceptional completion.
    pub on_throw: BTreeSet<ControlFact>,
    pub throws: bool,
    /// Facts reached on every successful completion, unknown exits included.
    pub on_success: BTreeSet<ControlFact>,
    /// Facts reached on every normal completion, whatever its status.
    pub on_completion: BTreeSet<ControlFact>,
    /// A successful normal completion is reachable.
    pub succeeds: bool,
    /// A failing normal completion is reachable.
    pub fails: bool,
    /// Unknown code may complete the invocation from inside the callable.
    pub may_exit: bool,
    /// A normal return is possible, including unproved handler matches.
    pub may_return: bool,
    /// Union of exception labels that still escape the callable.
    pub escaping: Exn,
}

impl Requirements {
    /// Nothing is proven and every continuation stays possible.
    pub fn unknown() -> Self {
        Self {
            on_throw: BTreeSet::new(),
            throws: true,
            on_success: BTreeSet::new(),
            on_completion: BTreeSet::new(),
            succeeds: true,
            fails: true,
            may_exit: true,
            may_return: true,
            escaping: Exn::Unknown,
        }
    }
}

impl ControlFlow {
    /// Forward must-set fixpoint over a validated graph. Unreached predecessors
    /// are lattice top. Only reachable exits participate in the intersection.
    /// With no reachable exit, the required fact sets are empty. Every iteration
    /// and scratch set is charged, and a refused charge proves nothing.
    pub(super) fn solve_control_requirements(
        &self,
        discharged: &mut dyn FnMut(&str) -> bool,
        calls: &mut dyn FnMut(u32) -> Option<CallContract>,
        charge: &mut dyn FnMut(u64, u64) -> bool,
    ) -> Requirements {
        let distinct = self
            .nodes
            .iter()
            .flat_map(|node| node.facts.iter().chain(&node.throw_facts))
            .collect::<BTreeSet<_>>()
            .len() as u64;
        let scratch = (self.nodes.len() as u64).saturating_mul(NODE_BYTES + distinct * FACT_BYTES);
        if !charge(1, scratch) {
            return Requirements::unknown();
        }
        let mut states: Vec<Option<BTreeSet<ControlFact>>> = vec![None; self.nodes.len()];
        let mut proven = vec![false; self.nodes.len()];
        let mut maybe = vec![false; self.nodes.len()];
        let mut call_returns = vec![true; self.nodes.len()];
        let mut call_succeeds: Vec<bool> =
            self.nodes.iter().map(|node| !node.maybe_return).collect();
        let mut call_may_exit = vec![true; self.nodes.len()];
        let mut call_throws: Vec<_> = self.nodes.iter().map(|node| node.throws).collect();
        let mut call_escaping: Vec<Option<Exn>> = vec![None; self.nodes.len()];
        for (index, node) in self.nodes.iter().enumerate() {
            if let Some(slot) = node.lookup_call
                && let Some(contract) = calls(slot)
            {
                call_throws[index] = contract.throws;
                if contract.throws {
                    call_escaping[index] = Some(contract.escaping);
                }
            }
        }
        for (node, exit) in &self.exits {
            if let ControlExit::Call { slot } = exit
                && let Some(contract) = calls(*slot)
            {
                call_returns[*node as usize] = contract.returns;
                call_succeeds[*node as usize] = contract.succeeds;
                call_may_exit[*node as usize] = contract.may_exit;
                call_throws[*node as usize] = contract.throws;
                if contract.throws {
                    call_escaping[*node as usize] = Some(contract.escaping);
                }
            }
        }
        // States only descend once assigned, so each node changes at most
        // once per fact plus its first assignment. Proven/maybe bits are
        // monotonic and need a couple of extra rounds.
        let rounds = (distinct + 4).saturating_mul(self.nodes.len() as u64);
        let mut converged = false;
        for _ in 0..=rounds {
            let mut changed = false;
            for (index, node) in self.nodes.iter().enumerate() {
                if !charge(1 + node.predecessors.len() as u64, 0) {
                    return Requirements::unknown();
                }
                let mut next = (index == 0).then(BTreeSet::new);
                let mut next_proven = index == 0;
                let mut next_maybe = false;
                for predecessor in &node.predecessors {
                    let from = &self.nodes[*predecessor as usize];
                    let Some(incoming) = &states[*predecessor as usize] else {
                        continue;
                    };
                    let edge = if node.catch.is_some() {
                        match self.handler_edge(*predecessor, node, &call_escaping, charge) {
                            None | Some(ExceptionMatch::No) => continue,
                            Some(ExceptionMatch::Yes)
                                if self.path_maybe(*predecessor, &proven, &maybe) =>
                            {
                                EdgeKind::Maybe
                            }
                            Some(ExceptionMatch::Yes) => EdgeKind::Proven,
                            Some(ExceptionMatch::Maybe) => EdgeKind::Maybe,
                        }
                    } else if node.exceptional {
                        if !call_throws[*predecessor as usize] {
                            continue;
                        }
                        if self.path_maybe(*predecessor, &proven, &maybe) {
                            EdgeKind::Maybe
                        } else {
                            EdgeKind::Throw
                        }
                    } else {
                        let Some(kind) = classify_normal_edge(
                            from.blocks,
                            call_returns[*predecessor as usize],
                            proven[*predecessor as usize],
                            maybe[*predecessor as usize],
                            call_succeeds[*predecessor as usize],
                        ) else {
                            continue;
                        };
                        kind
                    };
                    let facts = if node.exceptional {
                        &from.throw_facts
                    } else {
                        &from.facts
                    };
                    match &mut next {
                        None => {
                            let mut incoming = incoming.clone();
                            incoming.extend(facts.iter().copied());
                            next = Some(incoming);
                        }
                        Some(next) => {
                            next.retain(|fact| incoming.contains(fact) || facts.contains(fact))
                        }
                    }
                    match edge {
                        EdgeKind::Proven => next_proven = true,
                        EdgeKind::Maybe => next_maybe = true,
                        EdgeKind::Throw => {}
                    }
                }
                if next != states[index]
                    || next_proven != proven[index]
                    || next_maybe != maybe[index]
                {
                    states[index] = next;
                    proven[index] = next_proven;
                    maybe[index] = next_maybe;
                    changed = true;
                }
            }
            if !changed {
                converged = true;
                break;
            }
        }
        if !converged {
            return Requirements::unknown();
        }
        let mut success: Option<BTreeSet<ControlFact>> = None;
        let mut completion: Option<BTreeSet<ControlFact>> = None;
        let mut thrown: Option<BTreeSet<ControlFact>> = None;
        let mut escaping: Option<Exn> = None;
        let mut requirements = Requirements {
            on_throw: BTreeSet::new(),
            throws: false,
            on_success: BTreeSet::new(),
            on_completion: BTreeSet::new(),
            succeeds: false,
            fails: false,
            may_exit: false,
            may_return: false,
            escaping: Exn::Unknown,
        };
        let mut proven_exits = Vec::new();
        let mut maybe_exits = Vec::new();
        for (node, exit) in &self.exits {
            if !charge(1, 0) {
                return Requirements::unknown();
            }
            if matches!(exit, ControlExit::Call { .. }) && !call_may_exit[*node as usize] {
                continue;
            }
            if matches!(exit, ControlExit::Unwind) && !call_throws[*node as usize] {
                continue;
            }
            if let ControlExit::Import { module } = exit
                && discharged(module)
            {
                continue;
            }
            if !call_returns[*node as usize]
                && matches!(exit, ControlExit::Success | ControlExit::Failure)
            {
                continue;
            }
            let Some(state) = &states[*node as usize] else {
                continue;
            };
            let facts = if matches!(exit, ControlExit::Unwind) {
                &self.nodes[*node as usize].throw_facts
            } else {
                &self.nodes[*node as usize].facts
            };
            match exit {
                ControlExit::Throw | ControlExit::Unwind => {
                    if self.yes_handler_consumes(*node, u32::MAX, &call_escaping, charge) {
                        continue;
                    }
                    requirements.throws = true;
                    let label = self.throw_exn(*node as usize, &call_escaping);
                    escaping = Some(match escaping.take() {
                        None => label,
                        Some(prev) => prev.join(label),
                    });
                    if !intersect(&mut thrown, state, facts, charge) {
                        return Requirements::unknown();
                    }
                }
                // A site that only maybe returns cannot witness a successful
                // completion at its own exit either, exactly as it cannot
                // prove one for the paths that leave it.
                _ => match classify_exit_reach(
                    proven[*node as usize],
                    maybe[*node as usize],
                    call_succeeds[*node as usize],
                ) {
                    ExitReach::Proven => proven_exits.push((state, facts, exit)),
                    ExitReach::Maybe => maybe_exits.push((state, facts, exit)),
                    ExitReach::Unreachable => {}
                },
            }
        }
        requirements.may_return = !proven_exits.is_empty() || !maybe_exits.is_empty();
        if !proven_exits.is_empty() {
            for (set_flags, state, facts, exit) in proven_exits
                .iter()
                .map(|(state, facts, exit)| (true, *state, *facts, *exit))
                .chain(
                    maybe_exits
                        .iter()
                        .map(|(state, facts, exit)| (false, *state, *facts, *exit)),
                )
            {
                let successful = match exit {
                    ControlExit::Success => {
                        if set_flags {
                            requirements.succeeds = true;
                        }
                        true
                    }
                    ControlExit::Failure => {
                        if set_flags {
                            requirements.fails = true;
                        }
                        false
                    }
                    ControlExit::Unknown
                    | ControlExit::Import { .. }
                    | ControlExit::Call { .. } => {
                        requirements.may_exit = true;
                        true
                    }
                    ControlExit::Throw | ControlExit::Unwind => unreachable!("classified above"),
                };
                if successful && !intersect(&mut success, state, facts, charge) {
                    return Requirements::unknown();
                }
                if !intersect(&mut completion, state, facts, charge) {
                    return Requirements::unknown();
                }
            }
        }
        requirements.on_success = success.unwrap_or_default();
        requirements.on_completion = completion.unwrap_or_default();
        requirements.on_throw = thrown.unwrap_or_default();
        if requirements.throws {
            requirements.escaping = escaping.unwrap_or(Exn::Unknown);
        }
        requirements
    }

    fn throw_exn(&self, index: usize, overlay: &[Option<Exn>]) -> Exn {
        let node = &self.nodes[index];
        if node.exceptional {
            node.predecessors
                .first()
                .map(|pred| self.node_exn(*pred as usize, overlay))
                .unwrap_or(Exn::Unknown)
        } else {
            self.node_exn(index, overlay)
        }
    }

    fn node_exn(&self, index: usize, overlay: &[Option<Exn>]) -> Exn {
        overlay
            .get(index)
            .cloned()
            .flatten()
            .unwrap_or_else(|| self.nodes[index].exn.clone())
    }

    fn handler_edge(
        &self,
        pred: u32,
        node: &ControlNode,
        overlay: &[Option<Exn>],
        charge: &mut dyn FnMut(u64, u64) -> bool,
    ) -> Option<ExceptionMatch> {
        let catch = node.catch.as_ref()?;
        if self.yes_handler_consumes(pred, node.catch_order, overlay, charge) {
            return Some(ExceptionMatch::No);
        }
        let exn = self.throw_exn(pred as usize, overlay);
        Some(match_exception_handler(&exn, catch, charge))
    }

    fn path_maybe(&self, pred: u32, proven: &[bool], maybe: &[bool]) -> bool {
        let mut idx = pred as usize;
        for _ in 0..8 {
            if !self.nodes.get(idx).is_some_and(|node| node.exceptional) {
                break;
            }
            match self.nodes[idx].predecessors.first() {
                Some(next) => idx = *next as usize,
                None => break,
            }
        }
        maybe.get(idx).copied().unwrap_or(false) && !proven.get(idx).copied().unwrap_or(false)
    }

    fn yes_handler_consumes(
        &self,
        pred: u32,
        before_order: u32,
        overlay: &[Option<Exn>],
        charge: &mut dyn FnMut(u64, u64) -> bool,
    ) -> bool {
        let exn = self.throw_exn(pred as usize, overlay);
        self.nodes.iter().any(|node| {
            node.catch.as_ref().is_some_and(|catch| {
                node.catch_order < before_order
                    && node.predecessors.contains(&pred)
                    && match_exception_handler(&exn, catch, charge) == ExceptionMatch::Yes
            })
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EdgeKind {
    Proven,
    Maybe,
    Throw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExitReach {
    Proven,
    Maybe,
    Unreachable,
}

/// Classifies a normal (non-exceptional, non-catch) predecessor edge.
fn classify_normal_edge(
    from_blocks: bool,
    call_returns: bool,
    pred_proven: bool,
    pred_maybe: bool,
    call_succeeds: bool,
) -> Option<EdgeKind> {
    if from_blocks || !call_returns {
        None
    } else if pred_proven && call_succeeds {
        Some(EdgeKind::Proven)
    } else if pred_maybe || !call_succeeds {
        Some(EdgeKind::Maybe)
    } else {
        // An uncaught throw that entered cleanup is not itself success, but a
        // later return from that cleanup is a real normal completion.
        Some(EdgeKind::Proven)
    }
}

/// Classifies whether a normal exit node can witness a proven completion, only
/// a maybe completion, or neither.
fn classify_exit_reach(proven: bool, maybe: bool, call_succeeds: bool) -> ExitReach {
    if proven && call_succeeds {
        ExitReach::Proven
    } else if proven || maybe {
        ExitReach::Maybe
    } else {
        ExitReach::Unreachable
    }
}

#[cfg(kani)]
mod kani_proofs;

fn intersect(
    target: &mut Option<BTreeSet<ControlFact>>,
    state: &BTreeSet<ControlFact>,
    facts: &[ControlFact],
    charge: &mut dyn FnMut(u64, u64) -> bool,
) -> bool {
    let work = match target {
        None => state.len() + facts.len(),
        Some(target) => target.len().saturating_mul(1 + facts.len()),
    };
    if !charge(work as u64, 0) {
        return false;
    }
    match target {
        None => {
            let mut initial = state.clone();
            initial.extend(facts.iter().copied());
            *target = Some(initial);
        }
        Some(target) => target.retain(|fact| state.contains(fact) || facts.contains(fact)),
    }
    true
}
