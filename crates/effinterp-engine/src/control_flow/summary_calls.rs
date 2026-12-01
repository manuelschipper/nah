//! Call sites and continuations in a retained summary graph.

use std::collections::BTreeMap;

use super::exception_handlers::stamp_exn;
use super::{ControlExit, ControlFact, ControlFlow, Exn, Requirements, Span};

/// Callee continuation used when recomputing a stored caller graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallContract {
    /// A normal continuation is possible, including unproved handler returns.
    pub returns: bool,
    /// A proven successful completion exists; this is the success witness.
    pub succeeds: bool,
    pub may_exit: bool,
    pub throws: bool,
    pub escaping: Exn,
}

impl CallContract {
    pub fn from_flags(returns: bool, may_exit: bool, throws: bool) -> Self {
        Self {
            returns,
            succeeds: returns,
            may_exit,
            throws,
            escaping: Exn::Unknown,
        }
    }
}

impl ControlFlow {
    /// Project a summary graph onto call slots while retaining its control paths.
    pub(crate) fn calls_only(&self) -> Self {
        let mut flow = self.clone();
        for node in &mut flow.nodes {
            if !crate::limits::summary_step() {
                return Self::widened();
            }
            node.facts
                .retain(|fact| matches!(fact, ControlFact::Call(_) | ControlFact::CallSuccess(_)));
            node.throw_facts
                .retain(|fact| matches!(fact, ControlFact::Call(_)));
        }
        flow
    }

    /// Bind summary call slots by source span after a separate call-edge walk.
    pub(crate) fn bind_calls(&mut self, calls: &BTreeMap<Span, u32>) {
        for node in &mut self.nodes {
            if !crate::limits::summary_step() {
                self.saturated = true;
                return;
            }
            if let Some(slot) = node.site.and_then(|site| calls.get(&site)) {
                if node.lookup {
                    node.lookup_call = node.throws.then_some(*slot);
                    continue;
                }
                node.facts.push(ControlFact::Call(*slot));
                node.facts.push(ControlFact::CallSuccess(*slot));
                node.throw_facts.push(ControlFact::Call(*slot));
            }
        }
        for (node, exit) in &mut self.exits {
            if matches!(exit, ControlExit::Unknown)
                && self.nodes[*node as usize].call_return
                && let Some(slot) = self.nodes[*node as usize]
                    .site
                    .and_then(|site| calls.get(&site))
            {
                *exit = ControlExit::Call { slot: *slot };
            }
        }
    }

    /// Substitute a same-file callee's guarantees without merging distinct
    /// source occurrences of its effects.
    pub(crate) fn inline_call(
        &mut self,
        call: u32,
        requirements: &Requirements,
        slots: &[Option<u32>],
    ) {
        for node in &mut self.nodes {
            if !crate::limits::summary_step() {
                self.saturated = true;
                return;
            }
            if node.lookup_call == Some(call) {
                node.throws = false;
                continue;
            }
            if !node.call_return || !node.facts.contains(&ControlFact::Call(call)) {
                continue;
            }
            debug_assert_eq!(
                node.facts
                    .iter()
                    .filter(|fact| matches!(fact, ControlFact::Call(_)))
                    .count(),
                1
            );
            if crate::limits::summary_charge(
                (requirements.on_success.len() + requirements.on_throw.len()) as u64,
            )
            .is_err()
            {
                self.saturated = true;
                return;
            }
            node.facts
                .extend(requirements.on_success.iter().filter_map(|fact| {
                    match fact {
                        ControlFact::Effect(slot) => slots
                            .get(*slot as usize)
                            .copied()
                            .flatten()
                            .map(ControlFact::Effect),
                        _ => None,
                    }
                }));
            node.throws = requirements.throws;
            if requirements.throws {
                stamp_exn(&mut node.exn, requirements.escaping.clone());
            }
            node.throw_facts
                .extend(requirements.on_throw.iter().filter_map(|fact| {
                    match fact {
                        ControlFact::Effect(slot) => slots
                            .get(*slot as usize)
                            .copied()
                            .flatten()
                            .map(ControlFact::Effect),
                        _ => None,
                    }
                }));
            if !requirements.may_exit
                && !requirements.succeeds
                && !requirements.fails
                && !requirements.may_return
            {
                node.blocks = true;
            }
            node.maybe_return = requirements.may_return && !requirements.succeeds;
        }
        self.exits.retain(|(node, exit)| {
            if matches!(exit, ControlExit::Unwind) {
                return true;
            }
            let node = &self.nodes[*node as usize];
            if !node.call_return || !node.facts.contains(&ControlFact::Call(call)) {
                return true;
            }
            !node.blocks
                && (requirements.may_exit
                    || !matches!(exit, ControlExit::Call { slot } if *slot == call))
        });
    }

    /// Unresolved calls may divert control at lookup or on evaluation.
    pub fn unresolved_calls(&self) -> impl Iterator<Item = u32> + '_ {
        self.exits
            .iter()
            .filter_map(|(_, exit)| match exit {
                ControlExit::Call { slot } => Some(*slot),
                _ => None,
            })
            .chain(self.nodes.iter().filter_map(|node| node.lookup_call))
    }

    /// Effect slots established at a recorded call site. These are usable
    /// only when the caller independently proves that call required.
    pub fn effects_at_calls(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.nodes
            .iter()
            .filter(|_| !self.saturated)
            .flat_map(|node| {
                node.facts
                    .iter()
                    .filter_map(|fact| match fact {
                        ControlFact::Call(slot) => Some(*slot),
                        _ => None,
                    })
                    .flat_map(move |call| {
                        node.facts.iter().filter_map(move |fact| match fact {
                            ControlFact::Effect(effect)
                                if !node.throws || node.throw_facts.contains(fact) =>
                            {
                                Some((*effect, call))
                            }
                            _ => None,
                        })
                    })
            })
    }
}
