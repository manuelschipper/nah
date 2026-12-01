//! Site facts from frontend walks resolve the callable syntax graph.

use std::collections::BTreeMap;

use super::{ControlGraph, Phase};
use crate::control_flow::exception_handlers::stamp_exn;
use crate::control_flow::{
    ControlExit, ControlFact, ControlFlow, Exn, Requirements, Span, charge_control,
};

/// One walk's knowledge about a site, registered at its source span.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SiteFacts {
    pub reference_known: bool,
    pub throw_facts: Vec<ControlFact>,
    pub throws: bool,
    /// Only the callee's continuation is unknown, not an additional callback
    /// or opaque mechanism at the containing site.
    pub call_return: bool,
    /// Facts established whenever the construct is evaluated and control
    /// continues past it.
    pub facts: Vec<ControlFact>,
    /// Facts established only when a shell command completes successfully.
    pub success: Vec<ControlFact>,
    /// Whether control can continue past the construct.
    pub returns: bool,
    /// How unknown code inside the construct may complete the invocation.
    pub exit: Option<ControlExit>,
    /// The construct's proof is provisional, so the callable proves nothing.
    pub widen: bool,
    /// Exception labels this site may raise.
    pub thrown: Exn,
    /// A proven successful continuation, not only an unproved match return.
    pub succeeds: bool,
}

impl SiteFacts {
    /// A construct whose evaluation is modeled and which always continues.
    pub(crate) fn known(facts: Vec<ControlFact>) -> Self {
        Self {
            reference_known: true,
            throw_facts: facts.clone(),
            throws: true,
            facts,
            returns: true,
            succeeds: true,
            ..Self::default()
        }
    }

    /// A construct whose continuation is unknown.
    pub(crate) fn unknown() -> Self {
        Self {
            throws: true,
            returns: true,
            succeeds: true,
            exit: Some(ControlExit::Unknown),
            ..Self::default()
        }
    }

    pub(crate) fn widened() -> Self {
        Self {
            widen: true,
            ..Self::unknown()
        }
    }

    /// A callee's guarantees at a call that returns when the callee succeeds.
    pub(crate) fn call(
        requirements: &Requirements,
        map: impl Fn(ControlFact) -> Option<ControlFact>,
    ) -> Self {
        Self {
            throw_facts: requirements
                .on_throw
                .iter()
                .copied()
                .filter_map(&map)
                .collect(),
            reference_known: true,
            throws: requirements.throws,
            facts: requirements
                .on_success
                .iter()
                .copied()
                .filter_map(&map)
                .collect(),
            success: Vec::new(),
            returns: requirements.succeeds || requirements.may_return || requirements.fails,
            succeeds: requirements.succeeds,
            call_return: true,
            exit: requirements.may_exit.then_some(ControlExit::Unknown),
            widen: false,
            thrown: requirements.escaping.clone(),
        }
    }

    /// Several walks reached the same site: they are alternatives, so only
    /// facts every alternative established survive.
    pub(crate) fn merge(&mut self, other: &Self) {
        self.reference_known &= other.reference_known;
        self.throw_facts
            .retain(|fact| other.throw_facts.contains(fact));
        match (self.throws, other.throws) {
            (true, true) => self.thrown = self.thrown.clone().join(other.thrown.clone()),
            (false, true) => self.thrown = other.thrown.clone(),
            _ => {}
        }
        self.throws |= other.throws;
        self.call_return &= other.call_return;
        self.facts.retain(|fact| other.facts.contains(fact));
        self.success.retain(|fact| other.success.contains(fact));
        self.returns |= other.returns;
        self.succeeds |= other.succeeds;
        self.exit = match (self.exit.take(), &other.exit) {
            (None, exit) => exit.clone(),
            (exit, None) => exit,
            (Some(left), Some(right)) if left == *right => Some(left),
            _ => Some(ControlExit::Unknown),
        };
        self.widen |= other.widen;
    }
}

impl ControlGraph {
    /// Resolve site facts by source span, intersecting registrations from alternative walks.
    pub(in crate::control_flow) fn resolve_control_sites(
        self,
        registrations: Vec<(Span, SiteFacts)>,
    ) -> (ControlFlow, Requirements, Option<&'static str>) {
        let ControlGraph {
            mut flow,
            sites,
            guards,
            budget,
            caps,
            bytes,
            mut work,
            mut refused,
            ..
        } = self;
        let mut facts: BTreeMap<Span, SiteFacts> = BTreeMap::new();
        for (span, registered) in registrations {
            match facts.get_mut(&span) {
                Some(existing) => existing.merge(&registered),
                None => {
                    facts.insert(span, registered);
                }
            }
        }
        // Exits the syntax attached to a site's node describe control
        // continuing past it; the site's own exits are added below.
        let structural = flow.exits.len();
        for site in &sites {
            let node = &mut flow.nodes[site.node as usize];
            match (facts.get(&site.span), site.phase) {
                (None, Phase::Evaluate) => {
                    if site.opaque {
                        node.throws = true;
                        node.call_return = true;
                        flow.exits.push((site.node, ControlExit::Unknown));
                    }
                }
                (None, Phase::Lookup) => node.throws = true,
                (Some(registered), Phase::Lookup) => {
                    node.throws = !registered.reference_known;
                    if node.throws && registered.call_return {
                        let mut calls = registered.facts.iter().filter_map(|fact| match fact {
                            ControlFact::Call(slot) => Some(*slot),
                            _ => None,
                        });
                        if let (Some(slot), None) = (calls.next(), calls.next()) {
                            node.lookup_call = Some(slot);
                        }
                    }
                }
                (None, Phase::Success) => {}
                (Some(registered), Phase::Evaluate) => {
                    node.throws = registered.throws;
                    if registered.throws {
                        stamp_exn(&mut node.exn, registered.thrown.clone());
                    }
                    node.throw_facts = registered.throw_facts.clone();
                    node.call_return = registered.call_return;
                    flow.saturated |= registered.widen;
                    node.facts = registered.facts.clone();
                    node.facts
                        .extend(registered.facts.iter().filter_map(|fact| match fact {
                            ControlFact::Call(slot) => Some(ControlFact::CallSuccess(*slot)),
                            _ => None,
                        }));
                    node.blocks = !registered.returns;
                    node.maybe_return = registered.returns && !registered.succeeds;
                    if let Some(exit) = &registered.exit {
                        let mut calls = registered.facts.iter().filter_map(|fact| match fact {
                            ControlFact::Call(slot) => Some(*slot),
                            _ => None,
                        });
                        let exit = match (exit, calls.next(), calls.next()) {
                            (ControlExit::Unknown, Some(slot), None) if registered.call_return => {
                                ControlExit::Call { slot }
                            }
                            _ => exit.clone(),
                        };
                        flow.exits.push((site.node, exit));
                    }
                }
                (Some(registered), Phase::Success) => {
                    node.facts = registered.success.clone();
                }
            }
        }
        let mut index = 0;
        flow.exits.retain(|(node, exit)| {
            index += 1;
            index > structural
                || !flow.nodes[*node as usize].blocks
                || matches!(exit, ControlExit::Unwind)
        });
        for (node, span) in guards {
            if !flow.nodes[node as usize].blocks
                && !facts
                    .get(&span)
                    .is_some_and(|registered| registered.exit.is_none() && !registered.widen)
            {
                flow.exits.push((node, ControlExit::Success));
            }
        }
        let mut scratch = 0;
        let requirements = flow.requirements(&mut |_| false, &mut |_| None, &mut |steps, bytes| {
            match charge_control(&budget, caps, &mut work, steps, bytes) {
                Ok(()) => {
                    scratch += bytes;
                    true
                }
                Err(limit) => {
                    refused.get_or_insert(limit);
                    false
                }
            }
        });
        if let Some(budget) = &budget {
            budget.release_bytes(bytes + scratch);
        }
        (flow, requirements, refused)
    }
}
