//! Callable syntax graphs, before the frontend registers what each site did.

use std::rc::Rc;

use crate::nest::Budget;

use super::{
    ControlCaps, ControlExit, ControlFlow, ControlNode, MAX_GRAPH_DEPTH, NODE_BYTES, Span,
    charge_control,
};

mod control_jumps;
mod site_facts;

pub(crate) use control_jumps::ControlJump;
pub(crate) use site_facts::SiteFacts;

use control_jumps::ControlScope;

/// The node a path reached; `None` means the path does not continue.
pub(crate) type Frontier = Option<u32>;

/// Which completion of a site its registered facts describe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Resolve the callable before evaluating its arguments.
    Lookup,
    /// The construct was evaluated and control continued past it.
    Evaluate,
    /// A shell command completed with a successful status.
    Success,
}

#[derive(Debug, Clone)]
struct Site {
    span: Span,
    node: u32,
    phase: Phase,
    /// An unregistered site may run unknown code that completes the invocation.
    opaque: bool,
}

/// A callable graph under construction from syntax.
#[derive(Clone)]
pub(crate) struct ControlGraph {
    exceptions: bool,
    flow: ControlFlow,
    sites: Vec<Site>,
    /// Nodes that leave successfully unless the construct at the span is
    /// registered as unable to divert control there.
    guards: Vec<(u32, Span)>,
    scopes: Vec<ControlScope>,
    budget: Option<Rc<Budget>>,
    caps: ControlCaps,
    bytes: u64,
    work: u64,
    depth: u32,
    refused: Option<&'static str>,
    catch_seq: u32,
}

/// Syntax shared by calls to one definition; per-call facts are never cached.
pub(crate) struct ControlGraphTemplate(ControlGraph);

impl ControlGraphTemplate {
    pub(crate) fn instantiate(&self, graph: &mut ControlGraph) {
        if !graph.charge_control_graph(self.0.work, self.0.bytes) {
            return;
        }
        let budget = graph.budget.clone();
        *graph = self.0.clone();
        graph.budget = budget;
    }
}

impl Drop for ControlGraphTemplate {
    fn drop(&mut self) {
        if let Some(budget) = &self.0.budget {
            budget.release_bytes(self.0.bytes);
        }
    }
}

impl ControlGraph {
    pub(crate) fn template(&self) -> Option<ControlGraphTemplate> {
        if let Some(budget) = &self.budget
            && !budget.try_charge_condition(0, self.bytes)
        {
            return None;
        }
        Some(ControlGraphTemplate(self.clone()))
    }

    /// Start an empty syntax graph that shares the caller's analysis budget.
    pub(crate) fn new(budget: Option<Rc<Budget>>, caps: ControlCaps) -> Self {
        Self {
            exceptions: false,
            flow: ControlFlow::default(),
            sites: Vec::new(),
            guards: Vec::new(),
            scopes: Vec::new(),
            budget,
            caps,
            bytes: 0,
            work: 0,
            depth: 0,
            refused: None,
            catch_seq: 0,
        }
    }

    /// Charge retained bytes until graph resolution releases them.
    pub(super) fn charge_control_graph(&mut self, work: u64, bytes: u64) -> bool {
        if self.flow.saturated {
            return false;
        }
        match charge_control(&self.budget, self.caps, &mut self.work, work, bytes) {
            Ok(()) => {
                self.bytes += bytes;
                true
            }
            Err(limit) => {
                self.refused = Some(limit);
                self.flow.saturated = true;
                false
            }
        }
    }

    fn node(&mut self, predecessors: Vec<u32>) -> Frontier {
        if self.flow.nodes.len() as u64 >= self.caps.nodes {
            self.refused = Some("max_causal_nodes");
            self.flow.saturated = true;
            return None;
        }
        if !self.charge_control_graph(1, NODE_BYTES + 4 * predecessors.len() as u64) {
            return None;
        }
        self.flow.nodes.push(ControlNode {
            call_return: false,
            site: None,
            predecessors,
            facts: Vec::new(),
            blocks: false,
            ..Default::default()
        });
        Some(self.flow.nodes.len() as u32 - 1)
    }

    /// The callable's entry; every other node descends from it.
    pub(crate) fn entry(&mut self) -> Frontier {
        if self.flow.nodes.is_empty() {
            self.node(Vec::new())
        } else {
            None
        }
    }

    pub(crate) fn widen(&mut self) {
        self.flow.saturated = true;
    }

    /// Charge auxiliary syntax scans to the same work cap as the proof.
    pub(crate) fn scan_step(&mut self) -> bool {
        self.charge_control_graph(1, 0)
    }

    /// Bound recursive syntax walks; past the bound the graph proves nothing.
    pub(crate) fn enter(&mut self) -> bool {
        if self.depth >= MAX_GRAPH_DEPTH || self.flow.saturated {
            self.widen();
            return false;
        }
        self.depth += 1;
        true
    }

    pub(crate) fn leave(&mut self) {
        self.depth -= 1;
    }

    /// Paths that meet again. A single live path needs no join node.
    pub(crate) fn join(&mut self, frontiers: &[Frontier]) -> Frontier {
        let mut live: Vec<u32> = frontiers.iter().flatten().copied().collect();
        live.sort_unstable();
        live.dedup();
        match live.as_slice() {
            [] => None,
            [only] => Some(*only),
            _ => self.node(live),
        }
    }

    /// A fresh node that later backedges can target.
    pub(crate) fn header(&mut self, at: Frontier) -> Frontier {
        let at = at?;
        self.node(vec![at])
    }

    pub(crate) fn backedge(&mut self, from: Frontier, to: Frontier) {
        if let (Some(from), Some(to)) = (from, to)
            && self.charge_control_graph(1, 4)
        {
            self.flow.nodes[to as usize].predecessors.push(from);
        }
    }

    /// A call or sink evaluated at `span`. `opaque` sites that no walk
    /// registers may run unknown code that completes the invocation.
    pub(crate) fn site(&mut self, at: Frontier, span: Span, opaque: bool) -> Frontier {
        let at = self.site_in_phase(at, span, Phase::Evaluate, opaque);
        if self.exceptions
            && opaque
            && let Some(from) = at
        {
            self.route_exception(from);
        }
        at
    }

    pub(crate) fn enable_exceptions(&mut self) {
        self.exceptions = true;
    }

    pub(crate) fn lookup(&mut self, at: Frontier, span: Span) -> Frontier {
        let at = self.site_in_phase(at, span, Phase::Lookup, false);
        if let Some(from) = at {
            self.flow.nodes[from as usize].lookup = true;
            self.route_exception(from);
        }
        at
    }

    /// The successful-status continuation of a shell command at `span`.
    pub(crate) fn success(&mut self, at: Frontier, span: Span) -> Frontier {
        self.site_in_phase(at, span, Phase::Success, false)
    }

    /// Find whether every path to the later site's attempt passes through
    /// the first site's successful completion.
    pub(crate) fn requires_success_before(&self, first: Span, later: Span) -> bool {
        let Some((success, attempt)) = self.success_and_attempt(first, later) else {
            return false;
        };
        let mut seen = vec![false; self.flow.nodes.len()];
        let mut pending = vec![attempt];
        while let Some(node) = pending.pop() {
            if node == 0 {
                return false;
            }
            if node != success && !std::mem::replace(&mut seen[node as usize], true) {
                pending.extend(&self.flow.nodes[node as usize].predecessors);
            }
        }
        true
    }

    /// Find whether no path to the later site's attempt passes through the
    /// first site's successful completion, so the later site is reached
    /// only where the first did not run or failed.
    pub(crate) fn success_excludes(&self, first: Span, later: Span) -> bool {
        let Some((success, attempt)) = self.success_and_attempt(first, later) else {
            return false;
        };
        let mut seen = vec![false; self.flow.nodes.len()];
        let mut pending = vec![attempt];
        while let Some(node) = pending.pop() {
            if node == success {
                return false;
            }
            if !std::mem::replace(&mut seen[node as usize], true) {
                pending.extend(&self.flow.nodes[node as usize].predecessors);
            }
        }
        true
    }

    /// The nodes of the first site's successful completion and the later
    /// site's attempt, where each span names exactly one such site of an
    /// unsaturated graph.
    fn success_and_attempt(&self, first: Span, later: Span) -> Option<(u32, u32)> {
        if self.flow.saturated {
            return None;
        }
        let site = |span, phase| {
            let mut sites = self
                .sites
                .iter()
                .filter(|site| site.span == span && site.phase == phase);
            let node = sites.next()?.node;
            sites.next().is_none().then_some(node)
        };
        Some((site(first, Phase::Success)?, site(later, Phase::Evaluate)?))
    }

    fn site_in_phase(&mut self, at: Frontier, span: Span, phase: Phase, opaque: bool) -> Frontier {
        let at = at?;
        let node = self.node(vec![at])?;
        if matches!(phase, Phase::Evaluate | Phase::Lookup) {
            self.flow.nodes[node as usize].site = Some(span);
        }
        if !self.charge_control_graph(0, 24) {
            return None;
        }
        self.sites.push(Site {
            span,
            node,
            phase,
            opaque,
        });
        Some(node)
    }

    pub(crate) fn exit(&mut self, at: Frontier, exit: ControlExit) {
        if let Some(at) = at
            && self.charge_control_graph(1, 16)
        {
            self.flow.exits.push((at, exit));
        }
    }

    /// A normal completion from `at` that skips the rest of the callable,
    /// unless the construct at `span` registers without an exit, such as a
    /// deferred call that cannot recover a panic.
    pub(crate) fn guard(&mut self, at: Frontier, span: Span) {
        if let Some(at) = at
            && self.charge_control_graph(1, 16)
        {
            self.guards.push((at, span));
        }
    }

    /// Unknown code may complete the invocation here; the path also continues.
    pub(crate) fn unknown(&mut self, at: Frontier) {
        self.exit(at, ControlExit::Unknown);
    }

    /// A normal path that skips everything after `at`, such as an exception
    /// a construct may suppress, leaves the callable successfully.
    pub(crate) fn bypass(&mut self, at: Frontier) {
        self.exit(at, ControlExit::Success);
    }
}

#[cfg(test)]
mod tests;
