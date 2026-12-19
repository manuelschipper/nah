//! Required-on-success reachability.
//!
//! `must-on-success` means that every modeled path that completes successfully
//! from the analyzed entry reaches an interaction occurrence. The operation's
//! result and the resource's state are separate evidence.
//!
//! Each analyzed callable gets a small effect-directed graph derived from its
//! syntax: an entry, call and sink sites in evaluation order, branch joins,
//! loop backedges, and exits. The frontend's existing walk then registers what
//! it learned at a site's source span: which effect or call occurrences the
//! site produced, whether it may leave through unknown code, and whether it
//! returns at all. Unregistered opaque sites keep unknown continuations
//! possible. A missed registration can only weaken necessity proofs. A forward
//! must-set fixpoint intersects the facts over reachable successful exits.

use std::rc::Rc;

use serde::{Deserialize, Serialize};

use crate::nest::Budget;

mod control_requirements;
mod control_stack;
mod exception_handlers;
mod summary_calls;
mod syntax_graph;

pub use control_requirements::Requirements;
pub use exception_handlers::{Exn, Symbol};
pub use summary_calls::CallContract;

pub(crate) use control_stack::{ControlCheckpoint, ControlStack, FinishedControlFrame};
pub(crate) use exception_handlers::Catch;
pub(crate) use syntax_graph::{
    ControlGraph, ControlGraphTemplate, ControlJump, Frontier, SiteFacts,
};

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

/// A construct's byte range in the source its callable graph was built from.
pub(crate) type Span = (u32, u32);

const NODE_BYTES: u64 = 160;
const FACT_BYTES: u64 = 8;
const MAX_EXN_NAMES: usize = 8;

/// Recursive syntax walks stay far below the native stack limit.
const MAX_GRAPH_DEPTH: u32 = 192;

/// Charge graph work against its cap and retained bytes against the budget.
fn charge_control(
    budget: &Option<Rc<Budget>>,
    caps: ControlCaps,
    spent: &mut u64,
    work: u64,
    bytes: u64,
) -> Result<(), &'static str> {
    crate::limits::summary_charge(work)?;
    if work > caps.work.saturating_sub(*spent) {
        return Err("max_causal_pairs");
    }
    if let Some(budget) = budget
        && !budget.try_charge_condition(0, bytes)
    {
        return Err("max_analysis_bytes");
    }
    *spent += work;
    Ok(())
}

/// Work bounds for one callable. Necessity refines causal cardinality, so it
/// draws on the causal caps rather than the shared step pool: effect discovery
/// already spends that pool on large scripts, and necessity must never cost an
/// effect. Retained graph memory still counts against the analysis bytes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ControlCaps {
    pub(crate) nodes: u64,
    pub(crate) work: u64,
}

/// An occurrence a site establishes when it is reached, by slot in the
/// enclosing summary or plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlFact {
    Effect(u32),
    Call(u32),
    /// The call completes without an exception on this path.
    CallSuccess(u32),
}

/// How a path leaves the callable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum ControlExit {
    /// A site's exceptional continuation leaves the callable directly.
    Unwind,
    /// An exception escapes the callable; it is not a normal completion.
    Throw,
    /// Normal completion with a successful status.
    Success,
    /// Normal completion with a failing status, such as a shell script whose
    /// last command failed.
    Failure,
    /// Unknown code may complete the invocation successfully here.
    Unknown,
    /// Executing an unresolved import may complete the invocation here. A
    /// repository view that proves the module completes normally discharges it.
    Import { module: String },
    /// A call whose normal continuation depends on its resolved callee.
    Call { slot: u32 },
}

/// A callable's resolved control flow: the syntax graph with the facts its
/// walk registered. Summaries retain it so call substitution and repository
/// composition reuse the same proof instead of reconstructing order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlFlow {
    nodes: Vec<ControlNode>,
    exits: Vec<(u32, ControlExit)>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    saturated: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ControlNode {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    lookup: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lookup_call: Option<u32>,
    /// This edge follows an exception rather than a normal return.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    exceptional: bool,
    throws: bool,
    #[serde(default, skip_serializing_if = "Exn::is_unknown")]
    exn: Exn,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catch: Option<Catch>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    catch_order: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    throw_facts: Vec<ControlFact>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    call_return: bool,
    /// Source site retained for frontends whose effect and edge collectors
    /// are separate walks of the same callable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    site: Option<Span>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    predecessors: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    facts: Vec<ControlFact>,
    /// Reaching this node does not continue normally.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    blocks: bool,
    /// The normal continuation exists only as an unproved match/return.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    maybe_return: bool,
}

impl ControlFlow {
    pub(crate) fn empty_body() -> Self {
        Self {
            nodes: vec![ControlNode::default()],
            exits: vec![(0, ControlExit::Success)],
            saturated: false,
        }
    }

    /// A retained graph whose shape cannot be trusted proves nothing.
    fn well_formed(&self) -> bool {
        !shape_must_widen(
            false,
            self.nodes.len(),
            self.nodes
                .iter()
                .flat_map(|node| node.predecessors.iter().copied()),
            self.exits.iter().map(|(node, _)| *node),
        )
    }

    /// A graph that proves nothing, for a callable whose facts are provisional.
    pub(crate) fn widened() -> Self {
        Self {
            saturated: true,
            ..Self::default()
        }
    }

    /// Modules whose unresolved import may complete the callable.
    pub fn imports(&self) -> impl Iterator<Item = &str> {
        self.exits.iter().filter_map(|(_, exit)| match exit {
            ControlExit::Import { module } => Some(module.as_str()),
            _ => None,
        })
    }

    pub fn is_saturated(&self) -> bool {
        self.saturated
    }

    /// Whether this graph must immediately widen to `Requirements::unknown()`.
    fn must_widen(&self) -> bool {
        self.saturated || !self.well_formed()
    }

    /// Required-on-success reachability. A saturated or malformed graph proves nothing.
    pub fn requirements(
        &self,
        discharged: &mut dyn FnMut(&str) -> bool,
        calls: &mut dyn FnMut(u32) -> Option<CallContract>,
        charge: &mut dyn FnMut(u64, u64) -> bool,
    ) -> Requirements {
        if self.must_widen() {
            return Requirements::unknown();
        }
        self.solve_control_requirements(discharged, calls, charge)
    }
}

/// Pure structural widening guard for a control-flow graph: saturated graphs,
/// empty graphs, graphs whose node count overflows `u32`, and graphs with any
/// out-of-bounds predecessor or exit index must widen to
/// `Requirements::unknown()`.
pub(super) fn shape_must_widen(
    saturated: bool,
    node_count: usize,
    mut pred_indices: impl Iterator<Item = u32>,
    mut exit_indices: impl Iterator<Item = u32>,
) -> bool {
    let Ok(len) = u32::try_from(node_count) else {
        return true;
    };
    saturated || len == 0 || pred_indices.any(|p| p >= len) || exit_indices.any(|node| node >= len)
}
