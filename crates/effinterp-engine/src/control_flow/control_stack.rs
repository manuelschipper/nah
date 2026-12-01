//! Control-flow frames for plan walks and summary capture.

use std::rc::Rc;

use effinterp_proto::{ExecutionEdge, ExecutionEdgeKind, ExecutionNodeRef};

use super::{
    ControlCaps, ControlFact, ControlFlow, ControlGraph, FACT_BYTES, Requirements, SiteFacts, Span,
};
use crate::nest::Budget;

struct ChildRun {
    execution: ExecutionNodeRef,
    requirements: Requirements,
}

struct ControlStackFrame {
    capture: bool,
    root: bool,
    source: (usize, usize),
    execution: ExecutionNodeRef,
    graph: ControlGraph,
    registrations: Vec<(Span, SiteFacts)>,
    children: Vec<ChildRun>,
    /// The plan effect count when the frame began.
    effects_start: usize,
    /// Plan effect ranges emitted by frames nested in this one, such as a
    /// launched runtime's own walk: they belong to that runtime's proof.
    nested: Vec<std::ops::Range<usize>>,
}

/// Restores registrations made by a speculative walk.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ControlCheckpoint {
    frames: usize,
    registrations: usize,
    children: usize,
    nested: usize,
}

/// The callables currently being walked, innermost last. The plan builder
/// owns it so nested runtimes compose through their launch sites.
#[derive(Default)]
pub(crate) struct ControlStack {
    frames: Vec<ControlStackFrame>,
    /// Whether the outermost frame describes the analyzed subject itself.
    roots: bool,
}

fn source_key(source: &str) -> (usize, usize) {
    (source.as_ptr() as usize, source.len())
}

/// A finished frame: its resolved graph, what it guarantees, and, for the
/// analyzed subject itself, the plan effects proven required.
pub(crate) struct FinishedControlFrame {
    pub flow: ControlFlow,
    pub requirements: Requirements,
    pub refused: Option<&'static str>,
    pub promote: Vec<u32>,
}

impl ControlStack {
    pub(crate) fn allow_roots(&mut self) {
        self.roots = true;
    }

    pub(crate) fn checkpoint(&self) -> ControlCheckpoint {
        ControlCheckpoint {
            frames: self.frames.len(),
            registrations: self
                .frames
                .last()
                .map_or(0, |frame| frame.registrations.len()),
            children: self.frames.last().map_or(0, |frame| frame.children.len()),
            nested: self.frames.last().map_or(0, |frame| frame.nested.len()),
        }
    }

    pub(crate) fn rollback(&mut self, checkpoint: ControlCheckpoint) {
        if self.frames.len() != checkpoint.frames {
            // A speculative walk never leaves a frame open; if it did, the
            // enclosing proof is no longer trustworthy.
            if let Some(frame) = self.frames.get_mut(checkpoint.frames.saturating_sub(1)) {
                frame.graph.widen();
            }
            self.frames.truncate(checkpoint.frames);
        }
        if let Some(frame) = self.frames.last_mut() {
            frame.registrations.truncate(checkpoint.registrations);
            frame.children.truncate(checkpoint.children);
            frame.nested.truncate(checkpoint.nested);
        }
    }

    /// Open a control-flow frame. Only the subject's own outermost plan frame can promote effects.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn enter(
        &mut self,
        source: &str,
        capture: bool,
        execution: ExecutionNodeRef,
        execution_depth: usize,
        effects: usize,
        budget: Option<Rc<Budget>>,
        caps: ControlCaps,
        build: impl FnOnce(&mut ControlGraph),
    ) {
        let root = !capture && self.roots && self.frames.is_empty() && execution_depth == 1;
        let mut graph = ControlGraph::new(budget, caps);
        build(&mut graph);
        self.frames.push(ControlStackFrame {
            capture,
            root,
            source: source_key(source),
            execution,
            graph,
            registrations: Vec::new(),
            children: Vec::new(),
            effects_start: effects,
            nested: Vec::new(),
        });
    }

    /// Plan effect slots in `range` that the innermost frame's own walk
    /// emitted, excluding those of nested frames. A modeled API that launched
    /// a runtime reaches the launch, not whatever that runtime does.
    pub(crate) fn own_effects(&self, range: std::ops::Range<usize>) -> Vec<ControlFact> {
        let nested = self
            .frames
            .last()
            .filter(|frame| !frame.capture)
            .map_or(&[][..], |frame| frame.nested.as_slice());
        range
            .filter(|slot| !nested.iter().any(|inner| inner.contains(slot)))
            .map(|slot| ControlFact::Effect(slot as u32))
            .collect()
    }

    /// Whether registrations from a walk of `source` in this mode apply.
    fn top(&mut self, source: &str, capture: bool) -> Option<&mut ControlStackFrame> {
        self.frames
            .last_mut()
            .filter(|frame| frame.capture == capture && frame.source == source_key(source))
    }

    pub(crate) fn register(&mut self, source: &str, capture: bool, span: Span, facts: SiteFacts) {
        if let Some(frame) = self.top(source, capture)
            && frame.graph.charge_control_graph(
                1,
                64 + FACT_BYTES * (facts.facts.len() + facts.success.len()) as u64,
            )
        {
            frame.registrations.push((span, facts));
        }
    }

    /// How many registrations the innermost frame holds, so an enclosing
    /// construct can later claim only what its nested constructs did not.
    pub(crate) fn registered(&self) -> usize {
        self.frames
            .last()
            .map_or(0, |frame| frame.registrations.len())
    }

    /// Register `facts` at `span` without the facts nested constructs
    /// registered since `since`: those belong to the nested sites, which may
    /// sit on optional paths inside the construct.
    pub(crate) fn register_since(
        &mut self,
        source: &str,
        capture: bool,
        span: Span,
        since: usize,
        mut facts: SiteFacts,
    ) {
        if let Some(frame) = self.top(source, capture) {
            for (_, nested) in frame.registrations.iter().skip(since) {
                facts
                    .facts
                    .retain(|fact| !nested.facts.contains(fact) && !nested.success.contains(fact));
            }
        }
        self.register(source, capture, span, facts);
    }

    /// What a retained callee graph guarantees, charged to the innermost frame.
    pub(crate) fn requirements(&mut self, flow: &ControlFlow) -> Requirements {
        let Some(frame) = self.frames.last_mut() else {
            return Requirements::unknown();
        };
        let graph = &mut frame.graph;

        flow.requirements(&mut |_| false, &mut |_| None, &mut |work, bytes| {
            graph.charge_control_graph(work, bytes)
        })
    }

    /// Forget runtimes launched before the construct about to be evaluated,
    /// such as command substitutions in its words.
    pub(crate) fn mark(&mut self) {
        if let Some(frame) = self.frames.last_mut() {
            frame.children.clear();
        }
    }

    /// Success facts of the runtime a shell command launched since the last
    /// mark, when the command's own process is exactly that runtime: its
    /// successful status is then the runtime's successful completion. The
    /// execution structure must show one launch whose only transition is the
    /// interpreter or script run; wrappers, startup code, and repeated or
    /// alternative runs leave the child's facts unproven.
    pub(crate) fn launched(&mut self, edges: &[ExecutionEdge]) -> Vec<ControlFact> {
        let Some(frame) = self.frames.last_mut().filter(|frame| !frame.capture) else {
            return Vec::new();
        };
        let children = std::mem::take(&mut frame.children);
        let [child] = children.as_slice() else {
            return Vec::new();
        };
        let into_child: Vec<_> = edges
            .iter()
            .filter(|edge| edge.to == child.execution)
            .collect();
        let proven = match into_child.as_slice() {
            [run]
                if matches!(
                    run.kind,
                    ExecutionEdgeKind::Interpreter | ExecutionEdgeKind::Script
                ) && !run.cycle =>
            {
                let launch = run.from;
                let outgoing = edges.iter().filter(|edge| edge.from == launch).count();
                let incoming: Vec<_> = edges.iter().filter(|edge| edge.to == launch).collect();
                outgoing == 1
                    && matches!(incoming.as_slice(), [edge]
                        if edge.kind == ExecutionEdgeKind::Launch
                            && edge.from == frame.execution
                            && !edge.cycle)
            }
            _ => false,
        };
        if !proven {
            return Vec::new();
        }
        child
            .requirements
            .on_success
            .iter()
            .copied()
            .filter(|fact| matches!(fact, ControlFact::Effect(_)))
            .collect()
    }
    pub(crate) fn widen(&mut self) {
        if let Some(frame) = self.frames.last_mut() {
            frame.graph.widen();
        }
    }

    /// Resolve the innermost frame. A plan frame hands its guarantees to the
    /// frame that launched it; the analyzed subject's own frame promotes the
    /// plan effects it requires.
    pub(crate) fn leave(&mut self, effects: usize) -> Option<FinishedControlFrame> {
        let ControlStackFrame {
            capture,
            root,
            execution,
            graph,
            registrations,
            effects_start,
            ..
        } = self.frames.pop()?;
        if !capture && let Some(parent) = self.frames.last_mut() {
            parent.nested.push(effects_start..effects);
        }
        let (mut flow, requirements, refused) = graph.resolve_control_sites(registrations);
        // Unknown and import exits keep later sites possible, but they are not
        // themselves a modeled successful completion: without a proven one the
        // intersection is vacuous and proves nothing.
        let promote = if root && requirements.succeeds {
            requirements
                .on_success
                .iter()
                .filter_map(|fact| match fact {
                    ControlFact::Effect(slot) => Some(*slot),
                    ControlFact::Call(_) | ControlFact::CallSuccess(_) => None,
                })
                .collect()
        } else {
            Vec::new()
        };
        if !capture
            && let Some(parent) = self.frames.last_mut()
            && !parent.capture
            && parent.execution != execution
        {
            parent.children.push(ChildRun {
                execution,
                requirements: requirements.clone(),
            });
        }
        flow.saturated |= refused.is_some();
        Some(FinishedControlFrame {
            flow,
            requirements,
            refused,
            promote,
        })
    }
}
