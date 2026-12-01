//! Structured control jumps through loops, exception handlers, and cleanup.

use super::ControlGraph;
use crate::control_flow::exception_handlers::stamp_exn;
use crate::control_flow::{Catch, ControlExit, Exn, FACT_BYTES, Frontier};

/// Where a structured jump transfers control.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ControlJump {
    Throw,
    Return,
    Break(Option<String>),
    Continue(Option<String>),
}

#[derive(Clone)]
pub(super) enum ControlScope {
    Catch {
        thrown: Vec<u32>,
    },
    Loop {
        label: Option<String>,
        /// Switch-like scopes accept `break` but not `continue`.
        continues: bool,
        /// Labeled blocks accept only a `break` that names them.
        unlabeled: bool,
        breaks: Vec<u32>,
        continued: Vec<u32>,
    },
    /// Code that runs whenever control leaves the protected region.
    Cleanup {
        pending: Vec<(u32, ControlJump)>,
    },
}

impl ControlGraph {
    /// An expression can fail without invoking unknown control, for example
    /// integer division or an array bounds check.
    pub(crate) fn may_throw(&mut self, at: Frontier) -> Frontier {
        self.may_throw_exn(at, Exn::Unknown)
    }

    /// A statically invalid operation has no normal continuation. The extra
    /// edge requires its operands to finish before the exception is raised.
    pub(crate) fn throw_now(&mut self, at: Frontier) -> Frontier {
        self.abort(at, Exn::Unknown)
    }

    /// A statically invalid operation labeled with the exception it raises.
    pub(crate) fn abort(&mut self, at: Frontier, exn: Exn) -> Frontier {
        let at = self.header(at);
        self.throw(at, exn);
        None
    }

    pub(crate) fn throw(&mut self, at: Frontier, exn: Exn) {
        let Some(from) = at else {
            return;
        };
        stamp_exn(&mut self.flow.nodes[from as usize].exn, exn);
        self.jump(Some(from), ControlJump::Throw);
    }

    pub(crate) fn may_throw_exn(&mut self, at: Frontier, exn: Exn) -> Frontier {
        let from = self.node(vec![at?])?;
        self.flow.nodes[from as usize].throws = true;
        stamp_exn(&mut self.flow.nodes[from as usize].exn, exn);
        self.route_exception(from);
        Some(from)
    }

    /// Send an exceptional continuation through the nearest catch or cleanup scope.
    pub(super) fn route_exception(&mut self, from: u32) {
        if self.scopes.iter().any(|scope| {
            matches!(
                scope,
                ControlScope::Catch { .. } | ControlScope::Cleanup { .. }
            )
        }) {
            if let Some(thrown) = self.node(vec![from]) {
                self.flow.nodes[thrown as usize].exceptional = true;
                self.jump(Some(thrown), ControlJump::Throw);
            }
        } else {
            self.exit(Some(from), ControlExit::Unwind);
        }
    }

    pub(crate) fn push_catch(&mut self) {
        self.scopes.push(ControlScope::Catch { thrown: Vec::new() });
    }

    pub(crate) fn pop_catch(&mut self) -> Vec<u32> {
        let Some(ControlScope::Catch { thrown }) = self.scopes.pop() else {
            unreachable!("catch scopes are balanced")
        };
        thrown
    }

    pub(crate) fn catch_handler(&mut self, thrown: &[u32], catch: Catch) -> Frontier {
        if thrown.is_empty() {
            return None;
        }
        let names = match &catch {
            Catch::Named { names } => names.len() as u64,
            _ => 1,
        };
        if !self.charge_control_graph(names, names * FACT_BYTES) {
            return None;
        }
        let node = self.node(thrown.to_vec())?;
        self.catch_seq = self.catch_seq.saturating_add(1);
        self.flow.nodes[node as usize].catch = Some(catch);
        self.flow.nodes[node as usize].catch_order = self.catch_seq;
        Some(node)
    }

    pub(crate) fn rethrow(&mut self, thrown: &[u32]) {
        for node in thrown {
            self.jump(Some(*node), ControlJump::Throw);
        }
    }

    pub(crate) fn push_loop(&mut self, label: Option<String>, continues: bool) {
        self.scopes.push(ControlScope::Loop {
            label,
            continues,
            unlabeled: true,
            breaks: Vec::new(),
            continued: Vec::new(),
        });
    }

    /// A labeled statement that is not a loop: only `break label` leaves it.
    pub(crate) fn push_block(&mut self, label: String) {
        self.scopes.push(ControlScope::Loop {
            label: Some(label),
            continues: false,
            unlabeled: false,
            breaks: Vec::new(),
            continued: Vec::new(),
        });
    }

    /// Break and continue sources of the innermost loop scope.
    pub(crate) fn pop_loop(&mut self) -> (Vec<u32>, Vec<u32>) {
        match self.scopes.pop() {
            Some(ControlScope::Loop {
                breaks, continued, ..
            }) => (breaks, continued),
            _ => unreachable!("loop scopes are balanced"),
        }
    }

    pub(crate) fn push_cleanup(&mut self) {
        self.scopes.push(ControlScope::Cleanup {
            pending: Vec::new(),
        });
    }

    /// Jumps that left the protected region and still owe the cleanup.
    pub(crate) fn pop_cleanup(&mut self) -> Vec<(u32, ControlJump)> {
        match self.scopes.pop() {
            Some(ControlScope::Cleanup { pending }) => pending,
            _ => unreachable!("cleanup scopes are balanced"),
        }
    }

    /// Transfer control structurally. A return outside every scope completes
    /// the callable; a break or continue without a target is unknown control.
    pub(crate) fn jump(&mut self, at: Frontier, jump: ControlJump) {
        let Some(from) = at else {
            return;
        };
        for scope in self.scopes.iter_mut().rev() {
            match scope {
                ControlScope::Catch { thrown } => {
                    if jump == ControlJump::Throw {
                        thrown.push(from);
                        return;
                    }
                }
                ControlScope::Cleanup { pending } => {
                    pending.push((from, jump));
                    return;
                }
                ControlScope::Loop {
                    label,
                    continues,
                    unlabeled,
                    breaks,
                    continued,
                } => {
                    let matches = |target: &Option<String>| match target {
                        None => *unlabeled,
                        Some(_) => target == label,
                    };
                    match &jump {
                        ControlJump::Break(target) if matches(target) => {
                            breaks.push(from);
                            return;
                        }
                        ControlJump::Continue(target) if *continues && matches(target) => {
                            continued.push(from);
                            return;
                        }
                        _ => {}
                    }
                }
            }
        }
        match jump {
            ControlJump::Throw => self.exit(at, ControlExit::Throw),
            ControlJump::Return => self.exit(at, ControlExit::Success),
            ControlJump::Break(_) | ControlJump::Continue(_) => self.unknown(at),
        }
    }

    /// Resume the jumps a cleanup deferred, from the cleanup's end.
    pub(crate) fn resume(&mut self, at: Frontier, pending: Vec<(u32, ControlJump)>) {
        let mut seen = Vec::new();
        let mut throw_exn: Option<Exn> = None;
        for (from, jump) in pending {
            if jump == ControlJump::Throw {
                let label = self.flow.nodes[from as usize].exn.clone();
                throw_exn = Some(match throw_exn.take() {
                    None => label,
                    Some(prev) => prev.join(label),
                });
                continue;
            }
            if !seen.contains(&jump) {
                self.jump(at, jump.clone());
                seen.push(jump);
            }
        }
        if let Some(exn) = throw_exn {
            self.throw(at, exn);
        }
    }
}
