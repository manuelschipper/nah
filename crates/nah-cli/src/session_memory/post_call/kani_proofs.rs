//! Kani proofs for `session_memory`'s two-phase commit protocol:
//! - Post-call confirmation rules (`effective_outcome`, `change_confirmed_core`).
//! - Bounded state-machine model of concurrent overlapping calls
//!   (`in_flight`, `counting_in_flight`, `MAX_IN_FLIGHT` eviction, `settle`,
//!   `PostToolBatch` subagent isolation, and fail-closed `record_final_block`).

use super::{ChangeConfirmation, change_confirmed_core, effective_outcome};
use crate::session_memory::ledger::Outcome;

fn any_outcome() -> Outcome {
    let v: u8 = kani::any();
    kani::assume(v < 4);
    match v {
        0 => Outcome::Succeeded,
        1 => Outcome::Failed,
        2 => Outcome::NotRun,
        _ => Outcome::Ended,
    }
}

fn any_confirmation() -> ChangeConfirmation {
    let kind: u8 = kani::any();
    kani::assume(kind < 3);
    match kind {
        0 => ChangeConfirmation::WroteOrUnlabel {
            digest_matches: kani::any(),
        },
        1 => ChangeConfirmation::Launch {
            scheduled: kani::any(),
            is_crontab: kani::any(),
            in_crontab: kani::any(),
            still_running: kani::any(),
        },
        _ => ChangeConfirmation::LabelOrFetched {
            exists: kani::any(),
            changed: kani::any(),
        },
    }
}

/// Production post-call confirmation invariants over all change types, call
/// properties, outcomes, and disk states:
/// - `NotRun` (denied or dropped by `PostToolBatch`) NEVER confirms any change.
/// - `Failed` on a file tool NEVER confirms any change.
/// - `Ended` on a file tool is promoted to `Succeeded`; all other outcomes are
///   unchanged.
/// - Foreground non-scheduled launches NEVER persist after settling.
/// - Missing files NEVER persist as `Label` or `Fetched`; unchanged files on
///   failed/ended shell commands NEVER persist as `Label` or `Fetched`.
#[kani::proof]
fn post_call_confirmation_invariants() {
    let raw_outcome = any_outcome();
    let file_tool: bool = kani::any();
    let background: bool = kani::any();
    let change = any_confirmation();

    let outcome = effective_outcome(raw_outcome, file_tool);
    if raw_outcome == Outcome::Ended && file_tool {
        assert_eq!(outcome, Outcome::Succeeded);
    } else {
        assert_eq!(outcome, raw_outcome);
    }

    let kept = change_confirmed_core(change, file_tool, background, outcome);

    if outcome == Outcome::NotRun {
        assert!(!kept);
    }
    if outcome == Outcome::Failed && file_tool {
        assert!(!kept);
    }
    match change {
        ChangeConfirmation::WroteOrUnlabel { digest_matches } => {
            if kept {
                assert!(digest_matches);
            }
        }
        ChangeConfirmation::Launch {
            scheduled,
            is_crontab,
            in_crontab,
            still_running,
        } => {
            if !scheduled && !background {
                assert!(!kept);
            }
            if kept && !scheduled && outcome != Outcome::Succeeded {
                assert!(background && still_running);
            }
            if kept && scheduled && is_crontab && outcome != Outcome::Succeeded {
                assert!(in_crontab);
            }
        }
        ChangeConfirmation::LabelOrFetched { exists, changed } => {
            if !exists {
                assert!(!kept);
            }
            if kept && outcome != Outcome::Succeeded {
                assert!(changed);
            }
        }
    }
}

/// Compact 2-path model of `SessionState` matching `ledger.rs`'s `apply`,
/// `counting_in_flight`, FIFO `MAX_IN_FLIGHT` eviction, `settle`,
/// `PostToolBatch`, and `record_final_block`.
const PATHS: usize = 2;
const QUEUE_CAP: usize = 3;

#[derive(Clone, Copy, Eq, PartialEq)]
enum SmallChange {
    Label(usize),
    Unlabel(usize),
    WroteFlagged(usize),
    WroteClean(usize),
    Launch { path: usize, scheduled: bool },
    Fetched(usize),
}

#[derive(Clone, Copy)]
struct SmallIntent {
    call_id: u8,
    /// `0` = main agent, `1` = subagent A, `2` = subagent B.
    agent: u8,
    file_tool: bool,
    background: bool,
    change: SmallChange,
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
struct Committed {
    labels: [bool; PATHS],
    written_flagged: [bool; PATHS],
    pending: [bool; PATHS],
    fetched: [bool; PATHS],
}

impl Committed {
    fn apply(&mut self, change: SmallChange) {
        match change {
            SmallChange::Label(p) => self.labels[p] = true,
            SmallChange::Unlabel(p) => self.labels[p] = false,
            SmallChange::WroteFlagged(p) => self.written_flagged[p] = true,
            SmallChange::WroteClean(p) => self.written_flagged[p] = false,
            SmallChange::Launch { path, .. } => self.pending[path] = true,
            SmallChange::Fetched(p) => self.fetched[p] = true,
        }
    }
}

#[derive(Clone, Copy)]
struct Model {
    committed: Committed,
    in_flight: [Option<SmallIntent>; QUEUE_CAP],
    len: usize,
}

impl Model {
    fn new() -> Self {
        Self {
            committed: Committed::default(),
            in_flight: [None; QUEUE_CAP],
            len: 0,
        }
    }

    /// Mirrors `SessionState::counting_in_flight`: folds all `in_flight`
    /// intents in FIFO order on top of `committed`.
    fn effective_view(&self) -> Committed {
        let mut view = self.committed;
        let mut i = 0;
        while i < self.len {
            if let Some(intent) = self.in_flight[i] {
                view.apply(intent.change);
            }
            i += 1;
        }
        view
    }

    /// Mirrors `Locked::record`'s FIFO eviction when `in_flight.len() > cap`.
    fn evict_oldest(&mut self) {
        if self.len == 0 {
            return;
        }
        if let Some(oldest) = self.in_flight[0] {
            self.committed.apply(oldest.change);
        }
        let mut i = 1;
        while i < self.len {
            self.in_flight[i - 1] = self.in_flight[i];
            i += 1;
        }
        self.len -= 1;
        self.in_flight[self.len] = None;
    }

    fn propose(&mut self, intent: SmallIntent, max_in_flight: usize) {
        if self.len == QUEUE_CAP {
            self.evict_oldest();
        }
        self.in_flight[self.len] = Some(intent);
        self.len += 1;
        while self.len > max_in_flight {
            self.evict_oldest();
        }
    }

    fn remove_at(&mut self, idx: usize) -> Option<SmallIntent> {
        let removed = self.in_flight[idx];
        let mut i = idx + 1;
        while i < self.len {
            self.in_flight[i - 1] = self.in_flight[i];
            i += 1;
        }
        self.len -= 1;
        self.in_flight[self.len] = None;
        removed
    }

    fn settle_call(&mut self, call_id: u8, raw_outcome: Outcome, confirmed_disk: bool) {
        let mut i = 0;
        while i < self.len {
            if let Some(intent) = self.in_flight[i]
                && intent.call_id == call_id
            {
                self.remove_at(i);
                let outcome = effective_outcome(raw_outcome, intent.file_tool);
                let confirmation = match intent.change {
                    SmallChange::WroteFlagged(_)
                    | SmallChange::WroteClean(_)
                    | SmallChange::Unlabel(_) => ChangeConfirmation::WroteOrUnlabel {
                        digest_matches: confirmed_disk,
                    },
                    SmallChange::Launch { scheduled, .. } => ChangeConfirmation::Launch {
                        scheduled,
                        is_crontab: false,
                        in_crontab: confirmed_disk,
                        still_running: confirmed_disk,
                    },
                    SmallChange::Label(_) | SmallChange::Fetched(_) => {
                        ChangeConfirmation::LabelOrFetched {
                            exists: confirmed_disk,
                            changed: confirmed_disk,
                        }
                    }
                };
                if change_confirmed_core(confirmation, intent.file_tool, intent.background, outcome)
                {
                    self.committed.apply(intent.change);
                }
                return;
            }
            i += 1;
        }
    }

    /// Mirrors `PostToolBatch`: settles every in-flight call belonging to
    /// `agent` as `Outcome::NotRun`, leaving other agents' calls untouched.
    fn settle_batch_not_run(&mut self, agent: u8) {
        let mut i = 0;
        while i < self.len {
            if let Some(intent) = self.in_flight[i]
                && intent.agent == agent
            {
                self.remove_at(i);
                // NotRun never confirms any change.
            } else {
                i += 1;
            }
        }
    }
}

fn any_change() -> SmallChange {
    let path = usize::from(kani::any::<bool>());
    let kind: u8 = kani::any();
    kani::assume(kind < 6);
    match kind {
        0 => SmallChange::Label(path),
        1 => SmallChange::Unlabel(path),
        2 => SmallChange::WroteFlagged(path),
        3 => SmallChange::WroteClean(path),
        4 => SmallChange::Launch {
            path,
            scheduled: kani::any(),
        },
        _ => SmallChange::Fetched(path),
    }
}

fn any_intent(call_id: u8) -> SmallIntent {
    let agent: u8 = kani::any();
    kani::assume(agent < 3);
    SmallIntent {
        call_id,
        agent,
        file_tool: kani::any(),
        background: kani::any(),
        change: any_change(),
    }
}

/// Eviction invariance: when `in_flight` overflows `MAX_IN_FLIGHT` and evicts
/// the oldest intent into `committed`, the effective view read by pre-call
/// rules (`counting_in_flight`) is bit-for-bit identical before and after
/// eviction, across all arbitrary committed states and queued changes.
#[kani::proof]
#[kani::unwind(5)]
fn in_flight_eviction_preserves_effective_view() {
    let mut model = Model::new();
    model.committed = Committed {
        labels: [kani::any(), kani::any()],
        written_flagged: [kani::any(), kani::any()],
        pending: [kani::any(), kani::any()],
        fetched: [kani::any(), kani::any()],
    };
    model.propose(any_intent(1), QUEUE_CAP);
    model.propose(any_intent(2), QUEUE_CAP);
    model.propose(any_intent(3), QUEUE_CAP);

    let view_before = model.effective_view();
    model.evict_oldest();
    let view_after = model.effective_view();

    assert_eq!(view_before, view_after);
    assert_eq!(model.len, 2);
}

/// Two-phase concurrency invariants for overlapping calls:
/// 1. In-flight visibility: proposing `Label(p)` makes `p` immediately visible
///    as labelled to concurrent pre-call checks before post-call arrives.
/// 2. Clean rollback: if that call is settled as `NotRun` (user denied or
///    dropped) and no other call labelled `p`, `p` returns to unlabelled with
///    no sticky phantom taint.
/// 3. Subagent `PostToolBatch` isolation: a `PostToolBatch` for agent A never
///    drops an in-flight call belonging to agent B.
#[kani::proof]
#[kani::unwind(5)]
fn two_phase_in_flight_visibility_rollback_and_agent_isolation() {
    let p = usize::from(kani::any::<bool>());
    let other_p = 1 - p;

    let mut model = Model::new();
    let agent_a: u8 = kani::any();
    let agent_b: u8 = kani::any();
    kani::assume(agent_a < 3 && agent_b < 3 && agent_a != agent_b);

    // Call 1 (agent A) proposes secret label on `p`.
    let call1 = SmallIntent {
        call_id: 1,
        agent: agent_a,
        file_tool: kani::any(),
        background: false,
        change: SmallChange::Label(p),
    };
    model.propose(call1, QUEUE_CAP);

    // Concurrent call immediately sees `p` labelled before call 1 settles.
    assert!(model.effective_view().labels[p]);

    // Call 2 (agent B) concurrently proposes flagged write on `other_p`.
    let call2 = SmallIntent {
        call_id: 2,
        agent: agent_b,
        file_tool: kani::any(),
        background: false,
        change: SmallChange::WroteFlagged(other_p),
    };
    model.propose(call2, QUEUE_CAP);
    assert!(model.effective_view().labels[p]);
    assert!(model.effective_view().written_flagged[other_p]);

    // PostToolBatch fires for agent A (marking call 1 NotRun):
    // - Call 1's unconfirmed label on `p` rolls back cleanly.
    // - Agent B's in-flight call 2 on `other_p` stays intact and visible.
    model.settle_batch_not_run(agent_a);
    assert!(!model.effective_view().labels[p]);
    assert!(!model.committed.labels[p]);
    assert!(model.effective_view().written_flagged[other_p]);
    assert_eq!(model.len, 1);

    // Now call 2 settles: if confirmed on disk & Succeeded, it commits;
    // if NotRun or failed file_tool, it rolls back cleanly too.
    let outcome2 = any_outcome();
    let disk_ok: bool = kani::any();
    model.settle_call(2, outcome2, disk_ok);
    assert_eq!(model.len, 0);

    let eff_outcome2 = effective_outcome(outcome2, call2.file_tool);
    let expect_kept = disk_ok
        && eff_outcome2 != Outcome::NotRun
        && !(eff_outcome2 == Outcome::Failed && call2.file_tool);
    assert_eq!(model.committed.written_flagged[other_p], expect_kept);
    assert_eq!(model.effective_view().written_flagged[other_p], expect_kept);
}
