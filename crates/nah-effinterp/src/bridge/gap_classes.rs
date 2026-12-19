//! Which gaps a check that reads the plan's gaps may weigh, by its class.
//!
//! Every such check is a danger check or an excuse check. A danger check
//! establishes a dangerous effect, and doubt about the danger passes: Nah
//! does not block what it is not sure of. Only doubt about that effect's own
//! reading can withhold it, though (`Plan::boundary_doubts_execution`): a gap
//! in another command of the call, such as an unmodeled `unknowntool` before
//! `mv /etc /tmp`, never un-establishes what the plan states for the effect.
//! Nor does doubt about which program the effect's execution or a launch it
//! starts runs (`Plan::boundary_doubts_program_of`): the unread answer of
//! its PATH search, as `PATH="$p" mv /etc /tmp` or a container's `mv` under
//! `docker run -v /:/host -e PATH=...` leaves it, or the unread file its
//! spelled path runs, as `rsync -a remote:d/ tools/; ./tools/mv /etc /tmp`
//! leaves it. A named launch keeps its model's request and raises its
//! dangers.
//! An excuse check clears an established effect (nothing else in the plan, a
//! restoration, an absent target, a copy that keeps its label, an
//! authentication recipient, ignored build output, a fresh clone), so it
//! must be proven, and any gap that can run before the effect defeats it.
//! Each check says at its definition which class it is; one that reads gaps
//! through a shared proof names its class there (`GapCheck`).

use effinterp_proto::{Effect, Plan};

/// The class of a check that reads the plan's gaps, which decides the gaps
/// it weighs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GapCheck {
    /// Establishes a dangerous effect: only doubt about the effect's own
    /// reading withholds it, and which program its name runs is not that.
    Danger,
    /// Clears an established effect: every gap that can run before it
    /// defeats the proof.
    Excuse,
}

impl GapCheck {
    /// Pure gap-class decision given whether boundary `index` doubts `effect`'s
    /// own reading (`Plan::boundary_doubts_execution`, less the doubt about
    /// its program).
    pub(super) const fn weighs_core(self, doubts_execution: bool) -> bool {
        match self {
            Self::Danger => doubts_execution,
            Self::Excuse => true,
        }
    }

    /// Whether this check weighs the gap at boundary `index` for `effect`.
    pub(super) fn weighs(self, plan: &Plan, effect: &Effect, index: usize) -> bool {
        match self {
            Self::Danger => self.weighs_core(
                plan.boundary_doubts_execution(index, effect.execution)
                    && !plan.boundary_doubts_program_of(index, effect.execution),
            ),
            Self::Excuse => self.weighs_core(false),
        }
    }
}

#[cfg(kani)]
mod kani_proofs;
