//! Kani proofs for `GapCheck` (danger vs. excuse gap soundness).

use super::GapCheck;

/// Excuse checks are strictly at least as skeptical as danger checks:
/// - `GapCheck::Excuse` ALWAYS weighs every boundary (`true`), even when the
///   boundary does not doubt the effect's own execution.
/// - `GapCheck::Danger` weighs a boundary iff it doubts the effect's own
///   execution.
/// - Monotonicity: `GapCheck::Danger.weighs_core(d) => GapCheck::Excuse.weighs_core(d)`.
#[kani::proof]
fn gap_check_excuse_dominates_danger() {
    let doubts_execution: bool = kani::any();
    let danger = GapCheck::Danger.weighs_core(doubts_execution);
    let excuse = GapCheck::Excuse.weighs_core(doubts_execution);

    assert_eq!(danger, doubts_execution);
    assert!(excuse);
    if danger {
        assert!(excuse);
    }
}
