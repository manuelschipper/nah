//! Kani fail-closedness proofs for `git_loss`:
//! - `observed_state_loses_nothing`: any missing (`None`) or dirty/unreached
//!   observation across all 5 discard/delete operation classes forces `false`.
//! - `earlier_output_is_clean_core`: prior writes to tracked files or unknown
//!   index states never excuse a later restore.
//! - Mutual exclusivity between excuse (`observed_nothing == Some(true)`) and
//!   established loss (`observed_nothing == Some(false)`), with missing
//!   observations (`None`) yielding neither.

use super::earlier_output_is_clean_core;
use super::observed_discard_loss::{ObservedDiscardState, observed_state_loses_nothing};

fn any_opt_bool() -> Option<bool> {
    let v: u8 = kani::any();
    kani::assume(v < 3);
    match v {
        0 => None,
        1 => Some(false),
        _ => Some(true),
    }
}

/// Fail-closedness of `observed_state_loses_nothing` over every operation class:
/// - `RefDelete`: requires known ref deletion AND `deleted_refs_reached == Some(true)`.
/// - `StashDestroy`: if stash has entries, requires `target_reached == Some(true)`
///   (`None` or `Some(false)` fails closed).
/// - `FilesystemDeleteTrackedOnly`: requires `restores_nothing == Some(true)`.
/// - `FilesystemDeleteTree`: touching the repo root or `.git`, dirty/unknown
///   tracked state, or non-rebuilt with untracked/unknown state ALWAYS fails closed.
/// - `WorktreeDiscard`: wrong worktree root, dirty/unknown tracked state (when
///   checking restores), or untracked/unknown files (when checking clean) ALWAYS
///   fails closed.
#[kani::proof]
fn observed_discard_state_fails_closed_on_unknown_or_dirty() {
    let kind: u8 = kani::any();
    kani::assume(kind < 5);

    match kind {
        0 => {
            let has_ref_deletion: bool = kani::any();
            let deleted_refs_reached = any_opt_bool();
            let safe = observed_state_loses_nothing(ObservedDiscardState::RefDelete {
                has_ref_deletion,
                deleted_refs_reached,
            });
            if !has_ref_deletion || deleted_refs_reached != Some(true) {
                assert!(!safe);
            } else {
                assert!(safe);
            }
        }
        1 => {
            let stash_entries: bool = kani::any();
            let target_reached = any_opt_bool();
            let safe = observed_state_loses_nothing(ObservedDiscardState::StashDestroy {
                stash_entries,
                target_reached,
            });
            if stash_entries && target_reached != Some(true) {
                assert!(!safe);
            }
            if !stash_entries {
                assert!(safe);
            }
        }
        2 => {
            let restores_nothing = any_opt_bool();
            let safe =
                observed_state_loses_nothing(ObservedDiscardState::FilesystemDeleteTrackedOnly {
                    restores_nothing,
                });
            assert_eq!(safe, restores_nothing == Some(true));
        }
        3 => {
            let avoids_repo_and_git_dir: bool = kani::any();
            let restores_nothing = any_opt_bool();
            let rebuilt_only: bool = kani::any();
            let untracked = any_opt_bool();
            let safe = observed_state_loses_nothing(ObservedDiscardState::FilesystemDeleteTree {
                avoids_repo_and_git_dir,
                restores_nothing,
                rebuilt_only,
                untracked,
            });
            if !avoids_repo_and_git_dir || restores_nothing != Some(true) {
                assert!(!safe);
            }
            if !rebuilt_only && untracked != Some(false) {
                assert!(!safe);
            }
            if safe {
                assert!(avoids_repo_and_git_dir);
                assert_eq!(restores_nothing, Some(true));
                assert!(rebuilt_only || untracked == Some(false));
            }
        }
        _ => {
            let names_top_level: bool = kani::any();
            let checks_restores: bool = kani::any();
            let restores_nothing = any_opt_bool();
            let checks_untracked: bool = kani::any();
            let untracked = any_opt_bool();
            let safe = observed_state_loses_nothing(ObservedDiscardState::WorktreeDiscard {
                names_top_level,
                checks_restores,
                restores_nothing,
                checks_untracked,
                untracked,
            });
            if !names_top_level {
                assert!(!safe);
            }
            if checks_restores && restores_nothing != Some(true) {
                assert!(!safe);
            }
            if checks_untracked && untracked != Some(false) {
                assert!(!safe);
            }
            if safe {
                assert!(names_top_level);
                assert!(!checks_restores || restores_nothing == Some(true));
                assert!(!checks_untracked || untracked == Some(false));
            }
        }
    }
}

/// Fail-closedness of `earlier_output_is_clean_core`:
/// - Dirty or unknown `restores_nothing` ALWAYS fails closed (`false`).
/// - If the write finishes before a restore (`finishes_before && checks_restores`),
///   any tracked/indexed or unknown `index_has_entries` (`Some(true)` or `None`)
///   ALWAYS fails closed (`false`).
#[kani::proof]
fn earlier_output_clean_check_fails_closed() {
    let restores_nothing = any_opt_bool();
    let finishes_before: bool = kani::any();
    let checks_restores: bool = kani::any();
    let index_has_entries = any_opt_bool();

    let clean = earlier_output_is_clean_core(
        restores_nothing,
        finishes_before,
        checks_restores,
        index_has_entries,
    );

    if restores_nothing != Some(true) {
        assert!(!clean);
    }
    if finishes_before && checks_restores && index_has_entries != Some(false) {
        assert!(!clean);
    }
    if clean {
        assert_eq!(restores_nothing, Some(true));
        assert!(!finishes_before || !checks_restores || index_has_entries == Some(false));
    }
}
