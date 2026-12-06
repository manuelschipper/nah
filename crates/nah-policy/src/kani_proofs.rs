//! Kani proofs of `verdict_core` and `fails_closed`, complete over their
//! finite inputs. The `reducer_properties` tests exercise the real reducer;
//! the CLI's failure policy tests exercise its application of fail-closed.

use super::{EnforcementMode, Verdict, fails_closed, verdict_core};

fn any_mode() -> EnforcementMode {
    match kani::any::<u8>() % 3 {
        0 => EnforcementMode::Normal,
        1 => EnforcementMode::SelfProtectionPaused,
        _ => EnforcementMode::AllPaused,
    }
}

fn blocks(verdict: Verdict) -> bool {
    verdict == Verdict::Block
}

/// A permanent self block holds in every mode.
#[kani::proof]
fn permanent_blocks_in_every_mode() {
    let critical: bool = kani::any();
    let matched: bool = kani::any();
    assert!(blocks(verdict_core(true, critical, matched, any_mode())));
}

/// A critical self block holds in Normal mode.
#[kani::proof]
fn critical_blocks_in_normal_mode() {
    let permanent: bool = kani::any();
    let matched: bool = kani::any();
    assert!(blocks(verdict_core(
        permanent,
        true,
        matched,
        EnforcementMode::Normal
    )));
}

/// More shipped matches on never turns a block into a delegate.
#[kani::proof]
fn shipped_matches_are_monotonic() {
    let permanent: bool = kani::any();
    let critical: bool = kani::any();
    let mode = any_mode();
    if blocks(verdict_core(permanent, critical, false, mode)) {
        assert!(blocks(verdict_core(permanent, critical, true, mode)));
    }
}

/// Pausing never adds a block: Normal blocks at least what
/// SelfProtectionPaused blocks, which blocks at least what AllPaused blocks.
#[kani::proof]
fn pause_is_monotonic() {
    let permanent: bool = kani::any();
    let critical: bool = kani::any();
    let matched: bool = kani::any();
    let normal = blocks(verdict_core(
        permanent,
        critical,
        matched,
        EnforcementMode::Normal,
    ));
    let self_paused = blocks(verdict_core(
        permanent,
        critical,
        matched,
        EnforcementMode::SelfProtectionPaused,
    ));
    let all_paused = blocks(verdict_core(
        permanent,
        critical,
        matched,
        EnforcementMode::AllPaused,
    ));
    assert!(!self_paused || normal);
    assert!(!all_paused || self_paused);
}

/// With everything paused, only a permanent self block blocks.
#[kani::proof]
fn all_paused_without_permanent_delegates() {
    let critical: bool = kani::any();
    let matched: bool = kani::any();
    assert!(!blocks(verdict_core(
        false,
        critical,
        matched,
        EnforcementMode::AllPaused
    )));
}

/// Without a self block, a call blocks exactly when a rule that is on
/// matched it, unless everything is paused.
#[kani::proof]
fn shipped_rules_decide_without_a_self_block() {
    let matched: bool = kani::any();
    let mode = any_mode();
    let expected = matched && mode != EnforcementMode::AllPaused;
    assert_eq!(blocks(verdict_core(false, false, matched, mode)), expected);
}

/// A critical self block alone does not block while self-protection is
/// paused, in either pause mode.
#[kani::proof]
fn critical_alone_delegates_while_paused() {
    let mode = any_mode();
    kani::assume(mode != EnforcementMode::Normal);
    assert!(!blocks(verdict_core(false, true, false, mode)));
}

fn any_verdict() -> Verdict {
    if kani::any() {
        Verdict::Block
    } else {
        Verdict::Delegate
    }
}

/// Under fail-closed, unpaused, a delegate with a failure or refusal
/// becomes a block.
#[kani::proof]
fn failure_under_block_policy_blocks() {
    let failed: bool = kani::any();
    kani::assume(failed);
    assert!(fails_closed(true, false, Verdict::Delegate, failed));
}

/// Fail-closed only acts on a delegate, so it never turns a block into
/// a delegate; and it never acts under the delegate policy or while
/// everything is paused.
#[kani::proof]
fn fail_closed_only_changes_delegate_to_block() {
    let block_on_failure: bool = kani::any();
    let all_paused: bool = kani::any();
    let failed: bool = kani::any();
    let verdict = any_verdict();
    let closed = fails_closed(block_on_failure, all_paused, verdict, failed);
    if verdict == Verdict::Block {
        assert!(!closed);
    }
    if !block_on_failure || all_paused || !failed {
        assert!(!closed);
    }
    if closed {
        assert!(verdict == Verdict::Delegate && failed);
    }
}
