use super::*;
use nah_proto::decision::Verdict;

fn any_policy() -> FailurePolicy {
    if kani::any() {
        FailurePolicy::Block
    } else {
        FailurePolicy::Delegate
    }
}

fn any_verdict() -> Verdict {
    if kani::any() {
        Verdict::Block
    } else {
        Verdict::Delegate
    }
}

/// Under policy Block, unpaused, a delegate with a failure or refusal
/// becomes a block.
#[kani::proof]
fn failure_under_block_policy_blocks() {
    let failed: bool = kani::any();
    kani::assume(failed);
    assert!(fails_closed(
        FailurePolicy::Block,
        false,
        Verdict::Delegate,
        failed
    ));
}

/// Fail-closed only acts on a delegate, so it never turns a block into
/// a delegate; and it never acts under the delegate policy or while
/// everything is paused.
#[kani::proof]
fn fail_closed_only_changes_delegate_to_block() {
    let policy = any_policy();
    let all_paused: bool = kani::any();
    let failed: bool = kani::any();
    let verdict = any_verdict();
    let closed = fails_closed(policy, all_paused, verdict, failed);
    if verdict == Verdict::Block {
        assert!(!closed);
    }
    if policy == FailurePolicy::Delegate || all_paused || !failed {
        assert!(!closed);
    }
    if closed {
        assert!(verdict == Verdict::Delegate && failed);
    }
}
