#![allow(clippy::disallowed_types)]

//! The properties `kani_proofs` proves of `verdict_core`, checked on the real
//! reducer over every mode, pause flag, rule switch and self-block tier.

use crate::support;

use nah_policy::EnforcementMode;
use nah_proto::action::Coverage;
use nah_proto::decision::Verdict;
use nah_proto::effects::GuardEvidence;
use nah_proto::labels::{SelfRule, nah_protection_tier::NahProtectionTier};
use support::{control_mutations, only_rules, quiet_evidence};

const MODES: [EnforcementMode; 3] = [
    EnforcementMode::Normal,
    EnforcementMode::SelfProtectionPaused,
    EnforcementMode::AllPaused,
];

const RULE: &str = "machine/system-halt";

fn evidence(permanent: bool, critical: bool) -> GuardEvidence {
    let mut launches = vec![];
    if permanent {
        launches.push((NahProtectionTier::Permanent, SelfRule::NahConfigChange));
    }
    if critical {
        launches.push((NahProtectionTier::Critical, SelfRule::AgentConfigChange));
    }
    if launches.is_empty() {
        quiet_evidence()
    } else {
        control_mutations(&launches)
    }
}

/// The verdict for one combination, with the shipped match present only
/// when `matched`, and its rule switched `switch_on`.
fn verdict(
    permanent: bool,
    critical: bool,
    matched: bool,
    switch_on: bool,
    mode: EnforcementMode,
    rules_paused: bool,
) -> Verdict {
    let matches = if matched {
        support::guard_matches(&[(RULE, 0)])
    } else {
        Default::default()
    };
    nah_policy::reduce_policy_decision(
        &evidence(permanent, critical),
        &nah_policy::ShippedGuards::new(),
        &matches,
        Coverage::Full,
        &only_rules(&[(RULE, switch_on)]),
        mode,
        rules_paused,
        &support::bare_operator_command,
    )
    .unwrap()
    .verdict()
}

fn every_combination(mut check: impl FnMut(bool, bool, bool, bool, EnforcementMode, bool)) {
    for permanent in [false, true] {
        for critical in [false, true] {
            for matched in [false, true] {
                for switch_on in [false, true] {
                    for mode in MODES {
                        for rules_paused in [false, true] {
                            check(permanent, critical, matched, switch_on, mode, rules_paused);
                        }
                    }
                }
            }
        }
    }
}

fn blocks(verdict: Verdict) -> bool {
    verdict == Verdict::Block
}

#[test]
fn the_reducer_matches_the_specified_verdict() {
    every_combination(|permanent, critical, matched, switch_on, mode, paused| {
        let on_match = matched && switch_on;
        let expected = permanent
            || (mode != EnforcementMode::AllPaused
                && ((critical && mode == EnforcementMode::Normal) || on_match));
        assert_eq!(
            blocks(verdict(
                permanent, critical, matched, switch_on, mode, paused
            )),
            expected,
            "permanent={permanent} critical={critical} matched={matched} \
             switch_on={switch_on} mode={mode:?} rules_paused={paused}"
        );
    });
}

#[test]
fn a_permanent_self_block_blocks_in_every_mode() {
    every_combination(|permanent, critical, matched, switch_on, mode, paused| {
        if permanent {
            assert!(blocks(verdict(
                permanent, critical, matched, switch_on, mode, paused
            )));
        }
    });
}

#[test]
fn a_critical_self_block_blocks_in_normal_mode() {
    every_combination(|permanent, critical, matched, switch_on, mode, paused| {
        if critical && mode == EnforcementMode::Normal {
            assert!(blocks(verdict(
                permanent, critical, matched, switch_on, mode, paused
            )));
        }
    });
}

#[test]
fn turning_a_matched_rule_on_never_turns_a_block_into_a_delegate() {
    every_combination(|permanent, critical, matched, switch_on, mode, paused| {
        if blocks(verdict(permanent, critical, matched, false, mode, paused)) {
            assert!(blocks(verdict(
                permanent, critical, matched, switch_on, mode, paused
            )));
        }
        if blocks(verdict(permanent, critical, false, switch_on, mode, paused)) {
            assert!(blocks(verdict(
                permanent, critical, matched, switch_on, mode, paused
            )));
        }
    });
}

#[test]
fn pausing_never_adds_a_block() {
    every_combination(|permanent, critical, matched, switch_on, _, paused| {
        let at = |mode| {
            blocks(verdict(
                permanent, critical, matched, switch_on, mode, paused,
            ))
        };
        let normal = at(EnforcementMode::Normal);
        let self_paused = at(EnforcementMode::SelfProtectionPaused);
        let all_paused = at(EnforcementMode::AllPaused);
        assert!(!self_paused || normal);
        assert!(!all_paused || self_paused);
    });
}

#[test]
fn everything_paused_without_a_permanent_block_delegates() {
    every_combination(|permanent, critical, matched, switch_on, mode, paused| {
        if !permanent && mode == EnforcementMode::AllPaused {
            assert_eq!(
                verdict(permanent, critical, matched, switch_on, mode, paused),
                Verdict::Delegate
            );
        }
    });
}
