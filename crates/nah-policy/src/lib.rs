#![forbid(unsafe_code)]
#![forbid(
    clippy::disallowed_macros,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]

//! Pure decision reduction from typed guard evidence, the call's coverage,
//! and the decision's GuardSettings into DecisionCore. Shipped rules live here as plain Rust
//! code; orchestration does not.

use nah_proto::ctx::GuardSettings;
use nah_proto::decision::{
    DecisionCore, DecisionError, GuardAttribution, GuardContribution, Verdict,
};

mod database_guards;
mod dependency_guards;
mod execution_guards;
mod filesystem_guards;
mod flow_guards;
mod git_guards;
mod guard_evaluation;
mod infrastructure_guards;
mod legacy_guards;
mod network_guards;
mod package_registry_guards;
mod registry;
mod secret_guards;
mod shared_queries;
mod structural;
mod system_guards;

pub use effinterp_matcher::QueryLimits;
pub use guard_evaluation::ShippedGuards;
pub use legacy_guards::LEGACY_GUARDS;
pub use registry::{GuardDefinition, OFF_BY_DEFAULT, remote_script_run_fetched_earlier};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnforcementMode {
    Normal,
    SelfProtectionPaused,
    AllPaused,
}

/// The verdict of `reduce_policy_decision`, from the facts it branches on.
///
/// A permanent self block holds in every mode. With everything paused nothing
/// else blocks. A critical self block holds only while self-protection runs
/// (`Normal`). Otherwise a call blocks exactly when a shipped rule that is on
/// matched it.
pub(crate) fn verdict_core(
    has_permanent: bool,
    has_critical: bool,
    has_on_shipped_match: bool,
    mode: EnforcementMode,
) -> Verdict {
    if has_permanent {
        Verdict::Block
    } else if mode == EnforcementMode::AllPaused {
        Verdict::Delegate
    } else if (has_critical && mode == EnforcementMode::Normal) || has_on_shipped_match {
        Verdict::Block
    } else {
        Verdict::Delegate
    }
}

#[cfg(kani)]
mod kani_proofs;

/// Reduces shipped policy and self-protection.
///
/// Shipped guards and self-protection meet only at this reducer. Incomplete analysis is evidence, not a block: a call blocks
/// only when a guard or self-protection positively identifies it. `coverage` is
/// the selected public analysis; `matches` are the shipped guard matches
/// `shipped.evaluate` found for the same evidence. `rules_paused` means a
/// nap of named rules is already running, so a self-protection block must
/// not suggest a bare nap, which would wake those rules. `operator_command`
/// spells the nah command a self-protection block tells the operator to
/// run, from its words after `nah`: bare `nah nap` on a user install, the
/// operator's root command on a managed machine.
#[allow(clippy::too_many_arguments)]
pub fn reduce_policy_decision(
    evidence: &nah_proto::effects::GuardEvidence,
    shipped: &ShippedGuards,
    matches: &nah_proto::guard_host::ShippedGuardMatches,
    coverage: nah_proto::action::Coverage,
    settings: &GuardSettings,
    mode: EnforcementMode,
    rules_paused: bool,
    operator_command: &dyn Fn(&[&str]) -> String,
) -> Result<DecisionCore, DecisionError> {
    use nah_proto::labels::nah_protection_tier::NahProtectionTier::{Critical, Permanent};
    // Every self rule that blocks is named; the first leads. A self rule at
    // `Critical` is named beside a `Permanent` one only while
    // self-protection runs.
    let critical = || match mode {
        EnforcementMode::Normal => structural::critical_blocks(evidence),
        _ => Vec::new(),
    };
    let ids = |blocks: &[structural::SelfBlock]| {
        blocks
            .iter()
            .map(|block| block.rule.id())
            .collect::<Vec<_>>()
    };
    let mut permanent = structural::permanent_blocks(evidence);
    if let Some(&lead) = permanent.first() {
        for block in critical() {
            if !permanent.iter().any(|seen| seen.rule == block.rule) {
                permanent.push(block);
            }
        }
        // Shipped rules that match the same call are named too, unless a
        // nap of everything paused them.
        let contributions = match mode {
            EnforcementMode::AllPaused => vec![],
            _ => shipped_contributions(shipped, matches, settings)?,
        };
        let reason = lead.reason.map_or_else(
            || {
                structural::reason(
                    lead.rule,
                    Permanent,
                    !contributions.is_empty(),
                    mode,
                    rules_paused,
                    operator_command,
                )
            },
            str::to_owned,
        );
        return DecisionCore::structural_block_keeping(
            coverage,
            &ids(&permanent),
            &reason,
            contributions,
        );
    }
    if mode == EnforcementMode::AllPaused {
        let verdict = verdict_core(false, false, false, mode);
        return DecisionCore::new_with_coverage(coverage, verdict, vec![]);
    }
    let critical = critical();
    if let Some(&lead) = critical.first() {
        // Shipped rules that match the same call keep their independent
        // protection, so they are named after the self rules.
        let contributions = shipped_contributions(shipped, matches, settings)?;
        let reason = lead.reason.map_or_else(
            || {
                structural::reason(
                    lead.rule,
                    Critical,
                    !contributions.is_empty(),
                    mode,
                    rules_paused,
                    operator_command,
                )
            },
            str::to_owned,
        );
        return DecisionCore::structural_block_keeping(
            coverage,
            &ids(&critical),
            &reason,
            contributions,
        );
    }

    let contributions = shipped_contributions(shipped, matches, settings)?;
    let verdict = verdict_core(false, false, !contributions.is_empty(), mode);

    DecisionCore::new_with_coverage(coverage, verdict, contributions)
}

/// One contribution per rule that is on and has a matched part, named by the
/// rule ID, in the order of the rule's first matched part; its reason is
/// that part's. A matched part of a rule that is off contributes nothing.
fn shipped_contributions(
    shipped: &ShippedGuards,
    matches: &nah_proto::guard_host::ShippedGuardMatches,
    settings: &GuardSettings,
) -> Result<Vec<GuardContribution>, DecisionError> {
    let mut contributions = Vec::new();
    let mut rules = Vec::new();
    for matched in &matches.matched {
        let definition = &shipped.definitions()[matched.part];
        if rules.contains(&matched.rule) || !shipped.is_on(settings, matched.rule) {
            continue;
        }
        rules.push(matched.rule);
        let guard = GuardAttribution::shipped(matched.rule)?;
        let reason = matched.reason.as_deref().unwrap_or(definition.reason);
        contributions.push(GuardContribution::new(guard, reason)?);
    }
    Ok(contributions)
}
