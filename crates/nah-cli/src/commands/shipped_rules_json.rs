//! `nah guards --json`: every rule with its switch and nap state, for a tool
//! built on nah.

use nah_proto::ctx::Guard;
use nah_proto::decision::RuleKind;
use nah_proto::labels::SelfRule;
use serde::Serialize;

use super::shipped_guard::{active_nap, shipped_guard_entries};
use super::{GuardTarget, default_name, entry_settings};
use crate::catalog::is_on;
use crate::guard_knowledge::rule_kind;
use crate::live_state::{account_home, host_platform};
use crate::nap::ActiveNap;
use crate::rule_advice::enforced_rule_advice;

/// The machine contract `nah guards --json` prints, which `docs/cli.md`
/// defines. Within a schema version fields and codes are only added.
#[derive(Serialize)]
struct RulesOutput {
    schema: &'static str,
    v: u32,
    /// Every shipped rule, in catalog order, then the `self` rules.
    rules: Vec<RuleOutput>,
}

#[derive(Serialize)]
struct RuleOutput {
    id: String,
    guard: &'static str,
    kind: RuleKind,
    /// `on` or `off`, as a fresh install has it.
    default: &'static str,
    /// `on` or `off`, as the operator has it, whatever nap is running; null
    /// for a `self` rule, which has no switch.
    switch: Option<&'static str>,
    /// Whether a running nap covers the rule. One that is off stays off.
    napping: bool,
    /// The operator's own advice, which the rule's blocks give in place of
    /// the shipped one; null without any.
    custom_advice: Option<String>,
}

/// The `nah/guards/v1` object, ending in a newline, and the diagnostics of
/// reading the switches, the nap and the custom advice.
pub(crate) fn shipped_rules_json() -> Result<(String, Vec<String>), String> {
    let (entries, mut diagnostics) = shipped_guard_entries()?;
    let nap = active_nap(&mut diagnostics)?;
    let nap = nap.as_ref().map(ActiveNap::mode);
    let switches = entry_settings(&entries);
    let platform = host_platform();
    let (custom_advice, ignored) = enforced_rule_advice(&account_home(platform)?, platform);
    diagnostics.extend(ignored);
    let custom_advice = |rule: &str| custom_advice.for_rule(rule).map(str::to_owned);
    let shipped = entries.iter().filter_map(|entry| match &entry.target {
        GuardTarget::Guard { .. } => None,
        GuardTarget::Rule { rule } => Some(RuleOutput {
            id: rule.clone(),
            guard: Guard::of_rule(rule)
                .expect("a shipped rule names its guard")
                .name(),
            kind: rule_kind(rule),
            default: default_name(rule),
            switch: Some(if is_on(&switches, rule) { "on" } else { "off" }),
            napping: entry.target.napping(nap),
            custom_advice: custom_advice(rule),
        }),
    });
    let self_napping = GuardTarget::Guard {
        guard: Guard::SelfProtection,
    }
    .napping(nap);
    let self_rules = SelfRule::ALL.into_iter().map(|rule| RuleOutput {
        id: rule.id().to_owned(),
        guard: Guard::SelfProtection.name(),
        kind: rule_kind(rule.id()),
        default: "on",
        switch: None,
        napping: self_napping && rule.pauses_during_nap(),
        custom_advice: custom_advice(rule.id()),
    });
    let output = serde_json::to_string(&RulesOutput {
        schema: "nah/guards/v1",
        v: 1,
        rules: shipped.chain(self_rules).collect(),
    })
    .expect("the rule list serializes");
    Ok((output + "\n", diagnostics))
}
