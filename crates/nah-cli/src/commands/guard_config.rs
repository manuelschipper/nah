//! Typed rule switches shared by text commands and the interactive UI.

use nah_proto::ctx::{Guard, GuardSettings, RuleSwitch};

use crate::catalog::{legacy_name_error, rule_ids, rules_of};
use crate::guard_presets::find_guard_preset;
use crate::nap::NapMode;

use super::{apply_shipped_preset, reset_shipped_rules, set_shipped_rules, shipped_guard_entries};

/// What one guards-screen row shows: one of the nine guards, which groups
/// its rules, or one shipped rule.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum GuardTarget {
    Guard { guard: Guard },
    Rule { rule: String },
}

impl GuardTarget {
    /// The name `nah guards` lists: the guard or the rule ID.
    pub(crate) fn name(&self) -> String {
        match self {
            Self::Guard { guard } => guard.name().to_owned(),
            Self::Rule { rule } => rule.clone(),
        }
    }

    pub(crate) fn napping(&self, nap: Option<&NapMode>) -> bool {
        match nap {
            None => false,
            Some(NapMode::All) => true,
            Some(NapMode::SelfProtection) => {
                matches!(self, Self::Guard { guard } if !guard.configurable())
            }
            Some(NapMode::Guards(names)) => {
                let named = |wanted: &str| names.iter().any(|name| name == wanted);
                match self {
                    Self::Guard { guard } => named(guard.name()),
                    Self::Rule { rule } => {
                        named(rule) || Guard::of_rule(rule).is_some_and(|guard| named(guard.name()))
                    }
                }
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct GuardEntry {
    pub(crate) target: GuardTarget,
    /// A rule's stored switch; `None` while it runs at its default, and for
    /// a guard.
    pub(crate) switch: Option<RuleSwitch>,
    pub(crate) behavior: Option<String>,
    pub(crate) examples: Vec<String>,
}

/// One staged switch of one shipped rule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct GuardChange {
    pub(crate) rule: String,
    pub(crate) on: bool,
}

/// The settings the rule entries store.
pub(crate) fn entry_settings(entries: &[GuardEntry]) -> GuardSettings {
    let mut settings = GuardSettings::default();
    for entry in entries {
        if let GuardTarget::Rule { rule } = &entry.target {
            settings.set_rule(rule, entry.switch);
        }
    }
    settings
}

pub(crate) fn guard_entries() -> Result<(Vec<GuardEntry>, Vec<String>), String> {
    shipped_guard_entries()
}

/// Parses a guard that holds rules, naming the rules a 1.x guard became.
pub(crate) fn configurable_guard(name: &str) -> Result<Guard, String> {
    match Guard::from_name(name) {
        Some(guard) if guard.configurable() => Ok(guard),
        Some(guard) => Err(format!("guard `{}` has no permanent switch", guard.name())),
        None => Err(legacy_name_error(name).unwrap_or_else(|| {
            format!("guard `{name}` was not found; run `nah guards` to list guards")
        })),
    }
}

/// `nah guard on|off <guard>`: every rule of the guard.
pub(crate) fn set_guard_switch(guard: &str, on: bool) -> Result<Vec<String>, String> {
    let guard = configurable_guard(guard)?;
    let changes = rules_of(guard).map(|rule| (rule, on)).collect::<Vec<_>>();
    set_shipped_rules(if on { "nah guard on" } else { "nah guard off" }, &changes)
}

/// `nah rule on|off <guard/rule>`.
pub(crate) fn set_rule_switch(name: &str, on: bool) -> Result<Vec<String>, String> {
    let rule = shipped_rule(name)?;
    set_shipped_rules(
        if on { "nah rule on" } else { "nah rule off" },
        &[(rule, on)],
    )
}

/// `nah guards preset <name>`: turn on one intent preset's rules without
/// turning any rule off.
pub(crate) fn apply_guard_preset(name: &str) -> Result<(String, Vec<String>), String> {
    let preset = find_guard_preset(name)?;
    apply_shipped_preset(preset)
}

/// `nah guards strict`: every rule on.
pub(crate) fn set_strict_preset() -> Result<Vec<String>, String> {
    let changes = rule_ids()
        .iter()
        .map(|rule| (*rule, true))
        .collect::<Vec<_>>();
    set_shipped_rules("nah guards strict", &changes)
}

/// `nah guards reset`: every rule back at its default.
pub(crate) fn reset_rule_defaults() -> Result<Vec<String>, String> {
    reset_shipped_rules("nah guards reset")
}

/// The shipped rule ID `name` spells, naming the rules a 1.x guard became.
pub(super) fn shipped_rule(name: &str) -> Result<&'static str, String> {
    rule_ids()
        .iter()
        .copied()
        .find(|rule| *rule == name)
        .ok_or_else(|| {
            legacy_name_error(name).unwrap_or_else(|| {
                format!("rule `{name}` was not found; run `nah guards` to list rules")
            })
        })
}

/// Writes every staged switch at once, after checking each names a shipped
/// rule.
pub(crate) fn apply_guard_changes(changes: &[GuardChange]) -> Result<Vec<String>, String> {
    let changes = changes
        .iter()
        .map(|change| Ok((shipped_rule(&change.rule)?, change.on)))
        .collect::<Result<Vec<_>, String>>()?;
    set_shipped_rules("nah tui", &changes)
}
