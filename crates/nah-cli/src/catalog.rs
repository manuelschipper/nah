//! Shipped rule catalog projection used by live and corpus replay contexts.

use nah_proto::ctx::{Guard, GuardSettings, RuleSwitch};

/// The process's shipped guard registry, built and validated once.
pub(crate) fn shipped_guards() -> &'static nah_policy::ShippedGuards {
    static REGISTRY: std::sync::OnceLock<nah_policy::ShippedGuards> = std::sync::OnceLock::new();
    REGISTRY.get_or_init(nah_policy::ShippedGuards::new)
}

/// Every shipped rule on, those off by default too: what the strict preset
/// runs.
pub fn all_rules_enabled() -> GuardSettings {
    every_rule(RuleSwitch::On)
}

/// Every shipped rule off.
pub fn all_rules_disabled() -> GuardSettings {
    every_rule(RuleSwitch::Off)
}

fn every_rule(switch: RuleSwitch) -> GuardSettings {
    let mut settings = GuardSettings::default();
    for rule in rule_ids() {
        settings.set_rule(rule, Some(switch));
    }
    settings
}

/// Whether `rule` is on in a fresh install.
pub(crate) fn on_by_default(rule: &str) -> bool {
    shipped_guards().on_by_default(rule)
}

/// Whether `rule` runs under `settings`.
pub(crate) fn is_on(settings: &GuardSettings, rule: &str) -> bool {
    shipped_guards().is_on(settings, rule)
}

/// The shipped rule IDs, by guard in catalog order and then by name.
pub(crate) fn rule_ids() -> &'static [&'static str] {
    shipped_guards().rule_ids()
}

/// The shipped rules of `guard`.
pub(crate) fn rules_of(guard: Guard) -> impl Iterator<Item = &'static str> {
    rule_ids()
        .iter()
        .copied()
        .filter(move |rule| Guard::of_rule(rule) == Some(guard))
}

/// The rules a 1.x guard's clauses moved to, for the error that names a 1.x
/// guard given to a 2.0 command.
pub(crate) fn rules_replacing(legacy: &str) -> Vec<&'static str> {
    let mut rules = shipped_guards()
        .definitions()
        .iter()
        .filter(|part| part.replaces == Some(legacy))
        .map(|part| part.rule)
        .collect::<Vec<_>>();
    rules.dedup();
    rules
}

/// The error for a 1.x guard name given where a 2.0 guard or rule is
/// expected, naming the rules it became; `None` for any other name.
pub(crate) fn legacy_name_error(name: &str) -> Option<String> {
    let rules = rules_replacing(name);
    (!rules.is_empty()).then(|| {
        format!(
            "`{name}` is a nah 1.x guard; it is now {}",
            rules
                .iter()
                .map(|rule| format!("`{rule}`"))
                .collect::<Vec<_>>()
                .join(" and ")
        )
    })
}

/// The `nah nap` argument that pauses all enforcement; no guard may take it.
pub(crate) const NAP_ALL: &str = "all";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_1x_name_names_every_rule_it_became() {
        assert_eq!(rules_of(Guard::SelfProtection).count(), 0);
        let mut split = rules_replacing("git-ref-delete");
        split.sort_unstable();
        assert_eq!(
            split,
            [
                "remote-code/remote-ref-delete",
                "work/branch-delete",
                "work/stash-drop",
                "work/worktree-remove"
            ]
        );
        assert_eq!(legacy_name_error("work/stash-clear"), None);
    }
}
