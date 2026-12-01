//! The one-time import of a nah 1.x configuration into 2.0 settings: the
//! global guard choices of `~/.nah/built-ins.json` and an active nap. Its
//! one table is the shipped parts' `replaces` with the frozen 1.x factory
//! defaults (`nah_policy::LEGACY_GUARDS`).
//!
//! For each rule, the import computes what 1.x decided for each of its parts
//! and switches the rule on when 1.x blocked for any of them, off when for
//! none. Where two 1.x guards in one rule were set differently, the rule is
//! on, which still blocks everything 1.x blocked; each such choice becomes a
//! notice naming the 1.x choice, the rule and the command that changes it.
//! A switch is stored only where it differs from the rule's default.

use std::collections::{BTreeMap, BTreeSet};

use nah_proto::ctx::{AbsolutePath, GuardSettings, Platform, RuleSwitch};

use crate::catalog::{on_by_default, rule_ids, shipped_guards};
use crate::shipped_state::{self, ShippedStateError, state_path};

/// One rule part as the import sees it.
struct Part {
    legacy: Option<&'static str>,
    /// Whether 1.x blocked for the part's clauses without a project file,
    /// which 2.0 never reads: the operator's choice, or else the rule's
    /// factory default, which is the 1.x default except for the intended
    /// default changes.
    blocked: bool,
}

/// A 1.x choice the import could not carry exactly, on the rule it lands in.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportNotice {
    pub rule: &'static str,
    /// The 1.x guards whose parts of this rule the import's choice of rule
    /// state turns on where 1.x left them off; empty for a notice about what
    /// a rule matches.
    pub legacy: Vec<&'static str>,
    pub text: String,
}

/// The 2.0 settings a 1.x global configuration became.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportedSettings {
    pub settings: GuardSettings,
    pub notices: Vec<ImportNotice>,
}

/// What a 1.x nap of named guards became: the 2.0 names to pause, empty when
/// nothing can be paused exactly.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportedNap {
    pub names: Vec<String>,
    pub notices: Vec<ImportNotice>,
}

/// Converts a nah 1.x `~/.nah/built-ins.json` and an active 1.x nap in
/// place, the first time any 2.0 process loads them, and returns what the
/// conversion reports: the backup and the notices. The notices are also
/// kept for `nah guards`, and the reports wait in the pending file for
/// exactly one decision to record them. The returned lines are for the
/// converting command to print; a decision does not copy them onto its
/// result, or two concurrent first decisions would each record the notice.
/// Without 1.x
/// state it reads two small files and returns nothing. A failure to convert
/// the state file leaves it untouched and is returned; a 1.x nap that cannot
/// be converted stays unconverted, which reads as awake, with a warning.
/// Another Nah process holding the state or the nap past a hook's brief wait
/// leaves the import, or the nap's part of it, for a later call: the state
/// file's as `Contended`, the nap's without a warning.
pub(crate) fn import_once(
    home: &AbsolutePath,
    platform: Platform,
) -> Result<Vec<String>, ShippedStateError> {
    // A managed machine ignores a user install's state and starts from
    // shipped defaults, so nothing converts it.
    if !crate::managed_mode::machine_mode().is_user() {
        return Ok(vec![]);
    }
    let path = state_path(home, platform);
    let nap_path = crate::nap::nap_path(home, platform);
    if !shipped_state::is_legacy(&path) && !crate::nap::is_legacy(&nap_path) {
        return Ok(vec![]);
    }
    let (overrides, mut warnings) = shipped_state::import_legacy(&path)?;
    let mut notices = Vec::new();
    let mut recorded = Ok(());
    // The notices are recorded before the nap is rewritten, so an import cut
    // short runs again and loses none.
    let converted = crate::nap::import_legacy(&nap_path, |names| {
        let imported = import_nap(&overrides, names);
        let texts = imported
            .notices
            .into_iter()
            .map(|notice| notice.text)
            .collect::<Vec<_>>();
        match shipped_state::record_import_notices(&path, &texts) {
            // Another process holds the state: the nap converts, and records
            // its notices, on a later call.
            Err(ShippedStateError::Contended) => return None,
            result => recorded = result,
        }
        notices = texts;
        Some(imported.names)
    });
    // These never went into the pending file with the conversion itself.
    // Append only them: rewriting the lines already stored would hand the
    // same notice to a second decision after the first had claimed the file.
    let mut extra = Vec::new();
    match converted {
        // A nap another process holds converts on a later call; until then
        // the 1.x nap reads as awake.
        Ok(()) | Err(crate::nap::NapError::Contended) => {}
        Err(error) => extra.push(format!(
            "~/.nah/nap.json: {error}; the nah 1.x nap was not converted and nah remains awake"
        )),
    }
    if let Err(error) = recorded {
        extra.push(format!(
            "{error}; the nah 1.x nap's notices below are not kept for `nah guards`"
        ));
    }
    if !extra.is_empty() {
        let _ = shipped_state::append_pending_reports(&path, &extra);
    }
    warnings.extend(extra);
    warnings.extend(notices);
    Ok(warnings)
}

/// Whether `name` is one of the 48 nah 1.x shipped guards.
pub(crate) fn is_legacy_guard(name: &str) -> bool {
    nah_policy::LEGACY_GUARDS
        .iter()
        .any(|(legacy, _)| *legacy == name)
}

/// Converts 1.x global overrides (1.x guard name to enabled) into 2.0 rule
/// switches. Every name must be a 1.x shipped guard.
pub fn import_settings(overrides: &BTreeMap<String, bool>) -> ImportedSettings {
    let mut settings = GuardSettings::default();
    let mut notices = Vec::new();
    for rule in rule_ids().iter().copied() {
        let parts = parts(rule, overrides);
        let on = parts.iter().any(|part| part.blocked);
        notices.extend(widened_notice(rule, &parts, on, overrides));
        if on != on_by_default(rule) {
            settings.set_rule(rule, Some(RuleSwitch::of(on)));
        }
    }
    if overrides.get(OUTSIDE_WORKSPACE_DELETE) == Some(&true) {
        notices.push(ImportNotice {
            rule: "machine/outside-workspace-delete",
            legacy: vec![],
            text: format!(
                "nah 1.x's `{OUTSIDE_WORKSPACE_DELETE}` on enables both `machine/outside-workspace-delete` and `machine/outside-home-delete`. A recursive delete inside a working directory that no Git repository holds can now run because that directory is the project"
            ),
        });
    }
    ImportedSettings { settings, notices }
}

/// The 1.x guard whose rule changed what it matches by design: a working
/// directory outside every Git repository is now the project, so a
/// recursive delete inside it is no longer outside.
const OUTSIDE_WORKSPACE_DELETE: &str = "fs-outside-workspace-delete";

/// Converts a 1.x nap of `napped` guards, taken on top of the 1.x
/// `overrides`, into the 2.0 names to pause. A rule is paused only when 1.x
/// would have run none of its parts under any 1.x project file: each part's
/// guard is napped or explicitly off, or the part is new in 2.0 and its rule
/// is off by default. A rule that also holds a guard 1.x kept running, or one a
/// 1.x project file could have enabled, stays awake, with a notice where it
/// still blocks for a napped guard. Any other name was a custom guard, which
/// 2.0 does not run, so it pauses nothing.
pub fn import_nap(overrides: &BTreeMap<String, bool>, napped: &[String]) -> ImportedNap {
    let shipped = napped
        .iter()
        .map(String::as_str)
        .filter(|name| is_legacy_guard(name))
        .collect::<BTreeSet<_>>();
    let mut names = BTreeSet::new();
    let mut notices = Vec::new();
    for rule in rule_ids().iter().copied() {
        let napped_here = shipped_guards()
            .parts(rule)
            .filter_map(|part| part.replaces)
            .any(|legacy| shipped.contains(legacy));
        if !napped_here {
            continue;
        }
        let running = shipped_guards()
            .parts(rule)
            .filter(|part| match part.replaces {
                Some(legacy) => !shipped.contains(legacy) && overrides.get(legacy) != Some(&false),
                None => on_by_default(part.rule),
            })
            .map(|part| part.replaces.unwrap_or(part.rule))
            .collect::<BTreeSet<_>>();
        if running.is_empty() {
            names.insert(rule.to_owned());
            continue;
        }
        if !parts(rule, overrides).iter().any(|part| part.blocked) {
            continue;
        }
        let kept = shipped_guards()
            .parts(rule)
            .filter_map(|part| part.replaces)
            .filter(|legacy| shipped.contains(legacy))
            .collect::<BTreeSet<_>>();
        if kept.is_empty() {
            continue;
        }
        notices.push(ImportNotice {
            rule,
            legacy: kept.iter().copied().collect(),
            text: format!(
                "the nah 1.x nap of {} cannot pause `{rule}` alone: it also holds {}, which the nap did not pause; `{rule}` stays awake. To pause the whole rule: nah nap {rule}",
                code_list(&kept),
                code_list(&running)
            ),
        });
    }
    ImportedNap {
        names: names.into_iter().collect(),
        notices,
    }
}

/// The parts of `rule` with what 1.x did with each under `overrides`.
fn parts(rule: &str, overrides: &BTreeMap<String, bool>) -> Vec<Part> {
    shipped_guards()
        .parts(rule)
        .map(|part| Part {
            legacy: part.replaces,
            blocked: part
                .replaces
                .and_then(|legacy| overrides.get(legacy))
                .copied()
                .unwrap_or_else(|| on_by_default(rule)),
        })
        .collect()
}

/// The notice for a rule switched on that now blocks for parts 1.x did not
/// block, or none when it reproduces 1.x.
fn widened_notice(
    rule: &'static str,
    parts: &[Part],
    on: bool,
    overrides: &BTreeMap<String, bool>,
) -> Option<ImportNotice> {
    let widened = parts
        .iter()
        .filter(|part| on && !part.blocked)
        .filter_map(|part| part.legacy)
        .collect::<BTreeSet<_>>();
    if widened.is_empty() {
        return None;
    }
    let choices = parts
        .iter()
        .filter_map(|part| part.legacy)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|legacy| {
            let choice = match overrides.get(legacy) {
                Some(true) => "on",
                Some(false) => "off",
                None => "at its default",
            };
            format!("`{legacy}` {choice}")
        })
        .collect::<Vec<_>>()
        .join(", ");
    Some(ImportNotice {
        rule,
        legacy: widened.iter().copied().collect(),
        text: format!(
            "`{rule}` holds nah 1.x guards set differently ({choices}), so it cannot carry them exactly and now also blocks for {}. To turn the rule off: nah rule off {rule}",
            code_list(&widened)
        ),
    })
}

fn code_list(names: &BTreeSet<&str>) -> String {
    names
        .iter()
        .map(|name| format!("`{name}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use nah_proto::ctx::Guard;

    use super::*;

    /// The stored form the operator reads back: a rule carries a 1.x choice
    /// as a switch only where it differs from the default, and a rule that
    /// cannot carry one is on and names the choice. Decisions under these
    /// settings are proven against 1.x by the corpus (`nah-corpus`,
    /// `legacy_import`).
    #[test]
    fn settings_store_switches_that_differ_from_the_defaults() {
        assert_eq!(
            import_settings(&BTreeMap::new()),
            ImportedSettings {
                settings: GuardSettings::default(),
                notices: vec![],
            }
        );

        let secrets = crate::catalog::rules_of(Guard::Secrets)
            .flat_map(|rule| shipped_guards().parts(rule))
            .filter_map(|part| part.replaces)
            .map(|legacy| (legacy.to_owned(), false))
            .collect::<BTreeMap<_, _>>();
        let imported = import_settings(&secrets);
        assert!(
            crate::catalog::rules_of(Guard::Secrets)
                .all(|rule| imported.settings.switch(rule) == Some(RuleSwitch::Off))
        );

        let overrides = BTreeMap::from([
            ("db-destroy".to_owned(), true),
            ("git-hard-reset".to_owned(), false),
        ]);
        let imported = import_settings(&overrides);
        assert_eq!(
            imported.settings.rules(),
            &BTreeMap::from([("infrastructure/database-drop".to_owned(), RuleSwitch::On)])
        );
        assert_eq!(
            imported
                .notices
                .iter()
                .map(|notice| (notice.rule, notice.legacy.as_slice()))
                .collect::<Vec<_>>(),
            [("work/changes-discard", ["git-hard-reset"].as_slice())]
        );

        // A 1.x choice to block path discards too turns on the rule that
        // holds them, which is off by default, and nothing else.
        let imported = import_settings(&BTreeMap::from([("git-path-discard".to_owned(), true)]));
        assert_eq!(
            imported.settings.rules(),
            &BTreeMap::from([(
                "work/uncommitted-edits-overwrite".to_owned(),
                RuleSwitch::On
            )])
        );
        assert!(imported.notices.is_empty());
    }

    /// A 1.x choice of one guard that used to share a rule sets only that
    /// rule. The sibling keeps the protection 1.x left it with.
    #[test]
    fn a_split_1x_choice_does_not_widen_onto_its_sibling() {
        let on = |settings: &GuardSettings, rule: &str| crate::catalog::is_on(settings, rule);
        let off = |legacy: &str| import_settings(&BTreeMap::from([(legacy.to_owned(), false)]));
        let enabled = |legacy: &str| import_settings(&BTreeMap::from([(legacy.to_owned(), true)]));

        for (imported, changed, kept, now) in [
            (
                off("fs-forkbomb"),
                "machine/fork-bomb",
                "machine/system-halt",
                false,
            ),
            (
                off("fs-home"),
                "machine/home-folder-modify",
                "machine/outside-workspace-delete",
                false,
            ),
            (
                off("fs-outside-workspace-delete"),
                "machine/outside-workspace-delete",
                "machine/home-folder-modify",
                false,
            ),
            (
                enabled("storage-snapshot-delete"),
                "infrastructure/snapshot-delete",
                "infrastructure/cloud-storage-delete",
                true,
            ),
            (
                enabled("git-remote-resource-delete"),
                "remote-code/hosted-resource-delete",
                "remote-code/repo-delete",
                true,
            ),
            (
                enabled("sys-service-stop"),
                "machine/system-services-stop",
                "machine/system-halt",
                true,
            ),
        ] {
            assert!(imported.notices.is_empty(), "{changed}");
            assert_eq!(on(&imported.settings, changed), now, "{changed}");
            assert!(on(&imported.settings, kept), "{kept}");
        }

        let nap = import_nap(&BTreeMap::new(), &["fs-forkbomb".into()]);
        assert_eq!(nap.names, ["machine/fork-bomb"]);
        assert!(nap.notices.is_empty());
    }
}
