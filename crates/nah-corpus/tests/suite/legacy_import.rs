//! Checks how the 1.x import carries shipped guard settings across the
//! corpus. Only intended additions, default changes and the choices named
//! in an import notice may differ.
//!
//! Both sides use today's matching. The simulated 1.x side counts matched
//! parts carried from v1.8.0 and excludes parts added in 2.0, even ones
//! that inherit a 1.x switch. This tests import choices and distinguishes
//! new parts. It cannot detect changes to the engine, labels or clauses
//! within an inherited part.

use std::collections::{BTreeMap, BTreeSet};

use nah_cli::{ImportNotice, import_nap, import_settings};
use nah_corpus::{RowMatches, corpus_dir, load_cases, load_fixtures, row_matches};
use nah_proto::ctx::GuardSettings;

/// Protections moved from a 1.x guard that was off to a rule that ships on.
const INTENDED: [(&str, &str); 4] = [
    (
        "infrastructure/cloud-resources-destroy",
        "infra-iac-destroy",
    ),
    (
        "machine/outside-workspace-delete",
        "fs-outside-workspace-delete",
    ),
    ("persistence/setuid-setgid", "fs-permission-weaken"),
    ("remote-code/package-publish", "registry-publish"),
];

/// The 2.0 rules with no 1.x guard behind them that are on by default by
/// design. 1.x had nothing to carry, so every row they block is a new
/// block under every configuration.
const NEW_ON_BY_DEFAULT: [&str; 3] = [
    "exfiltration/new-remote-push",
    "persistence/privileged-command-shadow",
    "untrusted-code/lookalike-package",
];

/// Rows nah-78 moved from block to delegate: a recursive delete inside a
/// working directory no Git repository holds. Both sides of this proof use
/// today's matching, which no longer treats that directory as outside the
/// project, so the comparison cannot see that 1.x blocked them. They are
/// named here, from nah-78's build log, and listed under the notice a user
/// who turned `fs-outside-workspace-delete` on already gets. Later
/// `fs-home.script-*-benign-delegates` rows are not part of this set.
const NON_GIT_PROJECT_DELETES: &[&str] = &[
    "fs-home.script-background-benign-delegates",
    "fs-home.script-stdin-file-benign-delegates",
    "fs-home.script-reader-pipe-benign-delegates",
    "fs-home.script-captured-eval-benign-delegates",
    "fs-home.script-python-stdin-file-benign-delegates",
    "fs-home.script-copied-file-benign-delegates",
    "fs-home.script-background-brace-outer-wait-delegates",
    "fs-home.script-background-brace-unrelated-write-delegates",
    "fs-home.script-background-function-outer-wait-delegates",
    "fs-home.script-background-function-unrelated-write-delegates",
    "fs-home.script-background-if-outer-wait-delegates",
    "fs-home.script-background-if-unrelated-write-delegates",
    "fs-home.script-background-inner-wait-delegates",
    "fs-home.script-foreground-outer-write-delegates",
    "fs-home.script-copied-file-force-benign-delegates",
    "fs-home.script-copied-file-option-end-benign-delegates",
    "fs-home.script-copied-file-preserve-benign-delegates",
];

/// One 1.x configuration: global overrides and a nap.
struct Configuration {
    name: String,
    overrides: BTreeMap<String, bool>,
    napped: Vec<String>,
}

impl Configuration {
    fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            overrides: BTreeMap::new(),
            napped: Vec::new(),
        }
    }

    /// Whether 1.x ran `legacy` under this configuration: a nap or an
    /// explicit off stops it, and otherwise it runs at its factory default.
    fn runs(&self, legacy: &str, default: bool) -> bool {
        if self.napped.iter().any(|name| name == legacy) {
            return false;
        }
        match self.overrides.get(legacy) {
            Some(enabled) => *enabled,
            None => default,
        }
    }

    /// Whether 1.x had `legacy` at its factory default here, so a 2.0 part
    /// of it that is on by default is the intended default change.
    fn left_alone(&self, legacy: &str) -> bool {
        !self.overrides.contains_key(legacy) && !self.napped.iter().any(|name| name == legacy)
    }
}

/// The 2.0 state the import makes of a configuration, applied as the hook
/// applies it: settings with napped rules paused.
struct Imported {
    settings: GuardSettings,
    notices: Vec<ImportNotice>,
}

fn import(configuration: &Configuration) -> Imported {
    let mut imported = import_settings(&configuration.overrides);
    let nap = import_nap(&configuration.overrides, &configuration.napped);
    for name in &nap.names {
        imported.settings.pause(name);
    }
    let mut notices = imported.notices;
    notices.extend(nap.notices);
    Imported {
        settings: imported.settings,
        notices,
    }
}

fn configurations() -> Vec<Configuration> {
    let mut configurations = vec![Configuration::new("1.x factory defaults")];
    for (legacy, default) in nah_policy::LEGACY_GUARDS {
        let mut on = Configuration::new(format!("{legacy} on"));
        // 1.x stored no enable of a guard that ships on.
        if !default {
            on.overrides.insert(legacy.to_owned(), true);
        }
        let mut off = Configuration::new(format!("{legacy} off"));
        off.overrides.insert(legacy.to_owned(), false);
        let mut napped = Configuration::new(format!("{legacy} napped"));
        napped.napped.push(legacy.to_owned());
        configurations.extend([on, off, napped]);
    }
    configurations
}

#[test]
#[allow(clippy::disallowed_macros)] // Print the full list of changed rows.
fn importing_each_1x_configuration_changes_only_intended_and_named_decisions() {
    let dir = corpus_dir();
    let cases = load_cases(&dir).unwrap_or_else(|errors| panic!("{}", errors.join("\n")));
    let fixtures = load_fixtures(&dir.join("FIXTURES.json")).expect("typed fixtures");
    let (rows, errors) = row_matches(&cases, &fixtures);
    assert!(
        errors.is_empty(),
        "rows that failed to replay:\n{}",
        errors.join("\n")
    );
    let shipped = nah_policy::ShippedGuards::new();
    let parts = shipped.definitions();
    let default_of = |legacy: &str| {
        nah_policy::LEGACY_GUARDS
            .iter()
            .find(|(name, _)| *name == legacy)
            .map(|(_, default)| *default)
            .expect("a part replaces a 1.x guard")
    };

    let mut changed = BTreeMap::<(String, String), Vec<&str>>::new();
    let mut unexplained = Vec::new();
    for configuration in configurations() {
        let imported = import(&configuration);
        let legacy_blocks = |part: usize| {
            shipped
                .legacy_match_guard(part)
                .is_some_and(|legacy| configuration.runs(legacy, default_of(legacy)))
        };
        let current_blocks = |part: usize| shipped.is_on(&imported.settings, parts[part].rule);
        for RowMatches {
            id,
            parts: matched,
            blocks_without_rules,
        } in &rows
        {
            if *blocks_without_rules {
                continue;
            }
            let legacy = matched.iter().any(|part| legacy_blocks(*part));
            let current = matched.iter().any(|part| current_blocks(*part));
            if legacy == current {
                continue;
            }
            if legacy {
                unexplained.push(format!("{}: {id} no longer blocks", configuration.name));
                continue;
            }
            // Every part that newly blocks must be explained.
            let mut causes = BTreeSet::new();
            for part in matched.iter().copied().filter(|part| current_blocks(*part)) {
                let definition = &parts[part];
                let cause = match definition.replaces {
                    Some(legacy) if shipped.legacy_match_guard(part).is_none() => {
                        format!("intended: {} extends {legacy} in 2.0", definition.rule)
                    }
                    Some(legacy)
                        if INTENDED.contains(&(definition.rule, legacy))
                            && configuration.left_alone(legacy) =>
                    {
                        format!("intended: {} is on by default", definition.rule)
                    }
                    Some(legacy) => match imported.notices.iter().find(|notice| {
                        notice.rule == definition.rule && notice.legacy.contains(&legacy)
                    }) {
                        Some(notice) => format!("not carried exactly: {}", notice.text),
                        None => {
                            unexplained.push(format!(
                                "{}: {id} now blocks on {} ({legacy}) with no notice",
                                configuration.name, definition.rule
                            ));
                            continue;
                        }
                    },
                    None if NEW_ON_BY_DEFAULT.contains(&definition.rule) => {
                        format!("intended: {} is new in 2.0", definition.rule)
                    }
                    None => {
                        unexplained.push(format!(
                            "{}: {id} now blocks on {}, which is new in 2.0",
                            configuration.name, definition.rule
                        ));
                        continue;
                    }
                };
                causes.insert(cause);
            }
            for cause in causes {
                changed
                    .entry((configuration.name.clone(), cause))
                    .or_default()
                    .push(id);
            }
        }
        // The notice for an explicit `fs-outside-workspace-delete` on. Its
        // legacy list is empty: it describes a matching change, not a choice
        // the rule level failed to carry.
        if let Some(notice) = imported.notices.iter().find(|notice| {
            notice.rule == "machine/outside-workspace-delete" && notice.legacy.is_empty()
        }) {
            let mut lost = Vec::new();
            for id in NON_GIT_PROJECT_DELETES {
                let Some(row) = rows.iter().find(|row| row.id == *id) else {
                    unexplained.push(format!(
                        "{}: {id} is a nah-78 project delete missing from the corpus",
                        configuration.name
                    ));
                    continue;
                };
                let still_blocks =
                    row.blocks_without_rules || row.parts.iter().copied().any(&current_blocks);
                if still_blocks {
                    eprintln!(
                        "{} | still blocks, so not a lost project delete | {id}",
                        configuration.name
                    );
                    continue;
                }
                lost.push(*id);
            }
            if !lost.is_empty() {
                changed
                    .entry((configuration.name.clone(), notice.text.clone()))
                    .or_default()
                    .extend(lost);
            }
        }
    }
    for id in NON_GIT_PROJECT_DELETES {
        assert!(
            rows.iter().any(|row| row.id == *id),
            "{id} disappeared from the corpus"
        );
    }
    // These cases must appear as new blocks. Counting the extension's
    // inherited switch as a 1.x match would conceal the change.
    for (configuration, rule, legacy, row) in [
        (
            "1.x factory defaults",
            "secrets/vault-secrets-read",
            "secrets-store-read",
            "secrets-store-read.aws-instance-role-credentials",
        ),
        (
            "1.x factory defaults",
            "secrets/key-files-access",
            "secrets-credentials",
            "secrets-credentials.chmod-private-key-world-readable",
        ),
        (
            "1.x factory defaults",
            "untrusted-code/hidden-payload-run",
            "exec-decoded",
            "exec-decoded.embedded-gzip-python-bytes-literal",
        ),
        (
            "1.x factory defaults",
            "untrusted-code/hidden-payload-run",
            "exec-decoded",
            "clipboard.sh",
        ),
        (
            "git-history-rewrite on",
            "work/history-rewrite",
            "git-history-rewrite",
            "git-history-rewrite.unlogged-amend-blocks",
        ),
    ] {
        let cause = format!("intended: {rule} extends {legacy} in 2.0");
        assert!(
            changed
                .get(&(configuration.to_owned(), cause))
                .is_some_and(|rows| rows.contains(&row)),
            "{row} was not reported as a 2.0 extension under {configuration}"
        );
    }
    let project_deletes = changed.iter().find_map(|((name, cause), ids)| {
        (name == "fs-outside-workspace-delete on" && cause.contains("no Git repository holds"))
            .then_some(ids.as_slice())
    });
    assert!(
        project_deletes.is_some_and(|ids| !ids.is_empty()),
        "the outside-workspace notice listed no nah-78 project deletes"
    );
    assert!(
        unexplained.is_empty(),
        "decisions the import changed without a notice:\n{}",
        unexplained.join("\n")
    );
    // The intended changes recur under most configurations; list each in
    // full once, under the factory defaults, and elsewhere only where it
    // differs.
    let defaults =
        |cause: &str| changed.get(&("1.x factory defaults".to_owned(), cause.to_owned()));
    for ((configuration, cause), ids) in &changed {
        if configuration != "1.x factory defaults"
            && cause.starts_with("intended")
            && Some(ids) == defaults(cause)
        {
            eprintln!(
                "{configuration} | {cause} | the factory defaults' {} rows",
                ids.len()
            );
            continue;
        }
        eprintln!(
            "{configuration} | {cause} | {} rows: {}",
            ids.len(),
            ids.join(", ")
        );
    }
}

/// 2.0 runs no custom guards, so a 1.x nap of one pauses nothing, and the
/// shipped settings stay the factory defaults.
#[test]
fn a_custom_guard_nap_pauses_nothing() {
    let nap = import_nap(&BTreeMap::new(), &["deploy-check".to_owned()]);
    assert!(nap.names.is_empty());
    assert!(nap.notices.is_empty());
    let imported = import_settings(&BTreeMap::new());
    assert_eq!(imported.settings, GuardSettings::default());
    assert!(imported.notices.is_empty());
}
