//! Intent presets: additive bundles of off-by-default rules loaded from
//! `crates/nah-cli/guards/presets.toml`.
//!
//! Each preset names only shipped off-by-default rules with a one-line reason
//! per member. Applying a preset turns its members on and never turns any rule
//! off; presets combine additively.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::OnceLock;

use serde::Deserialize;

/// One reviewed intent preset loaded from `guards/presets.toml`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GuardPreset {
    /// Short CLI identifier, such as `local-git` or `shared-git`.
    pub id: String,
    /// Human-facing preset title shown in `nah guards`, the TUI, and docs.
    pub title: String,
    /// One-line summary of what the preset guards.
    pub summary: String,
    /// Exact off-by-default rules this preset turns on, each with its reason.
    pub rules: Vec<PresetRule>,
}

/// One rule membership entry inside a [`GuardPreset`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PresetRule {
    /// Shipped `guard/rule` ID from `registry::OFF_BY_DEFAULT`.
    pub rule: String,
    /// One-line reason this rule belongs to the preset.
    pub reason: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PresetsDocument {
    #[serde(default)]
    preset: Vec<GuardPreset>,
}

/// Validation failure while loading intent presets from TOML.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PresetLoadError {
    InvalidToml(String),
    EmptyCatalog,
    EmptyField { preset: String, field: &'static str },
    InvalidId(String),
    ReservedId(String),
    DuplicatePreset(String),
    EmptyRules(String),
    UnknownRule { preset: String, rule: String },
    RuleOnByDefault { preset: String, rule: String },
    DuplicateRule { preset: String, rule: String },
}

impl fmt::Display for PresetLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidToml(error) => write!(f, "guards/presets.toml is invalid: {error}"),
            Self::EmptyCatalog => write!(f, "guards/presets.toml defines no presets"),
            Self::EmptyField { preset, field } => {
                write!(f, "preset `{preset}` has an empty `{field}` field")
            }
            Self::InvalidId(id) => write!(
                f,
                "preset id `{id}` must use lowercase ASCII letters, digits, or hyphens"
            ),
            Self::ReservedId(id) => write!(f, "preset id `{id}` is reserved"),
            Self::DuplicatePreset(id) => write!(f, "preset `{id}` is defined more than once"),
            Self::EmptyRules(preset) => write!(f, "preset `{preset}` lists no rules"),
            Self::UnknownRule { preset, rule } => {
                write!(f, "preset `{preset}` names unknown rule `{rule}`")
            }
            Self::RuleOnByDefault { preset, rule } => write!(
                f,
                "preset `{preset}` names rule `{rule}`, which is already on by default"
            ),
            Self::DuplicateRule { preset, rule } => {
                write!(f, "preset `{preset}` lists rule `{rule}` more than once")
            }
        }
    }
}

impl std::error::Error for PresetLoadError {}

const RESERVED_PRESET_IDS: &[&str] = &["strict", "reset", "preset", "default", "defaults"];

const PRESETS_TOML: &str = include_str!("../guards/presets.toml");

/// Parses and validates a `presets.toml` document against the shipped rule IDs
/// and their default states. Rejects unknown rules, rules already on by
/// default, duplicates, reserved IDs, and empty required fields.
pub(crate) fn parse_guard_presets(
    toml_text: &str,
    valid_rules: &[&str],
    on_by_default: impl Fn(&str) -> bool,
) -> Result<Vec<GuardPreset>, PresetLoadError> {
    let document: PresetsDocument = toml::from_str(toml_text)
        .map_err(|error| PresetLoadError::InvalidToml(error.to_string()))?;
    if document.preset.is_empty() {
        return Err(PresetLoadError::EmptyCatalog);
    }

    let valid: BTreeSet<&str> = valid_rules.iter().copied().collect();
    let mut seen_presets = BTreeSet::new();

    for preset in &document.preset {
        if preset.id.trim().is_empty() {
            return Err(PresetLoadError::EmptyField {
                preset: "<unnamed>".to_owned(),
                field: "id",
            });
        }
        if !is_valid_preset_id(&preset.id) {
            return Err(PresetLoadError::InvalidId(preset.id.clone()));
        }
        if RESERVED_PRESET_IDS.contains(&preset.id.as_str()) {
            return Err(PresetLoadError::ReservedId(preset.id.clone()));
        }
        if !seen_presets.insert(preset.id.as_str()) {
            return Err(PresetLoadError::DuplicatePreset(preset.id.clone()));
        }
        if preset.title.trim().is_empty() {
            return Err(PresetLoadError::EmptyField {
                preset: preset.id.clone(),
                field: "title",
            });
        }
        if preset.summary.trim().is_empty() {
            return Err(PresetLoadError::EmptyField {
                preset: preset.id.clone(),
                field: "summary",
            });
        }
        if preset.rules.is_empty() {
            return Err(PresetLoadError::EmptyRules(preset.id.clone()));
        }
        let mut seen_rules = BTreeSet::new();
        for member in &preset.rules {
            if !valid.contains(member.rule.as_str()) {
                return Err(PresetLoadError::UnknownRule {
                    preset: preset.id.clone(),
                    rule: member.rule.clone(),
                });
            }
            if on_by_default(&member.rule) {
                return Err(PresetLoadError::RuleOnByDefault {
                    preset: preset.id.clone(),
                    rule: member.rule.clone(),
                });
            }
            if !seen_rules.insert(member.rule.as_str()) {
                return Err(PresetLoadError::DuplicateRule {
                    preset: preset.id.clone(),
                    rule: member.rule.clone(),
                });
            }
            if member.reason.trim().is_empty() {
                return Err(PresetLoadError::EmptyField {
                    preset: preset.id.clone(),
                    field: "reason",
                });
            }
        }
    }

    Ok(document.preset)
}

fn is_valid_preset_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_lowercase()
        && bytes[bytes.len() - 1] != b'-'
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

/// Every shipped intent preset, in definition order from `guards/presets.toml`.
pub fn guard_presets() -> &'static [GuardPreset] {
    static PRESETS: OnceLock<Vec<GuardPreset>> = OnceLock::new();
    PRESETS.get_or_init(|| {
        parse_guard_presets(
            PRESETS_TOML,
            crate::catalog::rule_ids(),
            crate::catalog::on_by_default,
        )
        .unwrap_or_else(|error| panic!("{error}"))
    })
}

/// Looks up one shipped intent preset by CLI id.
pub(crate) fn find_guard_preset(id: &str) -> Result<&'static GuardPreset, String> {
    guard_presets()
        .iter()
        .find(|preset| preset.id == id)
        .ok_or_else(|| {
            let names = guard_presets()
                .iter()
                .map(|preset| preset.id.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "preset `{id}` was not found; available presets: {names}; run `nah guards preset` to inspect them"
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_intent_presets_have_exact_order_and_members() {
        let expected: &[(&str, &[&str])] = &[
            (
                "local-git",
                &[
                    "work/branch-delete",
                    "work/history-rewrite",
                    "work/stash-drop",
                    "work/uncommitted-edits-overwrite",
                    "work/untracked-paths-clean",
                    "work/worktree-remove",
                ],
            ),
            (
                "shared-git",
                &[
                    "remote-code/protected-branch-push",
                    "remote-code/force-push-leased",
                    "remote-code/remote-ref-delete",
                    "remote-code/hosted-resource-delete",
                ],
            ),
            (
                "infra",
                &[
                    "infrastructure/cloud-storage-bulk-delete",
                    "infrastructure/cluster-delete",
                    "infrastructure/container-volume-prune",
                    "infrastructure/database-drop",
                    "infrastructure/snapshot-delete",
                    "infrastructure/vault-secret-delete-recoverable",
                    "machine/system-services-stop",
                ],
            ),
            (
                "untrusted-code",
                &[
                    "untrusted-code/remote-script-run-fetched-earlier",
                    "untrusted-code/lookalike-package-any-version",
                    "persistence/shell-profile-write",
                    "persistence/startup-service-change",
                    "exfiltration/linked-tree-export",
                ],
            ),
        ];
        let presets = guard_presets();
        assert_eq!(presets.len(), expected.len());
        for (preset, &(id, rules)) in presets.iter().zip(expected) {
            assert_eq!(preset.id, id);
            let members = preset
                .rules
                .iter()
                .map(|member| member.rule.as_str())
                .collect::<Vec<_>>();
            assert_eq!(members, rules, "{id}");
        }
    }

    #[test]
    fn loader_rejects_unknown_rule() {
        let toml = r#"
[[preset]]
id = "custom"
title = "Custom"
summary = "Test preset."

[[preset.rules]]
rule = "work/nonexistent-rule"
reason = "Should be rejected."
"#;
        let error = parse_guard_presets(
            toml,
            crate::catalog::rule_ids(),
            crate::catalog::on_by_default,
        )
        .unwrap_err();
        assert_eq!(
            error,
            PresetLoadError::UnknownRule {
                preset: "custom".to_owned(),
                rule: "work/nonexistent-rule".to_owned(),
            }
        );
    }

    #[test]
    fn loader_rejects_default_on_rule_duplicate_rule_and_reserved_id() {
        let on_by_default_toml = r#"
[[preset]]
id = "custom"
title = "Custom"
summary = "Test preset."

[[preset.rules]]
rule = "work/changes-discard"
reason = "Already on by default."
"#;
        assert_eq!(
            parse_guard_presets(
                on_by_default_toml,
                crate::catalog::rule_ids(),
                crate::catalog::on_by_default,
            ),
            Err(PresetLoadError::RuleOnByDefault {
                preset: "custom".to_owned(),
                rule: "work/changes-discard".to_owned(),
            })
        );

        let duplicate_rule_toml = r#"
[[preset]]
id = "custom"
title = "Custom"
summary = "Test preset."

[[preset.rules]]
rule = "work/branch-delete"
reason = "First."

[[preset.rules]]
rule = "work/branch-delete"
reason = "Second."
"#;
        assert_eq!(
            parse_guard_presets(
                duplicate_rule_toml,
                crate::catalog::rule_ids(),
                crate::catalog::on_by_default,
            ),
            Err(PresetLoadError::DuplicateRule {
                preset: "custom".to_owned(),
                rule: "work/branch-delete".to_owned(),
            })
        );

        let reserved_id_toml = r#"
[[preset]]
id = "strict"
title = "Strict"
summary = "Reserved."

[[preset.rules]]
rule = "work/branch-delete"
reason = "Reserved id."
"#;
        assert_eq!(
            parse_guard_presets(
                reserved_id_toml,
                crate::catalog::rule_ids(),
                crate::catalog::on_by_default,
            ),
            Err(PresetLoadError::ReservedId("strict".to_owned()))
        );
    }
}
