//! Custom rule advice: the operator's own text for the advice line a block
//! message gives the agent, per rule, in place of the `next_step` of the
//! rule's record (`guard_knowledge`).
//!
//! It is text only. A problem with it is a warning the decision log keeps,
//! never an evaluation failure, which `--fail-closed` would turn into a block.
//! It has a file of its own, beside the rule switches and protected as they
//! are, so that a damaged one cannot cost the operator their switches.
//! `commands/rule_advice_setting.rs` writes it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nah_proto::ctx::{AbsolutePath, Guard, Platform};
use serde::{Deserialize, Serialize};

#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::managed_mode::ManagedInstall;
use crate::managed_mode::{MachineMode, machine_mode};
use crate::state_protection::nah_state_file_path;

/// The file's name: in `~/.nah/` on a user install, in the managed directory
/// on a managed one.
pub(crate) const RULE_ADVICE_FILE: &str = "rule-advice.json";

/// The longest custom advice, in characters.
pub(crate) const MAX_RULE_ADVICE_CHARS: usize = 500;

/// The largest file Nah reads, which holds the longest advice for every rule.
const MAX_RULE_ADVICE_FILE_BYTES: u64 = 256 * 1024;

/// How long a hook waits for the advice file before its block gives the
/// shipped advice. A file system that does not answer would otherwise hold
/// every hook, so this takes only a part of the hook's decision time.
const RULE_ADVICE_READ_WAIT: Duration = Duration::from_millis(500);

const VERSION: u32 = 1;

/// The valid custom advice of the rules that have it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct CustomRuleAdvice {
    /// By advice name: a shipped rule ID, or `self`.
    by_name: BTreeMap<String, String>,
}

impl CustomRuleAdvice {
    /// The operator's advice for `rule`, a shipped or `self` rule ID. The
    /// `self` rules share one, as they share the step of their guard's record.
    pub(crate) fn for_rule(&self, rule: &str) -> Option<&str> {
        let name = if Guard::of_rule(rule) == Some(Guard::SelfProtection) {
            Guard::SelfProtection.name()
        } else {
            rule
        };
        self.by_name.get(name).map(String::as_str)
    }

    /// Each advice name with its text, sorted by name.
    pub(crate) fn entries(&self) -> impl Iterator<Item = (&str, &str)> {
        self.by_name
            .iter()
            .map(|(name, text)| (name.as_str(), text.as_str()))
    }

    #[cfg(test)]
    pub(crate) fn of(entries: &[(&str, &str)]) -> Self {
        Self {
            by_name: entries
                .iter()
                .map(|(name, text)| ((*name).to_owned(), (*text).to_owned()))
                .collect(),
        }
    }
}

/// `rule-advice.json`. Entries stay raw, so that one this build cannot use
/// costs no other entry, and a change to another rule keeps it.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoredRuleAdvice {
    v: u32,
    pub(crate) rules: BTreeMap<String, serde_json::Value>,
}

impl StoredRuleAdvice {
    /// Reads the file at `path`; an absent one holds no advice. Err ends with
    /// its stable code.
    pub(crate) fn read(path: &Path) -> Result<Self, String> {
        let bytes = match nah_observe::read_regular_file(path, MAX_RULE_ADVICE_FILE_BYTES) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self {
                    v: VERSION,
                    rules: BTreeMap::new(),
                });
            }
            Err(error) => {
                return Err(format!(
                    "{} cannot be read ({error}): rule-advice-unreadable",
                    path.display()
                ));
            }
        };
        match serde_json::from_slice::<Self>(&bytes) {
            Ok(stored) if stored.v == VERSION => Ok(stored),
            _ => Err(format!(
                "{} is not a rule advice file this nah reads: invalid-rule-advice",
                path.display()
            )),
        }
    }

    /// The file's bytes, which [`Self::read`] reads back. Err when they would
    /// pass the size it reads, which only entries the hooks ignore can cause.
    /// Compact, so that clearing an entry never makes the file larger.
    pub(crate) fn to_file_bytes(&self) -> Result<Vec<u8>, String> {
        let mut bytes = serde_json::to_vec(self).expect("rule advice serializes");
        bytes.push(b'\n');
        if bytes.len() as u64 > MAX_RULE_ADVICE_FILE_BYTES {
            return Err(format!(
                "the file would be larger than {MAX_RULE_ADVICE_FILE_BYTES} bytes; clear the entries `nah rule advice list` warns about first: rule-advice-too-large"
            ));
        }
        Ok(bytes)
    }
}

/// `text` as advice a block message can hold: trimmed, one line of at most
/// [`MAX_RULE_ADVICE_CHARS`] characters without control characters.
pub(crate) fn validate_rule_advice_text(text: &str) -> Result<&str, String> {
    let text = text.trim();
    let problem = if text.is_empty() {
        "is empty".to_owned()
    } else if text
        .chars()
        .any(|character| character.is_control() || matches!(character, '\u{2028}' | '\u{2029}'))
    {
        "must be one line without control characters".to_owned()
    } else if text.chars().count() > MAX_RULE_ADVICE_CHARS {
        format!("is longer than {MAX_RULE_ADVICE_CHARS} characters")
    } else {
        return Ok(text);
    };
    Err(format!("the advice {problem}: invalid-rule-advice-text"))
}

/// The custom advice in the file at `path`, and a warning for everything in it
/// that does not apply: the shipped advice stands in for it, as it does for a
/// file that does not answer within [`RULE_ADVICE_READ_WAIT`].
pub(crate) fn load_rule_advice(path: &Path) -> (CustomRuleAdvice, Vec<String>) {
    let read_path = path.to_owned();
    load_within_wait(path, move || read_rule_advice(&read_path))
}

/// What `load` reads from `path`, or the shipped advice where it does not
/// answer in time.
fn load_within_wait(
    path: &Path,
    load: impl FnOnce() -> (CustomRuleAdvice, Vec<String>) + Send + 'static,
) -> (CustomRuleAdvice, Vec<String>) {
    nah_observe::observe_within_deadline(Instant::now() + RULE_ADVICE_READ_WAIT, load)
        .unwrap_or_else(|| {
            shipped_advice_applies(&format!(
                "{} did not answer in time: rule-advice-unreadable",
                path.display()
            ))
        })
}

fn read_rule_advice(path: &Path) -> (CustomRuleAdvice, Vec<String>) {
    let stored = match StoredRuleAdvice::read(path) {
        Ok(stored) => stored,
        Err(error) => return shipped_advice_applies(&error),
    };
    let mut advice = CustomRuleAdvice::default();
    let mut warnings = Vec::new();
    for (name, value) in stored.rules {
        let known = name == Guard::SelfProtection.name()
            || crate::catalog::rule_ids().contains(&name.as_str());
        let text = value
            .as_str()
            .ok_or_else(|| "the advice is not text: invalid-rule-advice-text".to_owned())
            .and_then(validate_rule_advice_text);
        match text {
            Ok(text) if known => {
                advice.by_name.insert(name, text.to_owned());
            }
            Ok(_) => warnings.push(format!(
                "{}: advice for the unknown rule `{}` was ignored",
                path.display(),
                name.escape_debug()
            )),
            Err(error) => warnings.push(format!(
                "{}: the shipped advice applies to `{}`: {error}",
                path.display(),
                name.escape_debug()
            )),
        }
    }
    (advice, warnings)
}

fn shipped_advice_applies(error: &str) -> (CustomRuleAdvice, Vec<String>) {
    (
        CustomRuleAdvice::default(),
        vec![format!(
            "custom rule advice: {error}; the shipped advice applies"
        )],
    )
}

/// A user install's file.
pub(crate) fn user_rule_advice_path(home: &AbsolutePath, platform: Platform) -> PathBuf {
    nah_state_file_path(home, platform, RULE_ADVICE_FILE)
}

/// A managed install's custom advice, read from the managed directory alone.
/// A file an account other than root could have written is not read.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn load_managed_rule_advice(
    install: &ManagedInstall,
) -> (CustomRuleAdvice, Vec<String>) {
    let path = install.directory().join(RULE_ADVICE_FILE);
    let install = install.clone();
    load_within_wait(&path, move || match install.rule_advice_path() {
        Ok(path) => read_rule_advice(&path),
        Err(error) => shipped_advice_applies(&format!("{error}: unsafe-rule-advice-ownership")),
    })
}

/// The custom advice the hooks of the account at `home` use on this machine.
/// None on a broken machine, where every call blocks under no rule.
pub(crate) fn enforced_rule_advice(
    home: &AbsolutePath,
    platform: Platform,
) -> (CustomRuleAdvice, Vec<String>) {
    match machine_mode().as_ref() {
        MachineMode::User => load_rule_advice(&user_rule_advice_path(home, platform)),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        MachineMode::Managed(install) => load_managed_rule_advice(install),
        MachineMode::Broken(_) => Default::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The text goes into every agent's context, so a file someone edited by
    /// hand must not break the block message's one line or grow without
    /// bound, and an entry that would costs no other entry.
    #[test]
    fn rule_advice_that_does_not_fit_a_block_message_is_ignored_alone() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(RULE_ADVICE_FILE);
        let longest = "é".repeat(MAX_RULE_ADVICE_CHARS);
        for invalid in [
            serde_json::json!("two\nlines"),
            serde_json::json!("two\u{2028}lines"),
            serde_json::json!("escape \u{1b}[31m"),
            serde_json::json!("  "),
            serde_json::json!(format!("{longest}é")),
            serde_json::json!(7),
        ] {
            std::fs::write(
                &path,
                serde_json::json!({"v": 1, "rules": {
                    "work/stash-clear": invalid,
                    "work/stash-drop": longest,
                    "retired/rule": "Old text.",
                }})
                .to_string(),
            )
            .unwrap();
            let (advice, warnings) = load_rule_advice(&path);
            assert_eq!(
                advice,
                CustomRuleAdvice::of(&[("work/stash-drop", &longest)]),
                "{invalid}"
            );
            assert_eq!(warnings.len(), 2, "{warnings:?}");
            assert!(warnings[1].contains("work/stash-clear"), "{warnings:?}");
        }
    }
}
