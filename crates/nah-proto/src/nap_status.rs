//! The running nap as nah's machine contracts state it (`nah status --json`,
//! `nah decide`). The nap file's own format is private to `nah-cli`'s `nap`
//! module and may change without a schema version.

use serde::Serialize;

/// A running nap: what it pauses and when it ends.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NapStatus {
    #[serde(flatten)]
    pub scope: NapScope,
    /// When the nap ends on its own, in Unix seconds. `nah wake` can end it
    /// sooner.
    pub expires_at: u64,
}

/// What a nap pauses. Protection of the nap itself never pauses.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "scope", rename_all = "kebab-case")]
pub enum NapScope {
    /// Every rule, and self-protection.
    All,
    /// Self-protection alone; every other rule keeps running.
    SelfProtection,
    /// These rules alone, by rule ID in catalog order: a nap of a whole guard
    /// lists each of its rules.
    Rules { rules: Vec<String> },
}
