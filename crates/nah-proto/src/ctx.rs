//! Slow-changing context and guard settings contracts.

use serde::Deserialize;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct SchemaVersion(u32);

impl SchemaVersion {
    pub const V1: Self = Self(1);

    pub fn new(value: u32) -> Result<Self, CtxError> {
        nonzero_version(value).map(Self)
    }

    pub const fn value(self) -> u32 {
        self.0
    }
}

impl<'de> Deserialize<'de> for SchemaVersion {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Self::new(u32::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Platform {
    Linux,
    Macos,
    Windows,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct AbsolutePath(String);

impl AbsolutePath {
    pub fn new(platform: Platform, value: impl Into<String>) -> Result<Self, CtxError> {
        let value = value.into();
        if is_absolute(platform, &value) {
            Ok(Self(value))
        } else {
            Err(CtxError::InvalidPath)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn is_absolute_on_any_platform(value: &str) -> bool {
        is_absolute(Platform::Linux, value) || is_absolute(Platform::Windows, value)
    }
}

impl<'de> Deserialize<'de> for AbsolutePath {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        if Self::is_absolute_on_any_platform(&value) {
            Ok(Self(value))
        } else {
            Err(serde::de::Error::custom("invalid-path"))
        }
    }
}

fn is_absolute(platform: Platform, value: &str) -> bool {
    match platform {
        Platform::Linux | Platform::Macos => value.starts_with('/'),
        Platform::Windows => {
            if windows_device_namespace(value) {
                return false;
            }
            let bytes = value.as_bytes();
            value.strip_prefix("\\\\").is_some_and(|remainder| {
                let mut components = remainder.split(['\\', '/']);
                components.next().is_some_and(|part| !part.is_empty())
                    && components.next().is_some_and(|part| !part.is_empty())
            }) || (bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && matches!(bytes[2], b'\\' | b'/'))
        }
    }
}

fn windows_device_namespace(value: &str) -> bool {
    value.starts_with(r"\\?\")
        || value.starts_with(r"\\.\")
        || value.starts_with("//?/")
        || value.starts_with("//./")
}

/// One of the nine guards of the taxonomy, named for what it protects: a
/// group of shipped rules, with no setting of its own. `self` is Nah's own
/// self-protection, which has no rule switches and cannot be turned off.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Guard {
    Work,
    Machine,
    RemoteCode,
    Infrastructure,
    Secrets,
    Exfiltration,
    UntrustedCode,
    Persistence,
    #[serde(rename = "self")]
    SelfProtection,
}

impl Guard {
    /// Every guard, in catalog order.
    pub const ALL: [Self; 9] = [
        Self::Work,
        Self::Machine,
        Self::RemoteCode,
        Self::Infrastructure,
        Self::Secrets,
        Self::Exfiltration,
        Self::UntrustedCode,
        Self::Persistence,
        Self::SelfProtection,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Work => "work",
            Self::Machine => "machine",
            Self::RemoteCode => "remote-code",
            Self::Infrastructure => "infrastructure",
            Self::Secrets => "secrets",
            Self::Exfiltration => "exfiltration",
            Self::UntrustedCode => "untrusted-code",
            Self::Persistence => "persistence",
            Self::SelfProtection => "self",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|guard| guard.name() == name)
    }

    /// The guard a `guard/rule` ID names.
    pub fn of_rule(rule: &str) -> Option<Self> {
        Self::from_name(rule.split_once('/')?.0)
    }

    /// Whether the guard holds rules the operator can switch.
    pub const fn configurable(self) -> bool {
        !matches!(self, Self::SelfProtection)
    }
}

/// The operator's switch of one rule: on or off, whatever the rule's
/// factory default.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleSwitch {
    On,
    Off,
}

impl RuleSwitch {
    pub const fn name(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }

    pub const fn of(on: bool) -> Self {
        if on { Self::On } else { Self::Off }
    }
}

/// The operator's guard settings: the switch of each rule the operator set.
/// A rule without one runs at its factory default, which the shipped rule
/// catalog owns; rule IDs are not checked against the shipped rules here,
/// the caller that knows them does.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct GuardSettings {
    rules: BTreeMap<String, RuleSwitch>,
    /// Rules an active nap pauses; never stored.
    #[serde(skip)]
    paused: BTreeSet<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGuardSettings {
    rules: BTreeMap<String, RuleSwitch>,
}

impl<'de> Deserialize<'de> for GuardSettings {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = RawGuardSettings::deserialize(deserializer)?;
        Self::new(raw.rules).map_err(serde::de::Error::custom)
    }
}

impl GuardSettings {
    /// Rejects an empty rule ID.
    pub fn new(rules: BTreeMap<String, RuleSwitch>) -> Result<Self, CtxError> {
        if rules.keys().any(String::is_empty) {
            return Err(CtxError::EmptyIdentifier);
        }
        Ok(Self {
            rules,
            paused: BTreeSet::new(),
        })
    }

    pub fn rules(&self) -> &BTreeMap<String, RuleSwitch> {
        &self.rules
    }

    pub fn switch(&self, rule: &str) -> Option<RuleSwitch> {
        self.rules.get(rule).copied()
    }

    /// Sets or, with `None`, removes the switch of `rule`.
    pub fn set_rule(&mut self, rule: &str, value: Option<RuleSwitch>) {
        match value {
            Some(value) => {
                self.rules.insert(rule.to_owned(), value);
            }
            None => {
                self.rules.remove(rule);
            }
        }
    }

    /// Pauses `rule` for an active nap: it is off, whatever its switch says.
    pub fn pause(&mut self, rule: &str) {
        self.paused.insert(rule.to_owned());
    }

    /// Whether `rule` runs, given whether it is on by default: this is the
    /// one place it is computed. A nap pauses it outright, and an ID that
    /// names no guard never runs. Otherwise the operator's switch decides,
    /// and without one the default does.
    pub fn rule_on(&self, rule: &str, on_by_default: bool) -> bool {
        if self.paused.contains(rule) || Guard::of_rule(rule).is_none() {
            return false;
        }
        self.switch(rule)
            .map_or(on_by_default, |switch| switch == RuleSwitch::On)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ctx {
    platform: Platform,
    home: AbsolutePath,
    account_home: AbsolutePath,
    guard_settings: GuardSettings,
}

impl Ctx {
    /// A context whose account home is its session home, as in a user
    /// install.
    pub fn new(
        platform: Platform,
        home: AbsolutePath,
        guard_settings: GuardSettings,
    ) -> Result<Self, CtxError> {
        if !is_absolute(platform, home.as_str()) {
            return Err(CtxError::InvalidPath);
        }
        Ok(Self {
            platform,
            account_home: home.clone(),
            home,
            guard_settings,
        })
    }

    /// Sets the account home, which a managed install takes from the account
    /// database rather than from `HOME`.
    pub fn with_account_home(self, account_home: AbsolutePath) -> Result<Self, CtxError> {
        if !is_absolute(self.platform, account_home.as_str()) {
            return Err(CtxError::InvalidPath);
        }
        Ok(Self {
            account_home,
            ..self
        })
    }

    pub const fn platform(&self) -> Platform {
        self.platform
    }

    /// The session home: what `~` means in the command being judged, which
    /// is the calling process's `HOME`.
    pub fn home(&self) -> &AbsolutePath {
        &self.home
    }

    /// The account home: where Nah keeps the calling account's records
    /// (`<account home>/.nah/`). It is the session home except in a managed
    /// install, which reads it from the account database so that `HOME`
    /// cannot move it.
    pub fn account_home(&self) -> &AbsolutePath {
        &self.account_home
    }

    pub fn guard_settings(&self) -> &GuardSettings {
        &self.guard_settings
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CtxError {
    EmptyIdentifier,
    InvalidPath,
    ZeroVersion,
}

impl CtxError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::EmptyIdentifier => "empty-identifier",
            Self::InvalidPath => "invalid-path",
            Self::ZeroVersion => "zero-version",
        }
    }
}

impl std::fmt::Display for CtxError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

fn nonzero_version(value: u32) -> Result<u32, CtxError> {
    if value == 0 {
        Err(CtxError::ZeroVersion)
    } else {
        Ok(value)
    }
}
