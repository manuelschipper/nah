use std::collections::BTreeSet;

use nah_proto::ctx::{AbsolutePath, Ctx, GuardSettings, Platform, RuleSwitch};
use nah_proto::runtime_protection::SelfProtectionProjection;
use serde::Deserialize;

/// A frozen decision context: platform, home, guard settings and enforcement
/// posture.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextFixture {
    platform: Platform,
    home: String,
    guard_settings: GuardPosture,
    /// The enforcement an operator's `nah nap` leaves in force. Replay takes it
    /// from the fixture, so a paused posture never reads or writes nap state.
    #[serde(default)]
    enforcement: EnforcementPosture,
    /// Hook files this fixture treats as installed. Absent means none: a write
    /// to another runtime's hook file then stays an ordinary path.
    #[serde(default)]
    protected_paths: Vec<String>,
    /// Identity supplied for the Nah executable that decides the call.
    #[serde(default)]
    installed_executables: Vec<String>,
    /// The runtimes (`claude`, `codex`) a managed install on this machine
    /// runs Nah for. Absent means a machine with no managed install.
    #[serde(default)]
    managed_runtimes: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum EnforcementPosture {
    #[default]
    Normal,
    SelfProtectionPaused,
    AllPaused,
}

/// The guard settings a fixture runs under: a fresh install (every rule at
/// its default), every rule on, every rule off, only the rules `only` names
/// on, or explicit switches over the defaults.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "kebab-case", untagged)]
enum GuardPosture {
    Named(NamedPosture),
    Only { only: Vec<String> },
    Settings(GuardSettings),
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum NamedPosture {
    FactoryDefaults,
    AllEnabled,
    AllDisabled,
}

impl ContextFixture {
    /// A stand-in host with factory guard defaults and no installed integrations.
    pub(crate) fn factory(platform: Platform) -> Self {
        Self {
            platform,
            home: match platform {
                Platform::Macos => "/Users/me",
                Platform::Linux => "/home/me",
                Platform::Windows => r"C:\Users\me",
            }
            .into(),
            guard_settings: GuardPosture::Named(NamedPosture::FactoryDefaults),
            enforcement: EnforcementPosture::Normal,
            protected_paths: vec![],
            installed_executables: vec![],
            managed_runtimes: vec![],
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if let Some(unknown) = self.managed_runtimes.iter().find(|name| {
            !crate::managed_mode::MANAGED_RUNTIMES
                .iter()
                .any(|runtime| runtime.cli_name() == name.as_str())
        }) {
            return Err(format!(
                "managed_runtimes names no managed runtime: {unknown}"
            ));
        }
        AbsolutePath::new(self.platform, &self.home)
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    /// Builds the decision context from the fixture's guard posture.
    pub fn context(&self) -> Result<Ctx, String> {
        Ctx::new(
            self.platform,
            AbsolutePath::new(self.platform, &self.home).map_err(|error| error.to_string())?,
            match &self.guard_settings {
                GuardPosture::Named(NamedPosture::FactoryDefaults) => GuardSettings::default(),
                GuardPosture::Named(NamedPosture::AllEnabled) => crate::all_rules_enabled(),
                GuardPosture::Named(NamedPosture::AllDisabled) => crate::all_rules_disabled(),
                GuardPosture::Only { only } => {
                    let mut settings = crate::all_rules_disabled();
                    for rule in only {
                        settings.set_rule(rule, Some(RuleSwitch::On));
                    }
                    settings
                }
                GuardPosture::Settings(settings) => settings.clone(),
            },
        )
        .map_err(|error| error.to_string())
    }

    /// The shipped rules a replay under this fixture runs, or none when an
    /// all-enforcement nap is in force.
    pub fn enabled_rules(&self) -> Result<BTreeSet<String>, String> {
        if matches!(self.enforcement, EnforcementPosture::AllPaused) {
            return Ok(BTreeSet::new());
        }
        let ctx = self.context()?;
        let shipped = nah_policy::ShippedGuards::new();
        Ok(shipped
            .rule_ids()
            .iter()
            .filter(|rule| shipped.is_on(ctx.guard_settings(), rule))
            .map(|rule| (*rule).to_owned())
            .collect())
    }

    pub const fn platform(&self) -> Platform {
        self.platform
    }

    pub fn self_protection(&self) -> Result<SelfProtectionProjection, String> {
        let paths = self
            .protected_paths
            .iter()
            .map(|path| AbsolutePath::new(self.platform, path).map_err(|error| error.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        let installed = self
            .installed_executables
            .iter()
            .map(|path| AbsolutePath::new(self.platform, path).map_err(|error| error.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(SelfProtectionProjection::new(paths)
            .with_installed_executables(installed)
            .with_managed_runtimes(self.managed_runtimes.clone()))
    }

    pub const fn enforcement(&self) -> nah_policy::EnforcementMode {
        match self.enforcement {
            EnforcementPosture::Normal => nah_policy::EnforcementMode::Normal,
            EnforcementPosture::SelfProtectionPaused => {
                nah_policy::EnforcementMode::SelfProtectionPaused
            }
            EnforcementPosture::AllPaused => nah_policy::EnforcementMode::AllPaused,
        }
    }
}
