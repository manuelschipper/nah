use std::collections::{BTreeMap, BTreeSet};

use nah_proto::observation::{EnvObservation, ObservationFailure, Observed};

use nah_proto::ctx::Platform;

use super::ObservationFixture;

impl ObservationFixture {
    /// The variable `name`: `Some(None)` when declared unset, `None` when
    /// not declared. A Windows host's environment names match without regard
    /// to case, as `GetEnvironmentVariable` reads them for a live observation,
    /// so there `userprofile` finds a declared `USERPROFILE`.
    pub fn declared_env(&self, name: &str) -> Option<Option<&str>> {
        self.declared_env_entry(name).map(Option::as_deref)
    }

    fn declared_env_entry(&self, name: &str) -> Option<&Option<String>> {
        self.env.get(name).or_else(|| {
            (self.platform == Platform::Windows)
                .then(|| {
                    self.env
                        .iter()
                        .find(|(declared, _)| declared.eq_ignore_ascii_case(name))
                        .map(|(_, value)| value)
                })
                .flatten()
        })
    }

    /// An omitted PATH or locale variable is unavailable; other omitted variables are unset.
    pub(super) fn observe_fixture_env(&self, name: &str) -> Observed<EnvObservation> {
        let declared = self.declared_env_entry(name);
        if matches!(name, "PATH" | "LC_ALL" | "LC_CTYPE" | "LC_COLLATE" | "LANG")
            && declared.is_none()
        {
            return Observed::Error {
                error: ObservationFailure::Unavailable,
            };
        }
        Observed::Ok {
            value: match declared.and_then(Option::as_ref) {
                Some(text) => EnvObservation::Value { text: text.clone() },
                None => EnvObservation::Unset,
            },
        }
    }

    /// Only credential-shaped variables with a declared value contribute.
    pub(super) fn fixture_credential_environment(&self) -> BTreeMap<String, String> {
        self.env
            .iter()
            .filter(|(name, _)| nah_proto::labels::credential_name::is_credential_shaped_name(name))
            .filter_map(|(name, value)| Some((name.clone(), value.clone()?)))
            .collect()
    }

    /// A declared nonempty auth override suppresses the configured GitHub CLI hosts.
    pub(super) fn fixture_github_cli_hosts(&self) -> BTreeSet<String> {
        if nah_proto::observation::GITHUB_CLI_AUTH_OVERRIDES
            .iter()
            .any(|name| {
                self.env
                    .get(*name)
                    .and_then(Option::as_ref)
                    .is_some_and(|value| !value.is_empty())
            })
        {
            BTreeSet::new()
        } else {
            self.github_cli_hosts.clone()
        }
    }
}
