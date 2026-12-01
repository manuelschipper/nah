use std::collections::{BTreeMap, BTreeSet};

use nah_proto::observation::{EnvObservation, ObservationFailure, Observed};

use super::ObservationFixture;

impl ObservationFixture {
    /// The variable `name`: `Some(None)` when declared unset, `None` when
    /// not declared.
    pub fn declared_env(&self, name: &str) -> Option<Option<&str>> {
        self.env.get(name).map(Option::as_deref)
    }

    /// An omitted PATH or locale variable is unavailable; other omitted variables are unset.
    pub(super) fn observe_fixture_env(&self, name: &str) -> Observed<EnvObservation> {
        if matches!(name, "PATH" | "LC_ALL" | "LC_CTYPE" | "LC_COLLATE" | "LANG")
            && !self.env.contains_key(name)
        {
            return Observed::Error {
                error: ObservationFailure::Unavailable,
            };
        }
        Observed::Ok {
            value: match self.env.get(name).and_then(Option::as_ref) {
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
