//! Request-bound tool-world observation contracts. The bridge builds the
//! request with `plan_observation_request`. `DecisionObservation::fulfill`
//! supplies live facts, and `ObservationFixture::observation` supplies replay facts.

use crate::ctx::SchemaVersion;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeSet;

mod credential_file_candidates;
mod git_read;
mod git_state;
mod ignored_entries;
mod observation_query;
mod observation_value;
mod path_observation;

pub use credential_file_candidates::credential_file_candidates;
pub use git_read::{
    GIT_STAGING_PURPOSE, GitIntentToAdd, GitReadKind, GitReadRepository, GitReadSelection,
    StagingChange, StagingOperation,
};
pub use git_state::{
    GitCleanIgnored, GitHistoryObservation, GitRestoreSource, GitStateObservation,
    GitUnmergedSpaces, RefDeletion,
};
pub use ignored_entries::{IgnoredEntriesObservation, IgnoredEntry};
pub use observation_query::{GITHUB_CLI_AUTH_OVERRIDES, ObservationQuery};
pub use observation_value::{
    ArchiveMember, EnvObservation, NestedRepositoryObservation, ObservationFailure,
    ObservationValue, Observed, Root, RootKind, UserHomeObservation,
};
pub use path_observation::{DescendantObservation, PathKind, PathObservation, SymlinkTraversal};

use observation_query::validate_queries;

/// Most paths one descendant snapshot may carry.
pub const MAX_DESCENDANT_PATHS: usize = 10_000;
/// Most bytes of path text one descendant snapshot may carry.
pub const MAX_DESCENDANT_PATH_BYTES: usize = 1024 * 1024;
/// Most directory entries one observation request may inspect across all its
/// descendant snapshots.
pub const MAX_DESCENDANT_ENTRIES: usize = 10_000;
/// Deepest directory level below the requested path a descendant snapshot
/// descends to.
pub const MAX_DESCENDANT_DEPTH: usize = 64;

/// Maximum paths in a Git read or staging result, earlier intent-to-add
/// selections in a read, or entries in a stash reachability observation.
pub const MAX_GIT_STATE_ENTRIES: usize = 1_000;

/// Most ignored entries one observation may list.
pub const MAX_IGNORED_ENTRIES: usize = 10_000;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ObservationRequest {
    v: SchemaVersion,
    request_id: String,
    queries: Vec<ObservationQuery>,
}

impl ObservationRequest {
    /// Accepts either a nonempty environment-only preflight request or exactly one
    /// cwd/roots spine, optionally with environment, user-home, and path
    /// queries.
    /// Roots and all paths must reference that cwd. Query keys must be unique,
    /// and identifiers must be nonempty.
    /// Path symlink traversal beyond `None` requires descendant inspection.
    /// Requires schema V1 and a nonempty request ID; sorts queries by key.
    /// See `BindingError` for rejection codes, including invalid references.
    pub fn new(
        v: SchemaVersion,
        request_id: impl Into<String>,
        mut queries: Vec<ObservationQuery>,
    ) -> Result<Self, BindingError> {
        require_v1(v)?;
        let request_id = non_empty_binding_identifier(request_id)?;
        validate_queries(&queries)?;
        queries.sort_by(|left, right| left.key().cmp(right.key()));
        Ok(Self {
            v,
            request_id,
            queries,
        })
    }

    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    pub const fn version(&self) -> SchemaVersion {
        self.v
    }

    pub fn queries(&self) -> &[ObservationQuery] {
        &self.queries
    }
}

#[derive(Deserialize)]
struct RawObservationRequest {
    v: SchemaVersion,
    request_id: String,
    queries: Vec<ObservationQuery>,
}

impl<'de> Deserialize<'de> for ObservationRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        let version = decode_version::<D::Error>(&value)?;
        if version != SchemaVersion::V1 {
            return Err(serde::de::Error::custom("unsupported-version"));
        }
        let raw = serde_json::from_value::<RawObservationRequest>(value)
            .map_err(serde::de::Error::custom)?;
        Self::new(raw.v, raw.request_id, raw.queries).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ObservationFact {
    query: ObservationQuery,
    value: ObservationValue,
}

impl ObservationFact {
    pub fn new(query: ObservationQuery, value: ObservationValue) -> Result<Self, BindingError> {
        if !value.matches_query(&query) {
            return Err(BindingError::WrongValueKind);
        }
        Ok(Self { query, value })
    }

    pub fn query(&self) -> &ObservationQuery {
        &self.query
    }

    pub fn value(&self) -> &ObservationValue {
        &self.value
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Observation {
    v: SchemaVersion,
    request_id: String,
    facts: Vec<ObservationFact>,
}

impl Observation {
    pub fn new(
        v: SchemaVersion,
        request_id: impl Into<String>,
        mut facts: Vec<ObservationFact>,
    ) -> Result<Self, BindingError> {
        require_v1(v)?;
        let request_id = non_empty_binding_identifier(request_id)?;
        validate_queries(
            &facts
                .iter()
                .map(|fact| fact.query.clone())
                .collect::<Vec<_>>(),
        )?;
        reject_duplicates(facts.iter().map(|fact| fact.query.key()))?;
        for fact in &mut facts {
            fact.query.validate_scalars()?;
            if !fact.value.matches_query(&fact.query) {
                return Err(BindingError::WrongValueKind);
            }
            fact.value.normalize()?;
        }
        facts.sort_by(|left, right| left.query.key().cmp(right.query.key()));
        Ok(Self {
            v,
            request_id,
            facts,
        })
    }

    pub fn facts(&self) -> &[ObservationFact] {
        &self.facts
    }

    pub const fn version(&self) -> SchemaVersion {
        self.v
    }

    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// Observation binding requires the same request ID and a fact for every
    /// exact query, including its parameters.
    pub fn bind(&self, request: &ObservationRequest) -> Result<(), BindingError> {
        if self.request_id != request.request_id || self.facts.len() != request.queries.len() {
            return Err(BindingError::RequestMismatch);
        }
        for (fact, query) in self.facts.iter().zip(&request.queries) {
            if &fact.query != query || !fact.value.matches_query(query) {
                return Err(BindingError::RequestMismatch);
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct RawObservation {
    v: SchemaVersion,
    request_id: String,
    facts: Vec<ObservationFact>,
}

impl<'de> Deserialize<'de> for Observation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        let version = decode_version::<D::Error>(&value)?;
        if version != SchemaVersion::V1 {
            return Err(serde::de::Error::custom("unsupported-version"));
        }
        let raw =
            serde_json::from_value::<RawObservation>(value).map_err(serde::de::Error::custom)?;
        Self::new(raw.v, raw.request_id, raw.facts).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BindingError {
    Duplicate,
    EmptyIdentifier,
    ExceedsLimit,
    InvalidReference,
    RequestMismatch,
    UnsupportedVersion,
    WrongValueKind,
}

impl BindingError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Duplicate => "duplicate",
            Self::EmptyIdentifier => "empty-identifier",
            Self::ExceedsLimit => "exceeds-limit",
            Self::InvalidReference => "invalid-reference",
            Self::RequestMismatch => "request-mismatch",
            Self::UnsupportedVersion => "unsupported-version",
            Self::WrongValueKind => "wrong-value-kind",
        }
    }
}

impl std::fmt::Display for BindingError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

fn non_empty_binding_identifier(value: impl Into<String>) -> Result<String, BindingError> {
    let value = value.into();
    if value.is_empty() {
        Err(BindingError::EmptyIdentifier)
    } else {
        Ok(value)
    }
}

fn reject_duplicates<'a, T: Ord + ?Sized + 'a>(
    values: impl IntoIterator<Item = &'a T>,
) -> Result<(), BindingError> {
    let mut seen = BTreeSet::new();
    for value in values {
        if !seen.insert(value) {
            return Err(BindingError::Duplicate);
        }
    }
    Ok(())
}

fn require_v1(version: SchemaVersion) -> Result<(), BindingError> {
    if version == SchemaVersion::V1 {
        Ok(())
    } else {
        Err(BindingError::UnsupportedVersion)
    }
}

fn decode_version<E: serde::de::Error>(value: &serde_json::Value) -> Result<SchemaVersion, E> {
    value
        .get("v")
        .cloned()
        .ok_or_else(|| E::missing_field("v"))
        .and_then(|value| serde_json::from_value(value).map_err(E::custom))
}
