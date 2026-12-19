use super::git_state::{GitCleanIgnored, GitRestoreSource, GitStateObservation};
use super::ignored_entries::IgnoredEntriesObservation;
use super::observation_query::ObservationQuery;
use super::path_observation::PathObservation;
use super::{BindingError, reject_duplicates};
use crate::ctx::AbsolutePath;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// An observation value must match its query kind and the detail that query requests.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ObservationValue {
    Cwd {
        #[serde(flatten)]
        observed: Observed<AbsolutePath>,
    },
    Roots {
        #[serde(flatten)]
        observed: Observed<Vec<Root>>,
    },
    Env {
        #[serde(flatten)]
        observed: Observed<EnvObservation>,
    },
    UserHome {
        #[serde(flatten)]
        observed: Observed<UserHomeObservation>,
    },
    ProcessIdentity {
        #[serde(flatten)]
        observed: Observed<crate::effinterp_proto::ProcessIdentity>,
    },
    /// Credential-shaped variables by name; a value that is not Unicode is
    /// left out.
    CredentialEnvironment {
        variables: std::collections::BTreeMap<String, String>,
    },
    /// Host names only. The configuration's credential bytes stay with the
    /// observer.
    GitHubCliHosts { hosts: BTreeSet<String> },
    Path {
        #[serde(flatten)]
        observed: Observed<PathObservation>,
    },
    GitState {
        #[serde(flatten)]
        observed: Observed<GitStateObservation>,
    },
    /// The hook directory as an absolute path through the observed working
    /// directory's real path. `NotFound` when the observed roots hold no
    /// repository for that directory, or when Git's answer exists and is no
    /// directory (`core.hooksPath = /dev/null`), so Git runs no hook.
    GitHooks {
        #[serde(flatten)]
        observed: Observed<AbsolutePath>,
    },
    GitRead {
        #[serde(flatten)]
        observed: Observed<Vec<AbsolutePath>>,
    },
    IgnoredEntries {
        #[serde(flatten)]
        observed: Observed<IgnoredEntriesObservation>,
    },
    /// A search that could not finish, for its budget, its deadline or an
    /// entry it could not read, is an error, never `Absent`.
    NestedRepository {
        #[serde(flatten)]
        observed: Observed<NestedRepositoryObservation>,
    },
    /// Only visible paths, never the credential bytes or their digest.
    GrepNonMatching { paths: Vec<AbsolutePath> },
    /// File labels only. An absent path has no content observation.
    CredentialFiles {
        labels: std::collections::BTreeMap<AbsolutePath, crate::labels::Sensitivity>,
    },
    /// Only the paths `HEAD` holds. A path left out is not known to be
    /// committed: one Git could not be asked about is left out too.
    /// `worktree_credential_free` holds those of `paths` that are environment
    /// credential files whose working copy adds no literal credential
    /// assignment to the `HEAD` blob (`EnvironmentSettings`), and
    /// `index_credential_free` those whose index entry adds none. One whose
    /// bytes were not read is left out, never assumed free.
    CommittedFiles {
        paths: BTreeSet<AbsolutePath>,
        worktree_credential_free: BTreeSet<AbsolutePath>,
        index_credential_free: BTreeSet<AbsolutePath>,
    },
    /// Each package found, by normalized name, with every version the
    /// project has of it. A project with neither an environment nor a lock
    /// file has none.
    InstalledPackages {
        #[serde(flatten)]
        observed: Observed<std::collections::BTreeMap<String, BTreeSet<String>>>,
    },
    /// Every member of the archive. An archive in another format, larger
    /// than the reader reads, or malformed is an error, never an empty list.
    ArchiveMembers {
        #[serde(flatten)]
        observed: Observed<Vec<ArchiveMember>>,
    },
}

impl ObservationValue {
    pub(super) fn matches_query(&self, query: &ObservationQuery) -> bool {
        match (query, self) {
            (ObservationQuery::Cwd { .. }, Self::Cwd { .. })
            | (ObservationQuery::Roots { .. }, Self::Roots { .. })
            | (ObservationQuery::Env { .. }, Self::Env { .. })
            | (ObservationQuery::ProcessIdentity { .. }, Self::ProcessIdentity { .. })
            | (
                ObservationQuery::CredentialEnvironment { .. },
                Self::CredentialEnvironment { .. },
            )
            | (ObservationQuery::GitHubCliHosts { .. }, Self::GitHubCliHosts { .. })
            | (ObservationQuery::UserHome { .. }, Self::UserHome { .. })
            | (ObservationQuery::GitHooks { .. }, Self::GitHooks { .. })
            | (ObservationQuery::GitRead { .. }, Self::GitRead { .. })
            | (ObservationQuery::IgnoredEntries { .. }, Self::IgnoredEntries { .. })
            | (ObservationQuery::NestedRepository { .. }, Self::NestedRepository { .. })
            | (ObservationQuery::GrepNonMatching { .. }, Self::GrepNonMatching { .. })
            | (ObservationQuery::CredentialFiles { .. }, Self::CredentialFiles { .. })
            | (ObservationQuery::CommittedFiles { .. }, Self::CommittedFiles { .. })
            | (ObservationQuery::InstalledPackages { .. }, Self::InstalledPackages { .. })
            | (ObservationQuery::ArchiveMembers { .. }, Self::ArchiveMembers { .. }) => true,
            (
                ObservationQuery::Path {
                    inspect_descendants,
                    ..
                },
                Self::Path {
                    observed: Observed::Ok { value },
                },
            ) => value.descendants().is_some() == *inspect_descendants,
            (
                ObservationQuery::Path { .. },
                Self::Path {
                    observed: Observed::Error { .. },
                },
            )
            | (
                ObservationQuery::GitState { .. },
                Self::GitState {
                    observed: Observed::Error { .. },
                },
            ) => true,
            (
                ObservationQuery::GitState {
                    restores,
                    untracked,
                    inspect_history,
                    revisions,
                    ..
                },
                Self::GitState {
                    observed: Observed::Ok { value },
                },
            ) => {
                let independent_ignore_proof = value.ignored_untracked_directory()
                    && *untracked == Some(GitCleanIgnored::Also)
                    && matches!(restores, Some(GitRestoreSource::Tree(revision)) if revision == "HEAD");
                (value.restores_nothing().is_some() == restores.is_some()
                    || independent_ignore_proof)
                    && value.untracked().is_some() == untracked.is_some()
                    && value.history().is_some() == *inspect_history
                    && value.switch_targets().is_some() != revisions.is_empty()
            }
            _ => false,
        }
    }

    pub(super) fn normalize(&mut self) -> Result<(), BindingError> {
        match self {
            Self::Roots {
                observed: Observed::Ok { value },
            } => {
                reject_duplicates(value.iter())?;
                value.sort();
            }
            Self::Path {
                observed: Observed::Ok { value },
            } => {
                value.normalize_descendants()?;
            }
            Self::IgnoredEntries {
                observed: Observed::Ok { value },
            } => {
                value.normalize_ignored_entries()?;
            }
            _ => {}
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum Observed<T> {
    Ok { value: T },
    Error { error: ObservationFailure },
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ObservationFailure {
    InvalidPath,
    NotFound,
    PermissionDenied,
    Timeout,
    Unavailable,
    NonUnicode,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RootKind {
    Project,
    WorktreeMain,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct Root {
    kind: RootKind,
    path: AbsolutePath,
}

impl Root {
    pub fn new(kind: RootKind, path: AbsolutePath) -> Self {
        Self { kind, path }
    }

    pub const fn kind(&self) -> RootKind {
        self.kind
    }

    pub fn path(&self) -> &AbsolutePath {
        &self.path
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum EnvObservation {
    Value { text: String },
    Unset,
}

/// A user the account database has no entry for is observed absent, which is
/// distinct from a lookup that failed.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum UserHomeObservation {
    Home { path: AbsolutePath },
    NoSuchUser,
}

/// One member of an archive: its path as the archive spells it, and whether
/// it is a symbolic or hard link, which an extraction may write through.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveMember {
    pub name: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub link: bool,
    /// Permission bits of a regular tar entry, when its header states them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tar_file_mode: Option<u32>,
}

/// What a [`ObservationQuery::NestedRepository`] search found below its
/// directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NestedRepositoryObservation {
    /// An entry named `.git` lies below the directory.
    Found,
    /// The search reached every entry below the directory, and none is
    /// named `.git`.
    Absent,
}
