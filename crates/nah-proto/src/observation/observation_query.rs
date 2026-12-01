use super::git_read::{GitReadRepository, GitReadSelection};
use super::git_state::{GitCleanIgnored, GitRestoreSource, RefDeletion};
use super::path_observation::SymlinkTraversal;
use super::{BindingError, reject_duplicates};
use crate::ctx::AbsolutePath;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Inputs that can select another gh profile or supply an unbound token.
pub const GITHUB_CLI_AUTH_OVERRIDES: &[&str] = &[
    "GH_CONFIG_DIR",
    "XDG_CONFIG_HOME",
    "GH_ENTERPRISE_TOKEN",
    "GITHUB_ENTERPRISE_TOKEN",
    "GH_TOKEN",
    "GITHUB_TOKEN",
];

/// An observation query belongs to the working-directory and roots spine,
/// except for an environment-only preflight.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ObservationQuery {
    Cwd {
        key: String,
        requested: AbsolutePath,
    },
    Roots {
        key: String,
        cwd_key: String,
    },
    Env {
        key: String,
        name: String,
    },
    ProcessIdentity {
        key: String,
    },
    /// The value of every environment variable whose name says it holds a
    /// credential (`labels::credential_name::is_credential_shaped_name`), which no call names.
    CredentialEnvironment {
        key: String,
    },
    /// Host names in the user's standard gh configuration, when no
    /// environment override supersedes it.
    GitHubCliHosts {
        key: String,
        home: AbsolutePath,
    },
    /// The home directory the host account database records for user `name`.
    UserHome {
        key: String,
        name: String,
    },
    Path {
        key: String,
        requested: String,
        cwd_key: String,
        inspect_descendants: bool,
        symlink_traversal: SymlinkTraversal,
        /// The descendant walk does not enter a directory that the ignore
        /// files of a search leave out, as the `IgnoredEntries` observation
        /// of the same `requested` directory lists it, and names it in
        /// `DescendantObservation::ignored_directories` instead.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        skip_ignored: bool,
    },
    /// What the Git repository found from the directory `requested` holds
    /// that a discard would lose, as Git's plumbing answers it.
    /// `inspect_history` also reads what decides whether a rewrite of its
    /// history leaves commits out of reach, and which of `head_targets`,
    /// the revisions a reset moves `HEAD` to, already reach `HEAD`'s commit.
    /// With `pathspecs`, only what they match when Git runs in `requested`
    /// with the pathspec mode options `pathspec_options` (such as
    /// `--icase-pathspecs`): what a discard limited to them reaches, as Git
    /// itself matches it. `restores` asks whether a copy from that source
    /// would change nothing; `untracked` whether Git lists an untracked
    /// entry of that kind.
    GitState {
        key: String,
        requested: String,
        cwd_key: String,
        #[serde(default, skip_serializing_if = "GitReadRepository::is_default")]
        repository: GitReadRepository,
        /// The ordinary repository owning a filesystem delete, not a Git invocation's selected state.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        filesystem_delete: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        inspect_history: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        head_targets: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pathspecs: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pathspec_options: Vec<String>,
        /// The discard disables replacement refs. Ordinary Git state is
        /// usable only if the repository has no replacement refs.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        requires_no_replace_refs: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        restores: Option<GitRestoreSource>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        untracked: Option<GitCleanIgnored>,
        /// The ref deletes whose commits, together, the state also says
        /// another ref keeps.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        deleted_refs: Vec<RefDeletion>,
        /// Names a lone `git checkout NAME` may switch to, of which the
        /// state also says which it does switch to rather than read as a
        /// path (`GitStateObservation::switch_targets`).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        revisions: Vec<String>,
    },
    /// The directory the Git repository holding the observed working
    /// directory runs its hooks from: its `core.hooksPath`, from any
    /// configuration file Git reads, or else the Git directory's `hooks`.
    GitHooks {
        key: String,
        cwd_key: String,
    },
    /// The paths whose contents a Git search or patch can print.
    GitRead {
        key: String,
        requested: String,
        cwd_key: String,
        selection: GitReadSelection,
    },
    /// The entries below the directory `requested` that Git's ignore rules
    /// leave out of a search that honours them, as ripgrep reads those rules.
    IgnoredEntries {
        key: String,
        requested: String,
        cwd_key: String,
    },
    /// Whether an entry named `.git` in any letter case, of any kind, lies
    /// anywhere below the directory `requested`: a repository, linked
    /// worktree or submodule that a recursive delete of the directory takes
    /// with it. The search follows no link and draws on the request's
    /// descendant entry budget.
    NestedRepository {
        key: String,
        requested: String,
        cwd_key: String,
    },
    /// Non-matching credential files in the descendant snapshot at `path_key`.
    GrepNonMatching {
        key: String,
        path_key: String,
        search: crate::grep_search::GrepSearch,
    },
    /// Classify the bytes of credential-file candidates reached by these path
    /// queries and by worktree Git content selections in the same request.
    CredentialFiles {
        key: String,
        paths: BTreeSet<String>,
        files: BTreeSet<AbsolutePath>,
    },
    /// Of the files the staging Git content selections in the same request
    /// take (`git add`, a commit's `-a` or pathspecs, a stash), those the
    /// `HEAD` commit of their repository already holds: Git has their
    /// earlier content, so staging a change to one adds no new file to it.
    CommittedFiles {
        key: String,
    },
    /// The packages of `ecosystem` the project in `directory` has, among
    /// those whose normalized name is one of `names` or one edit from one
    /// (`labels::dependency::one_edit_apart`): what its environment holds
    /// (`.venv` site-packages, `node_modules`) and what its lock files pin.
    InstalledPackages {
        key: String,
        directory: AbsolutePath,
        ecosystem: crate::labels::dependency::Ecosystem,
        names: BTreeSet<String>,
    },
    /// The members of the archive file at `archive`, as an extraction names
    /// them: a tar archive, plain or gzip-compressed, or a ZIP file. With
    /// `zip_only`, only a ZIP file's, for an extractor that reads other
    /// formats differently.
    ArchiveMembers {
        key: String,
        archive: AbsolutePath,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        zip_only: bool,
    },
}

impl ObservationQuery {
    pub fn key(&self) -> &str {
        match self {
            Self::Cwd { key, .. }
            | Self::Roots { key, .. }
            | Self::Env { key, .. }
            | Self::ProcessIdentity { key }
            | Self::CredentialEnvironment { key }
            | Self::GitHubCliHosts { key, .. }
            | Self::UserHome { key, .. }
            | Self::Path { key, .. }
            | Self::GitState { key, .. }
            | Self::GitHooks { key, .. }
            | Self::GitRead { key, .. }
            | Self::IgnoredEntries { key, .. }
            | Self::NestedRepository { key, .. }
            | Self::GrepNonMatching { key, .. }
            | Self::CredentialFiles { key, .. }
            | Self::CommittedFiles { key }
            | Self::InstalledPackages { key, .. }
            | Self::ArchiveMembers { key, .. } => key,
        }
    }

    pub(super) fn validate_scalars(&self) -> Result<(), BindingError> {
        if self.key().is_empty() {
            return Err(BindingError::EmptyIdentifier);
        }
        let valid = match self {
            Self::Cwd { .. }
            | Self::ProcessIdentity { .. }
            | Self::CredentialEnvironment { .. }
            | Self::GitHubCliHosts { .. }
            | Self::CredentialFiles { .. }
            | Self::CommittedFiles { .. }
            | Self::ArchiveMembers { .. } => true,
            Self::Roots { cwd_key, .. } | Self::GitHooks { cwd_key, .. } => !cwd_key.is_empty(),
            Self::Env { name, .. } | Self::UserHome { name, .. } => !name.is_empty(),
            Self::Path {
                requested, cwd_key, ..
            }
            | Self::GitState {
                requested, cwd_key, ..
            }
            | Self::GitRead {
                requested, cwd_key, ..
            }
            | Self::IgnoredEntries {
                requested, cwd_key, ..
            }
            | Self::NestedRepository {
                requested, cwd_key, ..
            } => !requested.is_empty() && !cwd_key.is_empty(),
            Self::GrepNonMatching {
                path_key, search, ..
            } => !path_key.is_empty() && !search.patterns.is_empty(),
            Self::InstalledPackages { names, .. } => {
                !names.is_empty() && names.iter().all(|name| !name.is_empty())
            }
        };
        if valid {
            Ok(())
        } else {
            Err(BindingError::EmptyIdentifier)
        }
    }
}

pub(super) fn validate_queries(queries: &[ObservationQuery]) -> Result<(), BindingError> {
    for query in queries {
        query.validate_scalars()?;
    }
    reject_duplicates(queries.iter().map(ObservationQuery::key))?;
    if !queries.is_empty()
        && queries
            .iter()
            .all(|query| matches!(query, ObservationQuery::Env { .. }))
    {
        return Ok(());
    }
    let cwd = queries
        .iter()
        .filter(|query| matches!(query, ObservationQuery::Cwd { .. }))
        .collect::<Vec<_>>();
    let roots = queries
        .iter()
        .filter(|query| matches!(query, ObservationQuery::Roots { .. }))
        .count();
    if cwd.len() != 1 || roots != 1 {
        return Err(BindingError::InvalidReference);
    }
    let cwd_key = cwd[0].key();
    for query in queries {
        let valid = match query {
            ObservationQuery::Cwd { .. }
            | ObservationQuery::ProcessIdentity { .. }
            | ObservationQuery::CredentialEnvironment { .. }
            | ObservationQuery::GitHubCliHosts { .. }
            | ObservationQuery::CredentialFiles { .. }
            | ObservationQuery::CommittedFiles { .. }
            | ObservationQuery::Env { .. }
            | ObservationQuery::UserHome { .. }
            | ObservationQuery::InstalledPackages { .. }
            | ObservationQuery::ArchiveMembers { .. } => true,
            ObservationQuery::Roots {
                cwd_key: reference, ..
            }
            | ObservationQuery::GitHooks {
                cwd_key: reference, ..
            }
            | ObservationQuery::Path {
                cwd_key: reference, ..
            }
            | ObservationQuery::GitState {
                cwd_key: reference, ..
            }
            | ObservationQuery::GitRead {
                cwd_key: reference, ..
            }
            | ObservationQuery::IgnoredEntries {
                cwd_key: reference, ..
            }
            | ObservationQuery::NestedRepository {
                cwd_key: reference, ..
            } => reference == cwd_key,
            ObservationQuery::GrepNonMatching { path_key, .. } => queries.iter().any(|query| {
                matches!(query,
                ObservationQuery::Path { key, inspect_descendants: true, .. } if key == path_key)
            }),
        };
        if !valid {
            return Err(BindingError::InvalidReference);
        }
        if matches!(
            query,
            ObservationQuery::Path {
                inspect_descendants: false,
                symlink_traversal: SymlinkTraversal::Root | SymlinkTraversal::All,
                ..
            }
        ) {
            return Err(BindingError::InvalidReference);
        }
    }
    Ok(())
}
