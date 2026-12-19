//! Supplied state: a frozen decision context and the host facts a call is
//! decided from, in the shape the corpus fixtures and session replay share.
//! Nothing here observes the host.

use std::collections::{BTreeMap, BTreeSet};

use nah_proto::ctx::{AbsolutePath, Ctx, Platform, SchemaVersion};
use nah_proto::effinterp_proto;
use nah_proto::observation::{
    Observation, ObservationFact, ObservationFailure, ObservationQuery, ObservationRequest,
    ObservationValue, Observed, Root, RootKind, UserHomeObservation,
};
use serde::Deserialize;

mod archive_members;
mod context_fixture;
mod environment_observations;
mod git_observations;
mod installed_packages;
mod path_fixture;

use archive_members::ArchiveFixture;
pub use context_fixture::ContextFixture;
pub use git_observations::DeclaredRepository;
use git_observations::{GitReadFixture, GitStateFixture, IgnoredEntriesFixture};
use installed_packages::InstalledPackagesFixture;
pub use path_fixture::DeclaredPath;
pub(crate) use path_fixture::PathFixture;
use path_fixture::engine_file_observations::{
    FixtureFileObservations, fixture_source_observations,
};
use path_fixture::validate_fixture_paths;

/// Frozen host facts for a corpus case; a path or user it does not declare cannot
/// be observed.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationFixture {
    platform: Platform,
    pub cwd: String,
    /// The project directories the runtime reports with the call, such as
    /// Claude Code's `CLAUDE_PROJECT_DIR` or a multi-root workspace's roots.
    #[serde(default)]
    pub project_dirs: Vec<String>,
    env: BTreeMap<String, Option<String>>,
    /// The direct engine replay of this fixture binds PATH only as cache
    /// lookup evidence. The live observation handshake still answers PATH
    /// from `env` if any other operation requests it.
    #[serde(default)]
    cache_query_path_only: bool,
    /// Definitions available for expansion at shell entry. An empty map
    /// records that no aliases are effective, including when expansion is off.
    #[serde(default)]
    pub(crate) shell_aliases: Option<BTreeMap<String, String>>,
    /// The shell's inherited standard input, as supplied for replay.
    #[serde(default)]
    pub(crate) shell_stdin: Option<ShellStdin>,
    /// Implementation of the `rm` reached by the call's first command.
    #[serde(default)]
    pub(crate) rm_implementation: Option<RmImplementation>,
    #[serde(default)]
    github_cli_hosts: BTreeSet<String>,
    /// The home directory the account database records for each user a case
    /// expands with `~name`; `null` records a user the database has no entry
    /// for. Like an undeclared path, a user the fixture does not declare
    /// cannot be answered.
    #[serde(default)]
    users: BTreeMap<String, Option<String>>,
    /// Arbitrary stand-in calls can ask for facts outside the synthetic
    /// inventory; corpus fixtures still require explicit path and user answers.
    #[serde(skip)]
    stand_in: bool,
    #[serde(default)]
    process_identity: Option<effinterp_proto::ProcessIdentity>,
    paths: Vec<PathFixture>,
    roots: Vec<RootFixture>,
    /// What each Git repository holds that is in no commit, by the directory
    /// it is found from. A repository the fixture does not declare cannot be
    /// observed, as on a host where `git status` fails.
    #[serde(default)]
    git_state: Vec<GitStateFixture>,
    /// The directory the repository holding `cwd` runs its hooks from, as
    /// Git resolves its `core.hooksPath`. Absent, it cannot be observed.
    #[serde(default)]
    git_hooks: Option<String>,
    /// The packages each project directory has installed or locked, by
    /// ecosystem, each name with every version found. A directory and
    /// ecosystem the fixture does not declare cannot be observed.
    #[serde(default)]
    installed_packages: Vec<InstalledPackagesFixture>,
    /// The members of each archive file, as the host's reader lists them. An
    /// archive the fixture does not declare cannot be listed.
    #[serde(default)]
    archives: Vec<ArchiveFixture>,
    /// Exact filename-only Git read answers; absent queries are unobserved.
    #[serde(default)]
    git_reads: Vec<GitReadFixture>,
    /// The files `git_reads` answers take that their repository's `HEAD`
    /// commit holds. A file not listed is not known to be committed.
    #[serde(default)]
    committed_files: Vec<String>,
    /// The environment files of `committed_files` whose working copy adds
    /// no literal credential assignment to the `HEAD` blob. A file not
    /// listed is not known to stage no new credential.
    #[serde(default)]
    committed_worktree_credential_free: Vec<String>,
    /// The environment files of `committed_files` whose index entry adds
    /// no literal credential assignment to the `HEAD` blob, which a stash
    /// also saves. A file not listed is not known to.
    #[serde(default)]
    committed_index_credential_free: Vec<String>,
    /// The entries Git's ignore rules leave out of a search, by the
    /// directory searched. A directory the fixture does not declare cannot
    /// be observed, as one outside any repository.
    #[serde(default)]
    ignored_entries: Vec<IgnoredEntriesFixture>,
    /// The command lines of the running processes, as `ps -axww -o
    /// command=` lists them. Absent, they cannot be observed.
    #[serde(default)]
    processes: Option<Vec<String>>,
    /// The user's crontab; `null` for none. Absent, it cannot be observed.
    #[serde(default, deserialize_with = "present")]
    crontab: Option<Option<String>>,
}

#[derive(Clone, Copy, Debug, Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ShellStdin {
    Eof,
    Terminal,
    Stream,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum RmImplementation {
    Gnu,
    MacosBsd,
}

/// A key that is present, even as `null`, is `Some`.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RootFixture {
    kind: RootKind,
    path: String,
}

/// The stand-in host's working directory and each folder above it, the
/// root left out: `/workspace/project` and `/workspace`, or
/// `C:\workspace\project` and `C:\workspace`.
fn stand_in_working_directories(cwd: &str, platform: Platform) -> Vec<String> {
    let separator = if platform == Platform::Windows {
        '\\'
    } else {
        '/'
    };
    let mut directories = Vec::new();
    let mut directory = cwd.trim_end_matches(separator);
    while let Some((parent, name)) = directory.rsplit_once(separator) {
        if name.is_empty() {
            break;
        }
        directories.push(directory.to_owned());
        if parent.is_empty() || parent.ends_with(':') {
            break;
        }
        directory = parent;
    }
    directories
}

impl ObservationFixture {
    /// Declares only a stand-in home, conventional desktop home directories,
    /// and the working directory with its parents, each a plain folder. The
    /// contents of those directories are unknown, not empty.
    pub(crate) fn stand_in(ctx: &Ctx, cwd: String) -> Self {
        let home = ctx.home().as_str();
        let platform = ctx.platform();
        let home_variable = if platform == Platform::Windows {
            "USERPROFILE"
        } else {
            "HOME"
        };
        let folders = nah_proto::labels::home_selection::conventional_home_folders(platform)
            .map(|folder| nah_proto::labels::join_lexical_path(home, folder, platform));
        // The synthetic working directory and its parents are plain
        // folders, so a `..` an operand spells resolves as on a host whose
        // working directory is reached through no link.
        let working_directories = stand_in_working_directories(&cwd, platform);
        let paths = std::iter::once(home.to_owned())
            .chain(folders)
            .chain(working_directories)
            .map(|path| PathFixture::stand_in_directory(path, platform))
            .collect();
        Self {
            platform,
            cwd,
            project_dirs: vec![],
            env: BTreeMap::from([(home_variable.into(), Some(home.into()))]),
            cache_query_path_only: false,
            shell_aliases: None,
            shell_stdin: None,
            rm_implementation: None,
            github_cli_hosts: BTreeSet::new(),
            users: BTreeMap::from([("me".into(), Some(home.into()))]),
            stand_in: true,
            process_identity: None,
            paths,
            roots: vec![],
            git_state: vec![],
            git_hooks: None,
            installed_packages: vec![],
            archives: vec![],
            git_reads: vec![],
            committed_files: vec![],
            committed_worktree_credential_free: vec![],
            committed_index_credential_free: vec![],
            ignored_entries: vec![],
            processes: None,
            crontab: None,
        }
    }

    pub const fn platform(&self) -> Platform {
        self.platform
    }

    pub fn project_roots(&self) -> impl Iterator<Item = &str> {
        self.roots
            .iter()
            .filter(|root| root.kind == RootKind::Project)
            .map(|root| root.path.as_str())
            .chain(self.project_dirs.iter().map(String::as_str))
    }

    pub fn declared_processes(&self) -> Option<&[String]> {
        self.processes.as_deref()
    }

    /// The crontab: `Some(None)` for none, `None` when not declared.
    pub fn declared_crontab(&self) -> Option<Option<&str>> {
        self.crontab.as_ref().map(Option::as_deref)
    }

    pub fn validate(&self) -> Result<(), String> {
        AbsolutePath::new(self.platform, &self.cwd).map_err(|error| error.to_string())?;
        if self.cache_query_path_only && !matches!(self.env.get("PATH"), Some(Some(_))) {
            return Err("cache_query_path_only requires a present PATH observation".into());
        }
        for path in self
            .users
            .values()
            .flatten()
            .chain(self.roots.iter().map(|root| &root.path))
        {
            AbsolutePath::new(self.platform, path).map_err(|error| error.to_string())?;
        }
        validate_fixture_paths(&self.paths, self.platform)
    }

    /// Supplies recorded bytes and listings under the bridge's source admission rules,
    /// including direct hook inputs at their exact session-home locations and
    /// launched scripts outside the worktree.
    pub fn sources(
        &self,
        home: &AbsolutePath,
    ) -> Result<crate::DeclaredSourceObservations, String> {
        let sources = fixture_source_observations(&self.paths, &self.cwd, home, self.platform)?;
        Ok(if self.stand_in {
            sources.with_unobserved_undeclared_sources()
        } else {
            sources
        })
    }

    /// Initial metadata for the engine, independent of source-byte admission.
    /// Undeclared queries remain unobserved; no path on the replay host is read.
    pub fn observations(&self) -> std::sync::Arc<dyn crate::ObservationResolver> {
        std::sync::Arc::new(FixtureFileObservations {
            platform: self.platform,
            paths: self.paths.clone(),
            stand_in: self.stand_in,
        })
    }

    /// Fulfills policy observations from the fixture before deriving facts that depend on them.
    pub fn observation(&self, request: &ObservationRequest) -> Result<Observation, String> {
        let absolute =
            |path: &str| AbsolutePath::new(self.platform, path).map_err(|error| error.to_string());
        let roots = self
            .roots
            .iter()
            .map(|root| Ok(Root::new(root.kind, absolute(&root.path)?)))
            .collect::<Result<Vec<_>, String>>()?;
        let mut facts = Vec::new();
        for query in request
            .queries()
            .iter()
            .filter(|query| {
                !matches!(
                    query,
                    ObservationQuery::GrepNonMatching { .. }
                        | ObservationQuery::CredentialFiles { .. }
                )
            })
            .cloned()
        {
            let value = match &query {
                ObservationQuery::Cwd { .. } => ObservationValue::Cwd {
                    observed: Observed::Ok {
                        value: absolute(&self.cwd)?,
                    },
                },
                ObservationQuery::Roots { .. } => ObservationValue::Roots {
                    observed: Observed::Ok {
                        value: roots.clone(),
                    },
                },
                ObservationQuery::Env { name, .. } => ObservationValue::Env {
                    observed: self.observe_fixture_env(name),
                },
                ObservationQuery::CredentialEnvironment { .. } => {
                    ObservationValue::CredentialEnvironment {
                        variables: self.fixture_credential_environment(),
                    }
                }
                ObservationQuery::GitHubCliHosts { .. } => ObservationValue::GitHubCliHosts {
                    hosts: self.fixture_github_cli_hosts(),
                },
                ObservationQuery::UserHome { name, .. } => ObservationValue::UserHome {
                    observed: match self.users.get(name) {
                        Some(Some(home)) => Observed::Ok {
                            value: UserHomeObservation::Home {
                                path: absolute(home)?,
                            },
                        },
                        Some(None) => Observed::Ok {
                            value: UserHomeObservation::NoSuchUser,
                        },
                        None if self.stand_in => Observed::Error {
                            error: ObservationFailure::Unavailable,
                        },
                        None => return Err(format!("fixture has no user `{name}`")),
                    },
                },
                ObservationQuery::ProcessIdentity { .. } => ObservationValue::ProcessIdentity {
                    observed: match &self.process_identity {
                        Some(value) => Observed::Ok {
                            value: value.clone(),
                        },
                        None => Observed::Error {
                            error: ObservationFailure::Unavailable,
                        },
                    },
                },
                ObservationQuery::Path {
                    key,
                    requested,
                    inspect_descendants,
                    symlink_traversal,
                    skip_ignored,
                    ..
                } => ObservationValue::Path {
                    observed: self.observe_fixture_path(
                        key,
                        requested,
                        *inspect_descendants,
                        *symlink_traversal,
                        *skip_ignored,
                        absolute,
                    )?,
                },
                ObservationQuery::GitState { .. }
                | ObservationQuery::GitHooks { .. }
                | ObservationQuery::GitRead { .. }
                | ObservationQuery::IgnoredEntries { .. }
                | ObservationQuery::NestedRepository { .. } => {
                    self.observe_fixture_git(&query, absolute)?
                }
                ObservationQuery::CommittedFiles { .. } => ObservationValue::CommittedFiles {
                    paths: self
                        .committed_files
                        .iter()
                        .map(|path| absolute(path))
                        .collect::<Result<_, _>>()?,
                    worktree_credential_free: self
                        .committed_worktree_credential_free
                        .iter()
                        .map(|path| absolute(path))
                        .collect::<Result<_, _>>()?,
                    index_credential_free: self
                        .committed_index_credential_free
                        .iter()
                        .map(|path| absolute(path))
                        .collect::<Result<_, _>>()?,
                },
                ObservationQuery::CredentialFiles { .. }
                | ObservationQuery::GrepNonMatching { .. } => {
                    unreachable!("handled after path observations")
                }
                ObservationQuery::InstalledPackages {
                    directory,
                    ecosystem,
                    names,
                    ..
                } => ObservationValue::InstalledPackages {
                    observed: self.observe_fixture_installed_packages(directory, ecosystem, names),
                },
                ObservationQuery::ArchiveMembers {
                    archive, zip_only, ..
                } => ObservationValue::ArchiveMembers {
                    observed: self.observe_fixture_archive_members(archive, *zip_only),
                },
            };
            facts.push(ObservationFact::new(query, value).map_err(|error| error.to_string())?);
        }
        self.append_fixture_credential_files(request, &mut facts)?;
        self.append_fixture_grep_non_matching(request, &mut facts)?;
        Observation::new(SchemaVersion::V1, request.request_id(), facts)
            .map_err(|error| error.to_string())
    }
}
