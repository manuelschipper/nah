use serde::{Deserialize, Serialize};

/// The attribute a `git.read` carries when Git takes the bytes it reads into
/// the object store, as `git add` stages what its pathspec selects. The
/// policy's staging selector (`flow_guards::git_staged`) matches it, and the
/// bridge's `git add` staleness rules (`stages_git_add_selection`) read it.
pub const GIT_STAGING_PURPOSE: (&str, &str) = ("access_purpose", "program_input");

/// A Git content selection. Pathspecs are passed to Git unchanged, including
/// exclusions; only the listed global pathspec switches are accepted.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct GitReadSelection {
    /// Explicit repository locations, with relative metadata paths resolved by Git.
    #[serde(default, skip_serializing_if = "GitReadRepository::is_default")]
    pub repository: GitReadRepository,
    pub kind: GitReadKind,
    pub revisions: Vec<String>,
    pub revision_options: Vec<String>,
    pub pathspecs: Vec<String>,
    pub pathspec_options: Vec<String>,
    /// For a staging selection, the changes the call makes to host files
    /// before Git stages, in the order it makes them. The answer is then
    /// what the selection takes once they have run: every file of it, the
    /// written ones whatever their names, and of the others those a name
    /// labels secret.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<StagingChange>,
    /// Earlier adds that create empty index entries before this read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intents: Vec<GitIntentToAdd>,
    /// The call itself changes which global or system configuration files
    /// Git reads (`GIT_CONFIG_GLOBAL`, `HOME`, ...). The answer then leaves
    /// out the rules of any global excludes file, which can only leave
    /// files out of what Git takes, so the call's own files cannot hide one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub user_configuration_changed: bool,
}

/// Repository location and object lookup inputs for bounded Git observations.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct GitReadRepository {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub work_tree: Option<String>,
    /// Absolute or relative Git index path, interpreted during repository setup.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index_file: Option<String>,
    /// Absolute or relative common directory, interpreted during repository setup.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub common_dir: Option<String>,
    /// Original invocation directory when discovery differs from the named tree
    /// or either metadata path is relative. The observer pins those locations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovery_directory: Option<String>,
    /// Git namespace, as supplied by the command or environment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Git's ceiling-directory list, with its empty-entry symlink convention intact.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ceiling_directories: Option<String>,
    /// Git's discovery-across-filesystems boolean, in the spelling Git parses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovery_across_filesystem: Option<String>,
    /// The content read uses objects without applying replacement refs.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_replace_objects: bool,
}

impl GitReadRepository {
    const LOCATION_ATTRIBUTES: [&'static str; 8] = [
        "content_git_dir",
        "content_work_tree",
        "content_index_file",
        "content_common_dir",
        "content_discovery_directory",
        "content_namespace",
        "content_ceiling_directories",
        "content_discovery_across_filesystem",
    ];

    /// Whether an effect attribute describes repository observation inputs,
    /// rather than an independent operation qualifier needing translation.
    pub fn is_location_attribute(key: &str) -> bool {
        Self::LOCATION_ATTRIBUTES.contains(&key)
            || matches!(key, "git_repository_unknown" | "content_no_replace_objects")
    }

    /// Decode a Git effect's resolved observation locations.
    pub fn from_attributes(
        attributes: &std::collections::BTreeMap<String, effinterp_proto::AttrValue>,
    ) -> Self {
        let text = |key| match attributes.get(key) {
            Some(effinterp_proto::AttrValue::String(value)) => Some(value.clone()),
            _ => None,
        };
        let [
            git_dir,
            work_tree,
            index_file,
            common_dir,
            discovery_directory,
            namespace,
            ceiling_directories,
            discovery_across_filesystem,
        ] = Self::LOCATION_ATTRIBUTES.map(text);
        Self {
            git_dir,
            work_tree,
            index_file,
            common_dir,
            discovery_directory,
            namespace,
            ceiling_directories,
            discovery_across_filesystem,
            no_replace_objects: attributes.get("content_no_replace_objects")
                == Some(&effinterp_proto::AttrValue::Bool(true)),
        }
    }

    /// Whether ordinary repository discovery and object lookup are requested.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct GitIntentToAdd {
    #[serde(default, skip_serializing_if = "GitReadRepository::is_default")]
    pub repository: GitReadRepository,
    pub directory: String,
    pub pathspecs: Vec<String>,
    pub pathspec_options: Vec<String>,
    pub force: bool,
    pub changes: Vec<StagingChange>,
    pub user_configuration_changed: bool,
}

/// A change a call makes to one host path before a Git staging selection.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct StagingChange {
    /// The absolute path changed.
    pub path: String,
    pub operation: StagingOperation,
    /// The change has surely finished before Git stages. One that may run
    /// beside it, after it or not at all is `false`.
    pub certain: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum StagingOperation {
    /// Removes the path, and with `recursive` everything below it.
    Delete {
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        recursive: bool,
    },
    /// Writes the file. `content` is the text written, given where the
    /// path may hold ignore rules and the text is known; `append` adds it
    /// to the end.
    Write {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        append: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GitReadKind {
    IntentToAdd,
    IntentToAddForced,
    Tracked,
    Cached,
    Untracked,
    UntrackedAll,
    Directory,
    DirectoryExcluded,
    Diff,
    StagedDiff,
    HeadDiff,
    Commit,
    History,
    RevisionGrep,
    Stash,
    StashUntracked,
    StashOnlyUntracked,
    /// What `git add` stages: changed and untracked files, ignore rules
    /// honored.
    Addable,
    /// What `git add --force` stages: ignored files too.
    AddableAll,
    /// What `git add --update` stages: changed tracked files that exist.
    AddableTracked,
    /// What `git add --renormalize` stages: every tracked file that exists.
    Renormalized,
    /// What a commit of pathspecs alone takes (`--only`): tracked files that
    /// exist and whose work tree differs from `HEAD`, whatever the index
    /// holds.
    AddableHead,
}

impl GitReadKind {
    pub fn takes_worktree_files(self) -> bool {
        matches!(
            self,
            Self::Addable
                | Self::AddableAll
                | Self::AddableTracked
                | Self::AddableHead
                | Self::Renormalized
                | Self::Tracked
                | Self::Untracked
                | Self::UntrackedAll
                | Self::Directory
                | Self::DirectoryExcluded
        )
    }
}
