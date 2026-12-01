use super::{BindingError, MAX_GIT_STATE_ENTRIES};
use crate::ctx::AbsolutePath;
use serde::{Deserialize, Serialize};

/// The refs one Git command deletes, as its request names them.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RefDeletion {
    /// The ref of this name, such as `refs/heads/topic`: a symbolic one
    /// stands for the ref it names, as `git update-ref -d` takes it.
    Ref(String),
    /// The ref of this name itself: deleting a symbolic one leaves the ref
    /// it names, as `git branch -d`, `git tag -d` and `git update-ref -d
    /// --no-deref` do.
    Itself(String),
    /// The remote-tracking refs `git remote remove <name>` deletes: those the
    /// remote's fetch refspecs map to.
    Remote(String),
}

/// What a discard copies into the working tree, with any preceding save or
/// clean transition its loss proof must account for.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitRestoreSource {
    /// The index.
    Index,
    /// The index, choosing a side for paths with unresolved conflicts.
    IndexWithConflictSide,
    /// A conflict side, selected by an unchanged stream of unmerged names.
    UnmergedListing {
        relative: bool,
        spaces: GitUnmergedSpaces,
        may_name_tree: bool,
    },
    /// The tree a revision names, such as `HEAD`, through the index.
    Tree(String),
    /// HEAD of the named linked worktree, after verifying membership in the
    /// repository selected from this original invocation directory.
    LinkedWorktree { owner_directory: String },
    /// HEAD, for the one existing file a sibling command writes. The
    /// observer skips Git's comparison for missing and out-of-tree paths.
    InvocationOutput,
    /// HEAD, with safe configuration and hooks, and any landing trees that
    /// must be checked for collisions.
    CleanHead { landings: Vec<String> },
    /// The tracked state a successful whole-tree stash can capture. An
    /// optional landing tree is checked for collisions outside that state.
    StashContents {
        landing: Option<String>,
        include_untracked: bool,
        fetches: bool,
    },
    /// The index, where a full patch can preserve the changes it takes.
    /// A reset target additionally requires an unchanged index and a landing
    /// tree that leaves other files alone.
    IndexAfterPatch {
        binary: bool,
        reset_target: Option<String>,
        destination: String,
    },
}

/// What the consumer can do with spaces inside a Git pathname.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitUnmergedSpaces {
    Preserved,
    Split,
    Joined,
}

/// Which untracked entries a `git clean` removes, or a listing reaches:
/// those no ignore rule matches (`No`), every one (`Also`, `-x`), or the
/// ignored ones (`Only`, `-X`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitCleanIgnored {
    No,
    Also,
    Only,
}

/// A Git state observation covers the worktree the query resolves to.
/// Optional facts describe the discard and reachability checks that were answered.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GitStateObservation {
    /// The top level of the working tree the state was read from: the whole
    /// tree a discard run anywhere inside it acts on.
    top_level: AbsolutePath,
    /// The stash holds an entry.
    stash_entries: bool,
    /// Every index entry the query's pathspecs match is a plain file or
    /// symlink whose working copy, and whose entry, equal what the query's
    /// source holds, and no two of them could name one file.
    /// An ignored directory can have no index entries even when HEAD is
    /// unavailable for comparison.
    #[serde(skip_serializing_if = "Option::is_none")]
    restores_nothing: Option<bool>,
    /// Whether the index lists entries under the exact queried pathspecs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    index_has_entries: Option<bool>,
    /// Git lists an untracked entry of the query's kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    untracked: Option<bool>,
    /// The canonical path Git reads for core.excludesFile, including its
    /// default path when configuration leaves it unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    clean_excludes_file: Option<AbsolutePath>,
    /// The requested directory itself is ignored and the index lists no
    /// tracked entries under it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    ignored_untracked_directory: bool,
    /// For each stash entry, newest first, whether a ref other than the
    /// stash, or `HEAD`, reaches its commit, so dropping it loses nothing;
    /// `None` where that was not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stash_reached: Option<Vec<bool>>,
    /// Whether the refs the query's deletes leave, or a detached `HEAD`,
    /// reach every commit and tag object the deleted refs name, so deleting
    /// them loses nothing; `None` where that was not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deleted_refs_reached: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    history: Option<GitHistoryObservation>,
    /// The queried `revisions` that a lone `git checkout NAME` switches to:
    /// each names a commit, or a remote-tracking branch Git guesses a new
    /// branch from; `None` where none was queried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    switch_targets: Option<Vec<String>>,
}

/// What decides whether a rewrite of a repository's history leaves commits
/// out of the reach of every ref and reflog.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GitHistoryObservation {
    /// Git records the next move of `HEAD` in a reflog, and of the branch an
    /// unfinished rebase returns to, and no setting expires reflog entries
    /// sooner than Git's defaults: the commit a rebase, an amend or a reset
    /// moves away from stays in reach.
    pub moves_logged: bool,
    /// Moves are logged because `core.logAllRefUpdates` makes Git create a
    /// reflog for each ref it moves, not only because one exists now. Git
    /// reads the setting when it starts, so a hook it runs cannot keep the
    /// move unlogged by removing a reflog or changing the setting.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub creates_reflogs: bool,
    /// `refs/original/` holds a ref, the backup an earlier
    /// `git filter-branch` left, which a forced one overwrites.
    pub backups: bool,
    /// The queried `head_targets` whose history holds `HEAD`'s commit, so a
    /// reset to one moves the branch forward and leaves nothing out of
    /// reach.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets_holding_head: Vec<String>,
}

impl GitStateObservation {
    pub fn new(top_level: AbsolutePath, stash_entries: bool) -> Self {
        Self {
            top_level,
            stash_entries,
            stash_reached: None,
            deleted_refs_reached: None,
            restores_nothing: None,
            index_has_entries: None,
            untracked: None,
            clean_excludes_file: None,
            ignored_untracked_directory: false,
            history: None,
            switch_targets: None,
        }
    }

    pub fn with_ignored_untracked_directory(mut self) -> Self {
        self.ignored_untracked_directory = true;
        self
    }

    pub fn ignored_untracked_directory(&self) -> bool {
        self.ignored_untracked_directory
    }

    pub fn with_switch_targets(mut self, targets: Vec<String>) -> Self {
        self.switch_targets = Some(targets);
        self
    }

    pub fn switch_targets(&self) -> Option<&[String]> {
        self.switch_targets.as_deref()
    }

    pub fn with_history(mut self, history: GitHistoryObservation) -> Self {
        self.history = Some(history);
        self
    }

    pub fn with_restores_nothing(mut self, restores_nothing: bool) -> Self {
        self.restores_nothing = Some(restores_nothing);
        self
    }

    pub fn with_untracked(mut self, untracked: bool) -> Self {
        self.untracked = Some(untracked);
        self
    }

    pub fn with_index_has_entries(mut self, has_entries: bool) -> Self {
        self.index_has_entries = Some(has_entries);
        self
    }

    pub fn index_has_entries(&self) -> Option<bool> {
        self.index_has_entries
    }

    pub fn with_clean_excludes_file(mut self, path: AbsolutePath) -> Self {
        self.clean_excludes_file = Some(path);
        self
    }

    pub fn clean_excludes_file(&self) -> Option<&AbsolutePath> {
        self.clean_excludes_file.as_ref()
    }

    pub fn with_stash_reached(mut self, reached: Vec<bool>) -> Result<Self, BindingError> {
        if reached.len() > MAX_GIT_STATE_ENTRIES {
            return Err(BindingError::ExceedsLimit);
        }
        self.stash_reached = Some(reached);
        Ok(self)
    }

    pub fn with_deleted_refs_reached(mut self, reached: bool) -> Self {
        self.deleted_refs_reached = Some(reached);
        self
    }

    pub fn top_level(&self) -> &AbsolutePath {
        &self.top_level
    }

    pub const fn stash_entries(&self) -> bool {
        self.stash_entries
    }

    pub fn stash_reached(&self) -> Option<&[bool]> {
        self.stash_reached.as_deref()
    }

    pub fn deleted_refs_reached(&self) -> Option<bool> {
        self.deleted_refs_reached
    }

    pub const fn restores_nothing(&self) -> Option<bool> {
        self.restores_nothing
    }

    pub const fn untracked(&self) -> Option<bool> {
        self.untracked
    }

    pub fn history(&self) -> Option<&GitHistoryObservation> {
        self.history.as_ref()
    }
}
