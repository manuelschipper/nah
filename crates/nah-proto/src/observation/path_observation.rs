use super::{BindingError, MAX_DESCENDANT_PATH_BYTES, MAX_DESCENDANT_PATHS};
use crate::ctx::AbsolutePath;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PathKind {
    Missing,
    File,
    Directory,
    Symlink,
    Fifo,
    Other,
}

/// A path observation identifies the entry and, for a symlink, its target.
/// A successful answer carries a descendant snapshot exactly when requested.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PathObservation {
    resolved: AbsolutePath,
    #[serde(skip_serializing_if = "Option::is_none")]
    realpath: Option<AbsolutePath>,
    kind: PathKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_kind: Option<PathKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    descendants: Option<DescendantObservation>,
    /// Whether the directory that holds the entry, or its nearest existing
    /// ancestor, looks names up without regard to case, so a name in another
    /// case is the same entry. `None` when the host cannot say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    folds_case: Option<bool>,
}

impl PathObservation {
    pub fn new(resolved: AbsolutePath, realpath: Option<AbsolutePath>, kind: PathKind) -> Self {
        Self {
            resolved,
            realpath,
            kind,
            target_kind: None,
            descendants: None,
            folds_case: None,
        }
    }

    pub fn with_folds_case(mut self, folds_case: Option<bool>) -> Self {
        self.folds_case = folds_case;
        self
    }

    pub const fn folds_case(&self) -> Option<bool> {
        self.folds_case
    }

    pub fn with_target_kind(mut self, target_kind: PathKind) -> Self {
        self.target_kind = Some(target_kind);
        self
    }

    pub fn with_descendants(mut self, descendants: DescendantObservation) -> Self {
        self.descendants = Some(descendants);
        self
    }

    pub fn resolved(&self) -> &AbsolutePath {
        &self.resolved
    }

    pub fn realpath(&self) -> Option<&AbsolutePath> {
        self.realpath.as_ref()
    }

    pub const fn kind(&self) -> PathKind {
        self.kind
    }

    pub const fn target_kind(&self) -> Option<PathKind> {
        self.target_kind
    }

    pub(super) fn normalize_descendants(&mut self) -> Result<(), BindingError> {
        if let Some(descendants) = &mut self.descendants {
            descendants.normalize()?;
        }
        Ok(())
    }

    pub fn descendants(&self) -> Option<&DescendantObservation> {
        self.descendants.as_ref()
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SymlinkTraversal {
    None,
    Root,
    All,
}

/// A descendant snapshot lists regular files and records separately whether
/// it omitted other entries or directories skipped by ignore rules. An
/// incomplete snapshot whose walk a limit stopped also lists, from the rest
/// of the tree as far as a name-only search reached, the files whose path
/// may carry a label (`labels::sensitivity::path_may_carry_label`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DescendantObservation {
    paths: Vec<AbsolutePath>,
    complete: bool,
    /// Each symbolic link a link-following walk went through, as its path in
    /// the walk and the path it leads to. A walk that follows no link has
    /// none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    links: Vec<(AbsolutePath, AbsolutePath)>,
    /// The snapshot lists regular files. An entry beneath the root it omits,
    /// a link it did not follow, an empty directory, a special file, or an
    /// entry it could not read or reach within its budget, leaves the entries
    /// beneath the root unknown even when the listed files are complete.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unlisted_entries: bool,
    /// The walk left no link unfollowed, so every link below the root is
    /// among `links` and an unlisted entry is not one. Unset, a link may be
    /// hidden among the unlisted entries.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    names_every_link: bool,
    /// The directories a walk that skips ignored directories did not enter.
    /// `complete` and `unlisted_entries` describe the rest of the tree, so
    /// the snapshot answers as incomplete, with unlisted entries, unless
    /// the reader shows its search leaves out each of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    ignored_directories: Vec<AbsolutePath>,
}

impl DescendantObservation {
    pub fn new(mut paths: Vec<AbsolutePath>, complete: bool) -> Result<Self, BindingError> {
        Self::normalize_paths(&mut paths)?;
        Ok(Self {
            paths,
            complete,
            links: Vec::new(),
            unlisted_entries: false,
            names_every_link: false,
            ignored_directories: Vec::new(),
        })
    }

    pub fn with_links(
        mut self,
        links: Vec<(AbsolutePath, AbsolutePath)>,
    ) -> Result<Self, BindingError> {
        self.links = links;
        Self::normalize_links(&mut self.links)?;
        Ok(self)
    }

    pub fn with_every_link_named(mut self) -> Self {
        self.names_every_link = true;
        self
    }

    pub fn with_unlisted_entries(mut self) -> Self {
        self.unlisted_entries = true;
        self
    }

    pub fn with_ignored_directories(
        mut self,
        directories: Vec<AbsolutePath>,
    ) -> Result<Self, BindingError> {
        self.ignored_directories = directories;
        Self::normalize_paths(&mut self.ignored_directories)?;
        Ok(self)
    }

    fn normalize(&mut self) -> Result<(), BindingError> {
        Self::normalize_paths(&mut self.paths)?;
        Self::normalize_paths(&mut self.ignored_directories)?;
        Self::normalize_links(&mut self.links)
    }

    fn normalize_links(links: &mut [(AbsolutePath, AbsolutePath)]) -> Result<(), BindingError> {
        if links.len() > MAX_DESCENDANT_PATHS {
            return Err(BindingError::ExceedsLimit);
        }
        links.sort();
        if links.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(BindingError::Duplicate);
        }
        Ok(())
    }

    fn normalize_paths(paths: &mut [AbsolutePath]) -> Result<(), BindingError> {
        if paths.len() > MAX_DESCENDANT_PATHS
            || paths.iter().map(|path| path.as_str().len()).sum::<usize>()
                > MAX_DESCENDANT_PATH_BYTES
        {
            return Err(BindingError::ExceedsLimit);
        }
        if !paths.is_sorted() {
            paths.sort();
        }
        if paths.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(BindingError::Duplicate);
        }
        Ok(())
    }

    pub fn paths(&self) -> &[AbsolutePath] {
        &self.paths
    }

    pub fn complete(&self) -> bool {
        self.complete && self.ignored_directories.is_empty()
    }

    /// Whether the snapshot lists every file outside its ignored
    /// directories.
    pub const fn complete_beside_ignored(&self) -> bool {
        self.complete
    }

    pub fn ignored_directories(&self) -> &[AbsolutePath] {
        &self.ignored_directories
    }

    pub fn links(&self) -> &[(AbsolutePath, AbsolutePath)] {
        &self.links
    }

    /// Whether every link below the root is among [`Self::links`]: the walk
    /// left none unfollowed.
    pub const fn names_every_link(&self) -> bool {
        self.names_every_link
    }

    /// Whether the snapshot omits an entry beneath the root.
    pub fn unlisted_entries(&self) -> bool {
        self.unlisted_entries || !self.ignored_directories.is_empty()
    }
}
