use std::borrow::Cow;
use std::collections::BTreeMap;

use nah_proto::ctx::{AbsolutePath, Platform};
use nah_proto::labels::{lexical_path::same_path, lexically_contains};
use nah_proto::observation::{
    DescendantObservation, ObservationFailure, Observed, PathKind, PathObservation,
    SymlinkTraversal,
};
use serde::Deserialize;

use super::ObservationFixture;

pub(super) mod engine_file_observations;
mod path_content_observations;

#[cfg(test)]
mod tests;

/// A recorded filesystem entry; its resolved spelling and followed identity are separate facts.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PathFixture {
    pub(super) requested: String,
    pub(super) resolved: String,
    #[serde(default)]
    pub(super) realpath: Option<String>,
    pub(super) kind: PathKind,
    #[serde(default)]
    target_kind: Option<PathKind>,
    #[serde(default)]
    link_text: Option<String>,
    pub(super) exists: bool,
    /// Whether the directory holding the entry looks names up without
    /// regard to case, as the host observer reports it; absent when unknown.
    #[serde(default)]
    folds_case: Option<bool>,
    /// Bytes a source request for this file is answered with, as UTF-8 text.
    /// Every source the corpus declares is text; no binary form is needed.
    #[serde(default)]
    pub(super) contents: Option<String>,
    /// The file is larger than the engine's source limit, so a read refuses
    /// it unread and its bytes are not declared.
    #[serde(default)]
    pub(super) oversize: bool,
    /// Every readable regular file beneath this directory, recursively. An
    /// absent list was never observed; an empty one was observed as empty.
    #[serde(default)]
    pub(super) descendants: Option<Vec<String>>,
    #[serde(default)]
    pub(super) descendants_incomplete: bool,
    /// Each link a link-following walk below this directory went through, as
    /// its path in the walk and the path it leads to.
    #[serde(default)]
    links: Vec<(String, String)>,
    /// The directory holds an entry the snapshot does not list: an
    /// unfollowed link or an empty directory.
    #[serde(default)]
    descendants_unlisted: bool,
    /// Whether the host reports this file as one a command search may
    /// execute. Absent, the replay does not say, so a PATH search that
    /// reaches the file certifies nothing.
    #[serde(default)]
    executable: Option<bool>,
    /// When the entry was last modified, in nanoseconds since the Unix
    /// epoch. Absent, it cannot be observed.
    #[serde(default)]
    modified_ns: Option<u64>,
    /// For a missing path, where a lookup through its existing parent's
    /// links lands. Absent, that identity is not observed.
    #[serde(default)]
    followed: Option<String>,
}

/// One path a fixture declares, as session replay reads it.
pub struct DeclaredPath<'a> {
    pub resolved: &'a str,
    pub realpath: Option<&'a str>,
    pub kind: PathKind,
    pub contents: Option<&'a str>,
    pub oversize: bool,
    pub modified_ns: Option<u64>,
    /// For a missing path, where a lookup through its existing parent's
    /// links lands.
    pub followed: Option<&'a str>,
    /// Each link a link-following walk below this directory went through,
    /// with the path it leads to.
    pub links: &'a [(String, String)],
}

impl ObservationFixture {
    /// What the fixture declares at `path`, by its requested or resolved
    /// spelling; `None` when it declares nothing there.
    pub fn declared_path(&self, path: &str) -> Option<DeclaredPath<'_>> {
        self.paths
            .iter()
            .find(|entry| entry.requested == path || entry.resolved == path)
            .map(|entry| DeclaredPath {
                resolved: &entry.resolved,
                realpath: entry.realpath.as_deref(),
                kind: entry.kind,
                contents: entry.contents.as_deref(),
                oversize: entry.oversize,
                modified_ns: entry.modified_ns,
                followed: entry.followed.as_deref(),
                links: &entry.links,
            })
    }

    /// A regular file recorded at its own path, with no link in its lookup.
    pub(crate) fn replay_file(&self, path: &str) -> Option<&PathFixture> {
        self.paths.iter().find(|entry| {
            entry.kind == PathKind::File
                && entry.exists
                && entry.requested == path
                && entry.resolved == path
                && entry.realpath.as_deref() == Some(path)
        })
    }

    /// A later snapshot takes precedence over a file retained from an earlier call.
    pub(crate) fn can_inherit_replay_file(&self, path: &str) -> bool {
        self.paths.iter().all(|entry| {
            [&entry.requested, &entry.resolved]
                .into_iter()
                .all(|spelling| {
                    !same_path(spelling, path, self.platform)
                        && (!lexically_contains(spelling, path, self.platform)
                            || entry.kind == PathKind::Directory
                                && entry.realpath.as_deref() == Some(spelling)
                                && entry.complete_inventory().is_none_or(|(_, descendants)| {
                                    descendants
                                        .iter()
                                        .any(|item| same_path(item, path, self.platform))
                                }))
                })
        })
    }

    /// The caller selects inherited files, which follow this snapshot's declarations.
    pub(crate) fn with_replay_files<'a>(
        &'a self,
        files: impl Iterator<Item = &'a PathFixture>,
    ) -> Cow<'a, Self> {
        let mut state = Cow::Borrowed(self);
        for file in files {
            state.to_mut().paths.push(file.clone());
        }
        state
    }

    /// Policy path observations use the recorded spelling and filter descendants for the walk.
    pub(super) fn observe_fixture_path(
        &self,
        key: &str,
        requested: &str,
        inspect_descendants: bool,
        symlink_traversal: SymlinkTraversal,
        skip_ignored: bool,
        absolute: impl Fn(&str) -> Result<AbsolutePath, String>,
    ) -> Result<Observed<PathObservation>, String> {
        let Some(path) = self.paths.iter().find(|path| {
            path.requested == requested
                || path.resolved == requested
                || self.stand_in && same_path(&path.resolved, requested, self.platform)
        }) else {
            if self.stand_in || key.starts_with(nah_effinterp::INSTALLED_PROGRAM_KEY_PREFIX) {
                return Ok(Observed::Error {
                    error: ObservationFailure::Unavailable,
                });
            }
            return Err(format!("fixture has no path `{requested}`"));
        };
        let mut value = PathObservation::new(
            absolute(&path.resolved)?,
            path.realpath.as_deref().map(&absolute).transpose()?,
            path.kind,
        )
        .with_folds_case(path.folds_case);
        if let Some(target_kind) = path.target_kind {
            value = value.with_target_kind(target_kind);
        }
        if inspect_descendants {
            // The declared links are the ones a link-following
            // walk went through. A walk that leaves one unfollowed
            // lists neither the link nor what it alone reaches,
            // and marks the snapshot unlisted, as the host walk
            // does.
            let (followed, unfollowed): (Vec<_>, Vec<_>) =
                path.links.iter().partition(|(visible, _)| {
                    symlink_traversal == SymlinkTraversal::All
                        || symlink_traversal == SymlinkTraversal::Root && *visible == path.resolved
                });
            let root = path.realpath.as_deref().unwrap_or(&path.resolved);
            let within = |entry: &str, base: &str| {
                entry
                    .strip_prefix(base)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            };
            let links = followed
                .into_iter()
                .map(|(visible, target)| Ok((absolute(visible)?, absolute(target)?)))
                .collect::<Result<Vec<_>, String>>()?;
            // A walk that skips ignored directories enters none
            // the declared ignored entries name, as the host walk
            // does.
            let ignored_directories =
                self.ignored_descendant_directories(requested, &path.resolved, skip_ignored);
            let snapshot = DescendantObservation::new(
                path.descendants
                    .iter()
                    .flatten()
                    .filter(|descendant| {
                        !unfollowed.iter().any(|(visible, target)| {
                            within(descendant, visible)
                                || within(descendant, target) && !within(descendant, root)
                        }) && !ignored_directories
                            .iter()
                            .any(|directory| within(descendant, directory))
                    })
                    .map(|descendant| absolute(descendant))
                    .collect::<Result<Vec<_>, _>>()?,
                !path.descendants_incomplete,
            )
            .and_then(|descendants| descendants.with_links(links))
            .map_err(|error| error.to_string())?
            .with_ignored_directories(
                ignored_directories
                    .iter()
                    .map(|directory| absolute(directory))
                    .collect::<Result<Vec<_>, _>>()?,
            )
            .map_err(|error| error.to_string())?;
            // A recorded fixture declares the links below the path;
            // stand-in directories declare no inventory of links.
            let snapshot = if !self.stand_in && unfollowed.is_empty() {
                snapshot.with_every_link_named()
            } else {
                snapshot
            };
            value =
                value.with_descendants(if path.descendants_unlisted || !unfollowed.is_empty() {
                    snapshot.with_unlisted_entries()
                } else {
                    snapshot
                });
        }
        Ok(Observed::Ok { value })
    }
}

/// A complete directory inventory must account for each declared regular file beneath it.
pub(super) fn validate_fixture_paths(
    paths: &[PathFixture],
    platform: Platform,
) -> Result<(), String> {
    let mut aliases = BTreeMap::<&str, &PathFixture>::new();
    for path in paths {
        if path.requested.is_empty()
            || path.exists != (path.kind != PathKind::Missing)
            || path.exists != path.realpath.is_some()
            || (path.target_kind.is_some() || path.link_text.is_some())
                && path.kind != PathKind::Symlink
            || path.contents.is_some() && path.kind != PathKind::File
            || path.oversize && (path.kind != PathKind::File || path.contents.is_some())
            || path.executable.is_some() && !matches!(path.kind, PathKind::File | PathKind::Symlink)
            || path.followed.is_some() && path.exists
        {
            return Err(format!("inconsistent path fixture `{}`", path.requested));
        }
        AbsolutePath::new(platform, &path.resolved).map_err(|error| error.to_string())?;
        if let Some(realpath) = &path.realpath {
            AbsolutePath::new(platform, realpath).map_err(|error| error.to_string())?;
        }
        for descendant in path.descendants.iter().flatten() {
            AbsolutePath::new(platform, descendant).map_err(|error| error.to_string())?;
        }
        for alias in [&path.requested, &path.resolved] {
            if let Some(previous) = aliases.get(alias.as_str())
                && !path.has_same_fact(previous)
            {
                return Err(format!("conflicting path fixture alias `{alias}`"));
            }
            aliases.insert(alias, path);
        }
    }
    for directory in paths {
        let Some((realpath, descendants)) = directory.complete_inventory() else {
            continue;
        };
        for file in paths.iter().filter(|path| path.kind == PathKind::File) {
            let file = file.realpath.as_deref().expect("validated file realpath");
            if lexically_contains(realpath, file, platform)
                && !same_path(realpath, file, platform)
                && !descendants
                    .iter()
                    .any(|descendant| same_path(descendant, file, platform))
            {
                return Err(format!(
                    "complete descendant inventory for `{}` omits declared file `{file}`",
                    directory.requested
                ));
            }
        }
    }
    Ok(())
}

impl PathFixture {
    /// Stand-in directories have a canonical identity but no known contents.
    pub(super) fn stand_in_home_directory(path: String, platform: Platform) -> Self {
        Self {
            requested: path.clone(),
            resolved: path.clone(),
            realpath: Some(path),
            kind: PathKind::Directory,
            target_kind: None,
            link_text: None,
            exists: true,
            folds_case: Some(matches!(platform, Platform::Macos | Platform::Windows)),
            contents: None,
            oversize: false,
            descendants: None,
            descendants_incomplete: true,
            links: vec![],
            descendants_unlisted: true,
            executable: None,
            modified_ns: None,
            followed: None,
        }
    }

    /// A complete inventory excludes walks that followed links or left entries unlisted.
    pub(super) fn complete_inventory(&self) -> Option<(&str, &[String])> {
        match (self.kind, self.target_kind) {
            (PathKind::Directory, _) | (PathKind::Symlink, Some(PathKind::Directory)) => {}
            _ => return None,
        }
        if self.descendants_incomplete || self.descendants_unlisted || !self.links.is_empty() {
            return None;
        }
        Some((self.realpath.as_deref()?, self.descendants.as_deref()?))
    }

    /// The entries this fixture proves sit directly inside the directory it
    /// declares, or None when it declares no complete inventory of one.
    ///
    /// A walk through a link can omit the link entry itself, so its inventory
    /// cannot prove which files the directory holds directly.
    fn listed_entries(&self) -> Option<Vec<String>> {
        let (directory, descendants) = self.complete_inventory()?;
        let directory = directory.trim_end_matches('/');
        Some(
            descendants
                .iter()
                .filter(|descendant| {
                    descendant
                        .rsplit_once('/')
                        .is_some_and(|(parent, _)| parent == directory)
                })
                .cloned()
                .collect(),
        )
    }

    fn has_same_fact(&self, other: &Self) -> bool {
        self.resolved == other.resolved
            && self.realpath == other.realpath
            && self.kind == other.kind
            && self.target_kind == other.target_kind
            && self.link_text == other.link_text
            && self.exists == other.exists
            && self.contents == other.contents
            && self.oversize == other.oversize
            && self.descendants == other.descendants
            && self.descendants_incomplete == other.descendants_incomplete
            && self.links == other.links
            && self.descendants_unlisted == other.descendants_unlisted
            && self.executable == other.executable
            && self.modified_ns == other.modified_ns
            && self.followed == other.followed
    }
}
