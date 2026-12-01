use std::collections::BTreeSet;
use std::path::Path;

use nah_observe::session_reads::MAX_SESSION_FILE_BYTES;
use nah_proto::effinterp_proto::content_digest;
use nah_proto::labels::lexical_path::join_lexical_path;
use nah_proto::observation::PathKind;

use crate::session_memory::world::{DIGEST, TEXT, World};
use crate::supplied_state::{DeclaredPath, ObservationFixture};

use super::edits;
use super::unobserved::{UnobservedLog, record_unobserved};

/// Session memory's world over one supplied state; `None` supplies
/// nothing. Each answer it cannot give is noted and answered as the live
/// read answers when it fails.
pub(super) struct SuppliedWorld<'a> {
    pub(super) state: Option<&'a ObservationFixture>,
    pub(super) log: &'a UnobservedLog,
}

impl SuppliedWorld<'_> {
    fn unobserved(&self, question: &'static str, subject: &str) {
        record_unobserved(self.log, question, subject, "session-memory");
    }

    fn path(&self, path: &str) -> Option<DeclaredPath<'_>> {
        self.state?.declared_path(path)
    }

    /// The entry at `path`, with a link followed to what it reaches.
    fn target(&self, path: &str) -> Option<DeclaredPath<'_>> {
        let entry = self.path(path)?;
        match entry.kind {
            PathKind::Symlink => self.path(entry.realpath?),
            _ => Some(entry),
        }
    }

    /// What `path` held, as the edit facts read it.
    pub(super) fn prior(&self, path: &str) -> edits::Prior {
        match self.target(path) {
            Some(DeclaredPath {
                kind: PathKind::Missing,
                ..
            }) => edits::Prior::Absent,
            Some(DeclaredPath {
                kind: PathKind::File,
                contents: Some(contents),
                ..
            }) => edits::Prior::Known(contents.to_owned()),
            _ => edits::Prior::Unobserved,
        }
    }

    /// The path below the top level of the repository that holds it.
    fn in_repository<'s>(
        &'s self,
        path: &str,
    ) -> Option<(crate::supplied_state::DeclaredRepository<'s>, String)> {
        let repository = self.state?.repository_holding(path)?;
        let relative = path
            .strip_prefix(repository.top_level)?
            .trim_start_matches('/')
            .to_owned();
        Some((repository, relative))
    }
}

impl World for SuppliedWorld<'_> {
    fn deadline(&self) -> Option<std::time::Instant> {
        None
    }

    fn digest(&self, path: &str) -> Option<String> {
        let Some(entry) = self.target(path) else {
            self.unobserved(DIGEST, path);
            return None;
        };
        match (entry.kind, entry.contents) {
            (PathKind::File, Some(contents)) => (contents.len() as u64 <= MAX_SESSION_FILE_BYTES)
                .then(|| content_digest(contents.as_bytes())),
            (PathKind::File, None) => {
                self.unobserved(DIGEST, path);
                None
            }
            _ => None,
        }
    }

    fn text(&self, path: &str) -> Result<String, std::io::ErrorKind> {
        let Some(entry) = self.target(path) else {
            self.unobserved(TEXT, path);
            return Err(std::io::ErrorKind::Other);
        };
        match (entry.kind, entry.contents) {
            (PathKind::Missing, _) => Err(std::io::ErrorKind::NotFound),
            (PathKind::File, Some(contents)) if contents.len() as u64 <= MAX_SESSION_FILE_BYTES => {
                Ok(contents.to_owned())
            }
            (PathKind::File, None) => {
                self.unobserved(TEXT, path);
                Err(std::io::ErrorKind::Other)
            }
            _ => Err(std::io::ErrorKind::Other),
        }
    }

    fn canonical(&self, path: &str) -> String {
        let full = Path::new(path);
        let resolve = |ancestor: &Path, base: &str| {
            let rest = full.strip_prefix(ancestor).expect("an ancestor prefixes");
            if rest.as_os_str().is_empty() {
                base.to_owned()
            } else {
                // The supplied state describes its own platform, not the
                // platform running the replay.
                join_lexical_path(
                    base,
                    rest.to_str().expect("a suffix of a UTF-8 path"),
                    self.state.expect("a declared entry has state").platform(),
                )
            }
        };
        // An undeclared ancestor passed on the way up may be a link.
        let mut passed = false;
        for ancestor in full.ancestors() {
            let Some(spelled) = ancestor.to_str().filter(|spelled| !spelled.is_empty()) else {
                continue;
            };
            match self.path(spelled) {
                // A missing path's recorded identity is the answer itself.
                Some(DeclaredPath {
                    kind: PathKind::Missing,
                    followed: Some(followed),
                    ..
                }) => {
                    if passed {
                        self.unobserved("canonical", path);
                    }
                    return resolve(ancestor, followed);
                }
                Some(entry) if entry.kind != PathKind::Missing => {
                    if passed {
                        self.unobserved("canonical", path);
                    }
                    return resolve(ancestor, entry.realpath.unwrap_or(entry.resolved));
                }
                Some(_) => {}
                None => passed = true,
            }
        }
        self.unobserved("canonical", path);
        path.to_owned()
    }

    fn is_dir(&self, path: &str) -> bool {
        match self.target(path) {
            Some(entry) => entry.kind == PathKind::Directory,
            None => {
                self.unobserved("kind", path);
                false
            }
        }
    }

    fn modified_ns(&self, path: &str) -> Option<u128> {
        let Some(entry) = self.target(path) else {
            self.unobserved("modified", path);
            return None;
        };
        if entry.kind == PathKind::Missing {
            return None;
        }
        if entry.modified_ns.is_none() {
            self.unobserved("modified", path);
        }
        entry.modified_ns.map(u128::from)
    }

    fn env(&self, name: &str) -> Option<String> {
        match self.state.and_then(|state| state.declared_env(name)) {
            Some(value) => value.map(str::to_owned),
            None => {
                self.unobserved("env", name);
                None
            }
        }
    }

    fn git_check_ignore(&self, _folder: &str, path: &str) -> Option<bool> {
        let Some((repository, relative)) = self.in_repository(path) else {
            self.unobserved("git-ignored", path);
            return None;
        };
        Some(repository.ignored.iter().any(|entry| {
            relative == entry.trim_end_matches('/')
                || entry.ends_with('/') && relative.starts_with(entry.as_str())
        }))
    }

    fn git_tracked(&self, _worktree: &str, path: &str) -> Option<bool> {
        let Some((index, relative)) = self
            .in_repository(path)
            .and_then(|(repository, relative)| Some((repository.index?, relative)))
        else {
            self.unobserved("git-tracked", path);
            return None;
        };
        let folder = format!("{relative}/");
        Some(
            index.contains_key(&relative)
                || index.keys().any(|tracked| tracked.starts_with(&folder)),
        )
    }

    fn index_holds_label(
        &self,
        _worktree: &str,
        path: &str,
        label_digests: &BTreeSet<String>,
    ) -> bool {
        let Some((repository, relative)) = self.in_repository(path) else {
            self.unobserved("git-index", path);
            return false;
        };
        let Some(index) = repository.index else {
            self.unobserved("git-index", path);
            return false;
        };
        let Some(staged) = index.get(&relative) else {
            return false;
        };
        match repository.head {
            Some(head) if head.get(&relative) == Some(staged) => return false,
            Some(_) => {}
            None => self.unobserved("git-index", path),
        }
        self.digest(path).as_ref() == Some(staged) || label_digests.contains(staged)
    }

    fn running_commands(&self) -> Option<String> {
        let commands = self.state.and_then(ObservationFixture::declared_processes);
        if commands.is_none() {
            self.unobserved("processes", "");
        }
        commands.map(|commands| commands.join("\n"))
    }

    fn crontab(&self) -> Option<String> {
        match self.state.and_then(ObservationFixture::declared_crontab) {
            Some(crontab) => Some(crontab.unwrap_or_default().to_owned()),
            None => {
                self.unobserved("crontab", "");
                None
            }
        }
    }
}

#[cfg(test)]
mod tests;
