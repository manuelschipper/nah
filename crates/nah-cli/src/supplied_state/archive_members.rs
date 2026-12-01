use nah_proto::ctx::AbsolutePath;
use nah_proto::labels::lexical_path::same_path;
use nah_proto::observation::{ArchiveMember, ObservationFailure, Observed, PathKind};
use serde::Deserialize;

use super::ObservationFixture;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ArchiveFixture {
    archive: String,
    /// Whether the archive is a ZIP file, which alone answers a ZIP-only query.
    #[serde(default)]
    zip: bool,
    members: Vec<nah_proto::observation::ArchiveMember>,
}

impl ObservationFixture {
    /// Entries supplied beneath a tar source. A complete inventory still
    /// describes only regular files, so archive directory entries can be
    /// known without establishing the whole archive listing.
    pub(crate) fn archive_source_paths(&self, path: &str) -> Option<Vec<&str>> {
        let root = self.paths.iter().find(|entry| entry.resolved == path)?;
        if root.realpath.as_deref() != Some(path)
            || !matches!(root.kind, PathKind::File | PathKind::Directory)
        {
            return None;
        }
        let mut paths = std::collections::BTreeSet::from([root.resolved.as_str()]);
        if root.kind == PathKind::Directory {
            let under = |candidate: &str| {
                candidate != path
                    && nah_proto::labels::lexically_contains(path, candidate, self.platform())
            };
            if let Some((_, files)) = root.complete_inventory() {
                paths.extend(files.iter().map(String::as_str).filter(|file| under(file)));
            }
            paths.extend(
                self.paths
                    .iter()
                    .filter(|entry| {
                        matches!(entry.kind, PathKind::File | PathKind::Directory)
                            && entry.realpath.as_deref() == Some(entry.resolved.as_str())
                            && under(&entry.resolved)
                    })
                    .map(|entry| entry.resolved.as_str()),
            );
        }
        Some(paths.into_iter().collect())
    }

    /// A complete inventory can establish absence only for regular archive source entries.
    pub(crate) fn archive_source_has_entry(
        &self,
        directory: &str,
        path: &str,
        regular: bool,
    ) -> Option<bool> {
        if let Some(entry) = self.declared_path(path) {
            return Some(entry.kind != PathKind::Missing);
        }
        let root = self
            .paths
            .iter()
            .find(|entry| entry.resolved == directory)?;
        let (identity, files) = root.complete_inventory()?;
        if identity != directory {
            return None;
        }
        if files
            .iter()
            .any(|file| nah_proto::labels::lexically_contains(path, file, self.platform()))
        {
            return Some(true);
        }
        regular.then_some(false)
    }

    /// A ZIP-only query requires the fixture to declare the archive's format.
    pub(super) fn observe_fixture_archive_members(
        &self,
        archive: &AbsolutePath,
        zip_only: bool,
    ) -> Observed<Vec<ArchiveMember>> {
        match self.archives.iter().find(|fixture| {
            same_path(&fixture.archive, archive.as_str(), self.platform)
                && (fixture.zip || !zip_only)
        }) {
            Some(fixture) => Observed::Ok {
                value: fixture.members.clone(),
            },
            None => Observed::Error {
                error: ObservationFailure::Unavailable,
            },
        }
    }
}
