//! Complete, bounded listings of a directory's entries for the engine's
//! selection expansion.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};

use nah_proto::ctx::AbsolutePath;
use nah_proto::effinterp_proto::{
    ListedEntry, ListingFact, MAX_LISTING_DEPTH, MAX_LISTING_ENTRIES, MAX_OBSERVATION_PATH_BYTES,
    ObservationRefusal, PathKind,
};
use nah_proto::observation::{self, Observed};

use crate::directory_entries::{DirectoryEntry, entry_vanished, read_directory};
use crate::io_paths::is_reparse_point;
use crate::path_facts::observe_path;

/// The directories one decision's listings read whole, by real path, with
/// each entry's type. A `find` has the engine list the tree it searches and
/// then a walk observe the descendants it deletes: the walk takes each
/// directory the listing read from here rather than read it again.
/// Clones share one store.
#[derive(Clone, Default)]
pub struct DecisionListings(Arc<Mutex<HashMap<PathBuf, Arc<[DirectoryEntry]>>>>);

impl DecisionListings {
    pub(crate) fn get(&self, directory: &Path) -> Option<Arc<[DirectoryEntry]>> {
        self.lock().get(directory).cloned()
    }

    fn insert(&self, directory: PathBuf, entries: Arc<[DirectoryEntry]>) {
        self.lock().insert(directory, entries);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<PathBuf, Arc<[DirectoryEntry]>>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Every entry beneath the directory `requested` names, down to `depth`
/// components below it, following its final component and nothing beneath
/// it. The answer is complete or refused: an
/// entry the walk cannot read or name, or a tree past the listing bounds,
/// refuses the whole listing rather than omitting what it could not see.
///
/// An entry another process removes while the walk runs, named by a read of
/// its directory and gone when the walk looks at it or reads it in turn, is
/// absent rather than a refusal (`entry_vanished`).
///
/// Each directory read whole, every entry of it read, is left in
/// `listings`, whether or not the listing is then refused.
pub fn observe_listing(
    cwd: &AbsolutePath,
    requested: &str,
    depth: Option<u32>,
    listings: &DecisionListings,
) -> Result<ListingFact, ObservationRefusal> {
    let root = match observe_path(cwd, requested) {
        Observed::Ok { value } => value,
        Observed::Error { .. } => return Err(ObservationRefusal::Unobserved),
    };
    let directory = match (root.kind(), root.target_kind(), root.realpath()) {
        (observation::PathKind::Directory, _, Some(realpath))
        | (
            observation::PathKind::Symlink,
            Some(observation::PathKind::Directory),
            Some(realpath),
        ) => realpath.clone(),
        (_, _, None) => return Err(ObservationRefusal::Unobserved),
        _ => return Err(ObservationRefusal::Unsupported),
    };
    let mut entries = Vec::new();
    let mut pending = vec![(PathBuf::from(directory.as_str()), String::new(), 0)];
    let asked = depth;
    while let Some((physical, relative, depth)) = pending.pop() {
        // The directory is read no further than one entry past the listing
        // limit, which that entry then exceeds below.
        let remaining = AtomicUsize::new(MAX_LISTING_ENTRIES - entries.len() + 1);
        let listed = match read_directory(&physical, &remaining, &|| false, None) {
            Ok(listed) => listed,
            // A directory below the root that was removed after its parent
            // was read holds nothing, and is no entry either.
            Err(error) if entry_vanished(&error) && !relative.is_empty() => {
                entries.retain(|entry: &ListedEntry| entry.path != relative);
                continue;
            }
            Err(_) => return Err(ObservationRefusal::Unobserved),
        };
        if listed.whole && listed.entries.iter().all(Result::is_ok) {
            listings.insert(
                physical.clone(),
                listed.entries.iter().flatten().cloned().collect(),
            );
        }
        for entry in listed.entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) if entry_vanished(&error) => continue,
                Err(_) => return Err(ObservationRefusal::Unobserved),
            };
            let entry_path = physical.join(&entry.name);
            let name = entry
                .name
                .into_string()
                .map_err(|_| ObservationRefusal::Unobserved)?;
            let path = if relative.is_empty() {
                name
            } else {
                format!("{relative}/{name}")
            };
            if depth + 1 > MAX_LISTING_DEPTH {
                return Err(limit("max_listing_depth"));
            }
            if entries.len() == MAX_LISTING_ENTRIES {
                return Err(limit("max_listing_entries"));
            }
            if directory.as_str().len() + 1 + path.len() > MAX_OBSERVATION_PATH_BYTES {
                return Err(limit("max_observation_path_bytes"));
            }
            let metadata = match fs::symlink_metadata(&entry_path) {
                Ok(metadata) => metadata,
                Err(error) if entry_vanished(&error) => continue,
                Err(_) => return Err(ObservationRefusal::Unobserved),
            };
            // A reparse point can redirect beneath the directory to anywhere.
            if is_reparse_point(&metadata) {
                return Err(ObservationRefusal::Ambiguous);
            }
            let kind = entry_kind(&metadata.file_type());
            // An unbounded walk descends everywhere, so a tree past the
            // depth limit is refused above rather than cut short.
            if kind == PathKind::Directory && asked.is_none_or(|asked| depth + 1 < asked as usize) {
                pending.push((entry_path, path.clone(), depth + 1));
            }
            entries.push(ListedEntry { path, kind });
        }
    }
    entries.sort();
    Ok(ListingFact {
        directory: directory.as_str().to_owned(),
        entries,
    })
}

fn limit(name: &str) -> ObservationRefusal {
    ObservationRefusal::Limit { limit: name.into() }
}

fn entry_kind(file_type: &fs::FileType) -> PathKind {
    if file_type.is_symlink() {
        return PathKind::Symlink;
    }
    if file_type.is_file() {
        return PathKind::File;
    }
    if file_type.is_dir() {
        return PathKind::Directory;
    }
    #[cfg(unix)]
    if std::os::unix::fs::FileTypeExt::is_fifo(file_type) {
        return PathKind::Fifo;
    }
    PathKind::Other
}
