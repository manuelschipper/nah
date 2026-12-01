//! Whether a Git repository lies below a directory a recursive delete takes.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use nah_proto::observation::{
    NestedRepositoryObservation, ObservationFailure, Observed, PathKind, PathObservation,
};

use crate::descendants::DescendantBudget;
use crate::directory_entries::{EntryKind, Listed, entry_vanished, passed};
use crate::ignored_entries::Listings;

/// Searches below the directory `path`, at any depth, for an entry named
/// `.git` as the filesystem looks it up, of any kind, without following
/// links, as `rm -r` does not. Every entry listed is charged to `budget`, which also
/// bounds how deep the search goes: each level takes an entry. The search
/// answers `Absent` only once it has listed every directory below `path`:
/// running out of budget, reaching `deadline`, or an entry or directory it
/// cannot read (on macOS, a dataless File Provider item, which
/// `read_directory` refuses to open) leaves it unavailable unless a marker
/// turned up anyway. A directory `listings` holds is not read again.
pub(crate) fn observe_nested_repository(
    path: &Observed<PathObservation>,
    budget: &mut DescendantBudget,
    deadline: Option<Instant>,
    searches: &mut NestedSearches,
    listings: &Listings,
) -> Observed<NestedRepositoryObservation> {
    let unavailable = Observed::Error {
        error: ObservationFailure::Unavailable,
    };
    let path = match path {
        Observed::Ok { value } => value,
        Observed::Error { error } => return Observed::Error { error: *error },
    };
    match path.kind() {
        PathKind::Directory => {}
        // `rm -r link/` empties the directory the link leads to.
        PathKind::Symlink => return unavailable,
        PathKind::Missing | PathKind::File | PathKind::Fifo | PathKind::Other => {
            return Observed::Ok {
                value: NestedRepositoryObservation::Absent,
            };
        }
    }
    let root = PathBuf::from(path.realpath().unwrap_or_else(|| path.resolved()).as_str());
    match repository_below(root, budget, deadline, searches, listings) {
        Some(true) => Observed::Ok {
            value: NestedRepositoryObservation::Found,
        },
        Some(false) => Observed::Ok {
            value: NestedRepositoryObservation::Absent,
        },
        None => unavailable,
    }
}

/// The searches for a repository one decision made, by the directory each
/// searched below, so a later search of the same directory, such as the
/// one a recursive delete asks after Git's own check of the folder, lists
/// nothing again where it would answer as the earlier one did.
#[derive(Default)]
pub(crate) struct NestedSearches(BTreeMap<PathBuf, NestedSearch>);

/// What one search found, the entries it could list and those it listed.
struct NestedSearch {
    found: Option<bool>,
    budget: usize,
    listed: usize,
}

impl NestedSearches {
    /// What a search below `root` drawing on `budget` answers, from an
    /// earlier search that settles it, charging `budget` what the search
    /// would list. A search lists the same entries in the same order each
    /// time: one that ended within its budget ends the same way with as
    /// many entries or more, and one its budget cut short is cut short by
    /// a budget no larger.
    fn answer(&self, root: &PathBuf, budget: &mut DescendantBudget) -> Option<Option<bool>> {
        let earlier = self.0.get(root)?;
        if earlier.found.is_some() || earlier.listed < earlier.budget {
            (budget.entries >= earlier.listed).then(|| {
                budget.entries -= earlier.listed;
                earlier.found
            })
        } else {
            (budget.entries <= earlier.budget).then(|| {
                budget.entries = 0;
                None
            })
        }
    }
}

/// The search of `observe_nested_repository` below the directory `root`:
/// whether it found a `.git` entry, or `None` where it could not list
/// every directory below `root`. A search `searches` settles lists
/// nothing; one the deadline did not cut short is kept there. A directory
/// `listings` holds is taken from there, charged to `budget` as a read.
pub(crate) fn repository_below(
    root: PathBuf,
    budget: &mut DescendantBudget,
    deadline: Option<Instant>,
    searches: &mut NestedSearches,
    listings: &Listings,
) -> Option<bool> {
    if !passed(deadline)
        && let Some(found) = searches.answer(&root, budget)
    {
        return found;
    }
    let given = budget.entries;
    let remaining = AtomicUsize::new(budget.entries);
    let expired = || passed(deadline);
    let mut complete = true;
    let mut pending = vec![root.clone()];
    let found = 'search: loop {
        let Some(directory) = pending.pop() else {
            break false;
        };
        let entries = match listings.read_directory(&directory, &remaining, &expired, deadline) {
            Ok(Listed { entries, whole }) => {
                complete &= whole;
                entries
            }
            // A directory removed after its parent's read holds no `.git`.
            Err(error) if directory != root && entry_vanished(&error) => continue,
            Err(_) => {
                complete = false;
                continue;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) if entry_vanished(&error) => continue,
                Err(_) => {
                    complete = false;
                    continue;
                }
            };
            if entry.name == ".git" {
                break 'search true;
            }
            if entry.name.eq_ignore_ascii_case(".git") {
                // Git looks up the lowercase name. Test that spelling on
                // this directory's filesystem without following a link.
                match fs::symlink_metadata(directory.join(".git")) {
                    Ok(_) => break 'search true,
                    Err(error) if error.kind() == ErrorKind::NotFound => {}
                    Err(_) => complete = false,
                }
            }
            if entry.kind == EntryKind::Directory {
                pending.push(directory.join(&entry.name));
            }
        }
        // A listing cut short by the budget or the deadline leaves no
        // budget or time for the rest of the search either.
        if !complete && (remaining.load(Ordering::Relaxed) == 0 || expired()) {
            break false;
        }
    };
    budget.entries = remaining.load(Ordering::Relaxed);
    let found = (found || complete).then_some(found);
    if !expired() {
        searches.0.insert(
            root,
            NestedSearch {
                found,
                budget: given,
                listed: given - budget.entries,
            },
        );
    }
    found
}
