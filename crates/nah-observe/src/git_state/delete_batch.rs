//! Shared Git readings for independent absolute recursive-delete selections.

use super::clean_untracked::{
    clean_loses_untracked, rebuildable_directory_candidate, untracked_listing_args,
};
use super::restore::{head_working_copies_match, tree_revision};
use super::{
    GIT_STATE_OUTPUT_MAX_BYTES, INDEX_MAX_BYTES, RepositoryGit, RepositoryProbe,
    filter_drivers_disabled, git_exit_and_output, git_state_environment_unbound, stash_reached,
};
#[cfg(unix)]
use crate::io_paths::{canonical_absolute, dataless};
use crate::roots::GitWait;
use nah_proto::observation::{
    GitCleanIgnored, GitRestoreSource, GitStateObservation, ObservationFailure, ObservationQuery,
    Observed,
};
use std::collections::BTreeMap;
#[cfg(unix)]
use std::fs;
use std::path::Path;

#[derive(Clone, Copy)]
struct DeleteSelection<'a> {
    query: &'a ObservationQuery,
    pathspec: &'a str,
    path: &'a str,
    relative: &'a str,
    reads_untracked: bool,
}

/// Batch only the absolute, literal, case-insensitive HEAD selections used
/// for host recursive deletes. More general Git pathspecs are interpreted
/// in their own command's directory by the ordinary Git state reader.
pub(crate) fn observe_delete_batches(
    queries: &[ObservationQuery],
    git: &Path,
    wait: GitWait,
    cached: &mut BTreeMap<String, (ObservationQuery, Observed<GitStateObservation>)>,
    last_probe: &mut Option<RepositoryProbe>,
    searches: &mut crate::nested_repository::NestedSearches,
    listings: &crate::ignored_entries::Listings,
) {
    if wait.timeout().is_zero()
        || [
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_SYSTEM",
            "HOME",
            "XDG_CONFIG_HOME",
        ]
        .iter()
        .any(|name| {
            std::env::var_os(name)
                .is_some_and(|value| !value.is_empty() && !Path::new(&value).is_absolute())
        })
    {
        return;
    }
    let mut repositories = BTreeMap::<&str, Vec<DeleteSelection<'_>>>::new();
    for query in queries {
        let ObservationQuery::GitState {
            key,
            requested,
            repository,
            filesystem_delete,
            pathspecs,
            pathspec_options,
            requires_no_replace_refs: false,
            restores: Some(GitRestoreSource::Tree(revision)),
            untracked,
            inspect_history: false,
            head_targets,
            deleted_refs,
            revisions,
            ..
        } = query
        else {
            continue;
        };
        if !repository.is_default()
            || git_state_environment_unbound(repository, *filesystem_delete, false)
            || !matches!(untracked, None | Some(GitCleanIgnored::Also))
            || revision != "HEAD"
            || !pathspec_options.is_empty()
            || !head_targets.is_empty()
            || !deleted_refs.is_empty()
            || !revisions.is_empty()
            || cached.get(key).is_some_and(|(asked, _)| asked == query)
        {
            continue;
        }
        let [pathspec] = pathspecs.as_slice() else {
            continue;
        };
        let Some(path) = pathspec.strip_prefix(":(literal,icase)") else {
            continue;
        };
        if !path.is_ascii()
            || !Path::new(path).is_absolute()
            || Path::new(path).parent() != Some(Path::new(requested))
        {
            continue;
        }
        let reads_untracked = untracked.is_some();
        if wait.timeout().is_zero() {
            break;
        }
        let root = match common_repository_candidate(requested) {
            RepositoryCandidate::Root(root) => root,
            RepositoryCandidate::Absent => {
                cached.insert(
                    query.key().to_owned(),
                    (
                        query.clone(),
                        Observed::Error {
                            error: ObservationFailure::Unavailable,
                        },
                    ),
                );
                continue;
            }
            RepositoryCandidate::Uncertain => continue,
        };
        let Ok(relative) = Path::new(path).strip_prefix(root) else {
            continue;
        };
        let Some(relative) = relative.to_str().filter(|path| !path.is_empty()) else {
            continue;
        };
        if !super::restore::spelled_as_listed(Path::new(root), Path::new(path)) {
            continue;
        }
        repositories.entry(root).or_default().push(DeleteSelection {
            query,
            pathspec,
            path,
            relative,
            reads_untracked,
        });
    }
    for (root, selections) in repositories {
        if wait.timeout().is_zero() {
            break;
        }
        // A joint read may be too large, or a path Git cannot accept may
        // make the entire listing unavailable. No per-path fact is derived
        // from a failed batch; the scoped reader still decides those queries.
        if let Ok(states) =
            observe_repository_deletes(git, root, &selections, wait, last_probe, searches, listings)
        {
            for (selection, state) in selections.into_iter().zip(states) {
                cached.insert(
                    selection.query.key().to_owned(),
                    (selection.query.clone(), state),
                );
            }
        }
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
enum RepositoryCandidate<'a> {
    Root(&'a str),
    Absent,
    Uncertain,
}

/// A directory can share discovery at its nearest .git only when nothing
/// between it and that marker could change Git's repository search. If the
/// whole search sees neither a .git nor a possible bare repository, there is
/// no work tree to observe.
#[cfg(unix)]
fn common_repository_candidate(directory: &str) -> RepositoryCandidate<'_> {
    use RepositoryCandidate::{Absent, Root, Uncertain};
    use std::os::unix::fs::MetadataExt;
    let mut directory = Path::new(directory);
    let device = loop {
        match fs::symlink_metadata(directory) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let Some(parent) = directory.parent() else {
                    return Uncertain;
                };
                directory = parent;
            }
            Ok(metadata) if metadata.is_dir() && !dataless(directory, &metadata) => {
                break metadata.dev();
            }
            _ => return Uncertain,
        }
    };
    for ancestor in directory.ancestors() {
        let Ok(metadata) = fs::symlink_metadata(ancestor) else {
            return Uncertain;
        };
        if !metadata.is_dir() || dataless(ancestor, &metadata) {
            return Uncertain;
        }
        // Git does not cross device boundaries during repository discovery.
        if metadata.dev() != device {
            return Absent;
        }
        let marker = ancestor.join(".git");
        match fs::symlink_metadata(&marker) {
            Ok(metadata)
                if (metadata.is_dir() || metadata.is_file()) && !dataless(&marker, &metadata) =>
            {
                if canonical_absolute(directory)
                    .is_ok_and(|canonical| Some(canonical.as_str()) == directory.to_str())
                    && let Some(root) = ancestor.to_str()
                {
                    return Root(root);
                }
                return Uncertain;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Uncertain,
        }
        // A bare repository or a Git directory itself may have no .git.
        if !fs::symlink_metadata(ancestor.join("HEAD"))
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return Uncertain;
        }
    }
    Absent
}

#[cfg(not(unix))]
fn common_repository_candidate(_directory: &str) -> RepositoryCandidate<'_> {
    RepositoryCandidate::Uncertain
}

/// Git has already selected these rows with the union of the literal icase
/// pathspecs. Attribute each row to every selection that contains it.
fn selected_by(selection: &[u8], path: &[u8]) -> bool {
    path.get(..selection.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(selection))
        && (path.len() == selection.len() || path.get(selection.len()) == Some(&b'/'))
}

fn partition_listing(
    bytes: &[u8],
    selections: &[DeleteSelection<'_>],
    index: bool,
) -> Result<Vec<Vec<u8>>, ObservationFailure> {
    let mut groups = vec![Vec::new(); selections.len()];
    for row in bytes.split(|byte| *byte == 0).filter(|row| !row.is_empty()) {
        let path = if index {
            let tab = row
                .iter()
                .position(|byte| *byte == b'\t')
                .ok_or(ObservationFailure::Unavailable)?;
            &row[tab + 1..]
        } else {
            row
        };
        let mut matched = false;
        for (i, selection) in selections
            .iter()
            .enumerate()
            .filter(|(_, selection)| selected_by(selection.relative.as_bytes(), path))
        {
            // ls-files from a subdirectory uses its exact prefix; do not infer
            // its answer from a root-level listing with another prefix spelling.
            if let Some((parent, _)) = selection.relative.rsplit_once('/')
                && (!path.starts_with(parent.as_bytes()) || path.get(parent.len()) != Some(&b'/'))
            {
                return Err(ObservationFailure::Unavailable);
            }
            matched = true;
            groups[i].extend_from_slice(row);
            groups[i].push(0);
        }
        if !matched {
            return Err(ObservationFailure::Unavailable);
        }
    }
    Ok(groups)
}

/// Git can collapse a completely untracked parent to one directory entry
/// when listing from the top level. The original selection lists from its
/// own parent instead; only those selections need that narrower listing.
fn partition_untracked_listing(
    bytes: &[u8],
    selections: &[DeleteSelection<'_>],
) -> Result<Vec<Option<Vec<u8>>>, ObservationFailure> {
    let mut exact_rows = Vec::new();
    let mut collapsed = vec![false; selections.len()];
    for row in bytes.split(|byte| *byte == 0).filter(|row| !row.is_empty()) {
        let mut contains_selection = false;
        let folder = row.strip_suffix(b"/").unwrap_or(row);
        for (i, selection) in selections.iter().enumerate() {
            if folder.len() < selection.relative.len()
                && selected_by(folder, selection.relative.as_bytes())
            {
                collapsed[i] = true;
                contains_selection = true;
            }
        }
        if !contains_selection {
            exact_rows.extend_from_slice(row);
            exact_rows.push(0);
        }
    }
    Ok(partition_listing(&exact_rows, selections, false)?
        .into_iter()
        .zip(collapsed)
        .map(|(group, collapsed)| (!collapsed).then_some(group))
        .collect())
}

fn observe_repository_deletes(
    git: &Path,
    root: &str,
    selections: &[DeleteSelection<'_>],
    wait: GitWait,
    last_probe: &mut Option<RepositoryProbe>,
    searches: &mut crate::nested_repository::NestedSearches,
    listings: &crate::ignored_entries::Listings,
) -> Result<Vec<Observed<GitStateObservation>>, ObservationFailure> {
    let (top, stash_tip, filters) = std::thread::scope(|scope| {
        let filters =
            scope.spawn(|| filter_drivers_disabled(&RepositoryGit::ordinary(git), root, wait));
        let probe = RepositoryProbe::read(last_probe, &RepositoryGit::ordinary(git), root, wait)?;
        let (top, stash_tip, _) = probe
            .worktree_and_stash_tip()
            .ok_or(ObservationFailure::Unavailable)?;
        Ok::<_, ObservationFailure>((top, stash_tip, filters.join().unwrap()?))
    })?;
    if top.as_str() != root {
        return Err(ObservationFailure::Unavailable);
    }
    let mut global = vec!["--no-optional-locks", "-c", "diff.relative=false"];
    global.extend(filters.iter().map(String::as_str));
    let read = |words: &[&str], maximum, selections: &[DeleteSelection<'_>]| {
        let mut args = global.clone();
        args.extend(words);
        args.push("--");
        args.extend(selections.iter().map(|selection| selection.pathspec));
        let (Some(0), bytes) = git_exit_and_output(git, root, &args, maximum, wait, &[])? else {
            return Err(ObservationFailure::Unavailable);
        };
        Ok(bytes)
    };
    // These independent plumbing reads all use the same selection and wait
    // budget. Run them together instead of paying a serial process startup
    // cost for each view of the repository.
    let mut ignore_input = Vec::new();
    for selected in selections {
        if selected.reads_untracked {
            if rebuildable_directory_candidate(root, selected.path) {
                ignore_input.extend(selected.path.bytes().chain([0]));
            }
            if let Some(parent) = Path::new(selected.path)
                .parent()
                .filter(|parent| *parent != Path::new(root))
                .and_then(Path::to_str)
            {
                ignore_input.extend(parent.bytes().chain([0]));
            }
        }
    }
    let (index, untracked, ignored, ignored_paths, diffs) = std::thread::scope(|scope| {
        let index = scope.spawn(|| {
            read(
                &["ls-files", "--full-name", "-v", "-s", "-z"],
                INDEX_MAX_BYTES,
                selections,
            )
        });
        let read_untracked = |words: &[&str]| {
            let leaves = selections
                .iter()
                .enumerate()
                .filter(|(_, selection)| {
                    selection.reads_untracked
                        && !selections.iter().any(|other| {
                            other.reads_untracked
                                && selection.relative.len() < other.relative.len()
                                && selected_by(
                                    selection.relative.as_bytes(),
                                    other.relative.as_bytes(),
                                )
                        })
                })
                .collect::<Vec<_>>();
            let mut groups = vec![None; selections.len()];
            if !leaves.is_empty() {
                let leaf_selections = leaves
                    .iter()
                    .map(|(_, selection)| **selection)
                    .collect::<Vec<_>>();
                let bytes = read(words, GIT_STATE_OUTPUT_MAX_BYTES, &leaf_selections)?;
                for ((i, _), group) in leaves
                    .into_iter()
                    .zip(partition_untracked_listing(&bytes, &leaf_selections)?)
                {
                    groups[i] = group;
                }
            }
            Ok::<_, ObservationFailure>(groups)
        };
        let untracked = scope.spawn(move || read_untracked(&untracked_listing_args(false, true)));
        let ignored = scope.spawn(move || read_untracked(&untracked_listing_args(true, true)));
        let ignored_paths = scope.spawn(|| {
            if ignore_input.is_empty() {
                return Ok(Vec::new());
            }
            match git_exit_and_output(
                git,
                root,
                &["check-ignore", "-z", "--stdin"],
                GIT_STATE_OUTPUT_MAX_BYTES,
                wait,
                &ignore_input,
            ) {
                Ok((Some(0 | 1), paths)) => Ok(paths),
                _ => Err(ObservationFailure::Unavailable),
            }
        });
        // HEAD is a fixed tree-ish, not a caller-supplied revision. The
        // diff can resolve it directly; a failed read must distinguish
        // an unavailable HEAD from an unanswerable joint path selection.
        let diffs = scope.spawn(|| {
            let changed = read(
                &[
                    "diff-index",
                    "--cached",
                    "--name-only",
                    "-z",
                    "--no-renames",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--ignore-submodules=none",
                    "HEAD",
                ],
                INDEX_MAX_BYTES,
                selections,
            );
            match changed {
                Ok(changed) => Ok(Ok(partition_listing(&changed, selections, false)?)),
                Err(error) => {
                    match tree_revision(&RepositoryGit::ordinary(git), root, "HEAD", wait) {
                        Ok(_) => Err(error),
                        Err(error) => Ok(Err(error)),
                    }
                }
            }
        });
        Ok::<_, ObservationFailure>((
            partition_listing(&index.join().unwrap()?, selections, true)?,
            untracked.join().unwrap()?,
            ignored.join().unwrap()?,
            ignored_paths.join().unwrap()?,
            diffs.join().unwrap()?,
        ))
    })?;
    let copies_match =
        head_working_copies_match(&index, &global, &RepositoryGit::ordinary(git), root, wait)?;
    let restores = copies_match
        .into_iter()
        .enumerate()
        .map(|(i, matches)| {
            if !matches {
                Ok(false)
            } else {
                diffs
                    .as_ref()
                    .map(|diffs| diffs[i].is_empty())
                    .map_err(|error| *error)
            }
        })
        .collect::<Vec<_>>();
    let reached = stash_tip
        .as_ref()
        .and_then(|tip| stash_reached(&RepositoryGit::ordinary(git), root, tip, wait));
    let mut states = Vec::new();
    for (i, selected) in selections.iter().enumerate() {
        let ignored_directory = selected.reads_untracked
            && index[i].is_empty()
            && restores[i] != Ok(false)
            && rebuildable_directory_candidate(root, selected.path)
            && ignored_paths
                .split(|byte| *byte == 0)
                .any(|path| path == selected.path.as_bytes());
        let mut state = GitStateObservation::new(top.clone(), stash_tip.is_some())
            .with_index_has_entries(!index[i].is_empty());
        match restores[i] {
            Ok(nothing) => state = state.with_restores_nothing(nothing),
            Err(error) if !ignored_directory => {
                states.push(Observed::Error { error });
                continue;
            }
            Err(_) => {}
        }
        if ignored_directory {
            state = state.with_ignored_untracked_directory();
        }
        if selected.reads_untracked {
            // A listing from the root can collapse an ignored ancestor or
            // omit an entry beneath it. A broad selection also collapses
            // directories differently from the leaf selections. Read those
            // selections in exactly their own directory and pathspec mode.
            let parent_ignored = Path::new(selected.path)
                .parent()
                .and_then(Path::to_str)
                .is_some_and(|parent| {
                    ignored_paths
                        .split(|byte| *byte == 0)
                        .any(|path| path == parent.as_bytes())
                });
            let scoped = parent_ignored || untracked[i].is_none() || ignored[i].is_none();
            let run_in = if scoped {
                Path::new(selected.path)
                    .ancestors()
                    .skip(1)
                    .find(|folder| folder.is_dir())
                    .and_then(Path::to_str)
                    .ok_or(ObservationFailure::Unavailable)?
            } else {
                root
            };
            let run = |words: &[&str], limit| {
                if scoped {
                    let mut args = global.clone();
                    args.extend(words);
                    args.extend(["--", selected.pathspec]);
                    git_exit_and_output(git, run_in, &args, limit, wait, &[])
                } else {
                    let listing = if words.contains(&"--ignored") {
                        &ignored[i]
                    } else {
                        &untracked[i]
                    };
                    Ok((Some(0), listing.clone().expect("root listing is projected")))
                }
            };
            state = state.with_untracked(clean_loses_untracked(
                &run,
                run_in,
                GitCleanIgnored::Also,
                true,
                searches,
                listings,
            )?);
        }
        if let Some(reached) = &reached {
            state = state
                .with_stash_reached(reached.clone())
                .map_err(|_| ObservationFailure::Unavailable)?;
        }
        states.push(Observed::Ok { value: state });
    }
    Ok(states)
}
