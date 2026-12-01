use std::collections::BTreeMap;

use nah_proto::ctx::AbsolutePath;
use nah_proto::labels::lexically_contains;
use nah_proto::observation::{
    GitHistoryObservation, GitStateObservation, IgnoredEntriesObservation, IgnoredEntry,
    NestedRepositoryObservation, ObservationFailure, ObservationQuery, ObservationValue, Observed,
    PathKind,
};
use serde::Deserialize;

use super::ObservationFixture;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct IgnoredEntriesFixture {
    path: String,
    entries: Vec<IgnoredEntryFixture>,
    /// The files whose rules decide the entries, as absolute paths.
    #[serde(default)]
    rule_files: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IgnoredEntryFixture {
    /// The entry's path below the searched directory; a directory ends in
    /// `/`.
    path: String,
    /// The ignore-file line that matches it.
    pattern: String,
    /// The file holding that line, as a path below the searched directory;
    /// absent for one above it or the global excludes file.
    #[serde(default)]
    rule_file: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GitReadFixture {
    path: String,
    selection: nah_proto::observation::GitReadSelection,
    paths: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GitStateFixture {
    path: String,
    #[serde(default)]
    repository: nah_proto::observation::GitReadRepository,
    /// The pathspecs, as Git reads them in `path` by the mode options
    /// `pathspec_options`, the state is limited to; it answers only a query
    /// naming exactly these. A state with none is the whole tree's, which
    /// also answers pathspecs that are plain absolute paths: Git's answer
    /// for them lists its untracked entries that lie at or below one, and
    /// keeps the whole tree's tracked changes.
    #[serde(default)]
    pathspecs: Vec<String>,
    #[serde(default)]
    pathspec_options: Vec<String>,
    #[serde(default)]
    no_replace_refs: bool,
    /// The top level of the working tree found from `path`; absent, `path`
    /// is itself the top level.
    #[serde(default)]
    top_level: Option<String>,
    /// A tracked file differs from `HEAD`, so a copy from the index or
    /// `HEAD` may change one. A copy from another tree cannot be answered.
    #[serde(default)]
    tracked_changes: bool,
    /// The repository's configuration and hooks leave a clean HEAD clean.
    #[serde(default)]
    clean_head_transition: bool,
    /// A successful whole-tree stash can preserve the observed tracked state.
    #[serde(default)]
    stash_captures_tracked: bool,
    /// Untracked files are ordinary entries that a whole-tree stash saves.
    #[serde(default)]
    stash_captures_untracked: bool,
    /// A stash leaves all effective ignore sources intact.
    #[serde(default)]
    stash_keeps_ignores: bool,
    /// The fetches cannot discard the stash ref.
    #[serde(default)]
    fetch_keeps_stash: bool,
    /// Landing trees proved to leave the remaining untracked paths alone.
    #[serde(default)]
    landings_without_collisions: Vec<String>,
    /// A full textual diff can reproduce the observed unstaged changes.
    #[serde(default)]
    patch_captures_unstaged: bool,
    /// New files that the restore or reset leaves available as backups.
    #[serde(default)]
    patch_destinations_without_collisions: Vec<String>,
    /// Git's unmerged listing was observed to select only unmerged entries.
    #[serde(default)]
    unmerged_listing_selects_conflicts: bool,
    #[serde(default)]
    ignored_untracked_directory: bool,
    /// The stash holds an entry.
    #[serde(default)]
    stash_entries: bool,
    /// Untracked entries no ignore rule matches, as paths below the top
    /// level; a directory ends in `/`.
    #[serde(default)]
    untracked: Vec<String>,
    /// Untracked entries an ignore rule matches, spelled the same way.
    #[serde(default)]
    ignored: Vec<String>,
    /// Git records the next move of `HEAD` in a reflog that no setting
    /// expires early.
    #[serde(default)]
    moves_logged: bool,
    /// Git creates a reflog for each ref it moves.
    #[serde(default)]
    creates_reflogs: bool,
    /// `refs/original/` holds a backup.
    #[serde(default)]
    backups: bool,
    /// The revisions whose history holds `HEAD`'s commit.
    #[serde(default)]
    targets_holding_head: Vec<String>,
    /// The names a lone `git checkout NAME` switches to: a commit, or a
    /// remote-tracking branch Git guesses a branch from.
    #[serde(default)]
    switch_targets: Vec<String>,
    /// The content digest of each path the index holds, as a path below the
    /// top level. Absent, the index cannot be observed.
    #[serde(default)]
    index: Option<BTreeMap<String, String>>,
    /// The content digest of each path `HEAD`'s tree holds, spelled the same
    /// way. Absent, it cannot be observed.
    #[serde(default)]
    head: Option<BTreeMap<String, String>>,
}

impl ObservationFixture {
    /// The Git state whose top level holds `path`, from a whole-tree entry.
    pub fn repository_holding(&self, path: &str) -> Option<DeclaredRepository<'_>> {
        self.git_state
            .iter()
            .filter(|state| state.repository.is_default() && state.pathspecs.is_empty())
            .map(|state| (state, state.top_level.as_ref().unwrap_or(&state.path)))
            .filter(|(_, top)| lexically_contains(top, path, self.platform))
            .max_by_key(|(_, top)| top.len())
            .map(|(state, top)| DeclaredRepository {
                top_level: top,
                ignored: &state.ignored,
                index: state.index.as_ref(),
                head: state.head.as_ref(),
            })
    }

    /// The paths a git read fixture answers for `selection` in `requested`.
    /// A staging change that may not have run before Git stages (`certain`
    /// false) is read as the live observer reads it, as every reading: the
    /// selection with that change surely run and without it. The answer is
    /// every path some reading's fixture takes, and none when a reading has
    /// no fixture.
    fn fixture_git_read_paths(
        &self,
        requested: &str,
        selection: &nah_proto::observation::GitReadSelection,
    ) -> Option<Vec<&str>> {
        let exact = |selection: &nah_proto::observation::GitReadSelection| {
            self.git_reads
                .iter()
                .find(|read| read.path == requested && read.selection == *selection)
        };
        if let Some(read) = exact(selection) {
            return Some(read.paths.iter().map(String::as_str).collect());
        }
        let uncertain = selection
            .changes
            .iter()
            .filter(|change| !change.certain)
            .count();
        // Each uncertain change doubles the readings; a fixture states few.
        if uncertain == 0 || uncertain > 4 {
            return None;
        }
        let mut paths = Vec::<&str>::new();
        for ran in 0..1u32 << uncertain {
            let mut reading = selection.clone();
            let mut index = 0;
            reading.changes.retain_mut(|change| {
                if change.certain {
                    return true;
                }
                let kept = ran & (1 << index) != 0;
                index += 1;
                change.certain = true;
                kept
            });
            for path in &exact(&reading)?.paths {
                if !paths.contains(&path.as_str()) {
                    paths.push(path);
                }
            }
        }
        Some(paths)
    }

    /// Git state uses the first path and pathspec match, then checks the requested restore.
    pub(super) fn observe_fixture_git(
        &self,
        query: &ObservationQuery,
        absolute: impl Fn(&str) -> Result<AbsolutePath, String>,
    ) -> Result<ObservationValue, String> {
        Ok(match query {
            ObservationQuery::GitState {
                requested,
                repository,
                inspect_history,
                head_targets,
                pathspecs,
                pathspec_options,
                requires_no_replace_refs,
                restores,
                untracked,
                revisions,
                ..
            } => ObservationValue::GitState {
                observed: match self.git_state.iter().find(|state| {
                    &state.path == requested
                        && &state.repository == repository
                        && (!requires_no_replace_refs || state.no_replace_refs)
                        && (state.pathspecs.is_empty()
                            && pathspecs
                                .iter()
                                .all(|pathspec| pathspec.starts_with('/') || pathspec == ":/")
                            || (&state.pathspecs, &state.pathspec_options)
                                == (pathspecs, pathspec_options))
                }) {
                    Some(state)
                        if !matches!(
                            restores,
                            Some(nah_proto::observation::GitRestoreSource::Tree(revision))
                                if revision != "HEAD"
                        ) && (!matches!(
                            restores,
                            Some(nah_proto::observation::GitRestoreSource::UnmergedListing { .. })
                        ) || state.unmerged_listing_selects_conflicts) =>
                    {
                        use nah_proto::observation::GitCleanIgnored;
                        let top_level = state.top_level.as_ref().unwrap_or(&state.path);
                        // An entry at or below a pathspec, or a folder
                        // listed whole that holds one.
                        let under = |path: &str, folder: &str| {
                            let folder = folder.trim_end_matches('/');
                            path == folder || path.starts_with(&format!("{folder}/"))
                        };
                        let reaches = |entries: &[String]| {
                            entries.iter().any(|entry| {
                                !state.pathspecs.is_empty()
                                    || pathspecs.is_empty()
                                    || pathspecs.iter().any(|pathspec| {
                                        if pathspec == ":/" {
                                            return true;
                                        }
                                        let entry = format!("{top_level}/{entry}");
                                        let entry = entry.trim_end_matches('/');
                                        under(entry, pathspec) || under(pathspec, entry)
                                    })
                            })
                        };
                        let mut value =
                            GitStateObservation::new(absolute(top_level)?, state.stash_entries);
                        use nah_proto::observation::GitRestoreSource;
                        let keeps_untracked = |landing: &Option<String>| {
                            landing
                                .as_ref()
                                .is_none_or(|tree| state.landings_without_collisions.contains(tree))
                        };
                        match restores {
                            Some(GitRestoreSource::UnmergedListing { .. }) => {
                                value = value.with_restores_nothing(true);
                            }
                            Some(GitRestoreSource::CleanHead { landings }) => {
                                value = value.with_restores_nothing(
                                    landings.iter().all(|tree| {
                                        state.landings_without_collisions.contains(tree)
                                    }) && state.clean_head_transition
                                        && !state.tracked_changes,
                                );
                            }
                            Some(GitRestoreSource::StashContents {
                                landing,
                                include_untracked,
                                fetches,
                            }) => {
                                value = value.with_restores_nothing(
                                    keeps_untracked(landing)
                                        && state.stash_captures_tracked
                                        && (!*fetches || state.fetch_keeps_stash)
                                        && (!*include_untracked
                                            || untracked != &Some(GitCleanIgnored::Only)
                                            || state.stash_captures_untracked),
                                );
                            }
                            Some(GitRestoreSource::IndexAfterPatch {
                                reset_target,
                                destination,
                                ..
                            }) => {
                                value = value.with_restores_nothing(
                                    state.patch_captures_unstaged
                                        && state
                                            .patch_destinations_without_collisions
                                            .contains(destination)
                                        && reset_target.as_ref().is_none_or(|target| {
                                            state
                                                .index
                                                .as_ref()
                                                .zip(state.head.as_ref())
                                                .is_some_and(|(index, head)| index == head)
                                                && (matches!(target.as_str(), "HEAD" | "@")
                                                    || state
                                                        .landings_without_collisions
                                                        .contains(target))
                                        }),
                                );
                            }
                            Some(_) => {
                                value = value.with_restores_nothing(!state.tracked_changes);
                            }
                            None => {}
                        }
                        if state.ignored_untracked_directory {
                            value = value.with_ignored_untracked_directory();
                        }
                        if let Some(kind) = untracked {
                            let keeps_ignored = *kind == GitCleanIgnored::Only
                                && matches!(
                                    restores,
                                    Some(GitRestoreSource::StashContents {
                                        include_untracked: true,
                                        ..
                                    })
                                )
                                && state.stash_keeps_ignores;
                            value = value.with_untracked(
                                *kind != GitCleanIgnored::Only && reaches(&state.untracked)
                                    || *kind != GitCleanIgnored::No
                                        && !keeps_ignored
                                        && reaches(&state.ignored),
                            );
                        }
                        if *inspect_history {
                            value = value.with_history(GitHistoryObservation {
                                moves_logged: state.moves_logged,
                                creates_reflogs: state.creates_reflogs,
                                backups: state.backups,
                                targets_holding_head: head_targets
                                    .iter()
                                    .filter(|target| state.targets_holding_head.contains(target))
                                    .cloned()
                                    .collect(),
                            });
                        }
                        if !revisions.is_empty() {
                            value = value.with_switch_targets(
                                revisions
                                    .iter()
                                    .filter(|name| state.switch_targets.contains(name))
                                    .cloned()
                                    .collect(),
                            );
                        }
                        Observed::Ok { value }
                    }
                    _ => Observed::Error {
                        error: ObservationFailure::Unavailable,
                    },
                },
            },
            ObservationQuery::GitHooks { .. } => ObservationValue::GitHooks {
                observed: match &self.git_hooks {
                    Some(hooks) => Observed::Ok {
                        value: absolute(hooks)?,
                    },
                    None => Observed::Error {
                        error: ObservationFailure::Unavailable,
                    },
                },
            },
            ObservationQuery::GitRead {
                requested,
                selection,
                ..
            } => ObservationValue::GitRead {
                observed: match self.fixture_git_read_paths(requested, selection) {
                    Some(paths) => Observed::Ok {
                        value: paths.into_iter().map(absolute).collect::<Result<_, _>>()?,
                    },
                    None => Observed::Error {
                        error: ObservationFailure::Unavailable,
                    },
                },
            },
            ObservationQuery::IgnoredEntries { requested, .. } => {
                ObservationValue::IgnoredEntries {
                    observed: match self
                        .ignored_entries
                        .iter()
                        .find(|ignored| &ignored.path == requested)
                    {
                        None => Observed::Error {
                            error: ObservationFailure::Unavailable,
                        },
                        Some(ignored) => Observed::Ok {
                            value: IgnoredEntriesObservation::new(
                                ignored
                                    .entries
                                    .iter()
                                    .map(|entry| {
                                        IgnoredEntry::new(
                                            entry.path.clone(),
                                            entry.pattern.clone(),
                                            entry.rule_file.clone(),
                                        )
                                    })
                                    .collect(),
                                ignored.rule_files.clone(),
                            )
                            .map_err(|error| error.to_string())?,
                        },
                    },
                }
            }
            ObservationQuery::NestedRepository { requested, .. } => {
                ObservationValue::NestedRepository {
                    observed: self.nested_repository(requested),
                }
            }
            _ => unreachable!("expected a Git observation query"),
        })
    }

    /// Only ignored directories declared for the requested walk are excluded.
    pub(super) fn ignored_descendant_directories(
        &self,
        requested: &str,
        resolved: &str,
        skip_ignored: bool,
    ) -> Vec<String> {
        self.ignored_entries
            .iter()
            .filter(|ignored| skip_ignored && ignored.path == requested)
            .flat_map(|ignored| &ignored.entries)
            .filter_map(|entry| entry.path.strip_suffix('/'))
            .map(|directory| format!("{resolved}/{directory}"))
            .collect()
    }

    /// What a search below `requested` for an entry named `.git`, in any
    /// letter case, finds: a
    /// declared path, or a declared descendant, inside one below it. Like
    /// the replay's descendant walk, it knows only what the fixture
    /// declares, and cannot finish where the descendants are declared
    /// incomplete, or where the path is a link or undeclared.
    fn nested_repository(&self, requested: &str) -> Observed<NestedRepositoryObservation> {
        let unavailable = Observed::Error {
            error: ObservationFailure::Unavailable,
        };
        let Some(path) = self
            .paths
            .iter()
            .find(|path| path.requested == requested || path.resolved == requested)
        else {
            return unavailable;
        };
        match path.kind {
            PathKind::Directory => {}
            PathKind::Symlink => return unavailable,
            PathKind::Missing | PathKind::File | PathKind::Fifo | PathKind::Other => {
                return Observed::Ok {
                    value: NestedRepositoryObservation::Absent,
                };
            }
        }
        let separators = ['/', '\\'];
        let in_marker = |entry: &str| {
            entry
                .strip_prefix(path.resolved.as_str())
                .and_then(|rest| rest.strip_prefix(separators))
                .is_some_and(|rest| {
                    rest.split(separators)
                        .any(|name| name.eq_ignore_ascii_case(".git"))
                })
        };
        if self
            .paths
            .iter()
            .filter(|declared| declared.exists)
            .any(|declared| in_marker(&declared.resolved))
            || path
                .descendants
                .iter()
                .flatten()
                .any(|entry| in_marker(entry))
        {
            Observed::Ok {
                value: NestedRepositoryObservation::Found,
            }
        } else if path.descendants_incomplete {
            unavailable
        } else {
            Observed::Ok {
                value: NestedRepositoryObservation::Absent,
            }
        }
    }
}

/// One repository's declared state, as session replay reads it.
pub struct DeclaredRepository<'a> {
    pub top_level: &'a str,
    /// Untracked entries an ignore rule matches, below the top level; a
    /// directory ends in `/`.
    pub ignored: &'a [String],
    pub index: Option<&'a BTreeMap<String, String>>,
    pub head: Option<&'a BTreeMap<String, String>>,
}
