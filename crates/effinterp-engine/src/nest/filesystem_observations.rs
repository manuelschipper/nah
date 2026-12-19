//! Initial filesystem observations are cached by query. Each use checks
//! whether modeled changes have made the answer stale.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};

use effinterp_proto::{ObservationOutcome, ObservationQuery, ObservationRefusal, PathKind};

use super::Budget;

pub(super) mod filesystem_races;

use filesystem_races::{LaneChanges, LaneRegion};

/// What a modeled change does to the topology at its path
/// ([`Budget::note_topology_mutation`]).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum TopologyChange {
    /// A plain directory creation, as `mkdir` makes.
    CreatesDirectory,
    /// A removal, as `rm` makes.
    Removes,
    /// Any other creation, a rename or a link.
    Other,
}

/// Filesystem facts invalidated by the work the current walk has modeled.
#[derive(Clone, Default)]
pub(super) struct FilesystemState {
    /// Concrete paths whose own entry a modeled operation already created,
    /// renamed, or removed. A later identity that passes through one of them
    /// can no longer rely on the initial observation.
    topology_mutations: BTreeSet<String>,
    /// The changed paths whose only change is a plain directory creation, as
    /// `mkdir` makes: nothing but the new, empty directory is there, so a
    /// path beneath it is resolved through it. A created link or a directory
    /// moved in can lead anywhere and is never one of these.
    created_directories: BTreeSet<String>,
    /// The changed paths whose only change is a removal, as `rm` makes: what
    /// was there is gone or, where the removal fails, still as the host
    /// listed it, and nothing new is there.
    removed_entries: BTreeSet<String>,
    /// Changes by a glob whose wildcards all lie in its last component, as
    /// `rm -rf build/*.o` makes: the literal directory, the glob that
    /// selects among its entries, and the kind of change. An entry of that
    /// directory the glob cannot match keeps its initial facts.
    pattern_mutations: BTreeSet<(String, String, TopologyChange)>,
    /// A modeled topology change the analysis could not pin to one path.
    topology_unknown: bool,
    /// Concrete paths a modeled write reached. A write can create the entry
    /// it names, so a directory above one no longer holds what its initial
    /// listing says. Path facts keep their own rule: a write to an existing
    /// entry leaves its identity as observed.
    written_paths: BTreeSet<String>,
    /// A modeled write the analysis could not pin to one path.
    written_unknown: bool,
    /// What a modeled extraction may have created that the host did not
    /// show: entries at these paths and beneath them
    /// ([`Budget::note_extracted_tree`]), so the host's showing no directory
    /// there does not say a later step finds none.
    extracted_trees: BTreeSet<String>,
    /// Single entries a modeled extraction may have created, such as its
    /// destination or a directory above a member it names
    /// ([`Budget::note_extracted_entry`]).
    extracted_entries: BTreeSet<String>,
    /// Where a modeled rename put an entry, with the path it came from
    /// ([`Budget::note_moved_entry`]).
    moved_entries: BTreeMap<String, String>,
    /// Names the host showed missing that a modeled recursive copy wrote,
    /// as `cp -r src dest` makes: the copy may have put a directory there
    /// and entries beneath it ([`Budget::note_copied_tree`]).
    copied_trees: BTreeSet<String>,
    /// How many steps the analysis could not model on the host filesystem;
    /// any of them may have written anywhere.
    unmodeled_steps: usize,
    /// How many of those steps ran code Nah could not read (a program it
    /// has no model for, an unreadable script, a build recipe or plugin it
    /// cannot resolve), which may have put another program on PATH ahead
    /// of one a later lookup finds.
    unread_steps: usize,
}

impl FilesystemState {
    /// Also count as changed what `other` noted changed, so neither state's
    /// initial observations are trusted where the other's work reached.
    fn absorb(&mut self, other: FilesystemState) {
        // A path stays a plain created directory only where every state that
        // changed it changed it that way.
        let created_only = |state: &FilesystemState, path: &String| {
            !state.topology_mutations.contains(path) || state.created_directories.contains(path)
        };
        self.created_directories = self
            .created_directories
            .union(&other.created_directories)
            .filter(|path| created_only(self, path) && created_only(&other, path))
            .cloned()
            .collect();
        let removed_only = |state: &FilesystemState, path: &String| {
            !state.topology_mutations.contains(path) || state.removed_entries.contains(path)
        };
        self.removed_entries = self
            .removed_entries
            .union(&other.removed_entries)
            .filter(|path| removed_only(self, path) && removed_only(&other, path))
            .cloned()
            .collect();
        self.topology_mutations.extend(other.topology_mutations);
        self.pattern_mutations.extend(other.pattern_mutations);
        self.topology_unknown |= other.topology_unknown;
        self.written_paths.extend(other.written_paths);
        self.written_unknown |= other.written_unknown;
        self.extracted_trees.extend(other.extracted_trees);
        self.extracted_entries.extend(other.extracted_entries);
        self.moved_entries.extend(other.moved_entries);
        self.copied_trees.extend(other.copied_trees);
        self.unmodeled_steps = self.unmodeled_steps.max(other.unmodeled_steps);
        self.unread_steps = self.unread_steps.max(other.unread_steps);
    }
}

pub(super) struct FilesystemObservations {
    /// Answers already obtained, keyed by the exact query. The host context is
    /// the subject's and the engine demands only in the host realm, so the
    /// query is the whole key. Initial-state evidence, never future state.
    observation_facts: RefCell<BTreeMap<ObservationQuery, effinterp_proto::ObservationOutcome>>,
    observation_requests: Cell<u64>,
    max_observation_requests: u64,
    /// Requests spent naming effects ([`Budget::observe_directory_for_naming`]),
    /// counted apart under the same bound. A name is optional evidence, so
    /// asking for one never takes a request from the observations that
    /// establish what a read reaches.
    naming_requests: Cell<u64>,
    /// Requests spent while a login shell's startup files are walked
    /// ([`Budget::walk_startup_share`]), counted apart under the same bound,
    /// so the files never take the requests of the command after them.
    startup_requests: Cell<u64>,
    /// Set when a naming request was refused for want of that allowance,
    /// until [`Budget::take_naming_refused`] reports it.
    naming_refused: Cell<bool>,
    pub(super) filesystem: RefCell<FilesystemState>,
    /// Each active job accumulates its real mutations against its entry state,
    /// excluding the future writes temporarily visible while that job runs.
    background_filesystems: RefCell<Vec<FilesystemState>>,
    /// The pipeline stage the walk is in at each depth, as the plan builder
    /// numbers them.
    stages: RefCell<Vec<usize>>,
    /// The probe sorting what it notes by lane, if one is running.
    lane_probe: RefCell<Option<LaneChanges>>,
    /// The pipelines being walked for real after their probes, innermost last.
    lane_regions: RefCell<Vec<LaneRegion>>,
    /// Path observations made inside [`Budget::through_removals`].
    removals_kept: Cell<bool>,
}

impl FilesystemObservations {
    pub(super) fn new(max_observation_requests: u64) -> Self {
        Self {
            observation_facts: RefCell::new(BTreeMap::new()),
            observation_requests: Cell::new(0),
            max_observation_requests,
            naming_requests: Cell::new(0),
            startup_requests: Cell::new(0),
            naming_refused: Cell::new(false),
            filesystem: RefCell::default(),
            background_filesystems: RefCell::default(),
            stages: RefCell::default(),
            lane_probe: RefCell::default(),
            lane_regions: RefCell::default(),
            removals_kept: Cell::new(false),
        }
    }
}

impl Budget {
    /// Record that a modeled operation changed the filesystem topology at
    /// `path`, or anywhere when the operation's resource is not one concrete
    /// path. Initial-state identity through a changed entry is no longer
    /// evidence about the state the later operation meets. `change` says
    /// whether it is a plain directory creation or a removal.
    pub(crate) fn note_topology_mutation(&self, path: Option<&str>, change: TopologyChange) {
        self.mutate_filesystem(|state| match path {
            Some(path) => {
                let first = state.topology_mutations.insert(path.to_string());
                for (kind, paths) in [
                    (
                        TopologyChange::CreatesDirectory,
                        &mut state.created_directories,
                    ),
                    (TopologyChange::Removes, &mut state.removed_entries),
                ] {
                    if change != kind {
                        paths.remove(path);
                    } else if first {
                        paths.insert(path.to_string());
                    }
                }
            }
            None => state.topology_unknown = true,
        });
    }

    /// Record that a modeled operation changed the entries the filesystem
    /// glob `glob` selects. A glob with a wildcard above its last component
    /// is pinned to no directory, and counts as a change anywhere.
    pub(crate) fn note_pattern_mutation(&self, glob: &str, change: TopologyChange) {
        let wildcard = |text: &str| {
            text.contains(['*', '?', '[', '{', '\\'])
                || ["@(", "+(", "!("].iter().any(|open| text.contains(open))
        };
        self.mutate_filesystem(|state| match glob.rsplit_once('/') {
            Some((directory, name))
                if directory.starts_with('/') && !wildcard(directory) && !name.is_empty() =>
            {
                state
                    .pattern_mutations
                    .insert((directory.to_string(), name.to_string(), change));
            }
            _ => state.topology_unknown = true,
        });
    }

    /// The directory a modeled step created that `path` lies beneath, when
    /// `path` is resolved through it: the host saw nothing there before, so
    /// the creation made a new, empty directory, and no other modeled change
    /// or write lies between it and `path`.
    fn created_directory_above(&self, path: &str) -> Option<String> {
        let above = |ancestor: &str| {
            path.strip_prefix(ancestor.trim_end_matches('/'))
                .is_some_and(|rest| rest.starts_with('/'))
        };
        let filesystem = self.filesystem_observations.filesystem.borrow();
        let mutations = &filesystem.topology_mutations;
        let created = &filesystem.created_directories;
        let mut changed = mutations
            .iter()
            .filter(|changed| *changed == path || above(changed));
        let directory = changed.next()?;
        // Sets are ordered, so the first changed ancestor is the outermost:
        // one creation, with nothing changed or written beneath it on the
        // way to `path`.
        if changed.next().is_some()
            || !created.contains(directory)
            || !above(directory)
            || self
                .filesystem_observations
                .filesystem
                .borrow()
                .written_paths
                .iter()
                .any(|written| {
                    above(written)
                        && written
                            .strip_prefix(directory.trim_end_matches('/'))
                            .is_some_and(|rest| rest.starts_with('/'))
                })
        {
            return None;
        }
        let initial = self.observe_initial(
            ObservationQuery::Path {
                path: directory.clone(),
            },
            self.effect_observation_requests(),
        );
        matches!(initial, ObservationOutcome::Path(fact) if fact.kind == PathKind::Missing)
            .then(|| directory.clone())
    }

    /// Record that a modeled write reached `path`, or an unknown path.
    pub(crate) fn note_write(&self, path: Option<&str>) {
        self.mutate_filesystem(|state| match path {
            Some(path) => {
                state.written_paths.insert(path.to_string());
            }
            None => state.written_unknown = true,
        });
    }

    /// Record that a modeled extraction may have created any entry beneath
    /// `path`, and `path` itself when `inclusive`.
    pub(crate) fn note_extracted_tree(&self, path: &str, inclusive: bool) {
        let path = path.trim_end_matches('/').to_string();
        self.mutate_filesystem(|state| {
            state.extracted_trees.insert(path.clone());
            if inclusive {
                state.extracted_entries.insert(path.clone());
            }
        });
    }

    /// Record that a modeled recursive copy wrote `path`, which the host
    /// showed missing.
    pub(crate) fn note_copied_tree(&self, path: &str) {
        let path = path.trim_end_matches('/').to_string();
        self.mutate_filesystem(|state| {
            state.copied_trees.insert(path.clone());
        });
    }

    /// Whether a modeled recursive copy may have created an entry at `path`
    /// that the host did not show: the copy's destination or an entry
    /// beneath it.
    pub(crate) fn may_be_copied(&self, path: &str) -> bool {
        let path = path.trim_end_matches('/');
        self.filesystem_observations
            .filesystem
            .borrow()
            .copied_trees
            .iter()
            .any(|tree| path == tree || path.starts_with(&format!("{tree}/")))
    }

    /// Record that a modeled rename put the entry it found at `source` at
    /// `path`.
    pub(crate) fn note_moved_entry(&self, path: &str, source: &str) {
        let path = path.trim_end_matches('/').to_string();
        let source = source.trim_end_matches('/').to_string();
        self.mutate_filesystem(|state| {
            state.moved_entries.insert(path.clone(), source.clone());
        });
    }

    /// Whether a modeled rename has put any entry anywhere.
    pub(crate) fn has_moved_entries(&self) -> bool {
        !self
            .filesystem_observations
            .filesystem
            .borrow()
            .moved_entries
            .is_empty()
    }

    /// The path a modeled rename took the entry now at `path` from, while
    /// no later change reached `path`. The host's fact about that source,
    /// as the invocation found it, describes the entry.
    pub(crate) fn moved_entry_source(&self, path: &str) -> Option<String> {
        let source = self
            .filesystem_observations
            .filesystem
            .borrow()
            .moved_entries
            .get(path.trim_end_matches('/'))
            .cloned()?;
        self.observation_invalidated(path)
            .is_none()
            .then_some(source)
    }

    /// Record that a modeled extraction may have created the entry `path`.
    pub(crate) fn note_extracted_entry(&self, path: &str) {
        let path = path.trim_end_matches('/').to_string();
        self.mutate_filesystem(|state| {
            state.extracted_entries.insert(path.clone());
        });
    }

    /// Whether a modeled extraction may have created an entry at `path`.
    pub(crate) fn may_be_extracted(&self, path: &str) -> bool {
        let path = path.trim_end_matches('/');
        let filesystem = self.filesystem_observations.filesystem.borrow();
        filesystem.extracted_entries.contains(path)
            || filesystem
                .extracted_trees
                .iter()
                .any(|tree| path.starts_with(&format!("{tree}/")))
    }

    /// Record a step the analysis could not model on the host filesystem.
    /// `unread` says the step ran code the analysis could not read.
    pub(crate) fn note_unmodeled(&self, unread: bool) {
        self.mutate_filesystem(|state| {
            state.unmodeled_steps += 1;
            state.unread_steps += usize::from(unread);
        });
    }

    /// How many steps so far ran code the analysis could not read.
    pub(crate) fn unread_steps(&self) -> usize {
        self.filesystem_observations
            .filesystem
            .borrow()
            .unread_steps
    }

    /// How many steps so far the analysis could not model on the host
    /// filesystem.
    pub(crate) fn unmodeled_steps(&self) -> usize {
        self.filesystem_observations
            .filesystem
            .borrow()
            .unmodeled_steps
    }

    /// Whether an initial fact about `path` still describes the state a use
    /// meets. Checked on every use, including one answered from the cache.
    fn observation_invalidated(&self, path: &str) -> Option<ObservationRefusal> {
        self.observation_invalidated_keeping(path, false)
    }

    /// [`Self::observation_invalidated`], with removals left out where
    /// `removals_kept`.
    fn observation_invalidated_keeping(
        &self,
        path: &str,
        removals_kept: bool,
    ) -> Option<ObservationRefusal> {
        if self
            .filesystem_observations
            .filesystem
            .borrow()
            .topology_unknown
        {
            return Some(ObservationRefusal::Ambiguous);
        }
        let filesystem = self.filesystem_observations.filesystem.borrow();
        (filesystem.topology_mutations.iter().any(|mutated| {
            !(removals_kept && filesystem.removed_entries.contains(mutated))
                && (path == mutated
                    || (!filesystem.created_directories.contains(mutated)
                        && path.starts_with(&format!("{}/", mutated.trim_end_matches('/')))))
        }) || filesystem
            .pattern_mutations
            .iter()
            .any(|(directory, name, change)| {
                !(removals_kept && *change == TopologyChange::Removes)
                    && pattern_mutation_reaches(directory, name, path)
            }))
        .then_some(ObservationRefusal::Stale)
    }

    /// Demand one path fact from the host. Validates the query and the
    /// answer, memoizes by exact query, charges the external-request and
    /// retained-byte budgets, and re-checks initial-state validity on every
    /// use. A refusal is a typed reason the answer is absent, never a fact.
    pub(crate) fn observe_path(&self, path: &str) -> ObservationOutcome {
        self.observe_mapped_path(path, path)
    }

    /// Demand the host fact at `query_path` after validating it against
    /// modeled changes at `state_path`. A bind mount gives one entry a guest
    /// path for mutations and a host path for observation.
    pub(crate) fn observe_mapped_path(
        &self,
        state_path: &str,
        query_path: &str,
    ) -> ObservationOutcome {
        let query = ObservationQuery::Path {
            path: query_path.to_string(),
        };
        if !effinterp_proto::valid_observation_query(&query) {
            return ObservationOutcome::Refused(ObservationRefusal::Invalid);
        }
        if let Some(refusal) = self.observation_invalidated_keeping(
            state_path,
            self.filesystem_observations.removals_kept.get(),
        ) {
            return ObservationOutcome::Refused(refusal);
        }
        self.observe_initial(query, self.effect_observation_requests())
    }

    /// The host's initial fact about `path` where the only modeled change
    /// there is a plain directory creation, as `mkdir` makes, and every
    /// change above it is one too. That fact still says what a use meets: a
    /// name the host showed missing now holds the new, real directory, and
    /// any other entry is as the host showed it, since `mkdir` changes no
    /// entry that exists (`mkdir -p` succeeds on a directory or a link to
    /// one; plain `mkdir` fails). A name with such a creation beneath it and
    /// no change of its own counts too: a directory was made inside it, so
    /// where the host showed it missing, `mkdir -p` made it on the way.
    /// `None` where any other change reaches `path`, which
    /// [`Self::observe_path`] then refuses as stale: a modeled write at or
    /// above it, which a copy can make as a link or a directory before
    /// `mkdir` runs, or an extraction that may have put an entry there.
    pub(crate) fn observe_created_directory(&self, path: &str) -> Option<ObservationOutcome> {
        self.observe_mapped_created_directory(path, path)
    }

    /// [`Self::observe_created_directory`] with the initial host fact read at
    /// `query_path` while changes remain keyed by `state_path`.
    pub(crate) fn observe_mapped_created_directory(
        &self,
        state_path: &str,
        query_path: &str,
    ) -> Option<ObservationOutcome> {
        {
            let removals_kept = self.filesystem_observations.removals_kept.get();
            let filesystem = self.filesystem_observations.filesystem.borrow();
            let created = &filesystem.created_directories;
            let beneath = format!("{}/", state_path.trim_end_matches('/'));
            let made = created.contains(state_path)
                || !filesystem.topology_mutations.contains(state_path)
                    && created
                        .iter()
                        .any(|directory| directory.starts_with(&beneath));
            let changed_above = filesystem.topology_mutations.iter().any(|mutated| {
                mutated != state_path
                    && !created.contains(mutated)
                    && !(removals_kept && filesystem.removed_entries.contains(mutated))
                    && state_path.starts_with(&format!("{}/", mutated.trim_end_matches('/')))
            });
            let pattern_reaches =
                filesystem
                    .pattern_mutations
                    .iter()
                    .any(|(directory, name, change)| {
                        !(removals_kept && *change == TopologyChange::Removes)
                            && pattern_mutation_reaches(directory, name, state_path)
                    });
            let written = filesystem.written_unknown
                || filesystem.written_paths.iter().any(|written| {
                    state_path == written
                        || state_path.starts_with(&format!("{}/", written.trim_end_matches('/')))
                });
            if filesystem.topology_unknown || !made || changed_above || pattern_reaches || written {
                return None;
            }
        }
        if self.may_be_extracted(state_path) {
            return None;
        }
        Some(self.observe_initial(
            ObservationQuery::Path {
                path: query_path.to_string(),
            },
            self.effect_observation_requests(),
        ))
    }

    /// Ask for a bounded group of exact Windows executable candidates in one
    /// folder request. The ordinary path readers still check each cached
    /// answer against mutations before using it, and each answer costs bytes.
    pub(crate) fn prefetch_path_candidates(&self, paths: &[String]) {
        debug_assert!(paths.len() <= crate::MAX_PATH_CANDIDATES_PER_BATCH);
        let Some(resolver) = self.observations.as_ref() else {
            return;
        };
        let observations = &self.filesystem_observations;
        let requests = self.effect_observation_requests();
        if self.timed_out() || requests.get() >= observations.max_observation_requests {
            return;
        }
        let paths = {
            let cached = observations.observation_facts.borrow();
            paths
                .iter()
                .filter(|path| {
                    let query = ObservationQuery::Path {
                        path: (*path).clone(),
                    };
                    effinterp_proto::valid_observation_query(&query)
                        && !cached.contains_key(&query)
                        && self.observation_invalidated(path).is_none()
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        if paths.is_empty() || !self.try_charge_steps(paths.len() as u64) {
            return;
        }
        requests.set(requests.get() + 1);
        let outcomes = resolver.observe_path_candidates(
            &paths,
            crate::ObservationBudget {
                remaining_requests: observations
                    .max_observation_requests
                    .saturating_sub(requests.get()),
                remaining_bytes: self.bytes_room(),
                expired: self.timed_out(),
            },
        );
        if self.timed_out() {
            return;
        }
        let outcomes = if outcomes.len() == paths.len() {
            outcomes
        } else {
            vec![ObservationOutcome::Refused(ObservationRefusal::Invalid); paths.len()]
        };
        for (path, outcome) in paths.into_iter().zip(outcomes) {
            let query = ObservationQuery::Path { path: path.clone() };
            let outcome = if effinterp_proto::valid_observation_outcome(&query, &outcome) {
                outcome
            } else {
                ObservationOutcome::Refused(ObservationRefusal::Invalid)
            };
            if !self.try_charge_bytes(observation_retained_bytes(&path, &outcome)) {
                break;
            }
            observations
                .observation_facts
                .borrow_mut()
                .insert(query, outcome);
        }
    }

    /// Initial path state, for byte flow into an archive that a preceding
    /// download may have created. Modeled writes do not change this question.
    pub(crate) fn observe_initial_path(&self, path: &str) -> ObservationOutcome {
        self.observe_initial(
            ObservationQuery::Path {
                path: path.to_string(),
            },
            self.effect_observation_requests(),
        )
    }

    /// The host's fact about the directory `path` as the invocation found
    /// it, for naming what lies beneath it
    /// (`models::common::resolved_entry_name`). Unlike [`Self::observe_path`]
    /// it stands after a change the analysis could not place, such as a
    /// removal by pattern: the name of a path must be the same before and
    /// after such a step, or a write made before it would not meet the read
    /// made after it, and the name claims no more about the changed state
    /// than the spelling did. A step that changed `path` itself, or an entry
    /// above it, still refuses it.
    ///
    /// The request is charged to the naming allowance, not to the requests
    /// [`Self::observe_path`] spends: a command touching many directories
    /// must not leave a later read of a private key unobserved.
    pub(crate) fn observe_directory_for_naming(&self, path: &str) -> ObservationOutcome {
        let changed = self
            .filesystem_observations
            .filesystem
            .borrow()
            .topology_mutations
            .iter()
            .any(|mutated| {
                path == mutated || path.starts_with(&format!("{}/", mutated.trim_end_matches('/')))
            });
        if changed {
            return ObservationOutcome::Refused(ObservationRefusal::Stale);
        }
        let outcome = self.observe_initial(
            ObservationQuery::Path {
                path: path.to_string(),
            },
            &self.filesystem_observations.naming_requests,
        );
        if matches!(
            outcome,
            ObservationOutcome::Refused(ObservationRefusal::Limit { .. })
        ) {
            self.filesystem_observations.naming_refused.set(true);
        }
        outcome
    }

    /// Whether a naming request was refused by a limit since the last call,
    /// so an effect kept the spelling the command gave it.
    pub(crate) fn take_naming_refused(&self) -> bool {
        self.filesystem_observations.naming_refused.replace(false)
    }

    /// Demand every entry beneath one directory, under the rules
    /// [`Self::observe_path`] states. A modeled change beneath the
    /// directory, a write to it, beneath it or to an ancestor, or a write
    /// whose path is unknown, also leaves its initial listing stale: the
    /// write may have created an entry the host never listed. Spellings are
    /// compared first, then the canonical identities the host establishes.
    /// An earlier step the analysis could not model on the filesystem, as
    /// New-Item, may have written anywhere, so it too leaves the listing
    /// stale: the asker passes how many such steps preceded it, since the
    /// gaps it records about itself concern only itself.
    pub(crate) fn observe_listing(
        &self,
        path: &str,
        depth: Option<u32>,
        unmodeled_before: usize,
    ) -> ObservationOutcome {
        self.observe_listing_keeping(path, depth, unmodeled_before, false)
    }

    /// [`Self::observe_listing`] for a reader to whom a listing taken before
    /// a removal still answers: `find`, which acts on each entry it lists as
    /// one it may meet. A removal beneath the directory, by an earlier step
    /// or by a peer in its pipeline (`find . -name x | xargs rm -rf`), takes
    /// entries away or, where it fails, leaves them, and adds none, so the
    /// initial listing still names every entry find can meet there.
    pub(crate) fn observe_listing_through_removals(
        &self,
        path: &str,
        depth: Option<u32>,
        unmodeled_before: usize,
    ) -> ObservationOutcome {
        self.observe_listing_keeping(path, depth, unmodeled_before, true)
    }

    /// [`Self::observe_listing`] for a reader that judges what it finds in
    /// the listing as possible danger, such as the tests pytest collects:
    /// the listing as it stood before any step the analysis could not model.
    /// Each entry it names is still one the reader may meet, and an entry
    /// such a step added is that step's own gap. A reader that concludes
    /// from what a listing lacks, as a glob that matches nothing, uses
    /// [`Self::observe_listing`], which refuses the stale listing.
    pub(crate) fn observe_listing_before_unread_steps(
        &self,
        path: &str,
        depth: Option<u32>,
    ) -> ObservationOutcome {
        self.observe_listing_keeping(path, depth, 0, false)
    }

    fn observe_listing_keeping(
        &self,
        path: &str,
        depth: Option<u32>,
        unmodeled_before: usize,
        removals_kept: bool,
    ) -> ObservationOutcome {
        if self.listing_changed(path, unmodeled_before, removals_kept) {
            return ObservationOutcome::Refused(ObservationRefusal::Stale);
        }
        if let Some(refusal) =
            self.observation_invalidated_keeping(path.trim_end_matches('/'), removals_kept)
        {
            return ObservationOutcome::Refused(refusal);
        }
        let outcome = self.observe_initial(
            ObservationQuery::Listing {
                path: path.to_string(),
                depth,
            },
            self.effect_observation_requests(),
        );
        if let ObservationOutcome::Listing(fact) = &outcome
            && self.changed_under_another_name_keeping(&fact.directory, removals_kept)
        {
            return ObservationOutcome::Refused(ObservationRefusal::Stale);
        }
        outcome
    }

    /// A change to the directory's identity or contents also invalidates an
    /// initial observation that the directory did not exist.
    pub(crate) fn initial_listing_refusal(
        &self,
        path: &str,
        unmodeled_before: usize,
    ) -> Option<ObservationRefusal> {
        if self.listing_stale(path, unmodeled_before) {
            Some(ObservationRefusal::Stale)
        } else {
            self.observation_invalidated(path.trim_end_matches('/'))
        }
    }

    /// Whether a modeled step so far may have changed what the directory
    /// `path` held initially, as [`Self::observe_listing`] decides it.
    pub(crate) fn listing_stale(&self, path: &str, unmodeled_before: usize) -> bool {
        self.listing_changed(path, unmodeled_before, false)
    }

    /// [`Self::listing_stale`], with removals beneath the directory left out
    /// where `removals_kept`.
    fn listing_changed(&self, path: &str, unmodeled_before: usize, removals_kept: bool) -> bool {
        let beneath = format!("{}/", path.trim_end_matches('/'));
        let filesystem = self.filesystem_observations.filesystem.borrow();
        filesystem.written_unknown
            || unmodeled_before > 0
            || filesystem.topology_mutations.iter().any(|changed| {
                changed.starts_with(&beneath)
                    && !(removals_kept && filesystem.removed_entries.contains(changed))
            })
            || filesystem.written_paths.iter().any(|written| {
                // A write to the directory itself or an ancestor can be a
                // recursive copy that fills it.
                let written = format!("{}/", written.trim_end_matches('/'));
                beneath.starts_with(&written) || written.starts_with(&beneath)
            })
    }

    /// Whether a modeled write or topology change spelled another way, as
    /// through a link or `/tmp` for `/private/tmp`, reaches the canonical
    /// `directory`, lies beneath it or above it. A path whose canonical
    /// identity the host does not establish counts as reaching it.
    pub(crate) fn changed_under_another_name(&self, directory: &str) -> bool {
        self.changed_under_another_name_keeping(directory, false)
    }

    /// [`Self::changed_under_another_name`], with removals left out where
    /// `removals_kept`.
    fn changed_under_another_name_keeping(&self, directory: &str, removals_kept: bool) -> bool {
        let related = |identity: &str| {
            let (a, b) = (
                format!("{}/", identity.trim_end_matches('/')),
                format!("{}/", directory.trim_end_matches('/')),
            );
            a.starts_with(&b) || b.starts_with(&a)
        };
        // The identities a path's fact establishes: `entry` resolves every
        // parent, and a final link is followed too. `None` when the host
        // does not establish them.
        let identities = |path: &str| match self.observe_path(path) {
            ObservationOutcome::Path(fact) => match fact.followed.known() {
                Some(target) => Some(vec![fact.entry, target.path.clone()]),
                None if fact.kind == PathKind::Symlink => None,
                None => Some(vec![fact.entry]),
            },
            _ => None,
        };
        let reaches = |identities: Option<Vec<String>>| {
            identities.is_none_or(|identities| identities.iter().any(|identity| related(identity)))
        };
        // Where a changed entry lies: a topology change makes its own fact
        // stale, so its parent is asked and the name joined beneath it.
        let changed = |path: &str| {
            let (parent, name) = path.trim_end_matches('/').rsplit_once('/')?;
            let parent = if parent.is_empty() { "/" } else { parent };
            identities(parent).map(|parents| {
                parents
                    .iter()
                    .map(|parent| format!("{}/{name}", parent.trim_end_matches('/')))
                    .collect::<Vec<_>>()
            })
        };
        // A write leaves its path's initial fact standing, so the path itself
        // is asked, unless it lies beneath a directory the analysis created:
        // then it is the rest of the path beneath where that directory lies.
        self.filesystem_observations
            .filesystem
            .borrow()
            .written_paths
            .iter()
            .any(|path| {
                reaches(match self.created_directory_above(path) {
                    Some(directory) => changed(&directory).map(|directories| {
                        let beneath = &path[directory.trim_end_matches('/').len()..];
                        directories
                            .iter()
                            .map(|created| format!("{created}{beneath}"))
                            .collect()
                    }),
                    None => identities(path),
                })
            })
            || self
                .filesystem_observations
                .filesystem
                .borrow()
                .topology_mutations
                .iter()
                .filter(|path| {
                    !(removals_kept
                        && self
                            .filesystem_observations
                            .filesystem
                            .borrow()
                            .removed_entries
                            .contains(*path))
                })
                .any(|path| reaches(changed(path)))
    }

    /// Run `observe` with path facts that a removal leaves standing, for
    /// `find`'s start path: a removal, by an earlier step or by a peer in
    /// its pipeline (`find dir -print0 | xargs -0 rm -rf`), leaves the entry
    /// as the host found it or takes it away, and find meets the initial
    /// entry or prints nothing there.
    pub(crate) fn through_removals<T>(&self, observe: impl FnOnce() -> T) -> T {
        let kept = self.filesystem_observations.removals_kept.replace(true);
        let result = observe();
        self.filesystem_observations.removals_kept.set(kept);
        result
    }

    /// The allowance an observation for what an effect reaches is charged
    /// to: the startup files' own while they are walked, else the call's.
    fn effect_observation_requests(&self) -> &Cell<u64> {
        if self.walking_startup_files() {
            &self.filesystem_observations.startup_requests
        } else {
            &self.filesystem_observations.observation_requests
        }
    }

    /// The host's fact about the state the invocation starts from, whatever
    /// modeled steps changed since. Only a caller that accounts for those
    /// changes itself may rely on it. `requests` is the allowance a question
    /// the host has not answered yet is charged to; each is bounded by
    /// `max_observation_requests`.
    fn observe_initial(&self, query: ObservationQuery, requests: &Cell<u64>) -> ObservationOutcome {
        let (ObservationQuery::Path { path } | ObservationQuery::Listing { path, .. }) = &query;
        if !effinterp_proto::valid_observation_query(&query) {
            return ObservationOutcome::Refused(ObservationRefusal::Invalid);
        }
        if !self.try_charge_steps(1) {
            return ObservationOutcome::Refused(ObservationRefusal::Limit {
                limit: "max_analysis_steps".to_string(),
            });
        }
        if let Some(outcome) = self
            .filesystem_observations
            .observation_facts
            .borrow()
            .get(&query)
        {
            return outcome.clone();
        }
        let Some(resolver) = self.observations.as_ref() else {
            return ObservationOutcome::Refused(ObservationRefusal::Unobserved);
        };
        if self.timed_out() {
            return ObservationOutcome::Refused(ObservationRefusal::Limit {
                limit: "invocation_deadline".to_string(),
            });
        }
        if requests.get() >= self.filesystem_observations.max_observation_requests {
            return ObservationOutcome::Refused(ObservationRefusal::Limit {
                limit: "max_observation_requests".to_string(),
            });
        }
        requests.set(requests.get() + 1);
        let outcome = resolver.observe(
            &query,
            crate::ObservationBudget {
                remaining_requests: self
                    .filesystem_observations
                    .max_observation_requests
                    .saturating_sub(requests.get()),
                remaining_bytes: self.bytes_room(),
                expired: self.timed_out(),
            },
        );
        // A late answer is not evidence: the run already stopped scheduling
        // work, and accepting it would restore a completeness the run lost.
        if self.timed_out() {
            return ObservationOutcome::Refused(ObservationRefusal::Limit {
                limit: "invocation_deadline".to_string(),
            });
        }
        if !effinterp_proto::valid_observation_outcome(&query, &outcome) {
            return ObservationOutcome::Refused(ObservationRefusal::Invalid);
        }
        if !self.try_charge_bytes(observation_retained_bytes(path, &outcome)) {
            return ObservationOutcome::Refused(ObservationRefusal::Limit {
                limit: "max_analysis_bytes".to_string(),
            });
        }
        self.filesystem_observations
            .observation_facts
            .borrow_mut()
            .insert(query.clone(), outcome.clone());
        outcome
    }
}

/// Accounted bytes one retained observation costs, under the same fixed
/// schedule the effect meter uses: every retained string costs its length and
/// every node costs [`crate::limits::NODE_BYTES`].
fn observation_retained_bytes(path: &str, outcome: &ObservationOutcome) -> u64 {
    let answer = match outcome {
        ObservationOutcome::Refused(_) => 0,
        ObservationOutcome::Listing(fact) => {
            fact.directory.len() as u64
                + fact
                    .entries
                    .iter()
                    .map(|entry| crate::limits::NODE_BYTES + entry.path.len() as u64)
                    .sum::<u64>()
        }
        ObservationOutcome::Path(fact) => {
            fact.entry.len() as u64
                + fact.link_text.as_ref().map_or(0, |text| text.len() as u64)
                + fact
                    .followed
                    .known()
                    .map_or(0, |target| target.path.len() as u64)
        }
    };
    crate::limits::NODE_BYTES * 3 + path.len() as u64 + answer
}

/// Whether a change to the entries of `directory` that the glob `name`
/// selects reaches `path`. Only an entry of `directory` itself that the glob
/// cannot match is out of reach: any other path may lead into a matched
/// entry through a link, as `view/blob` does when `view` links to the
/// directory. A wildcard is read as one that also matches a leading `.`
/// and, for a volume that ignores case, any case.
fn pattern_mutation_reaches(directory: &str, name: &str, path: &str) -> bool {
    let Some(entry) = path
        .strip_prefix(directory.trim_end_matches('/'))
        .and_then(|rest| rest.strip_prefix('/'))
        .filter(|entry| !entry.is_empty() && !entry.contains('/'))
    else {
        return true;
    };
    effinterp_proto::glob_match_hidden(name, entry) != Ok(false)
        || effinterp_proto::glob_match_hidden(&name.to_lowercase(), &entry.to_lowercase())
            != Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::AnalysisLimits;

    #[test]
    fn absorb_clone_keeps_one_pattern_mutation_record() {
        let mut state = FilesystemState::default();
        let record = (
            "/srv/data".to_string(),
            "p_*".to_string(),
            TopologyChange::Removes,
        );
        state.pattern_mutations.insert(record.clone());
        let clone = state.clone();
        state.absorb(clone);
        assert_eq!(state.pattern_mutations.len(), 1);
        assert!(state.pattern_mutations.contains(&record));

        // Repeated notes and region-entry walks must not duplicate the record either.
        let budget = Budget::new(&AnalysisLimits::default());
        budget.note_pattern_mutation("/srv/data/p_*", TopologyChange::Removes);
        budget.note_pattern_mutation("/srv/data/p_*", TopologyChange::Removes);
        let entry = budget.region_entry_filesystem();
        budget.walk_from_region_entry(&entry, || {});
        assert_eq!(
            budget
                .filesystem_observations
                .filesystem
                .borrow()
                .pattern_mutations
                .len(),
            1
        );
    }
}
