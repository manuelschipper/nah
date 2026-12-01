//! Each pipeline stage sees its peers’ probed filesystem changes and meets
//! its own changes in execution order.

use std::collections::BTreeMap;

use super::{Budget, FilesystemState};

/// Every filesystem fact the walk has invalidated, as
/// [`Budget::filesystem_snapshot`] took it.
pub(crate) struct FilesystemSnapshot {
    filesystem: FilesystemState,
    background: Vec<FilesystemState>,
    lanes: Option<BTreeMap<Option<usize>, FilesystemState>>,
}

impl Budget {
    /// What the walk has noted about the filesystem so far, to put back when
    /// the walk of one step is rolled back (`exec::rejected_words`).
    pub(crate) fn filesystem_snapshot(&self) -> FilesystemSnapshot {
        let observations = &self.filesystem_observations;
        FilesystemSnapshot {
            filesystem: observations.filesystem.borrow().clone(),
            background: observations.background_filesystems.borrow().clone(),
            lanes: observations
                .lane_probe
                .borrow()
                .as_ref()
                .map(|probe| probe.lanes.clone()),
        }
    }

    pub(crate) fn restore_filesystem(&self, snapshot: &FilesystemSnapshot) {
        let observations = &self.filesystem_observations;
        observations.filesystem.replace(snapshot.filesystem.clone());
        observations
            .background_filesystems
            .replace(snapshot.background.clone());
        if let (Some(probe), Some(lanes)) = (
            observations.lane_probe.borrow_mut().as_mut(),
            &snapshot.lanes,
        ) {
            probe.lanes = lanes.clone();
        }
    }
}

/// The filesystem facts as a region found them on entry, before the writes
/// its probe discovered were noted.
#[derive(Clone)]
pub(crate) struct RegionEntryFilesystem(FilesystemState);

/// What the probe of a pipeline or job noted, sorted by lane: the stage of
/// the region's pipeline at `depth` that noted it, or `None` for a change no
/// stage made, which every lane meets ([`Budget::begin_lane_probe`]).
pub(crate) struct LaneChanges {
    depth: Option<usize>,
    lanes: BTreeMap<Option<usize>, FilesystemState>,
}

/// A pipeline walked for real after its probe: each stage meets what its
/// peers may change while it runs, and its own changes only in the order it
/// makes them ([`Budget::enter_pipeline_lanes`]).
pub(super) struct LaneRegion {
    /// The stage depth the pipeline numbers its stages at.
    depth: usize,
    entry: FilesystemState,
    lanes: BTreeMap<Option<usize>, FilesystemState>,
    /// What the probe noted for every stage; it holds outside the stages.
    probed: FilesystemState,
    /// What the real walk noted since the pipeline began.
    walked: FilesystemState,
}

/// Leaves the pipeline's lanes when dropped, whichever way its walk ends.
pub(crate) struct PipelineLanes<'a>(&'a Budget);

impl Drop for PipelineLanes<'_> {
    fn drop(&mut self) {
        self.0
            .filesystem_observations
            .lane_regions
            .borrow_mut()
            .pop();
    }
}

impl Budget {
    pub(crate) fn region_entry_filesystem(&self) -> RegionEntryFilesystem {
        RegionEntryFilesystem(self.filesystem_observations.filesystem.borrow().clone())
    }

    /// Answer `question` against the filesystem facts a region began with.
    pub(crate) fn at_region_entry<T>(
        &self,
        entry: &RegionEntryFilesystem,
        question: impl FnOnce() -> T,
    ) -> T {
        let current = self
            .filesystem_observations
            .filesystem
            .replace(entry.0.clone());
        let answer = question();
        self.filesystem_observations.filesystem.replace(current);
        answer
    }

    /// Run `walk` from the filesystem facts a region began with, for a walk
    /// that meets the region's writes in the order they run, as a loop
    /// walked once per iteration does. The region's probe noted the writes of
    /// every iteration, and an iteration must not meet those of the
    /// iterations after it. What the probe noted holds again afterwards,
    /// beside what the walk noted, for the commands after the region.
    pub(crate) fn walk_from_region_entry<T>(
        &self,
        entry: &RegionEntryFilesystem,
        walk: impl FnOnce() -> T,
    ) -> T {
        let probed = self
            .filesystem_observations
            .filesystem
            .replace(entry.0.clone());
        let walked = walk();
        self.filesystem_observations
            .filesystem
            .borrow_mut()
            .absorb(probed);
        walked
    }

    pub(crate) fn enter_background_filesystem(&self) {
        self.filesystem_observations
            .background_filesystems
            .borrow_mut()
            .push(self.filesystem_observations.filesystem.borrow().clone());
    }

    pub(crate) fn leave_background_filesystem(&self, walked: bool) {
        let real = self
            .filesystem_observations
            .background_filesystems
            .borrow_mut()
            .pop()
            .expect("job entered");
        if walked {
            self.filesystem_observations.filesystem.replace(real);
        }
    }

    pub(super) fn mutate_filesystem(&self, mutation: impl Fn(&mut FilesystemState)) {
        mutation(&mut self.filesystem_observations.filesystem.borrow_mut());
        if self.measuring() {
            if let Some(probe) = self
                .filesystem_observations
                .lane_probe
                .borrow_mut()
                .as_mut()
            {
                let lane = probe.depth.and_then(|depth| {
                    self.filesystem_observations
                        .stages
                        .borrow()
                        .get(depth)
                        .copied()
                });
                mutation(probe.lanes.entry(lane).or_default());
            }
        } else {
            for real in self
                .filesystem_observations
                .background_filesystems
                .borrow_mut()
                .iter_mut()
            {
                mutation(real);
            }
            for region in self
                .filesystem_observations
                .lane_regions
                .borrow_mut()
                .iter_mut()
            {
                mutation(&mut region.walked);
            }
        }
    }

    /// Start sorting what the probe about to run notes into lanes: by the
    /// stage of the pipeline that numbers its stages at `depth`, or, with no
    /// depth, all into one lane.
    pub(crate) fn begin_lane_probe(&self, depth: Option<usize>) {
        self.filesystem_observations
            .lane_probe
            .replace(Some(LaneChanges {
                depth,
                lanes: BTreeMap::new(),
            }));
    }

    pub(crate) fn end_lane_probe(&self) -> Option<LaneChanges> {
        self.filesystem_observations.lane_probe.take()
    }

    /// Walk a job from the facts it began with and what the commands racing
    /// it may change: its own commands run in order, so a change the job
    /// makes reaches only its uses after that change.
    pub(crate) fn enter_job(&self, entry: RegionEntryFilesystem, racing: LaneChanges) {
        let mut state = entry.0;
        for changes in racing.lanes.into_values() {
            state.absorb(changes);
        }
        self.filesystem_observations.filesystem.replace(state);
    }

    /// Walk a probed pipeline's stages each against what its peers may
    /// change, as [`LaneRegion`] says, until the returned guard drops.
    pub(crate) fn enter_pipeline_lanes(
        &self,
        entry: RegionEntryFilesystem,
        changes: LaneChanges,
    ) -> Option<PipelineLanes<'_>> {
        let depth = changes.depth?;
        self.filesystem_observations
            .lane_regions
            .borrow_mut()
            .push(LaneRegion {
                depth,
                entry: entry.0,
                lanes: changes.lanes,
                probed: self.filesystem_observations.filesystem.borrow().clone(),
                walked: FilesystemState::default(),
            });
        Some(PipelineLanes(self))
    }

    /// Enter the stage at `position` of the pipeline numbering its stages at
    /// the current depth.
    pub(crate) fn enter_stage(&self, position: usize) {
        let depth = self.filesystem_observations.stages.borrow().len();
        self.filesystem_observations
            .stages
            .borrow_mut()
            .push(position);
        if self.measuring() {
            return;
        }
        let regions = self.filesystem_observations.lane_regions.borrow();
        let Some(region) = regions.last().filter(|region| region.depth == depth) else {
            return;
        };
        let mut state = region.entry.clone();
        for (lane, changes) in &region.lanes {
            if *lane != Some(position) {
                state.absorb(changes.clone());
            }
        }
        state.absorb(region.walked.clone());
        self.filesystem_observations.filesystem.replace(state);
    }

    /// Leave the current stage: between and after its stages, a pipeline
    /// meets every change its probe noted.
    pub(crate) fn leave_stage(&self) {
        self.filesystem_observations.stages.borrow_mut().pop();
        if self.measuring() {
            return;
        }
        let depth = self.filesystem_observations.stages.borrow().len();
        let regions = self.filesystem_observations.lane_regions.borrow();
        let Some(region) = regions.last().filter(|region| region.depth == depth) else {
            return;
        };
        let mut state = region.probed.clone();
        state.absorb(region.walked.clone());
        self.filesystem_observations.filesystem.replace(state);
    }
}
