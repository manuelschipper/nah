use effinterp_proto::{ResourceExpr, ResourceIdentity};

use super::{SourceWrite, source_mutation_reaches};
use crate::builder::{GitConfigWrite, PlanBuilder};

/// Where the unordered-region hazards stood when a region began.
#[derive(Clone, Copy)]
pub(crate) struct HazardDepth {
    source: usize,
    source_end: usize,
    git_config: usize,
}

/// The hazards of one region, lifted while a walk meets its writes in order.
pub(crate) struct SuspendedHazards {
    source: Vec<SourceHazard>,
    git_config: Vec<(Option<(usize, usize)>, GitConfigWrite)>,
}

pub(crate) type SourceMutation = (ResourceExpr, bool, Vec<usize>);

pub(in crate::builder) struct SourceHazard {
    pub(in crate::builder) resource: ResourceExpr,
    pub(in crate::builder) changes_identity: bool,
    pub(super) background: bool,
    mark: usize,
    stage: Option<(usize, usize)>,
}

impl PlanBuilder {
    /// Enter the pipeline stage at `position` of the innermost pipeline.
    pub(crate) fn push_pipeline_stage(&mut self, position: usize) {
        self.pipeline_stages.push(position);
        self.budget.enter_stage(position);
    }

    pub(crate) fn pop_pipeline_stage(&mut self) {
        self.pipeline_stages.pop();
        self.budget.leave_stage();
    }

    /// How many pipeline stages enclose the walk; a pipeline that starts
    /// here numbers its stages at this depth.
    pub(crate) fn pipeline_stage_depth(&self) -> usize {
        self.pipeline_stages.len()
    }

    /// The innermost pipeline stage being walked, as a stage-stack depth
    /// and position.
    pub(crate) fn current_pipeline_stage(&self) -> Option<(usize, usize)> {
        let depth = self.pipeline_stages.len().checked_sub(1)?;
        Some((depth, self.pipeline_stages[depth]))
    }

    /// Run `walk`, the producer of a loop at pipeline `stage` that reads its
    /// printed paths one by one, with that stage's writes lifted from its
    /// reads: the body deletes what the producer has printed, and an
    /// operand the body's walk could not resolve would otherwise leave every
    /// path the producer lists unknown.
    pub(crate) fn with_item_loop_writes_lifted<T>(
        &mut self,
        stage: (usize, usize),
        walk: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let previous = self.item_loop_stage.replace(stage);
        let walked = walk(self);
        self.item_loop_stage = previous;
        walked
    }

    /// Reads cannot assume ordering against concurrent writes or later iterations.
    pub(crate) fn push_source_hazards(
        &mut self,
        mutations: Vec<SourceMutation>,
        git_config_writes: Vec<GitConfigWrite>,
        stage_depth: Option<usize>,
        background: bool,
    ) -> HazardDepth {
        let mut depth = HazardDepth {
            source: self.source_hazards.len(),
            source_end: 0,
            git_config: self.git_config_hazards.len(),
        };
        let mark = self.source_writes.len();
        self.source_hazards.extend(mutations.into_iter().map(
            |(resource, changes_identity, stages)| SourceHazard {
                resource,
                changes_identity,
                background,
                mark,
                stage: stage_depth.and_then(|depth| Some((depth, *stages.get(depth)?))),
            },
        ));
        depth.source_end = self.source_hazards.len();
        self.git_config_hazards
            .extend(git_config_writes.into_iter().map(|write| {
                let stage =
                    stage_depth.and_then(|depth| Some((depth, *write.pipeline_stages.get(depth)?)));
                (stage, write)
            }));
        depth
    }

    /// A stage's own commands run in order; only its peers race its reads.
    pub(in crate::builder) fn source_hazards_at_current_stage(
        &self,
    ) -> impl Iterator<Item = &SourceHazard> {
        self.source_hazards.iter().filter(|hazard| {
            (self.item_loop_stage.is_none() || hazard.stage != self.item_loop_stage)
                && hazard.stage.is_none_or(|(depth, writer)| {
                    self.pipeline_stages
                        .get(depth)
                        .is_none_or(|reader| *reader != writer)
                })
        })
    }

    /// Whether the write at `index` is the only mutation of `path` that the
    /// enclosing unordered regions can make. A pipeline that writes one file
    /// once still leaves that write's bytes in place when it completes; the
    /// other stages' reads keep seeing its hazard.
    pub(super) fn sole_region_write(
        &self,
        index: usize,
        path: &str,
        may_alias: &impl Fn(&ResourceExpr, &str) -> bool,
    ) -> bool {
        let reaches = |resource: &ResourceExpr| {
            source_mutation_reaches(resource, path) || may_alias(resource, path)
        };
        let mut hazards = self
            .source_hazards_at_current_stage()
            .filter(|hazard| reaches(&hazard.resource));
        let Some(SourceHazard {
            resource,
            background,
            mark,
            ..
        }) = hazards.next()
        else {
            return true;
        };
        hazards.next().is_none()
            && !background
            && *resource == self.source_writes[index].resource
            && index >= *mark
            && self.source_writes[*mark..]
                .iter()
                .enumerate()
                .all(|(offset, write)| mark + offset == index || !reaches(&write.resource))
    }

    /// Future caller writes stop racing the job once its body is analyzed.
    /// Keep hazards introduced by nested background work inside that body.
    pub(crate) fn truncate_background_read_hazards(&mut self, depth: HazardDepth) {
        self.git_config_hazards.truncate(depth.git_config);
        self.source_hazards.drain(depth.source..depth.source_end);
    }

    /// Lift the hazards of the region begun at `depth` for a walk that meets
    /// each of its writes in order, as one iteration of a loop walked once
    /// per iteration does; [`Self::resume_source_hazards`] restores them.
    pub(crate) fn suspend_source_hazards(&mut self, depth: HazardDepth) -> SuspendedHazards {
        SuspendedHazards {
            source: self.source_hazards.split_off(depth.source),
            git_config: self.git_config_hazards.split_off(depth.git_config),
        }
    }

    pub(crate) fn resume_source_hazards(&mut self, suspended: SuspendedHazards) {
        self.source_hazards.extend(suspended.source);
        self.git_config_hazards.extend(suspended.git_config);
    }

    pub(crate) fn truncate_source_hazards(&mut self, depth: HazardDepth) {
        self.git_config_hazards.truncate(depth.git_config);
        let depth = depth.source;
        // A refused source expansion can hide the writes found by the probe.
        // Keep them as unknown mutations after the region, while background
        // work remains concurrent even with later sequential writes.
        // A hazard the region itself recorded as its one write of that exact
        // resource is already in `source_writes`, in order.
        let hazards = self.source_hazards.split_off(depth);
        let recorded = |resource: &ResourceExpr, mark: usize| {
            hazards
                .iter()
                .filter(|hazard| &hazard.resource == resource)
                .count()
                == 1
                && self.source_writes[mark..]
                    .iter()
                    .filter(|write| write.effect.is_some() && &write.resource == resource)
                    .count()
                    == 1
        };
        let replay: Vec<bool> = hazards
            .iter()
            .map(|hazard| !recorded(&hazard.resource, hazard.mark))
            .collect();
        for (hazard, replay) in hazards.into_iter().zip(replay) {
            if hazard.background {
                self.source_hazards.push(hazard);
            } else if replay {
                self.source_writes.push(SourceWrite {
                    resource: hazard.resource,
                    placed_entries: None,
                    directory_placement_certain: false,
                    changes_identity: hazard.changes_identity,
                    effect: None,
                    content: None,
                    subject_spans: Vec::new(),
                    plain_content_write: false,
                    copied_from: None,
                    copy_input: None,
                    pipeline_stages: self.pipeline_stages.clone(),
                    conditions: None,
                    fresh: false,
                    copies_files_on_disk: false,
                    git_worktree_write: false,
                });
            }
        }
    }

    // A newly created link or replaced directory can redirect later writes.
    // Current filesystem metadata cannot prove those future targets disjoint.
    // A move names the path it vacates, so a later write there makes a new
    // entry and one beneath it fails: a move redirects nothing.
    pub(super) fn source_identity_changed(
        &self,
        path: &str,
        before: usize,
        may_alias: &impl Fn(&ResourceExpr, &str) -> bool,
    ) -> bool {
        self.source_writes[..before].iter().any(|write| {
            write.changes_identity
                && write.effect.is_none_or(|slot| {
                    self.effects[slot as usize].operation.as_str() != "filesystem.move"
                })
                && (write.reaches(path) || write.may_alias(path, may_alias))
        }) || self.source_hazards_at_current_stage().any(|hazard| {
            hazard.changes_identity
                && (source_mutation_reaches(&hazard.resource, path)
                    || may_alias(&hazard.resource, path))
        })
    }

    pub(super) fn source_mutation_redirected(
        &self,
        resource: &ResourceExpr,
        before: usize,
        may_alias: &impl Fn(&ResourceExpr, &str) -> bool,
    ) -> bool {
        match resource {
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } => self.source_identity_changed(path, before, may_alias),
            ResourceExpr::Pattern {
                pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
            } if !glob.contains(['*', '?', '[', '{', '\\']) => {
                self.source_identity_changed(glob, before, may_alias)
            }
            ResourceExpr::Union { alternatives } => alternatives
                .iter()
                .any(|resource| self.source_mutation_redirected(resource, before, may_alias)),
            ResourceExpr::Join { parts } => {
                let mut parts = parts.as_slice();
                if matches!(parts.first(), Some(ResourceExpr::Parameter { name }) if name == "cwd")
                {
                    parts = &parts[1..];
                }
                let Some(parts) = parts
                    .iter()
                    .map(|part| match part {
                        ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { path },
                        } => Some(path.as_str()),
                        _ => None,
                    })
                    .collect::<Option<Vec<_>>>()
                else {
                    return false;
                };
                self.source_identity_changed(
                    &crate::paths::normalize_path(&parts.join("/")),
                    before,
                    may_alias,
                )
            }
            _ => false,
        }
    }
}
