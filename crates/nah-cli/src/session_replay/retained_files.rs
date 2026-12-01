use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use nah_proto::effinterp_proto;

use crate::supplied_state::{ObservationFixture, PathFixture};

use super::MAX_RETAINED_DUMP_BYTES;
use super::asks::{self, ResolvedDelete};
use super::file_mutations::{disjoint_replay_mutation, mutates_host_files};
use super::session_file::ToolResultOutcome;

/// File observations retained through a skipped delete or a confirmed structured dump.
#[derive(Default)]
pub(super) struct RetainedFiles<'a> {
    files: BTreeMap<String, &'a PathFixture>,
    pending_retained: Option<(&'a str, Vec<(String, &'a PathFixture)>)>,
    pending_dump_paths: Option<(&'a str, Vec<String>)>,
}

impl<'a> RetainedFiles<'a> {
    /// The current snapshot takes precedence over retained files.
    pub(super) fn with_retained_files(
        &mut self,
        recorded: &'a ObservationFixture,
    ) -> Cow<'a, ObservationFixture> {
        refresh_retained_files(&mut self.files, recorded);
        recorded.with_replay_files(
            self.files
                .iter()
                .filter_map(|(path, &file)| recorded.replay_file(path).is_none().then_some(file)),
        )
    }

    /// Only a delegated call with no overlapping call can propose new retained files.
    pub(super) fn track_retained_files(
        &mut self,
        plan: Option<&effinterp_proto::Plan>,
        recorded: &'a ObservationFixture,
        state: &ObservationFixture,
        deletes: &[ResolvedDelete<'_>],
        isolated_call: Option<&'a str>,
        answered: &BTreeSet<&str>,
    ) {
        self.pending_retained = None;
        self.pending_dump_paths = None;
        if let (Some(plan), Some(id)) = (plan, isolated_call.filter(|id| answered.contains(id))) {
            let paths: BTreeSet<_> = plan.effects.iter().filter_map(dump_destination).collect();
            if !paths.is_empty() {
                self.pending_dump_paths =
                    Some((id, paths.into_iter().map(str::to_owned).collect::<Vec<_>>()));
            }
        }
        if !deletes.is_empty() || !self.files.is_empty() {
            let plan = plan.filter(|plan| {
                plan.boundaries.is_empty() && !asks::unmodeled_alias_may_apply(plan, state, deletes)
            });
            let preserves = |path: &str| {
                plan.is_some_and(|plan| preserves_replay_file(plan, deletes, state, path))
            };
            self.files.retain(|path, _| preserves(path));
            if let Some(id) = isolated_call {
                let files = deletes
                    .iter()
                    .filter(|delete| !delete.happens && preserves(delete.path))
                    .filter_map(|delete| {
                        let file = recorded
                            .replay_file(delete.path)
                            .or_else(|| self.files.get(delete.path).copied())?;
                        Some((delete.path.to_owned(), file))
                    })
                    .collect::<Vec<_>>();
                if !files.is_empty() {
                    self.pending_retained = Some((id, files));
                }
            }
        }
    }

    /// Only the matching pending call's result can confirm retained files.
    pub(super) fn settle_retained_files(
        &mut self,
        id: &str,
        outcome: ToolResultOutcome,
        state: Option<&'a ObservationFixture>,
    ) {
        if let Some((call, files)) = self.pending_retained.take()
            && call == id
            && matches!(
                outcome,
                ToolResultOutcome::Succeeded | ToolResultOutcome::Ended
            )
        {
            self.files.extend(files);
        }
        if let Some(state) = state {
            refresh_retained_files(&mut self.files, state);
        }
        if let Some((call, paths)) = self.pending_dump_paths.take()
            && call == id
            && matches!(outcome, ToolResultOutcome::Succeeded)
            && let Some(state) = state
        {
            for path in paths {
                if let Some(file) = state.replay_file(&path)
                    && state
                        .declared_path(&path)
                        .and_then(|entry| entry.contents)
                        .is_some_and(|contents| contents.len() <= MAX_RETAINED_DUMP_BYTES)
                {
                    self.files.insert(path, file);
                }
            }
        }
    }
}

/// A second mutation can invalidate a disjointness proof based on call-entry state.
pub(super) fn preserves_replay_file(
    plan: &effinterp_proto::Plan,
    deletes: &[ResolvedDelete<'_>],
    state: &ObservationFixture,
    path: &str,
) -> bool {
    let mut mutations = plan.effects.iter().enumerate().filter(|(index, effect)| {
        mutates_host_files(effect)
            && !deletes
                .iter()
                .any(|delete| delete.effect_index == *index && !delete.happens)
    });
    let Some((_, mutation)) = mutations.next() else {
        return true;
    };
    // A second mutation could change how the snapshot's disjoint spelling
    // resolves, for example by creating a link at a previously missing path.
    mutations.next().is_none() && disjoint_replay_mutation(mutation, state, path)
}

fn dump_destination(effect: &effinterp_proto::Effect) -> Option<&str> {
    use effinterp_proto::{ResourceExpr, ResourceIdentity};
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = &effect.resource
    else {
        return None;
    };
    (effect.realm.is_host()
        && effect.operation.as_str() == "filesystem.write"
        && effect.attributes.contains_key("written_data_document"))
    .then_some(path.as_str())
}

/// A regular-file observation refreshes the retained file, including when
/// only its existence was observed. An incompatible observation ends retention.
fn refresh_retained_files<'a>(
    retained: &mut BTreeMap<String, &'a PathFixture>,
    state: &'a ObservationFixture,
) {
    retained.retain(|path, file| {
        if let Some(observed) = state.replay_file(path) {
            *file = observed;
            true
        } else {
            state.can_inherit_replay_file(path)
        }
    });
}

#[cfg(test)]
mod tests;
