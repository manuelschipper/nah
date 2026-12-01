use nah_proto::effinterp_proto;
use nah_proto::observation::PathKind;

use crate::supplied_state::{DeclaredPath, ObservationFixture};

/// Host file mutations include Git worktree changes as well as filesystem effects.
pub(super) fn mutates_host_files(effect: &effinterp_proto::Effect) -> bool {
    let operation = effect.operation.as_str();
    effect.realm.is_host()
        && (operation.starts_with("filesystem.") && operation != "filesystem.read"
            || operation.starts_with("git.worktree_")
            || matches!(operation, "git.clean_request" | "git.reset_request"))
}

/// Disjoint spellings still need observed identity evidence, including for missing paths.
pub(super) fn disjoint_replay_mutation(
    effect: &effinterp_proto::Effect,
    state: &ObservationFixture,
    path: &str,
) -> bool {
    use effinterp_proto::{ResourceExpr, ResourceIdentity};
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path: changed },
    } = &effect.resource
    else {
        return false;
    };
    let overlaps = |other| paths_overlap(state, path, other);
    if overlaps(changed) {
        return false;
    }
    let Some(entry) = state.declared_path(changed) else {
        return false;
    };
    match entry.kind {
        // An absent leaf can be created independently when its parent is
        // known, or when the observation gives its path through that parent.
        PathKind::Missing => missing_path_is_disjoint(state, changed, path, &entry),
        PathKind::Directory => entry.realpath.is_some_and(|realpath| !overlaps(realpath)),
        // Distinct regular-file spellings can still be hard links. Only
        // operations that remove an entry leave the other entry intact.
        PathKind::File
            if matches!(
                effect.operation.as_str(),
                "filesystem.delete" | "filesystem.move"
            ) =>
        {
            entry.realpath.is_some_and(|realpath| !overlaps(realpath))
        }
        _ => false,
    }
}

/// A file opened for output can truncate its input through an alias. An
/// observed missing leaf with a known lookup establishes independence.
pub(super) fn supplied_creation_is_disjoint(
    state: &ObservationFixture,
    created: &str,
    input: &str,
) -> bool {
    let Some(entry) = state
        .declared_path(created)
        .filter(|entry| entry.kind == PathKind::Missing)
    else {
        return false;
    };
    state
        .declared_path(input)
        .and_then(|input| input.realpath)
        .is_some_and(|realpath| {
            [input, realpath].into_iter().all(|path| {
                !paths_overlap(state, path, created)
                    && missing_path_is_disjoint(state, created, path, &entry)
            })
        })
}

fn missing_path_is_disjoint(
    state: &ObservationFixture,
    created: &str,
    input: &str,
    entry: &DeclaredPath<'_>,
) -> bool {
    entry.followed.map_or_else(
        || {
            entry.resolved == created
                && created.rsplit_once('/').is_some_and(|(parent, _)| {
                    let parent = if parent.is_empty() { "/" } else { parent };
                    state.declared_path(parent).is_some_and(|parent_entry| {
                        parent_entry.kind == PathKind::Directory
                            && parent_entry.realpath == Some(parent)
                    })
                })
        },
        |followed| !paths_overlap(state, input, followed),
    )
}

fn paths_overlap(state: &ObservationFixture, left: &str, right: &str) -> bool {
    nah_proto::labels::lexically_contains(left, right, state.platform())
        || nah_proto::labels::lexically_contains(right, left, state.platform())
}

/// Whether call-entry state can still describe this host path. A plan may
/// have conditional or concurrent effects, so an overlapping mutation
/// needs a separate ordering and content proof.
pub(super) fn supplied_path_is_unchanged(
    plan: &effinterp_proto::Plan,
    index: usize,
    path: &str,
    platform: nah_proto::ctx::Platform,
) -> bool {
    use effinterp_proto::{ResourceExpr, ResourceIdentity};
    plan.effects.iter().enumerate().all(|(other, effect)| {
        other == index
            || !effect.realm.is_host()
            || !matches!(effect.operation.as_str(), "filesystem.write" | "filesystem.create" | "filesystem.delete" | "filesystem.move")
            || matches!(&effect.resource, ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path: changed } }
                if !nah_proto::labels::lexically_contains(changed, path, platform))
    })
}

/// A mode change can describe a later create only while its initial absence is usable.
pub(super) fn keeps_mode_change_evidence(
    effect: &effinterp_proto::Effect,
    state: &ObservationFixture,
    path: &str,
) -> bool {
    use effinterp_proto::{AttrValue, ResourceExpr, ResourceIdentity};
    !mutates_host_files(effect)
        || matches!(effect.operation.as_str(), "filesystem.metadata")
            && matches!(effect.attributes.get("action"), Some(AttrValue::String(action)) if action == "chmod")
        || matches!(&effect.resource, ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } }
            if path == "/dev/null" && effect.operation.as_str() == "filesystem.write")
        || disjoint_replay_mutation(effect, state, path)
}

#[cfg(test)]
mod tests;
