//! Host-observed path kinds, canonical locations, spellings, link-crossing
//! readings, whole-folder pattern selections, and regular-file moves.

use nah_proto::ctx::Platform;
use nah_proto::guard_host::LinkedReading;
use nah_proto::labels::lexical_path::same_slash_path_spelling;
use nah_proto::labels::{join_lexical_path, lexically_contains};
use nah_proto::observation::{
    Observation, ObservationQuery, ObservationValue, Observed, PathKind, SymlinkTraversal,
};

use super::HostReach;
use crate::bridge::git_loss::{discard_invocation_preserves, leaves_repositories_unchanged};
use crate::bridge::shell_order::{AfterDelete, shell_effects_spelled_in_order};
use crate::plan_view::PlanView;

/// A non-recursive, link-free observation of the path at `requested`.
pub(in crate::bridge) fn identity_path_query(key: String, requested: String) -> ObservationQuery {
    ObservationQuery::Path {
        key,
        requested,
        cwd_key: crate::observation_request::CWD_KEY.into(),
        inspect_descendants: false,
        symlink_traversal: SymlinkTraversal::None,
        skip_ignored: false,
    }
}

/// Whether `queries` already contains a path query for `path`.
pub(in crate::bridge) fn requests_path(queries: &[ObservationQuery], path: &str) -> bool {
    queries
        .iter()
        .any(|query| matches!(query, ObservationQuery::Path { requested, .. } if requested == path))
}

/// The kind of the path the observation names `requested`, under any key and
/// by either separator spelling (`same_slash_path_spelling`).
pub(super) fn observed_path_kind(
    observation: &Observation,
    requested: &str,
    platform: Platform,
) -> Option<PathKind> {
    observation
        .facts()
        .iter()
        .find_map(|fact| match (fact.query(), fact.value()) {
            (
                ObservationQuery::Path {
                    requested: asked, ..
                },
                ObservationValue::Path {
                    observed: Observed::Ok { value },
                },
            ) if same_slash_path_spelling(asked, requested, platform) => Some(value.kind()),
            _ => None,
        })
}

/// The kind of the delete or move target at `target`: the bridge's
/// observation of it, or else the answer the engine recorded for an effect on
/// it.
pub(super) fn observed_target_kind(view: &PlanView<'_>, target: &str) -> Option<PathKind> {
    if let Some(observed) = view.observed_entry(target) {
        return Some(observed.kind());
    }
    let plan = view.plan();
    let platform = view.authority().platform();
    plan.effects.iter().find_map(|effect| {
        let (_, effinterp_proto::ObservationOutcome::Path(fact)) =
            crate::observation_request::effect_path_observation(plan, effect)?
        else {
            return None;
        };
        let recorded = crate::observation_request::recorded_path(fact, platform)?;
        same_slash_path_spelling(recorded.resolved().as_str(), target, platform)
            .then(|| recorded.kind())
    })
}

/// Whether the observation resolved some requested path, under any key, to
/// the directory `target`: no link itself, with `target` its canonical path.
pub(super) fn resolves_to_directory(observation: &Observation, target: &str) -> bool {
    observation.facts().iter().any(|fact| {
        matches!(fact.value(), ObservationValue::Path {
            observed: Observed::Ok { value },
        } if value.kind() == PathKind::Directory
            && value.realpath().is_some_and(|path| path.as_str() == target))
    })
}

/// Where `path` lies on the host, and whether that place looks names up
/// without regard to case: the real path the observation gives or, for a
/// path observed missing without one, the folder that holds it at that
/// folder's observed real path, joined with its name. A missing entry is
/// created there and nowhere else.
pub(super) fn observed_location(view: &PlanView<'_>, path: &str) -> Option<(String, bool)> {
    let observed = view.observed_entry(path)?;
    let folds = observed.folds_case() == Some(true);
    if let Some(real) = observed.realpath() {
        return Some((real.as_str().to_owned(), folds));
    }
    if observed.kind() != PathKind::Missing {
        return None;
    }
    let resolved = observed.resolved().as_str();
    let (folder, name) = resolved.rsplit_once(['/', '\\'])?;
    if matches!(name, "" | "." | "..") {
        return None;
    }
    let holder = view.observed_entry(if folder.is_empty() { "/" } else { folder })?;
    let real = holder
        .realpath()
        .filter(|_| holder.kind() == PathKind::Directory)?;
    Some((
        join_lexical_path(real.as_str(), name, view.authority().platform()),
        folds || holder.folds_case() == Some(true),
    ))
}

/// Whether `other` cannot put anything at `target`, a path the host
/// observed missing: it writes, creates or changes the metadata of one path
/// that is either a missing sibling of `target` whose name differs beyond
/// case (two names in one folder are two entries wherever the folder leads,
/// and a missing name is no link), or one whose observed place neither
/// holds `target`'s place nor lies inside it. A move is left out, since its
/// resource does not name where it lands.
pub(super) fn changes_elsewhere(
    view: &PlanView<'_>,
    other: &effinterp_proto::Effect,
    target: &str,
) -> bool {
    use effinterp_proto::{ResourceExpr, ResourceIdentity};
    if !matches!(
        other.operation.as_str(),
        "filesystem.write" | "filesystem.create" | "filesystem.metadata"
    ) {
        return false;
    }
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = &other.resource
    else {
        return false;
    };
    let missing = |path: &str| {
        view.observed_entry(path)
            .is_some_and(|observed| observed.kind() == PathKind::Missing)
    };
    let split = |path: &str| {
        path.rsplit_once(['/', '\\'])
            .map(|(folder, name)| (folder.to_owned(), name.to_lowercase()))
    };
    let platform = view.authority().platform();
    if missing(path)
        && missing(target)
        && split(path).zip(split(target)).is_some_and(
            |((folder, name), (target_folder, target_name))| {
                same_slash_path_spelling(&folder, &target_folder, platform)
                    && name != target_name
                    && !name.is_empty()
                    && !target_name.is_empty()
            },
        )
    {
        return true;
    }
    let (Some((location, folds)), Some((target, target_folds))) = (
        observed_location(view, path),
        observed_location(view, target),
    ) else {
        return false;
    };
    let key = |path: &str| {
        if folds || target_folds {
            path.to_lowercase()
        } else {
            path.to_owned()
        }
    };
    let (location, target) = (key(&location), key(&target));
    !lexically_contains(&location, &target, platform)
        && !lexically_contains(&target, &location, platform)
}

/// A resource's path as requested, resolved and real, sorted and deduplicated.
pub(super) fn resource_observed_path_spellings(
    view: &PlanView<'_>,
    resource: &effinterp_proto::ResourceExpr,
) -> Vec<String> {
    let mut paths = Vec::new();
    if let Some((requested, _)) = crate::observation_request::observation_bound(resource) {
        if let Some(observed) = view.observed_path(&requested) {
            paths.push(observed.resolved().as_str().to_owned());
            if let Some(realpath) = observed.realpath() {
                paths.push(realpath.as_str().to_owned());
            }
        }
        paths.push(requested.into_owned());
    }
    paths.sort();
    paths.dedup();
    paths
}

/// Whether a concrete path effect targets an observed directory, directly or
/// through a symlink whose target is a directory.
pub(super) fn targets_observed_directory(view: &PlanView<'_>, effect: usize) -> bool {
    match &view.plan().effects[effect].resource {
        effinterp_proto::ResourceExpr::Concrete {
            identity: effinterp_proto::ResourceIdentity::FsPath { path },
        } => view.observed_path(path).is_some_and(|observed| {
            observed.kind() == PathKind::Directory
                || observed.target_kind() == Some(PathKind::Directory)
        }),
        _ => false,
    }
}

/// Whether the effect at `effect` selects a directory tree recursively,
/// either by its `recursive` attribute or by reaching a whole subtree.
pub(super) fn effect_selects_recursively(plan: &effinterp_proto::Plan, effect: usize) -> bool {
    let effect = &plan.effects[effect];
    effect.attributes.get("recursive") == Some(&effinterp_proto::AttrValue::Bool(true))
        || crate::observation_request::subtree_reached_whole(plan, effect)
}

/// Whether a host pattern delete, overwrite, or truncate matches some file
/// and no entry holding files below it, so taking its matched entries empties
/// the folder. `rmdir` (`directory = true`) removes only empty directories,
/// so no file.
pub(super) fn takes_matched_entries_whole(
    view: &PlanView<'_>,
    effect: &effinterp_proto::Effect,
    pattern: &effinterp_proto::ResourceExpr,
) -> bool {
    let empties =
        |name| effect.attributes.get(name) == Some(&effinterp_proto::AttrValue::Bool(true));
    effect.realm.is_host()
        // An `rmdir` removes only empty directories, so no file.
        && (effect.operation.as_str() == "filesystem.delete" && !empties("directory")
            || effect.operation.as_str() == "filesystem.write"
                && (empties("truncate") || empties("overwrite")))
        && crate::observation_request::observation_bound(pattern).is_some_and(
            |(bound, suffix)| {
                view.observed_path(&bound).is_some_and(|observed| {
                    crate::annotate::listed_selection::matched_entries_empty_the_folder(
                        suffix,
                        observed,
                        view.authority().platform(),
                    )
                })
            },
        )
}

/// The readings of a recursive delete's pattern through the links on its
/// way (`annotate::listed_selection::readings_through_links`), each with
/// the scope that owns it; `None` unless a complete listing of the
/// pattern's bound names every link below it.
pub(super) fn linked_readings(
    view: &PlanView<'_>,
    effect: &effinterp_proto::Effect,
    pattern: &effinterp_proto::ResourceExpr,
) -> Option<Vec<LinkedReading>> {
    if !(effect.realm.is_host()
        && crate::observation_request::deletes_through_wildcard_directories(effect, pattern))
    {
        return Some(Vec::new());
    }
    let (bound, suffix) = crate::observation_request::observation_bound(pattern)?;
    let listing = view.followed_listing(&bound).filter(|listing| {
        listing
            .descendants()
            .is_some_and(|descendants| descendants.complete() && descendants.names_every_link())
    })?;
    let authority = view.authority();
    let platform = authority.platform();
    crate::annotate::listed_selection::readings_through_links(
        suffix,
        listing,
        platform,
        crate::observation_request::follows_final_link(pattern),
    )
    .into_iter()
    .map(|pattern| {
        let path = nah_proto::ctx::AbsolutePath::new(platform, pattern.clone()).ok()?;
        let scope = nah_proto::labels::scope::path_scope(
            &path,
            authority.observed_roots(),
            authority.home(),
            platform,
        );
        Some(LinkedReading { pattern, scope })
    })
    .collect()
}

/// Whether the move at `index` moves one concrete regular file the host
/// observed, and nothing else in the invocation can alter that source's
/// identity before the move runs. False for startup code.
pub(super) fn moves_observed_regular_file(
    view: &PlanView<'_>,
    reach: &[HostReach],
    startup_code: bool,
    index: usize,
    model_identity_established: impl Fn(usize) -> bool,
) -> bool {
    use effinterp_proto::{ResourceExpr, ResourceIdentity};
    let plan = view.plan();
    let moved = &plan.effects[index];
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = &moved.resource
    else {
        return false;
    };
    if startup_code
        || observed_target_kind(view, path) != Some(PathKind::File)
        || crate::bridge::missing_delete::startup_changes_command(plan, moved)
    {
        return false;
    }
    // The modeled transfer's landing write belongs to the move itself.
    // Other writes, including earlier or concurrent changes elsewhere
    // in the invocation, must leave its source's identity intact.
    let destination = reach[index].move_landing;
    let spellings = resource_observed_path_spellings(view, &moved.resource);
    let paths = spellings
        .iter()
        .map(String::as_str)
        .chain([path.as_str()])
        .collect::<Vec<_>>();
    let after = AfterDelete::new(view, moved);
    discard_invocation_preserves(
        view,
        &|other_index, other| {
            other_index == index
                || other.execution == moved.execution
                    && other.operation.as_str() == "filesystem.write"
                    && destination == Some(reach[other_index].target)
                || after.as_ref().is_some_and(|order| order.effect(other))
                || shell_effects_spelled_in_order(plan, moved, other)
        },
        |boundary_index, boundary| {
            after
                .as_ref()
                .is_some_and(|order| order.boundary(boundary_index, boundary))
        },
        |other_index, other| {
            model_identity_established(other_index)
                && leaves_repositories_unchanged(view, other, &paths)
        },
    )
}
