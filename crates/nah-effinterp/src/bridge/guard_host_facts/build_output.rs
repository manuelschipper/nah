//! Selection of rebuildable and Git-ignored build-output directories for
//! recursive deletes.

use nah_proto::labels::lexically_contains;
use nah_proto::observation::{
    NestedRepositoryObservation, Observation, ObservationQuery, ObservationValue, Observed,
    PathKind,
};

use super::observed_paths::effect_selects_recursively;
use crate::bridge::git_loss::{
    ignored_directory_inputs_unchanged, judged_deleted_paths, observed_nested_repository,
};
use crate::plan_view::PlanView;

/// Whether a recursive delete of `glob`, whose observed bound is `bound`,
/// selects only build output by name: the bound lies in a folder tools
/// rebuild, or the glob's last component names one
/// (`build_output_directory`: `*/__pycache__`, `crates/*/target`) or a
/// by-product file (`build_output_file`: `lib/*.o`).
pub(super) fn selects_build_output(
    glob: &str,
    bound: &str,
    platform: nah_proto::ctx::Platform,
) -> bool {
    nah_proto::labels::build_output_ancestor(bound, platform).is_some()
        || nah_proto::labels::build_output_directory(glob)
        || nah_proto::labels::build_output_file(glob)
}

/// Whether a recursive delete of `target` inside `project` takes only
/// output tools rebuild, which it loses nothing by deleting whatever Git
/// or the project holds of it, and a finished search below what it
/// reaches found no repository and no link (`observed_nested_repository`
/// answers `Absent`). A named path qualifies when it, or a folder above
/// it below the project, has a name tools rebuild
/// (`build_output_ancestor`). A pattern, searched below its literal start
/// `bound`, qualifies when that folder lies in such a folder, or its last
/// component names one (`*/__pycache__`, `crates/*/target`), or names a
/// by-product file (`lib/*.o`) and the complete listing below `bound`
/// shows that no entry it matches holds a file
/// (`matched_entries_hold_no_file`): a folder that merely ends in `.so`
/// is no by-product. What an earlier step writes into such a folder
/// counts as its output.
pub(super) fn deletes_rebuilt_output(
    view: &PlanView<'_>,
    observation: &Observation,
    effect: &effinterp_proto::Effect,
    project: &str,
    target: &str,
    bound: &str,
    pattern: bool,
) -> bool {
    use nah_proto::labels::{build_output_ancestor, build_output_directory, build_output_file};
    let platform = view.authority().platform();
    let in_rebuilt_folder = |path: &str| {
        build_output_ancestor(path, platform).is_some_and(|folder| {
            lexically_contains(project, folder, platform)
                && !nah_proto::labels::lexical_path::same_path(folder, project, platform)
        })
    };
    let nothing_nested = |path: &str| {
        observed_nested_repository(observation, path, platform)
            == Some(NestedRepositoryObservation::Absent)
    };
    if !pattern {
        return in_rebuilt_folder(target) && nothing_nested(target);
    }
    let matches_no_folder_of_files = || {
        crate::observation_request::observation_bound(&effect.resource).is_some_and(
            |(bound, suffix)| {
                view.observed_path(&bound).is_some_and(|observed| {
                    crate::annotate::listed_selection::matched_entries_hold_no_file(
                        suffix, observed, platform,
                    )
                })
            },
        )
    };
    (in_rebuilt_folder(bound)
        || build_output_directory(target)
        || build_output_file(target) && matches_no_folder_of_files())
        && nothing_nested(bound)
}

/// Whether the recursive delete at `index` removes only a Git-ignored
/// rebuildable directory (or a concrete target inside one in the same
/// repository) with no nested repository and unchanged inputs. False for
/// startup code.
pub(super) fn deletes_ignored_build_output(
    view: &PlanView<'_>,
    observation: &Observation,
    startup_code: bool,
    index: usize,
    model_identity_established: impl Fn(usize) -> bool,
) -> bool {
    ignored_build_output_target(
        view,
        observation,
        startup_code,
        index,
        &model_identity_established,
    ) && ignored_directory_inputs_unchanged(view, index, |other| {
        ignored_build_output_target(
            view,
            observation,
            startup_code,
            other,
            &model_identity_established,
        )
    })
}

fn ignored_build_output_target(
    view: &PlanView<'_>,
    observation: &Observation,
    startup_code: bool,
    index: usize,
    model_identity_established: &impl Fn(usize) -> bool,
) -> bool {
    use crate::observation_request::{deletes_through_wildcard_directories, observation_bound};
    let plan = view.plan();
    let platform = view.authority().platform();
    let effect = &plan.effects[index];
    if startup_code
        || !effect_selects_recursively(plan, index)
        || !model_identity_established(index)
        || crate::observation_request::reads_through_links(effect)
        || deletes_through_wildcard_directories(effect, &effect.resource)
        // A followed parent can rewrite the spelling. The engine's
        // link observations for `link/` and `link/..` instead cite the
        // operand and model as antecedents of the lookup.
        || crate::annotate::spelled_path(effect).is_some()
    {
        return false;
    }
    let Some((bound, _)) = observation_bound(&effect.resource) else {
        return false;
    };
    let Ok([target]): Result<[String; 1], _> = judged_deleted_paths(plan, effect).try_into() else {
        return false;
    };
    let Some(build_directory) = crate::bridge::git_loss::rebuildable_ancestor(&target, platform)
    else {
        return false;
    };
    if (build_directory != target
        && (!matches!(
            effect.resource,
            effinterp_proto::ResourceExpr::Concrete { .. }
        ) || lexically_contains(build_directory, view.authority().home().as_str(), platform)))
        || plan.provenance.iter().any(|node| {
            matches!(&node.kind, effinterp_proto::ProvenanceKind::HostObservation {
                outcome: effinterp_proto::ObservationOutcome::Path(path), ..
            } if path.kind == effinterp_proto::PathKind::Symlink)
                && !node.antecedents.is_empty()
                && node
                    .antecedents
                    .iter()
                    .all(|reference| effect.provenance.contains(reference))
        })
        || !view.observed_path(&bound).is_some_and(|path| {
            path.kind() == PathKind::Directory
                && path.realpath().is_some_and(|real| real.as_str() == target)
        })
        || observed_nested_repository(observation, &target, platform)
            != Some(NestedRepositoryObservation::Absent)
    {
        return false;
    }
    let build_state =
        observation
            .facts()
            .iter()
            .find_map(|fact| match (fact.query(), fact.value()) {
                (
                    ObservationQuery::GitState {
                        pathspecs,
                        repository,
                        filesystem_delete: true,
                        untracked: Some(nah_proto::observation::GitCleanIgnored::Also),
                        ..
                    },
                    ObservationValue::GitState {
                        observed: Observed::Ok { value },
                    },
                ) if repository.is_default()
                    && matches!(pathspecs.as_slice(), [pathspec]
                if crate::bridge::git_loss::deleted_path(pathspec) == build_directory) =>
                {
                    Some(value)
                }
                _ => None,
            });
    build_state.is_some_and(|state| {
        state.ignored_untracked_directory()
            // An intervening checkout may track work ignored by the
            // repository that owns the build directory.
            && (build_directory == target
                || crate::bridge::git_loss::observed_git_states(
                    observation,
                    &target,
                    Default::default(),
                    true,
                    false,
                )
                .any(|target| target.top_level() == state.top_level()))
    })
}
