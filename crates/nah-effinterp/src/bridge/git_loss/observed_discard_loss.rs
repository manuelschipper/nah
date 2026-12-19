use nah_proto::labels::{join_lexical_path, lexically_contains};
use nah_proto::observation::{
    NestedRepositoryObservation, Observation, ObservationValue, Observed,
};

use super::discard_states::discard_states;
use super::recursive_delete::{deleted_path, observed_nested_repository};
use super::ref_deletion::{deletes_stash, dropped_stash_entry, ref_deletion};
use super::{host_selected_worktree, observed_git_states};
use crate::bridge::shell_order::runs_after_command;

/// Whether the effect takes exactly what it names: no pattern, which may
/// select less than the folder it is observed by; a stash entry or refs Nah
/// tells.
pub(super) fn exact_discard_selection(effect: &effinterp_proto::Effect) -> bool {
    use effinterp_proto::{AttrValue, ResourceExpr, ResourceIdentity};
    fn exact(resource: &ResourceExpr) -> bool {
        match resource {
            ResourceExpr::Pattern { .. } | ResourceExpr::Unresolved { .. } => false,
            ResourceExpr::Join { parts } => parts.iter().all(exact),
            ResourceExpr::Union { alternatives } => alternatives.iter().all(exact),
            ResourceExpr::Concrete {
                identity:
                    ResourceIdentity::GitRepository {
                        pathspec: Some(pathspec),
                        ..
                    },
            } => exact(pathspec),
            _ => true,
        }
    }
    let flag = |name| effect.attributes.get(name) == Some(&AttrValue::Bool(true));
    match effect.operation.as_str() {
        "git.recovery_destroy_request" if flag("stash") => flag("target_complete"),
        "git.ref_delete_request" => ref_deletion(effect).is_some(),
        _ => exact(&effect.resource),
    }
}

pub(super) fn read_discard_state<'a>(
    observation: &'a Observation,
    judged: &super::DiscardState<'_>,
) -> Option<&'a nah_proto::observation::GitStateObservation> {
    use nah_proto::observation::ObservationQuery;
    observation
        .facts()
        .iter()
        .find_map(|fact| match (fact.query(), fact.value()) {
            (
                ObservationQuery::GitState {
                    requested,
                    repository,
                    filesystem_delete,
                    pathspecs,
                    pathspec_options,
                    requires_no_replace_refs,
                    restores,
                    untracked,
                    ..
                },
                ObservationValue::GitState {
                    observed: Observed::Ok { value },
                },
            ) if requested == judged.directory.as_ref()
                && repository == &judged.repository
                && *filesystem_delete == judged.filesystem_delete
                && pathspecs == &judged.pathspecs
                && pathspec_options == &judged.pathspec_options
                && *requires_no_replace_refs == judged.requires_no_replace_refs
                && restores == &judged.restores
                && untracked == &judged.untracked =>
            {
                Some(value)
            }
            _ => None,
        })
}

/// Operation-specific observed facts evaluated by [`observed_state_loses_nothing`].
#[derive(Clone, Copy, Debug)]
pub(super) enum ObservedDiscardState {
    RefDelete {
        has_ref_deletion: bool,
        deleted_refs_reached: Option<bool>,
    },
    StashDestroy {
        stash_entries: bool,
        target_reached: Option<bool>,
    },
    FilesystemDeleteTrackedOnly {
        restores_nothing: Option<bool>,
    },
    FilesystemDeleteTree {
        avoids_repo_and_git_dir: bool,
        restores_nothing: Option<bool>,
        rebuilt_only: bool,
        untracked: Option<bool>,
    },
    WorktreeDiscard {
        names_top_level: bool,
        checks_restores: bool,
        restores_nothing: Option<bool>,
        checks_untracked: bool,
        untracked: Option<bool>,
    },
}

/// Pure fail-closed predicate: whether one observed Git state proves the
/// discard/delete loses nothing. Any missing (`None`) or dirty/unreached
/// observation returns `false`.
pub(super) const fn observed_state_loses_nothing(state: ObservedDiscardState) -> bool {
    match state {
        ObservedDiscardState::RefDelete {
            has_ref_deletion,
            deleted_refs_reached,
        } => has_ref_deletion && matches!(deleted_refs_reached, Some(true)),
        ObservedDiscardState::StashDestroy {
            stash_entries,
            target_reached,
        } => !stash_entries || matches!(target_reached, Some(true)),
        ObservedDiscardState::FilesystemDeleteTrackedOnly { restores_nothing } => {
            matches!(restores_nothing, Some(true))
        }
        ObservedDiscardState::FilesystemDeleteTree {
            avoids_repo_and_git_dir,
            restores_nothing,
            rebuilt_only,
            untracked,
        } => {
            avoids_repo_and_git_dir
                && matches!(restores_nothing, Some(true))
                && (rebuilt_only || matches!(untracked, Some(false)))
        }
        ObservedDiscardState::WorktreeDiscard {
            names_top_level,
            checks_restores,
            restores_nothing,
            checks_untracked,
            untracked,
        } => {
            names_top_level
                && (!checks_restores || matches!(restores_nothing, Some(true)))
                && (!checks_untracked || matches!(untracked, Some(false)))
        }
    }
}

/// Whether the observation of the state before the call shows that the
/// discard, drop, ref delete or recursive delete the effect requests finds
/// nothing to take (`true`) or work (`false`), with the top levels of the
/// trees it acts on (for a delete, the paths it deletes); `None` where an
/// observation it needs is missing.
pub(super) fn observed_discard_loss(
    view: &crate::plan_view::PlanView<'_>,
    observation: &Observation,
    effect_index: usize,
) -> Option<(bool, Vec<String>)> {
    use effinterp_proto::AttrValue;
    let plan = view.plan();
    let effect = &plan.effects[effect_index];
    let judged = discard_states(plan, effect)?;
    let platform = view.authority().platform();
    let flag = |name| effect.attributes.get(name) == Some(&AttrValue::Bool(true));
    let states = judged
        .iter()
        .map(|judged| read_discard_state(observation, judged).map(|value| (judged, value)))
        .collect::<Option<Vec<_>>>()?;
    // A discard acts on the whole tree its repository's top level starts,
    // wherever inside it Git was pointed; a delete only on what it deletes.
    let top_levels = if effect.operation.as_str() == "filesystem.delete" {
        judged
            .iter()
            .flat_map(|judged| {
                judged
                    .pathspecs
                    .iter()
                    .map(|pathspec| deleted_path(pathspec))
            })
            .map(str::to_owned)
            .collect::<Vec<_>>()
    } else {
        states
            .iter()
            .map(|(_, state)| state.top_level().as_str().to_owned())
            .collect::<Vec<_>>()
    };
    let nothing_observed = states.iter().all(|(judged, state)| {
        // `git update-ref -d refs/stash` drops every entry, as a stash
        // drop would.
        let stash_deleted = ref_deletion(effect).is_some_and(|deleted| deletes_stash(&deleted));
        let observed = match effect.operation.as_str() {
            "git.ref_delete_request" if !flag("stash") && !stash_deleted => {
                ObservedDiscardState::RefDelete {
                    has_ref_deletion: ref_deletion(effect).is_some(),
                    deleted_refs_reached: state.deleted_refs_reached(),
                }
            }
            "git.recovery_destroy_request" | "git.ref_delete_request" => {
                ObservedDiscardState::StashDestroy {
                    stash_entries: state.stash_entries(),
                    target_reached: state.stash_reached().map(|reached| {
                        match dropped_stash_entry(effect) {
                            // Git drops nothing past the last entry.
                            Some(entry) => reached.get(entry).is_none_or(|reached| *reached),
                            None => reached.iter().all(|reached| *reached),
                        }
                    }),
                }
            }
            // A recursive delete loses what `HEAD` does not hold as it is
            // and every untracked or ignored entry, unless it deletes only
            // folders tools rebuild, below which a finished search found no
            // repository. It also takes the repository itself where it
            // reaches the top level or the `.git` folder in it.
            // A forced `git rm` takes no untracked entry, nor the repository.
            "filesystem.delete" if flag("tracked_only") => {
                ObservedDiscardState::FilesystemDeleteTrackedOnly {
                    restores_nothing: state.restores_nothing(),
                }
            }
            "filesystem.delete" => {
                let top_level = state.top_level().as_str();
                let git_dir = join_lexical_path(top_level, ".git", platform);
                let deleted = judged
                    .pathspecs
                    .iter()
                    .map(|pathspec| deleted_path(pathspec));
                let rebuilt_only = deleted.clone().all(|deleted| {
                    nah_proto::labels::git_build_output_directory(deleted)
                        && observed_nested_repository(observation, deleted, platform)
                            == Some(NestedRepositoryObservation::Absent)
                });
                let avoids_repo_and_git_dir = deleted.clone().all(|deleted| {
                    !lexically_contains(deleted, top_level, platform)
                        && !lexically_contains(&git_dir, deleted, platform)
                });
                ObservedDiscardState::FilesystemDeleteTree {
                    avoids_repo_and_git_dir,
                    restores_nothing: state.restores_nothing(),
                    rebuilt_only,
                    untracked: state.untracked(),
                }
            }
            _ => {
                // A forced removal deletes the whole worktree. The state answers for
                // it only when the named path is that worktree's top level, not a
                // directory inside another tree.
                let names_top_level = effect.attributes.get("discard_mode")
                    != Some(&AttrValue::String("worktree_remove".into()))
                    || nah_proto::labels::lexical_path::same_path(
                        judged.directory.as_ref(),
                        state.top_level().as_str(),
                        platform,
                    )
                    || view
                        .observed_path(judged.directory.as_ref())
                        .and_then(|observed| observed.realpath())
                        .is_some_and(|real| real.as_str() == state.top_level().as_str());
                ObservedDiscardState::WorktreeDiscard {
                    names_top_level,
                    checks_restores: judged.restores.is_some(),
                    restores_nothing: state.restores_nothing(),
                    checks_untracked: judged.untracked.is_some(),
                    untracked: state.untracked(),
                }
            }
        };
        observed_state_loses_nothing(observed)
    });
    Some((nothing_observed, top_levels))
}

/// The name a pathspec checkout request may instead switch to, as a lone
/// operand spelled like a ref (`revision_candidate`), with every option
/// known.
pub(super) fn checkout_revision_candidate(effect: &effinterp_proto::Effect) -> Option<&str> {
    use effinterp_proto::AttrValue;
    match effect.attributes.get("revision_candidate") {
        Some(AttrValue::String(name))
            if effect.operation.as_str() == "git.worktree_discard_request"
                && effect.attributes.get("discard_state_override")
                    != Some(&AttrValue::Bool(true))
                && effect.attributes.get("options_unknown") != Some(&AttrValue::Bool(true)) =>
        {
            Some(name)
        }
        _ => None,
    }
}

/// Whether the observation shows that the checkout `effect` requests is an
/// unforced switch to the commit its lone operand names, not a copy of a
/// path of that name: Git refuses a switch that would overwrite edits or
/// untracked files, so it discards nothing (`switch_targets`). The
/// observation holds only while no step that may run before the checkout
/// can delete or rename that ref, as `git branch -m` or a pruning fetch
/// may: no other Git step that changes refs or configuration unless it
/// starts only after the checkout's command finished, and no step Nah
/// could not follow that may run Git, unless what it is stated for, such
/// as a later pull's hooks, starts only after that command finished.
/// Excuse check: a gap that may run Git before the checkout defeats it.
pub(super) fn checkout_switches_branch(
    view: &crate::plan_view::PlanView<'_>,
    observation: &Observation,
    effect: &effinterp_proto::Effect,
) -> bool {
    let plan = view.plan();
    let (Some(name), Some((worktree, repository))) = (
        checkout_revision_candidate(effect),
        host_selected_worktree(effect),
    ) else {
        return false;
    };
    let after = |other: &effinterp_proto::Effect| {
        other.execution == effect.execution || runs_after_command(view, effect, other)
    };
    let refs_as_observed = plan.boundaries.iter().all(|boundary| {
        let tied = plan
            .effects
            .iter()
            .filter(|other| {
                !boundary.provenance.is_empty()
                    && boundary
                        .provenance
                        .iter()
                        .all(|node| other.provenance.contains(node))
            })
            .collect::<Vec<_>>();
        !boundary
            .domains
            .iter()
            .any(|domain| matches!(domain.0.as_str(), "git" | "process"))
            || !tied.is_empty() && tied.iter().all(|other| after(other))
    }) && plan
        .effects
        .iter()
        .filter(|other| other.execution != effect.execution)
        .all(|other| {
            !matches!(
                other.operation.as_str(),
                "git.ref_update"
                    | "git.ref_delete_request"
                    | "git.remote_sync"
                    | "git.config_write"
                    | "git.history_rewrite"
                    | "git.history_rewrite_request"
            ) || after(other)
        });
    refs_as_observed
        && observed_git_states(
            observation,
            worktree,
            repository,
            false,
            effect.attributes.get("no_replace_objects")
                == Some(&effinterp_proto::AttrValue::Bool(true)),
        )
        .any(|state| {
            state
                .switch_targets()
                .is_some_and(|targets| targets.iter().any(|target| target == name))
        })
}
