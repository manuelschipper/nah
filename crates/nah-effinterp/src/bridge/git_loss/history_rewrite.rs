use nah_proto::observation::{Observation, ObservationValue, Observed};

use super::git_hook_boundaries::{git_hook_boundary, hook_runners};
use super::host_selected_worktree;

/// The directory whose repository's history a request rewrites: a rebase,
/// an amend, `git filter-branch` or `git filter-repo`, or a reset that moves
/// its branch. `None` for any other effect, and for a request whose
/// repository is not the one Git finds from a named host directory.
pub(super) fn rewrite_state_path(effect: &effinterp_proto::Effect) -> Option<&str> {
    match effect.operation.as_str() {
        "git.history_rewrite_request" => host_selected_worktree(effect).map(|(path, _)| path),
        "git.reset_request" if reset_moves_head(effect) => {
            host_selected_worktree(effect).map(|(path, _)| path)
        }
        _ => None,
    }
}

/// Whether a `git reset` request moves `HEAD`, and the branch it is on, to
/// another commit: it names a revision other than `HEAD`, or one Nah cannot
/// read. A reset of paths moves nothing.
fn reset_moves_head(effect: &effinterp_proto::Effect) -> bool {
    use effinterp_proto::AttrValue;
    let attribute = |name| effect.attributes.get(name);
    effect.operation.as_str() == "git.reset_request"
        && attribute("scope") == Some(&AttrValue::String("targeted".into()))
        && (attribute("target_complete") != Some(&AttrValue::Bool(true))
            || match attribute("target") {
                None => false,
                Some(AttrValue::String(target)) => !matches!(target.as_str(), "HEAD" | "@"),
                Some(_) => true,
            })
}

/// The revision a `git reset` that moves `HEAD` names, as written.
pub(super) fn reset_target(effect: &effinterp_proto::Effect) -> Option<&str> {
    use effinterp_proto::AttrValue;
    if !reset_moves_head(effect)
        || effect.attributes.get("target_complete") != Some(&AttrValue::Bool(true))
    {
        return None;
    }
    match effect.attributes.get("target") {
        Some(AttrValue::String(target)) => Some(target),
        _ => None,
    }
}

/// Whether the observation establishes that the Git history rewrite the
/// effect requests leaves every commit it replaces in reach: a rebase, an
/// amend and a reset where Git records the move in a reflog, a reset to a
/// revision that already reaches `HEAD`'s commit, and a
/// `git filter-branch` that writes its backup under `refs/original/` over
/// none; without `--force` it refuses to write over one, so it needs no
/// observation. `git filter-repo` expires the reflogs, removes the backups
/// and prunes, so it may always lose some.
///
/// The observation is of the repository's settings, which a `-c` option, a
/// `GIT_CONFIG*` variable or one that points Git at another repository
/// overrides where the command sets it, and of the state before the
/// invocation runs: nothing else in it may change the settings or remove
/// reflog entries, and no step Nah cannot follow may touch files, Git or
/// processes, but the rewrite's own filter code and the hooks Git runs. A
/// hook is followed only where it cannot undo what keeps the commits: a
/// filter-branch writes its own backup, and Git logs a rebase, an amend or
/// a reset whatever a hook does only where it creates the reflogs it
/// writes, a setting it read when it started.
/// Excuse check: a gap spares the proof only when it is the rewrite's own or runs after it.
pub(in crate::bridge) fn git_rewrite_loses_nothing(
    view: &crate::plan_view::PlanView<'_>,
    observation: &Observation,
    effect_index: usize,
) -> bool {
    use effinterp_proto::{AttrValue, ResourceExpr};
    use nah_proto::observation::ObservationQuery;
    let plan = view.plan();
    let effect = &plan.effects[effect_index];
    // An option the model does not know may change what the rewrite moves.
    // No option of a reset changes whether Git logs the move of `HEAD`, but
    // one may take the word read as its target, so a reset with one that
    // moves `HEAD` is kept only by a reflog; taking a word never makes one
    // that names no other revision move.
    let options_unknown = effect.attributes.get("options_unknown") == Some(&AttrValue::Bool(true));
    let reset = effect.operation.as_str() == "git.reset_request";
    if options_unknown && !reset {
        return false;
    }
    if reset && !reset_moves_head(effect) {
        return true;
    }
    let Some(path) = rewrite_state_path(effect) else {
        return false;
    };
    let selected_repository =
        nah_proto::observation::GitReadRepository::from_attributes(&effect.attributes);
    let history = || {
        observation
            .facts()
            .iter()
            .find_map(|fact| match (fact.query(), fact.value()) {
                (
                    ObservationQuery::GitState {
                        requested,
                        repository,
                        filesystem_delete: false,
                        requires_no_replace_refs,
                        ..
                    },
                    ObservationValue::GitState {
                        observed: Observed::Ok { value },
                    },
                ) if requested == path
                    && repository == &selected_repository
                    && (effect.attributes.get("no_replace_objects")
                        != Some(&AttrValue::Bool(true))
                        || *requires_no_replace_refs) =>
                {
                    value.history()
                }
                _ => None,
            })
    };
    let attribute = |name| effect.attributes.get(name);
    let logged = || history().is_some_and(|history| history.moves_logged);
    // A reset to a revision that reaches `HEAD`'s commit moves the branch
    // forward, where no earlier git step in the call may move either first.
    let forward = || {
        reset_target(effect).is_some_and(|target| {
            history().is_some_and(|history| {
                history
                    .targets_holding_head
                    .iter()
                    .any(|held| held == target)
            })
        }) && plan.effects.iter().all(|other| {
            other.execution == effect.execution
                || !other.operation.as_str().starts_with("git.")
                || other.operation.as_str() == "git.read"
        })
    };
    let kept = match effect.operation.as_str() {
        "git.history_rewrite_request" => match attribute("history_operation") {
            Some(AttrValue::String(operation)) => match operation.as_str() {
                "rebase" | "amend" => logged(),
                // The observation reads only `refs/original/`, so a forced
                // run over another backup namespace may always lose some.
                "filter-branch" => {
                    attribute("force") != Some(&AttrValue::Bool(true))
                        || filter_branch_backups_default(effect)
                            && history().is_some_and(|history| !history.backups)
                }
                _ => false,
            },
            _ => false,
        },
        _ => logged() || !options_unknown && forward(),
    };
    let follows_hooks = attribute("history_operation")
        == Some(&AttrValue::String("filter-branch".into()))
        || history().is_some_and(|history| history.creates_reflogs);
    let overridden = plan
        .execution_graph
        .nodes
        .get(effect.execution.0 as usize)
        .is_none_or(|node| {
            node.environment
                .iter()
                .any(|(name, value)| value.is_some() && name.starts_with("GIT_CONFIG"))
                || node.argv.iter().any(|word| {
                    matches!(word, ResourceExpr::Literal { value }
                        if value == "-c" || value.starts_with("--config-env"))
                })
        });
    let flag = |effect: &effinterp_proto::Effect, name| {
        effect.attributes.get(name) == Some(&AttrValue::Bool(true))
    };
    kept && !overridden
        && (selected_repository.is_default()
            || plan.effects.iter().all(|other| {
                other.execution == effect.execution
                    || super::reads_only_for_ref_loss(other)
                    || crate::bridge::shell_order::runs_after_command(view, effect, other)
            }))
        && attribute("discard_state_override") != Some(&AttrValue::Bool(true))
        && plan.boundaries.iter().enumerate().all(|(index, boundary)| {
            // A hook the rewrite's command or a later one runs acts after
            // Git read its settings; one an earlier command runs may
            // remove the reflogs first. A hook whose command Nah cannot
            // place counts as earlier.
            if let Some(runners) = hook_runners(plan, index) {
                let earlier = !git_hook_boundary(plan, index, effect)
                    && runners.first().is_none_or(|first| *first < effect_index);
                return follows_hooks && !earlier;
            }
            !boundary.provenance.is_empty()
                && boundary
                    .provenance
                    .iter()
                    .all(|node| effect.provenance.contains(node))
                || !boundary.domains.is_empty()
                    && !boundary
                        .domains
                        .iter()
                        .any(|domain| matches!(domain.0.as_str(), "filesystem" | "git" | "process"))
        })
        && plan
            .effects
            .iter()
            .all(|other| match other.operation.as_str() {
                "git.config_write" => false,
                // A stash entry's reflog holds no commit a rewrite replaces.
                "git.recovery_destroy" | "git.recovery_destroy_request" => {
                    flag(other, "stash") || !flag(other, "reflog") && !flag(other, "immediate")
                }
                _ => true,
            })
}

/// Whether a `git filter-branch` request keeps its backups under
/// `refs/original/`, the namespace a forced run deletes first; `--original`
/// moves it.
fn filter_branch_backups_default(effect: &effinterp_proto::Effect) -> bool {
    use effinterp_proto::AttrValue;
    effect.attributes.get("backups_unknown") != Some(&AttrValue::Bool(true))
        && effect
            .attributes
            .get("backups")
            .is_none_or(|namespace| namespace == &AttrValue::String("refs/original/".into()))
}
