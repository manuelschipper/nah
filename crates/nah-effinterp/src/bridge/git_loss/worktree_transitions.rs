//! Prove what a discard meets after a successful Git operation in its shell.

use effinterp_proto::{
    AttrValue, BoundaryReason, CausalAssurance, CausalReason, Effect, OccurrenceKind, Plan, Port,
    ResourceExpr, ResourceIdentity,
};
use nah_proto::observation::{
    GitCleanIgnored, GitReadRepository, GitRestoreSource, Observation, PathKind,
};

use super::discard_invocation::{discard_invocation_preserves, reads_only_for_ref_loss};
use super::discard_states::discard_states;
use super::git_hook_boundaries::git_hook_boundary;
use super::{DiscardState, host_selected_worktree, read_discard_state};
use crate::bridge::shell_order::{
    runs_after_command, shell_effects_spelled_in_order, successful_command_precedes,
};
use crate::plan_view::PlanView;

fn attr<'a>(effect: &'a Effect, name: &str) -> Option<&'a str> {
    match effect.attributes.get(name) {
        Some(AttrValue::String(text)) => Some(text),
        _ => None,
    }
}

fn flag(effect: &Effect, name: &str) -> bool {
    effect.attributes.get(name) == Some(&AttrValue::Bool(true))
}

enum Discard<'a> {
    Index,
    Hard(&'a str),
    Clean(GitCleanIgnored),
}

fn discard<'a>(plan: &'a Plan, effect: &'a Effect) -> Option<Discard<'a>> {
    if flag(effect, "discard_state_override")
        || flag(effect, "options_unknown")
        || flag(effect, "no_replace_objects")
    {
        return None;
    }
    match effect.operation.as_str() {
        "git.reset_request"
            if attr(effect, "reset_mode") == Some("hard")
                && attr(effect, "scope") == Some("targeted")
                && flag(effect, "target_complete") =>
        {
            Some(Discard::Hard(attr(effect, "target").unwrap_or("HEAD")))
        }
        "git.worktree_discard_request" | "git.clean_request" => {
            let states = discard_states(plan, effect)?;
            let [state] = states.as_slice() else {
                return None;
            };
            match (&state.restores, state.untracked) {
                (Some(GitRestoreSource::Index), None) => Some(Discard::Index),
                (None, Some(kind)) if !flag(effect, "nested_repositories") => {
                    Some(Discard::Clean(kind))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn is_head(target: &str) -> bool {
    matches!(target, "HEAD" | "@")
}

fn fixed_target(target: &str) -> bool {
    target.contains('/')
        && !target.starts_with('-')
        && !target.starts_with("refs/stash")
        && target
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.'))
}

fn proof_state<'a>(
    plan: &Plan,
    directory: &'a str,
    repository: &GitReadRepository,
    effect: &Effect,
    discard: &Discard<'_>,
    earlier: &Effect,
    transition: &str,
) -> Option<DiscardState<'a>> {
    use GitCleanIgnored::{Also, No, Only};
    use GitRestoreSource::{IndexAfterPatch, StashContents};
    let stash = |landing| StashContents {
        landing,
        include_untracked: transition == "stash-untracked",
        fetches: matches!(discard, Discard::Index)
            && plan.effects.iter().any(|other| {
                same_selection(other, directory, repository)
                    && attr(other, "worktree_transition") == Some("fetch")
                    && shell_effects_spelled_in_order(plan, other, effect)
            }),
    };
    let (source, untracked) = match (transition, discard) {
        ("unstaged-patch" | "unstaged-binary-patch", Discard::Index | Discard::Hard(_)) => {
            let reset_target = match discard {
                Discard::Hard(target) => Some((*target).into()),
                _ => None,
            };
            (
                IndexAfterPatch {
                    binary: transition == "unstaged-binary-patch",
                    reset_target,
                    destination: patch_destination(plan, earlier)?.1.to_owned(),
                },
                None,
            )
        }
        ("stash-tracked" | "stash-untracked", Discard::Index) => (stash(None), None),
        ("stash-untracked", Discard::Clean(No)) if !flag(effect, "excluded") => {
            (stash(None), Some(Only))
        }
        ("stash-tracked" | "stash-untracked", Discard::Clean(_)) => (stash(None), Some(Also)),
        ("stash-tracked" | "stash-untracked", Discard::Hard(target)) if is_head(target) => {
            (stash(None), None)
        }
        ("stash-tracked" | "stash-untracked", Discard::Hard(target)) if fixed_target(target) => {
            (stash(Some((*target).into())), None)
        }
        ("stash-tracked" | "stash-untracked", Discard::Hard(_)) => (stash(None), Some(Also)),
        (transition, Discard::Index | Discard::Hard(_)) if clean_transition(transition) => {
            clean_head_state(plan, effect, directory, repository, discard)
        }
        _ => return None,
    };
    Some(DiscardState {
        repository: repository.clone(),
        restores: Some(source),
        untracked,
        ..DiscardState::whole(directory)
    })
}

fn clean_transition(transition: &str) -> bool {
    matches!(
        transition,
        "branch-at-head" | "switch" | "fast-forward" | "fetch"
    )
}

/// A switch or fast-forward can overwrite ignored entries. A hard reset
/// can also overwrite untracked entries. Check the relevant landing trees,
/// or require those entries to be absent when a tree is still to be fetched.
fn clean_head_state(
    plan: &Plan,
    effect: &Effect,
    directory: &str,
    repository: &GitReadRepository,
    discard: &Discard<'_>,
) -> (GitRestoreSource, Option<GitCleanIgnored>) {
    let prior = || {
        plan.effects.iter().filter(|prior| {
            same_selection(prior, directory, repository)
                && shell_effects_spelled_in_order(plan, prior, effect)
        })
    };
    let fetched = prior().any(|prior| prior.operation.as_str() == "git.remote_sync");
    let mut landings = Vec::new();
    let mut untracked = None;
    for prior in prior() {
        match attr(prior, "worktree_transition") {
            Some("switch") if !fetched => {
                if let Some(branch) = attr(prior, "worktree_switch_target") {
                    landings.push(format!("refs/heads/{branch}"));
                } else {
                    untracked = Some(GitCleanIgnored::Only);
                }
            }
            Some("switch" | "fast-forward") => untracked = Some(GitCleanIgnored::Only),
            _ => {}
        }
    }
    if let Discard::Hard(target) = discard
        && !is_head(target)
    {
        if fetched || !fixed_target(target) || untracked.is_some() {
            untracked = Some(GitCleanIgnored::Also);
            landings.clear();
        } else {
            landings.push((*target).into());
        }
    }
    landings.sort_unstable();
    landings.dedup();
    (GitRestoreSource::CleanHead { landings }, untracked)
}

/// A transition may justify only a later discard of the same selected
/// working directory, metadata, index, and discovery policy.
fn same_selection(effect: &Effect, directory: &str, repository: &GitReadRepository) -> bool {
    host_selected_worktree(effect)
        .is_some_and(|(other, selected)| other == directory && &selected == repository)
}

pub(super) fn transition_states<'a>(plan: &'a Plan, effect: &'a Effect) -> Vec<DiscardState<'a>> {
    let (Some((directory, repository)), Some(discard)) =
        (host_selected_worktree(effect), discard(plan, effect))
    else {
        return Vec::new();
    };
    if plan
        .effects
        .iter()
        .all(|other| attr(other, "worktree_transition").is_none())
    {
        return Vec::new();
    }
    plan.effects
        .iter()
        .filter_map(|other| {
            let transition = attr(other, "worktree_transition")?;
            (same_selection(other, directory, &repository)
                && shell_effects_spelled_in_order(plan, other, effect))
            .then(|| {
                proof_state(
                    plan,
                    directory,
                    &repository,
                    effect,
                    &discard,
                    other,
                    transition,
                )
            })
            .flatten()
        })
        .collect()
}

pub(super) fn keeps_work(
    view: &PlanView<'_>,
    observation: &Observation,
    index: usize,
    identity_established: impl Fn(usize) -> bool,
) -> bool {
    let plan = view.plan();
    let effect = &plan.effects[index];
    let (Some((directory, repository)), Some(discard)) =
        (host_selected_worktree(effect), discard(plan, effect))
    else {
        return false;
    };
    let preceding = plan
        .effects
        .iter()
        .enumerate()
        .filter_map(|(index, earlier)| {
            let transition = attr(earlier, "worktree_transition")?;
            (same_selection(earlier, directory, &repository)
                && identity_established(index)
                && if transition == "fetch" {
                    runs_after_command(view, earlier, effect)
                } else {
                    successful_command_precedes(view, earlier, effect)
                })
            .then_some((earlier, transition))
        })
        .collect::<Vec<_>>();
    preceding.iter().any(|&(earlier, transition)| {
        let Some(asked) = proof_state(plan, directory, &repository, effect, &discard, earlier, transition)
        else {
            return false;
        };
        if read_discard_state(observation, &asked).is_none_or(|value| {
            value.restores_nothing() != Some(true)
                || asked.untracked.is_some() && value.untracked() != Some(false)
        }) {
            return false;
        }
        let patch = transition.starts_with("unstaged-");
        let stash = transition.starts_with("stash-");
        let destination = if patch {
            let Some((destination, path)) = patch_destination(plan, earlier) else {
                return false;
            };
            if view
                .observed_path(path)
                .is_none_or(|path| path.kind() != PathKind::Missing)
            {
                return false;
            }
            Some(destination)
        } else {
            None
        };
        let uses_transition = |prior: &Effect, mode: &str| {
            prior == earlier
                || clean_transition(transition) && clean_transition(mode)
                || stash
                    && matches!(discard, Discard::Index)
                    && mode == "fetch"
                    && flag(prior, "preserves_stash_ref")
        };
        discard_invocation_preserves(
            view,
            &|other_index, other| {
                if other.execution == effect.execution || destination == Some(other_index) {
                    return true;
                }
                if let Some(&(_, mode)) = preceding.iter().find(|&&(prior, mode)| {
                    prior.execution == other.execution
                        && prior.resource == other.resource
                        && same_selection(other, directory, &repository)
                        && uses_transition(prior, mode)
                }) {
                    return match other.operation.as_str() {
                        "git.remote_sync" => matches!(mode, "fetch" | "fast-forward"),
                        "git.worktree_write" => !mode.starts_with("unstaged-") && mode != "fetch",
                        "git.ref_update" => matches!(mode, "switch" | "branch-at-head"),
                        _ => false,
                    };
                }
                runs_after_command(view, effect, other) && !(patch || stash)
                    || stash
                        && flag(other, "stash")
                        && other.operation.as_str() == "git.worktree_write"
                        && runs_after_command(view, effect, other)
            },
            |index, boundary| {
                git_hook_boundary(plan, index, effect)
                    || preceding.iter().any(|&(prior, mode)| {
                        mode == "fast-forward"
                            && clean_transition(transition)
                            && git_hook_boundary(plan, index, prior)
                            // These option gaps describe fetch selection in the
                            // same repository. The fetch effect supplies the
                            // worktree guarantee independently of that selection.
                            || mode == "fetch"
                                && uses_transition(prior, mode)
                                && boundary.reason == BoundaryReason::MODEL_COVERAGE
                                && matches!(boundary.domains.as_slice(), [domain] if domain.0 == "git")
                                && boundary.affected_resource.as_ref() == Some(&prior.resource)
                                && matches!(boundary.provenance.as_slice(), [node] if prior.provenance.contains(node))
                    })
            },
            |_, other| reads_only_for_ref_loss(other),
        )
    })
}

/// Bind stdout to the file the shell opens for it. The observer checks
/// whether the discard leaves that file available after it runs.
fn patch_destination<'a>(plan: &'a Plan, patch: &Effect) -> Option<(usize, &'a str)> {
    let graph = plan.causality.graph.as_ref()?;
    let stdout = graph.nodes.iter().find(|node| {
        node.execution == Some(patch.execution)
            && matches!(node.occurrence, OccurrenceKind::Port { port: Port::Stdout })
    })?;
    let mut destinations = graph
        .edges
        .iter()
        .filter(|edge| edge.from == stdout.id)
        .filter(|edge| {
            edge.reason == CausalReason::ValueDependency && edge.assurance == CausalAssurance::Exact
        })
        .filter_map(|edge| graph.nodes.iter().find(|node| node.id == edge.to));
    let destination = destinations.next()?;
    if destinations.next().is_some() || !destination.realm.is_host() {
        return None;
    }
    let execution = destination.execution?;
    let OccurrenceKind::ResourceInteraction {
        operation,
        resource:
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            },
        ..
    } = &destination.occurrence
    else {
        return None;
    };
    if operation.as_str() != "filesystem.write" {
        return None;
    }
    let index = plan.effects.iter().position(|effect| {
        effect.operation == *operation && effect.execution == execution
            && matches!(&effect.resource, ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path: other } } if path == other)
            && effect.provenance == destination.provenance
    })?;
    Some((index, path))
}
