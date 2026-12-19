//! Judge what a Git discard or history rewrite can lose from the repository
//! state read by `crates/nah-observe/src/git_state.rs`.
//!
//! `discard_states` selects the Git state to observe, `observed_discard_loss`
//! reads what the state shows, and `discard_invocation` checks what the rest
//! of the call could change. `worktree_transitions` checks what earlier
//! Git operations leave or save. `history_rewrite` checks commit reachability.
//! For project deletes outside Git, `guard_host_facts.rs` shares the
//! invocation change check and the nested repository facts in `recursive_delete`.

mod discard_invocation;
mod discard_states;
mod git_hook_boundaries;
mod history_rewrite;
#[cfg(kani)]
mod kani_proofs;
mod observed_discard_loss;
mod recursive_delete;
mod ref_deletion;
mod worktree_transitions;

use nah_proto::observation::{
    GitCleanIgnored, GitReadRepository, GitRestoreSource, Observation, ObservationValue, Observed,
    RefDeletion,
};
use std::collections::BTreeSet;

use super::gap_classes::GapCheck;
use super::shell_order::{runs_after_command, shell_effects_spelled_in_order};
pub(super) use discard_invocation::{
    discard_invocation_preserves, ignored_directory_inputs_unchanged,
    invocation_adds_no_discarded_work, leaves_repositories_unchanged,
};
use discard_invocation::{
    discard_state_unchanged_before, file_output_path, reads_only_for_ref_loss,
    unmerged_listing_producer, writes_only_invocation_output,
};
use discard_states::{checkout_discard_mode, discard_states};
pub(super) use history_rewrite::git_rewrite_loses_nothing;
use history_rewrite::{reset_target, rewrite_state_path};
use observed_discard_loss::{
    checkout_revision_candidate, checkout_switches_branch, exact_discard_selection,
    observed_discard_loss, read_discard_state,
};
use recursive_delete::unforced_git_rm;
pub(super) use recursive_delete::{
    deleted_path, judged_deleted_paths, judged_deleted_paths_from_parts,
    observed_nested_repository, rebuildable_ancestor,
};
use ref_deletion::{
    deletes_stash, ref_deletion, unforced_branch_delete, unforced_branch_delete_keeps,
};

/// One Git state a discard is judged by: the repository Git finds from
/// `directory`, limited to what `pathspecs` match when Git runs there with
/// the pathspec mode options `pathspec_options` (no pathspec: the whole
/// tree), and what the discard takes there: the tracked files a copy from
/// `restores` writes, the untracked entries of kind `untracked` a clean
/// removes, or, with neither, the stash or the refs a delete names.
#[derive(Clone, Debug, Eq, PartialEq)]
struct DiscardState<'a> {
    directory: std::borrow::Cow<'a, str>,
    repository: GitReadRepository,
    filesystem_delete: bool,
    pathspecs: Vec<String>,
    pathspec_options: Vec<String>,
    requires_no_replace_refs: bool,
    restores: Option<GitRestoreSource>,
    untracked: Option<GitCleanIgnored>,
}

impl<'a> DiscardState<'a> {
    fn whole(directory: impl Into<std::borrow::Cow<'a, str>>) -> Self {
        Self {
            directory: directory.into(),
            repository: Default::default(),
            filesystem_delete: false,
            pathspecs: Vec::new(),
            pathspec_options: Vec::new(),
            requires_no_replace_refs: false,
            restores: None,
            untracked: None,
        }
    }
}

fn spares_invocation_outputs(effect: &effinterp_proto::Effect) -> bool {
    matches!(
        effect.operation.as_str(),
        "git.reset_request" | "git.clean_request"
    ) || matches!(
        effect.attributes.get("discard_mode"),
        Some(effinterp_proto::AttrValue::String(mode))
            if mode == "clean" || checkout_discard_mode(mode)
    )
}

fn prior_output_state<'a>(
    directory: std::borrow::Cow<'a, str>,
    repository: GitReadRepository,
    path: &str,
) -> DiscardState<'a> {
    DiscardState {
        repository,
        restores: Some(GitRestoreSource::InvocationOutput),
        pathspecs: vec![format!(":(literal,icase){path}")],
        ..DiscardState::whole(directory)
    }
}

/// The Git state each discard and history rewrite of `plan` is judged by:
/// one query per distinct state, naming the refs the requests judged by it
/// delete and, for the whole tree a rewrite acts on, reading its history
/// and the revisions its resets move `HEAD` to.
pub(super) fn git_state_queries(
    plan: &effinterp_proto::Plan,
    platform: nah_proto::ctx::Platform,
) -> Vec<nah_proto::observation::ObservationQuery> {
    #[derive(Default)]
    struct Read {
        deleted: BTreeSet<RefDeletion>,
        history: bool,
        head_targets: Vec<String>,
        revisions: BTreeSet<String>,
    }
    fn state_of<'s, 'a>(
        states: &'s mut Vec<(DiscardState<'a>, Read)>,
        state: DiscardState<'a>,
    ) -> &'s mut Read {
        let index = match states.iter().position(|(seen, _)| *seen == state) {
            Some(index) => index,
            None => {
                states.push((state, Read::default()));
                states.len() - 1
            }
        };
        &mut states[index].1
    }
    let mut states = Vec::new();
    for effect in &plan.effects {
        if let Some(found) = discard_states(plan, effect) {
            let deleted = ref_deletion(effect).filter(|deleted| !deletes_stash(deleted));
            let candidate = checkout_revision_candidate(effect);
            for state in found {
                let directory = state.directory.clone();
                let repository = state.repository.clone();
                let read = state_of(&mut states, state);
                read.deleted.extend(deleted.clone());
                read.revisions.extend(candidate.map(str::to_owned));
                if spares_invocation_outputs(effect) && repository.is_default() {
                    for path in plan
                        .effects
                        .iter()
                        .filter(|other| other.execution != effect.execution)
                        .filter_map(file_output_path)
                    {
                        state_of(
                            &mut states,
                            prior_output_state(directory.clone(), repository.clone(), path),
                        );
                    }
                }
            }
        }
        if let Some(states_to_read) =
            recursive_delete::ignored_build_ancestor_states(plan, effect, platform)
        {
            for state in states_to_read {
                state_of(&mut states, state);
            }
        }
        for state in worktree_transitions::transition_states(plan, effect) {
            state_of(&mut states, state);
        }
        if let Some(path) = rewrite_state_path(effect) {
            let read = state_of(
                &mut states,
                DiscardState {
                    repository: GitReadRepository::from_attributes(&effect.attributes),
                    requires_no_replace_refs: effect.attributes.get("no_replace_objects")
                        == Some(&effinterp_proto::AttrValue::Bool(true)),
                    ..DiscardState::whole(path)
                },
            );
            read.history = true;
            if let Some(target) = reset_target(effect)
                && !read.head_targets.iter().any(|known| known == target)
            {
                read.head_targets.push(target.to_owned());
            }
        }
    }
    states
        .into_iter()
        .enumerate()
        .map(
            |(index, (state, read))| nah_proto::observation::ObservationQuery::GitState {
                key: format!("effinterp-git-state-{index:04}"),
                requested: state.directory.into_owned(),
                repository: state.repository,
                filesystem_delete: state.filesystem_delete,
                cwd_key: crate::observation_request::CWD_KEY.into(),
                pathspecs: state.pathspecs,
                pathspec_options: state.pathspec_options,
                requires_no_replace_refs: state.requires_no_replace_refs,
                restores: state.restores,
                untracked: state.untracked,
                inspect_history: read.history,
                head_targets: read.head_targets,
                deleted_refs: read.deleted.into_iter().collect(),
                revisions: read.revisions.into_iter().collect(),
            },
        )
        .collect()
}

/// Whether the observation establishes that the Git discard the effect
/// requests, or a pathspec of one with no request states, has nothing to
/// lose: Git found that every tracked file it reaches already holds what it
/// would write, and that it reaches no untracked or ignored entry
/// (`discard_states`); a stash drop or ref delete, that another ref
/// reaches what it drops. An unforced `git rm` needs no observation because
/// Git refuses to discard edits in that form (`unforced_git_rm`).
///
/// The observation is the state before the invocation runs.
/// `worktree_transitions` uses that state to prove what a successful Git step
/// leaves or keeps. Other discards rely on the observed state when the
/// invocation cannot add work for the discard to take. Filesystem and Git
/// boundaries must preserve that proof. A step that starts after the discard
/// finishes can be spared (`runs_after_command`).
/// Excuse check: any gap that can run before the discard defeats the proof.
pub(super) fn git_discard_loses_nothing(
    view: &crate::plan_view::PlanView<'_>,
    observation: &Observation,
    effect_index: usize,
    identity_established: impl Fn(usize) -> bool,
) -> bool {
    use effinterp_proto::AttrValue;
    let plan = view.plan();
    let effect = &plan.effects[effect_index];
    if unforced_git_rm(effect)
        || checkout_switches_branch(view, observation, effect)
        || unforced_branch_delete_keeps(plan, observation, effect)
    {
        return true;
    }
    if identity_established(effect_index)
        && worktree_transitions::keeps_work(view, observation, effect_index, &identity_established)
    {
        return true;
    }
    let (Some(judged), Some((nothing_observed, top_levels))) = (
        discard_states(plan, effect),
        observed_discard_loss(view, observation, effect_index),
    ) else {
        return false;
    };
    if judged.iter().any(|state| !state.repository.is_default()) {
        // Metadata and index files may live outside the work tree. An earlier
        // filesystem or Git write cannot be proven unrelated just because its
        // destination is outside the observed work tree.
        return nothing_observed
            && !judged.iter().any(|state| {
                matches!(
                    state.restores,
                    Some(GitRestoreSource::UnmergedListing { .. })
                )
            })
            && discard_invocation_preserves(
                view,
                &|_, other| {
                    other.execution == effect.execution || runs_after_command(view, effect, other)
                },
                |_, _| false,
                |_, other| reads_only_for_ref_loss(other),
            );
    }
    let top_levels = top_levels.iter().map(String::as_str).collect::<Vec<_>>();
    let flag = |name| effect.attributes.get(name) == Some(&AttrValue::Bool(true));
    if judged.iter().any(|state| {
        matches!(
            state.restores,
            Some(GitRestoreSource::UnmergedListing { .. })
        )
    }) {
        return nothing_observed
            && unmerged_listing_producer(view, effect)
            && discard_state_unchanged_before(view, effect_index, GapCheck::Excuse, &|other| {
                reads_only_for_ref_loss(other)
                    || other.operation.as_str() == "environment.write"
                        && leaves_repositories_unchanged(view, other, &top_levels)
            });
    }
    let keeps_by_refs = flag("stash") || effect.operation.as_str() == "git.ref_delete_request";
    // An unforced `git rm` adds no work for another discard to take either:
    // it removes only files `HEAD` holds as they are, from the tree and the
    // index, so its command is spared like a discard's own.
    let discards = plan
        .effects
        .iter()
        .filter(|other| discard_states(plan, other).is_some() || unforced_git_rm(other))
        .map(|other| other.execution)
        .collect::<BTreeSet<_>>();
    let unforced_rms = plan
        .effects
        .iter()
        .filter(|other| unforced_git_rm(other))
        .map(|other| other.execution)
        .collect::<BTreeSet<_>>();
    // A delete's own process may move or write work into what it deletes
    // before it deletes, so only what runs from the delete on is spared,
    // with an unforced `git rm` anywhere in the call; a discard's own
    // command states more than its request (the files a restore rewrites),
    // none of which adds work.
    // What lands in a folder tools rebuild is as expendable as what it
    // holds. `git rm` also drops the deleted files'
    // index entries, which Git finds no tracked change in, so HEAD holds
    // them.
    let rebuilt_only = effect.operation.as_str() == "filesystem.delete"
        && judged.iter().all(|judged| {
            judged
                .pathspecs
                .iter()
                .all(|path| nah_proto::labels::git_build_output_directory(deleted_path(path)))
        });
    nothing_observed
        && if rebuilt_only {
            true
        } else if keeps_by_refs {
            // Another stash drop adds a loss: each drop moves the entries
            // after it up, so the observed entry it names is not the one it
            // drops. What keeps a stash entry or a deleted ref's commits is
            // another ref, which any step that is not a read may move or
            // delete.
            invocation_adds_no_discarded_work(
                view,
                &|_, other| other.execution == effect.execution,
                None,
                &top_levels,
            ) && plan
                .effects
                .iter()
                .filter(|other| other.execution != effect.execution)
                .all(reads_only_for_ref_loss)
        } else if effect.operation.as_str() == "filesystem.delete" {
            invocation_adds_no_discarded_work(
                view,
                &|index, other| {
                    index >= effect_index
                        || other.execution == effect.execution
                            && other.operation.as_str() == "git.index_write"
                        || unforced_rms.contains(&other.execution)
                },
                Some(effect_index),
                &top_levels,
            )
        } else {
            let exclusions = judged
                .iter()
                .filter(|state| {
                    matches!(
                        state.untracked,
                        Some(GitCleanIgnored::No | GitCleanIgnored::Only)
                    )
                })
                .map(|state| {
                    read_discard_state(observation, state)
                        .and_then(|value| value.clean_excludes_file())
                        .map(|path| path.as_str())
                })
                .collect::<Option<Vec<_>>>();
            let protected = top_levels
                .iter()
                .copied()
                .chain(exclusions.iter().flatten().copied())
                .collect::<Vec<_>>();
            discard_invocation_preserves(
                view,
                &|_, other| {
                    discards.contains(&other.execution) || runs_after_command(view, effect, other)
                },
                |_, _| false,
                |index, other| {
                    leaves_repositories_unchanged(view, other, &protected)
                        || spares_invocation_outputs(effect)
                            && identity_established(index)
                            && exclusions.as_deref().is_some_and(|excludes| {
                                writes_only_invocation_output(view, other, excludes, |path| {
                                    earlier_output_is_clean(
                                        observation,
                                        &judged,
                                        path,
                                        shell_effects_spelled_in_order(plan, other, effect),
                                    )
                                })
                            })
                },
            )
        }
}

/// Pure check for whether a prior invocation output's path was already clean
/// before a later restore or clean touches it.
const fn earlier_output_is_clean_core(
    restores_nothing: Option<bool>,
    finishes_before: bool,
    checks_restores: bool,
    index_has_entries: Option<bool>,
) -> bool {
    matches!(restores_nothing, Some(true))
        && (!finishes_before || !checks_restores || matches!(index_has_entries, Some(false)))
}

/// Check what an existing path holds before the writer touches it, even
/// when the discard selects other paths. A completed edit to a tracked
/// file is available work when a later restore starts.
fn earlier_output_is_clean(
    observation: &Observation,
    judged: &[DiscardState<'_>],
    path: &str,
    finishes_before: bool,
) -> bool {
    judged.iter().all(|state| {
        read_discard_state(
            observation,
            &prior_output_state(state.directory.clone(), state.repository.clone(), path),
        )
        .is_some_and(|value| {
            earlier_output_is_clean_core(
                value.restores_nothing(),
                finishes_before,
                state.restores.is_some(),
                value.index_has_entries(),
            )
        })
    })
}

/// Whether the observation establishes that the Git discard, stash drop,
/// ref delete or recursive delete the effect requests loses work: the state
/// before the call shows work where it takes it (`observed_discard_loss`), it takes
/// exactly what it names (`exact_discard_selection`), and nothing that may run
/// before it can change that (`discard_state_unchanged_before`). A step that starts only
/// after its command finished cannot, whatever it does.
/// Danger check: only gaps of the discard's own command withhold it.
pub(super) fn git_discard_loss_established(
    view: &crate::plan_view::PlanView<'_>,
    observation: &Observation,
    effect_index: usize,
) -> bool {
    use effinterp_proto::AttrValue;
    let plan = view.plan();
    let effect = &plan.effects[effect_index];
    if unforced_git_rm(effect)
        || unforced_branch_delete(effect)
        || checkout_switches_branch(view, observation, effect)
        || !exact_discard_selection(effect)
    {
        return false;
    }
    let Some((false, top_levels)) = observed_discard_loss(view, observation, effect_index) else {
        return false;
    };
    let selected = discard_states(plan, effect)
        .is_some_and(|states| states.iter().any(|state| !state.repository.is_default()));
    let top_levels = top_levels.iter().map(String::as_str).collect::<Vec<_>>();
    let keeps_by_refs = effect.attributes.get("stash") == Some(&AttrValue::Bool(true))
        || effect.operation.as_str() == "git.ref_delete_request";
    discard_state_unchanged_before(view, effect_index, GapCheck::Danger, &|other| {
        if keeps_by_refs || selected {
            reads_only_for_ref_loss(other)
        } else {
            leaves_repositories_unchanged(view, other, &top_levels)
        }
    })
}

/// Whether a delete of `paths`, which the observation shows hold work, loses
/// it: the delete takes exactly them (`exact_discard_selection`) and nothing that may
/// run before it can change them (`discard_state_unchanged_before`).
/// Danger check: only gaps of the delete's own command withhold it.
pub(super) fn delete_loss_established(
    view: &crate::plan_view::PlanView<'_>,
    effect_index: usize,
    paths: &[&str],
) -> bool {
    exact_discard_selection(&view.plan().effects[effect_index])
        && discard_state_unchanged_before(view, effect_index, GapCheck::Danger, &|other| {
            leaves_repositories_unchanged(view, other, paths)
        })
}

/// The Git states the observation read of the repository Git finds from
/// `worktree`, one per query of it. A linked-worktree removal reads a
/// member's own state, not the administering repository of its selectors.
pub(super) fn observed_git_states<'a>(
    observation: &'a Observation,
    worktree: &'a str,
    repository: GitReadRepository,
    filesystem_delete: bool,
    require_no_replace_refs: bool,
) -> impl Iterator<Item = &'a nah_proto::observation::GitStateObservation> {
    use nah_proto::observation::ObservationQuery;
    observation
        .facts()
        .iter()
        .filter_map(move |fact| match (fact.query(), fact.value()) {
            (
                ObservationQuery::GitState {
                    requested,
                    repository: observed_repository,
                    filesystem_delete: observed_filesystem_delete,
                    requires_no_replace_refs,
                    restores,
                    ..
                },
                ObservationValue::GitState {
                    observed: Observed::Ok { value },
                },
            ) if requested == worktree
                && observed_repository == &repository
                && *observed_filesystem_delete == filesystem_delete
                && !matches!(restores, Some(GitRestoreSource::LinkedWorktree { .. }))
                && (!require_no_replace_refs || *requires_no_replace_refs) =>
            {
                Some(value)
            }
            _ => None,
        })
}

/// The named host directory and location overrides of a Git effect.
/// An unknown selector is never answered by ordinary repository discovery.
fn host_selected_worktree(effect: &effinterp_proto::Effect) -> Option<(&str, GitReadRepository)> {
    if effect.attributes.get("git_repository_unknown")
        == Some(&effinterp_proto::AttrValue::Bool(true))
    {
        return None;
    }
    let repository = GitReadRepository::from_attributes(&effect.attributes);
    use effinterp_proto::{ResourceExpr, ResourceIdentity};
    let ResourceExpr::Concrete {
        identity:
            ResourceIdentity::GitRepository {
                worktree: Some(worktree),
                git_dir,
                ..
            },
    } = &effect.resource
    else {
        return None;
    };
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path: worktree },
    } = worktree.as_ref()
    else {
        return None;
    };
    // A plan naming a git directory must also carry its resolved observation location.
    if git_dir.is_some() && repository.git_dir.is_none() {
        return None;
    }
    effect
        .realm
        .is_host()
        .then_some((worktree.as_str(), repository))
}

#[cfg(test)]
mod tests {
    use super::*;
    use effinterp_proto::Subject;
    use nah_proto::ctx::{AbsolutePath, Platform, SchemaVersion};
    use nah_proto::observation::{GitStateObservation, ObservationFact, ObservationQuery};

    /// A successful save in a selected index only supplies a transition
    /// proof for that same selection, never an unrelated index.
    #[test]
    fn git_state_transition_queries_bind_selected_locations() {
        for (later, expected) in [("alternate.index", true), ("other.index", false)] {
            let plan = effinterp_engine::Engine::new().analyze(&Subject::Shell {
                source: format!("GIT_INDEX_FILE=alternate.index git stash push --quiet && GIT_INDEX_FILE={later} git restore ."),
                cwd: Some("/fixture/tree".into()), context: Default::default(),
            }).unwrap();
            let queries = git_state_queries(&plan, Platform::Linux);
            assert_eq!(queries.iter().any(|query| matches!(query, ObservationQuery::GitState {repository, restores: Some(GitRestoreSource::StashContents { .. }), ..} if repository.index_file.as_deref() == Some("alternate.index"))), expected, "{queries:?}");
        }
    }

    /// Two commands may act on the same worktree through different indexes.
    /// Neither the query merger nor the fact lookup may merge those states.
    #[test]
    fn git_state_queries_and_facts_bind_the_selected_index() {
        let plan = effinterp_engine::Engine::new()
            .analyze(&Subject::Shell {
                source: "git restore tracked; GIT_INDEX_FILE=alternate.index git restore tracked"
                    .into(),
                cwd: Some("/fixture/tree".into()),
                context: Default::default(),
            })
            .unwrap();
        let queries = git_state_queries(&plan, Platform::Linux);
        assert_eq!(
            queries
                .iter()
                .filter(|query| matches!(
                    query,
                    ObservationQuery::GitState {
                        restores: Some(GitRestoreSource::Index),
                        ..
                    }
                ))
                .count(),
            2
        );
        let path = AbsolutePath::new(Platform::Linux, "/fixture/tree").unwrap();
        let cwd_key = crate::observation_request::CWD_KEY;
        let mut facts = vec![
            ObservationFact::new(
                ObservationQuery::Cwd {
                    key: cwd_key.into(),
                    requested: path.clone(),
                },
                ObservationValue::Cwd {
                    observed: Observed::Ok {
                        value: path.clone(),
                    },
                },
            )
            .unwrap(),
            ObservationFact::new(
                ObservationQuery::Roots {
                    key: "roots".into(),
                    cwd_key: cwd_key.into(),
                },
                ObservationValue::Roots {
                    observed: Observed::Ok { value: vec![] },
                },
            )
            .unwrap(),
        ];
        for query in queries {
            let ObservationQuery::GitState {
                requested,
                repository,
                ..
            } = &query
            else {
                unreachable!()
            };
            assert_eq!(requested, "/fixture/tree");
            let ordinary = repository.is_default();
            if !ordinary {
                assert_eq!(repository.index_file.as_deref(), Some("alternate.index"));
                assert_eq!(
                    repository.discovery_directory.as_deref(),
                    Some("/fixture/tree")
                );
            }
            facts.push(
                ObservationFact::new(
                    query,
                    ObservationValue::GitState {
                        observed: Observed::Ok {
                            value: GitStateObservation::new(path.clone(), false)
                                .with_restores_nothing(ordinary),
                        },
                    },
                )
                .unwrap(),
            );
        }
        // A linked-worktree query's result describes the member and must
        // not become a general state fact about its administering repo.
        let mut member_query = facts
            .iter()
            .find_map(|fact| match fact.query() {
                query @ ObservationQuery::GitState { repository, .. }
                    if !repository.is_default() =>
                {
                    Some(query.clone())
                }
                _ => None,
            })
            .unwrap();
        let ObservationQuery::GitState { key, restores, .. } = &mut member_query else {
            unreachable!()
        };
        *key = "member-state".into();
        *restores = Some(GitRestoreSource::LinkedWorktree {
            owner_directory: "/fixture/owner".into(),
        });
        facts.push(
            ObservationFact::new(
                member_query,
                ObservationValue::GitState {
                    observed: Observed::Ok {
                        value: GitStateObservation::new(
                            AbsolutePath::new(Platform::Linux, "/fixture/member").unwrap(),
                            false,
                        )
                        .with_restores_nothing(true),
                    },
                },
            )
            .unwrap(),
        );
        let observation = Observation::new(SchemaVersion::V1, "selected-index", facts).unwrap();
        for effect in plan
            .effects
            .iter()
            .filter(|effect| effect.operation.as_str() == "git.worktree_discard_request")
        {
            let states = discard_states(&plan, effect).unwrap();
            let [state] = states.as_slice() else {
                panic!("one state per request")
            };
            assert_eq!(
                read_discard_state(&observation, state)
                    .unwrap()
                    .restores_nothing(),
                Some(state.repository.is_default())
            );
            assert!(
                observed_git_states(
                    &observation,
                    path.as_str(),
                    state.repository.clone(),
                    false,
                    false
                )
                .all(|value| value.top_level() == &path)
            );
            let filesystem_state = DiscardState {
                filesystem_delete: true,
                ..state.clone()
            };
            assert!(read_discard_state(&observation, &filesystem_state).is_none());
        }
        let filesystem_plan = effinterp_engine::Engine::new()
            .analyze(&Subject::Shell {
                source: "rm -r scratch".into(),
                cwd: Some("/fixture/tree".into()),
                context: Default::default(),
            })
            .unwrap();
        let queries = git_state_queries(&filesystem_plan, Platform::Linux);
        assert!(!queries.is_empty());
        assert!(queries.iter().all(|query| matches!(
            query,
            ObservationQuery::GitState {
                filesystem_delete: true,
                ..
            }
        )));
        // A synthetic selection with explicitly named worktree but unknown
        // metadata has a root label, not a proof of repository state.
        let mut explicitly_named = plan.clone();
        let effect = explicitly_named
            .effects
            .iter_mut()
            .find(|effect| effect.operation.as_str() == "git.worktree_discard_request")
            .unwrap();
        effect.attributes.insert(
            "content_work_tree".into(),
            effinterp_proto::AttrValue::String(path.as_str().into()),
        );
        effect.attributes.insert(
            "git_repository_unknown".into(),
            effinterp_proto::AttrValue::Bool(true),
        );
        effect.attributes.insert(
            "selections".into(),
            effinterp_proto::AttrValue::List(vec![effinterp_proto::AttrValue::String(
                path.as_str().into(),
            )]),
        );
        let id = effect.id.clone();
        let ctx = nah_proto::ctx::Ctx::new(
            Platform::Linux,
            AbsolutePath::new(Platform::Linux, "/fixture/home").unwrap(),
            Default::default(),
        )
        .unwrap();
        let view = crate::plan_view::PlanView::new(
            &explicitly_named,
            &observation,
            &ctx,
            &Default::default(),
        );
        let labels = super::super::observed_labels::ObservedLabels {
            view: &view,
            observation: &observation,
            invocation_cwd: path.as_str(),
            paths: Default::default(),
            directories: Default::default(),
            selections: vec![],
            written: Default::default(),
        };
        let effect = explicitly_named
            .effects
            .iter()
            .find(|effect| effect.id == id)
            .unwrap();
        let effinterp_proto::ResourceExpr::Concrete { identity } = &effect.resource else {
            panic!("named repository")
        };
        use effinterp_matcher::{
            LabelId, LabelProvider, LabelResource, LabelSelection, LabelStatus, ObservationBinding,
        };
        let status = labels.labels(
            &ObservationBinding(nah_proto::labels::LABEL_OBSERVATION.into()),
            LabelResource {
                realm: &effect.realm,
                identity,
                selection: LabelSelection::Direct,
                effect: Some(&id),
            },
        );
        assert_eq!(
            status,
            LabelStatus::Known(vec![LabelId(
                nah_proto::labels::NahLabel::GitSelectsRoot.label_id()
            )])
        );
        assert!(discard_states(&explicitly_named, effect).is_none());
    }
}
