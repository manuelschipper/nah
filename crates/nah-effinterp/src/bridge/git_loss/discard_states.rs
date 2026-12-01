use nah_proto::observation::{GitCleanIgnored, GitRestoreSource, GitUnmergedSpaces};

use super::recursive_delete::recursive_delete_state;
use super::{DiscardState, host_selected_worktree};

/// The modes that update paths or switch branches through Git's checkout model.
pub(super) fn checkout_discard_mode(mode: &str) -> bool {
    matches!(mode, "checkout" | "restore" | "switch")
}

/// What decides whether a Git discard loses anything: the states of the
/// repositories it discards from. A discard limited to named paths or
/// pathspecs is judged by what Git matches of them, never by their
/// spelling. `None` for any other effect, and for a discard Nah cannot
/// judge: its repository is not the one Git finds from a named host
/// directory, Nah cannot hand Git its reach (a selection it did not
/// complete, pathspec modes it cannot tell, configuration the command sets,
/// which the observation's Git would not read, a shell glob), or it copies
/// from a tree Nah cannot name: one the command does not spell, or one
/// another step may move a ref under.
///
/// A git command whose pathspecs Nah cannot read as plain paths, such as
/// `git clean -fd -- '*.log'`, states no request, only one discard per
/// pathspec beside the boundary that names it unknown (`names_pathspec`):
/// each of them is judged by all of them. Without a request, a checkout or
/// restore is judged only when the engine marks it a copy from the index.
pub(super) fn discard_states<'a>(
    plan: &'a effinterp_proto::Plan,
    effect: &'a effinterp_proto::Effect,
) -> Option<Vec<DiscardState<'a>>> {
    use effinterp_proto::AttrValue;
    let flag = |name| effect.attributes.get(name) == Some(&AttrValue::Bool(true));
    // The model can still state the operation even when the invocation's
    // configuration or option could change the state it takes.
    if flag("git_repository_unknown") || flag("discard_state_override") || flag("options_unknown") {
        return None;
    }
    let no_replace_refs = flag("no_replace_objects");
    if effect.operation.as_str() == "filesystem.delete" {
        return recursive_delete_state(plan, effect).map(|mut state| {
            state.requires_no_replace_refs = no_replace_refs;
            vec![state]
        });
    }
    let (worktree, repository) = host_selected_worktree(effect)?;
    let whole = |directory: &'a str| DiscardState {
        requires_no_replace_refs: no_replace_refs,
        repository: repository.clone(),
        ..DiscardState::whole(directory)
    };
    let text = |name| match effect.attributes.get(name) {
        Some(AttrValue::String(value)) => Some(value.as_str()),
        _ => None,
    };
    // A ref another step moves may be the one the discard copies from.
    let moves_refs = plan.effects.iter().any(|other| {
        other.execution != effect.execution
            && matches!(
                other.operation.as_str(),
                "git.remote_sync" | "git.ref_update" | "git.ref_delete_request"
            )
    });
    let tree = |revision: Option<&str>| {
        Some(GitRestoreSource::Tree(
            revision.filter(|_| !moves_refs)?.to_owned(),
        ))
    };
    // A landing on the commit the command names, or on `HEAD`.
    let lands = |revision: Option<&str>| {
        if !flag("target_complete") {
            return None;
        }
        Some(vec![DiscardState {
            restores: Some(tree(Some(revision.unwrap_or("HEAD")))?),
            ..whole(worktree)
        }])
    };
    let selections = || match effect.attributes.get("selections") {
        Some(AttrValue::List(selections)) => selections
            .iter()
            .map(|selection| match selection {
                AttrValue::String(path) => Some(path.as_str()),
                _ => None,
            })
            .collect::<Option<Vec<_>>>(),
        _ => None,
    };
    // An `-e` pattern adds to the ignore rules of `-X`, so the clean may then
    // remove any untracked entry; for the other modes it only keeps some.
    let untracked = || {
        Some(match (flag("ignored"), flag("ignored_only")) {
            (_, true) if flag("excluded") => GitCleanIgnored::Also,
            (_, true) => GitCleanIgnored::Only,
            (true, false) => GitCleanIgnored::Also,
            (false, false) => GitCleanIgnored::No,
        })
    };
    // `:/` from a subfolder selects the whole tree, whatever else it names.
    let selected = |restores: Option<GitRestoreSource>| {
        let restores = Some(restores?);
        if text("scope") != Some("selected") || flag("selects_top") {
            return Some(vec![DiscardState {
                restores,
                ..whole(worktree)
            }]);
        }
        let pathspecs = selections()?;
        if !flag("selection_complete") || pathspecs.is_empty() {
            return None;
        }
        Some(vec![DiscardState {
            pathspecs: pathspecs.into_iter().map(str::to_owned).collect(),
            pathspec_options: pathspec_options(effect)?,
            restores,
            ..whole(worktree)
        }])
    };
    match effect.operation.as_str() {
        // `--merge` and `--keep` also drop staged work.
        "git.reset_request"
            if matches!(text("reset_mode"), Some("hard" | "merge" | "keep"))
                && text("scope") != Some("selected") =>
        {
            lands(text("target"))
        }
        // A stash drop states both.
        "git.recovery_destroy_request" | "git.ref_delete_request" if flag("stash") => {
            Some(vec![whole(worktree)])
        }
        // A remote ref a push prunes is no local loss.
        "git.ref_delete_request" if !flag("prune") => Some(vec![whole(worktree)]),
        "git.clean_request" => {
            let pathspec_options = pathspec_options(effect)?;
            // Without a pathspec the clean runs in the folder it was started
            // in, which is its one selection.
            let state = match (flag("pathspecs_given"), selections()) {
                _ if !flag("selection_complete") => return None,
                (true, _) if flag("selects_top") || text("scope") != Some("selected") => {
                    DiscardState {
                        pathspecs: vec![":/".into()],
                        ..whole(worktree)
                    }
                }
                (true, Some(selections)) if !selections.is_empty() => DiscardState {
                    pathspecs: selections.into_iter().map(str::to_owned).collect(),
                    ..whole(worktree)
                },
                (false, Some(selections)) => match selections[..] {
                    [directory] => DiscardState {
                        pathspecs: vec![directory.to_owned()],
                        ..whole(directory)
                    },
                    _ => return None,
                },
                (false, None) if text("scope") != Some("selected") => whole(worktree),
                _ => return None,
            };
            Some(vec![DiscardState {
                pathspec_options,
                untracked: untracked(),
                ..state
            }])
        }
        "git.worktree_discard_request" => match text("discard_mode")? {
            // A forced branch change lands on the revision it names.
            "checkout" | "switch" if text("scope") == Some("whole") => {
                lands(text("start_point").or(text("target")))
            }
            mode if checkout_discard_mode(mode) && !flag("from_tree") => {
                selected(Some(match text("checkout_stage") {
                    Some("ours" | "theirs") => {
                        if let Some(AttrValue::Bool(relative)) =
                            effect.attributes.get("unmerged_listing_relative")
                        {
                            return Some(vec![DiscardState {
                                restores: Some(GitRestoreSource::UnmergedListing {
                                    relative: *relative,
                                    spaces: match text("unmerged_listing_spaces")? {
                                        "preserved" => GitUnmergedSpaces::Preserved,
                                        "split" => GitUnmergedSpaces::Split,
                                        "joined" => GitUnmergedSpaces::Joined,
                                        _ => return None,
                                    },
                                    may_name_tree: flag("unmerged_listing_may_name_tree"),
                                }),
                                pathspec_options: pathspec_options(effect)?,
                                ..whole(worktree)
                            }]);
                        }
                        GitRestoreSource::IndexWithConflictSide
                    }
                    _ => GitRestoreSource::Index,
                }))
            }
            mode if checkout_discard_mode(mode) => selected(tree(text("source"))),
            // Read the removed worktree's own state. With explicit locations,
            // first establish that the selected repository administers it.
            "worktree_remove" if flag("selection_complete") => {
                let removed = selections()?
                    .into_iter()
                    .map(|path| DiscardState {
                        restores: Some(if repository.is_default() {
                            GitRestoreSource::Tree("HEAD".into())
                        } else {
                            GitRestoreSource::LinkedWorktree {
                                owner_directory: worktree.to_owned(),
                            }
                        }),
                        untracked: Some(GitCleanIgnored::Also),
                        ..whole(path)
                    })
                    .collect::<Vec<_>>();
                (!removed.is_empty()).then_some(removed)
            }
            _ => None,
        },
        "git.worktree_discard"
            if (text("discard_mode") == Some("clean") || flag("from_index"))
                && !flag("dry_run")
                && !plan.effects.iter().any(|other| {
                    other.execution == effect.execution
                        && other.operation.as_str().ends_with("_request")
                }) =>
        {
            let pathspecs = plan
                .effects
                .iter()
                .filter(|other| {
                    other.execution == effect.execution
                        && other.operation.as_str() == "git.worktree_discard"
                })
                .map(|other| {
                    plan.boundaries
                        .iter()
                        .any(|boundary| names_pathspec(boundary, other))
                        .then(|| discarded_pathspec(other))
                        .flatten()
                })
                .collect::<Option<Vec<_>>>()?;
            let clean = text("discard_mode") == Some("clean");
            Some(vec![DiscardState {
                pathspecs,
                pathspec_options: pathspec_options(effect)?,
                restores: (!clean).then_some(GitRestoreSource::Index),
                untracked: if clean { untracked() } else { None },
                ..whole(worktree)
            }])
        }
        _ => None,
    }
}

/// The pathspec a Git discard names as Git reads it, when the shell passes
/// it as one word: not a glob the shell expands.
fn discarded_pathspec(effect: &effinterp_proto::Effect) -> Option<String> {
    use effinterp_proto::{ResourceExpr, ResourceIdentity};
    let ResourceExpr::Concrete {
        identity:
            ResourceIdentity::GitRepository {
                pathspec: Some(pathspec),
                ..
            },
    } = &effect.resource
    else {
        return None;
    };
    match pathspec.as_ref() {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => Some(path.clone()),
        _ => None,
    }
}

/// The pathspec mode options a Git effect states, such as
/// `--icase-pathspecs`; `None` when it states them unknown or malformed.
fn pathspec_options(effect: &effinterp_proto::Effect) -> Option<Vec<String>> {
    use effinterp_proto::AttrValue;
    if effect.attributes.get("pathspec_options_unknown") == Some(&AttrValue::Bool(true)) {
        return None;
    }
    match effect.attributes.get("pathspec_options") {
        None => Some(Vec::new()),
        Some(AttrValue::List(options)) => options
            .iter()
            .map(|option| match option {
                AttrValue::String(option) => Some(option.clone()),
                _ => None,
            })
            .collect(),
        Some(_) => None,
    }
}

/// Whether `boundary` is the one a git command whose pathspec Nah cannot
/// read as a plain path states beside `effect`, the discard of that
/// pathspec: its arguments are unrecognized, it concerns Git alone, the
/// effect's repository and the words it was found in. Git itself matches
/// such a pathspec when Nah observes what it reaches.
/// Reads only the discard's own boundary, for danger and excuse checks alike.
pub fn names_pathspec(
    boundary: &effinterp_proto::Boundary,
    effect: &effinterp_proto::Effect,
) -> bool {
    use effinterp_proto::{BoundaryReason, ResourceExpr, ResourceIdentity};
    let repository = |resource: &ResourceExpr| match resource {
        ResourceExpr::Concrete {
            identity:
                ResourceIdentity::GitRepository {
                    worktree, git_dir, ..
                },
        } => Some((worktree.clone(), git_dir.clone())),
        _ => None,
    };
    boundary.reason == BoundaryReason::UNRECOGNIZED_ARGUMENTS
        && matches!(&boundary.domains[..], [domain] if domain.0 == "git")
        && !boundary.provenance.is_empty()
        && boundary
            .provenance
            .iter()
            .all(|node| effect.provenance.contains(node))
        && boundary.affected_resource.as_ref().and_then(repository) == repository(&effect.resource)
}
