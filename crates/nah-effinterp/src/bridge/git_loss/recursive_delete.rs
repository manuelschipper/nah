use nah_proto::observation::{
    GitCleanIgnored, GitRestoreSource, NestedRepositoryObservation, Observation, ObservationQuery,
    ObservationValue, Observed, PathKind,
};

use super::DiscardState;
use nah_proto::labels::lexical_path::same_slash_path_spelling;

/// The pathspec magic a deleted path is handed to Git with.
const DELETED_PATH_MAGIC: &str = ":(literal,icase)";

/// The deleted path a delete's pathspec names.
pub(in crate::bridge) fn deleted_path(pathspec: &str) -> &str {
    pathspec
        .strip_prefix(DELETED_PATH_MAGIC)
        .unwrap_or(pathspec)
}

/// The paths the Git state of a recursive host selection is judged by as a
/// delete, each the selected path taken literally (`recursive_delete_state`). Like
/// `recursive_delete_state`, it reads the selection and not the operation, so a
/// recursive host effect that deletes nothing, such as a `chmod -R`, yields
/// its paths too, and `repository_queries` asks the search below them.
/// Empty for a selection that is not recursive, not on this host, or that
/// no Git state judges.
pub(in crate::bridge) fn judged_deleted_paths(
    plan: &effinterp_proto::Plan,
    effect: &effinterp_proto::Effect,
) -> Vec<String> {
    judged_deleted_paths_from_parts(&plan.effects, &plan.execution_graph.nodes, effect)
}

/// Same as [`judged_deleted_paths`], over pre-finalization plan slices.
pub(in crate::bridge) fn judged_deleted_paths_from_parts(
    effects: &[effinterp_proto::Effect],
    execution_nodes: &[effinterp_proto::ExecutionNode],
    effect: &effinterp_proto::Effect,
) -> Vec<String> {
    recursive_delete_state_from_parts(effects, execution_nodes, effect).map_or_else(
        Vec::new,
        |state| {
            state
                .pathspecs
                .iter()
                .map(|pathspec| deleted_path(pathspec).to_owned())
                .collect()
        },
    )
}

/// The nearest rebuildable directory in a normalized path, including the
/// target itself when it has a rebuildable name.
pub(in crate::bridge) fn rebuildable_ancestor(
    path: &str,
    platform: nah_proto::ctx::Platform,
) -> Option<&str> {
    std::iter::successors(Some(path), |path| {
        path.rsplit_once(|c| c == '/' || c == '\\' && platform == nah_proto::ctx::Platform::Windows)
            .map(|(parent, _)| parent)
    })
    .find(|path| nah_proto::labels::build_output::rebuildable_delete_directory(path, platform))
}

/// Ask for the ancestor's ignored-directory proof and the descendant's own
/// repository. Finding its worktree does not require a comparison to HEAD.
pub(super) fn ignored_build_ancestor_states<'a>(
    plan: &'a effinterp_proto::Plan,
    effect: &'a effinterp_proto::Effect,
    platform: nah_proto::ctx::Platform,
) -> Option<[DiscardState<'a>; 2]> {
    use effinterp_proto::{ResourceExpr, ResourceIdentity};
    if effect.operation.as_str() != "filesystem.delete"
        || !matches!(
            effect.resource,
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { .. }
            }
        )
    {
        return None;
    }
    let mut state = recursive_delete_state(plan, effect)?;
    if state.untracked != Some(GitCleanIgnored::Also) {
        return None;
    }
    let [pathspec] = state.pathspecs.as_slice() else {
        return None;
    };
    let target = deleted_path(pathspec);
    let ancestor = rebuildable_ancestor(target, platform).filter(|ancestor| *ancestor != target)?;
    let separator = ancestor
        .rfind(|c| c == '/' || c == '\\' && platform == nah_proto::ctx::Platform::Windows)?;
    let parent_end = separator
        + usize::from(separator == 0 || (separator == 2 && ancestor.as_bytes()[1] == b':'));
    let target_repo = DiscardState {
        filesystem_delete: true,
        ..DiscardState::whole(target.to_owned())
    };
    state.directory = ancestor[..parent_end].to_owned().into();
    state.pathspecs = vec![format!("{DELETED_PATH_MAGIC}{ancestor}")];
    Some([state, target_repo])
}

/// Whether `effect` is the delete of a `git rm` without `--force`. Git
/// checks each file when it runs and removes only one that `HEAD` and the
/// index hold as it is, never an untracked or ignored one, so the delete
/// loses nothing whatever the repository holds and the call did before.
pub(super) fn unforced_git_rm(effect: &effinterp_proto::Effect) -> bool {
    let flag = |name| effect.attributes.get(name) == Some(&effinterp_proto::AttrValue::Bool(true));
    effect.operation.as_str() == "filesystem.delete" && flag("tracked_only") && !flag("force")
}

/// The Git state a recursive delete on this host is judged by: what Git
/// finds of the deleted path taken literally, whether `HEAD` holds every
/// tracked file there as it is, and whether it holds an untracked or
/// ignored entry. A forced `git rm` deletes only tracked files, so it is
/// judged by the first alone; an unforced one needs no state
/// (`unforced_git_rm`), and one whose pathspecs Git reads as patterns or
/// with magic is judged by them, not by its paths (`git.worktree_discard`
/// of mode `rm`). A pattern is judged by the folder its literal start
/// names, which holds all it can select. Git refuses a path outside its
/// work tree or beyond a link, which leaves the delete unjudged. It reads
/// the effect's selection, not its operation: `discard_states` asks it only
/// for a `filesystem.delete`.
pub(super) fn recursive_delete_state<'a>(
    plan: &'a effinterp_proto::Plan,
    effect: &'a effinterp_proto::Effect,
) -> Option<DiscardState<'a>> {
    recursive_delete_state_from_parts(&plan.effects, &plan.execution_graph.nodes, effect)
}

fn recursive_delete_state_from_parts<'a>(
    effects: &'a [effinterp_proto::Effect],
    execution_nodes: &'a [effinterp_proto::ExecutionNode],
    effect: &'a effinterp_proto::Effect,
) -> Option<DiscardState<'a>> {
    use effinterp_proto::{AttrValue, ResourceExpr, ResourceIdentity, ResourcePattern};
    let flag = |name| effect.attributes.get(name) == Some(&AttrValue::Bool(true));
    let tracked_only = flag("tracked_only");
    if unforced_git_rm(effect)
        || tracked_only
            && effects.iter().any(|other| {
                other.execution == effect.execution
                    && other.operation.as_str() == "git.worktree_discard"
                    && other.attributes.get("discard_mode") == Some(&AttrValue::String("rm".into()))
            })
    {
        return None;
    }
    if !effect.realm.is_host()
        || effect.attributes.get("recursive") != Some(&AttrValue::Bool(true))
            && !crate::observation_request::subtree_reached_whole_in_effects(effects, effect)
    {
        return None;
    }
    // A Unix path, or a Windows one with its drive, which the plan spells
    // `C:/...` and a host `C:\...`.
    let absolute =
        |path: &str| path.starts_with('/') || matches!(path.get(1..3), Some(":\\" | ":/"));
    let directory = match execution_nodes
        .get(effect.execution.0 as usize)?
        .cwd
        .as_ref()?
    {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } if absolute(path) => path.as_str(),
        _ => return None,
    };
    let path = match &effect.resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => path.clone(),
        ResourceExpr::Pattern {
            pattern: ResourcePattern::FsPath { glob, .. },
        } => {
            let bound = nah_proto::action::pattern_bound(glob);
            bound[..bound.rfind(['/', '\\'])?].to_owned()
        }
        _ => return None,
    };
    let (path, platform) = match directory.starts_with('/') {
        _ if absolute(&path) && path.starts_with('/') => (path, nah_proto::ctx::Platform::Linux),
        _ if absolute(&path) => (path, nah_proto::ctx::Platform::Windows),
        true => (
            format!("{directory}/{path}"),
            nah_proto::ctx::Platform::Linux,
        ),
        false => (
            format!("{directory}\\{path}"),
            nah_proto::ctx::Platform::Windows,
        ),
    };
    let path = nah_proto::labels::lexical_path::lexically_normalized(&path, platform);
    // Git finds the repository from the folder that holds the path, which
    // the delete's working directory, such as a scheduled job's `/`, need
    // not lie in; the observation climbs from a folder that does not exist.
    let parent = match path.rfind(['/', '\\'])? {
        0 => "/".to_owned(),
        slash => path[..slash].to_owned(),
    };
    // Git matches pathspecs by case, while a case-insensitive filesystem
    // deletes `src` through `SRC` as well, so the path is matched both ways.
    let repository = nah_proto::observation::GitReadRepository::from_attributes(&effect.attributes);
    let directory = if tracked_only && !repository.is_default() {
        match effect.attributes.get("git_state_directory") {
            Some(AttrValue::String(directory)) => directory.clone(),
            _ => return None,
        }
    } else {
        parent
    };
    Some(DiscardState {
        directory: directory.into(),
        repository,
        filesystem_delete: !tracked_only,
        pathspecs: vec![format!("{DELETED_PATH_MAGIC}{path}")],
        pathspec_options: Vec::new(),
        requires_no_replace_refs: false,
        restores: Some(GitRestoreSource::Tree("HEAD".into())),
        untracked: (!tracked_only).then_some(GitCleanIgnored::Also),
    })
}

/// What the observation found below the directory `target`, under any key
/// and whichever spelling the search was asked by: `target` itself, or a
/// path the observation resolved to it, since the guard reads a target by
/// its canonical path and the search was asked by the plan's. None where no
/// search was asked or it could not finish.
pub(in crate::bridge) fn observed_nested_repository(
    observation: &Observation,
    target: &str,
    platform: nah_proto::ctx::Platform,
) -> Option<NestedRepositoryObservation> {
    observation
        .facts()
        .iter()
        .find_map(|fact| match (fact.query(), fact.value()) {
            (
                ObservationQuery::NestedRepository { requested, .. },
                ObservationValue::NestedRepository {
                    observed: Observed::Ok { value },
                },
            ) if same_slash_path_spelling(requested, target, platform)
                || resolved_directory(observation, requested, platform).is_some_and(
                    |resolved| same_slash_path_spelling(resolved, target, platform),
                ) =>
            {
                Some(*value)
            }
            _ => None,
        })
}

/// The canonical path of the directory the observation names `requested`,
/// under any key: None for a link, which a delete takes as the link and
/// whose target it names no folder by, and for a path the host did not
/// resolve to a directory.
fn resolved_directory<'o>(
    observation: &'o Observation,
    requested: &str,
    platform: nah_proto::ctx::Platform,
) -> Option<&'o str> {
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
            ) if same_slash_path_spelling(asked, requested, platform)
                && value.kind() == PathKind::Directory =>
            {
                value.realpath().map(|path| path.as_str())
            }
            _ => None,
        })
}
