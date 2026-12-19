//! Non-Git project directories, single-project recursive deletes, and
//! non-Git folder delete loss checks.

use nah_proto::guard_host::{ProjectDelete, ReachedHostPath};
use nah_proto::labels::build_output::rebuildable_delete_directory;
use nah_proto::labels::{join_lexical_path, lexically_contains};
use nah_proto::observation::{NestedRepositoryObservation, Observation, PathKind};

use super::build_output::deletes_rebuilt_output;
use super::git_repositories::{
    cwd_outside_git_projects, project_candidates, repository_candidates,
};
use super::observed_paths::{
    effect_selects_recursively, observed_path_kind, observed_target_kind, resolves_to_directory,
};
use super::temporary_folders::observed_temporary_roots;
use crate::bridge::git_loss::{
    delete_loss_established, invocation_adds_no_discarded_work, observed_nested_repository,
};
use crate::plan_view::PlanView;

/// The project of a call no Git repository contains: the directories the
/// runtime reports, or else the call's working directory, each only where
/// `admits_project_directory` allows it. Empty when the observed roots hold
/// the working directory in a Git project, or the roots were not observed.
pub(in crate::bridge) fn non_git_project_directories(
    root: &nah_proto::tool::ToolCallInput,
    observation: &Observation,
    home: &nah_proto::ctx::AbsolutePath,
    platform: nah_proto::ctx::Platform,
) -> Vec<nah_proto::ctx::AbsolutePath> {
    if !cwd_outside_git_projects(observation, root.cwd(), platform) {
        return Vec::new();
    }
    project_candidates(
        root,
        home.as_str(),
        &observed_temporary_roots(observation, home.as_str(), platform),
        platform,
    )
    .into_iter()
    .filter_map(|directory| nah_proto::ctx::AbsolutePath::new(platform, directory).ok())
    .collect()
}

/// Whether `target` lies inside one of `project_directories` with no nested
/// repository below it and no `.git` marker at or above it within the
/// repository search scope.
pub(super) fn lies_in_non_git_project(
    view: &PlanView<'_>,
    observation: &Observation,
    project_directories: &[nah_proto::ctx::AbsolutePath],
    cwd: &str,
    target: &str,
) -> bool {
    let platform = view.authority().platform();
    // A search below the target that could not finish leaves only a
    // folder tools rebuild inside the project, named so by its resolved
    // path: a link takes no name from the folder it leads to, and a
    // target the host did not resolve has no known name.
    let nothing_nested = match observed_nested_repository(observation, target, platform) {
        Some(NestedRepositoryObservation::Found) => false,
        Some(NestedRepositoryObservation::Absent) => true,
        None => {
            resolves_to_directory(observation, target)
                && rebuildable_delete_directory(target, platform)
        }
    };
    nothing_nested
        && project_directories.iter().any(|project| {
            lexically_contains(project.as_str(), target, platform)
                && repository_candidates(target, project.as_str(), cwd, platform)
                    .iter()
                    .enumerate()
                    .all(|(index, folder)| {
                        let marker = join_lexical_path(folder, ".git", platform);
                        match observed_path_kind(observation, &marker, platform) {
                            Some(PathKind::Missing) => true,
                            // A `.git` file is a linked worktree or submodule.
                            Some(_) => false,
                            // A target that is no directory holds no marker,
                            // which the host then cannot observe. Any other
                            // unobserved marker counts as a repository.
                            None => {
                                index == 0
                                    && matches!(
                                        observed_target_kind(view, folder),
                                        Some(
                                            PathKind::Missing
                                                | PathKind::File
                                                | PathKind::Fifo
                                                | PathKind::Other
                                        )
                                    )
                            }
                        }
                    })
        })
}

/// Whether `target` lexically falls inside any candidate non-Git project
/// directory, without checking `.git` markers or nested repositories.
pub(super) fn spells_in_non_git_project_candidate(
    project_directories: &[nah_proto::ctx::AbsolutePath],
    platform: nah_proto::ctx::Platform,
    target: &str,
) -> bool {
    project_directories
        .iter()
        .any(|project| lexically_contains(project.as_str(), target, platform))
}

/// The single Git or non-Git project and target paths that a recursive host
/// delete at `effect_index` affects, omitting symlinks, non-directory files,
/// `.git` internals, and rebuilt build output. Returns `None` for startup
/// code or deletes spanning more than one project.
#[allow(clippy::too_many_arguments)]
pub(super) fn project_delete<'a>(
    view: &PlanView<'_>,
    observation: &Observation,
    project_directories: &[nah_proto::ctx::AbsolutePath],
    cwd: &str,
    startup_code: bool,
    effect_index: usize,
    selected_host_paths: impl FnOnce() -> Vec<ReachedHostPath<'a>>,
) -> Option<ProjectDelete> {
    use nah_proto::effects::{Knowledge, Selection};
    use nah_proto::labels::PathScope;
    let plan = view.plan();
    let effect = &plan.effects[effect_index];
    if startup_code
        || effect.operation.as_str() != "filesystem.delete"
        || !effect.realm.is_host()
        || !effect_selects_recursively(plan, effect_index)
    {
        return None;
    }
    let platform = view.authority().platform();
    let mut found: Option<ProjectDelete> = None;
    for reached in selected_host_paths() {
        let Some(labels) = reached.resource.labels.as_ref() else {
            continue;
        };
        // A delete takes a link as the link: one entry, as a file is.
        // Deleting either is no recursive delete.
        if labels.is_symlink == Knowledge::Known(true) {
            continue;
        }
        let target = match (&labels.canonical, &labels.lexical) {
            (Knowledge::Known(path), _) | (Knowledge::Unknown, Knowledge::Known(path)) => {
                path.as_str()
            }
            _ => continue,
        };
        let pattern = matches!(reached.resource.selection, Selection::Pattern { .. });
        if !pattern
            && matches!(
                observed_target_kind(view, target),
                Some(PathKind::File | PathKind::Fifo | PathKind::Other)
            )
        {
            continue;
        }
        // A pattern selects only below the folder its literal start names.
        // A Windows label spells it with `\` (`C:\project\src\*`), where a
        // backslash elsewhere is part of a name.
        let path = if pattern {
            let bound = nah_proto::action::pattern_bound(target);
            let windows = platform == nah_proto::ctx::Platform::Windows;
            let separators: &[char] = if windows { &['/', '\\'] } else { &['/'] };
            match bound.rfind(separators) {
                Some(0) => "/",
                // A drive's root keeps its separator: `C:\` for `C:\*`.
                Some(slash) if windows && bound[..slash].ends_with(':') => &bound[..=slash],
                Some(slash) => &bound[..slash],
                None => continue,
            }
        } else {
            target
        };
        let (project, git) = match &labels.scope {
            // The repository's own folder is `work/git-internals-modify`'s.
            Knowledge::Known(PathScope::Project { root })
                if lexically_contains(
                    &join_lexical_path(root.as_str(), ".git", platform),
                    path,
                    platform,
                ) =>
            {
                continue;
            }
            Knowledge::Known(PathScope::Project { root }) => (root.as_str(), true),
            _ if !pattern
                && lies_in_non_git_project(view, observation, project_directories, cwd, target) =>
            {
                match project_directories
                    .iter()
                    .find(|project| lexically_contains(project.as_str(), target, platform))
                {
                    Some(project) => (project.as_str(), false),
                    None => continue,
                }
            }
            _ => continue,
        };
        if deletes_rebuilt_output(view, observation, effect, project, target, path, pattern) {
            continue;
        }
        match &mut found {
            None => {
                found = Some(ProjectDelete {
                    project: project.to_owned(),
                    git,
                    paths: vec![path.to_owned()],
                })
            }
            // This observation describes a delete inside one project.
            Some(found) if found.project != project => return None,
            Some(found) if !found.paths.iter().any(|known| known == path) => {
                found.paths.push(path.to_owned())
            }
            Some(_) => {}
        }
    }
    found
}

/// Whether the recursive delete at `effect` of paths inside a project no
/// Git repository holds loses nothing: each deleted path is a folder,
/// not a link, whose resolved name is one tools rebuild
/// (`build_output_directory`), or is observed missing while nothing the
/// invocation does before the delete puts work there
/// (`invocation_adds_no_discarded_work`).
/// `project_delete` already left out a folder holding a repository.
pub(super) fn folder_delete_loses_nothing(
    view: &PlanView<'_>,
    observation: &Observation,
    delete: Option<ProjectDelete>,
    effect: usize,
) -> bool {
    let Some(delete) = delete.filter(|delete| !delete.git) else {
        return false;
    };
    let platform = view.authority().platform();
    let rebuilt = |path: &String| {
        resolves_to_directory(observation, path) && nah_proto::labels::build_output_directory(path)
    };
    // What lands in a folder tools rebuild is as expendable as what it
    // holds; a missing path holds only what another step puts there.
    if delete.paths.iter().all(rebuilt) {
        return true;
    }
    let paths = delete.paths.iter().map(String::as_str).collect::<Vec<_>>();
    delete.paths.iter().all(|path| {
        rebuilt(path) || observed_path_kind(observation, path, platform) == Some(PathKind::Missing)
    }) && invocation_adds_no_discarded_work(view, &|index, _| index >= effect, Some(effect), &paths)
}

/// Whether a recursive delete in a project no Git repository holds loses
/// work the observation shows: a path it deletes exists, outside every
/// folder tools rebuild.
pub(super) fn folder_delete_loss_established(
    view: &PlanView<'_>,
    observation: &Observation,
    delete: Option<ProjectDelete>,
    effect: usize,
) -> bool {
    let Some(delete) = delete.filter(|delete| !delete.git) else {
        return false;
    };
    let platform = view.authority().platform();
    let paths = delete.paths.iter().map(String::as_str).collect::<Vec<_>>();
    delete.paths.iter().any(|path| {
        !nah_proto::labels::build_output_directory(path)
            && matches!(
                observed_path_kind(observation, path, platform),
                Some(PathKind::Directory | PathKind::File)
            )
    }) && delete_loss_established(view, effect, &paths)
}
