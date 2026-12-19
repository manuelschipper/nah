//! Git repository, `.git` marker, nested-repository, and hooks queries,
//! observed repository roots, and committed-file staging facts.

use nah_proto::labels::build_output::rebuildable_delete_directory;
use nah_proto::labels::lexical_path::same_slash_path_spelling;
use nah_proto::labels::{join_lexical_path, lexically_contains};
use nah_proto::observation::{
    Observation, ObservationQuery, ObservationValue, Observed, SymlinkTraversal,
};
use std::collections::{BTreeMap, BTreeSet};

use super::build_output::selects_build_output;
use crate::bridge::git_loss::judged_deleted_paths_from_parts;
use crate::plan_view::PlanView;

/// The key prefixes of the Git markers, and of the searches for a
/// repository below a recursive delete's target, that a delete inside a
/// non-Git project asks for. Like the temporary directory, they are guard
/// evidence only.
pub(in crate::bridge) const GIT_MARKER_KEY_PREFIX: &str = "effinterp-git-marker-";
pub(in crate::bridge) const NESTED_REPOSITORY_KEY_PREFIX: &str = "effinterp-nested-repository-";

/// The Git marker and nested repository queries of the call's deletes
/// (`repository_queries`).
pub(in crate::bridge) struct RepositoryQueries {
    pub(in crate::bridge) queries: Vec<ObservationQuery>,
    /// The requested paths of the searches asked inside a Git project too:
    /// below build output, or the bound of a pattern that selects it.
    pub(in crate::bridge) rebuilt_output_searches: BTreeSet<String>,
}

/// The projects a call outside every Git repository may have, before the
/// observation says whether one holds its working directory: the directories
/// the runtime reports, or else the working directory, less those
/// `admits_project_directory` refuses without the temporary directory.
pub(super) fn project_candidates<'a>(
    root: &'a nah_proto::tool::ToolCallInput,
    home: &str,
    observed_roots: &[&str],
    platform: nah_proto::ctx::Platform,
) -> Vec<&'a str> {
    let candidates = match root.project_dirs() {
        [] => vec![root.cwd()],
        reported => reported.iter().map(String::as_str).collect(),
    };
    candidates
        .into_iter()
        .filter(|directory| {
            nah_proto::labels::scope::admits_project_directory(
                directory,
                home,
                observed_roots,
                platform,
            )
        })
        .collect()
}

/// The folders that must each be shown to be no Git repository before a
/// delete of `target` counts as inside the non-Git `project`. For a project
/// that holds the call's working directory `cwd`, these are the target and
/// every folder above it inside the project: the observed roots already
/// found no repository at or above `cwd`. A project the runtime reports
/// elsewhere may itself be a repository or lie inside one, so for it every
/// folder from the target up to the filesystem root counts, as Git's own
/// search climbs. A repository nested inside the target is searched for
/// apart (`ObservationQuery::NestedRepository`).
pub(super) fn repository_candidates(
    target: &str,
    project: &str,
    cwd: &str,
    platform: nah_proto::ctx::Platform,
) -> Vec<String> {
    use nah_proto::labels::lexical_path::{lexically_normalized, same_path};
    let holds_cwd = lexically_contains(project, cwd, platform);
    let mut folders = vec![target.to_owned()];
    loop {
        let current = folders.last().expect("starts with the target");
        let parent = lexically_normalized(&join_lexical_path(current, "..", platform), platform);
        if same_path(&parent, current, platform)
            || holds_cwd
                && (same_path(current, project, platform)
                    || same_path(&parent, project, platform)
                    || !lexically_contains(project, &parent, platform))
        {
            return folders;
        }
        folders.push(parent);
    }
}

/// Asks for the `.git` marker of every folder `repository_candidates` names
/// for each host delete of a concrete path inside a candidate project, and,
/// for a recursive one, for a search below its target, as for every
/// recursive delete of a folder tools rebuild. A marker path the request
/// already observes is not asked twice. A recursive delete of build output
/// is searched wherever it lies, as a Git project in temporary space holds
/// some too: a named path at or below a folder tools rebuild, and a pattern
/// that selects build output (`selects_build_output`) below its observed
/// bound, for `work/files-delete`'s rebuilt-output exemption. Their answers count only
/// where no Git project holds the working directory, but for the searches
/// `RepositoryQueries::rebuilt_output_searches` names, so the request takes
/// the rest only once the roots show that
/// (`EvidencePlan::observe_repository_markers`).
pub(in crate::bridge) fn repository_queries(
    plan: &effinterp_proto::Plan,
    root: &nah_proto::tool::ToolCallInput,
    ctx: &nah_proto::ctx::Ctx,
    existing: &[ObservationQuery],
) -> RepositoryQueries {
    repository_queries_from_parts(
        &plan.effects,
        &plan.execution_graph.nodes,
        root,
        ctx,
        existing,
    )
}

pub(in crate::bridge) fn repository_queries_from_parts(
    effects: &[effinterp_proto::Effect],
    execution_nodes: &[effinterp_proto::ExecutionNode],
    root: &nah_proto::tool::ToolCallInput,
    ctx: &nah_proto::ctx::Ctx,
    existing: &[ObservationQuery],
) -> RepositoryQueries {
    let platform = ctx.platform();
    let observed = existing
        .iter()
        .filter_map(|query| match query {
            ObservationQuery::Path { requested, .. } => Some(requested.as_str()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let mut markers = BTreeSet::new();
    let mut searched = BTreeSet::new();
    let mut rebuilt_patterns = BTreeSet::new();
    for effect in effects {
        // The Git loss check reads the search below each rebuilt folder it
        // judges a delete by, a pattern's literal start among them.
        searched.extend(
            judged_deleted_paths_from_parts(effects, execution_nodes, effect)
                .into_iter()
                .filter(|path| {
                    nah_proto::labels::git_build_output_directory(path)
                        || rebuildable_delete_directory(path, platform)
                        || effect.operation.as_str() == "filesystem.delete"
                            && matches!(
                                effect.resource,
                                effinterp_proto::ResourceExpr::Concrete { .. }
                            )
                            && crate::bridge::git_loss::rebuildable_ancestor(path, platform)
                                .is_some()
                }),
        );
        if !effect.realm.is_host() || effect.operation.as_str() != "filesystem.delete" {
            continue;
        }
        if let effinterp_proto::ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
        } = &effect.resource
            && effect.attributes.get("recursive") == Some(&effinterp_proto::AttrValue::Bool(true))
            && let Some((bound, _)) =
                crate::observation_request::observation_bound(&effect.resource)
            && selects_build_output(glob, &bound, platform)
        {
            rebuilt_patterns.insert(bound.into_owned());
            continue;
        }
        let effinterp_proto::ResourceExpr::Concrete {
            identity: effinterp_proto::ResourceIdentity::FsPath { path },
        } = &effect.resource
        else {
            continue;
        };
        let target = nah_proto::labels::lexical_path::lexically_normalized(path, platform);
        // A folder tools rebuild, and what lies in one, is searched wherever
        // it lies, as a Git project in temporary space holds one too.
        if effect.attributes.get("recursive") == Some(&effinterp_proto::AttrValue::Bool(true))
            && (nah_proto::labels::git_build_output_directory(&target)
                || nah_proto::labels::build_output_ancestor(&target, platform).is_some())
        {
            searched.insert(target.clone());
        }
        for project in project_candidates(root, ctx.home().as_str(), &[], platform) {
            if !lexically_contains(project, &target, platform) {
                continue;
            }
            if effect.attributes.get("recursive") == Some(&effinterp_proto::AttrValue::Bool(true)) {
                searched.insert(target.clone());
            }
            for folder in repository_candidates(&target, project, root.cwd(), platform) {
                let marker = join_lexical_path(&folder, ".git", platform);
                if !observed.contains(marker.as_str()) {
                    markers.insert(marker);
                }
            }
        }
    }
    // Inside a Git project only a search below build output is asked: such
    // a delete loses nothing unless a repository lies there.
    let rebuilt_output_searches = searched
        .iter()
        .filter(|path| {
            nah_proto::labels::git_build_output_directory(path)
                || nah_proto::labels::build_output_ancestor(path, platform).is_some()
        })
        .cloned()
        .chain(rebuilt_patterns.iter().cloned())
        .collect();
    searched.extend(rebuilt_patterns);
    let queries = markers
        .into_iter()
        .enumerate()
        .map(|(index, requested)| ObservationQuery::Path {
            key: format!("{GIT_MARKER_KEY_PREFIX}{index:04}"),
            requested,
            cwd_key: crate::observation_request::CWD_KEY.into(),
            inspect_descendants: false,
            symlink_traversal: SymlinkTraversal::None,
            skip_ignored: false,
        })
        .chain(searched.into_iter().enumerate().map(|(index, requested)| {
            ObservationQuery::NestedRepository {
                key: format!("{NESTED_REPOSITORY_KEY_PREFIX}{index:04}"),
                requested,
                cwd_key: crate::observation_request::CWD_KEY.into(),
            }
        }))
        .collect();
    RepositoryQueries {
        queries,
        rebuilt_output_searches,
    }
}

/// Whether the observation's roots show that no Git project holds `cwd`,
/// as the call spells it or as the observation resolved it: roots are
/// canonical, so a working directory reached through a link names its
/// project only by its resolved path. False when the roots were not
/// observed.
pub(in crate::bridge) fn cwd_outside_git_projects(
    observation: &Observation,
    cwd: &str,
    platform: nah_proto::ctx::Platform,
) -> bool {
    let observed_cwd = observation
        .facts()
        .iter()
        .find_map(|fact| match fact.value() {
            ObservationValue::Cwd {
                observed: Observed::Ok { value },
            } => Some(value.as_str()),
            _ => None,
        });
    observation
        .facts()
        .iter()
        .find_map(|fact| match fact.value() {
            ObservationValue::Roots {
                observed: Observed::Ok { value },
            } => Some(value),
            _ => None,
        })
        .is_some_and(|roots| {
            !roots.iter().any(|project| {
                project.kind() == nah_proto::observation::RootKind::Project
                    && std::iter::once(cwd)
                        .chain(observed_cwd)
                        .any(|cwd| lexically_contains(project.path().as_str(), cwd, platform))
            })
        })
}

/// The hook directory of the call's repository, asked for when the plan
/// writes, creates or moves a host path: Git runs what lands in a configured
/// `core.hooksPath`, whatever that directory is called. The observer answers
/// it only when the observed roots put the working directory in a Git
/// repository.
pub(in crate::bridge) fn git_hooks_query(plan: &effinterp_proto::Plan) -> Option<ObservationQuery> {
    plan.effects
        .iter()
        .any(|effect| {
            effect.realm.is_host()
                && matches!(
                    effect.operation.as_str(),
                    "filesystem.write" | "filesystem.create" | "filesystem.move"
                )
        })
        .then(|| ObservationQuery::GitHooks {
            key: "effinterp-git-hooks".into(),
            cwd_key: crate::observation_request::CWD_KEY.into(),
        })
}

/// The observed project root a Git effect's worktree spells: the worktree
/// itself when it names an observed project root (`git -C <root>`), or, when
/// the repository was found from the invocation's working directory, however
/// the request spells it, the root that directory lies in.
///
/// No `GuardHostFacts` method reads it: the Git selection labels
/// (`observed_labels.rs`) and the Git discard reach (`fact_projection.rs`)
/// share it.
pub(in crate::bridge) fn observed_git_root(
    view: &PlanView<'_>,
    observation: &Observation,
    invocation_cwd: &str,
    effect: &effinterp_proto::Effect,
) -> Option<String> {
    let effinterp_proto::ResourceExpr::Concrete {
        identity:
            effinterp_proto::ResourceIdentity::GitRepository {
                worktree: Some(worktree),
                ..
            },
    } = &effect.resource
    else {
        return None;
    };
    let effinterp_proto::ResourceExpr::Concrete {
        identity: effinterp_proto::ResourceIdentity::FsPath { path: worktree },
    } = worktree.as_ref()
    else {
        return None;
    };
    if !effect.realm.is_host() {
        return None;
    }
    if effect.attributes.get("git_repository_unknown")
        == Some(&effinterp_proto::AttrValue::Bool(true))
    {
        return None;
    }
    let repository = nah_proto::observation::GitReadRepository::from_attributes(&effect.attributes);
    if !repository.is_default() {
        return crate::bridge::git_loss::observed_git_states(
            observation,
            worktree,
            repository,
            false,
            false,
        )
        .next()
        .map(|state| state.top_level().as_str().to_owned());
    }
    let platform = view.authority().platform();
    let separators: &[char] = if platform == nah_proto::ctx::Platform::Windows {
        &['/', '\\']
    } else {
        &['/']
    };
    let observed_cwd = observation
        .facts()
        .iter()
        .find_map(|fact| match fact.value() {
            ObservationValue::Cwd {
                observed: Observed::Ok { value },
            } => Some(value.as_str()),
            _ => None,
        });
    let spells_invocation_cwd = effect.attributes.get("root_uses_invocation_cwd")
        == Some(&effinterp_proto::AttrValue::Bool(true))
        // The engine spells a Windows cwd with `/`, the host with `\`.
        && nah_proto::labels::lexical_path::same_path(
            worktree,
            invocation_cwd,
            view.authority().platform(),
        );
    // A start directory spelled another way, such as through a symlink, is
    // still the invocation's own directory when its observed real path is
    // the observed working directory.
    let observed_as_invocation_cwd = effect.attributes.get("discovers_from_worktree")
        == Some(&effinterp_proto::AttrValue::Bool(true))
        && view
            .observed_path(worktree)
            .and_then(|path| path.realpath())
            .zip(observed_cwd)
            .is_some_and(|(real, cwd)| real.as_str() == cwd);
    if !spells_invocation_cwd && !observed_as_invocation_cwd {
        // Git discovers the repository upward from the named directory; only
        // a directory that is itself an observed project root, by spelling or
        // by observed real path, is known to be that repository's root, not a
        // nested repository inside one.
        let named = worktree.trim_end_matches(separators);
        let real = view
            .observed_path(worktree)
            .and_then(|path| path.realpath())
            .map(|path| path.as_str().trim_end_matches(separators));
        return view
            .authority()
            .observed_roots()
            .iter()
            .any(|root| {
                let root_path = root.path().as_str().trim_end_matches(separators);
                root.kind() == nah_proto::observation::RootKind::Project
                    && (same_slash_path_spelling(root_path, named, platform)
                        || real.is_some_and(|real| {
                            same_slash_path_spelling(real, root_path, platform)
                        }))
            })
            .then(|| nah_proto::ctx::AbsolutePath::new(view.authority().platform(), named).ok())
            .flatten()
            .map(|path| path.as_str().to_owned());
    }
    let observed_cwd = observed_cwd?;
    let root = view
        .authority()
        .observed_roots()
        .iter()
        .filter(|root| {
            root.kind() == nah_proto::observation::RootKind::Project
                && nah_proto::labels::lexically_contains(
                    root.path().as_str(),
                    observed_cwd,
                    view.authority().platform(),
                )
        })
        .max_by_key(|root| root.path().as_str().len())?;
    let depth = observed_cwd
        .trim_end_matches(separators)
        .strip_prefix(root.path().as_str().trim_end_matches(separators))
        .map_or(0, |suffix| {
            suffix
                .split(separators)
                .filter(|component| !component.is_empty())
                .count()
        });
    let mut spelled = worktree.trim_end_matches(separators);
    for _ in 0..depth {
        spelled = spelled
            .rsplit_once(separators)
            .map_or(spelled, |(parent, _)| parent);
    }
    nah_proto::ctx::AbsolutePath::new(view.authority().platform(), spelled)
        .ok()
        .map(|path| path.as_str().to_owned())
}

/// The canonical top-level paths of observed Git project and linked-worktree
/// main roots.
pub(super) fn observed_repository_tops<'a>(view: &'a PlanView<'_>) -> Vec<&'a str> {
    view.authority()
        .observed_roots()
        .iter()
        .filter(|root| {
            matches!(
                root.kind(),
                nah_proto::observation::RootKind::Project
                    | nah_proto::observation::RootKind::WorktreeMain
            )
        })
        .map(|root| root.path().as_str())
        .collect()
}

/// The observed `core.hooksPath` directory of the call's repository, when the
/// observer answered `ObservationValue::GitHooks`.
pub(super) fn observed_hook_directory(observation: &Observation) -> Option<&str> {
    observation
        .facts()
        .iter()
        .find_map(|fact| match fact.value() {
            ObservationValue::GitHooks {
                observed: Observed::Ok { value },
            } => Some(value.as_str()),
            _ => None,
        })
}

/// Whether the effect at `effect` stages only environment files already
/// committed in `HEAD`, or is the `git add` file read of such a pathspec
/// (never a commit message file or `--pathspec-from-file`).
pub(super) fn stages_only_committed_environment_files(
    view: &PlanView<'_>,
    committed_environment_staging: &BTreeMap<usize, Vec<String>>,
    effect: usize,
) -> bool {
    if committed_environment_staging.contains_key(&effect) {
        return true;
    }
    // The file read `git add PATH` makes of a literal pathspec it
    // stages: excused when every selection of its call is. Only `git
    // add` reads its pathspecs as files. A commit, which writes a ref,
    // reads only its message file, which Git stores in the commit
    // object (`git commit -F .env .env`), and the list
    // `--pathspec-from-file` names is no pathspec: both stay judged.
    let plan = view.plan();
    let read = &plan.effects[effect];
    let (key, purpose) = nah_proto::observation::GIT_STAGING_PURPOSE;
    let effinterp_proto::ResourceExpr::Concrete {
        identity: effinterp_proto::ResourceIdentity::FsPath { path },
    } = &read.resource
    else {
        return false;
    };
    if read.operation.as_str() != "filesystem.read"
        || read.attributes.get(key) != Some(&effinterp_proto::AttrValue::String(purpose.into()))
    {
        return false;
    }
    use nah_proto::labels::lexical_path::lexically_normalized;
    let platform = view.authority().platform();
    let text =
        |selection: &effinterp_proto::Effect, name: &str| match selection.attributes.get(name) {
            Some(effinterp_proto::AttrValue::String(text)) => Some(text.clone()),
            _ => None,
        };
    let names_pathspec = |selection: &effinterp_proto::Effect| {
        let Some(directory) = text(selection, "content_directory") else {
            return false;
        };
        matches!(
            selection.attributes.get("content_pathspecs"),
            Some(effinterp_proto::AttrValue::List(pathspecs)) if pathspecs.iter().any(|pathspec| {
                matches!(pathspec, effinterp_proto::AttrValue::String(pathspec)
                    if nah_proto::labels::lexical_path::same_path(
                        &lexically_normalized(
                            &nah_proto::labels::join_lexical_path(&directory, pathspec, platform),
                            platform,
                        ),
                        &lexically_normalized(path, platform),
                        platform,
                    ))
            })
        )
    };
    let mut selections = plan
        .effects
        .iter()
        .enumerate()
        .filter(|(_, other)| {
            other.execution == read.execution
                && crate::bridge::git_content_selection::stages_git_add_selection(other)
        })
        .peekable();
    let commits = plan.effects.iter().any(|other| {
        other.execution == read.execution && other.operation.as_str() == "git.ref_update"
    });
    !commits
        && selections.peek().is_some()
        && selections.all(|(index, selection)| {
            committed_environment_staging.contains_key(&index) && names_pathspec(selection)
        })
}

/// The paths observed as committed in `HEAD`.
pub(super) fn head_committed_files(observation: &Observation) -> Vec<String> {
    observation
        .facts()
        .iter()
        .find_map(|fact| match fact.value() {
            nah_proto::observation::ObservationValue::CommittedFiles { paths, .. } => {
                Some(paths.iter().map(|path| path.as_str().to_owned()).collect())
            }
            _ => None,
        })
        .unwrap_or_default()
}

/// The committed paths whose observed working-tree copies hold no credentials.
pub(super) fn worktree_credential_free_committed_files(observation: &Observation) -> Vec<String> {
    observation
        .facts()
        .iter()
        .find_map(|fact| match fact.value() {
            nah_proto::observation::ObservationValue::CommittedFiles {
                worktree_credential_free,
                ..
            } => Some(
                worktree_credential_free
                    .iter()
                    .map(|path| path.as_str().to_owned())
                    .collect(),
            ),
            _ => None,
        })
        .unwrap_or_default()
}
