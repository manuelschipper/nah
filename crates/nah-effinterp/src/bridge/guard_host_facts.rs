//! What one conversion tells the shipped guards about the host: the paths each
//! plan effect physically reaches, and the observed facts the guards' host
//! predicates read. Whether a Git discard or history rewrite can lose
//! anything is answered in `git_loss.rs`.

use nah_proto::effects;
use nah_proto::guard_host::{
    DiscardLoss, GuardHostFacts, LinkedReading, ProjectDelete, ReachedHostPath,
};
use nah_proto::labels::build_output::rebuildable_delete_directory;
use nah_proto::labels::{join_lexical_path, lexically_contains};
use nah_proto::observation::{
    EnvObservation, NestedRepositoryObservation, Observation, ObservationQuery, ObservationRequest,
    ObservationValue, Observed, PathKind, SymlinkTraversal,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use super::git_loss::{
    delete_loss_established, discard_invocation_preserves, git_discard_loses_nothing,
    git_discard_loss_established, git_rewrite_loses_nothing, ignored_directory_inputs_unchanged,
    invocation_adds_no_discarded_work, judged_deleted_paths, leaves_repositories_unchanged,
    observed_nested_repository,
};
use super::shell_order::{
    AfterDelete, clone_precedes_change, runs_after_command, shell_effects_spelled_in_order,
};
use crate::annotate::{
    archive_input, archive_member_components, archive_member_landing, archive_paths_can_escape,
    archive_paths_overlap,
};
use crate::plan_view::observed_archive_members;

/// The key of the observed temporary directory. This is guard evidence, not
/// a value the engine needs to plan with.
pub(super) const TEMPORARY_DIRECTORY_KEY: &str = "effinterp-temporary-directory";

/// Asks for the temporary directory when the plan deletes a host path, so
/// the outside-workspace rule can exempt what lies below it.
pub(super) fn temporary_directory_query(
    plan: &effinterp_proto::Plan,
    platform: nah_proto::ctx::Platform,
) -> Option<ObservationQuery> {
    plan.effects
        .iter()
        .any(|effect| effect.realm.is_host() && effect.operation.as_str() == "filesystem.delete")
        .then(|| ObservationQuery::Env {
            key: TEMPORARY_DIRECTORY_KEY.to_owned(),
            name: if platform == nah_proto::ctx::Platform::Windows {
                "TEMP"
            } else {
                "TMPDIR"
            }
            .to_owned(),
        })
}

/// The key prefix of the temporary and cache roots' own paths, asked so
/// their canonical spellings are known: a link above a root, like macOS's
/// `/var` to `/private/var` or a cache folder moved to another disk, gives a
/// delete target another spelling than the root's name.
pub(super) const TEMPORARY_ROOT_KEY_PREFIX: &str = "effinterp-temporary-root-";

/// A non-recursive, link-free observation of the path at `requested`.
fn identity_path_query(key: String, requested: String) -> ObservationQuery {
    ObservationQuery::Path {
        key,
        requested,
        cwd_key: crate::observation_request::CWD_KEY.into(),
        inspect_descendants: false,
        symlink_traversal: SymlinkTraversal::None,
        skip_ignored: false,
    }
}

/// Asks for the path of each named temporary and cache root when the plan
/// deletes a host path, unless `existing` already observes it.
pub(super) fn temporary_root_queries(
    plan: &effinterp_proto::Plan,
    ctx: &nah_proto::ctx::Ctx,
    existing: &[ObservationQuery],
) -> Vec<ObservationQuery> {
    if !plan
        .effects
        .iter()
        .any(|effect| effect.realm.is_host() && effect.operation.as_str() == "filesystem.delete")
    {
        return Vec::new();
    }
    let platform = ctx.platform();
    nah_proto::labels::temporary_root::named_temporary_roots(ctx.home().as_str(), platform)
        .filter(|root| {
            nah_proto::ctx::AbsolutePath::new(platform, root).is_ok()
                && !requests_path(existing, root)
        })
        .enumerate()
        .map(|(index, root)| {
            identity_path_query(format!("{TEMPORARY_ROOT_KEY_PREFIX}{index:02}"), root)
        })
        .collect()
}

/// The key prefix of the observations of Nah's standard install paths.
pub const INSTALLED_PROGRAM_KEY_PREFIX: &str = "effinterp-installed-program-";

/// Whether the policy asks GitHub CLI's hosts file about a gh token the call
/// sends in an authentication header: one gh prints for its default host, or
/// for a named host other than github.com that a request goes to.
pub(super) fn needs_github_cli_hosts(plan: &effinterp_proto::Plan) -> bool {
    use effinterp_proto::{AttrValue, ResourceExpr, ResourceIdentity};

    let requests = || {
        plan.effects
            .iter()
            .filter_map(|request| match &request.resource {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::NetworkEndpoint { host, .. },
                } if request.realm.is_host()
                    && request.attributes.contains_key("authentication_argument") =>
                {
                    Some(host.to_ascii_lowercase())
                }
                _ => None,
            })
    };
    plan.effects.iter().any(|effect| {
        effect.realm.is_host()
            && effect.operation.as_str() == "credential.read_request"
            && match &effect.resource {
                ResourceExpr::Concrete {
                    identity:
                        ResourceIdentity::CredentialStore {
                            provider, store, ..
                        },
                } if provider == "gh" => match store {
                    None => {
                        effect.attributes.get("default_host") == Some(&AttrValue::Bool(true))
                            && requests().next().is_some()
                    }
                    Some(store) => {
                        let store = store.to_ascii_lowercase();
                        store != "github.com"
                            && store != "api.github.com"
                            && requests().any(|target| {
                                target == store
                                    || target.strip_prefix("api.") == Some(store.as_str())
                            })
                    }
                },
                _ => false,
            }
    })
}

/// A host mutation can reach the target of a standard install symlink
/// without spelling the link. Observe each candidate's identity.
pub(super) fn installed_program_queries(
    plan: &effinterp_proto::Plan,
    ctx: &nah_proto::ctx::Ctx,
    existing: &[ObservationQuery],
) -> Vec<ObservationQuery> {
    if !plan.effects.iter().any(|effect| {
        effect.realm.is_host()
            && (matches!(
                effect.operation.as_str(),
                "filesystem.write" | "filesystem.delete" | "filesystem.move" | "filesystem.remove"
            ) || crate::annotate::access_control_change(effect))
            && crate::observation_request::observation_bound(&effect.resource).is_some()
    }) {
        return Vec::new();
    }
    nah_proto::labels::lexical_path::installed_binary_paths(ctx.home().as_str(), ctx.platform())
        .into_iter()
        .filter(|program| !requests_path(existing, program))
        .enumerate()
        .map(|(index, program)| {
            identity_path_query(format!("{INSTALLED_PROGRAM_KEY_PREFIX}{index:02}"), program)
        })
        .collect()
}

/// Asks for members where their landing paths could reach a protected path
/// or their preserved modes could grant executable privilege.
pub(super) fn initial_archive_member_queries(
    plan: &effinterp_proto::Plan,
    ctx: &nah_proto::ctx::Ctx,
) -> Vec<ObservationQuery> {
    let platform = ctx.platform();
    let programs =
        nah_proto::labels::lexical_path::installed_binary_paths(ctx.home().as_str(), platform);
    archive_member_queries(
        plan,
        platform,
        "effinterp-archive-members",
        |effect, bound, suffix| {
            archive_paths_can_escape(effect)
                || effect.attributes.contains_key("tar_permissions_archive")
                || programs
                    .iter()
                    .any(|program| lexically_contains(bound, program, platform))
                || nah_proto::ctx::AbsolutePath::new(platform, bound)
                    .ok()
                    .is_some_and(|folder| {
                        // A recursive delete reaches every catalog entry an
                        // extraction could write below the folder.
                        nah_proto::labels::host_integrity::host_integrity_class(
                            nah_proto::action::FilesystemOperation::Delete,
                            crate::annotate::spelled_path(effect)
                                .and_then(|path| path.strip_suffix(suffix))
                                .unwrap_or(folder.as_str()),
                            &folder,
                            ctx.home(),
                            platform,
                            false,
                            true,
                        )
                        .is_some()
                    })
        },
    )
}

/// List archives that land over an observed installed program or in a tree
/// this call deletes and the host observed missing. The latter needs to know
/// whether extracting can introduce a link the delete would reach through.
pub(super) fn observed_archive_member_queries(
    plan: &effinterp_proto::Plan,
    ctx: &nah_proto::ctx::Ctx,
    observation: &Observation,
    self_protection: &nah_proto::runtime_protection::SelfProtectionProjection,
) -> Vec<ObservationQuery> {
    if !plan.effects.iter().any(|effect| {
        effect.attributes.contains_key("extracts_archive")
            || effect.attributes.contains_key("extracts_from_archive")
    }) {
        return Vec::new();
    }
    let platform = ctx.platform();
    let authority = crate::plan_view::AuthorityContext::new(ctx, observation, self_protection);
    let programs = authority.installed_executables();
    let missing_deletes = plan
        .effects
        .iter()
        .filter_map(|effect| {
            (effect.realm.is_host()
                && effect.operation.as_str() == "filesystem.delete"
                && (effect.attributes.get("recursive")
                    == Some(&effinterp_proto::AttrValue::Bool(true))
                    || crate::observation_request::subtree_reached_whole(plan, effect)))
            .then(|| crate::observation_request::observation_bound(&effect.resource))
            .flatten()
            .filter(|(bound, suffix)| {
                suffix.is_empty()
                    && observed_path_kind(observation, bound) == Some(PathKind::Missing)
            })
            .map(|(bound, _)| (effect, bound))
        })
        .collect::<Vec<_>>();
    let mut queries =
        archive_member_queries(
            plan,
            platform,
            "effinterp-observed-archive-members",
            |extract, bound, _| {
                let resolved = observation.facts().iter().find_map(|fact| {
                    match (fact.query(), fact.value()) {
                        (
                            ObservationQuery::Path { requested, .. },
                            ObservationValue::Path {
                                observed: Observed::Ok { value },
                            },
                        ) if requested == bound => Some(
                            value
                                .realpath()
                                .unwrap_or_else(|| value.resolved())
                                .as_str(),
                        ),
                        _ => None,
                    }
                });
                let folder = resolved.unwrap_or(bound);
                programs
                    .iter()
                    .any(|program| lexically_contains(folder, program.as_str(), platform))
                    || missing_deletes.iter().any(|(delete, target)| {
                        lexically_contains(target, folder, platform)
                            && !shell_effects_spelled_in_order(plan, delete, extract)
                    })
            },
        );
    queries.retain(|query| match query {
        ObservationQuery::ArchiveMembers { archive, zip_only, .. } => !observation.facts().iter().any(|fact| {
            matches!(fact.query(), ObservationQuery::ArchiveMembers { archive: asked, zip_only: zipped, .. }
                if asked == archive && zipped == zip_only)
        }),
        _ => true,
    });
    queries
}

fn archive_member_queries(
    plan: &effinterp_proto::Plan,
    platform: nah_proto::ctx::Platform,
    key_prefix: &str,
    selects_folder: impl Fn(&effinterp_proto::Effect, &str, &str) -> bool,
) -> Vec<ObservationQuery> {
    let extracts = archive_extractions(plan, platform).collect::<Vec<_>>();
    let mut archives = BTreeSet::new();
    for extract in &extracts {
        if !selects_folder(extract.effect, &extract.folder, extract.suffix) {
            continue;
        }
        archives.insert((extract.archive.clone(), extract.zip_only));
        // An overlapping extraction can only invalidate this listing where
        // its own members could land on this archive.
        for earlier in &extracts {
            if earlier.may_rewrite(plan, extract, platform) {
                archives.insert((earlier.archive.clone(), earlier.zip_only));
            }
        }
    }
    archives
        .into_iter()
        .enumerate()
        .map(
            |(index, (archive, zip_only))| ObservationQuery::ArchiveMembers {
                key: format!("{key_prefix}-{index:02}"),
                archive,
                zip_only,
            },
        )
        .collect()
}

struct ArchiveExtraction<'a> {
    effect: &'a effinterp_proto::Effect,
    folder: Cow<'a, str>,
    suffix: &'a str,
    archive: nah_proto::ctx::AbsolutePath,
    zip_only: bool,
}

impl ArchiveExtraction<'_> {
    fn may_rewrite(
        &self,
        plan: &effinterp_proto::Plan,
        reader: &Self,
        platform: nah_proto::ctx::Platform,
    ) -> bool {
        !std::ptr::eq(self.effect, reader.effect)
            && (archive_paths_can_escape(self.effect)
                || archive_paths_overlap(&self.folder, reader.archive.as_str(), platform))
            && !shell_effects_spelled_in_order(plan, reader.effect, self.effect)
    }
}

fn archive_extractions(
    plan: &effinterp_proto::Plan,
    platform: nah_proto::ctx::Platform,
) -> impl Iterator<Item = ArchiveExtraction<'_>> {
    plan.effects.iter().filter_map(move |effect| {
        let (archive, zip_only) = archive_input(effect)?;
        let (folder, suffix) = crate::observation_request::observation_bound(&effect.resource)?;
        Some(ArchiveExtraction {
            effect,
            folder,
            suffix,
            archive: nah_proto::ctx::AbsolutePath::new(platform, archive).ok()?,
            zip_only,
        })
    })
}

/// Ask for member path identities when an earlier extraction may rewrite
/// another archive through a link, or when an existing file can prevent a
/// privileged mode from landing. A directory walk can omit either path.
pub(super) fn archive_landing_queries(
    plan: &effinterp_proto::Plan,
    platform: nah_proto::ctx::Platform,
    observation: &Observation,
    existing: &[ObservationQuery],
) -> Vec<ObservationQuery> {
    let extracts = archive_extractions(plan, platform)
        .filter_map(|extract| {
            let members =
                observed_archive_members(observation, extract.archive.as_str(), extract.zip_only)?;
            Some((extract, members))
        })
        .collect::<Vec<_>>();
    let existing_paths = existing
        .iter()
        .filter_map(|query| match query {
            ObservationQuery::Path { requested, .. } => Some(requested.as_str()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let mut paths = BTreeSet::new();
    for (earlier, members) in &extracts {
        let may_rewrite = extracts
            .iter()
            .any(|(reader, _)| earlier.may_rewrite(plan, reader, platform));
        let checks_permissions = earlier
            .effect
            .attributes
            .contains_key("tar_permissions_archive")
            && earlier.effect.attributes.get("keeps_existing_files")
                == Some(&effinterp_proto::AttrValue::Bool(true));
        let can_escape = archive_paths_can_escape(earlier.effect);
        if !may_rewrite && !checks_permissions && !can_escape {
            continue;
        }
        for member in *members {
            if (may_rewrite
                || can_escape && archive_member_components(earlier.effect, member).is_none()
                || member
                    .tar_file_mode
                    .is_some_and(nah_proto::labels::permission_mode::grants_executable_privilege))
                && let Some(path) =
                    archive_member_landing(earlier.effect, member, &earlier.folder, platform)
                && !path.is_empty()
                && !existing_paths.contains(path.as_str())
            {
                paths.insert(path);
            }
        }
    }
    paths
        .into_iter()
        .enumerate()
        .map(|(index, path)| {
            identity_path_query(format!("effinterp-archive-landing-{index:03}"), path)
        })
        .collect()
}

/// Asks for the path of the temporary directory the environment round
/// observed, for a request that observes host paths and does not already
/// observe that one.
pub(super) fn temporary_directory_path_query(
    request: &ObservationRequest,
    environment: &Observation,
    platform: nah_proto::ctx::Platform,
) -> Option<ObservationQuery> {
    let directory = observed_temporary_directory(environment)?;
    nah_proto::ctx::AbsolutePath::new(platform, directory).ok()?;
    let requested = nah_proto::labels::lexical_path::lexically_normalized(directory, platform);
    let queries = request.queries();
    (queries
        .iter()
        .any(|query| matches!(query, ObservationQuery::Cwd { .. }))
        && !requests_path(queries, &requested))
    .then(|| identity_path_query(format!("{TEMPORARY_ROOT_KEY_PREFIX}directory"), requested))
}

fn requests_path(queries: &[ObservationQuery], path: &str) -> bool {
    queries
        .iter()
        .any(|query| matches!(query, ObservationQuery::Path { requested, .. } if requested == path))
}

/// The key prefixes of the Git markers, and of the searches for a
/// repository below a recursive delete's target, that a delete inside a
/// non-Git project asks for. Like the temporary directory, they are guard
/// evidence only.
pub(super) const GIT_MARKER_KEY_PREFIX: &str = "effinterp-git-marker-";
pub(super) const NESTED_REPOSITORY_KEY_PREFIX: &str = "effinterp-nested-repository-";

/// The projects a call outside every Git repository may have, before the
/// observation says whether one holds its working directory: the directories
/// the runtime reports, or else the working directory, less those
/// `admits_project_directory` refuses without the temporary directory.
fn project_candidates<'a>(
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
fn repository_candidates(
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
/// already observes is not asked twice. Their answers count only where no
/// Git project holds the working directory, but for the search below a
/// rebuilt folder, so the request takes the rest only once the roots show
/// that (`EvidencePlan::observe_repository_markers`).
pub(super) fn repository_queries(
    plan: &effinterp_proto::Plan,
    root: &nah_proto::tool::ToolCallInput,
    ctx: &nah_proto::ctx::Ctx,
    existing: &[ObservationQuery],
) -> Vec<ObservationQuery> {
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
    for effect in &plan.effects {
        // The Git loss check reads the search below each rebuilt folder it
        // judges a delete by, a pattern's literal start among them.
        searched.extend(
            judged_deleted_paths(plan, effect)
                .into_iter()
                .filter(|path| {
                    nah_proto::labels::git_build_output_directory(path)
                        || rebuildable_delete_directory(path, platform)
                        || effect.operation.as_str() == "filesystem.delete"
                            && matches!(
                                effect.resource,
                                effinterp_proto::ResourceExpr::Concrete { .. }
                            )
                            && super::git_loss::rebuildable_ancestor(path, platform).is_some()
                }),
        );
        let effinterp_proto::ResourceExpr::Concrete {
            identity: effinterp_proto::ResourceIdentity::FsPath { path },
        } = &effect.resource
        else {
            continue;
        };
        if !effect.realm.is_host() || effect.operation.as_str() != "filesystem.delete" {
            continue;
        }
        let target = nah_proto::labels::lexical_path::lexically_normalized(path, platform);
        // A folder tools rebuild is searched wherever it lies, as a Git
        // project in temporary space holds one too.
        if effect.attributes.get("recursive") == Some(&effinterp_proto::AttrValue::Bool(true))
            && nah_proto::labels::git_build_output_directory(&target)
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
    markers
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
        .collect()
}

/// Whether the observation's roots show that no Git project holds `cwd`,
/// as the call spells it or as the observation resolved it: roots are
/// canonical, so a working directory reached through a link names its
/// project only by its resolved path. False when the roots were not
/// observed.
pub(super) fn cwd_outside_git_projects(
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

/// Whether the observation resolved some requested path, under any key, to
/// the directory `target`: no link itself, with `target` its canonical path.
fn resolves_to_directory(observation: &Observation, target: &str) -> bool {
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
fn observed_location(view: &crate::plan_view::PlanView<'_>, path: &str) -> Option<(String, bool)> {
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
fn changes_elsewhere(
    view: &crate::plan_view::PlanView<'_>,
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
    if missing(path)
        && missing(target)
        && split(path).zip(split(target)).is_some_and(
            |((folder, name), (target_folder, target_name))| {
                folder == target_folder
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
    let platform = view.authority().platform();
    !lexically_contains(&location, &target, platform)
        && !lexically_contains(&target, &location, platform)
}

/// Whether a host extraction's archive is one the host observed missing,
/// which nothing the call does may put there before the extraction reads it.
/// tar, unzip and their kin then fail to open their input and extract
/// nothing.
/// Excuse check: only the extracting program's own gaps and those placed after it are spared.
pub(crate) fn extraction_archive_missing(
    view: &crate::plan_view::PlanView<'_>,
    write: &effinterp_proto::Effect,
) -> bool {
    let plan = view.plan();
    let Some((spelled, _)) = archive_input(write) else {
        return false;
    };
    // The archive as the extracting program's read of it names it, with
    // every parent resolved (`/tmp` is `/private/tmp` on macOS).
    let archive = plan
        .effects
        .iter()
        .find_map(|read| match &read.resource {
            effinterp_proto::ResourceExpr::Concrete {
                identity: effinterp_proto::ResourceIdentity::FsPath { path },
            } if read.execution == write.execution
                && read.operation.as_str() == "filesystem.read"
                && (path == spelled
                    || read.attributes.get("spelled_path")
                        == Some(&effinterp_proto::AttrValue::String(spelled.to_owned()))) =>
            {
                Some(path.as_str())
            }
            _ => None,
        })
        .unwrap_or(spelled);
    if nah_proto::labels::filesystem_model_untrusted(plan, write, view.authority().platform())
        || view
            .observed_entry(archive)
            .is_none_or(|observed| observed.kind() != PathKind::Missing)
    {
        return false;
    }
    // Where the host places the archive. Without that place, only effects
    // that create no file are known to leave it missing.
    let location = observed_location(view, archive);
    let after =
        AfterDelete::new(view, write).or_else(|| AfterDelete::after_entry_effect(view, write));
    // What the model leaves unknown of the extracting program itself, such as
    // which tar implementation runs: no extraction creates its own input.
    let own_boundary = |boundary: &effinterp_proto::Boundary| {
        let mut tied = plan
            .effects
            .iter()
            .filter(|other| {
                !boundary.provenance.is_empty()
                    && boundary
                        .provenance
                        .iter()
                        .all(|node| other.provenance.contains(node))
            })
            .peekable();
        write.execution != plan.execution_graph.entry
            && tied.peek().is_some()
            && tied.all(|other| other.execution == write.execution)
    };
    discard_invocation_preserves(
        view,
        &|_, other| {
            // The extracting program's own effects, other than the shell's,
            // and a folder created anywhere, which is no archive to open.
            other.execution == write.execution && write.execution != plan.execution_graph.entry
                || other.operation.as_str() == "filesystem.create"
                    && other.attributes.get("directory")
                        == Some(&effinterp_proto::AttrValue::Bool(true))
                || changes_elsewhere(view, other, archive)
                || shell_effects_spelled_in_order(plan, write, other)
                || after.as_ref().is_some_and(|after| after.effect(other))
        },
        |index, boundary| {
            after
                .as_ref()
                .is_some_and(|after| after.boundary(index, boundary))
                || own_boundary(boundary)
        },
        |_, other| match &location {
            Some((place, _)) => leaves_repositories_unchanged(view, other, &[place.as_str()]),
            None => {
                matches!(
                    other.operation.as_str(),
                    "process.exec"
                        | "process.code_execution"
                        | "environment.read"
                        | "environment.write"
                        | "filesystem.read"
                        | "filesystem.delete"
                        | "git.read"
                ) || other.operation.as_str().starts_with("network.")
            }
        },
    )
}

/// A flag-only gap from the model that names a literal path still leaves the
/// selection established. A model can also name the exact launch that selects
/// the path, as when a literal socat address launches a file reader.
pub(super) fn literal_path_option_gap(
    view: &crate::plan_view::PlanView<'_>,
    effect: &effinterp_proto::Effect,
    boundary: &effinterp_proto::Boundary,
) -> bool {
    use effinterp_proto::{
        BoundaryClass, BoundaryReason, BoundaryScope, ExecutionAssurance, ExecutionEdgeKind,
        ProvenanceKind, ResourceExpr, ResourceIdentity, Subject,
    };
    let [model] = boundary.provenance.as_slice() else {
        return false;
    };
    let plan = view.plan();
    let literal_launch = |execution: effinterp_proto::ExecutionNodeRef| {
        let node = &plan.execution_graph.nodes[execution.0 as usize];
        node.assurance == ExecutionAssurance::Exact
            && !node.argv.is_empty()
            && node
                .argv
                .iter()
                .all(|arg| matches!(arg, ResourceExpr::Literal { .. }))
    };
    let argument = |reference: &effinterp_proto::ProvenanceRef| matches!(plan.provenance[reference.0 as usize].kind, ProvenanceKind::Argument { index } if index > 0);
    if !(matches!(
        effect.resource,
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { .. }
        }
    ) && boundary.reason == BoundaryReason::UNRECOGNIZED_ARGUMENTS
        && boundary.class == BoundaryClass::Unmodeled
        && boundary.scope == BoundaryScope::Invocation
        && boundary.affected_resource.is_none()
        && boundary.detail.as_deref().is_some_and(|detail| {
            detail
                .strip_prefix("unrecognized flags: ")
                .is_some_and(|flags| !flags.contains(';'))
        })
        && matches!(
            plan.provenance[model.0 as usize].kind,
            ProvenanceKind::ModelApplication { .. }
        )
        && literal_launch(effect.execution)
        && effect.provenance.iter().any(argument))
    {
        return false;
    }
    if effect.provenance.contains(model) {
        return true;
    }
    // A literal address can launch a shell body, which then launches the
    // reader. Cross only an exact shell launch on the way back to the model.
    std::iter::successors(view.parent_edge(effect.execution), |edge| {
        let parent = &plan.execution_graph.nodes[edge.from.0 as usize];
        (edge.kind == ExecutionEdgeKind::Launch
            && !edge.cycle
            && parent.assurance == ExecutionAssurance::Exact
            && matches!(parent.subject, Subject::Shell { .. }))
        .then(|| view.parent_edge(edge.from))
        .flatten()
    })
    .any(|edge| {
        matches!(
            edge.kind,
            ExecutionEdgeKind::Launch | ExecutionEdgeKind::ToolModel
        ) && !edge.cycle
            && edge.evidence.contains(model)
            && edge.evidence.iter().any(argument)
            && literal_launch(edge.from)
    })
}

/// The kind of the path the observation names `requested`, under any key.
fn observed_path_kind(observation: &Observation, requested: &str) -> Option<PathKind> {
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
            ) if asked == requested => Some(value.kind()),
            _ => None,
        })
}

/// One host path an effect reaches, before the path catalogs read its labels.
pub(super) struct ReachedResource {
    pub(super) resource: effects::ResourceId,
    pub(super) recursive: bool,
    pub(super) device: Option<nah_proto::ctx::AbsolutePath>,
}

/// What one plan effect physically reaches on the host. `own` is the effect's
/// own selection `target`, withdrawn when the engine's move does not land in a
/// directory; `selected` adds the members of a finite selection and the paths
/// a Git discard replaces or removes; `destination` is where a move's single
/// certified transfer lands.
pub(super) struct HostReach {
    pub(super) target: effects::ResourceId,
    pub(super) own: Option<ReachedResource>,
    pub(super) selected: Vec<ReachedResource>,
    /// The write paired with a move by its single modeled transfer. Its
    /// landing identity may be conservative, which leaves `destination`
    /// unset but still identifies the move's own write.
    pub(super) move_landing: Option<effects::ResourceId>,
    pub(super) destination: Option<ReachedResource>,
}

/// The bridge's host facts for one conversion's shipped guard evaluation: the
/// reach and graph facts it projected for each plan effect.
pub(super) struct ConversionHostFacts<'a, 'v> {
    pub(super) written_command_plans:
        &'a BTreeMap<usize, Vec<nah_proto::guard_host::WrittenCommandPlan>>,
    pub(super) git_command_writes: &'a BTreeSet<usize>,
    pub(super) privileged_command_shadows: &'a BTreeSet<usize>,
    pub(super) retyped_credential: bool,
    pub(super) staged_secret_paths: &'a BTreeMap<usize, Vec<String>>,
    /// The staging selections that take only environment files `HEAD`
    /// holds, with those files
    /// (`ObservedLabels::staging_only_committed_environment_files`).
    pub(super) committed_environment_staging: &'a BTreeMap<usize, Vec<String>>,
    pub(super) lookalike_dependency: super::lookalike_packages::LookalikeDependency,
    /// The plan is startup code, which runs later: what the host holds now,
    /// such as a clean work tree or a file without credentials, cannot
    /// establish what it will hold then.
    pub(super) startup_code: bool,
    pub(super) view: &'a crate::plan_view::PlanView<'v>,
    pub(super) observation: &'a Observation,
    pub(super) effect_facts: &'a [effects::FactId],
    pub(super) reach: &'a [HostReach],
    pub(super) graph: &'a effects::EffectGraph,
    pub(super) project_directories: Vec<nah_proto::ctx::AbsolutePath>,
    pub(super) cwd: &'a str,
}

/// The spellings of temporary and cache roots the observation adds to their
/// names: the temporary directory as the environment spells it, and the
/// canonical path of it and of each named root, under whichever query
/// observed that path.
fn observed_temporary_roots<'o>(
    observation: &'o Observation,
    home: &str,
    platform: nah_proto::ctx::Platform,
) -> Vec<&'o str> {
    let directory = observed_temporary_directory(observation);
    let canonical = |requested: &str| {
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
                ) if asked == requested => value.realpath().map(|path| path.as_str()),
                _ => None,
            })
    };
    directory
        .into_iter()
        .chain(directory.and_then(|directory| {
            canonical(&nah_proto::labels::lexical_path::lexically_normalized(
                directory, platform,
            ))
        }))
        .chain(
            nah_proto::labels::temporary_root::named_temporary_roots(home, platform)
                .filter_map(|root| canonical(&root)),
        )
        .collect()
}

fn observed_temporary_directory(observation: &Observation) -> Option<&str> {
    observation
        .facts()
        .iter()
        .find_map(|fact| match (fact.query(), fact.value()) {
            (
                ObservationQuery::Env { key, .. },
                ObservationValue::Env {
                    observed:
                        Observed::Ok {
                            value: EnvObservation::Value { text },
                        },
                },
            ) if key == TEMPORARY_DIRECTORY_KEY => Some(text.as_str()),
            _ => None,
        })
}

/// The project of a call no Git repository contains: the directories the
/// runtime reports, or else the call's working directory, each only where
/// `admits_project_directory` allows it. Empty when the observed roots hold
/// the working directory in a Git project, or the roots were not observed.
pub(super) fn non_git_project_directories(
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

impl<'a> ConversionHostFacts<'a, '_> {
    /// Whether the recursive delete at `effect` of paths inside a project no
    /// Git repository holds loses nothing: each deleted path is a folder,
    /// not a link, whose resolved name is one tools rebuild
    /// (`build_output_directory`), or is observed missing while nothing the
    /// invocation does before the delete puts work there
    /// (`invocation_adds_no_discarded_work`).
    /// `project_delete` already left out a folder holding a repository.
    fn folder_delete_loses_nothing(&self, effect: usize) -> bool {
        let Some(delete) = self.project_delete(effect).filter(|delete| !delete.git) else {
            return false;
        };
        let rebuilt = |path: &String| {
            resolves_to_directory(self.observation, path)
                && nah_proto::labels::build_output_directory(path)
        };
        // What lands in a folder tools rebuild is as expendable as what it
        // holds; a missing path holds only what another step puts there.
        if delete.paths.iter().all(rebuilt) {
            return true;
        }
        let paths = delete.paths.iter().map(String::as_str).collect::<Vec<_>>();
        delete.paths.iter().all(|path| {
            rebuilt(path) || observed_path_kind(self.observation, path) == Some(PathKind::Missing)
        }) && invocation_adds_no_discarded_work(
            self.view,
            &|index, _| index >= effect,
            Some(effect),
            &paths,
        )
    }

    /// Whether a recursive delete in a project no Git repository holds loses
    /// work the observation shows: a path it deletes exists, outside every
    /// folder tools rebuild.
    fn folder_delete_loss_established(&self, effect: usize) -> bool {
        let Some(delete) = self.project_delete(effect).filter(|delete| !delete.git) else {
            return false;
        };
        let paths = delete.paths.iter().map(String::as_str).collect::<Vec<_>>();
        delete.paths.iter().any(|path| {
            !nah_proto::labels::build_output_directory(path)
                && matches!(
                    observed_path_kind(self.observation, path),
                    Some(PathKind::Directory | PathKind::File)
                )
        }) && delete_loss_established(self.view, effect, &paths)
    }

    /// The kind of the delete target at `target`: the bridge's observation of
    /// it, or else the answer the engine recorded for an effect on it.
    fn observed_target_kind(&self, target: &str) -> Option<PathKind> {
        if let Some(observed) = self.view.observed_entry(target) {
            return Some(observed.kind());
        }
        let plan = self.view.plan();
        let platform = self.view.authority().platform();
        plan.effects.iter().find_map(|effect| {
            let (_, effinterp_proto::ObservationOutcome::Path(fact)) =
                crate::observation_request::effect_path_observation(plan, effect)?
            else {
                return None;
            };
            let recorded = crate::observation_request::recorded_path(fact, platform)?;
            (recorded.resolved().as_str() == target).then(|| recorded.kind())
        })
    }

    fn ignored_build_output_target(&self, index: usize) -> bool {
        use crate::observation_request::{deletes_through_wildcard_directories, observation_bound};
        let plan = self.view.plan();
        let effect = &plan.effects[index];
        if self.startup_code
            || !self.selects_recursively(index)
            || !self.model_identity_established(index)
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
        let Ok([target]): Result<[String; 1], _> = judged_deleted_paths(plan, effect).try_into()
        else {
            return false;
        };
        let Some(build_directory) = super::git_loss::rebuildable_ancestor(&target, self.platform())
        else {
            return false;
        };
        if (build_directory != target
            && (!matches!(
                effect.resource,
                effinterp_proto::ResourceExpr::Concrete { .. }
            ) || lexically_contains(build_directory, self.home().as_str(), self.platform())))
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
            || !self.view.observed_path(&bound).is_some_and(|path| {
                path.kind() == PathKind::Directory
                    && path.realpath().is_some_and(|real| real.as_str() == target)
            })
            || observed_nested_repository(self.observation, &target)
                != Some(NestedRepositoryObservation::Absent)
        {
            return false;
        }
        let build_state =
            self.observation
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
                    if super::git_loss::deleted_path(pathspec) == build_directory) =>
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
                    || super::git_loss::observed_git_states(self.observation, &target, Default::default(), true, false)
                        .any(|target| target.top_level() == state.top_level()))
        })
    }

    /// A recursive search of a directory the host shows, whose trusted model
    /// states that it prints only the names of the files it matches
    /// (`grep -rl`, `rg -l`): a name a listing shows reveals none of the
    /// file's content. A search that names the file itself, or a directory
    /// with an environment file's name (`.boto`), keeps the block, and so
    /// does one beside a filesystem access whose target the plan does not
    /// state, which may open the files those names lead to
    /// (`grep -rl KEY . | xargs cat`, `cat $(grep -rl KEY .)`).
    fn search_prints_only_names(&self, index: usize) -> bool {
        use effinterp_proto::{AttrValue, ResourceExpr, ResourceIdentity};
        let plan = self.view.plan();
        let read = &plan.effects[index];
        let platform = self.view.authority().platform();
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = &read.resource
        else {
            return false;
        };
        let environment_file =
            |path: &str| nah_proto::labels::sensitivity::environment_file(path, platform);
        read.realm.is_host()
            && read.operation.as_str() == "filesystem.read"
            && read.attributes.get("content_filter") == Some(&AttrValue::Bool(true))
            && read.attributes.get("output_mode") == Some(&AttrValue::String("filenames".into()))
            && self.selects_recursively(index)
            && self.model_identity_established(index)
            && !nah_proto::labels::filesystem_model_untrusted(plan, read, platform)
            && self.targets_observed_directory(index)
            && !environment_file(path)
            && self.view.observed_path(path).is_some_and(|root| {
                !environment_file(root.resolved().as_str())
                    && !root
                        .realpath()
                        .is_some_and(|real| environment_file(real.as_str()))
            })
            && plan.effects.iter().enumerate().all(|(other, effect)| {
                other == index
                    || effect.operation.domain() != "filesystem"
                    || stated_target(&effect.resource)
            })
    }

    /// A filename-only grep launched by find reads the entries find selects.
    /// A glob that could name a credential is only a witness while the
    /// listing is unknown or a selected entry carries a credential.
    /// Excuse check: any filesystem, Git or process gap defeats it.
    fn find_grep_reads_no_environment_file(&self, index: usize) -> bool {
        use super::grep_non_matching::{find_filename_grep, options_known_empty};
        use effinterp_proto::{FsGlob, ResourceExpr, ResourcePattern};
        use nah_proto::labels::{Sensitivity, sensitivity::environment_file};

        let plan = self.view.plan();
        let read = &plan.effects[index];
        let ResourceExpr::Pattern {
            pattern: ResourcePattern::FsPath { glob, .. },
        } = &read.resource
        else {
            return false;
        };
        let Some(execution) = find_filename_grep(plan, read) else {
            return false;
        };
        if self.selects_recursively(index)
            || !self.model_identity_established(index)
            || !options_known_empty(execution, self.observation)
        {
            return false;
        }
        let Some((bound, _)) = crate::observation_request::observation_bound(&read.resource) else {
            return false;
        };
        if bound == "/" {
            return false;
        }
        let Some(root) = self.view.observed_path_for(read, &bound) else {
            return false;
        };
        let Some(listing) = root.descendants().filter(|listing| {
            listing.complete() && (!listing.unlisted_entries() || listing.names_every_link())
        }) else {
            return false;
        };
        if root.resolved().as_str() != bound
            || !plan.effects.iter().enumerate().all(|(index, effect)| {
                match effect.operation.as_str() {
                    "process.exec" => self.model_identity_established(index),
                    "filesystem.read" | "environment.read" => true,
                    _ => super::writes_null_device(effect),
                }
            })
            || plan.boundaries.iter().any(|boundary| {
                boundary
                    .domains
                    .iter()
                    .any(|domain| matches!(domain.0.as_str(), "filesystem" | "git" | "process"))
            })
        {
            return false;
        }
        let glob = FsGlob::new(glob);
        let content = super::observed_labels::file_content_labels(self.observation);
        let secret = |path: &nah_proto::ctx::AbsolutePath| {
            environment_file(path.as_str(), self.platform())
                || content.and_then(|labels| labels.get(path))
                    == Some(&Sensitivity::EnvironmentSecret)
        };
        listing
            .paths()
            .iter()
            .chain(listing.links().iter().map(|(visible, _)| visible))
            .all(|path| match glob.matches(path.as_str()) {
                Ok(false) => true,
                Ok(true) => {
                    !secret(path)
                        && crate::annotate::listed_selection::followed_through_links(
                            listing.links(),
                            path.as_str(),
                        )
                        .is_none_or(|target| {
                            nah_proto::ctx::AbsolutePath::new(self.platform(), target)
                                .is_ok_and(|target| !secret(&target))
                        })
                }
                Err(_) => false,
            })
    }

    /// The effect is a trusted model's host `operation` on one concrete path
    /// the observation found missing. Only a trusted model's effect is the
    /// one the program makes.
    fn finds_missing_file(&self, effect_index: usize, operation: &str) -> bool {
        use effinterp_proto::{ResourceExpr, ResourceIdentity};
        let plan = self.view.plan();
        let effect = &plan.effects[effect_index];
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = &effect.resource
        else {
            return false;
        };
        !self.startup_code
            && effect.operation.as_str() == operation
            && effect.realm.is_host()
            && !nah_proto::labels::filesystem_model_untrusted(plan, effect, self.platform())
            && self.observed_target_kind(path) == Some(PathKind::Missing)
    }

    /// Nothing else the invocation does may put anything at the effect's
    /// path before it: only another effect of the call that leaves the path
    /// as observed, or one `spared` establishes cannot reach it first, keeps
    /// it missing, and only an incomplete analysis of the path's own option
    /// or one `boundary_spared` places too late leaves nothing unknown. One
    /// merely ordered after the effect may still run before it, in a later
    /// pass of a loop or beside it in a background job.
    /// Excuse check: a gap is spared only where it is the path option's own or `boundary_spared` places it after.
    fn missing_until(
        &self,
        effect_index: usize,
        spared: &dyn Fn(usize, &effinterp_proto::Effect) -> bool,
        boundary_spared: &dyn Fn(usize, &effinterp_proto::Boundary) -> bool,
    ) -> bool {
        use effinterp_proto::{ResourceExpr, ResourceIdentity};
        let effect = &self.view.plan().effects[effect_index];
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = &effect.resource
        else {
            return false;
        };
        discard_invocation_preserves(
            self.view,
            spared,
            |index, boundary| {
                literal_path_option_gap(self.view, effect, boundary)
                    || boundary_spared(index, boundary)
            },
            |_, other| leaves_repositories_unchanged(self.view, other, &[path.as_str()]),
        )
    }

    /// The only filesystem gaps belong to the guarded file itself: the
    /// engine could not follow it because it was missing. Neither those
    /// gaps nor the call's other effects can make the file appear.
    /// Excuse check: any other filesystem, Git or process gap defeats it.
    fn guarded_source_stays_missing(&self, read: &effinterp_proto::Effect) -> bool {
        use effinterp_proto::{BoundaryReason, ExecutionContent, ExecutionInputReason};

        let plan = self.view.plan();
        if read.condition.is_none() {
            return false;
        }
        let Some(missing) = plan.execution_graph.nodes.iter().find_map(|node| {
            let input = node.input.as_ref()?;
            let index = node.boundary?.0 as usize;
            let boundary = &plan.boundaries[index];
            (input.requester == read.execution
                && input.requester_component == "shell"
                && input.selected.as_ref() == Some(&read.resource)
                && boundary.reason == BoundaryReason::UNRECOVERABLE_SOURCE
                && boundary.affected_resource.as_ref() == Some(&read.resource)
                && input.content
                    == (ExecutionContent::Unobserved {
                        reason: ExecutionInputReason::Missing,
                    }))
            .then_some(index)
        }) else {
            return false;
        };
        plan.boundaries.iter().enumerate().all(|(index, boundary)| {
            index == missing
                || boundary.reason == BoundaryReason::UNRESOLVED_SOURCE
                    && !boundary.provenance.is_empty()
                    && boundary
                        .provenance
                        .iter()
                        .all(|node| read.provenance.contains(node))
                || !boundary
                    .domains
                    .iter()
                    .any(|domain| matches!(domain.0.as_str(), "filesystem" | "git" | "process"))
        }) && plan.effects.iter().enumerate().all(|(index, effect)| {
            match effect.operation.as_str() {
                "process.exec" => self.model_identity_established(index),
                "filesystem.read" | "environment.read" | "process.code_execution" => true,
                _ => runs_after_command(self.view, read, effect),
            }
        })
    }

    fn reached_host_path(&self, reached: &'a ReachedResource) -> ReachedHostPath<'a> {
        ReachedHostPath {
            resource: &self.graph.resources[reached.resource.0 as usize],
            recursive: reached.recursive,
            device: reached.device.as_ref().map(|device| device.as_str()),
            linked_readings: Some(Vec::new()),
        }
    }

    /// The readings of a recursive delete's pattern through the links on its
    /// way (`annotate::listed_selection::readings_through_links`), each with
    /// the scope that owns it; `None` unless a complete listing of the
    /// pattern's bound names every link below it.
    fn linked_readings(&self, effect: usize) -> Option<Vec<LinkedReading>> {
        let effect = &self.view.plan().effects[effect];
        if !(effect.realm.is_host()
            && crate::observation_request::deletes_through_wildcard_directories(
                effect,
                &effect.resource,
            ))
        {
            return Some(Vec::new());
        }
        let (bound, suffix) = crate::observation_request::observation_bound(&effect.resource)?;
        let listing = self.view.followed_listing(&bound).filter(|listing| {
            listing
                .descendants()
                .is_some_and(|descendants| descendants.complete() && descendants.names_every_link())
        })?;
        let authority = self.view.authority();
        crate::annotate::listed_selection::readings_through_links(
            suffix,
            listing,
            self.platform(),
            crate::observation_request::follows_final_link(&effect.resource),
        )
        .into_iter()
        .map(|pattern| {
            let path = nah_proto::ctx::AbsolutePath::new(self.platform(), pattern.clone()).ok()?;
            let scope = nah_proto::labels::scope::path_scope(
                &path,
                authority.observed_roots(),
                authority.home(),
                self.platform(),
            );
            Some(LinkedReading { pattern, scope })
        })
        .collect()
    }
}

impl GuardHostFacts for ConversionHostFacts<'_, '_> {
    fn archive_grants_executable_privilege(&self, effect: usize) -> bool {
        let plan = self.view.plan();
        let write = &plan.effects[effect];
        // A later write cannot invalidate the listing. This also lets the
        // first of sudo's alternative PATH searches use the listing.
        crate::annotate::archive_grants_executable_privilege(self.view, write, |other| {
            super::git_content_selection::may_precede(plan, write, Some(other.execution.0))
        }) == Some(true)
    }

    fn shell_capture_use(
        &self,
        execution: effinterp_proto::ExecutionNodeRef,
        header: bool,
    ) -> bool {
        use effinterp_engine::ShellCaptureUse;
        effinterp_engine::shell_capture_use(self.view.plan(), execution)
            == Some(if header {
                ShellCaptureUse::Header
            } else {
                ShellCaptureUse::Local
            })
    }

    fn github_cli_configures_host(&self, host: &str) -> bool {
        use effinterp_proto::{ResourceExpr, ResourceIdentity};
        use nah_proto::observation::GITHUB_CLI_AUTH_OVERRIDES;

        let plan = self.view.plan();
        !self.startup_code
            && !plan.execution_graph.nodes.iter().any(|execution| {
                execution.environment.keys().any(|name| {
                    name == "HOME" || GITHUB_CLI_AUTH_OVERRIDES.contains(&name.as_str())
                })
            })
            // The host fact predates this call. A mutation in the same call
            // could replace the hosts file, a parent or a link to it.
            && plan.effects.iter().all(|effect| {
                !effect.operation.as_str().starts_with("filesystem.")
                    || effect.operation.as_str() == "filesystem.read"
                    || effect.operation.as_str() == "filesystem.write"
                        && matches!(&effect.resource, ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { path },
                        } if path == "/dev/null")
            })
            && self.observation.facts().iter().any(|fact| {
                matches!(fact.value(), ObservationValue::GitHubCliHosts { hosts }
                    if hosts.iter().any(|known| known.eq_ignore_ascii_case(host)))
            })
    }

    fn written_command_plans(&self, effect: usize) -> &[nah_proto::guard_host::WrittenCommandPlan] {
        self.written_command_plans
            .get(&effect)
            .map_or(&[], Vec::as_slice)
    }
    fn writes_git_command(&self, effect: usize) -> bool {
        self.git_command_writes.contains(&effect)
    }

    fn shadows_privileged_command(&self, effect: usize) -> bool {
        self.privileged_command_shadows.contains(&effect)
    }
    fn matcher_bindings(
        &self,
    ) -> BTreeMap<effinterp_proto::ExecutionNodeRef, effinterp_proto::Bindings> {
        self.view.matcher_bindings()
    }

    fn platform(&self) -> nah_proto::ctx::Platform {
        self.view.authority().platform()
    }

    fn path_identity(&self, path: &str) -> nah_proto::labels::lexical_path::PathIdentity {
        self.view.path_identity(path)
    }

    fn home(&self) -> &nah_proto::ctx::AbsolutePath {
        self.view.authority().home()
    }

    fn observed_temporary_roots(&self) -> Vec<&str> {
        observed_temporary_roots(
            self.observation,
            self.view.authority().home().as_str(),
            self.platform(),
        )
    }

    fn lies_in_non_git_project(&self, target: &str) -> bool {
        let platform = self.platform();
        // A search below the target that could not finish leaves only a
        // folder tools rebuild inside the project, named so by its resolved
        // path: a link takes no name from the folder it leads to, and a
        // target the host did not resolve has no known name.
        let nothing_nested = match observed_nested_repository(self.observation, target) {
            Some(NestedRepositoryObservation::Found) => false,
            Some(NestedRepositoryObservation::Absent) => true,
            None => {
                resolves_to_directory(self.observation, target)
                    && rebuildable_delete_directory(target, platform)
            }
        };
        nothing_nested
            && self.project_directories.iter().any(|project| {
                lexically_contains(project.as_str(), target, platform)
                    && repository_candidates(target, project.as_str(), self.cwd, platform)
                        .iter()
                        .enumerate()
                        .all(|(index, folder)| {
                            let marker = join_lexical_path(folder, ".git", platform);
                            match observed_path_kind(self.observation, &marker) {
                                Some(PathKind::Missing) => true,
                                // A `.git` file is a linked worktree or submodule.
                                Some(_) => false,
                                // A target that is no directory holds no marker,
                                // which the host then cannot observe. Any other
                                // unobserved marker counts as a repository.
                                None => {
                                    index == 0
                                        && matches!(
                                            self.observed_target_kind(folder),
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

    fn spells_in_non_git_project_candidate(&self, target: &str) -> bool {
        self.project_directories
            .iter()
            .any(|project| lexically_contains(project.as_str(), target, self.platform()))
    }

    fn observed_repository_tops(&self) -> Vec<&str> {
        self.view
            .authority()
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

    fn observed_hook_directory(&self) -> Option<&str> {
        self.observation
            .facts()
            .iter()
            .find_map(|fact| match fact.value() {
                ObservationValue::GitHooks {
                    observed: Observed::Ok { value },
                } => Some(value.as_str()),
                _ => None,
            })
    }

    fn condition_reach(&self, effect: usize) -> effects::Reach {
        match &self.graph.facts[self.effect_facts[effect].0 as usize].condition {
            Some(condition) => self
                .graph
                .conditions_compatible(std::slice::from_ref(condition)),
            None => effects::Reach::Yes,
        }
    }

    /// Content flow publishes the causal node at position `i` as occurrence
    /// `i` and the edge at position `j` as relation `j`, each with its
    /// converted condition.
    fn causal_route_reach(&self, nodes: &[usize], edges: &[usize]) -> effects::Reach {
        let conditions = nodes
            .iter()
            .filter_map(|&node| self.graph.occurrences[node].condition.clone())
            .chain(
                edges
                    .iter()
                    .filter_map(|&edge| self.graph.relations[edge].condition.clone()),
            )
            .collect::<Vec<_>>();
        self.graph.conditions_compatible(&conditions)
    }

    fn target_identified(&self, effect: usize) -> bool {
        let resource = &self.graph.resources[self.reach[effect].target.0 as usize];
        resource
            .labels
            .as_ref()
            .is_some_and(|labels| labels.unbounded_archive)
            || resource.identity.kind != effects::ResourceKind::Unknown
                && !matches!(
                    self.view.plan().effects[effect].resource,
                    effinterp_proto::ResourceExpr::Unresolved { .. }
                )
    }

    /// Danger check: reads only the identity gap of the effect's own execution.
    fn model_identity_established(&self, effect: usize) -> bool {
        let call = effects::CallId(self.view.plan().effects[effect].execution.0);
        !self
            .graph
            .gaps
            .iter()
            .any(|gap| gap.call == call && gap.code == super::fact_projection::MODEL_IDENTITY_GAP)
    }

    fn selects_recursively(&self, effect: usize) -> bool {
        let plan = self.view.plan();
        let effect = &plan.effects[effect];
        effect.attributes.get("recursive") == Some(&effinterp_proto::AttrValue::Bool(true))
            || crate::observation_request::subtree_reached_whole(plan, effect)
    }

    fn filesystem_selection_covers_subtrees(&self, effect: usize) -> bool {
        let resource = &self.view.plan().effects[effect].resource;
        crate::observation_request::selection_narrowing(resource).is_none_or(|narrowing| {
            narrowing.subset.is_whole()
                && narrowing.excluded_names.is_empty()
                && (narrowing.kinds.is_empty()
                    || narrowing
                        .kinds
                        .contains(&effinterp_proto::FsEntryKind::Directory))
        })
    }

    fn selected_host_paths(&self, effect: usize) -> Vec<ReachedHostPath<'_>> {
        let reach = &self.reach[effect];
        reach
            .own
            .iter()
            .map(|reached| ReachedHostPath {
                linked_readings: self.linked_readings(effect),
                ..self.reached_host_path(reached)
            })
            .chain(
                reach
                    .selected
                    .iter()
                    .map(|reached| self.reached_host_path(reached)),
            )
            .collect()
    }

    fn move_destination(&self, effect: usize) -> Option<ReachedHostPath<'_>> {
        self.reach[effect]
            .destination
            .as_ref()
            .map(|reached| self.reached_host_path(reached))
    }

    fn observed_path_spellings(&self, resource: &effinterp_proto::ResourceExpr) -> Vec<String> {
        resource_observed_path_spellings(self.view, resource)
    }

    fn git_selected_paths(&self, effect: usize) -> Vec<String> {
        self.staged_secret_paths
            .get(&effect)
            .cloned()
            .unwrap_or_default()
    }

    fn stages_only_committed_environment_files(&self, effect: usize) -> bool {
        if self.committed_environment_staging.contains_key(&effect) {
            return true;
        }
        // The file read `git add PATH` makes of a literal pathspec it
        // stages: excused when every selection of its call is. Only `git
        // add` reads its pathspecs as files. A commit, which writes a ref,
        // reads only its message file, which Git stores in the commit
        // object (`git commit -F .env .env`), and the list
        // `--pathspec-from-file` names is no pathspec: both stay judged.
        let plan = self.view.plan();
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
        let platform = self.view.authority().platform();
        let text = |selection: &effinterp_proto::Effect, name: &str| match selection
            .attributes
            .get(name)
        {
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
                    && super::git_content_selection::stages_git_add_selection(other)
            })
            .peekable();
        let commits = plan.effects.iter().any(|other| {
            other.execution == read.execution && other.operation.as_str() == "git.ref_update"
        });
        !commits
            && selections.peek().is_some()
            && selections.all(|(index, selection)| {
                self.committed_environment_staging.contains_key(&index) && names_pathspec(selection)
            })
    }

    fn head_committed_files(&self) -> Vec<String> {
        self.observation
            .facts()
            .iter()
            .find_map(|fact| match fact.value() {
                nah_proto::observation::ObservationValue::CommittedFiles { paths } => {
                    Some(paths.iter().map(|path| path.as_str().to_owned()).collect())
                }
                _ => None,
            })
            .unwrap_or_default()
    }

    fn command_has_hidden_characters(&self) -> bool {
        self.graph.calls.iter().any(|call| call.hidden_characters)
    }

    fn call_retypes_credential(&self) -> bool {
        self.retyped_credential
    }

    fn call_adds_lookalike_dependency(&self, same_version: bool) -> bool {
        if same_version {
            self.lookalike_dependency.same_version
        } else {
            self.lookalike_dependency.name
        }
    }

    // The observation describes the state before the call, including when
    // the discard may run later or repeatedly.
    fn git_discard_loses_nothing(&self, effect: usize) -> bool {
        !self.startup_code
            && (git_discard_loses_nothing(self.view, self.observation, effect, |index| {
                self.model_identity_established(index)
            }) || self.folder_delete_loses_nothing(effect))
    }

    fn git_discard_loss(&self, effect: usize) -> DiscardLoss {
        if self.git_discard_loses_nothing(effect) {
            DiscardLoss::Nothing
        } else if !self.startup_code
            && (git_discard_loss_established(self.view, self.observation, effect)
                || self.folder_delete_loss_established(effect))
        {
            DiscardLoss::Established
        } else {
            DiscardLoss::Unknown
        }
    }

    fn project_delete(&self, effect_index: usize) -> Option<ProjectDelete> {
        use nah_proto::effects::{Knowledge, Selection};
        use nah_proto::labels::PathScope;
        let effect = &self.view.plan().effects[effect_index];
        if self.startup_code
            || effect.operation.as_str() != "filesystem.delete"
            || !effect.realm.is_host()
            || !self.selects_recursively(effect_index)
        {
            return None;
        }
        let platform = self.platform();
        let mut found: Option<ProjectDelete> = None;
        for reached in self.selected_host_paths(effect_index) {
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
                    self.observed_target_kind(target),
                    Some(PathKind::File | PathKind::Fifo | PathKind::Other)
                )
            {
                continue;
            }
            // A pattern selects only below the folder its literal start names.
            let path = if pattern {
                let bound = nah_proto::action::pattern_bound(target);
                match bound.rfind('/') {
                    Some(0) => "/",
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
                _ if !pattern && self.lies_in_non_git_project(target) => {
                    match self
                        .project_directories
                        .iter()
                        .find(|project| lexically_contains(project.as_str(), target, platform))
                    {
                        Some(project) => (project.as_str(), false),
                        None => continue,
                    }
                }
                _ => continue,
            };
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

    fn git_rewrite_loses_nothing(&self, effect: usize) -> bool {
        !self.startup_code && git_rewrite_loses_nothing(self.view, self.observation, effect)
    }

    fn search_discloses_no_environment_file(&self, effect: usize) -> bool {
        !self.startup_code
            && (self.find_grep_reads_no_environment_file(effect)
                || self.search_prints_only_names(effect)
                || super::grep_non_matching::grep_matches_no_environment_file(
                    self.view,
                    self.observation,
                    effect,
                    self.graph.resources[self.reach[effect].target.0 as usize]
                        .labels
                        .as_ref(),
                ))
    }

    fn reads_missing_file(&self, effect_index: usize) -> bool {
        let read = &self.view.plan().effects[effect_index];
        self.finds_missing_file(effect_index, "filesystem.read")
            && (self.missing_until(
                effect_index,
                &|index, other| index == effect_index || runs_after_command(self.view, read, other),
                &|_, _| false,
            ) || self.guarded_source_stays_missing(read))
    }

    fn creates_missing_key_file(&self, effect_index: usize) -> bool {
        use effinterp_proto::{AttrValue, ResourceExpr, ResourceIdentity};
        let plan = self.view.plan();
        let write = &plan.effects[effect_index];
        let private_key = self
            .graph
            .resources
            .get(self.reach[effect_index].target.0 as usize)
            .and_then(|resource| resource.labels.as_ref())
            .is_some_and(|labels| {
                labels.sensitivity
                    == nah_proto::effects::Knowledge::Known(
                        nah_proto::labels::Sensitivity::KeyMaterial,
                    )
            });
        if !private_key || !self.finds_missing_file(effect_index, "filesystem.write") {
            return false;
        }
        // Nothing that starts after the write's command has finished can
        // put a file there first, and neither can a transform of a stream's
        // bytes (`base64 -d` feeding the redirect), a directory created at
        // another path (`mkdir -p ~/.ssh`), or a write of a path the host
        // places elsewhere (the public key or `known_hosts` beside it).
        let after = AfterDelete::new(self.view, write)
            .or_else(|| AfterDelete::after_entry_effect(self.view, write));
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = &write.resource
        else {
            return false;
        };
        self.missing_until(
            effect_index,
            &|index, other| {
                index == effect_index
                    || changes_elsewhere(self.view, other, path)
                    || other.operation.as_str() == "process.stream_transform"
                    || other.operation.as_str() == "filesystem.create"
                        && other.attributes.get("directory") == Some(&AttrValue::Bool(true))
                        && other.resource != write.resource
                        && matches!(
                            &other.resource,
                            ResourceExpr::Concrete {
                                identity: ResourceIdentity::FsPath { .. },
                            }
                        )
                    || shell_effects_spelled_in_order(plan, write, other)
                    || after.as_ref().is_some_and(|after| after.effect(other))
            },
            &|index, boundary| {
                after
                    .as_ref()
                    .is_some_and(|after| after.boundary(index, boundary))
            },
        )
    }

    fn deletes_missing_tree(&self, effect: usize) -> bool {
        !self.startup_code
            && self.selects_recursively(effect)
            && super::missing_delete::deletes_missing_tree(self.view, effect, |index| {
                self.model_identity_established(index)
            })
    }

    fn takes_matched_entries_whole(&self, effect: usize) -> bool {
        let effect = &self.view.plan().effects[effect];
        let empties =
            |name| effect.attributes.get(name) == Some(&effinterp_proto::AttrValue::Bool(true));
        matches!(
            effect.resource,
            effinterp_proto::ResourceExpr::Pattern { .. }
        ) && effect.realm.is_host()
            // An `rmdir` removes only empty directories, so no file.
            && (effect.operation.as_str() == "filesystem.delete" && !empties("directory")
                || effect.operation.as_str() == "filesystem.write"
                    && (empties("truncate") || empties("overwrite")))
            && crate::observation_request::observation_bound(&effect.resource).is_some_and(
                |(bound, suffix)| {
                    self.view.observed_path(&bound).is_some_and(|observed| {
                        crate::annotate::listed_selection::matched_entries_empty_the_folder(
                            suffix,
                            observed,
                            self.view.authority().platform(),
                        )
                    })
                },
            )
    }

    fn moves_observed_regular_file(&self, index: usize) -> bool {
        use effinterp_proto::{ResourceExpr, ResourceIdentity};
        let plan = self.view.plan();
        let moved = &plan.effects[index];
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = &moved.resource
        else {
            return false;
        };
        if self.startup_code
            || self.observed_target_kind(path) != Some(PathKind::File)
            || super::missing_delete::startup_changes_command(plan, moved)
        {
            return false;
        }
        // The modeled transfer's landing write belongs to the move itself.
        // Other writes, including earlier or concurrent changes elsewhere
        // in the invocation, must leave its source's identity intact.
        let destination = self.reach[index].move_landing;
        let spellings = self.observed_path_spellings(&moved.resource);
        let paths = spellings
            .iter()
            .map(String::as_str)
            .chain([path.as_str()])
            .collect::<Vec<_>>();
        let after = AfterDelete::new(self.view, moved);
        discard_invocation_preserves(
            self.view,
            &|other_index, other| {
                other_index == index
                    || other.execution == moved.execution
                        && other.operation.as_str() == "filesystem.write"
                        && destination == Some(self.reach[other_index].target)
                    || after.as_ref().is_some_and(|order| order.effect(other))
                    || shell_effects_spelled_in_order(plan, moved, other)
            },
            |boundary_index, boundary| {
                after
                    .as_ref()
                    .is_some_and(|order| order.boundary(boundary_index, boundary))
            },
            |other_index, other| {
                self.model_identity_established(other_index)
                    && leaves_repositories_unchanged(self.view, other, &paths)
            },
        )
    }

    fn deletes_ignored_build_output(&self, index: usize) -> bool {
        self.ignored_build_output_target(index)
            && ignored_directory_inputs_unchanged(self.view, index, |other| {
                self.ignored_build_output_target(other)
            })
    }

    fn removes_fresh_clone_output(&self, index: usize) -> bool {
        use effinterp_proto::{AttrValue, ProvenanceKind, ResourceExpr, ResourceIdentity, Subject};
        let plan = self.view.plan();
        let removal = &plan.effects[index];
        if self.startup_code
            || !removal.realm.is_host()
            || !matches!(
                removal.operation.as_str(),
                "filesystem.delete" | "filesystem.move"
            )
        {
            return false;
        }
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = &removal.resource
        else {
            return false;
        };
        if !self
            .view
            .effects_exact("git.remote_sync")
            .any(|effect| effect.attributes.get("clone") == Some(&AttrValue::Bool(true)))
        {
            return false;
        }
        let is_move = removal.operation.as_str() == "filesystem.move";
        let moving = is_move || crate::observation_request::stated_by_move(plan, removal);
        let selects_output = |root: &str, target: &str| {
            let relative = target
                .strip_prefix(root)
                .and_then(|rest| rest.strip_prefix('/'));
            if moving {
                return relative == Some(".git");
            }
            // Removing an entry does not follow its final link. A deeper
            // path can cross a link the checkout itself creates.
            let direct_entry = |name: &str| !matches!(name, "" | "." | "..") && !name.contains('/');
            root == target
                || relative.is_some_and(|rest| {
                    direct_entry(rest) || rest.strip_prefix(".git/").is_some_and(direct_entry)
                })
        };
        let spelled_target = crate::annotate::spelled_path(removal).unwrap_or(path);
        let Some((clone_index, clone, root)) = self
            .view
            .effect_indices_exact("filesystem.write")
            .take_while(|&candidate| candidate < index)
            .find_map(|candidate| {
                let effect = &plan.effects[candidate];
                let ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path: root },
                } = &effect.resource
                else {
                    return None;
                };
                (effect.realm.is_host()
                    && effect.attributes.get("git_clone_worktree") == Some(&AttrValue::Bool(true))
                    && selects_output(root, path)
                    && selects_output(
                        crate::annotate::spelled_path(effect).unwrap_or(root),
                        spelled_target,
                    ))
                .then_some((candidate, effect, root.as_str()))
            })
        else {
            return false;
        };
        // The modeled resource normalizes path components. A parent segment
        // or a slash after a final link can change the lookup once cloned.
        // Leading parent segments, as in `../tools`, step out through folders
        // that existed before the clone, so they resolve as they did then.
        // The clone itself creates both the root and its .git directory.
        let clone_directory = path == root || !moving && path.strip_prefix(root) == Some("/.git");
        if !matches!(&plan.execution_graph.nodes[removal.execution.0 as usize].subject,
        Subject::Exec { argv, .. } if argv.iter().skip(1).all(|arg| {
            arg.split(['/', '\\']).skip_while(|part| *part == "..").all(|part| part != "..")
                && (clone_directory || !arg.ends_with(['/', '\\']))
        })) {
            return false;
        }
        if self.observed_target_kind(root) != Some(PathKind::Missing)
            || self.observed_target_kind(path) != Some(PathKind::Missing)
            || !self.model_identity_established(clone_index)
            || !self.model_identity_established(index)
            || !clone_precedes_change(self.view, clone, removal)
        {
            return false;
        }

        let after = AfterDelete::new(self.view, removal);
        // A move also states the deletion of its source and the writing of
        // its destination. The guard checks the destination separately.
        if moving {
            let mut writes = plan.effects.iter().filter(|other| {
                other.execution == removal.execution
                    && other.operation.as_str() == "filesystem.write"
            });
            // Before the clone, mv cannot observe its destination as a
            // directory entry. Accept a rename within the same fresh clone.
            if !writes.next().is_some_and(|write| {
                matches!(&write.resource, ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } if path.rsplit_once('/').is_some_and(|(parent, _)| parent == root)
                    && self.observed_target_kind(path) == Some(PathKind::Missing))
            }) || writes.next().is_some()
            {
                return false;
            }
        }
        // A plain copy out of the successful clone leaves its original in
        // place. The copy model may name the receiving directory as the
        // write, as in `cp clone/LICENSE .`.
        let copies_clone_file = |other_index, other: &effinterp_proto::Effect| {
            other.operation.as_str() == "filesystem.write"
                && other.realm.is_host()
                && other.provenance.iter().any(|reference| {
                    matches!(&plan.provenance[reference.0 as usize].kind,
                        ProvenanceKind::ModelApplication { model } if model.starts_with("coreutils/cp@v1#"))
                })
                && self.model_identity_established(other_index)
                && clone_precedes_change(self.view, clone, other)
                && matches!(&plan.execution_graph.nodes[other.execution.0 as usize].subject,
                    Subject::Exec { argv, .. } if {
                        let mut operands = argv.iter().skip(1).map(String::as_str).peekable();
                        while operands.next_if_eq(&"-p").is_some() {}
                        let terminated = operands.next_if_eq(&"--").is_some();
                        matches!((operands.next(), operands.next(), operands.next()),
                            (Some(source), Some(dest), None)
                                if terminated || !source.starts_with('-') && !dest.starts_with('-'))
                    })
                && self.view.effects_for_execution(other.execution).any(|effect| {
                    effect.operation.as_str() == "filesystem.read"
                        && matches!(&effect.resource,
                            ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } }
                                if path != root && lexically_contains(root, path, self.platform()))
                })
        };
        let spared = |other_index, other: &effinterp_proto::Effect| {
            other_index == index
                || other_index == clone_index
                || other.execution == clone.execution
                    && other.operation.as_str() == "git.remote_sync"
                    && other.attributes.get("clone") == Some(&AttrValue::Bool(true))
                || other.execution == removal.execution
                    && moving
                    && (other.operation.as_str() == "filesystem.write"
                        || other.operation.as_str() == "filesystem.move"
                            && other.resource == removal.resource)
                || after.as_ref().is_some_and(|after| after.effect(other))
                || copies_clone_file(other_index, other)
        };
        // The working-tree loss check permits ref updates and fetches. Here
        // they can add new refs or objects to the Git data being removed.
        !plan.effects.iter().enumerate().any(|(index, effect)| {
            matches!(
                effect.operation.as_str(),
                "git.ref_update" | "git.remote_sync"
            ) && !spared(index, effect)
        }) && invocation_adds_no_discarded_work(self.view, &spared, Some(index), &[root])
    }

    fn permission_change_keeps_owner_access(&self, effect: usize) -> bool {
        use effinterp_proto::AttrValue;
        use nah_proto::labels::permission_mode::{chmod_keeps_owner_access, chown_user};
        let effect = &self.view.plan().effects[effect];
        let text = |name| match effect.attributes.get(name) {
            Some(AttrValue::String(value)) => Some(value.as_str()),
            _ => None,
        };
        if effect.operation.as_str() != "filesystem.metadata" {
            return false;
        }
        match (text("action"), text("spec")) {
            (Some("chmod"), Some(spec)) => {
                chmod_keeps_owner_access(spec, may_select_directory(self.view, effect))
            }
            // Taking ownership of one's own files changes nothing a later
            // command needs. Account identity is independent of shell variables.
            (Some("chown"), Some(spec)) => chown_user(spec).is_some_and(|user| {
                self.observation.facts().iter().any(|fact| {
                    matches!(fact.value(), ObservationValue::ProcessIdentity {
                        observed: Observed::Ok { value },
                    } if value.user.as_deref() == Some(user) || user == value.uid.to_string())
                })
            }),
            _ => false,
        }
    }

    fn targets_observed_directory(&self, effect: usize) -> bool {
        use nah_proto::observation::PathKind;
        match &self.view.plan().effects[effect].resource {
            effinterp_proto::ResourceExpr::Concrete {
                identity: effinterp_proto::ResourceIdentity::FsPath { path },
            } => self.view.observed_path(path).is_some_and(|observed| {
                observed.kind() == PathKind::Directory
                    || observed.target_kind() == Some(PathKind::Directory)
            }),
            _ => false,
        }
    }

    fn permission_targets_created_directory(&self, effect: usize) -> bool {
        use effinterp_proto::{AttrValue, ProvenanceKind, ResourceExpr, ResourceIdentity};
        let plan = self.view.plan();
        let change = &plan.effects[effect];
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = &change.resource
        else {
            return false;
        };
        // A single directory install sets the mode as part of creating it.
        // A separate mkdir has to establish the directory before chmod runs.
        let same_command = |left: &effinterp_proto::Effect, right: &effinterp_proto::Effect| {
            left.execution == right.execution
                && left.condition == right.condition
                && left.provenance.iter().any(|reference| {
                    right.provenance.contains(reference)
                        && matches!(
                            plan.provenance[reference.0 as usize].kind,
                            ProvenanceKind::ModelApplication { .. }
                        )
                })
        };
        let creates_directory = |creation: &effinterp_proto::Effect| {
            creation.realm.is_host()
                && creation.operation.as_str() == "filesystem.create"
                && creation.attributes.get("directory") == Some(&AttrValue::Bool(true))
        };
        plan.effects[..effect]
            .iter()
            .enumerate()
            .any(|(index, creation)| {
                if !creates_directory(creation) || !self.model_identity_established(index) {
                    return false;
                }
                let direct = creation.resource == change.resource;
                // mkdir -p can establish an absent ancestor of a named entry.
                // A failed mkdir can leave an existing file in place, and
                // today's absence says nothing about a later shell startup.
                let creates_parent = !direct
                    && !self.startup_code
                    && creation.attributes.get("parents") == Some(&AttrValue::Bool(true))
                    && matches!(
                        &creation.resource,
                        ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { path: child },
                        } if lexically_contains(path, child, self.platform())
                            && lexically_contains(
                                crate::annotate::spelled_path(change).unwrap_or(path),
                                crate::annotate::spelled_path(creation).unwrap_or(child),
                                self.platform(),
                            )
                    )
                    && self.observed_target_kind(path) == Some(PathKind::Missing);
                (direct || creates_parent)
                    && (direct && same_command(creation, change)
                        || super::git_content_selection::finishes_before(plan, creation, change)
                            && invocation_adds_no_discarded_work(
                                self.view,
                                &|other_index, other| {
                                    other_index == index
                                        || other_index == effect
                                        // Other operands of this mkdir can create
                                        // directories and leave existing entries intact.
                                        || creates_parent
                                            && creates_directory(other)
                                            && same_command(creation, other)
                                        || other.operation.as_str() == "filesystem.metadata"
                                        || runs_after_command(self.view, change, other)
                                },
                                Some(effect),
                                &[path],
                            ))
            })
    }
}

/// Whether a permission change may be applied to a directory: it recurses,
/// or what it names is not established to be something else. A named path is
/// a file only when the host observed it as one, and a narrowed selection
/// leaves directories out only when its entry kinds do, a link included,
/// since chmod changes what a link leads to.
fn may_select_directory(
    view: &crate::plan_view::PlanView<'_>,
    effect: &effinterp_proto::Effect,
) -> bool {
    use effinterp_proto::{FsEntryKind, ResourceExpr, ResourceIdentity};
    use nah_proto::observation::PathKind;
    if effect.attributes.get("recursive") == Some(&effinterp_proto::AttrValue::Bool(true)) {
        return true;
    }
    match &effect.resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => view.observed_path(path).is_none_or(|observed| {
            observed.kind() != PathKind::File && observed.target_kind() != Some(PathKind::File)
        }),
        resource => {
            crate::observation_request::selection_narrowing(resource).is_none_or(|narrowing| {
                narrowing.kinds.is_empty()
                    || narrowing
                        .kinds
                        .iter()
                        .any(|kind| matches!(kind, FsEntryKind::Directory | FsEntryKind::Symlink))
            })
        }
    }
}

/// The hook directory of the call's repository, asked for when the plan
/// writes, creates or moves a host path: Git runs what lands in a configured
/// `core.hooksPath`, whatever that directory is called. The observer answers
/// it only when the observed roots put the working directory in a Git
/// repository.
pub(super) fn git_hooks_query(plan: &effinterp_proto::Plan) -> Option<ObservationQuery> {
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
pub(super) fn observed_git_root(
    view: &crate::plan_view::PlanView<'_>,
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
        return super::git_loss::observed_git_states(
            observation,
            worktree,
            repository,
            false,
            false,
        )
        .next()
        .map(|state| state.top_level().as_str().to_owned());
    }
    let separators: &[char] = if view.authority().platform() == nah_proto::ctx::Platform::Windows {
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
                    && (root_path == named || real == Some(root_path))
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

/// A resource's path as requested, resolved and real, sorted and deduplicated.
fn resource_observed_path_spellings(
    view: &crate::plan_view::PlanView<'_>,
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

/// Whether `resource` names its target from the call's own text: a path, a
/// literal or a pattern, alone or joined, with nothing the run computes.
fn stated_target(resource: &effinterp_proto::ResourceExpr) -> bool {
    use effinterp_proto::ResourceExpr;
    match resource {
        ResourceExpr::Concrete { .. }
        | ResourceExpr::Literal { .. }
        | ResourceExpr::Pattern { .. } => true,
        ResourceExpr::Join { parts } => parts.iter().all(stated_target),
        ResourceExpr::Union { alternatives } => alternatives.iter().all(stated_target),
        _ => false,
    }
}
