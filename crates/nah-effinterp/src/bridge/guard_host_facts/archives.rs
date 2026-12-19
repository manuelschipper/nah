//! Archive member and landing-path observation queries, missing-archive
//! extraction checks, and archive executable-privilege checks.

use nah_proto::labels::lexically_contains;
use nah_proto::observation::{Observation, ObservationQuery, ObservationValue, Observed, PathKind};
use std::borrow::Cow;
use std::collections::BTreeSet;

use super::observed_paths::{
    changes_elsewhere, identity_path_query, observed_location, observed_path_kind,
};
use crate::annotate::{
    archive_input, archive_member_components, archive_member_landing, archive_paths_can_escape,
    archive_paths_overlap,
};
use crate::bridge::git_loss::{discard_invocation_preserves, leaves_repositories_unchanged};
use crate::bridge::shell_order::{AfterDelete, shell_effects_spelled_in_order};
use crate::plan_view::{PlanView, observed_archive_members};

/// Asks for members where their landing paths could reach a protected path
/// or their preserved modes could grant executable privilege.
pub(in crate::bridge) fn initial_archive_member_queries(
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
pub(in crate::bridge) fn observed_archive_member_queries(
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
                    && observed_path_kind(observation, bound, platform) == Some(PathKind::Missing)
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
    plan.effects.iter().flat_map(move |effect| {
        let input = archive_input(effect).and_then(|(archive, zip_only)| {
            Some((
                nah_proto::ctx::AbsolutePath::new(platform, archive).ok()?,
                zip_only,
            ))
        });
        let resources = crate::observation_request::finite_members(&effect.resource)
            .unwrap_or_else(|| std::slice::from_ref(&effect.resource));
        resources.iter().filter_map(move |resource| {
            let (archive, zip_only) = input.as_ref()?;
            let (folder, suffix) = crate::observation_request::observation_bound(resource)?;
            Some(ArchiveExtraction {
                effect,
                folder,
                suffix,
                archive: archive.clone(),
                zip_only: *zip_only,
            })
        })
    })
}

/// Ask for member path identities when an earlier extraction may rewrite
/// another archive through a link, or when an existing file can prevent a
/// privileged mode from landing. A directory walk can omit either path.
pub(in crate::bridge) fn archive_landing_queries(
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

/// Whether a host extraction's archive is one the host observed missing,
/// which nothing the call does may put there before the extraction reads it.
/// tar, unzip and their kin then fail to open their input and extract
/// nothing.
/// Excuse check: only the extracting program's own gaps and those placed after it are spared.
pub(crate) fn extraction_archive_missing(
    view: &PlanView<'_>,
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
    if crate::bridge::model_identity::model_identity_unestablished(
        plan,
        write,
        view.authority().platform(),
    ) || view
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

/// Whether the archive extraction at `effect` can grant executable privilege
/// through preserved member modes, using the archive listing unless an
/// earlier write could invalidate it.
pub(super) fn archive_grants_executable_privilege(view: &PlanView<'_>, effect: usize) -> bool {
    let plan = view.plan();
    let write = &plan.effects[effect];
    // A later write cannot invalidate the listing. This also lets the
    // first of sudo's alternative PATH searches use the listing.
    let selections = crate::observation_request::finite_members(&write.resource)
        .unwrap_or_else(|| std::slice::from_ref(&write.resource));
    selections.iter().any(|selection| {
        crate::annotate::archive_grants_executable_privilege(view, write, selection, |other| {
            crate::bridge::git_content_selection::may_precede(plan, write, Some(other.execution.0))
        }) == Some(true)
    })
}
