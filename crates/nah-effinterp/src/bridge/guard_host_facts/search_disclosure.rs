//! Checks whether a filesystem search discloses no environment file, by
//! printing only filenames, matching no secret under `find` + `grep`, or
//! proving a non-matching grep pattern.

use nah_proto::effects;
use nah_proto::observation::Observation;

use super::observed_paths::{effect_selects_recursively, targets_observed_directory};
use crate::plan_view::PlanView;

/// Whether the search at `effect` discloses no environment file's contents.
/// False for startup code.
pub(super) fn search_discloses_no_environment_file(
    view: &PlanView<'_>,
    observation: &Observation,
    startup_code: bool,
    effect: usize,
    target_labels: Option<&effects::ResourceLabels>,
    model_identity_established: impl Fn(usize) -> bool,
) -> bool {
    !startup_code
        && (find_grep_reads_no_environment_file(
            view,
            observation,
            effect,
            &model_identity_established,
        ) || search_prints_only_names(view, effect, &model_identity_established)
            || crate::bridge::grep_non_matching::grep_matches_no_environment_file(
                view,
                observation,
                effect,
                target_labels,
            ))
}

/// A recursive search of a directory the host shows, whose trusted model
/// states that it prints only the names of the files it matches
/// (`grep -rl`, `rg -l`): a name a listing shows reveals none of the
/// file's content. A search that names the file itself, or a directory
/// with an environment file's name (`.boto`), keeps the block, and so
/// does one beside a filesystem access whose target the plan does not
/// state, which may open the files those names lead to
/// (`grep -rl KEY . | xargs cat`, `cat $(grep -rl KEY .)`).
fn search_prints_only_names(
    view: &PlanView<'_>,
    index: usize,
    model_identity_established: &impl Fn(usize) -> bool,
) -> bool {
    use effinterp_proto::{AttrValue, ResourceExpr, ResourceIdentity};
    let plan = view.plan();
    let read = &plan.effects[index];
    let platform = view.authority().platform();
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
        && effect_selects_recursively(plan, index)
        && model_identity_established(index)
        && !crate::bridge::model_identity::model_identity_unestablished(plan, read, platform)
        && targets_observed_directory(view, index)
        && !environment_file(path)
        && view.observed_path(path).is_some_and(|root| {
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
fn find_grep_reads_no_environment_file(
    view: &PlanView<'_>,
    observation: &Observation,
    index: usize,
    model_identity_established: &impl Fn(usize) -> bool,
) -> bool {
    use crate::bridge::grep_non_matching::{find_filename_grep, options_known_empty};
    use effinterp_proto::{FsGlob, ResourceExpr, ResourcePattern};
    use nah_proto::labels::{Sensitivity, sensitivity::environment_file};

    let plan = view.plan();
    let platform = view.authority().platform();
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
    if effect_selects_recursively(plan, index)
        || !model_identity_established(index)
        || !options_known_empty(execution, observation)
    {
        return false;
    }
    let Some((bound, _)) = crate::observation_request::observation_bound(&read.resource) else {
        return false;
    };
    if bound == "/" {
        return false;
    }
    let Some(root) = view.observed_path_for(read, &bound) else {
        return false;
    };
    let Some(listing) = root.descendants().filter(|listing| {
        listing.complete() && (!listing.unlisted_entries() || listing.names_every_link())
    }) else {
        return false;
    };
    if !nah_proto::labels::lexical_path::same_slash_path_spelling(
        root.resolved().as_str(),
        &bound,
        view.authority().platform(),
    ) || !plan.effects.iter().enumerate().all(|(index, effect)| {
        match effect.operation.as_str() {
            "process.exec" => model_identity_established(index),
            "filesystem.read" | "environment.read" => true,
            _ => crate::bridge::writes_null_device(effect),
        }
    }) || plan.boundaries.iter().any(|boundary| {
        boundary
            .domains
            .iter()
            .any(|domain| matches!(domain.0.as_str(), "filesystem" | "git" | "process"))
    }) {
        return false;
    }
    let glob = FsGlob::new(glob);
    let content = crate::bridge::observed_labels::file_content_labels(observation);
    let secret = |path: &nah_proto::ctx::AbsolutePath| {
        environment_file(path.as_str(), platform)
            || content.and_then(|labels| labels.get(path)) == Some(&Sensitivity::EnvironmentSecret)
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
                        nah_proto::ctx::AbsolutePath::new(platform, target)
                            .is_ok_and(|target| !secret(&target))
                    })
            }
            Err(_) => false,
        })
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
