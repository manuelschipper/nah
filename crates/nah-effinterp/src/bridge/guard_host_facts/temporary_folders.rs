//! Temporary-folder and temporary-root observation queries and the canonical
//! temporary roots read from an observation.

use nah_proto::observation::{
    EnvObservation, Observation, ObservationQuery, ObservationRequest, ObservationValue, Observed,
};

use super::observed_paths::{identity_path_query, requests_path};

/// The key of the observed temporary directory. This is guard evidence, not
/// a value the engine needs to plan with.
pub(in crate::bridge) const TEMPORARY_DIRECTORY_KEY: &str = "effinterp-temporary-directory";

/// The key prefix of the temporary and cache roots' own paths, asked so
/// their canonical spellings are known: a link above a root, like macOS's
/// `/var` to `/private/var` or a cache folder moved to another disk, gives a
/// delete target another spelling than the root's name.
pub(in crate::bridge) const TEMPORARY_ROOT_KEY_PREFIX: &str = "effinterp-temporary-root-";

/// Asks for the temporary directory when the plan deletes a host path, so
/// the outside-workspace rule can exempt what lies below it.
pub(in crate::bridge) fn temporary_directory_query(
    plan: &effinterp_proto::Plan,
    platform: nah_proto::ctx::Platform,
) -> Option<ObservationQuery> {
    temporary_directory_query_from_effects(&plan.effects, platform)
}

pub(in crate::bridge) fn temporary_directory_query_from_effects(
    effects: &[effinterp_proto::Effect],
    platform: nah_proto::ctx::Platform,
) -> Option<ObservationQuery> {
    effects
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

/// Asks for the path of each named temporary and cache root when the plan
/// deletes a host path, unless `existing` already observes it.
pub(in crate::bridge) fn temporary_root_queries(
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

/// Asks for the path of the temporary directory the environment round
/// observed, for a request that observes host paths and does not already
/// observe that one.
pub(in crate::bridge) fn temporary_directory_path_query(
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

/// The spellings of temporary and cache roots the observation adds to their
/// names: the temporary directory as the environment spells it, and the
/// canonical path of it and of each named root, under whichever query
/// observed that path.
pub(super) fn observed_temporary_roots<'o>(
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
