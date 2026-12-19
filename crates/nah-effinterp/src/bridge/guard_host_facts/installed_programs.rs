//! Observation queries for Nah's standard installed-program paths.

use nah_proto::observation::ObservationQuery;

use super::observed_paths::{identity_path_query, requests_path};

/// The key prefix of the observations of Nah's standard install paths.
pub const INSTALLED_PROGRAM_KEY_PREFIX: &str = "effinterp-installed-program-";

/// A host mutation can reach the target of a standard install symlink
/// without spelling the link. Observe each candidate's identity unless
/// `existing` already observes it.
pub(in crate::bridge) fn installed_program_queries(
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
