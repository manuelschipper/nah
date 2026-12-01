use crate::SourcePurpose;
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;

/// Read JSON package metadata through the bounded source channel. Absence adds no execution gap.
pub(super) fn package_metadata(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    path: &str,
) -> Option<(String, serde_json::Value)> {
    let (origin, bytes) = observe_package_data_file(builder, ctx, path)?;
    serde_json::from_slice(&bytes)
        .ok()
        .map(|value| (origin, value))
}

/// Observes a data file relative to the runtime cwd, such as package metadata
/// or an npmrc, returning its origin and bytes. Absence is not a gap.
pub(in crate::models) fn observe_package_data_file(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    path: &str,
) -> Option<(String, Vec<u8>)> {
    if !builder.is_host_realm() {
        return None;
    }
    let candidate = crate::paths::join_source_path(ctx.runtime_cwd, path)?;
    let bytes = match ctx.nest.observe_source_search(
        builder,
        std::slice::from_ref(&candidate),
        SourcePurpose::InvocationInput,
    ) {
        crate::nest::SourceSearchObservation::Found { bytes, .. } => bytes,
        crate::nest::SourceSearchObservation::Refused(crate::SourceRefusal::Limit { limit }) => {
            builder.note_saturated(limit);
            return None;
        }
        _ => return None,
    };
    if !builder.budget().try_charge_steps(bytes.len() as u64) {
        builder.note_saturated("max_analysis_steps");
        return None;
    }
    Some((candidate.1, bytes))
}
