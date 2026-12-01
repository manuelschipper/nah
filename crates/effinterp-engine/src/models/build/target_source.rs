use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain, ProvenanceRef,
};

use crate::SourcePurpose;
use crate::builder::PlanBuilder;
use crate::models::{InvocationCtx, source_refusal_detail};
use crate::nest::SourceResolution;

/// Record an unresolved build target as partial process coverage.
pub(super) fn unresolved_build_target(
    builder: &mut PlanBuilder,
    model_node: ProvenanceRef,
    detail: impl Into<String>,
) {
    builder.declare_coverage(Domain::new("process"), CoverageLevel::Partial);
    builder.boundary(Boundary {
        reason: BoundaryReason::UNRESOLVED_BUILD_TARGET,
        class: BoundaryClass::Unresolved,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: vec![Domain::new("process"), Domain::new("filesystem")],
        provenance: vec![model_node],
        limit: None,
        detail: Some(detail.into()),
    });
}

/// Resolve build source in its source namespace as an invocation input.
pub(super) fn resolve_build_source(
    ctx: &InvocationCtx<'_>,
    builder: &mut PlanBuilder,
    source_cwd: Option<&str>,
    path: &str,
) -> SourceResolution {
    let Some((_namespace, path)) = crate::paths::join_source_path(source_cwd, path) else {
        return SourceResolution::Unavailable;
    };
    ctx.resolve_source_file(builder, &path, SourcePurpose::InvocationInput)
}

/// Search build sources in tool order and stop if a candidate exhausts a limit.
pub(super) fn resolve_first_build_source<'a>(
    ctx: &InvocationCtx<'_>,
    builder: &mut PlanBuilder,
    source_cwd: Option<&str>,
    paths: impl IntoIterator<Item = &'a str>,
) -> SourceResolution {
    let mut unavailable = SourceResolution::Unavailable;
    for path in paths {
        match resolve_build_source(ctx, builder, source_cwd, path) {
            source @ SourceResolution::Source { .. } => return source,
            refused @ SourceResolution::Refused(crate::SourceRefusal::Limit { .. }) => {
                return refused;
            }
            other => unavailable = other,
        }
    }
    unavailable
}

/// Return the build source or record its refusal, unless already selected.
pub(super) fn require_build_source(
    builder: &mut PlanBuilder,
    model_node: ProvenanceRef,
    resolved: SourceResolution,
    detail: &str,
) -> Option<(String, String)> {
    match resolved {
        SourceResolution::Source { origin, source } => Some((origin, source)),
        SourceResolution::Refused(refusal) => {
            if let Some(detail) = source_refusal_detail(builder, refusal, detail) {
                unresolved_build_target(builder, model_node, detail);
            }
            None
        }
        SourceResolution::UnsupportedEncoding => {
            unresolved_build_target(
                builder,
                model_node,
                format!("{detail}: source is not valid UTF-8"),
            );
            None
        }
        SourceResolution::AlreadySelected => None,
        SourceResolution::Unavailable => {
            unresolved_build_target(builder, model_node, detail);
            None
        }
    }
}
