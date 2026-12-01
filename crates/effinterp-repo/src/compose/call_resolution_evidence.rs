use super::accumulation::push_composed_boundary;
use super::budget::all_domains;
use super::{BoundaryOccurrence, Composition, ResolvedCall};
use crate::module::{ModuleFile, ModuleRegistry};
use effinterp_engine::{CallEdge, ResolvedObject};
use effinterp_proto::BoundaryReason;

/// Record when repository resolution can retract a frontend unresolved-call boundary.
pub(super) fn record_resolved_call(
    registry: &ModuleRegistry,
    importer: &ModuleFile,
    edge: &CallEdge,
    out: &mut Composition,
) {
    let Some(resolved) = frontend_call_reference(registry, importer, edge) else {
        return;
    };
    if !out.resolved_calls.contains(&resolved) {
        out.resolved_calls.push(resolved);
    }
}

/// Receiver dispatch can identify the frontend boundary even without a direct call reference.
pub(super) fn record_resolved_dispatch_call(
    registry: &ModuleRegistry,
    importer: &ModuleFile,
    edge: &CallEdge,
    instance: &ResolvedObject,
    method: &str,
    out: &mut Composition,
) {
    if frontend_call_reference(registry, importer, edge).is_some() {
        record_resolved_call(registry, importer, edge, out);
        return;
    }
    let Some(callee) = registry
        .linker(importer.lang)
        .import_dispatch_reference(registry, importer, edge, instance, method)
    else {
        return;
    };
    let resolved = ResolvedCall {
        source_file: importer.path.clone(),
        callee,
    };
    if !out.resolved_calls.contains(&resolved) {
        out.resolved_calls.push(resolved);
    }
}

/// Any unresolved occurrence of this call reference prevents boundary retraction at finalization.
pub(super) fn record_unresolved_call(
    registry: &ModuleRegistry,
    importer: &ModuleFile,
    edge: &CallEdge,
    out: &mut Composition,
) {
    let Some(unresolved) = frontend_call_reference(registry, importer, edge) else {
        return;
    };
    if !out.unresolved_calls.contains(&unresolved) {
        out.unresolved_calls.push(unresolved);
    }
}

/// A linker boundary without a resource proof leaves every domain open.
pub(super) fn push_linker_boundary(
    out: &mut Composition,
    path: &[String],
    reason: BoundaryReason,
    detail: String,
) {
    push_composed_boundary(
        out,
        BoundaryOccurrence {
            class: effinterp_proto::BoundaryClass::Unresolved,
            reason,
            detail,
            source_file: None,
            callee: None,
            domains: all_domains(),
            affected_resource: None,
            limit: None,
            path: path.to_vec(),
            via_dispatch: out.walk_via_dispatch.clone(),
        },
    );
}

/// Use the active linker's import identity so boundary evidence matches the frontend.
pub(super) fn frontend_call_reference(
    registry: &ModuleRegistry,
    importer: &ModuleFile,
    edge: &CallEdge,
) -> Option<ResolvedCall> {
    Some(ResolvedCall {
        source_file: importer.path.clone(),
        callee: registry
            .linker(importer.lang)
            .import_call_reference(importer, edge)?,
    })
}
