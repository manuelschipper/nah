use super::accumulation::push_composed_boundary;
use super::budget::all_domains;
use super::call_resolution_evidence::{record_resolved_call, record_unresolved_call};
use super::external_call::compose_external_call;
use super::function::enter_function;
use super::instance::{bound_callable, resolved_object_value};
use super::receiver_dispatch::follow_receiver_dispatch;
use super::{BoundCallable, BoundaryOccurrence, CompositionWalk, ReceiverContext};
use crate::module::ModuleFile;
use effinterp_engine::{CallEdge, CallableValue, SemanticValue, SemanticValueKind};
use effinterp_proto::BoundaryReason;

/// Follow a callable value backed by a function, receiver or external model.
/// A union records a dynamic dispatch boundary without choosing a target.
pub(super) fn follow_callable_value(
    walk: &mut CompositionWalk<'_>,
    importer: &ModuleFile,
    edge: &CallEdge,
    value: &SemanticValue,
) -> bool {
    if matches!(value.kind, SemanticValueKind::Union(_)) {
        record_unresolved_call(walk.registry, importer, edge, walk.out);
        push_composed_boundary(
            walk.out,
            BoundaryOccurrence {
                class: effinterp_proto::BoundaryClass::Unresolved,
                reason: BoundaryReason::DYNAMIC_DISPATCH,
                detail: format!("callable {} has multiple possible values", edge.callee),
                source_file: None,
                callee: None,
                domains: all_domains(),
                affected_resource: None,
                limit: None,
                path: walk.path.to_vec(),
                via_dispatch: walk.out.walk_via_dispatch.clone(),
            },
        );
        return true;
    }
    let method = match &value.kind {
        SemanticValueKind::Property { base, name } => Some((base.as_ref(), name.as_str())),
        SemanticValueKind::Callable(CallableValue::BoundMethod { receiver, method }) => {
            Some((receiver.as_ref(), method.as_str()))
        }
        _ => None,
    };
    if let Some((receiver, method)) = method {
        let mut method_edge = edge.clone();
        method_edge.callee = format!("_.{method}");
        method_edge.effects_propagated = false;
        method_edge
            .arguments
            .retain(|argument| argument.name.as_deref() != Some("$callee"));
        return follow_receiver_dispatch(walk, importer, &method_edge, receiver, false);
    }
    match bound_callable(walk.registry, importer, value) {
        Some(BoundCallable::Function { file, function }) => {
            if let Some(target) = walk.registry.files.get(&file) {
                enter_function(
                    walk,
                    importer,
                    target,
                    &function,
                    edge,
                    ReceiverContext::default(),
                    false,
                );
                record_resolved_call(walk.registry, importer, edge, walk.out);
            }
            true
        }
        Some(BoundCallable::External { module, member }) => {
            if compose_external_call(walk, importer, edge, &module, &member) {
                record_resolved_call(walk.registry, importer, edge, walk.out);
            } else {
                record_unresolved_call(walk.registry, importer, edge, walk.out);
            }
            true
        }
        Some(BoundCallable::Class(instance)) => {
            let receiver = resolved_object_value(&instance);
            follow_receiver_dispatch(walk, importer, edge, &receiver, false);
            true
        }
        None => false,
    }
}
