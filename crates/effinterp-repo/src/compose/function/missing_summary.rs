use super::super::accumulation::push_composed_boundary;
use super::super::budget::all_domains;
use super::super::call_edge::{dispatch_is_exhaustive, require_single_dispatch_target};
use super::super::call_resolution_evidence::{
    frontend_call_reference, push_linker_boundary, record_resolved_call, record_unresolved_call,
};
use super::super::callable_value::follow_callable_value;
use super::super::external_call::compose_external_call;
use super::super::instance::{
    bind_constructor_results, bound_callable, class_entry, instance_attrs, resolve_obj_args,
};
use super::super::{BoundCallable, BoundaryOccurrence, CompositionWalk, ReceiverContext};
use super::enter_function_with_assurance;
use crate::linker::Resolution;
use crate::module::ModuleFile;
use effinterp_engine::{CallEdge, ExternalCall, ResolvedObject, SemanticValueKind};
use effinterp_proto::BoundaryReason;
use std::collections::{BTreeMap, HashMap};

/// Follow a call with a missing function summary through inheritance, the
/// linker, or a package callable. A linker boundary ends the search.
/// Emit the generic `UNRESOLVED_CALL` boundary only if the search reaches the end.
pub(super) fn follow_function_without_summary(
    walk: &mut CompositionWalk<'_>,
    caller: &ModuleFile,
    target: &ModuleFile,
    fn_name: &str,
    edge: &CallEdge,
    dispatch: ReceiverContext,
) {
    // A constructor of a class whose `__init__` is inherited: resolve it
    // through the class's declared bases.
    if let Some(class) = class_entry(target, fn_name) {
        let has_implicit_init = class.bases.is_empty();
        let inst = ResolvedObject {
            file: target.path.clone(),
            class_name: fn_name.to_string(),
            attrs: HashMap::new(),
            values: BTreeMap::new(),
            origin: None,
            ty: None,
        };
        match walk
            .registry
            .linker(target.lang)
            .resolve_method(walk.registry, &inst, "__init__")
        {
            Resolution::Targets(targets) => {
                if dispatch_is_exhaustive(&targets) {
                    record_resolved_call(walk.registry, caller, edge, walk.out);
                } else {
                    record_unresolved_call(walk.registry, caller, edge, walk.out);
                }
                let resolved =
                    resolve_obj_args(walk.registry, caller, &walk.env, &edge.arguments, 0);
                let self_attrs = instance_attrs(walk.registry, &inst, &resolved);
                let required = require_single_dispatch_target(walk.out, &targets);
                for (init_file, init_name, assurance) in targets {
                    enter_function_with_assurance(
                        walk,
                        caller,
                        (init_file, &init_name),
                        edge,
                        ReceiverContext {
                            receiver: Some(inst.clone()),
                            self_attrs: self_attrs.clone(),
                        },
                        assurance,
                        false,
                    );
                }
                walk.out.required = required;
                bind_constructor_results(
                    walk.registry,
                    target,
                    fn_name,
                    edge,
                    &mut walk.env,
                    walk.out,
                );
                return;
            }
            Resolution::Boundary { reason, detail } => {
                record_unresolved_call(walk.registry, caller, edge, walk.out);
                push_linker_boundary(walk.out, &walk.path, reason, detail);
                return;
            }
            Resolution::External { module, member } => {
                compose_external_call(walk, caller, edge, &module, &member);
                record_resolved_call(walk.registry, caller, edge, walk.out);
                bind_constructor_results(
                    walk.registry,
                    target,
                    fn_name,
                    edge,
                    &mut walk.env,
                    walk.out,
                );
                return;
            }
            Resolution::Local | Resolution::Unknown => {}
        }
        if has_implicit_init {
            bind_constructor_results(
                walk.registry,
                target,
                fn_name,
                edge,
                &mut walk.env,
                walk.out,
            );
            return;
        }
    }
    match walk
        .registry
        .linker(target.lang)
        .resolve_callee(walk.registry, target, fn_name)
    {
        Resolution::Targets(targets) => {
            if dispatch_is_exhaustive(&targets) {
                record_resolved_call(walk.registry, caller, edge, walk.out);
            } else {
                record_unresolved_call(walk.registry, caller, edge, walk.out);
            }
            let required = require_single_dispatch_target(walk.out, &targets);
            for (definition, function, assurance) in targets {
                if definition.path == target.path && function == fn_name {
                    continue;
                }
                enter_function_with_assurance(
                    walk,
                    caller,
                    (definition, &function),
                    edge,
                    dispatch.clone(),
                    assurance,
                    false,
                );
            }
            walk.out.required = required;
            return;
        }
        Resolution::External { module, member } => {
            if compose_external_call(walk, caller, edge, &module, &member) {
                record_resolved_call(walk.registry, caller, edge, walk.out);
            } else {
                record_unresolved_call(walk.registry, caller, edge, walk.out);
            }
            return;
        }
        Resolution::Boundary { reason, detail } => {
            record_unresolved_call(walk.registry, caller, edge, walk.out);
            push_linker_boundary(walk.out, &walk.path, reason, detail);
            return;
        }
        Resolution::Local | Resolution::Unknown => {}
    }
    // Anonymous callable names are file-local: follow the initializer
    // from its declaration, not the package's import target file.
    if let Some(value) =
        walk.registry
            .linker(target.lang)
            .package_value(walk.registry, target, fn_name)
        && let Some((declaration, _)) =
            walk.registry
                .linker(target.lang)
                .rebound_callee(walk.registry, target, fn_name)
    {
        // A frontend-only model cannot account for an indirect external call.
        let frontend_only = match bound_callable(walk.registry, declaration, &value) {
            Some(BoundCallable::External { module, member }) => {
                matches!(
                    walk.registry.linker(target.lang).classify_external(
                        walk.registry,
                        &module,
                        &member,
                        Some(edge.positional_values().len())
                    ),
                    Some(ExternalCall::Modeled)
                ) && walk
                    .registry
                    .linker(target.lang)
                    .semantic_external_effects(&module, &member, &edge.positional_values())
                    .is_none()
                    && walk
                        .registry
                        .linker(target.lang)
                        .external_effects(&module, &member, &edge.resource_arguments())
                        .is_none()
            }
            _ => false,
        };
        if !frontend_only && follow_callable_value(walk, declaration, edge, &value) {
            if !matches!(value.kind, SemanticValueKind::Union(_)) {
                record_resolved_call(walk.registry, caller, edge, walk.out);
            }
            return;
        }
    }
    push_composed_boundary(
        walk.out,
        BoundaryOccurrence {
            class: effinterp_proto::BoundaryClass::Unresolved,
            reason: BoundaryReason::UNRESOLVED_CALL,
            detail: format!("{fn_name} not found in {}", target.path),
            source_file: Some(caller.path.clone()),
            callee: frontend_call_reference(walk.registry, caller, edge).map(|call| call.callee),
            domains: all_domains(),
            affected_resource: None,
            limit: None,
            path: walk.path.to_vec(),
            via_dispatch: walk.out.walk_via_dispatch.clone(),
        },
    );
    record_unresolved_call(walk.registry, caller, edge, walk.out);
}
