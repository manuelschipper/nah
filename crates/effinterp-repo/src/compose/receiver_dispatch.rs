use super::accumulation::{push_composed_boundary, push_composed_effect};
use super::budget::{all_domains, cap_depth};
use super::call_edge::dispatch_is_exhaustive;
use super::call_resolution_evidence::{
    push_linker_boundary, record_resolved_call, record_resolved_dispatch_call,
    record_unresolved_call,
};
use super::callable_value::follow_callable_value;
use super::callback_arguments::enter_callback_arguments;
use super::external_call::compose_external_call;
use super::function::enter_function_with_assurance;
use super::instance::{class_entry, instance_attrs, resolve_instance, resolve_obj_args};
use super::lifecycle::lifecycle_match;
use super::{BoundaryOccurrence, CompositionWalk, EffectOccurrence, ReceiverContext};
use crate::dispatch::DispatchVia;
use crate::linker::Resolution;
use crate::module::{ModuleFile, ModuleRegistry};
use effinterp_engine::{
    Assurance, CallEdge, ObjectIdentity, ResolvedObject, SemanticValue, SigRole, TypeRef,
    canonical_rust_std_type, python_external_method_effects,
};
use effinterp_proto::{BoundaryReason, PathPlatform, normalize_resource};
use std::collections::{BTreeMap, HashMap};

/// Receiver dispatch looks up a typed receiver's method through inheritance
/// and enters it with the instance context. A same-file method call is entered
/// edges-only when the frontend has already inlined its effects into the caller's
/// summary and the call shape permits reusing them.
/// Only the exact method proven from a module binding preserves the caller's
/// necessity. Runtime-selected receivers remain optional.
pub(super) fn follow_receiver_dispatch(
    walk: &mut CompositionWalk<'_>,
    importer: &ModuleFile,
    edge: &CallEdge,
    receiver: &SemanticValue,
    lifecycle_registers: bool,
) -> bool {
    let proven = module_receiver_targets(walk.registry, importer, edge);
    let required = walk.out.required;
    let target = proven.as_deref().and_then(|targets| match targets {
        [(file, name, Assurance::Exact)] if required => Some((file.path.as_str(), name.as_str())),
        _ => None,
    });
    walk.out.required = false;
    let handled =
        resolve_receiver_dispatch(walk, importer, edge, receiver, lifecycle_registers, target);
    walk.out.required = required;
    handled
}

/// The control-flow proof accepts only an exact module binding and exact method targets.
pub(super) fn module_receiver_targets<'a>(
    registry: &'a ModuleRegistry,
    file: &'a ModuleFile,
    edge: &CallEdge,
) -> Option<Vec<(&'a ModuleFile, String, Assurance)>> {
    if edge.dynamic_target
        || registry
            .linker(file.lang)
            .callee_is_rebound(registry, file, &edge.callee)
    {
        return None;
    }
    let ObjectIdentity::ModuleBinding { name, .. } = edge.receiver_identity()? else {
        return None;
    };
    let linker = registry.linker(file.lang);
    let candidates = linker.class_candidates(registry, file, name);
    let [(instance, Assurance::Exact)] = candidates.as_slice() else {
        return None;
    };
    let (_, method) = edge.callee.rsplit_once('.')?;
    match linker.resolve_method(registry, instance, method) {
        Resolution::Targets(targets)
            if !targets.is_empty()
                && targets
                    .iter()
                    .all(|(_, _, assurance)| *assurance == Assurance::Exact) =>
        {
            Some(targets)
        }
        _ => None,
    }
}

fn resolve_receiver_dispatch(
    walk: &mut CompositionWalk<'_>,
    importer: &ModuleFile,
    edge: &CallEdge,
    receiver: &SemanticValue,
    lifecycle_registers: bool,
    required_target: Option<(&str, &str)>,
) -> bool {
    if let Some(value) = edge
        .arguments
        .iter()
        .find(|argument| argument.name.as_deref() == Some("$callee"))
        .map(|argument| &argument.value)
        && follow_callable_value(walk, importer, edge, value)
    {
        return true;
    }
    let mut insts: Vec<ResolvedObject> = match receiver.as_object().map(|object| &object.identity) {
        Some(ObjectIdentity::Class { name, .. }) => {
            let mut candidates: Vec<ResolvedObject> =
                resolve_instance(walk.registry, importer, &walk.env, receiver, 0)
                    .into_iter()
                    .collect();
            if candidates.is_empty()
                && let Some(v) = edge
                    .callee
                    .split('.')
                    .next()
                    .and_then(|v| walk.env.vars.get(v).cloned())
            {
                candidates.push(v);
            }
            if candidates.is_empty() {
                candidates.push(ResolvedObject {
                    file: importer.path.clone(),
                    class_name: name.clone(),
                    attrs: HashMap::new(),
                    values: BTreeMap::new(),
                    origin: None,
                    ty: receiver.evidence.ty.clone(),
                });
            }
            candidates
        }
        _ => resolve_instance(walk.registry, importer, &walk.env, receiver, 0)
            .into_iter()
            .collect(),
    };
    for instance in &mut insts {
        if let Some(origin) = &instance.origin
            && let Some(carried) = walk.out.lifecycle.objects.get(origin)
        {
            *instance = carried.clone();
        }
    }
    if insts.is_empty() {
        let class_name = match &receiver.evidence.ty {
            Some(TypeRef::Repo { name, .. }) => name.clone(),
            Some(TypeRef::External { path }) => path.clone(),
            None => String::new(),
        };
        insts.push(ResolvedObject {
            file: importer.path.clone(),
            class_name,
            attrs: HashMap::new(),
            values: BTreeMap::new(),
            origin: None,
            ty: receiver.evidence.ty.clone(),
        });
    }
    let method = match edge.callee.rsplit_once('.') {
        Some((_, m)) => m.to_string(),
        None => "__init__".to_string(),
    };
    for inst in &insts {
        if let Some(value) = inst.values.get(&method)
            && follow_callable_value(walk, importer, edge, value)
        {
            return true;
        }
        if let Some(TypeRef::External {
            path: receiver_type,
        }) = &inst.ty
            && let Some(effects) = python_external_method_effects(
                receiver_type,
                &method,
                inst.values
                    .get("__resource__")
                    .map(SemanticValue::lower_resource),
                &edge.arguments,
            )
        {
            for mut effect in effects {
                effect.resource =
                    normalize_resource(cap_depth(effect.resource), PathPlatform::Posix);
                push_composed_effect(
                    walk.out,
                    EffectOccurrence {
                        effect,
                        source_file: importer.path.clone(),
                        path: walk.path.to_vec(),
                        assurance: walk.out.walk_assurance,
                        via_dispatch: walk.out.walk_via_dispatch.clone(),
                    },
                );
            }
            record_resolved_call(walk.registry, importer, edge, walk.out);
            return true;
        }
        let resolution =
            walk.registry
                .linker(importer.lang)
                .resolve_method(walk.registry, inst, &method);
        match resolution {
            Resolution::Targets(targets) => {
                // Necessity must refer to the target actually entered, not a
                // different resolution of the same receiver expression.
                walk.out.required = required_target.is_some_and(|(path, name)| {
                    matches!(targets.as_slice(), [(file, method, Assurance::Exact)] if file.path == path && method == name)
                });
                if dispatch_is_exhaustive(&targets) {
                    record_resolved_dispatch_call(
                        walk.registry,
                        importer,
                        edge,
                        inst,
                        &method,
                        walk.out,
                    );
                } else {
                    record_unresolved_call(walk.registry, importer, edge, walk.out);
                }
                enter_dispatch_targets(walk, importer, edge, receiver, inst, &method, targets);
                return true;
            }
            Resolution::Boundary { reason, detail } => {
                record_unresolved_call(walk.registry, importer, edge, walk.out);
                push_linker_boundary(walk.out, &walk.path, reason, detail);
                return true;
            }
            Resolution::External { module, member } => {
                if lifecycle_match(
                    walk.registry,
                    importer,
                    edge,
                    Some(inst),
                    &walk.out.lifecycle,
                )
                .is_none()
                {
                    compose_external_call(walk, importer, edge, &module, &member);
                    record_resolved_call(walk.registry, importer, edge, walk.out);
                    if !lifecycle_registers {
                        enter_callback_arguments(walk, importer, edge);
                    }
                    return true;
                }
            }
            Resolution::Local | Resolution::Unknown => {}
        }
        let Some(matched) = lifecycle_match(
            walk.registry,
            importer,
            edge,
            Some(inst),
            &walk.out.lifecycle,
        ) else {
            continue;
        };
        if matched.sig.role != SigRole::Dispatches || inst.origin.is_none() {
            continue;
        }
        for hook in matched.sig.hooks {
            match walk
                .registry
                .linker(importer.lang)
                .resolve_method(walk.registry, inst, hook)
            {
                Resolution::Targets(mut targets) => {
                    for target in &mut targets {
                        target.2 = target.2.max(matched.assurance);
                    }
                    if dispatch_is_exhaustive(&targets) {
                        record_resolved_dispatch_call(
                            walk.registry,
                            importer,
                            edge,
                            inst,
                            hook,
                            walk.out,
                        );
                    } else {
                        record_unresolved_call(walk.registry, importer, edge, walk.out);
                    }
                    let previous_via = walk.out.walk_via_dispatch.replace(DispatchVia {
                        model: matched.model.id.to_string(),
                        registration_path: walk.path.to_vec(),
                        dispatch_path: walk.path.to_vec(),
                    });
                    enter_dispatch_targets(walk, importer, edge, receiver, inst, hook, targets);
                    walk.out.walk_via_dispatch = previous_via;
                    return true;
                }
                Resolution::Boundary { reason, detail } => {
                    record_unresolved_call(walk.registry, importer, edge, walk.out);
                    push_linker_boundary(walk.out, &walk.path, reason, detail);
                    return true;
                }
                Resolution::Local | Resolution::External { .. } | Resolution::Unknown => {}
            }
        }
    }
    let mut handled = false;
    if method != "__init__" {
        record_unresolved_call(walk.registry, importer, edge, walk.out);
        let exact_repository_receivers = insts.iter().all(|inst| {
            let exact_class = walk
                .registry
                .files
                .get(&inst.file)
                .and_then(|file| class_entry(file, &inst.class_name))
                .is_some();
            exact_class
                && match &inst.ty {
                    Some(TypeRef::External { path }) => {
                        canonical_rust_std_type(path).is_none()
                            && path.rsplit("::").next() == Some(inst.class_name.as_str())
                    }
                    _ => true,
                }
        });
        let detail = walk
            .registry
            .linker(importer.lang)
            .unresolved_method_detail(&insts, &method, edge, exact_repository_receivers);
        if let Some(detail) = detail {
            handled = true;
            push_composed_boundary(
                walk.out,
                BoundaryOccurrence {
                    class: effinterp_proto::BoundaryClass::Unresolved,
                    reason: BoundaryReason::UNRESOLVED_CALL,
                    detail,
                    source_file: None,
                    callee: None,
                    domains: all_domains(),
                    affected_resource: None,
                    limit: None,
                    path: walk.path.to_vec(),
                    via_dispatch: walk.out.walk_via_dispatch.clone(),
                },
            );
        }
    }
    if !lifecycle_registers {
        enter_callback_arguments(walk, importer, edge);
    }
    handled
}

fn enter_dispatch_targets(
    walk: &mut CompositionWalk<'_>,
    importer: &ModuleFile,
    edge: &CallEdge,
    receiver_value: &SemanticValue,
    inst: &ResolvedObject,
    method: &str,
    targets: Vec<(&ModuleFile, String, Assurance)>,
) {
    let self_attrs = match receiver_value.as_object().map(|object| &object.identity) {
        // The same instance as the caller's receiver: its attrs carry over.
        Some(ObjectIdentity::Receiver) => walk.env.self_attrs.clone(),
        // A constructor-typed receiver: `resolve_instance` already typed its
        // attrs from the constructor's instance-typed arguments.
        Some(ObjectIdentity::Class { .. }) => inst.attrs.clone(),
        // Construction (`cls(...)`) or unknown provenance: only attributes
        // `__init__` constructs directly are known — plus, for a constructor,
        // the parameters this very call binds.
        _ if method == "__init__" => {
            let resolved = resolve_obj_args(walk.registry, importer, &walk.env, &edge.arguments, 0);
            instance_attrs(walk.registry, inst, &resolved)
        }
        // A parameter/variable/attribute-carried instance keeps the attrs its
        // construction established; fall back to the directly-constructed ones.
        _ if !inst.attrs.is_empty() => inst.attrs.clone(),
        _ => instance_attrs(walk.registry, inst, &[]),
    };
    // The frontend inlines a same-file method call into the caller's summary
    // only when it can name the callee statically (`self.m()`, `Cls.m()`).
    // A constructor-chained `Class().method()`, a `cls(...)` constructor, a
    // typed local (`x = Class(); x.m()`), and a deeper receiver chain
    // (`self.attr.m()`) are NOT inlined, so their effects must be collected
    // here even within one file. The Go and Rust frontends never resolve
    // method calls in-file, so their methods are always entered fully.
    let statically_inlined = match (edge.receiver_identity(), edge.callee.rsplit_once('.')) {
        (Some(ObjectIdentity::Class { .. }), _) => false,
        (_, Some((head, _))) => !head.contains('.'),
        _ => false,
    };
    let previous_exhaustive = walk.out.recursive_dispatch_exhaustive;
    walk.out.recursive_dispatch_exhaustive &= dispatch_is_exhaustive(&targets);
    for (target, function, assurance) in targets {
        let mut receiver = inst.clone();
        let qualified_identity = walk
            .registry
            .linker(target.lang)
            .qualified_class_dispatch(&inst.class_name);
        if !qualified_identity
            && walk
                .registry
                .files
                .get(&receiver.file)
                .and_then(|file| class_entry(file, &receiver.class_name))
                .is_none()
        {
            receiver.file = target.path.clone();
            receiver.class_name = function
                .split_once('.')
                .map(|(class, _)| class)
                .unwrap_or(&function)
                .to_string();
        }
        let inline_only =
            target.path == importer.path && edge.effects_propagated && statically_inlined;
        enter_function_with_assurance(
            walk,
            importer,
            (target, &function),
            edge,
            ReceiverContext {
                receiver: Some(receiver),
                self_attrs: self_attrs.clone(),
            },
            assurance,
            inline_only,
        );
    }
    walk.out.recursive_dispatch_exhaustive = previous_exhaustive;
}
