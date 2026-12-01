use super::accumulation::push_composed_boundary;
use super::budget::{all_domains, charge_compose_step, check_composition_depth};
use super::call_resolution_evidence::{
    push_linker_boundary, record_resolved_call, record_unresolved_call,
};
use super::callable_value::follow_callable_value;
use super::callback_arguments::enter_callback_arguments;
use super::external_call::compose_external_call;
use super::function::{enter_function, enter_function_with_assurance};
use super::instance::{
    bind_resolved_constructor, resolve_exact_class, resolve_runtime_value, resolved_object_value,
};
use super::lifecycle::apply_lifecycle;
use super::receiver_dispatch::follow_receiver_dispatch;
use super::{
    BoundCallable, BoundaryOccurrence, Callbacks, Composition, CompositionWalk, InstanceEnv,
    ReceiverContext,
};
use crate::linker::Resolution;
use crate::module::ModuleFile;
use effinterp_engine::{
    Assurance, CallEdge, ObjectIdentity, ResolvedObject, SemanticValue, SemanticValueKind,
    ValueArgument, ValueOrigin, contains_callable, substitute_value,
};
use effinterp_proto::BoundaryReason;
use std::collections::{BTreeMap, HashMap};

/// Follow a call edge with its instance-scoped condition and clear caller bindings it may write.
pub(super) fn follow_call_edge(
    walk: &mut CompositionWalk<'_>,
    importer: &ModuleFile,
    edge: &CallEdge,
    callbacks: &Callbacks,
) {
    if !charge_compose_step(walk.out, &walk.path) {
        return;
    }
    let edge = substitute_edge_values(edge, &walk.env.values, walk.registry.value_limits());
    let (prior_condition, prior_instance) = bind_call_condition(walk.out, importer, &edge);
    let prior_boundary_call = walk.out.boundary_call.replace((
        walk.path.clone(),
        format!("{}:{}", importer.path, edge.callee),
    ));
    resolve_call_edge(walk, importer, &edge, callbacks);
    walk.out.boundary_call = prior_boundary_call;
    walk.out.walk_condition = prior_condition;
    walk.out.walk_call_instance = prior_instance;
    // The callee may have written through an argument that handed it the
    // caller's own storage, so the caller's exact view of that binding — the
    // object a constructor bound, the value last assigned to it — does not
    // survive the call.
    for name in &edge.writes {
        walk.env.values.remove(name);
        walk.env.vars.remove(name);
        walk.env.params.remove(name);
    }
    bind_declared_result_values(
        walk.linker,
        &edge,
        &mut walk.env,
        walk.registry.value_limits(),
    );
}

fn substitute_edge_values(
    edge: &CallEdge,
    bindings: &HashMap<String, SemanticValue>,
    value_limits: effinterp_engine::ValueLimits,
) -> CallEdge {
    let mut edge = edge.clone();
    for argument in &mut edge.arguments {
        argument.value = substitute_value(&argument.value, bindings, value_limits);
    }
    for result in &mut edge.results {
        result.value = substitute_value(&result.value, bindings, value_limits);
    }
    edge
}

fn bind_declared_result_values(
    linker: &dyn crate::linker::Linker,
    edge: &CallEdge,
    env: &mut InstanceEnv,
    value_limits: effinterp_engine::ValueLimits,
) {
    for result in &edge.results {
        let Some(binding) = &result.binding else {
            continue;
        };
        if let SemanticValueKind::Symbol(symbol) = &result.value.kind {
            if let Some(value) = env.values.get(binding).cloned() {
                env.values.insert(symbol.clone(), value);
            }
            continue;
        }
        if !matches!(result.value.kind, SemanticValueKind::Unresolved { .. }) {
            env.values.insert(
                binding.clone(),
                linker.declared_result_value(result.value.clone(), value_limits),
            );
        }
    }
}

fn resolve_call_edge(
    walk: &mut CompositionWalk<'_>,
    importer: &ModuleFile,
    edge: &CallEdge,
    callbacks: &Callbacks,
) {
    let lifecycle_registers = apply_lifecycle(
        walk.registry,
        importer,
        edge,
        &walk.path,
        walk.out,
        &mut walk.env,
    );
    if lifecycle_registers && edge.lifecycle_registration {
        return;
    }
    if !charge_compose_step(walk.out, &walk.path) || !check_composition_depth(walk.out, &walk.path)
    {
        return;
    }
    let edge = CallEdge {
        condition: None,
        call_site: edge.call_site.clone(),
        callee: edge.callee.clone(),
        arguments: edge
            .arguments
            .iter()
            .map(|argument| ValueArgument {
                name: argument.name.clone(),
                index: argument.index,
                value: resolve_runtime_value(walk.registry, importer, &walk.env, &argument.value),
            })
            .collect(),
        receiver: edge
            .receiver
            .as_ref()
            .map(|receiver| resolve_runtime_value(walk.registry, importer, &walk.env, receiver)),
        results: edge.results.clone(),
        awaited: edge.awaited,
        effects_propagated: edge.effects_propagated,
        external_inert: edge.external_inert.clone(),
        lifecycle_registration: edge.lifecycle_registration,
        dynamic_target: edge.dynamic_target,
        callee_span: edge.callee_span,
        writes: edge.writes.clone(),
    };
    let edge = &edge;
    // A locally bound callee names no package symbol: only the value bound to
    // it may resolve the call.
    let constructor = (!edge.dynamic_target)
        .then(|| resolve_exact_class(walk.registry, importer, &edge.callee))
        .flatten();
    if walk.linker.is_constructor_fact(edge)
        || (walk.linker.constructor_result_is_instance(edge) && constructor.is_some())
    {
        if let Some(value) = constructor {
            bind_resolved_constructor(
                walk.registry,
                importer,
                value,
                edge,
                &mut walk.env,
                walk.out,
            );
            record_resolved_call(walk.registry, importer, edge, walk.out);
        } else {
            record_unresolved_call(walk.registry, importer, edge, walk.out);
        }
        return;
    }
    // A method call on a typed receiver: dispatch through the receiver's
    // class, declared bases included. An unresolvable receiver stays silent,
    // exactly like an untyped dynamic call.
    if let Some(receiver) = &edge.receiver {
        if let Some(ObjectIdentity::ModuleBinding { scope, name }) =
            receiver.as_object().map(|object| &object.identity)
            && receiver.evidence.ty.is_none()
            && resolve_exact_class(walk.registry, importer, name).is_none()
            && !walk
                .out
                .lifecycle
                .objects
                .contains_key(&ValueOrigin::Module {
                    scope: scope.clone(),
                    name: name.clone(),
                })
            && let Resolution::Targets(targets) =
                walk.linker
                    .resolve_callee(walk.registry, importer, &edge.callee)
        {
            if dispatch_is_exhaustive(&targets) {
                record_resolved_call(walk.registry, importer, edge, walk.out);
            } else {
                record_unresolved_call(walk.registry, importer, edge, walk.out);
            }
            let required = require_single_dispatch_target(walk.out, &targets);
            for (target, function, assurance) in targets {
                enter_function_with_assurance(
                    walk,
                    importer,
                    (target, &function),
                    edge,
                    ReceiverContext::default(),
                    assurance,
                    false,
                );
            }
            walk.out.required = required;
            return;
        }
        follow_receiver_dispatch(walk, importer, edge, receiver, lifecycle_registers);
        return;
    }
    // A bare name bound to a local function passed as an argument: follow that
    // function (its effects were not inlined — the caller invoked a parameter).
    if !edge.callee.contains('.')
        && let Some(callback) = callbacks.get(&edge.callee)
    {
        match callback {
            BoundCallable::Function { file, function } => {
                if let Some(target) = walk.registry.files.get(file)
                    && target.function(function).is_some()
                {
                    record_resolved_call(walk.registry, importer, edge, walk.out);
                    enter_function(
                        walk,
                        importer,
                        target,
                        function,
                        edge,
                        ReceiverContext::default(),
                        false,
                    );
                }
            }
            BoundCallable::Class(instance) => {
                let receiver = resolved_object_value(instance);
                follow_receiver_dispatch(walk, importer, edge, &receiver, lifecycle_registers);
                for (index, name) in edge.result_bindings() {
                    let mut value = instance.clone();
                    value.origin = edge.origin_for_result(index);
                    if let Some(origin) = &value.origin {
                        walk.out
                            .lifecycle
                            .objects
                            .insert(origin.clone(), value.clone());
                    }
                    walk.env.vars.insert(name.to_string(), value);
                }
            }
            BoundCallable::External { module, member } => {
                if compose_external_call(walk, importer, edge, module, member) {
                    record_resolved_call(walk.registry, importer, edge, walk.out);
                } else {
                    record_unresolved_call(walk.registry, importer, edge, walk.out);
                }
            }
        }
        return;
    }
    if !edge.callee.contains('.')
        && let Some(value) = edge
            .arguments
            .iter()
            .find(|argument| argument.name.as_deref() == Some("$callee"))
            .map(|argument| &argument.value)
        && follow_callable_value(walk, importer, edge, value)
    {
        return;
    }
    if !edge.callee.contains('.')
        && let Some(value) = walk.env.values.get(&edge.callee).cloned().or_else(|| {
            (!edge.dynamic_target)
                .then(|| {
                    walk.linker
                        .package_value(walk.registry, importer, &edge.callee)
                })
                .flatten()
        })
        && follow_callable_value(walk, importer, edge, &value)
    {
        return;
    }
    // A statically named class method resolves through the selected linker.
    if let Some((head, member)) = edge.callee.split_once('.')
        && !member.contains('.')
    {
        let receiver = ResolvedObject {
            file: importer.path.clone(),
            class_name: head.to_string(),
            attrs: HashMap::new(),
            values: BTreeMap::new(),
            origin: None,
            ty: None,
        };
        match walk.linker.resolve_method(walk.registry, &receiver, member) {
            Resolution::Targets(targets) => {
                if dispatch_is_exhaustive(&targets) {
                    record_resolved_call(walk.registry, importer, edge, walk.out);
                } else {
                    record_unresolved_call(walk.registry, importer, edge, walk.out);
                }
                let required = require_single_dispatch_target(walk.out, &targets);
                for (target, function, assurance) in targets {
                    let inline_only = target.path == importer.path && edge.effects_propagated;
                    enter_function_with_assurance(
                        walk,
                        importer,
                        (target, &function),
                        edge,
                        ReceiverContext {
                            receiver: Some(receiver.clone()),
                            self_attrs: HashMap::new(),
                        },
                        assurance,
                        inline_only,
                    );
                }
                walk.out.required = required;
                return;
            }
            Resolution::Boundary { reason, detail } => {
                record_unresolved_call(walk.registry, importer, edge, walk.out);
                push_linker_boundary(walk.out, &walk.path, reason, detail);
                return;
            }
            Resolution::External { module, member } => {
                compose_external_call(walk, importer, edge, &module, &member);
                record_resolved_call(walk.registry, importer, edge, walk.out);
                return;
            }
            Resolution::Local | Resolution::Unknown => {}
        }
    }
    // A locally bound callee that no bound value resolved is a call through a
    // value this analysis cannot name — never the package symbol it shadows.
    let resolution = if edge.dynamic_target {
        Resolution::Unknown
    } else {
        walk.linker
            .resolve_callee(walk.registry, importer, &edge.callee)
    };
    match resolution {
        Resolution::Targets(targets) => {
            if dispatch_is_exhaustive(&targets) {
                record_resolved_call(walk.registry, importer, edge, walk.out);
            } else {
                record_unresolved_call(walk.registry, importer, edge, walk.out);
            }
            let required = require_single_dispatch_target(walk.out, &targets);
            for (target, function, assurance) in targets {
                enter_function_with_assurance(
                    walk,
                    importer,
                    (target, &function),
                    edge,
                    ReceiverContext::default(),
                    assurance,
                    false,
                );
            }
            walk.out.required = required;
            if let Some(value) = resolve_exact_class(walk.registry, importer, &edge.callee) {
                bind_resolved_constructor(
                    walk.registry,
                    importer,
                    value,
                    edge,
                    &mut walk.env,
                    walk.out,
                );
            }
        }
        Resolution::External { module, member } => {
            if !lifecycle_registers {
                if compose_external_call(walk, importer, edge, &module, &member) {
                    record_resolved_call(walk.registry, importer, edge, walk.out);
                } else {
                    record_unresolved_call(walk.registry, importer, edge, walk.out);
                }
            }
            if !lifecycle_registers && !edge_has_constructor_fact(edge) {
                enter_callback_arguments(walk, importer, edge);
            }
        }
        Resolution::Local => {
            // Same-file callee: a function entered cross-file that calls a
            // same-file sibling still needs that sibling's cross-file calls
            // followed (tox: __main__.py -> run.py:run -> local main ->
            // get_options in another file). Frontends that inline local calls
            // into summaries (Python/Go/Rust) already carry the sibling's
            // effects in the caller's summary, so only the edges are walked;
            // the JS summarizer records call edges without inlining, so a JS
            // sibling's effects are collected here.
            let inline_only = edge.effects_propagated;
            enter_function(
                walk,
                importer,
                importer,
                &edge.callee,
                edge,
                ReceiverContext::default(),
                inline_only,
            );
            if let Some(value) = resolve_exact_class(walk.registry, importer, &edge.callee) {
                bind_resolved_constructor(
                    walk.registry,
                    importer,
                    value,
                    edge,
                    &mut walk.env,
                    walk.out,
                );
            }
        }
        Resolution::Boundary { reason, detail } => {
            record_unresolved_call(walk.registry, importer, edge, walk.out);
            push_linker_boundary(walk.out, &walk.path, reason, detail);
        }
        Resolution::Unknown => {
            record_unresolved_call(walk.registry, importer, edge, walk.out);
            // Unknown calls can invoke callable arguments, and summaries do
            // not necessarily carry the execution plan's unresolved boundary.
            if !lifecycle_registers && !edge_has_constructor_fact(edge) {
                enter_callback_arguments(walk, importer, edge);
            }
            // The Go frontend records no unresolved_call boundary of its own,
            // so a callable handed to a name no package file declares would
            // otherwise escape silently: the target runs it, and its effects
            // belong to nobody.
            if (edge.dynamic_target
                || walk
                    .linker
                    .callee_is_rebound(walk.registry, importer, &edge.callee))
                && !lifecycle_registers
            {
                push_composed_boundary(
                    walk.out,
                    BoundaryOccurrence {
                        class: effinterp_proto::BoundaryClass::Unresolved,
                        reason: BoundaryReason::DYNAMIC_DISPATCH,
                        detail: format!(
                            "call through binding {:?} whose target is unknown",
                            edge.callee
                        ),
                        source_file: None,
                        callee: None,
                        domains: all_domains(),
                        affected_resource: None,
                        limit: None,
                        path: walk.path.to_vec(),
                        via_dispatch: walk.out.walk_via_dispatch.clone(),
                    },
                );
            } else if walk.linker.callbacks_escape()
                && !lifecycle_registers
                && edge
                    .arguments
                    .iter()
                    .any(|argument| contains_callable(&argument.value))
            {
                push_composed_boundary(
                    walk.out,
                    BoundaryOccurrence {
                        class: effinterp_proto::BoundaryClass::Unresolved,
                        reason: BoundaryReason::new("escaped_callable"),
                        detail: format!(
                            "callable passed to unresolved call target {:?}",
                            edge.callee
                        ),
                        source_file: None,
                        callee: None,
                        domains: all_domains(),
                        affected_resource: None,
                        limit: None,
                        path: walk.path.to_vec(),
                        via_dispatch: walk.out.walk_via_dispatch.clone(),
                    },
                );
            } else if walk.linker.unresolved_call_is_boundary()
                && !lifecycle_registers
                && !edge_has_constructor_fact(edge)
            {
                push_linker_boundary(
                    walk.out,
                    &walk.path,
                    BoundaryReason::UNRESOLVED_CALL,
                    format!("call target {:?} is unresolved", edge.callee),
                );
            }
        }
    }
}

/// Result type evidence can mark a constructor fact before its class resolves.
pub(super) fn edge_has_constructor_fact(edge: &CallEdge) -> bool {
    if edge.result_bindings().next().is_some() {
        return edge.result_type().is_some();
    }
    match edge.result_type() {
        Some(effinterp_engine::TypeRef::Repo { name, .. }) => {
            edge.callee.rsplit('.').next() == Some(name.as_str())
        }
        Some(effinterp_engine::TypeRef::External { path }) => path.ends_with(&edge.callee),
        None => false,
    }
}

/// Scope the call condition to this call instance and return the context to restore afterward.
pub(super) fn bind_call_condition(
    out: &mut Composition,
    importer: &ModuleFile,
    edge: &CallEdge,
) -> (Option<effinterp_proto::Condition>, Option<String>) {
    let prior_condition = out.walk_condition.clone();
    let prior_instance = out.walk_call_instance.clone();
    out.walk_call_instance = Some(effinterp_proto::stable_hash(
        effinterp_proto::CONDITION_CALL_HASH_DOMAIN,
        &(
            &prior_instance,
            &importer.path,
            &edge.call_site,
            &edge.callee,
        ),
    ));
    let mut guard = edge.condition.clone();
    if let (Some(guard), Some(instance)) = (&mut guard, &prior_instance) {
        guard.rebind(instance);
    }
    out.walk_condition =
        effinterp_proto::Condition::compose(prior_condition.iter().chain(guard.iter()));
    (prior_condition, prior_instance)
}

/// The first result is the frontend evidence for the function containing the call edge.
pub(super) fn edge_origin_function(edge: &CallEdge) -> Option<&str> {
    match edge
        .results
        .first()
        .and_then(|result| result.value.evidence.origin.as_ref())
    {
        Some(effinterp_engine::ValueOrigin::Site { function, .. }) => Some(function),
        _ => None,
    }
}

/// Resolved alternatives: none of several targets is proven to run. Returns
/// the flag to restore after entering them.
pub(super) fn require_single_dispatch_target<T>(out: &mut Composition, targets: &[T]) -> bool {
    let required = out.required;
    out.required &= targets.len() == 1;
    required
}

/// Only nonempty dispatch sets without heuristic targets can supersede unresolved-call evidence.
pub(super) fn dispatch_is_exhaustive(targets: &[(&ModuleFile, String, Assurance)]) -> bool {
    !targets.is_empty()
        && targets
            .iter()
            .all(|(_, _, assurance)| *assurance != Assurance::Heuristic)
}
