use super::super::accumulation::push_composed_boundary;
use super::super::budget::all_domains;
use super::super::instance::{
    function_parameter, parameter_allows_instance, resolve_obj_args, resolved_object_value,
};
use super::super::{BoundaryOccurrence, CompositionWalk, InstanceEnv, ReceiverContext};
use crate::module::ModuleFile;
use effinterp_engine::{
    CallEdge, FunctionEntry, SemanticValue, SemanticValueKind, ValueArgument, ValueLimits,
    substitute_value,
};
use effinterp_proto::BoundaryReason;
use std::collections::HashMap;

/// Bind function instance arguments through the same parameter mapping as
/// ordinary values, omitting receivers proven outside the finite type set.
#[allow(clippy::too_many_arguments)]
pub(super) fn bind_function_instance_arguments(
    walk: &mut CompositionWalk<'_>,
    caller: &ModuleFile,
    target: &ModuleFile,
    func: &FunctionEntry,
    edge: &CallEdge,
    dispatch: ReceiverContext,
    bindings: &HashMap<String, SemanticValue>,
    next_path: &[String],
) -> InstanceEnv {
    let mut child_env = InstanceEnv {
        receiver: dispatch.receiver,
        self_attrs: dispatch.self_attrs,
        params: HashMap::new(),
        vars: HashMap::new(),
        values: bindings.clone(),
    };
    for (name, index, val) in resolve_obj_args(walk.registry, caller, &walk.env, &edge.arguments, 0)
    {
        let param = function_parameter(func, name.as_deref(), index).map(str::to_string);
        let param_index = param.as_ref().and_then(|param| {
            func.summary
                .params
                .iter()
                .position(|candidate| candidate == param)
        });
        if let Some(p) = param
            && func.summary.params.contains(&p)
        {
            let allowed = param_index
                .and_then(|index| func.parameter_type_narrowing.get(index))
                .map(Vec::as_slice)
                .unwrap_or_default();
            if !allowed.is_empty()
                && parameter_allows_instance(walk.registry, target, allowed, &val) == Some(false)
            {
                push_composed_boundary(
                    walk.out,
                    BoundaryOccurrence {
                        class: effinterp_proto::BoundaryClass::Unmodeled,
                        reason: BoundaryReason::TYPE_NARROWING,
                        detail: format!(
                            "runtime receiver {} is outside {}'s finite type set {}",
                            val.class_name,
                            p,
                            allowed.join(" | ")
                        ),
                        source_file: None,
                        callee: None,
                        domains: all_domains(),
                        affected_resource: None,
                        limit: None,
                        path: next_path.to_vec(),
                        via_dispatch: walk.out.walk_via_dispatch.clone(),
                    },
                );
                continue;
            }
            child_env.params.insert(p, val);
        }
    }
    child_env
}

/// Specialize a function body call with the bindings at that call site.
/// For named operands, known instance identities take precedence over values.
pub(super) fn specialize_function_body_call(
    inner: &CallEdge,
    child_env: &InstanceEnv,
    bindings: &HashMap<String, SemanticValue>,
    value_limits: ValueLimits,
) -> CallEdge {
    let mut inner_bindings = bindings.clone();
    inner_bindings.extend(child_env.values.clone());
    CallEdge {
        condition: inner.condition.clone(),
        call_site: inner.call_site.clone(),
        callee: inner.callee.clone(),
        arguments: inner
            .arguments
            .iter()
            .map(|argument| ValueArgument {
                name: argument.name.clone(),
                index: argument.index,
                value: match &argument.value.kind {
                    SemanticValueKind::Parameter(name) | SemanticValueKind::Symbol(name) => {
                        child_env
                            .params
                            .get(name)
                            .or_else(|| child_env.vars.get(name))
                            .map(resolved_object_value)
                            .unwrap_or_else(|| {
                                substitute_value(&argument.value, &inner_bindings, value_limits)
                            })
                    }
                    _ => substitute_value(&argument.value, &inner_bindings, value_limits),
                },
            })
            .collect(),
        effects_propagated: inner.effects_propagated,
        external_inert: inner.external_inert.clone(),
        lifecycle_registration: inner.lifecycle_registration,
        dynamic_target: inner.dynamic_target,
        callee_span: inner.callee_span,
        awaited: inner.awaited,
        receiver: inner.receiver.clone(),
        results: inner
            .results
            .iter()
            .cloned()
            .map(|mut result| {
                result.value = substitute_value(&result.value, &inner_bindings, value_limits);
                result
            })
            .collect(),
        writes: inner.writes.clone(),
    }
}
