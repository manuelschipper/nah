use super::super::call_edge::edge_has_constructor_fact;
use super::super::instance::{
    instance_attrs, instance_values, resolve_instance, resolve_obj_args, resolve_runtime_value,
    returned_contract_instance, returned_instance,
};
use super::super::lifecycle::{module_binding_origin, rebase_lifecycle_origin};
use super::super::{CompositionWalk, InstanceEnv};
use crate::module::ModuleFile;
use effinterp_engine::{
    CallEdge, FunctionEntry, SemanticValue, SemanticValueKind, ValueArgument,
    scope_rust_branch_groups, substitute_value,
};
use std::collections::HashMap;

/// Bind function results after the body walk. Returned objects retain
/// lifecycle facts but take the caller's result origin for each invocation.
#[allow(clippy::too_many_arguments)]
pub(super) fn bind_function_results(
    walk: &mut CompositionWalk<'_>,
    caller: &ModuleFile,
    target: &ModuleFile,
    func: &FunctionEntry,
    edge: &CallEdge,
    child_env: &InstanceEnv,
    bindings: &HashMap<String, SemanticValue>,
    completed_bindings: &HashMap<String, SemanticValue>,
) {
    if let Some(returned) = &func.summary.returns {
        let returned = edge
            .results
            .iter()
            .find_map(|result| match &result.value.kind {
                SemanticValueKind::Symbol(symbol)
                    if symbol.starts_with("__effinterp_rust_call:") =>
                {
                    Some(scope_rust_branch_groups(returned, symbol))
                }
                _ => None,
            })
            .unwrap_or_else(|| returned.clone());
        let returned = walk.registry.linker(target.lang).declared_result_value(
            substitute_value(&returned, completed_bindings, walk.registry.value_limits()),
            walk.registry.value_limits(),
        );
        for (_, binding) in edge.result_bindings() {
            walk.env
                .values
                .insert(binding.to_string(), returned.clone());
        }
    }

    // A returned local keeps the lifecycle facts collected for it inside the
    // callee, but uses this call's result Site so separate factory calls remain
    // distinct dispatchers.
    for (i, var) in edge.result_bindings() {
        if let Some(Some(binding)) = func.return_bindings.get(i)
            && let Some(mut value) = child_env.vars.get(binding).cloned()
            && let (Some(old), Some(new)) = (
                value.origin.clone(),
                module_binding_origin(caller, edge, i).or_else(|| edge.origin_for_result(i)),
            )
        {
            if value.values.is_empty() && !value.class_name.is_empty() {
                let class_name = &value.class_name;
                let constructors: Vec<_> = func
                    .calls
                    .iter()
                    .filter(|call| {
                        call.callee.rsplit('.').next() == Some(class_name.as_str())
                            && call.result_bindings().any(|(_, name)| name == binding)
                    })
                    .collect();
                if let [constructor] = constructors.as_slice() {
                    let arguments: Vec<_> = constructor
                        .arguments
                        .iter()
                        .map(|argument| ValueArgument {
                            name: argument.name.clone(),
                            index: argument.index,
                            value: substitute_value(
                                &argument.value,
                                bindings,
                                walk.registry.value_limits(),
                            ),
                        })
                        .collect();
                    let resolved =
                        resolve_obj_args(walk.registry, target, child_env, &arguments, 0);
                    value.attrs = instance_attrs(walk.registry, &value, &resolved);
                    value.values = instance_values(walk.registry, &value, &arguments, 0);
                }
            }
            rebase_lifecycle_origin(&mut walk.out.lifecycle, &old, &new);
            if let Some(Some(ty)) = func.return_types.get(i)
                && let Some(declared) = returned_contract_instance(walk.registry, ty)
            {
                value = declared;
            } else if value.class_name.is_empty()
                && let Some(Some(cls)) = func.returns_instances.get(i)
                && let Some(typed) = returned_instance(
                    walk.registry,
                    target,
                    cls,
                    func.return_types.get(i).and_then(Option::as_ref),
                )
            {
                value = typed;
            }
            value.origin = Some(new);
            if let Some(origin) = &value.origin {
                walk.out
                    .lifecycle
                    .objects
                    .insert(origin.clone(), value.clone());
            }
            walk.env.vars.insert(var.to_string(), value);
            continue;
        }

        // Directly constructed returns have no local binding to carry. Their
        // class still types the caller result at its frontend-assigned Site.
        if let Some(Some(cls)) = func.returns_instances.get(i)
            && let Some(mut v) = returned_instance(
                walk.registry,
                target,
                cls,
                func.return_types.get(i).and_then(Option::as_ref),
            )
        {
            let constructors: Vec<_> = func
                .calls
                .iter()
                .filter(|call| {
                    edge_has_constructor_fact(call)
                        && call.callee.rsplit('.').next() == Some(cls.as_str())
                })
                .collect();
            if let [constructor] = constructors.as_slice() {
                let arguments: Vec<_> = constructor
                    .arguments
                    .iter()
                    .map(|argument| ValueArgument {
                        name: argument.name.clone(),
                        index: argument.index,
                        value: substitute_value(
                            &argument.value,
                            bindings,
                            walk.registry.value_limits(),
                        ),
                    })
                    .collect();
                let resolved = resolve_obj_args(walk.registry, target, child_env, &arguments, 0);
                v.attrs = instance_attrs(walk.registry, &v, &resolved);
                v.values = instance_values(walk.registry, &v, &arguments, 0);
            }
            v.origin = edge.origin_for_result(i);
            if let Some(origin) = &v.origin {
                walk.out.lifecycle.objects.insert(origin.clone(), v.clone());
            }
            walk.env.vars.insert(var.to_string(), v);
        }
    }
    if walk
        .registry
        .linker(target.lang)
        .resolve_returned_instance()
        && let Some(returned) = &func.summary.returns
    {
        let returned = substitute_value(returned, bindings, walk.registry.value_limits());
        let returned = resolve_runtime_value(walk.registry, target, child_env, &returned);
        for (index, name) in edge.result_bindings() {
            if index != 0 {
                continue;
            }
            let returned = returned.clone().with_origin(edge.origin_for_result(index));
            walk.env.values.insert(name.to_string(), returned.clone());
            if let Some(mut instance) =
                resolve_instance(walk.registry, target, child_env, &returned, 0)
            {
                instance.origin = edge.origin_for_result(index);
                if let Some(origin) = &instance.origin {
                    walk.out
                        .lifecycle
                        .objects
                        .insert(origin.clone(), instance.clone());
                }
                walk.env.vars.insert(name.to_string(), instance);
            }
        }
    }
}
