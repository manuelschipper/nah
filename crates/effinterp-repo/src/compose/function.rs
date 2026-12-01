use super::accumulation::push_dependency;
use super::budget::widen;
use super::call_edge::follow_call_edge;
use super::control_discharge::{ControlOwner, control_requirements};
use super::instance::{
    bind_constructor_results, bind_fn_args, bind_function_arguments, class_entry,
};
use super::module_execution::ensure_module_executed;
use super::recursion_fixpoint::compose_recursive_function;
use super::{CompositionWalk, ReceiverContext, ResolvedCall};
use crate::module::ModuleFile;
use effinterp_engine::{Assurance, CallEdge, ControlFact, Requirements, SemanticValue};
use effinterp_proto::{BoundaryReason, CalleeReference};
use std::collections::HashMap;

mod body_calls;
mod decorator_gate;
mod missing_summary;
mod results;
mod summary_effects;

use body_calls::{bind_function_instance_arguments, specialize_function_body_call};
use decorator_gate::apply_function_decorator_gate;
use missing_summary::follow_function_without_summary;
use results::bind_function_results;
use summary_effects::{
    compose_function_process_templates, compose_function_summary_effects, function_summary_effects,
    record_inline_effect_necessity,
};

/// Descend into a resolved function: collect its specialized effects and follow
/// its call edges, binding any local functions this call passed as arguments
/// and typing its parameters from the call's instance-typed arguments. With
/// `inline_only` (a same-file method entered via dispatch) the effects are
/// already inlined into the caller's summary, so only the call edges are
/// walked. After the walk, locals the caller binds from this call's result are
/// typed via the callee's returned instances.
pub(super) fn enter_function(
    walk: &mut CompositionWalk<'_>,
    caller: &ModuleFile,
    target: &ModuleFile,
    fn_name: &str,
    edge: &CallEdge,
    dispatch: ReceiverContext,
    inline_only: bool,
) {
    enter_function_with_assurance(
        walk,
        caller,
        (target, fn_name),
        edge,
        dispatch,
        Assurance::Exact,
        inline_only,
    );
}

/// A function entered with inexact assurance contributes no required effects.
pub(super) fn enter_function_with_assurance(
    walk: &mut CompositionWalk<'_>,
    caller: &ModuleFile,
    destination: (&ModuleFile, &str),
    edge: &CallEdge,
    dispatch: ReceiverContext,
    assurance: Assurance,
    inline_only: bool,
) {
    let (target, fn_name) = destination;
    let previous = walk.assurance;
    walk.assurance = previous.max(assurance);
    walk.out.walk_assurance = walk.assurance;
    let required = walk.out.required;
    walk.out.required &= walk.assurance == Assurance::Exact;
    enter_function_inner(walk, caller, target, fn_name, edge, dispatch, inline_only);
    walk.out.required = required;
    walk.assurance = previous;
    walk.out.walk_assurance = previous;
}

fn enter_function_inner(
    walk: &mut CompositionWalk<'_>,
    caller: &ModuleFile,
    target: &ModuleFile,
    fn_name: &str,
    edge: &CallEdge,
    dispatch: ReceiverContext,
    inline_only: bool,
) {
    if walk.out.budget.saturated.is_some() {
        return;
    }
    // Execute the imported module before the function memo checkpoint so its
    // one-time top-level effects are not replayed on later function calls.
    ensure_module_executed(walk.registry, target, &walk.path, &mut walk.stack, walk.out);
    // Scoped imports stay unresolved until a composed call executes their module.
    // Record each caller's binding even when another caller already ran the top level.
    for binding in caller
        .summary
        .imports
        .iter()
        .chain(&caller.summary.scoped_imports)
    {
        if walk
            .registry
            .resolve_import(caller, binding)
            .is_some_and(|module| module.path == target.path)
        {
            walk.out.resolved_calls.push(ResolvedCall {
                source_file: caller.path.clone(),
                callee: CalleeReference {
                    module: binding.module.clone(),
                    symbol: "__module_init__".to_string(),
                },
            });
        }
    }
    let Some(func) = target
        .function(fn_name)
        .or_else(|| target.function(&format!("{fn_name}.__init__")))
    else {
        enter_function_round(
            walk,
            caller,
            target,
            fn_name,
            edge,
            dispatch,
            inline_only,
            &HashMap::new(),
        );
        return;
    };
    walk.out
        .processed_functions
        .insert((target.path.clone(), fn_name.to_string()));
    if func.is_async && !edge.awaited {
        widen(
            walk.out,
            &walk.path,
            BoundaryReason::UNPOLLED_ASYNC,
            &format!("{fn_name} in {} is not known to be polled", target.path),
        );
        // Some runtimes start async calls eagerly. Retain their possible effects,
        // but only an awaited call can carry the callee's necessity proof.
        if !target.summary.linkage.eager_async_calls {
            return;
        }
        walk.out.required = false;
    }
    let mut bindings = bind_function_arguments(func, &edge.arguments);
    if let Some(receiver) = &dispatch.receiver {
        for (name, value) in receiver.values.clone() {
            if !func.summary.params.contains(&name) {
                bindings.insert(name, value);
            }
        }
    }
    for (name, value) in walk
        .registry
        .linker(target.lang)
        .package_bindings(walk.registry, target)
    {
        bindings.entry(name).or_insert(value);
    }

    compose_recursive_function(
        walk,
        (caller, edge),
        (target, fn_name),
        func,
        dispatch,
        inline_only,
        bindings,
    );
}

/// Compose one function round with the current joined bindings. Later rounds
/// use the recursive path and publish widened occurrences.
#[allow(clippy::too_many_arguments)]
pub(super) fn enter_function_round(
    walk: &mut CompositionWalk<'_>,
    caller: &ModuleFile,
    target: &ModuleFile,
    fn_name: &str,
    edge: &CallEdge,
    dispatch: ReceiverContext,
    inline_only: bool,
    recursive_bindings: &HashMap<String, SemanticValue>,
) {
    if walk.out.budget.saturated.is_some() {
        return;
    }
    let key = (target.path.clone(), fn_name.to_string());
    let Some(func) = target
        .function(fn_name)
        .or_else(|| target.function(&format!("{fn_name}.__init__")))
    else {
        follow_function_without_summary(walk, caller, target, fn_name, edge, dispatch);
        return;
    };
    push_dependency(walk.out, target.path.clone());
    let mut next_path = walk.path.to_vec();
    next_path.push(format!("{}:{fn_name}", target.path));

    if !apply_function_decorator_gate(walk, target, func, &next_path) {
        return;
    }
    let inline_only = inline_only && func.decorator_gate.is_empty();
    let required = walk.out.required;
    let accepts_throw = walk.out.accepts_throw;
    let requirements = if required {
        control_requirements(
            walk.registry,
            target,
            &ControlOwner::Function(func.name.clone()),
            walk.out,
            &next_path,
        )
    } else {
        Requirements::unknown()
    };

    let mut guarantees = requirements.on_success;
    if accepts_throw && requirements.throws {
        if !requirements.succeeds
            && !requirements.fails
            && !requirements.may_exit
            && !requirements.may_return
        {
            guarantees = requirements.on_throw;
        } else {
            guarantees.retain(|fact| requirements.on_throw.contains(fact));
        }
    }
    let bindings = recursive_bindings.clone();
    let summary_effects = function_summary_effects(func);
    if inline_only && walk.path.first() == Some(&target.path) && !walk.out.recursive_round {
        record_inline_effect_necessity(walk, &next_path, &bindings, &guarantees, &summary_effects);
    }
    if !inline_only {
        compose_function_summary_effects(
            walk,
            target,
            func,
            &next_path,
            &bindings,
            &guarantees,
            &summary_effects,
        );
    }

    let mut child_env = bind_function_instance_arguments(
        walk, caller, target, func, edge, dispatch, &bindings, &next_path,
    );
    let child = bind_fn_args(walk, caller, target, func, edge);
    walk.stack.push(key);
    for (index, inner) in func.calls.iter().enumerate() {
        walk.out.required = required && guarantees.contains(&ControlFact::Call(index as u32));
        walk.out.accepts_throw = !guarantees.contains(&ControlFact::CallSuccess(index as u32));
        let inner_edge = specialize_function_body_call(
            inner,
            &child_env,
            &bindings,
            walk.registry.value_limits(),
        );
        let previous_path = std::mem::replace(&mut walk.path, next_path.clone());
        std::mem::swap(&mut walk.env, &mut child_env);
        let previous_linker =
            std::mem::replace(&mut walk.linker, walk.registry.linker(target.lang));
        follow_call_edge(walk, target, &inner_edge, &child);
        walk.linker = previous_linker;
        std::mem::swap(&mut walk.env, &mut child_env);
        walk.path = previous_path;
    }
    walk.out.required = required;
    walk.stack.pop();
    walk.out.accepts_throw = accepts_throw;

    let mut completed_bindings = bindings.clone();
    completed_bindings.extend(child_env.values.clone());
    if !inline_only {
        compose_function_process_templates(
            walk,
            target,
            &next_path,
            &completed_bindings,
            &summary_effects,
        );
    }
    bind_function_results(
        walk,
        caller,
        target,
        func,
        edge,
        &child_env,
        &bindings,
        &completed_bindings,
    );
    if class_entry(target, fn_name).is_some() {
        bind_constructor_results(
            walk.registry,
            target,
            fn_name,
            edge,
            &mut walk.env,
            walk.out,
        );
    }
}
