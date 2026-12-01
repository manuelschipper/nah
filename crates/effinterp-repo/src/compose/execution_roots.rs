use super::accumulation::finalize;
use super::call_edge::{bind_call_condition, edge_origin_function, follow_call_edge};
use super::call_resolution_evidence::push_linker_boundary;
use super::control_discharge::{ControlOwner, control_requirements};
use super::function::enter_function;
use super::lifecycle::activate_lifecycle;
use super::module_execution::{
    execute_imports, execution_reachable, push_module_boundaries, push_module_effects,
    push_unseen_file,
};
use super::process_template_effects::push_process_template_effects;
use super::root_effects::push_root_function_effects;
use super::{Callbacks, Composition, CompositionWalk, InstanceEnv, ReceiverContext};
use crate::index::RepositoryLimits;
use crate::launch::is_process_template;
use crate::linker::{Resolution, find_import};
use crate::module::{ModuleFile, ModuleRegistry};
use effinterp_engine::{CallEdge, ControlFact};
use effinterp_proto::BoundaryReason;
use std::collections::HashMap;

/// Entry point execution roots run after imports. A registered handler replaces the main walk.
pub(super) fn compose_execution_roots(
    registry: &ModuleRegistry,
    entry: &ModuleFile,
    entry_function: Option<&str>,
    registration: Option<&effinterp_engine::Registration>,
    package_roots: bool,
    package_inits: &[&ModuleFile],
    limits: RepositoryLimits,
) -> Composition {
    let mut out = Composition::with_limits(limits);
    let mut stack: Vec<(String, String)> = Vec::new();
    // The module's own top-level execution is the entrypoint's real root — a
    // script that calls an imported function at module level is the common
    // case (and how an entrypoint reaches other files).
    let module_root = vec![entry.path.clone()];
    let no_callbacks = HashMap::new();
    // Importing a module executes its top level, and imports run before any of
    // the entrypoint's own code. `from ansible import constants` therefore runs
    // constants.py (and ansible/__init__.py) first — walking imports first also
    // keeps import-time effects ahead of the traversal budget.
    let entry_execution_roots = if package_roots {
        registry.linker(entry.lang).execution_roots(registry, entry)
    } else {
        Default::default()
    };
    let mut execution_roots: Vec<(&ModuleFile, Option<&str>)> = package_inits
        .iter()
        .map(|init| (*init, None))
        .collect::<Vec<_>>();
    execution_roots.extend(entry_execution_roots);
    if !package_inits.is_empty() {
        execution_roots.push((entry, None));
    }
    let mut root_files = Vec::new();
    for init in package_inits {
        push_unseen_file(&mut root_files, init);
    }
    push_unseen_file(&mut root_files, entry);
    for (file, _) in &execution_roots {
        push_unseen_file(&mut root_files, file);
    }
    for file in &root_files {
        out.executed.insert(file.path.clone());
        push_module_boundaries(file, &module_root, &mut out);
    }
    if package_roots {
        for file in &root_files {
            execute_imports(registry, file, &module_root, &mut stack, &mut out);
        }
    }
    // Main-guard calls run because this file IS the entrypoint; imported files'
    // main guards never run (execute_imports follows module_calls only).
    let mut module_env = InstanceEnv::default();
    // A top-level call is required when the module's successful completions
    // all reach it and the entrypoint-only statements can still succeed; a
    // main-guard call additionally needs the module to always reach its end.
    let entry_module = control_requirements(
        registry,
        entry,
        &ControlOwner::Module,
        &mut out,
        &module_root,
    );
    let entry_main =
        control_requirements(registry, entry, &ControlOwner::Main, &mut out, &module_root);
    let module_call_required = |file: &ModuleFile, index: usize| {
        file.path == entry.path
            && entry_module
                .on_success
                .contains(&ControlFact::Call(index as u32))
            && (entry_main.succeeds || entry_main.may_exit)
    };
    let main_call_required = |index: usize| {
        entry_module.succeeds
            && !entry_module.may_exit
            && entry_main
                .on_success
                .contains(&ControlFact::Call(index as u32))
    };
    if !execution_roots.is_empty() {
        for file in &root_files {
            if file.path != entry.path {
                push_module_effects(file, &module_root, &mut out);
            }
        }
        for (file, _) in execution_roots
            .iter()
            .filter(|(_, function)| function.is_none())
        {
            let mut env = InstanceEnv::default();
            for (index, edge) in file.summary.module_calls.iter().enumerate() {
                if edge_origin_function(edge).is_some_and(|name| !name.is_empty()) {
                    continue;
                }
                out.required = module_call_required(file, index);
                out.accepts_throw = !entry_module
                    .on_success
                    .contains(&ControlFact::CallSuccess(index as u32));
                CompositionWalk::run(
                    registry,
                    file,
                    &mut out,
                    (&module_root, &mut stack, &mut env),
                    |walk| follow_execution_root(walk, file, edge, &no_callbacks),
                );
                out.required = false;
            }
        }
        for (file, function) in execution_roots
            .iter()
            .filter_map(|(file, function)| function.map(|function| (*file, function)))
        {
            let mut env = InstanceEnv::default();
            let mut function_path = module_root.clone();
            function_path.push(format!("{}:{function}", file.path));
            if let Some(entry) = file.function(function) {
                if !entry.decorator_gate.is_empty() {
                    let edge = CallEdge {
                        callee: function.to_string(),
                        ..Default::default()
                    };
                    CompositionWalk::run(
                        registry,
                        file,
                        &mut out,
                        (&module_root, &mut stack, &mut env),
                        |walk| {
                            enter_function(
                                walk,
                                file,
                                file,
                                function,
                                &edge,
                                ReceiverContext::default(),
                                false,
                            )
                        },
                    );
                    continue;
                }
                push_root_function_effects(registry, file, entry, &module_root, &mut out);
            }
            for edge in &file.summary.module_calls {
                if edge_origin_function(edge) != Some(function) {
                    continue;
                }
                CompositionWalk::run(
                    registry,
                    file,
                    &mut out,
                    (&function_path, &mut stack, &mut env),
                    |walk| follow_execution_root(walk, file, edge, &no_callbacks),
                );
            }
        }
        for (index, edge) in entry
            .summary
            .main_calls
            .iter()
            .enumerate()
            .filter(|_| registration.is_none())
        {
            out.required = main_call_required(index);
            out.accepts_throw = !entry_main
                .on_success
                .contains(&ControlFact::CallSuccess(index as u32));
            CompositionWalk::run(
                registry,
                entry,
                &mut out,
                (&module_root, &mut stack, &mut module_env),
                |walk| follow_call_edge(walk, entry, edge, &no_callbacks),
            );
            out.required = false;
        }
    } else {
        let roots = entry
            .summary
            .module_calls
            .iter()
            .enumerate()
            .map(|(index, edge)| {
                (
                    edge,
                    module_call_required(entry, index),
                    !entry_module
                        .on_success
                        .contains(&ControlFact::CallSuccess(index as u32)),
                )
            })
            .chain(
                entry
                    .summary
                    .main_calls
                    .iter()
                    .filter(|_| registration.is_none())
                    .enumerate()
                    .map(|(index, edge)| {
                        (
                            edge,
                            main_call_required(index),
                            !entry_main
                                .on_success
                                .contains(&ControlFact::CallSuccess(index as u32)),
                        )
                    }),
            )
            .collect::<Vec<_>>();
        for (edge, required, accepts_throw) in roots {
            out.required = required;
            out.accepts_throw = accepts_throw;
            CompositionWalk::run(
                registry,
                entry,
                &mut out,
                (&module_root, &mut stack, &mut module_env),
                |walk| follow_call_edge(walk, entry, edge, &no_callbacks),
            );
            out.required = false;
        }
    }
    if package_roots
        && registration.is_none()
        && let Some(main) = entry.function("main")
        && main.decorator_gate.is_empty()
    {
        let path = vec![format!("{}:main", entry.path)];
        for effect in main
            .summary
            .effects
            .iter()
            .filter(|effect| is_process_template(effect))
        {
            push_process_template_effects(
                effect,
                &module_env.values,
                entry,
                &path,
                &mut out,
                registry.value_limits(),
            );
        }
    }
    // A console-script entrypoint (`pkg.mod:func`) imports the module and then
    // calls `func` — an execution root the file's own top level never names.
    // Entered with effects collected: the single-file plan does not call it.
    let selected: Vec<&str> = registration
        .map(|registration| {
            registration
                .selected_handlers
                .iter()
                .map(String::as_str)
                .collect()
        })
        .unwrap_or_else(|| {
            entry_function
                .filter(|name| entry.function(name).is_some())
                .into_iter()
                .collect()
        });
    for name in selected {
        if registration.is_some()
            && entry.function(name).is_none()
            && matches!(
                registry
                    .linker(entry.lang)
                    .resolve_callee(registry, entry, name),
                Resolution::Unknown
            )
        {
            push_linker_boundary(
                &mut out,
                &[entry.path.clone(), format!("{}:{name}", entry.path)],
                BoundaryReason::DYNAMIC_DISPATCH,
                format!("registration handler {name:?} has no statically resolved target"),
            );
            continue;
        }
        let edge = CallEdge {
            callee: name.to_string(),
            // FastAPI executes async endpoints as part of request dispatch.
            awaited: registration.is_some_and(|registration| {
                matches!(
                    registration.kind,
                    effinterp_engine::RegistrationKind::Route { .. }
                )
            }),
            ..Default::default()
        };
        CompositionWalk::run(
            registry,
            entry,
            &mut out,
            (&module_root, &mut stack, &mut module_env),
            |walk| {
                if registration.is_some() {
                    follow_execution_root(walk, entry, &edge, &no_callbacks);
                } else {
                    enter_function(
                        walk,
                        entry,
                        entry,
                        name,
                        &edge,
                        ReceiverContext::default(),
                        false,
                    );
                }
            },
        );
    }
    // Only functions actually reachable from execution contribute to the
    // entrypoint's execution surface — following every defined function would
    // reintroduce source-presence semantics (an uncalled function's cross-file
    // effect wrongly attributed to the entrypoint). A callable-oriented query
    // is a separate surface, not this one.
    let mut reachable: Vec<String> = if registration.is_some() {
        Vec::new()
    } else {
        execution_reachable(entry).into_iter().collect()
    };
    reachable.sort();
    for name in reachable {
        // A callerless pass cannot add another instance of a body already handled at its call sites.
        if out
            .processed_functions
            .contains(&(entry.path.clone(), name.clone()))
        {
            continue;
        }
        let Some(func) = entry.function(&name) else {
            continue;
        };
        let path = vec![format!("{}:{}", entry.path, func.name)];
        let mut env = InstanceEnv::default();
        for edge in &func.calls {
            // A call through this function's own parameter is bound only at a
            // call site: this callerless walk knows nothing about its target,
            // and every reachable call site is walked with its bindings.
            if edge.dynamic_target && func.summary.params.contains(&edge.callee) {
                continue;
            }
            CompositionWalk::run(
                registry,
                entry,
                &mut out,
                (&path, &mut stack, &mut env),
                |walk| follow_call_edge(walk, entry, edge, &no_callbacks),
            );
        }
        for effect in func
            .summary
            .effects
            .iter()
            .filter(|effect| is_process_template(effect))
        {
            push_process_template_effects(
                effect,
                &env.values,
                entry,
                &path,
                &mut out,
                registry.value_limits(),
            );
        }
    }
    if out.budget.saturated.is_none() {
        activate_lifecycle(registry, &mut stack, &mut out);
    }
    finalize(&mut out);
    out
}

fn follow_execution_root(
    walk: &mut CompositionWalk<'_>,
    file: &ModuleFile,
    edge: &CallEdge,
    callbacks: &Callbacks,
) {
    if !edge.callee.contains('.')
        && edge.receiver.is_none()
        && find_import(file, &edge.callee).is_none()
        && file.function(&edge.callee).is_some()
    {
        let (prior_condition, prior_instance) = bind_call_condition(walk.out, file, edge);
        enter_function(
            walk,
            file,
            file,
            &edge.callee,
            edge,
            ReceiverContext::default(),
            false,
        );
        walk.out.walk_condition = prior_condition;
        walk.out.walk_call_instance = prior_instance;
    } else {
        follow_call_edge(walk, file, edge, callbacks);
    }
}
