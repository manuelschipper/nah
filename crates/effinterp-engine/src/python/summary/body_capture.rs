use std::rc::Rc;

use effinterp_proto::{Boundary, BoundaryClass, BoundaryReason, BoundaryScope};
use rustpython_parser::ast::Stmt;
use rustpython_parser::text_size::TextRange;

use crate::python::name_bindings::{bound_body_names, declared_shared_names};
use crate::python::returns::reachable_returns;
use crate::python::summary_capture::{PythonSummaryCapture, SummaryWrite, free_origin};
use crate::python::{PythonWalker, control};
use crate::{SemanticValue, ValueOrigin};

impl PythonWalker<'_, '_> {
    /// Capture with fresh local bindings and restore the caller's scope afterward.
    /// An empty function name captures module execution from the supplied site ordinal.
    pub(super) fn capture_summary_body(
        &mut self,
        body: &[Stmt],
        function: &str,
        start_ordinal: u32,
    ) -> PythonSummaryCapture {
        let walk = crate::limits::summary_walk();
        let saved_nodes = self.nodes_left;
        let saved_hit = self.node_budget_hit;
        if walk.is_active() {
            self.nodes_left = self.nest.limits.max_python_nodes;
            self.node_budget_hit = false;
        }
        let saved = self.capture.replace(PythonSummaryCapture::default());
        if let Some(def) = self.defs.iter().find(|def| def.name == function)
            && let Some(capture) = self.capture.as_mut()
        {
            capture.live_returns = reachable_returns(body, &def.params);
            capture.params = def
                .params
                .iter()
                .map(|param| (param.clone(), vec![param.clone()]))
                .collect();
        }
        let saved_condition_depth = self.capture_condition_depth;
        self.capture_condition_depth = self.builder.condition_depth();
        let saved_logging = std::mem::take(&mut self.logging);
        self.logging.condition_depth = self.capture_condition_depth;
        let mut saved_imports = self.imports.clone();
        let mut parents = Vec::new();
        let mut parent = self
            .defs
            .iter()
            .find(|def| def.name == function)
            .and_then(|def| def.parent.clone());
        while let Some(name) = parent {
            let Some(def) = self.defs.iter().find(|def| def.name == name) else {
                break;
            };
            parents.push((
                def.name.clone(),
                Rc::clone(&def.body),
                def.parameter_bindings.clone(),
            ));
            parent = def.parent.clone();
        }
        // The names the body reads from an enclosing scope rather than
        // binding itself, each with the scope that defines it: the nearest
        // enclosing function that binds it, else the module. A name it
        // declares `global` or `nonlocal` is one it may also rebind there.
        if let Some(def) = self.defs.iter().find(|def| def.name == function) {
            let (globals, nonlocals) = declared_shared_names(body);
            let enclosing: Vec<_> = parents
                .iter()
                .map(|(name, body, parameters)| {
                    let (globals, nonlocals) = declared_shared_names(body);
                    let mut bound = bound_body_names(body);
                    bound.extend(parameters.iter().cloned());
                    (name, bound, globals, nonlocals)
                })
                .collect();
            let mut free = self.module_names.clone();
            for (_, bound, _, _) in &enclosing {
                free.extend(bound.iter().cloned());
            }
            // A name the body only stores into (`box[k] = v`) is still the
            // enclosing scope's container.
            for name in bound_body_names(body) {
                free.remove(&name);
            }
            free.extend(globals.iter().chain(&nonlocals).cloned());
            for param in &def.parameter_bindings {
                free.remove(param);
            }
            let free: std::collections::HashMap<String, String> = free
                .into_iter()
                .map(|name| {
                    let mut scope = None;
                    if !globals.contains(&name) {
                        for (parent, bound, globals, nonlocals) in &enclosing {
                            if globals.contains(&name) {
                                break;
                            }
                            if bound.contains(&name) && !nonlocals.contains(&name) {
                                scope = Some(parent.as_str());
                                break;
                            }
                        }
                    }
                    let origin = free_origin(scope, &name);
                    (name, origin)
                })
                .collect();
            if let Some(capture) = self.capture.as_mut() {
                capture.params.extend(
                    free.iter()
                        .map(|(name, origin)| (name.clone(), vec![origin.clone()])),
                );
                capture.aliases = capture.params.clone();
                capture.shared = globals
                    .union(&nonlocals)
                    .filter(|name| free.contains_key(*name))
                    .cloned()
                    .collect();
                capture.free = free;
            }
        }
        for (_, body, parameters) in parents.into_iter().rev() {
            self.seed_import_bindings(&body);
            for param in parameters {
                self.imports.shadow(&param);
            }
        }
        if let Some(def) = self.defs.iter().find(|def| def.name == function) {
            for param in &def.parameter_bindings {
                self.imports.shadow(param);
            }
        }
        let saved_execute_deferred = self.execute_deferred;
        let saved_deferred_call = self.deferred_call;
        self.execute_deferred = false;
        self.deferred_call = None;
        let saved_walk_depth = self.walk_depth;
        let saved_fact_function = self.fact_function.clone();
        let saved_ordinal = self.site_ordinal.get();
        let saved_origins = self.site_origins.borrow().clone();
        let saved_pending_binds = self.pending_binds.take();
        let saved_pending_container = self.pending_deferred_container.take();
        if self.demand_summaries {
            self.nodes_left = self
                .nodes_left
                .min(self.nest.budget.analysis_steps_remaining())
                .min(
                    self.nest.limits.max_python_nodes
                        / crate::limits::PYTHON_CALLABLE_BUDGET_DIVISOR,
                );
            self.node_budget_hit = false;
            self.walk_depth = 0;
        }
        let saved_reported_unresolved = std::mem::take(&mut self.reported_unresolved);
        let mut body_scope = self.consts.clone();
        if let Some(def) = self.defs.iter().find(|def| def.name == function) {
            for param in &def.parameter_bindings {
                body_scope.remove(param);
            }
        }
        let saved_scope = std::mem::replace(&mut self.var_scope, body_scope);
        let environment_params = self
            .defs
            .iter()
            .find(|def| def.name == function)
            .map(|def| def.params.clone())
            .unwrap_or_default();
        let saved_environment = self.enter_environment_scope(&environment_params);
        let saved_path_vars = self.path_vars.clone();
        let saved_branch_mixed_path_vars = self.branch_mixed_path_vars.clone();
        if self.demand_summaries {
            self.path_vars.retain(|name| self.consts.contains_key(name));
            self.branch_mixed_path_vars
                .retain(|name| self.consts.contains_key(name));
        }
        if let Some(def) = self.defs.iter().find(|def| def.name == function) {
            for param in &def.parameter_bindings {
                self.path_vars.remove(param);
                self.branch_mixed_path_vars.remove(param);
            }
        }
        let mut body_concatenations = self.const_concatenations.clone();
        if let Some(def) = self.defs.iter().find(|def| def.name == function) {
            for param in &def.parameter_bindings {
                body_concatenations.remove(param);
            }
        }
        let saved_concatenations =
            std::mem::replace(&mut self.concatenated_vars, body_concatenations);
        let mut body_unbounded_strings = self.const_unbounded_strings.clone();
        if let Some(def) = self.defs.iter().find(|def| def.name == function) {
            for param in &def.parameter_bindings {
                body_unbounded_strings.remove(param);
            }
        }
        let saved_unbounded_strings =
            std::mem::replace(&mut self.unbounded_string_vars, body_unbounded_strings);
        let saved_collections = std::mem::take(&mut self.collections);
        let saved_instance_sequences = std::mem::take(&mut self.instance_sequences);
        let saved_widened = std::mem::take(&mut self.widened_vars);
        let saved_sessions = std::mem::take(&mut self.sessions);
        let saved_modeled = std::mem::take(&mut self.modeled_values);
        let saved_instances = self.instance_vars.clone();
        if self.demand_summaries {
            self.instance_vars = self.summary_instances.clone();
        }
        if let Some(def) = self.defs.iter().find(|def| def.name == function) {
            for param in &def.parameter_bindings {
                self.instance_vars.remove(param);
            }
            for (param, class) in &def.param_types {
                if self.class_names.contains(class) {
                    self.instance_vars.insert(
                        param.clone(),
                        SemanticValue::object(crate::ObjectIdentity::Class {
                            name: class.clone(),
                            constructor: Vec::new(),
                        }),
                    );
                }
            }
        }
        let saved_instance_attr_rebindings = std::mem::take(&mut self.instance_attr_rebindings);
        let saved_bound = std::mem::take(&mut self.bound_vars);
        let saved_receiver_rebindings = std::mem::take(&mut self.receiver_rebindings);
        self.receiver_rebindings = saved_receiver_rebindings.clone();
        let saved_deferred_containers = std::mem::take(&mut self.deferred_containers);
        let saved_deferred_vars = std::mem::take(&mut self.deferred_vars);
        let saved_path_params = std::mem::take(&mut self.current_path_params);
        let saved_class = self.current_class.take();
        let saved_function = self.current_function.take();
        if let Some(def) = self.defs.iter().find(|def| def.name == function) {
            self.current_function = Some(def.name.clone());
            self.current_path_params = def
                .param_types
                .iter()
                .filter(|(_, ty)| {
                    self.imports.resolve_written(ty).as_deref() == Some("pathlib.Path")
                })
                .map(|(name, _)| name.clone())
                .collect();
            self.path_vars
                .extend(self.current_path_params.iter().cloned());
            for param in &self.current_path_params {
                self.branch_mixed_path_vars.remove(param);
            }
            self.current_class = def.owner.clone();
            if let Some(class) = &self.current_class {
                for name in self
                    .attr_values
                    .iter()
                    .filter(|value| value.owner == *class)
                    .map(|value| format!("self.{}", value.attr))
                {
                    self.path_vars.insert(name.clone());
                    self.branch_mixed_path_vars.remove(&name);
                }
            }
        }
        self.pending_binds = None;
        self.pending_deferred_container = None;
        self.fact_function = function.to_string();
        self.site_ordinal.set(start_ordinal);
        self.site_origins.borrow_mut().clear();
        let mut module_bound = self.module_binds.clone();
        if let Some(def) = self.defs.iter().find(|def| def.name == function) {
            module_bound.extend(def.params.iter().cloned());
        }
        self.builder.control_enter(self.source, true, |graph| {
            control::build(graph, body, control::Entry::Callable, &module_bound)
        });
        self.walk_body(body);
        let control = self.builder.control_leave();
        // Infer the returned receiver kind while this body's local session
        // bindings are still live (they are cleared on restore below), and the
        // returned instance classes while `instance_vars` is still live.
        let return_receiver = self.infer_network_return_receiver(body);
        let returns = self.infer_return(body);
        let returns_instances = self.infer_returns_instances(body);
        let return_types = self.infer_return_types(body);
        let return_bindings = self.infer_return_bindings(body);
        self.var_scope = saved_scope;
        let shared: Vec<(String, String)> = self
            .capture
            .as_ref()
            .into_iter()
            .flat_map(|capture| {
                capture.shared.iter().filter_map(|key| {
                    let target = capture.free.get(key).or(capture.foreign.get(key))?;
                    Some((key.clone(), target.clone()))
                })
            })
            .collect();
        self.leave_environment_scope(saved_environment, &shared);
        self.path_vars = saved_path_vars;
        self.branch_mixed_path_vars = saved_branch_mixed_path_vars;
        self.concatenated_vars = saved_concatenations;
        self.unbounded_string_vars = saved_unbounded_strings;
        self.collections = saved_collections;
        self.instance_sequences = saved_instance_sequences;
        self.widened_vars = saved_widened;
        self.sessions = saved_sessions;
        self.modeled_values = saved_modeled;
        self.instance_vars = saved_instances;
        self.instance_attr_rebindings = saved_instance_attr_rebindings;
        self.bound_vars = saved_bound;
        let rebound_callables =
            std::mem::replace(&mut self.receiver_rebindings, saved_receiver_rebindings);
        self.deferred_containers = saved_deferred_containers;
        self.deferred_vars = saved_deferred_vars;
        self.current_path_params = saved_path_params;
        self.current_class = saved_class;
        self.current_function = saved_function;
        self.pending_binds = None;
        self.pending_deferred_container = None;
        self.reported_unresolved = saved_reported_unresolved;
        self.resolve_pending_flows();
        let mut cap = self.capture.take().unwrap_or_default();
        cap.call_binding_access.opaque |= self.node_budget_hit || self.imports.namespace_mutated;
        cap.call_binding_access.names.extend(
            cap.shared
                .iter()
                .filter_map(|name| cap.free.get(name).or(cap.foreign.get(name)).cloned()),
        );
        cap.logging = self
            .logging
            .function(body, &cap.live_returns, !self.node_budget_hit);
        self.logging = saved_logging;
        // A free name the body may have rebound leaves the caller what it
        // holds when the body ends; one still holding only its own value
        // was left alone.
        for name in &cap.shared {
            let Some(target) = cap.free.get(name).or(cap.foreign.get(name)).cloned() else {
                continue;
            };
            let effects = cap.print_vars.get(name).cloned().unwrap_or_default();
            let origins = cap.params.get(name).cloned().unwrap_or_default();
            if effects.is_empty() && origins == [target.clone()] {
                continue;
            }
            cap.writes.push(SummaryWrite {
                target,
                effects,
                origins,
                rebinds: true,
            });
        }
        cap.writes.sort();
        if let Some(control) = control {
            cap.control_flow = control.flow;
            cap.requirements = Some(control.requirements);
        } else {
            cap.control_flow = crate::control_flow::ControlFlow::widened();
        }
        cap.rebound_callables = rebound_callables;
        cap.returns = returns;
        cap.return_receiver = return_receiver;
        cap.returns_instances = returns_instances;
        cap.return_types = return_types;
        cap.return_bindings = return_bindings;
        if walk.is_active() && self.node_budget_hit {
            cap.boundaries.push(Boundary {
                reason: BoundaryReason::LIMIT_SATURATED,
                class: BoundaryClass::Limit,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: Vec::new(),
                provenance: Vec::new(),
                limit: Some("max_python_nodes".to_string()),
                detail: Some(function.to_string()),
            });
        }
        if walk.is_active() {
            self.nodes_left = saved_nodes;
            self.node_budget_hit = saved_hit;
        }
        self.capture = saved;
        self.capture_condition_depth = saved_condition_depth;
        self.execute_deferred = saved_execute_deferred;
        self.deferred_call = saved_deferred_call;
        saved_imports.namespace_mutated |= self.imports.namespace_mutated;
        self.imports = saved_imports;
        if self.imports.namespace_mutated {
            self.invalidate_namespace_values();
        }
        if self.demand_summaries {
            self.nodes_left = saved_nodes;
            self.node_budget_hit = saved_hit;
            self.walk_depth = saved_walk_depth;
            self.fact_function = saved_fact_function;
            self.site_ordinal.set(saved_ordinal);
            *self.site_origins.borrow_mut() = saved_origins;
            self.pending_binds = saved_pending_binds;
            self.pending_deferred_container = saved_pending_container;
        }
        cap
    }

    /// A call site origin shares one ordinal across all results of a source call
    /// within the current body capture or invocation walk.
    pub(in crate::python) fn call_site_origin(
        &self,
        range: TextRange,
        result_index: usize,
    ) -> ValueOrigin {
        if let Some(ValueOrigin::Site {
            file,
            function,
            ordinal,
            ..
        }) = self.site_origins.borrow().get(&range)
        {
            return ValueOrigin::Site {
                file: file.clone(),
                function: function.clone(),
                ordinal: *ordinal,
                result_index,
            };
        }
        let ordinal = self.site_ordinal.get();
        self.site_ordinal.set(ordinal + 1);
        let origin = ValueOrigin::Site {
            file: self.fact_file.clone(),
            function: self.fact_function.clone(),
            ordinal,
            result_index,
        };
        self.site_origins.borrow_mut().insert(
            range,
            ValueOrigin::Site {
                file: self.fact_file.clone(),
                function: self.fact_function.clone(),
                ordinal,
                result_index: 0,
            },
        );
        origin
    }
}
