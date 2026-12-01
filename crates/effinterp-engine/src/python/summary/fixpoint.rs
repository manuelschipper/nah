use std::collections::HashSet;
use std::rc::Rc;

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CalleeReference, Domain,
};
use rustpython_parser::ast::Ranged;

use crate::SemanticValue;
use crate::python::subprocess_launch::materialize_deferred_spawns;
use crate::python::{DOMAINS, PythonWalker};
use crate::summary::Summary;

use super::{MAX_SUMMARY_DEPTH, MAX_SUMMARY_ITERATIONS};

impl PythonWalker<'_, '_> {
    /// Invocation inference follows reached calls; only recursive groups need
    /// repeated passes. Repository extraction retains its whole-module fixpoint.
    pub(in crate::python) fn ensure_callable_summary(&mut self, name: &str) {
        if !self.demand_summaries {
            return;
        }
        if self.summary_in_progress.contains(name) {
            self.summary_cycles
                .extend(self.summary_in_progress.iter().cloned());
            return;
        }
        if self.capture.is_none() && self.instance_vars != self.summary_instances {
            self.summaries.clear();
            self.logging_functions.clear();
            self.summary_call_binding_access.clear();
            self.summary_instances = self.instance_vars.clone();
        }
        if self.summaries.contains_key(name) {
            return;
        }
        if self.summary_in_progress.len() >= MAX_SUMMARY_DEPTH {
            if let Some(span) = self
                .defs
                .iter()
                .find(|def| def.name == name)
                .and_then(|def| def.body.first())
                .map(Ranged::range)
            {
                let node = self.span_node(span);
                self.out_boundary(Boundary {
                    reason: BoundaryReason::PARTIAL_ANALYSIS,
                    class: BoundaryClass::Unmodeled,
                    scope: BoundaryScope::Invocation,
                    domains: DOMAINS.iter().map(|domain| Domain::new(*domain)).collect(),
                    affected_resource: None,
                    callee: Some(CalleeReference {
                        module: "python".into(),
                        symbol: name.into(),
                    }),
                    provenance: vec![node],
                    limit: None,
                    detail: Some("Python summary call depth bound reached".into()),
                });
            }
            return;
        }
        self.summary_in_progress.insert(name.to_string());
        self.infer_callable_summaries(&[name.to_string()]);
        self.summary_in_progress.remove(name);
        if self.summary_in_progress.is_empty()
            && !self.summary_refining
            && !self.summary_cycles.is_empty()
        {
            let mut names: Vec<_> = self.summary_cycles.drain().collect();
            names.sort();
            self.summary_refining = true;
            self.infer_callable_summaries(&names);
            self.summary_refining = false;
        }
    }

    /// Infer the whole-module summary fixpoint in deterministic name order.
    pub(super) fn infer_module_callable_summaries(&mut self) {
        self.summary_instances = self.instance_vars.clone();
        // Deterministic order.
        let mut names: Vec<String> = self.defs.iter().map(|d| d.name.clone()).collect();
        names.sort();
        self.infer_callable_summaries(&names);
    }

    fn infer_callable_summaries(&mut self, names: &[String]) {
        let mut changed = false;
        // Callables whose summary was still moving in the final round, and the
        // callees each one reached, so an unsettled result can be traced to
        // the callers that applied it.
        let mut unsettled: HashSet<String> = HashSet::new();
        let mut unsettled_free_names: HashSet<String> = HashSet::new();
        let mut callees: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        let library_api_spans = std::cell::OnceCell::new();
        for _ in 0..MAX_SUMMARY_ITERATIONS {
            changed = false;
            unsettled.clear();
            unsettled_free_names.clear();
            for name in names {
                let Some(def) = self.defs.iter().find(|d| d.name == *name) else {
                    continue;
                };
                let params = def.params.clone();
                let opaque_binding_access = def
                    .decorators
                    .iter()
                    .any(|decorator| !self.decorator_is_transparent(decorator))
                    // An evaluated default can still hold the caller's object
                    // after the name used in the default was rebound.
                    || def.param_defaults.iter().flatten().any(|default| !default.is_constant_expr());
                let body = Rc::clone(&def.body);
                let settled = std::mem::replace(&mut changed, false);
                let mut cap = self.capture_summary_body(&body, name, 0);
                cap.call_binding_access.opaque |= opaque_binding_access;
                let previous_access = self.summary_call_binding_access.get(name).map(Rc::as_ref);
                if previous_access.map(|access| (&access.names, access.untracked_values))
                    != Some((
                        &cap.call_binding_access.names,
                        cap.call_binding_access.untracked_values,
                    ))
                {
                    unsettled_free_names.insert(name.clone());
                }
                if previous_access != Some(&cap.call_binding_access) {
                    self.summary_call_binding_access.insert(
                        name.clone(),
                        Rc::new(std::mem::take(&mut cap.call_binding_access)),
                    );
                    changed = true;
                }
                callees.insert(
                    name.clone(),
                    cap.calls.iter().map(|edge| edge.callee.clone()).collect(),
                );
                match &cap.logging {
                    Some(function) => {
                        self.logging_functions
                            .insert(name.clone(), function.clone());
                    }
                    None => {
                        self.logging_functions.remove(name);
                    }
                }
                let returns = cap.returns.clone().map(SemanticValue::from);
                let returned_class = match cap.returns_instances.as_slice() {
                    [Some(class)] if self.class_names.contains(class) => Some(class.clone()),
                    _ => None,
                };
                if self.return_instances.get(name) != returned_class.as_ref() {
                    if let Some(class) = returned_class {
                        self.return_instances.insert(name.clone(), class);
                    } else {
                        self.return_instances.remove(name);
                    }
                    changed = true;
                }
                if let Some(def) = self.defs.iter_mut().find(|def| def.name == *name) {
                    let previous = def.parameter_attr_writes.len();
                    def.parameter_attr_writes
                        .extend(cap.parameter_attr_writes.iter().cloned());
                    def.parameter_attr_writes.sort();
                    def.parameter_attr_writes.dedup();
                    changed |= def.parameter_attr_writes.len() != previous;
                }
                // Track which local functions return a network object, so a
                // caller binding their result gets a session receiver. A change
                // here can unlock an effect in a caller next iteration, so it
                // also drives the fixpoint.
                if self.return_receivers.get(name).copied() != cap.return_receiver {
                    match cap.return_receiver {
                        Some(kind) => {
                            self.return_receivers.insert(name.clone(), kind);
                        }
                        None => {
                            self.return_receivers.remove(name);
                        }
                    }
                    changed = true;
                }
                if self.summary_stdout.get(name) != Some(&cap.stdout) {
                    self.summary_stdout.insert(name.clone(), cap.stdout.clone());
                    changed = true;
                }
                if self.summary_flows.get(name) != Some(&cap.flows) {
                    self.summary_flows.insert(name.clone(), cap.flows.clone());
                    changed = true;
                }
                if self.summary_param_flows.get(name) != Some(&cap.param_flows) {
                    self.summary_param_flows
                        .insert(name.clone(), cap.param_flows.clone());
                    changed = true;
                }
                let environment = cap.environment_summary();
                if self.summary_environment.get(name) != Some(&environment) {
                    self.summary_environment.insert(name.clone(), environment);
                    changed = true;
                }
                if self.summary_writes.get(name) != Some(&cap.writes) {
                    self.summary_writes.insert(name.clone(), cap.writes.clone());
                    changed = true;
                }
                if self.summary_returns.get(name) != Some(&cap.returned) {
                    self.summary_returns
                        .insert(name.clone(), cap.returned.clone());
                    changed = true;
                }
                self.summary_spans
                    .insert(name.clone(), cap.source_spans.clone());
                if cap.effect_sources.is_empty() {
                    changed |= self.summary_effect_sources.remove(name).is_some();
                } else if self.summary_effect_sources.get(name) != Some(&cap.effect_sources) {
                    self.summary_effect_sources
                        .insert(name.clone(), cap.effect_sources);
                    changed = true;
                }
                let mut effect_models = cap.effect_models;
                effect_models.resize(cap.effects.len(), Vec::new());
                for (index, effect) in cap.effects.iter().enumerate() {
                    for reference in &effect.provenance {
                        let Some(span) = cap.source_spans.get(reference.0 as usize) else {
                            continue;
                        };
                        let spans = library_api_spans.get_or_init(|| {
                            self.nest.catalog.python_library_api_spans(self.source)
                        });
                        if let Some(models) = spans.get(&(
                            effect.operation.0.clone(),
                            u32::from(span.start()) as usize,
                            u32::from(span.end()) as usize,
                        )) {
                            effect_models[index].extend(models.iter().cloned());
                        }
                    }
                    effect_models[index].sort();
                    effect_models[index].dedup();
                }
                let deferred_spawns = cap.deferred_spawns;
                let mut requirements = cap.requirements;
                let mut summary = Summary {
                    params,
                    effects: cap.effects,
                    effect_models,
                    transfers: cap.transfers,
                    returns,
                    boundaries: cap.boundaries,
                    coverage: cap.coverage,
                    control_flow: cap.control_flow,
                };
                if !self.decorators_are_transparent(name) {
                    // An opaque wrapper decides whether the body runs at all.
                    summary.control_flow = crate::control_flow::ControlFlow::widened();
                    requirements = None;
                    let mut retained = summary.clone();
                    let (effects, boundaries) = materialize_deferred_spawns(&deferred_spawns);
                    retained.effects.extend(effects);
                    retained.boundaries.extend(boundaries);
                    retained.boundaries.extend(self.decorator_boundaries(name));
                    self.decorated_summaries.insert(name.clone(), retained);

                    summary.returns = None;
                    summary.coverage.clear();
                    summary.boundaries.extend(self.decorator_boundaries(name));
                }
                match requirements {
                    Some(requirements) => {
                        self.summary_requirements.insert(name.clone(), requirements);
                    }
                    None => {
                        self.summary_requirements.remove(name);
                    }
                }
                if self.summaries.get(name) != Some(&summary)
                    || self.spawn_summaries.get(name) != Some(&deferred_spawns)
                {
                    self.summaries.insert(name.clone(), summary);
                    self.spawn_summaries.insert(name.clone(), deferred_spawns);
                    changed = true;
                }
                if changed {
                    unsettled.insert(name.clone());
                }
                changed |= settled;
            }
            if !changed || (self.demand_summaries && !self.summary_refining) {
                break;
            }
        }
        if changed && (!self.demand_summaries || self.summary_refining) {
            // Frozen before convergence: a caller may have applied facts from
            // an older revision of a callee that had not settled. Only the
            // unsettled callables and the callers that reached them lose their
            // proof; a callable that never reached one keeps its own.
            loop {
                let mut grew = false;
                for name in names {
                    if let Some(reached) = callees.get(name) {
                        if reached.iter().any(|call| unsettled.contains(call)) {
                            grew |= unsettled.insert(name.clone());
                        }
                        if reached
                            .iter()
                            .any(|call| unsettled_free_names.contains(call))
                        {
                            grew |= unsettled_free_names.insert(name.clone());
                        }
                    }
                }
                if !grew {
                    break;
                }
            }
            let boundary = Boundary {
                reason: BoundaryReason::LIMIT_SATURATED,
                class: BoundaryClass::Limit,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: vec![Domain::new("dataflow")],
                provenance: Vec::new(),
                limit: Some("max_summary_iterations".to_string()),
                detail: Some("python summary fixpoint frozen before convergence".to_string()),
            };
            for name in names {
                if !unsettled.contains(name) {
                    continue;
                }
                if unsettled_free_names.contains(name) {
                    self.summary_call_binding_access.remove(name);
                } else if let Some(access) = self.summary_call_binding_access.get_mut(name) {
                    // Saved arguments still need the whole call to settle. Logging
                    // dispatch can use the independently settled free names.
                    Rc::make_mut(access).opaque = true;
                }
                if let Some(summary) = self.summaries.get_mut(name) {
                    summary.control_flow = crate::control_flow::ControlFlow::widened();
                    summary.boundaries.push(boundary.clone());
                }
                self.summary_requirements.remove(name);
            }
        }
    }
}
