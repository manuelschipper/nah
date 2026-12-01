//! Python summary application: applies a called function's summary at a call
//! site. Resolves the call's arguments in the caller's scope, binds them to the
//! callee's parameters and emits, or in capture mode collects, the specialized
//! effects.

use effinterp_proto::{
    BoundaryReason, PathPlatform, ProvenanceKind, ResourceExpr, normalize_resource,
};
use rustpython_parser::ast::{self, Expr, Ranged};
use rustpython_parser::text_size::TextRange;

use crate::control_flow::{ControlFact, SiteFacts};
use crate::paths::{fs_resource_uses_cwd, resolve_fs_path};
use crate::summary::substitute_resource_expr;
use crate::{SemanticValue, SemanticValueKind, ValueArgument, bind_arguments, substitute_value};

use super::ast_expressions::callee_written;
use super::call_resolution::python_call_argument;
use super::dataflow_capture::parameter_default_origin;
use super::fs_path_lowering::python_plugin_path_pattern;
use super::model::pathlib_object_resource;
use super::resolve;
use super::returns::{CallReturn, ReturnSite};
use super::subprocess_launch::overlay_sequence_bindings;
use super::summary_capture::free_origin_parts;
use super::{MAX_SUMMARY_EFFECTS, PythonWalker};
use crate::ObjectIdentity;
use std::collections::HashSet;
use std::rc::Rc;

impl PythonWalker<'_, '_> {
    /// Apply a called function's summary at a call site: resolve the actual
    /// arguments in the caller's scope, bind them to the callee's parameters,
    /// and emit (or, in capture mode, collect) the specialized effects.
    pub(super) fn apply_local(&mut self, name: &str, call: &ast::ExprCall, span: TextRange) {
        self.ensure_callable_summary(name);
        let mut bindings = self.call_bindings(name, call);
        if let Expr::Call(producer_call) = call.func.as_ref()
            && let Some(producer) = self.local_callee(&producer_call.func)
        {
            let mut captures = self.call_bindings(&producer, producer_call);
            captures.extend(bindings);
            bindings = captures;
        }
        self.applied_param_flows.clear();
        self.applied_writes.clear();
        self.local_calls_applied += 1;
        self.apply_summary(name, &bindings, span);
        self.bind_param_flows(name, call);
        // The arguments are walked after the call, so its writes wait
        // until they are: for `flow_call` on the plan, and for the call
        // statement in a summarized body. Any other call in a summarized
        // body binds them now, from what the locals its arguments name hold.
        let writes = std::mem::take(&mut self.applied_writes);
        if self.capture.is_none() || self.discarded_call == Some(call.range) {
            self.pending_writes =
                (!writes.is_empty()).then(|| (call.range, name.to_string(), writes));
        } else {
            let walked = self
                .capture
                .as_ref()
                .map_or(0, |capture| capture.effects.len());
            self.capture_writes(name, call, writes, walked);
        }
        self.each_given(|walker| walker.apply_environment(name, call, span));
        let wrappers: Vec<_> = self
            .defs
            .iter()
            .find(|def| def.name == name)
            .into_iter()
            .flat_map(|def| &def.decorators)
            .filter(|decorator| !self.decorator_is_transparent(decorator))
            .filter_map(|decorator| {
                self.defs
                    .iter()
                    .find(|def| def.name == decorator.trim_end_matches("()"))
            })
            .filter_map(|decorator| self.returned_decorator_function(decorator))
            .filter(|(wrapper, _, _)| !wrapper.is_async && !wrapper.is_generator)
            .map(|(wrapper, _, _)| wrapper.name.clone())
            .collect();
        for wrapper in wrappers {
            // An opaque wrapper need not preserve the decorated signature.
            self.apply_local_arguments(&wrapper, &[], span);
        }
        let Some(def) = self.defs.iter().find(|def| def.name == name) else {
            return;
        };
        let writes = def.parameter_attr_writes.clone();
        let params = def.params.clone();
        let positional_param_count = def.positional_param_count;
        let caller_params = self
            .current_function
            .as_deref()
            .and_then(|name| self.defs.iter().find(|def| def.name == name))
            .map(|def| def.params.clone())
            .unwrap_or_default();
        for (param, attr) in writes {
            let Some(index) = params.iter().position(|candidate| candidate == &param) else {
                continue;
            };
            let argument = if index < positional_param_count {
                python_call_argument(call, index, &param)
            } else {
                call.keywords
                    .iter()
                    .find(|keyword| {
                        keyword.arg.as_ref().map(|name| name.as_str()) == Some(param.as_str())
                    })
                    .map(|keyword| &keyword.value)
            };
            if let Some(Expr::Name(receiver)) = argument {
                self.track_instance_attr_rebinding(receiver.id.as_str(), &attr);
                let propagated = (receiver.id.to_string(), attr);
                if caller_params.contains(&propagated.0)
                    && let Some(capture) = self.capture.as_mut()
                    && !capture.parameter_attr_writes.contains(&propagated)
                {
                    capture.parameter_attr_writes.push(propagated);
                }
            }
        }
    }

    /// Connect the arguments `call` binds to the effects, or the stdout, the
    /// summary just applied takes its parameters into. Inside a summary the
    /// arguments are read like any consumed argument; on the plan they are
    /// walked after the call, so the consumers wait for `flow_call`.
    fn bind_param_flows(&mut self, name: &str, call: &ast::ExprCall) {
        let arguments = call_arguments(call);
        let mut consumers = Vec::new();
        // The names the callee reads from an enclosing scope, which hold
        // their value when the call runs.
        let mut free = Vec::new();
        for (param, consumer) in std::mem::take(&mut self.applied_param_flows) {
            match self.bound_argument(name, call, &param) {
                PythonBoundArgument::Index(index) => consumers.push((index, consumer)),
                PythonBoundArgument::Free => free.push((param, consumer)),
                // A parameter the call leaves out holds what its default
                // did when the `def` ran.
                PythonBoundArgument::Default(default) => {
                    free.push((parameter_default_origin(&default), consumer));
                }
                PythonBoundArgument::Unknown | PythonBoundArgument::Missing => {}
            }
        }
        if self.capture.is_none() {
            for (origin, consumer) in free {
                if let Some(producer) = self.free_producer(&origin) {
                    self.wire_consumer(call, consumer, &[producer]);
                }
            }
            self.argument_consumers = (!consumers.is_empty()).then_some((call.range, consumers));
            return;
        }
        for (index, consumer) in consumers {
            self.capture_consumers(&[arguments[index]], vec![consumer]);
        }
        for (name, consumer) in free {
            self.capture_held_consumer(&name, consumer);
        }
    }

    pub(super) fn apply_local_root(&mut self, name: &str) {
        let span = self
            .defs
            .iter()
            .find(|def| def.name == name)
            .and_then(|def| def.body.first())
            .map(Ranged::range)
            .unwrap_or_default();
        self.apply_local_arguments(name, &[], span);
    }

    pub(super) fn apply_local_arguments(
        &mut self,
        name: &str,
        arguments: &[ValueArgument],
        span: TextRange,
    ) {
        self.ensure_callable_summary(name);
        let Some(summary) = self.summaries.get(name) else {
            return;
        };
        let bindings = bind_arguments(&summary.params, arguments);
        self.apply_summary(name, &bindings, span);
        self.finish_logging_functions(span);
    }

    pub(super) fn apply_context_method(
        &mut self,
        class: &str,
        method: &str,
        receiver: &SemanticValue,
        span: TextRange,
    ) -> Option<ResourceExpr> {
        let name = format!("{class}.{method}");
        self.ensure_callable_summary(&name);
        let def = self.defs.iter().find(|def| def.name == name)?;
        let mut bindings = self.bind_with_defaults(
            &def.params,
            def.positional_param_count,
            &def.param_defaults,
            &[],
            true,
            true,
        );
        self.bind_receiver_attrs(class, receiver, None, &mut bindings);
        let returned = self
            .summaries
            .get(&name)
            .and_then(|summary| summary.returns.as_ref())
            .map(|returns| {
                substitute_value(returns, &bindings, self.nest.limits.value_limits())
                    .lower_resource()
            });
        self.apply_summary(&name, &bindings, span);
        returned
    }

    pub(super) fn apply_summary(
        &mut self,
        name: &str,
        bindings: &std::collections::HashMap<String, SemanticValue>,
        span: TextRange,
    ) {
        self.ensure_callable_summary(name);
        self.apply_call_binding_access(name);
        self.invalidate_shared_vars(true);
        let imported = self.imported_summaries.get(name).cloned();
        let Some((summary, spawns)) = self
            .summaries
            .get(name)
            .cloned()
            .map(|summary| {
                let spawns = self.spawn_summaries.get(name).cloned().unwrap_or_default();
                (summary, spawns)
            })
            .or_else(|| {
                imported
                    .as_ref()
                    .map(|function| (function.summary.clone(), function.spawns.clone()))
            })
        else {
            return;
        };
        if self.capture.is_none() {
            self.entered_callables = true;
        }
        let node = self.span_node(span);
        // Slots this call site's copies landed in, so the callee's recorded
        // transfer pairings survive substitution and nesting.
        let mut slots: Vec<Option<u32>> = Vec::with_capacity(summary.effects.len());
        for (index, effect) in summary.effects.iter().enumerate() {
            let mut specialized = effect.clone();
            if let Some(condition) = &mut specialized.condition {
                condition.rebind(
                    &self
                        .condition_source
                        .call_site(&(u32::from(span.start()), u32::from(span.end()))),
                );
            }
            specialized.condition = effinterp_proto::Condition::compose(
                specialized.condition.iter().chain(
                    self.builder
                        .condition_since(self.capture_condition_depth)
                        .iter(),
                ),
            );
            let mut visited = 0;
            let value = crate::substitute_value_counted(
                &SemanticValue::from(&effect.resource),
                bindings,
                self.nest.limits.value_limits(),
                &mut visited,
            );
            if !self.charge_steps(visited, (u32::from(span.start()), u32::from(span.end()))) {
                self.node_budget_hit = true;
                return;
            }
            // Keep network joins neutral while one function summary is folded
            // into another; the outer call site supplies the final URL anchor.
            if self.capture.is_some()
                && self.current_function.is_some()
                && specialized.operation.domain() == "network"
                && matches!(&value.kind, SemanticValueKind::Join(_))
            {
                specialized.resource = value.lower_resource();
            } else {
                crate::lower_effect_value(&mut specialized, &value);
            }
            specialized.provenance = vec![node];
            if self
                .capture
                .as_ref()
                .is_some_and(|cap| cap.effects.len() >= MAX_SUMMARY_EFFECTS)
            {
                self.summary_effect_dropped(&[specialized.operation.domain()], Some(node));
                slots.push(None);
                continue;
            }
            if self.capture.is_some()
                && !crate::nest::charge_analysis_bytes(
                    self.builder,
                    self.nest.budget,
                    crate::limits::retained_bytes(&specialized),
                    Some((span.start().into(), span.end().into())),
                )
            {
                return;
            }
            let source = imported
                .as_ref()
                .map(|function| &function.source)
                .or_else(|| self.summary_effect_sources.get(name)?.get(&index));
            match self.capture.as_mut() {
                Some(cap) => {
                    if let Some(source) = source {
                        cap.effect_sources.insert(cap.effects.len(), source.clone());
                    }
                    cap.effects.push(specialized);
                    cap.effect_models.push(
                        summary
                            .effect_models
                            .get(index)
                            .cloned()
                            .unwrap_or_default(),
                    );
                    slots.push(Some(cap.effects.len() as u32 - 1));
                }
                None => {
                    if let Some(source) = source {
                        specialized
                            .provenance
                            .push(self.builder.node((**source).clone(), &[node]));
                    }
                    // The call site is where the host environment applies, as
                    // for an effect emitted directly: `$HOME` passed into a
                    // function resolves exactly as `~` written at the call.
                    // A relative path passed in likewise names a file under
                    // the call site's cwd.
                    if specialized.operation.domain() == "filesystem" {
                        if let Some(cwd) = &self.cwd
                            && fs_resource_uses_cwd(&specialized.resource)
                        {
                            let cwd = std::collections::HashMap::from([(
                                "cwd".to_string(),
                                resolve_fs_path(cwd, None),
                            )]);
                            specialized.resource = normalize_resource(
                                substitute_resource_expr(&specialized.resource, &cwd),
                                PathPlatform::Posix,
                            );
                            specialized.provenance.extend(self.cwd_node);
                        }
                        specialized.resource = self.resolve_host_path(
                            specialized.resource.clone(),
                            &mut specialized.provenance,
                        );
                    }
                    if specialized.operation.as_str() == "environment.write" {
                        self.note_environment_write(&specialized.resource, &specialized.attributes);
                    }
                    for model in summary.effect_models.get(index).into_iter().flatten() {
                        let application = self.builder.node(
                            ProvenanceKind::ModelApplication {
                                model: model.clone(),
                            },
                            &[node],
                        );
                        specialized.provenance.push(application);
                    }
                    slots.push(self.builder.effect(specialized));
                }
            }
        }
        self.apply_logging_function(name, span, &slots);
        for binding in &summary.transfers {
            let (Some(Some(source)), Some(Some(destination))) = (
                slots.get(binding.source as usize),
                slots.get(binding.destination as usize),
            ) else {
                continue;
            };
            self.record_transfer(Some(*source), Some(*destination));
        }
        // What the callee prints reaches this program's stdout too.
        let printed = self
            .summary_stdout
            .get(name)
            .into_iter()
            .flatten()
            .filter_map(|slot| slots.get(*slot as usize).copied().flatten())
            .collect::<Vec<_>>();
        match self.capture.as_mut() {
            Some(capture) => {
                capture.stdout.extend(printed);
                capture.stdout.sort_unstable();
                capture.stdout.dedup();
            }
            None => {
                self.mark_printed_environment_reads(&printed);
                crate::flow::effects_to_stdout(
                    self.builder,
                    printed,
                    effinterp_proto::CausalAssurance::Conservative,
                    vec![node],
                )
            }
        }
        // A value the callee passes from one of its effects to another
        // flows between this call site's copies of them.
        let flows = self
            .summary_flows
            .get(name)
            .into_iter()
            .flatten()
            .filter_map(|(producer, consumer)| {
                Some((
                    slots.get(*producer as usize).copied().flatten()?,
                    slots.get(*consumer as usize).copied().flatten()?,
                ))
            })
            .collect::<Vec<_>>();
        self.applied_param_flows = self
            .summary_param_flows
            .get(name)
            .into_iter()
            .flatten()
            .filter_map(|(param, consumer)| {
                let consumer = match consumer {
                    Some(slot) => Some(slots.get(*slot as usize).copied().flatten()?),
                    None => None,
                };
                Some((param.clone(), consumer))
            })
            .collect();
        self.applied_writes = self
            .summary_writes
            .get(name)
            .into_iter()
            .flatten()
            .map(|write| super::summary_capture::SummaryWrite {
                effects: write
                    .effects
                    .iter()
                    .filter_map(|slot| slots.get(*slot as usize).copied().flatten())
                    .collect(),
                ..write.clone()
            })
            .collect();
        match self.capture.as_mut() {
            Some(capture) => capture.flows.extend(flows),
            None => {
                for (producer, consumer) in flows {
                    let producer = self.stage_writer.value_stage(node, vec![producer]);
                    let consumer = self.stage_writer.value_stage(node, vec![consumer]);
                    self.stage_writer.add_edge(producer, consumer, 0);
                }
            }
        }
        // What the callee returns is the value of this call, for the caller
        // that binds or prints it.
        let returned = self
            .summary_returns
            .get(name)
            .into_iter()
            .flatten()
            .map(|site| CallReturn {
                callee: name.to_string(),
                site: ReturnSite {
                    effects: site
                        .effects
                        .iter()
                        .filter_map(|slot| slots.get(*slot as usize).copied().flatten())
                        .collect(),
                    ..site.clone()
                },
            })
            .collect::<Vec<_>>();
        if !returned.is_empty() {
            let call_returns = match self.capture.as_mut() {
                Some(capture) => &mut capture.call_returns,
                None => &mut self.call_returns,
            };
            call_returns.entry(span).or_default().extend(returned);
        }
        // A summary still converging in a recursive group proves nothing yet.
        let application = match self.summary_requirements.get(name) {
            Some(requirements)
                if !self.summary_in_progress.contains(name)
                    && !self.summary_cycles.contains(name) =>
            {
                SiteFacts::call(requirements, |fact| match fact {
                    ControlFact::Effect(index) => slots
                        .get(index as usize)
                        .copied()
                        .flatten()
                        .map(ControlFact::Effect),
                    ControlFact::Call(_) | ControlFact::CallSuccess(_) => None,
                })
            }
            _ => SiteFacts::unknown(),
        };
        self.control_applications.push(application);
        let source_spans = self.summary_spans.get(name).cloned().unwrap_or_default();
        for boundary in &summary.boundaries {
            if self.capture.as_ref().is_some_and(|cap| {
                cap.boundaries.iter().any(|old| {
                    old.reason == boundary.reason
                        && old.limit == boundary.limit
                        && old.callee == boundary.callee
                        && old.detail == boundary.detail
                })
            }) {
                continue;
            }
            let mut b = boundary.clone();
            if b.reason == BoundaryReason::CROSS_MODULE
                && let Some(resource) = &b.affected_resource
            {
                let specialized = crate::substitute_value(
                    &SemanticValue::from(resource),
                    bindings,
                    self.nest.limits.value_limits(),
                )
                .lower_resource();
                if specialized != *resource
                    && let Some(path) = python_plugin_path_pattern(&specialized)
                {
                    b.detail = Some(format!(
                        "{}; recovered path {path}",
                        b.detail
                            .as_deref()
                            .unwrap_or_default()
                            .split("; recovered path ")
                            .next()
                            .unwrap_or_default()
                    ));
                }
                b.affected_resource = Some(specialized);
            }
            b.provenance = vec![node];
            for reference in &boundary.provenance {
                if let Some(span) = source_spans.get(reference.0 as usize) {
                    b.provenance.push(self.span_node(*span));
                }
            }
            self.out_boundary(b);
        }
        for (domain, level) in &summary.coverage {
            self.out_coverage(domain.clone(), *level);
        }
        for spawn in spawns {
            self.apply_deferred_spawn(spawn, bindings, node, span);
        }
    }
}

/// The argument a call binds to one parameter of a same-file callable.
pub(super) enum PythonBoundArgument {
    /// The call's argument at this position among its positional and then
    /// keyword arguments.
    Index(usize),
    Default(Rc<Expr>),
    /// Unpacked arguments may bind it.
    Unknown,
    Missing,
    /// Not a parameter: the origin of a name the callable reads from an
    /// enclosing scope, which holds its value when the call runs.
    Free,
}

/// A call's positional arguments, then its keyword values.
pub(super) fn call_arguments(call: &ast::ExprCall) -> Vec<&Expr> {
    call.args
        .iter()
        .chain(call.keywords.iter().map(|keyword| &keyword.value))
        .collect()
}

pub(super) fn bind_python_arguments(
    params: &[String],
    positional_param_count: usize,
    arguments: &[ValueArgument],
) -> std::collections::HashMap<String, SemanticValue> {
    let arguments: Vec<_> = arguments
        .iter()
        .filter(|argument| argument.name.is_some() || argument.index < positional_param_count)
        .cloned()
        .collect();
    bind_arguments(params, &arguments)
}

impl PythonWalker<'_, '_> {
    /// The argument `call` binds to `param` of the same-file `callee`.
    /// An unpacked argument that could supply the parameter makes its binding unknown.
    pub(super) fn bound_argument(
        &self,
        callee: &str,
        call: &ast::ExprCall,
        param: &str,
    ) -> PythonBoundArgument {
        if free_origin_parts(param).is_some() {
            return PythonBoundArgument::Free;
        }
        let Some(def) = self.defs.iter().find(|def| def.name == callee) else {
            return PythonBoundArgument::Unknown;
        };
        let Some(position) = def.params.iter().position(|name| name == param) else {
            return PythonBoundArgument::Unknown;
        };
        if position < def.positional_param_count {
            let unpacked = call
                .args
                .iter()
                .take(position + 1)
                .any(|argument| matches!(argument, Expr::Starred(_)));
            if unpacked {
                return PythonBoundArgument::Unknown;
            }
            if position < call.args.len() {
                return PythonBoundArgument::Index(position);
            }
        }
        if let Some(index) = call
            .keywords
            .iter()
            .position(|keyword| keyword.arg.as_deref() == Some(param))
        {
            return PythonBoundArgument::Index(call.args.len() + index);
        }
        if call.keywords.iter().any(|keyword| keyword.arg.is_none())
            || call
                .args
                .iter()
                .any(|argument| matches!(argument, Expr::Starred(_)))
        {
            return PythonBoundArgument::Unknown;
        }
        match def.param_defaults.get(position).cloned().flatten() {
            Some(default) => PythonBoundArgument::Default(default),
            None => PythonBoundArgument::Missing,
        }
    }

    pub(super) fn call_return_resource(&self, call: &ast::ExprCall) -> Option<ResourceExpr> {
        let name = self.local_callee(&call.func)?;
        let summary = self.summaries.get(&name)?;
        let returns = summary.returns.as_ref()?;
        let bindings = self.call_bindings(&name, call);
        Some(substitute_value(returns, &bindings, self.nest.limits.value_limits()).lower_resource())
    }

    pub(super) fn call_bindings(
        &self,
        name: &str,
        call: &ast::ExprCall,
    ) -> std::collections::HashMap<String, SemanticValue> {
        let Some(def) = self.defs.iter().find(|def| def.name == name) else {
            return std::collections::HashMap::new();
        };
        let mut arguments = self.resolved_value_args_of(call);
        for argument in &mut arguments {
            if let Some(resource) = pathlib_object_resource(&argument.value) {
                argument.value = SemanticValue::from(resource);
            }
        }
        let mut bindings = self.bind_with_defaults(
            &def.params,
            def.positional_param_count,
            &def.param_defaults,
            &arguments,
            !call
                .args
                .iter()
                .any(|argument| matches!(argument, Expr::Starred(_))),
            !call.keywords.iter().any(|keyword| keyword.arg.is_none()),
        );
        overlay_sequence_bindings(&mut bindings, &def.params, call, self);
        let Some(owner) = def.owner.as_deref() else {
            return bindings;
        };
        let invalidated_attrs = match call.func.as_ref() {
            Expr::Attribute(method) => match method.value.as_ref() {
                Expr::Name(receiver) => self.invalidated_instance_attrs(receiver.id.as_str()),
                _ => None,
            },
            _ => None,
        };
        let receiver = match call.func.as_ref() {
            Expr::Attribute(method) => self.instance_value(&method.value),
            _ if callee_written(&call.func).as_deref() == Some(owner) => self.ctor_class(call),
            _ => None,
        };
        if let Some(receiver) = receiver {
            self.bind_receiver_attrs(owner, &receiver, invalidated_attrs.as_ref(), &mut bindings);
        }
        bindings
    }

    fn bind_receiver_attrs(
        &self,
        owner: &str,
        receiver: &SemanticValue,
        invalidated_attrs: Option<&HashSet<String>>,
        bindings: &mut std::collections::HashMap<String, SemanticValue>,
    ) {
        let Some(ObjectIdentity::Class { constructor, .. }) =
            receiver.as_object().map(|object| &object.identity)
        else {
            return;
        };
        let Some(init) = self.defs.iter().find(|candidate| candidate.name == owner) else {
            return;
        };
        let mut init_bindings = self.bind_with_defaults(
            &init.params,
            init.positional_param_count,
            &init.param_defaults,
            constructor,
            true,
            true,
        );
        for value in init_bindings.values_mut() {
            if let Some(resource) = pathlib_object_resource(value) {
                *value = SemanticValue::from(resource);
            }
        }
        let mut module_consts = self.consts.clone();
        for param in &init.params {
            module_consts.remove(param);
        }
        for attr in self.attr_values.iter().filter(|attribute| {
            attribute.owner == owner
                && invalidated_attrs.is_none_or(|attrs| !attrs.contains(&attribute.attr))
        }) {
            let resource = resolve::fs_resource(
                &attr.value,
                &self.imports,
                self.cwd.as_deref(),
                (!self.fact_file.is_empty()).then_some(self.fact_file.as_str()),
                &self.path_vars,
            );
            let value = SemanticValue::from(
                self.lower_fs_literal(substitute_resource_expr(&resource, &module_consts)),
            );
            let value = substitute_value(&value, &init_bindings, self.nest.limits.value_limits());
            if !matches!(value.kind, SemanticValueKind::Unresolved { .. }) {
                bindings.insert(format!("self.{}", attr.attr), value);
            }
        }
    }

    fn bind_with_defaults(
        &self,
        params: &[String],
        positional_param_count: usize,
        defaults: &[Option<Rc<Expr>>],
        arguments: &[ValueArgument],
        apply_positional_defaults: bool,
        apply_keyword_defaults: bool,
    ) -> std::collections::HashMap<String, SemanticValue> {
        let mut bindings = bind_python_arguments(params, positional_param_count, arguments);
        for (index, (param, default)) in params.iter().zip(defaults).enumerate() {
            if bindings.contains_key(param) {
                continue;
            }
            if !apply_keyword_defaults
                || (!apply_positional_defaults && index < positional_param_count)
            {
                continue;
            }
            let Some(default) = default else { continue };
            let value = self.module_value(default);
            if !matches!(value.kind, SemanticValueKind::Unresolved { .. }) {
                bindings.insert(param.clone(), value);
            }
        }
        bindings
    }

    fn module_value(&self, expr: &Expr) -> SemanticValue {
        let resource = resolve::fs_resource(
            expr,
            &self.imports,
            self.cwd.as_deref(),
            (!self.fact_file.is_empty()).then_some(self.fact_file.as_str()),
            &self.path_vars,
        );
        SemanticValue::from(
            self.lower_fs_literal(substitute_resource_expr(&resource, &self.consts)),
        )
    }
}
