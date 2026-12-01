//! Python summary value flow connects scope-local effect slots and parameter origins.

use rustpython_parser::ast::{self, Expr};

use crate::python::PythonWalker;
use crate::python::summary_application::call_arguments;
use crate::python::summary_capture::{PendingFlow, PendingSource, PythonSummaryCapture};
use crate::python::text_flow::{ValueSpine, value_spine};

impl PythonWalker<'_, '_> {
    /// Walk an expression inside a function being summarized, returning the
    /// body's effects whose bytes its value carries: those of the calls on its
    /// value spine (see [`value_spine`]) and of the locals it names.
    pub(in crate::python) fn capture_value(&mut self, expr: &Expr) -> Vec<u32> {
        let before = self
            .capture
            .as_ref()
            .map_or(0, |capture| capture.effects.len());
        self.walk_expr(expr);
        self.carried_effects(expr, before)
    }

    /// The captured effects from slot `before` on, plus the effects held by
    /// the locals it names, whose bytes the already walked `expr` carries.
    pub(in crate::python) fn carried_effects(&self, expr: &Expr, before: usize) -> Vec<u32> {
        let mut spine = ValueSpine::default();
        self.spine(expr, &mut spine);
        let Some(capture) = self.capture.as_ref() else {
            return Vec::new();
        };
        let mut effects = (before..capture.effects.len())
            .filter(|&slot| {
                capture.effects[slot].provenance.iter().any(|reference| {
                    capture
                        .source_spans
                        .get(reference.0 as usize)
                        .is_some_and(|span| spine.spans.contains(span))
                })
            })
            .map(|slot| slot as u32)
            .collect::<Vec<_>>();
        for name in spine.names {
            effects.extend(capture.print_vars.get(name).into_iter().flatten());
        }
        for (name, key) in &spine.elements {
            effects.extend(capture.element_effects(name, key));
        }
        for call in spine.locals {
            let arguments = call_arguments(call);
            for returned in capture.call_returns.get(&call.range).into_iter().flatten() {
                if !self.return_feasible(returned, call) {
                    continue;
                }
                effects.extend(&returned.site.effects);
                for index in self.returned_arguments(returned, call) {
                    effects.extend(self.carried_effects(arguments[index], 0));
                }
                for origin in self.returned_free(returned) {
                    effects.extend(self.captured_free_value(capture, origin).0);
                }
            }
        }
        effects
    }

    /// The parameters whose argument a returned or assigned `value` passes
    /// on, through the locals still holding it and the same-file calls that
    /// return their own argument.
    pub(in crate::python) fn returned_params(&self, value: &Expr) -> Vec<String> {
        let Some(capture) = self.capture.as_ref() else {
            return Vec::new();
        };
        let mut spine = ValueSpine::default();
        self.spine(value, &mut spine);
        let mut params = spine
            .names
            .iter()
            .chain(spine.elements.iter().map(|(name, _)| name))
            .filter_map(|name| capture.params.get(*name))
            .flatten()
            .cloned()
            .collect::<Vec<_>>();
        for call in spine.locals {
            let arguments = call_arguments(call);
            for returned in capture.call_returns.get(&call.range).into_iter().flatten() {
                if !self.return_feasible(returned, call) {
                    continue;
                }
                for index in self.returned_arguments(returned, call) {
                    params.extend(self.returned_params(arguments[index]));
                }
                for origin in self.returned_free(returned) {
                    params.extend(self.captured_free_value(capture, origin).1);
                }
            }
        }
        params.sort_unstable();
        params.dedup();
        params
    }

    /// Record that the effects a call in a summarized body emitted from
    /// slot `before` on consume what its arguments carry, as `wire_args` does
    /// on the plan. A same-file callee's effects take its arguments only
    /// through its own summary, and `exec`/`eval` run only their source.
    pub(in crate::python) fn capture_consumed(&mut self, call: &ast::ExprCall, before: usize) {
        if self.is_local_callable(&call.func) {
            return;
        }
        let callee = self.imports.resolve_callee(&call.func);
        let arguments = match callee.as_deref() {
            Some("exec" | "eval") => call.args.iter().take(1).collect(),
            _ => call_arguments(call),
        };
        let after = self
            .capture
            .as_ref()
            .map_or(0, |capture| capture.effects.len());
        self.capture_consumers(
            &arguments,
            (before as u32..after as u32).map(Some).collect(),
        );
    }

    /// Record that the summarized body's `consumers`, effect slots or the
    /// program's stdout (`None`), take what `arguments` carry.
    pub(in crate::python) fn capture_consumers(
        &mut self,
        arguments: &[&Expr],
        consumers: Vec<Option<u32>>,
    ) {
        let source = self.pending_source(arguments);
        if consumers.is_empty() || source.is_empty() {
            return;
        }
        if let Some(capture) = self.capture.as_mut() {
            capture
                .pending_flows
                .push(PendingFlow { consumers, source });
        }
    }

    /// Record that a summarized body's `consumer`, an effect slot or the
    /// program's stdout (`None`), takes what the body holds now for a
    /// callee's free `origin`.
    pub(in crate::python) fn capture_held_consumer(&mut self, origin: &str, consumer: Option<u32>) {
        let Some(capture) = self.capture.as_ref() else {
            return;
        };
        let (held, params) = self.captured_free_value(capture, origin);
        let source = PendingSource {
            held,
            params,
            ..PendingSource::default()
        };
        if !source.is_empty()
            && let Some(capture) = self.capture.as_mut()
        {
            capture.pending_flows.push(PendingFlow {
                consumers: vec![consumer],
                source,
            });
        }
    }

    /// Turn each pending call of the summarized body into flows from what
    /// its arguments carry to what consumes them.
    pub(in crate::python) fn resolve_pending_flows(&mut self) {
        let Some(mut capture) = self.capture.take() else {
            return;
        };
        for pending in std::mem::take(&mut capture.pending_flows) {
            let (producers, params) = self.resolve_source(&capture, &pending.source);
            for consumer in pending.consumers {
                match consumer {
                    Some(slot) => capture.flows.extend(
                        producers
                            .iter()
                            .filter(|producer| **producer != slot)
                            .map(|producer| (*producer, slot)),
                    ),
                    None => capture.stdout.extend(&producers),
                }
                capture
                    .param_flows
                    .extend(params.iter().map(|param| (param.clone(), consumer)));
            }
        }
        capture.flows.sort_unstable();
        capture.flows.dedup();
        capture.param_flows.sort_unstable();
        capture.param_flows.dedup();
        capture.stdout.sort_unstable();
        capture.stdout.dedup();
        self.capture = Some(capture);
    }

    fn spine<'e>(&self, expr: &'e Expr, out: &mut ValueSpine<'e>) {
        value_spine(
            expr,
            &|func| self.is_local_callable(func),
            &|func| self.imports.resolve_callee(func),
            out,
        );
    }

    /// What not yet walked `values` of a summarized body carry: the effects
    /// and parameter origins of the locals they name now, and the calls
    /// whose effects exist only once the walk reaches them.
    fn pending_source(&self, values: &[&Expr]) -> PendingSource {
        let mut spine = ValueSpine::default();
        for value in values {
            self.spine(value, &mut spine);
        }
        let Some(capture) = self.capture.as_ref() else {
            return PendingSource::default();
        };
        let mut held = Vec::new();
        let mut params = Vec::new();
        for name in &spine.names {
            held.extend(capture.print_vars.get(*name).into_iter().flatten());
        }
        for (name, key) in &spine.elements {
            held.extend(capture.element_effects(name, key));
        }
        for name in spine
            .names
            .iter()
            .chain(spine.elements.iter().map(|(name, _)| name))
        {
            params.extend(capture.params.get(*name).into_iter().flatten().cloned());
        }
        PendingSource {
            held,
            params,
            spans: spine.spans,
            locals: spine
                .locals
                .into_iter()
                .map(|call| {
                    let arguments = call_arguments(call)
                        .into_iter()
                        .map(|argument| self.pending_source(&[argument]))
                        .collect();
                    (call.clone(), arguments)
                })
                .collect(),
        }
    }

    /// The effects and parameters a pending source carries now that the
    /// body is walked: a same-file call passes on what its feasible returns
    /// read and what the arguments they return carry.
    fn resolve_source(
        &self,
        capture: &PythonSummaryCapture,
        source: &PendingSource,
    ) -> (Vec<u32>, Vec<String>) {
        let mut effects = source.held.clone();
        let mut params = source.params.clone();
        effects.extend((0..capture.effects.len() as u32).filter(|&slot| {
            capture.effects[slot as usize]
                .provenance
                .iter()
                .any(|reference| {
                    capture
                        .source_spans
                        .get(reference.0 as usize)
                        .is_some_and(|span| source.spans.contains(span))
                })
        }));
        for (call, arguments) in &source.locals {
            for returned in capture.call_returns.get(&call.range).into_iter().flatten() {
                if !self.return_feasible(returned, call) {
                    continue;
                }
                effects.extend(&returned.site.effects);
                for index in self.returned_arguments(returned, call) {
                    if let Some(argument) = arguments.get(index) {
                        let (passed, origins) = self.resolve_source(capture, argument);
                        effects.extend(passed);
                        params.extend(origins);
                    }
                }
                // A returned free name is read as the body leaves it.
                for origin in self.returned_free(returned) {
                    let (held, passed) = self.captured_free_value(capture, origin);
                    effects.extend(held);
                    params.extend(passed);
                }
            }
        }
        (effects, params)
    }
}
