//! Python call flow wires plan stages in the walk's evaluation order.

use rustpython_parser::ast::{self, Expr};

use super::container_values::written_container;
use crate::python::call_resolution::python_call_argument;
use crate::python::summary_application::call_arguments;
use crate::python::text_flow::text_call_parts;
use crate::python::{PythonWalker, model};

impl PythonWalker<'_, '_> {
    /// Walk a call, creating a stage for the effects it produces and wiring
    /// def-use edges from its tracked arguments.
    pub(super) fn flow_call(&mut self, call: &ast::ExprCall) -> Option<usize> {
        if !self.charge(call.range) {
            return None;
        }
        let result = self.flow_call_inner(call);
        let before = self.builder.effects_len();
        self.finish_logging_call(call);
        result.or_else(|| self.new_stage(call.range, before, self.builder.effects_len()))
    }

    fn flow_call_inner(&mut self, call: &ast::ExprCall) -> Option<usize> {
        if matches!(
            self.modeled_value(&Expr::Call(call.clone())),
            Some(model::PythonModeledValue::Request { .. })
        ) {
            self.call(call);
            let mut producers = Vec::new();
            for argument in call
                .args
                .iter()
                .chain(call.keywords.iter().map(|kw| &kw.value))
            {
                self.collect_flow_producers(argument, &mut producers);
            }
            if producers.len() <= 1 {
                return producers.first().copied();
            }
            let node = self.span_node(call.range);
            let stage = self.stage_writer.join_values(node, &producers);
            return Some(stage);
        }
        if let Expr::Attribute(attribute) = call.func.as_ref()
            && attribute.attr.as_str() == "__await__"
        {
            self.call(call);
            self.walk_deferred(&attribute.value);
            for argument in &call.args {
                self.walk_expr(argument);
            }
            for keyword in &call.keywords {
                self.walk_expr(&keyword.value);
            }
            return None;
        }
        if self.deferred_consumer(call) {
            self.call(call);
            self.walk_consumed_arguments(call);
            return None;
        }
        // A code object compiled from runtime source carries that source to
        // the `exec`/`eval` that runs it. Only the source is code; the filename
        // and options are not.
        let callee = self.imports.resolve_callee(&call.func);
        if callee.as_deref() == Some("compile") {
            self.call(call);
            let source = python_call_argument(call, 0, "source");
            let mut producer = None;
            for argument in call
                .args
                .iter()
                .chain(call.keywords.iter().map(|keyword| &keyword.value))
            {
                let stage = self.flow_expr(argument);
                if source.is_some_and(|source| std::ptr::eq(source, argument)) {
                    producer = stage;
                }
            }
            return producer;
        }
        // `exec`/`eval` run only their source argument (positional-only);
        // values passed in globals or locals are data the code may read, not
        // code, so they are walked without reaching the execution.
        if matches!(callee.as_deref(), Some("exec" | "eval")) {
            let before = self.builder.effects_len();
            self.call(call);
            let after = self.builder.effects_len();
            self.walk_expr(&call.func);
            let stage = self.new_stage(call.range, before, after);
            let source = call.args.first();
            for argument in call
                .args
                .iter()
                .chain(call.keywords.iter().map(|keyword| &keyword.value))
            {
                let mut producers = Vec::new();
                self.collect_flow_producers(argument, &mut producers);
                if let Some(stage) = stage
                    && source.is_some_and(|source| std::ptr::eq(source, argument))
                {
                    for producer in producers {
                        self.stage_writer.add_edge(producer, stage, 0);
                    }
                }
            }
            return stage;
        }
        // A method/attribute call whose receiver is itself a call is either a
        // modeled leaf (`pathlib.Path(p).read_text()`,
        // `requests.Session().get(u)` — `call()` emits the effect) or a
        // pass-through wrapper (`open(p).read()`) whose producer is the
        // receiver call. A local class constructor must execute before its
        // method even when both calls produce effects.
        if let Expr::Attribute(attr) = call.func.as_ref()
            && matches!(attr.value.as_ref(), Expr::Call(_))
        {
            let local_constructor_receiver = self.local_callee(&call.func).is_some();
            if local_constructor_receiver {
                self.flow_expr(&attr.value);
            }
            let before = self.builder.effects_len();
            self.call(call);
            let after = self.builder.effects_len();
            // `Loader().fill(d)`: a local method's writes need the
            // producers its arguments carry.
            let writes = self.take_pending_writes(call);
            if after > before {
                let stage = self.new_stage(call.range, before, after);
                let Some((callee, writes)) = writes else {
                    self.wire_args(call, stage);
                    return stage;
                };
                let arguments = self.argument_producers(call);
                if let Some(stage) = stage {
                    for (index, producers) in arguments.iter().enumerate() {
                        for producer in producers {
                            self.stage_writer.add_edge(*producer, stage, index as u32);
                        }
                    }
                }
                self.apply_writes(&callee, call, &arguments, writes);
                return stage;
            }
            // Wrapper: the value flows from the receiver call.
            let producer = if local_constructor_receiver {
                None
            } else {
                self.flow_expr(attr.value.as_ref())
            };
            let arguments = self.argument_producers(call);
            if let Some((callee, writes)) = writes {
                self.apply_writes(&callee, call, &arguments, writes);
            }
            return producer;
        }
        // A call into a local user function composes that function's effects at
        // this site. Its value is only what its summary returns (the function
        // may read a file yet return something unrelated), and its arguments
        // are not wired.
        let is_local_fn = self.is_local_fn(&call.func);
        // An ordinary call: it may itself produce effects (a stage) and may
        // consume tracked variables through its arguments.
        let before = self.builder.effects_len();
        self.call(call);
        let after = self.builder.effects_len();
        // What this call's summary takes its parameters into, held here
        // because a same-file call among the arguments leaves its own.
        let consumers = self
            .argument_consumers
            .take()
            .filter(|(range, _)| *range == call.range)
            .map(|(_, consumers)| consumers)
            .unwrap_or_default();
        let writes = self.take_pending_writes(call);
        // Walk the callee's own subexpressions for effect parity (never a
        // producer here — the receiver-is-call shape is handled above).
        self.walk_expr(&call.func);
        if is_local_fn {
            // Still walk arguments for nested effects; they reach the value
            // only through a returned parameter.
            let arguments = self.argument_producers(call);
            self.wire_argument_consumers(call, &arguments, consumers);
            let value = self.call_value(call, &arguments);
            if let Some((callee, writes)) = writes {
                self.apply_writes(&callee, call, &arguments, writes);
            }
            return value;
        }
        let stage = self.new_stage(call.range, before, after);
        // An effect-free text transformation carries its receiver and
        // arguments: `key.strip()`, `"{}".format(key)`, `str(key)`.
        if stage.is_none()
            && !self.is_local_callable(&call.func)
            && let Some(parts) = text_call_parts(call, &|func| self.imports.resolve_callee(func))
        {
            let mut producers = Vec::new();
            // The receiver was walked with the callee above; only a name it
            // holds is read again.
            if callee.is_none()
                && let Expr::Attribute(attribute) = call.func.as_ref()
                && let Expr::Name(name) = attribute.value.as_ref()
                && let Some(producer) = self.flow_vars.get(name.id.as_str())
            {
                producers.push(*producer);
            }
            for argument in call
                .args
                .iter()
                .chain(call.keywords.iter().map(|keyword| &keyword.value))
            {
                // An argument a literal `format` template never uses is
                // walked for its effects only.
                if parts.iter().any(|part| std::ptr::eq(*part, argument)) {
                    self.collect_flow_producers(argument, &mut producers);
                } else {
                    self.walk_expr(argument);
                }
            }
            return self.joined_value(call.range, &producers);
        }
        // `box.append(key)` adds what its arguments carry to what `box`
        // holds.
        if stage.is_none()
            && !self.is_local_callable(&call.func)
            && let Some(name) = written_container(call)
        {
            let mut producers = Vec::new();
            for argument in call_arguments(call) {
                self.collect_flow_producers(argument, &mut producers);
            }
            self.flow_accumulate(name, call.range, producers);
            return None;
        }
        // A local method's effects consume its arguments, and its value may
        // also be an argument it returns.
        if self.is_local_callable(&call.func) {
            let arguments = self.argument_producers(call);
            self.wire_argument_consumers(call, &arguments, consumers);
            if let Some(stage) = stage {
                for (index, producers) in arguments.iter().enumerate() {
                    for producer in producers {
                        self.stage_writer.add_edge(*producer, stage, index as u32);
                    }
                }
            }
            let returned = self.call_value(call, &arguments);
            if let Some((callee, writes)) = writes {
                self.apply_writes(&callee, call, &arguments, writes);
            }
            return match (stage, returned) {
                (Some(stage), Some(returned)) => {
                    let node = self.span_node(call.range);
                    Some(self.stage_writer.join_values(node, &[stage, returned]))
                }
                (stage, returned) => stage.or(returned),
            };
        }
        if stage.is_none()
            && let Some(emitted) = self.stdout_values(call)
        {
            let mut producers = Vec::new();
            for argument in call
                .args
                .iter()
                .chain(call.keywords.iter().map(|keyword| &keyword.value))
            {
                // A local method prints only what its summary returns; the
                // reads inside it need not be what it returns. A local
                // function's call is its returned value already.
                let emits = emitted.iter().any(|value| std::ptr::eq(*value, argument));
                match argument {
                    Expr::Call(inner)
                        if self.is_local_callable(&inner.func)
                            && !self.is_local_fn(&inner.func) =>
                    {
                        self.call(inner);
                        self.walk_expr(&inner.func);
                        let arguments = self.argument_producers(inner);
                        let returned = self.call_value(inner, &arguments);
                        producers.extend(returned.filter(|_| emits));
                    }
                    _ if emits => self.collect_flow_producers(argument, &mut producers),
                    _ => self.walk_expr(argument),
                }
            }
            if !producers.is_empty() {
                let node = self.span_node(call.range);
                let execution = self.builder.current_execution();
                self.stage_writer
                    .print_to_stdout(node, execution, &producers);
                self.mark_printed_environment(&producers);
            }
            return None;
        }
        // What a call writes to stderr reaches the transcript as stdout
        // does: an environment value among it is printed.
        if stage.is_none()
            && let Some(emitted) = self.stderr_values(call)
        {
            let mut producers = Vec::new();
            for argument in call_arguments(call) {
                if emitted.iter().any(|value| std::ptr::eq(*value, argument)) {
                    self.collect_flow_producers(argument, &mut producers);
                } else {
                    self.walk_expr(argument);
                }
            }
            self.mark_printed_environment(&producers);
            return None;
        }
        self.wire_args(call, stage);
        stage
    }

    /// Walk a call's arguments, positional then keyword, for effects and
    /// dataflow, returning the producers each one carries.
    fn argument_producers(&mut self, call: &ast::ExprCall) -> Vec<Vec<usize>> {
        call_arguments(call)
            .into_iter()
            .map(|argument| {
                let mut producers = Vec::new();
                self.collect_flow_producers(argument, &mut producers);
                producers
            })
            .collect()
    }

    /// Walk a call's arguments for effects and dataflow, emitting an edge into
    /// `consumer` for each argument that carries a tracked producer's value.
    /// Positional arguments index first, then keyword arguments, in order.
    fn wire_args(&mut self, call: &ast::ExprCall, consumer: Option<usize>) {
        for (idx, arg) in call
            .args
            .iter()
            .chain(call.keywords.iter().map(|keyword| &keyword.value))
            .enumerate()
        {
            let mut producers = Vec::new();
            self.collect_flow_producers(arg, &mut producers);
            if let Some(consumer) = consumer {
                for producer in producers {
                    self.stage_writer.add_edge(producer, consumer, idx as u32);
                }
            }
        }
    }

    /// Wire the producers `call`'s arguments carry into what its callee's
    /// summary takes those parameters into: plan effects, or the program's
    /// stdout (`None`).
    fn wire_argument_consumers(
        &mut self,
        call: &ast::ExprCall,
        arguments: &[Vec<usize>],
        consumers: Vec<(usize, Option<u32>)>,
    ) {
        for (index, consumer) in consumers {
            let Some(producers) = arguments
                .get(index)
                .filter(|producers| !producers.is_empty())
            else {
                continue;
            };
            self.wire_consumer(call, consumer, producers);
        }
    }

    /// Wire `producers` into what the summary `call` applied takes a value
    /// into: a plan effect, or the program's stdout (`None`).
    pub(in crate::python) fn wire_consumer(
        &mut self,
        call: &ast::ExprCall,
        consumer: Option<u32>,
        producers: &[usize],
    ) {
        let node = self.span_node(call.range);
        match consumer {
            Some(effect) => {
                let consumer = self.stage_writer.value_stage(node, vec![effect]);
                for producer in producers {
                    self.stage_writer.add_edge(*producer, consumer, 0);
                }
            }
            None => {
                let execution = self.builder.current_execution();
                self.stage_writer
                    .print_to_stdout(node, execution, producers);
                self.mark_printed_environment(producers);
            }
        }
    }
}
