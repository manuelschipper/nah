//! JavaScript call evaluation, constructor effects and return values.

use oxc_ast::ast::{Argument, CallExpression, Expression, NewExpression, ReturnStatement};
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;

use crate::control_flow::SiteFacts;
use crate::js::aggregate_alias::{
    AggregateAliasPaths, expression_aggregate_alias_paths, extend_aggregate_alias_paths,
};
use crate::js::aggregate_mutations::aggregate_mutation_target_bindings;
use crate::js::binding_paths::expression_flow_key;
use crate::js::call_arguments::logical_call_argument;
use crate::js::call_reachability::JsCall;
use crate::js::control;
use crate::js::expression_values::unparen;
use crate::js::model::process_environment::object_assigns_process_env;
use crate::js::module_load::{JsLoaderEscape, JsLoaderSpecifierSource};
use crate::js::resolve;
use crate::js::source_string::{
    SourceStringValue, home_directory_value, is_home_directory_call, is_string_concatenation,
    source_string_resource,
};
use crate::js::walker::JsWalker;
use crate::nest::dependency_sources::DependencyLoad;

impl<'a> JsWalker<'_, 'a> {
    /// Capture argument state in evaluation order and stage modeled effects before following the called body.
    pub(super) fn walk_js_call_expression(&mut self, it: &CallExpression<'a>) {
        let load = self
            .module_loads
            .loader_call_specifier((it.span.start, it.span.end))
            .filter(|_| self.nest.follows_js_dependencies(self.builder))
            .cloned();
        if !self.charge(it.span) {
            return;
        }
        let control_since = self.builder.control_registered();
        self.evaluated_source_strings
            .remove(&(it.span.start, it.span.end));
        self.evaluated_aggregate_aliases
            .remove(&(it.span.start, it.span.end));
        let promise_resolve_call =
            expression_flow_key(&it.callee).as_deref() == Some("Promise.resolve");
        let promise_resolve_is_builtin = promise_resolve_call
            && !self.source_env.contains_key("Promise")
            && !self.unbounded_source_env.contains("Promise")
            && !self.source_env.contains_key("Promise.resolve")
            && !self.unbounded_source_env.contains("Promise.resolve");
        let (source_passthrough_argument, source_passthrough_is_exact) =
            if !self.source_env.contains_key("String")
                && !self.unbounded_source_env.contains("String")
                && matches!(unparen(&it.callee), Expression::Identifier(id) if id.name == "String")
            {
                (logical_call_argument(&it.arguments, 0), true)
            } else if promise_resolve_call {
                (
                    logical_call_argument(&it.arguments, 0),
                    promise_resolve_is_builtin,
                )
            } else {
                (None, false)
            };
        // JavaScript evaluates the callee and arguments before entering the
        // called body or performing the modeled operation.
        let enclosing_callee = self.call_callee.replace(it.callee.span());
        self.visit_expression(&it.callee);
        self.call_callee = enclosing_callee;
        if let Some(type_arguments) = &it.type_arguments {
            self.visit_ts_type_parameter_instantiation(type_arguments);
        }
        let mut argument_states = Vec::with_capacity(it.arguments.len());
        let captured_argument = load.as_ref().and_then(|source| {
            let index = match source {
                JsLoaderSpecifierSource::Argument(index)
                | JsLoaderSpecifierSource::Apply(index) => *index,
                JsLoaderSpecifierSource::Known(_) | JsLoaderSpecifierSource::Gap => return None,
            };
            logical_call_argument(&it.arguments, index)
        });
        let apply = matches!(load, Some(JsLoaderSpecifierSource::Apply(_)));
        let mut specifier = None;
        for (index, argument) in it.arguments.iter().enumerate() {
            self.visit_argument(argument);
            if let Some((Some(expr), syntax_index)) = captured_argument
                && index == syntax_index
            {
                specifier = self.module_argument_specifier(expr, apply);
            }
            if matches!(argument, Argument::SpreadElement(_)) {
                self.retain_exception_source_state(it.span());
            }
            argument_states.push(self.source_string_state());
        }
        if let Some(source) = &load {
            let resolved = match source {
                JsLoaderSpecifierSource::Known(spec) => Some(spec.clone()),
                JsLoaderSpecifierSource::Gap => None,
                JsLoaderSpecifierSource::Argument(_) | JsLoaderSpecifierSource::Apply(_) => {
                    specifier.clone()
                }
            };
            let resolved = self
                .module_loads
                .rebase_loader_specifier((it.span.start, it.span.end), resolved);
            self.follow_module(resolved.as_deref(), DependencyLoad::Require);
        }
        if let Some(escape) = self
            .module_loads
            .recorded_loader_escape((it.span.start, it.span.end))
            .cloned()
        {
            match escape {
                JsLoaderEscape::Follow(specifier) => {
                    self.follow_module(Some(&specifier), DependencyLoad::Require);
                }
                JsLoaderEscape::Gap => {
                    self.follow_module(None, DependencyLoad::Require);
                }
            }
        }
        if let Some((Some(argument), syntax_index)) = source_passthrough_argument
            && let Some(state) = argument_states.get(syntax_index)
        {
            self.evaluated_source_strings.insert(
                (it.span.start, it.span.end),
                SourceStringValue {
                    // A replaced Promise.resolve is not a value passthrough,
                    // but its concatenated argument still marks the unknown
                    // result so a consuming sink emits a dynamic boundary.
                    resource: if source_passthrough_is_exact {
                        source_string_resource(
                            argument,
                            &state.source_env,
                            &state.unbounded_source_env,
                            self.process_runtime,
                            &self.evaluated_source_strings,
                        )
                    } else {
                        None
                    },
                    concatenation: is_string_concatenation(
                        argument,
                        &state.source_env,
                        &self.evaluated_source_strings,
                    ),
                },
            );
        }
        if is_home_directory_call(it, self.bindings) {
            self.evaluated_source_strings
                .insert((it.span.start, it.span.end), home_directory_value(it));
        }
        self.capture_array_join(it);
        // Snapshot the effects this call produces itself (before following into
        // reachable bodies) so they form this call's flow stage.
        // A bare `process.env` argument hands the whole environment to the
        // callee — an environment read with no single name.
        let assigns_process_env = object_assigns_process_env(it);
        // A call that prints the whole environment states that read itself.
        let prints_environment = self.prints_whole_environment(it);
        if prints_environment {
            self.print_whole_environment(it.span);
        }
        for (index, arg) in it.arguments.iter().enumerate() {
            if let Some(expr) = arg.as_expression()
                && resolve::is_process_env(expr)
                && !(assigns_process_env && index == 0)
                && !prints_environment
            {
                if self.process_runtime {
                    self.whole_env_read(it.span);
                } else {
                    self.unsupported_process_receiver(it.span);
                }
            }
        }
        let before = self.builder.effects_len();
        let executions_before = self.builder.execution_count();
        // Any call can throw after its arguments have been evaluated, including
        // a call whose target cannot be resolved by the frontend.
        self.retain_exception_source_state(it.span());
        self.model_js_api_call(it, &argument_states);
        let after = self.builder.effects_len();
        let stage = self.new_stage(it.span, before, after);
        // A nested body can consume runtime data, such as a child's stdin or
        // a VM sandbox. An opaque code execution only consumes its source.
        let code_arguments =
            if stage.is_some() && self.builder.execution_count() == executions_before {
                self.evaluated_code_arguments(it)
                    .or_else(|| self.child_shell_arguments(it))
            } else {
                None
            };
        // Calling a function compiled from code runs that code. Its own
        // stage keeps the call's arguments, which are data, off the code.
        let compiled = match self.compiled_js_code_arguments(&it.callee) {
            Some(code) => Some(self.code_producers(code)),
            None => self.compiled_local(&it.callee),
        };
        if let Some(producers) = compiled {
            let before = self.builder.effects_len();
            self.record_js_code_execution(it.span);
            let node = self.span_node(it.span);
            if let Some(run) = self
                .stage_writer
                .new_stage(node, before, self.builder.effects_len())
            {
                for producer in producers {
                    self.stage_writer.add_edge(producer, run, 0);
                }
            }
        }
        let applications = std::mem::take(&mut self.control_applications);
        let enclosing_result = self.environment_result_followed;
        self.environment_result_followed = self.follows_environment_result(it);
        let reached = self.follow_reachable(it, &argument_states);
        self.environment_result_followed = enclosing_result;
        if matches!(reached.call, JsCall::Modeled) && stage.is_none() {
            self.check_environment_call(it);
        }
        let applied = std::mem::replace(&mut self.control_applications, applications);
        let facts = self.call_control(it, reached, applied, before..after);
        self.builder.control_site_since(
            self.control_source,
            false,
            control::span(it.span),
            control_since,
            facts,
        );
        let mutation_targets = aggregate_mutation_target_bindings(it);
        self.mark_source_binding_writes_unbounded(&mutation_targets);
        if let Some(c) = stage {
            self.wire_arguments(code_arguments.unwrap_or(&it.arguments), c);
        } else if let Some(written) = self.stdout_written(it) {
            let mut producers = Vec::new();
            for value in written {
                self.collect_producers(value, &mut producers);
            }
            if !producers.is_empty() {
                let node = self.span_node(it.span);
                let execution = self.builder.current_execution();
                self.stage_writer
                    .print_to_stdout(node, execution, &producers);
                self.mark_printed_environment(&producers);
            }
        } else if let Some(written) = self.stderr_written(it) {
            let mut producers = Vec::new();
            for value in written {
                self.collect_producers(value, &mut producers);
            }
            self.mark_printed_environment(&producers);
        }
    }

    /// Only known, unshadowed value constructors are marked as having no direct effects.
    pub(super) fn walk_js_new_expression(&mut self, it: &NewExpression<'a>) {
        let function_constructor = resolve::is_js_function_constructor(it)
            && !self
                .bindings
                .dynamic_imports
                .is_transparent_import_constructor(it);
        if function_constructor {
            self.opaque(it.span, "Function");
        }
        walk::walk_new_expression(self, it);
        // Built-in value constructors run no user code; anything else may.
        if let Expression::Identifier(class) = unparen(&it.callee)
            && matches!(
                class.name.as_str(),
                "Map"
                    | "Set"
                    | "WeakMap"
                    | "WeakSet"
                    | "Array"
                    | "Object"
                    | "Error"
                    | "TypeError"
                    | "RangeError"
                    | "URL"
                    | "URLSearchParams"
                    | "Date"
                    | "RegExp"
                    | "Uint8Array"
                    | "ArrayBuffer"
                    | "TextEncoder"
                    | "TextDecoder"
                    | "AbortController"
            )
            && !self.bindings.declared.contains(class.name.as_str())
            && !self
                .active_bodies
                .iter()
                .any(|body| body.local_names.contains(class.name.as_str()))
        {
            self.builder.control_site(
                self.control_source,
                false,
                control::span(it.span),
                SiteFacts::known(Vec::new()),
            );
        }
        self.retain_exception_source_state(it.span());
    }

    /// Capture source strings, aliases and producers after evaluating the returned expression.
    pub(super) fn walk_js_return_statement(&mut self, it: &ReturnStatement<'a>) {
        self.note_untracked_loader(it.span());
        walk::walk_return_statement(self, it);
        if !self.environment_result_followed
            && it
                .argument
                .as_ref()
                .is_some_and(|value| self.has_environment_value(value))
        {
            self.unmodeled_dynamic(it.span, "returned environment shape is not followed");
        }
        let source_value = it.argument.as_ref().map_or(
            SourceStringValue {
                resource: None,
                concatenation: false,
            },
            |argument| SourceStringValue {
                resource: source_string_resource(
                    argument,
                    &self.source_env,
                    &self.unbounded_source_env,
                    self.process_runtime,
                    &self.evaluated_source_strings,
                ),
                concatenation: self.is_string_concatenation(argument),
            },
        );
        if let Some(values) = self.return_source_values.last_mut() {
            values.push(source_value);
        }
        let aggregate_aliases =
            it.argument
                .as_ref()
                .map_or_else(AggregateAliasPaths::new, |argument| {
                    expression_aggregate_alias_paths(
                        self.nest.budget,
                        argument,
                        &self.aggregate_aliases,
                        &self.evaluated_aggregate_aliases,
                    )
                });
        if let Some(aliases) = self.return_aggregate_aliases.last_mut() {
            extend_aggregate_alias_paths(aliases, "", aggregate_aliases);
        }
        self.retain_return_source_state(it.span());
        let producer = it
            .argument
            .as_ref()
            .and_then(|argument| self.init_producer(argument));
        if let Some(returns) = self.return_producers.last_mut() {
            returns.push(producer);
        }
    }
}
