//! Binding writes from JavaScript declarations, assignments, updates and deletes.

use std::collections::HashSet;

use oxc_ast::ast::{
    AssignmentExpression, AssignmentTarget, BindingPattern, Expression, UnaryExpression,
    UpdateExpression, VariableDeclaration, VariableDeclarationKind, VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;

use crate::js::aggregate_alias::{
    aggregate_alias_binding_names, clear_aggregate_aliases, expression_aggregate_alias_paths,
};
use crate::js::binding_paths::{
    assignment_flow_key, expression_flow_key, expression_write_binding_name,
    simple_assignment_target_write_binding_name,
};
use crate::js::bindings::{AssignmentTargetBindings, collect_binding_names};
use crate::js::callable_bindings::CallableBinding;
use crate::js::expression_values::unparen;
use crate::js::literal_members::literal_property_name;
use crate::js::model::network_calls::is_create_server;
use crate::js::model::object_literals::js_object_literal_resolving;
use crate::js::plus_coercion::{plus_coercion_assignment_object, plus_coercion_binding_name};
use crate::js::resolve;
use crate::js::source_string::{
    AggregateBindingValue, SourceBindingValue, bind_source_string_pattern, source_string_resource,
};
use crate::js::walker::JsWalker;

impl<'a> JsWalker<'_, 'a> {
    /// A using declaration records unresolved disposal before walking its declarators.
    pub(super) fn walk_js_variable_declaration(&mut self, it: &VariableDeclaration<'a>) {
        if it.kind.is_using() {
            self.unresolved_call(it.span, "resource disposal or asynchronous cleanup", None);
        }
        walk::walk_variable_declaration(self, it);
    }

    /// Visit the initializer and selected destructuring defaults before installing the bindings.
    pub(super) fn walk_js_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        self.note_untracked_loader(it.span());
        // Track a simple `const/let/var name = value` so a resource returned by
        // a local helper (or a literal path) flows to later uses of the name.
        // Any other binding shape drops stale tracking for its name.
        if !matches!(
            (&it.id, &it.init),
            (BindingPattern::BindingIdentifier(_), Some(_))
        ) {
            let mut names = HashSet::new();
            collect_binding_names(&it.id, &mut names);
            self.mark_source_bindings_unbounded(&names);
            self.mark_callable_bindings_unbounded(&names);
        }
        let init_source_state = it.init.as_ref().map(|init| {
            self.visit_expression(init);
            let state = self.source_string_state();
            // The right-hand side is complete before computed keys and
            // selected defaults execute during destructuring.
            self.visit_binding_pattern_defaults(&it.id, SourceBindingValue::Local(init));
            state
        });
        if it.init.is_none() {
            self.visit_binding_pattern_defaults(&it.id, SourceBindingValue::Unbounded);
        }
        if !matches!(
            (&it.id, &it.init),
            (BindingPattern::BindingIdentifier(_), Some(_))
        ) {
            let mut declared = HashSet::new();
            collect_binding_names(&it.id, &mut declared);
            self.end_environment(&declared);
        }
        match (&it.id, &it.init) {
            (BindingPattern::BindingIdentifier(alias), Some(init)) => {
                self.bind_environment(alias.name.as_str(), init);
                let prints = self.is_console_printer(init);
                self.bind_console_printer(alias.span.start, prints);
            }
            (BindingPattern::ObjectPattern(pattern), Some(init))
                if self.bindings.console.is_console(init) =>
            {
                for property in &pattern.properties {
                    if let BindingPattern::BindingIdentifier(alias) = &property.value {
                        let prints = property
                            .key
                            .static_name()
                            .is_some_and(|method| self.console_method_prints(&method));
                        self.bind_console_printer(alias.span.start, prints);
                    }
                }
            }
            _ => {}
        }
        let mut declared_names = HashSet::new();
        collect_binding_names(&it.id, &mut declared_names);
        for name in &declared_names {
            self.object_literal_vars.remove(name);
            self.decoded_literal_vars.remove(name);
        }
        // A `const` keeps its initializer's bytes; any other binding may change.
        if let (BindingPattern::BindingIdentifier(id), Some(init)) = (&it.id, &it.init)
            && it.kind.is_const()
            && let Some(bytes) = self.decoded_literal_bytes(init)
        {
            self.decoded_literal_vars
                .insert(id.name.as_str().to_string(), bytes);
        }
        if let (BindingPattern::BindingIdentifier(id), Some(init)) = (&it.id, &it.init)
            && it.kind.is_const()
            && let Some(symbol) = id.symbol_id.get()
            && let Some(text) = self.decoded_shell_string(init)
        {
            self.decoded_shell_strings.insert(symbol, text);
        }
        if let (BindingPattern::BindingIdentifier(id), Some(init)) = (&it.id, &it.init)
            && let Some(object) =
                js_object_literal_resolving(init, &self.object_literal_vars, &|value| {
                    self.js_expression_word(value)
                        .as_literal()
                        .map(str::to_string)
                })
        {
            self.object_literal_vars
                .insert(id.name.as_str().to_string(), object);
        }
        self.sync_module_object_literals();
        if let (BindingPattern::BindingIdentifier(id), Some(init)) = (&it.id, &it.init) {
            // Install the binding only after evaluating the initializer so
            // mutations in an earlier operand are visible to later operands.
            if is_create_server(unparen(init)) {
                self.server_vars.insert(id.name.as_str().to_string());
            } else {
                self.server_vars.remove(id.name.as_str());
            }
            self.bind_stream_handle(id.symbol_id.get(), init);
            match self.tracked_path_resource(init) {
                Some(res) => {
                    self.param_env.insert(id.name.as_str().to_string(), res);
                }
                None => {
                    self.param_env.remove(id.name.as_str());
                }
            }
            match self.tracked_path_without_cwd(init) {
                Some(resource) => {
                    self.cwd_param_env
                        .insert(id.name.as_str().to_string(), resource);
                }
                None => {
                    self.cwd_param_env.remove(id.name.as_str());
                }
            }
            let name = id.name.as_str().to_string();
            let resource = source_string_resource(
                init,
                &self.source_env,
                &self.unbounded_source_env,
                self.process_runtime,
                &self.evaluated_source_strings,
            );
            self.track_source_string(name.clone(), resource, self.is_string_concatenation(init));
            self.track_aggregate_source_strings(&name, init);
            self.track_callable_declarator(&name, init, it.span.end);
            self.track_plus_coercion_binding(&name, init);
            self.track_aggregate_alias(&name, init);
            self.track_definitely_nullish(&name, self.expression_is_definitely_nullish(init));
        } else if let (BindingPattern::BindingIdentifier(id), None) = (&it.id, &it.init)
            && it.kind != VariableDeclarationKind::Var
        {
            self.track_definitely_nullish(id.name.as_str(), true);
        } else if !matches!(&it.id, BindingPattern::BindingIdentifier(_))
            && let Some(init) = &it.init
        {
            let init_source_state = init_source_state.as_ref().unwrap();
            bind_source_string_pattern(
                &it.id,
                SourceBindingValue::Argument(init),
                &init_source_state.source_env,
                &init_source_state.unbounded_source_env,
                &mut self.source_env,
                &mut self.unbounded_source_env,
                self.process_runtime,
                self.process_runtime,
                &self.evaluated_source_strings,
            );
            self.bind_aggregate_alias_pattern(
                &it.id,
                AggregateBindingValue::Argument(init),
                &init_source_state.source_env,
                &init_source_state.unbounded_source_env,
                &init_source_state.aggregate_aliases,
            );
            self.sync_module_source_strings();
        }
        // Dataflow bindings are installed after walking the initializer, when
        // every producer call in it has a stage. Patterns project only the
        // exact array element or object property they bind.
        if let Some(init) = &it.init {
            self.bind_flow_pattern(&it.id, init);
            self.bind_destructured_environment(&it.id, init);
            if !matches!(&it.id, BindingPattern::BindingIdentifier(_))
                && !resolve::is_process_env(init)
                && !self.is_process_environment(init)
                && self.has_environment_value(init)
            {
                self.unmodeled_dynamic(
                    it.span,
                    "environment container destructuring is not followed",
                );
            }
        }
        if matches!(
            &it.id,
            BindingPattern::ArrayPattern(_) | BindingPattern::ObjectPattern(_)
        ) {
            self.retain_exception_source_state(it.span());
        }
    }

    /// Destructuring evaluates the right-hand side first, and logical assignment may skip it.
    pub(super) fn walk_js_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        self.note_untracked_loader(it.span());
        // A plain `name = value` reassignment drops any tracked producer for the
        // name unless the new value is itself a producer call (linked after the
        // walk below records its stage).
        // Logical assignment may skip its RHS, so retain the state after
        // evaluating the target as the alternate branch.
        let mut destructuring_source_state = None;
        let logical_entry = if it.operator.is_logical() {
            self.visit_assignment_target(&it.left);
            let entry = self.source_string_state();
            self.visit_expression(&it.right);
            Some(entry)
        } else if matches!(
            &it.left,
            AssignmentTarget::ArrayAssignmentTarget(_)
                | AssignmentTarget::ObjectAssignmentTarget(_)
        ) {
            // Destructuring evaluates its right-hand side before computed keys
            // and only evaluates defaults selected by the projected value.
            self.visit_expression(&it.right);
            destructuring_source_state = Some(self.source_string_state());
            self.visit_assignment_target_defaults(&it.left, SourceBindingValue::Local(&it.right));
            None
        } else {
            walk::walk_assignment_expression(self, it);
            None
        };
        if self.has_environment_value(&it.right)
            && (!matches!(&it.left, AssignmentTarget::AssignmentTargetIdentifier(_))
                || self.own_statement != Some(it.span.start))
        {
            self.unmodeled_dynamic(
                it.span,
                "environment value stored outside a tracked binding",
            );
        }
        if !it.operator.is_assign() || it.left.as_simple_assignment_target().is_none() {
            self.end_assigned_environment(&it.left);
        }
        let logical_aliases = it.operator.is_logical().then(|| {
            expression_aggregate_alias_paths(
                self.nest.budget,
                &it.right,
                &self.aggregate_aliases,
                &self.evaluated_aggregate_aliases,
            )
        });
        if let AssignmentTarget::AssignmentTargetIdentifier(id) = &it.left {
            let name = id.name.as_str().to_string();
            self.object_literal_vars.remove(&name);
            self.sync_module_object_literals();
            if it.operator.is_assign() {
                // An assignment nested in an expression may not run
                // (`false && (e = process.env)`): the binding gains nothing.
                if self.own_statement == Some(it.span.start) {
                    self.bind_environment(&name, &it.right);
                } else {
                    self.end_environment([&name]);
                }
                let tracked_path = self.tracked_path_resource(&it.right);
                let resource = source_string_resource(
                    &it.right,
                    &self.source_env,
                    &self.unbounded_source_env,
                    self.process_runtime,
                    &self.evaluated_source_strings,
                );
                let concatenation = self.is_string_concatenation(&it.right);
                clear_aggregate_aliases(
                    &mut self.aggregate_aliases,
                    &HashSet::from([name.clone()]),
                );
                self.mark_source_binding_writes_unbounded(&HashSet::from([name.clone()]));
                match tracked_path {
                    Some(resource) => {
                        self.param_env.insert(name.clone(), resource);
                    }
                    None => {
                        self.param_env.remove(&name);
                    }
                }
                self.track_source_string(name.clone(), resource, concatenation);
                self.track_aggregate_source_strings(&name, &it.right);
                self.track_callable_assignment(&name, &it.right, it.span.start);
                self.track_plus_coercion_binding(&name, &it.right);
                self.track_aggregate_alias(&name, &it.right);
                self.track_definitely_nullish(
                    &name,
                    self.expression_is_definitely_nullish(&it.right),
                );
            } else {
                clear_aggregate_aliases(
                    &mut self.aggregate_aliases,
                    &HashSet::from([name.clone()]),
                );
                self.mark_source_binding_writes_unbounded(&HashSet::from([name.clone()]));
                self.param_env.remove(&name);
                self.track_source_string(
                    name.clone(),
                    None,
                    it.operator.as_str() == "+="
                        || it.operator.is_logical() && self.is_string_concatenation(&it.right),
                );
                self.definitely_nullish_env.remove(&name);
                if let Some(paths) = &logical_aliases {
                    self.insert_aggregate_alias_paths(&name, paths.clone());
                }
                self.mark_callable_binding_unbounded(name);
            }
        } else {
            let mut bindings = AssignmentTargetBindings::default();
            bindings.visit_assignment_target(&it.left);
            for name in &bindings.names {
                self.object_literal_vars.remove(name);
            }
            self.sync_module_object_literals();
            self.mark_source_binding_writes_unbounded(&bindings.names);
            self.mark_callable_bindings_unbounded(&bindings.names);
            if let Some(name) = assignment_flow_key(&it.left) {
                if it.operator.is_assign() {
                    self.track_aggregate_alias(&name, &it.right);
                } else if let Some(paths) = &logical_aliases {
                    clear_aggregate_aliases(
                        &mut self.aggregate_aliases,
                        &HashSet::from([name.clone()]),
                    );
                    self.insert_aggregate_alias_paths(&name, paths.clone());
                }
            }
        }
        if it.operator.is_assign()
            && let Some(name) = plus_coercion_assignment_object(&it.left)
        {
            let binding = if self.plus_coercion_callbacks.contains_key(&it.span.start) {
                CallableBinding::PlusCoercion(it.span.start)
            } else {
                CallableBinding::Unbounded
            };
            let mut names = aggregate_alias_binding_names(
                self.nest.budget,
                &self.aggregate_aliases,
                &HashSet::from([name.clone()]),
            );
            if let Some(constructor) = name.strip_suffix(".prototype") {
                names.extend(aggregate_alias_binding_names(
                    self.nest.budget,
                    &self.aggregate_aliases,
                    &HashSet::from([constructor.to_string()]),
                ));
            }
            for name in names {
                self.callable_env
                    .insert(plus_coercion_binding_name(&name), binding);
            }
            self.sync_module_source_strings();
        }
        if let Some(state) = &destructuring_source_state {
            self.bind_assignment_aggregate_alias(
                &it.left,
                AggregateBindingValue::Argument(&it.right),
                &state.source_env,
                &state.unbounded_source_env,
                &state.aggregate_aliases,
            );
            self.sync_module_source_strings();
        }
        if let Some(entry) = logical_entry {
            let assigned = self.source_string_state();
            self.join_source_string_states(entry, assigned, it.span());
        }
        if let Some(name) = assignment_flow_key(&it.left) {
            self.bind_flow_name(&name, &it.right);
        } else if let AssignmentTarget::ComputedMemberExpression(member) = &it.left
            && let Some(base) = expression_flow_key(&member.object)
        {
            self.kill_flow_name(&base);
        }
        // `a &&= v` replaces a function as `a = v` does, and makes nothing
        // else print; `||=` and `??=` keep a function.
        let replaces = matches!(
            it.operator,
            oxc_ast::ast::AssignmentOperator::Assign | oxc_ast::ast::AssignmentOperator::LogicalAnd
        );
        if let Some(member) = it.left.as_member_expression() {
            let silences = replaces && self.is_silent(&it.right);
            self.note_console_assignment(member, silences);
        } else if let AssignmentTarget::AssignmentTargetIdentifier(alias) = &it.left
            && let Some(symbol) = self.bindings.console.references.get(&alias.span.start)
        {
            let prints = self.is_console_printer(&it.right);
            if prints || replaces {
                self.note_console_binding_write(*symbol, prints);
            }
        }
        self.retain_exception_source_state(it.span());
    }

    /// Invalidate the written binding after visiting the update operand.
    pub(super) fn walk_js_update_expression(&mut self, it: &UpdateExpression<'a>) {
        if let Some(member) = it.argument.as_member_expression()
            && self.is_process_environment(member.object())
            && !resolve::is_process_env(member.object())
        {
            self.check_environment_member(member.object(), false, it.span);
        }
        walk::walk_update_expression(self, it);
        if let Some(name) = simple_assignment_target_write_binding_name(&it.argument) {
            let names = HashSet::from([name.clone()]);
            self.object_literal_vars.remove(&name);
            self.sync_module_object_literals();
            self.mark_source_binding_writes_unbounded(&names);
            self.mark_callable_bindings_unbounded(&names);
            self.kill_flow_name(&name);
        }
        self.retain_exception_source_state(it.span());
    }

    /// Delete invalidates the written binding, and typeof can inspect an undeclared identifier.
    pub(super) fn walk_js_unary_expression(&mut self, it: &UnaryExpression<'a>) {
        if !it.operator.is_typeof() || !matches!(unparen(&it.argument), Expression::Identifier(_)) {
            walk::walk_unary_expression(self, it);
        }
        if it.operator.as_str() == "delete" {
            if let Some(member) = unparen(&it.argument).as_member_expression() {
                if self.is_process_environment(member.object())
                    && !resolve::is_process_env(member.object())
                {
                    self.check_environment_member(member.object(), false, it.span);
                }
                self.note_console_assignment(member, true);
            }
            match unparen(&it.argument) {
                Expression::StaticMemberExpression(member) => {
                    if let Some(name) = resolve::process_env_name(member) {
                        if self.process_runtime {
                            self.env_effect("environment.write", &name, true, it.span);
                        } else {
                            self.unsupported_process_receiver(it.span);
                        }
                    }
                }
                Expression::ComputedMemberExpression(member)
                    if resolve::is_process_env(&member.object) =>
                {
                    if self.process_runtime {
                        if let Some(name) = literal_property_name(&member.expression) {
                            self.env_effect("environment.write", &name, true, it.span);
                        } else {
                            self.unknown_env_effect("environment.write", true, it.span);
                        }
                    } else {
                        self.unsupported_process_receiver(it.span);
                    }
                }
                _ => {}
            }
        }
        if it.operator.as_str() == "delete"
            && let Some(name) = expression_write_binding_name(&it.argument)
        {
            let names = HashSet::from([name.clone()]);
            self.mark_source_binding_writes_unbounded(&names);
            self.mark_callable_bindings_unbounded(&names);
            self.kill_flow_name(&name);
        }
        if !it.operator.is_typeof() {
            self.retain_exception_source_state(it.span());
        }
    }
}
