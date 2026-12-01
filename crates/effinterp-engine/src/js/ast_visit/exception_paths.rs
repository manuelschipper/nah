//! JavaScript exception paths and the binding state visible to catch and finally.

use std::collections::HashSet;

use oxc_ast::ast::{
    AwaitExpression, CatchClause, PrivateInExpression, TaggedTemplateExpression, ThrowStatement,
    TryStatement,
};
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;

use crate::js::bindings::collect_binding_names;
use crate::js::control::statement_stops_sequential_execution;
use crate::js::walker::JsWalker;

impl<'a> JsWalker<'_, 'a> {
    /// A finally block joins normal and exceptional exits with pending returns before it runs.
    pub(super) fn walk_js_try_statement(&mut self, it: &TryStatement<'a>) {
        let source_entry = self.source_string_state();
        let return_state_start = self
            .return_source_states
            .last()
            .map_or(0, std::vec::Vec::len);
        let entry = self.flow_entry();
        self.exception_source_states.push(Vec::new());
        self.exception_regions.push(it.block.span.start);
        self.visit_block_statement(&it.block);
        self.exception_regions.pop();
        let exception_states = self.exception_source_states.pop().unwrap();
        let try_exit = self.source_string_state();
        let mut catch_exception_states = Vec::new();
        if let Some(handler) = &it.handler {
            self.join_source_string_states(source_entry, try_exit.clone(), it.span());
            for exception_state in &exception_states {
                let handler_entry = self.source_string_state();
                self.join_source_string_states(handler_entry, exception_state.clone(), it.span());
            }
            if it.finalizer.is_some() {
                self.exception_source_states.push(Vec::new());
            }
            self.exception_regions.push(handler.span.start);
            self.visit_catch_clause(handler);
            self.exception_regions.pop();
            if it.finalizer.is_some() {
                catch_exception_states = self.exception_source_states.pop().unwrap();
            }
            let catch_exit = self.source_string_state();
            self.join_source_string_states(try_exit, catch_exit, it.span());
            for exception_state in &catch_exception_states {
                let finalizer_entry = self.source_string_state();
                self.join_source_string_states(finalizer_entry, exception_state.clone(), it.span());
            }
        } else if it.finalizer.is_some() {
            self.join_source_string_states(source_entry, try_exit, it.span());
            for exception_state in &exception_states {
                let finalizer_entry = self.source_string_state();
                self.join_source_string_states(finalizer_entry, exception_state.clone(), it.span());
            }
        }
        let pending_return_states = if it.finalizer.is_some() {
            self.return_source_states
                .last_mut()
                .map(|states| states.split_off(return_state_start))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        for return_state in &pending_return_states {
            let finalizer_entry = self.source_string_state();
            self.join_source_string_states(finalizer_entry, return_state.clone(), it.span());
        }
        if let Some(finalizer) = &it.finalizer {
            self.visit_block_statement(finalizer);
            let finalizer_stops = finalizer
                .body
                .iter()
                .any(statement_stops_sequential_execution);
            if !pending_return_states.is_empty() && !finalizer_stops {
                self.retain_return_source_state(it.span());
            }
        }
        if (it.handler.is_none() && !exception_states.is_empty())
            || !catch_exception_states.is_empty()
        {
            self.retain_exception_source_state(it.span());
        }
        self.flow_join(entry);
    }

    /// The catch parameter shadows its outer names only within the catch clause.
    pub(super) fn walk_js_catch_clause(&mut self, it: &CatchClause<'a>) {
        let source_entry = self.source_string_state();
        let mut bound_names = HashSet::new();
        if let Some(param) = &it.param {
            collect_binding_names(&param.pattern, &mut bound_names);
        }
        self.mark_source_bindings_unbounded(&bound_names);
        self.shadow_bindings(it.span, &bound_names);
        walk::walk_catch_clause(self, it);
        self.unshadow_bindings();
        self.restore_source_string_names(&source_entry, &bound_names);
    }

    /// Retain the state after evaluating the thrown value.
    pub(super) fn walk_js_throw_statement(&mut self, it: &ThrowStatement<'a>) {
        self.visit_expression(&it.argument);
        self.retain_exception_source_state(it.span());
    }

    /// An await can throw after evaluating its operand.
    pub(super) fn walk_js_await_expression(&mut self, it: &AwaitExpression<'a>) {
        walk::walk_await_expression(self, it);
        self.retain_exception_source_state(it.span());
    }

    /// A private brand check can throw after evaluating its receiver.
    pub(super) fn walk_js_private_in_expression(&mut self, it: &PrivateInExpression<'a>) {
        walk::walk_private_in_expression(self, it);
        self.retain_exception_source_state(it.span());
    }

    /// A tagged template can throw after its default walk.
    pub(super) fn walk_js_tagged_template_expression(&mut self, it: &TaggedTemplateExpression<'a>) {
        walk::walk_tagged_template_expression(self, it);
        self.retain_exception_source_state(it.span());
    }
}
