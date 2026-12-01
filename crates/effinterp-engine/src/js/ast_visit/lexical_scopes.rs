//! JavaScript binding scope for block and with statements.

use std::collections::HashSet;

use oxc_ast::ast::{BlockStatement, WithStatement};
use oxc_ast_visit::Visit;
use oxc_span::GetSpan;

use crate::js::bindings::{collect_scope_binding_names, loop_binding_writes};
use crate::js::control::statement_stops_sequential_execution;
use crate::js::source_string_state::callable_env_bytes;
use crate::js::walker::JsWalker;

impl<'a> JsWalker<'_, 'a> {
    /// Walk until a sequential stop and restore shadowed outer bindings when the block ends.
    pub(super) fn walk_js_block_statement(&mut self, it: &BlockStatement<'a>) {
        let scope_entry = self.source_string_state();
        let mut shadowed = HashSet::new();
        for statement in &it.body {
            if let Some(declaration) = statement.as_declaration() {
                collect_scope_binding_names(declaration, false, &mut shadowed);
            }
        }
        self.mark_source_bindings_unbounded(&shadowed);
        // A binding the block declares ends with it and uncovers the outer one.
        let outer_compiled = shadowed
            .iter()
            .map(|name| (name.clone(), self.compiled_vars.get(name).cloned()))
            .collect::<Vec<_>>();
        self.block_bindings.push((it.span, shadowed.clone()));
        self.shadow_bindings(it.span, &shadowed);
        for statement in &it.body {
            self.visit_statement(statement);
            if statement_stops_sequential_execution(statement) {
                break;
            }
        }
        self.unshadow_bindings();
        self.block_bindings.pop();
        for (name, outer) in outer_compiled {
            match outer {
                Some(compiled) => self.compiled_vars.insert(name, compiled),
                None => self.compiled_vars.remove(&name),
            };
        }
        self.restore_source_string_names(&scope_entry, &shadowed);
    }

    /// Join both possible binding states when a with-object may intercept names used inside its body.
    pub(super) fn walk_js_with_statement(&mut self, it: &WithStatement<'a>) {
        if !self.charge_state_bytes(callable_env_bytes(&self.callable_env), it.span()) {
            return;
        }
        self.visit_expression(&it.object);
        let source_entry = self.source_string_state();
        let flow_entry = self.flow_entry();
        let mut live_names = source_entry
            .param_env
            .keys()
            .chain(source_entry.source_env.keys())
            .chain(source_entry.unbounded_source_env.iter())
            .chain(source_entry.callable_env.keys())
            .cloned()
            .collect::<HashSet<_>>();
        live_names.insert("String".to_string());
        live_names.insert("undefined".to_string());
        let writes = loop_binding_writes(
            &it.body,
            None,
            None,
            HashSet::new(),
            self.functions,
            &self.callable_env,
        );
        // A with-object may intercept live identifiers and recognized globals.
        // Analyze the body conservatively, then join outer writes with
        // intercepted writes.
        self.mark_source_bindings_unbounded(&live_names);
        self.mark_callable_bindings_unbounded(&live_names);
        let process_runtime = self.process_runtime;
        self.process_runtime = false;
        self.visit_statement(&it.body);
        self.process_runtime = process_runtime;

        let untouched = live_names
            .difference(&writes)
            .cloned()
            .collect::<HashSet<_>>();
        self.restore_source_string_names(&source_entry, &untouched);
        let outer_write = self.source_string_state();
        self.restore_source_string_names(&source_entry, &writes);
        let object_write = self.source_string_state();
        self.join_source_string_states(outer_write, object_write, it.span());
        self.flow_join(flow_entry);
    }
}
