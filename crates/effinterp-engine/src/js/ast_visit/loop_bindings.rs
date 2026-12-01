//! Loop-carried bindings in the JavaScript effect walk.

use std::collections::HashSet;

use oxc_ast::ast::{
    DoWhileStatement, ForInStatement, ForOfStatement, ForStatement, VariableDeclarationKind,
    WhileStatement,
};
use oxc_ast_visit::Visit;
use oxc_span::GetSpan;

use crate::js::bindings::{AssignmentTargetBindings, collect_binding_names, loop_binding_writes};
use crate::js::source_string_state::callable_env_bytes;
use crate::js::walker::JsWalker;

impl<'a> JsWalker<'_, 'a> {
    /// Widen loop-carried writes before the test and restore lexical bindings at loop exit.
    pub(super) fn walk_js_for_statement(&mut self, it: &ForStatement<'a>) {
        if !self.charge_state_bytes(callable_env_bytes(&self.callable_env), it.span()) {
            return;
        }
        let source_entry = self.source_string_state();
        let mut lexical_names = HashSet::new();
        if let Some(oxc_ast::ast::ForStatementInit::VariableDeclaration(declaration)) = &it.init
            && declaration.kind != VariableDeclarationKind::Var
        {
            for declarator in &declaration.declarations {
                collect_binding_names(&declarator.id, &mut lexical_names);
            }
        }
        self.shadow_bindings(it.span, &lexical_names);
        let entry = self.flow_entry();
        self.mark_source_bindings_unbounded(&lexical_names);
        self.mark_callable_bindings_unbounded(&lexical_names);
        if let Some(init) = &it.init {
            self.visit_for_statement_init(init);
        }
        let loop_writes = loop_binding_writes(
            &it.body,
            it.test.as_ref(),
            it.update.as_ref(),
            lexical_names.clone(),
            self.functions,
            &self.callable_env,
        );
        self.mark_source_binding_writes_unbounded(&loop_writes);
        self.mark_callable_bindings_unbounded(&loop_writes);
        if let Some(test) = &it.test {
            self.visit_expression(test);
        }

        self.visit_statement(&it.body);

        if let Some(update) = &it.update {
            self.visit_expression(update);
        }
        self.restore_source_string_names(&source_entry, &lexical_names);
        let source_exit = self.source_string_state();
        self.join_source_string_states(source_entry, source_exit, it.span());
        self.flow_join(entry);
        self.unshadow_bindings();
    }

    /// The iterable is evaluated before visiting the iteration target or widening the body's writes.
    pub(super) fn walk_js_for_of_statement(&mut self, it: &ForOfStatement<'a>) {
        if !self.charge_state_bytes(callable_env_bytes(&self.callable_env), it.span()) {
            return;
        }
        let source_entry = self.source_string_state();
        let lexical_names = self.for_statement_left_lexical_names(&it.left);
        let assignment_names = self.for_statement_left_assignment_names(&it.left);
        self.shadow_bindings(it.span, &lexical_names);
        self.end_environment(&assignment_names);
        let entry = self.flow_entry();
        self.mark_source_bindings_unbounded(&lexical_names);
        self.mark_callable_bindings_unbounded(&lexical_names);

        self.visit_expression(&it.right);
        if self.has_environment_value(&it.right) {
            self.unmodeled_dynamic(it.span, "environment iteration bindings are not followed");
        }

        self.retain_exception_source_state(it.span());
        self.mark_source_binding_writes_unbounded(&assignment_names);
        self.mark_callable_bindings_unbounded(&assignment_names);
        let loop_writes = loop_binding_writes(
            &it.body,
            None,
            None,
            lexical_names.clone(),
            self.functions,
            &self.callable_env,
        );
        self.mark_source_binding_writes_unbounded(&loop_writes);
        self.mark_callable_bindings_unbounded(&loop_writes);
        self.visit_for_statement_left(&it.left);

        self.visit_statement(&it.body);

        self.restore_source_string_names(&source_entry, &lexical_names);
        let source_exit = self.source_string_state();
        self.join_source_string_states(source_entry, source_exit, it.span());
        self.flow_join(entry);
        self.unshadow_bindings();
    }

    /// The enumerated object is evaluated before visiting the iteration target or widening the body's writes.
    pub(super) fn walk_js_for_in_statement(&mut self, it: &ForInStatement<'a>) {
        if !self.charge_state_bytes(callable_env_bytes(&self.callable_env), it.span()) {
            return;
        }
        let source_entry = self.source_string_state();
        let lexical_names = self.for_statement_left_lexical_names(&it.left);
        let assignment_names = self.for_statement_left_assignment_names(&it.left);
        self.shadow_bindings(it.span, &lexical_names);
        self.end_environment(&assignment_names);
        let entry = self.flow_entry();
        self.mark_source_bindings_unbounded(&lexical_names);
        self.mark_callable_bindings_unbounded(&lexical_names);

        self.visit_expression(&it.right);

        self.retain_exception_source_state(it.span());
        self.mark_source_binding_writes_unbounded(&assignment_names);
        self.mark_callable_bindings_unbounded(&assignment_names);
        let loop_writes = loop_binding_writes(
            &it.body,
            None,
            None,
            lexical_names.clone(),
            self.functions,
            &self.callable_env,
        );
        self.mark_source_binding_writes_unbounded(&loop_writes);
        self.mark_callable_bindings_unbounded(&loop_writes);
        self.visit_for_statement_left(&it.left);

        self.visit_statement(&it.body);

        self.restore_source_string_names(&source_entry, &lexical_names);
        let source_exit = self.source_string_state();
        self.join_source_string_states(source_entry, source_exit, it.span());
        self.flow_join(entry);
        self.unshadow_bindings();
    }

    /// Widen loop-carried writes before visiting the test.
    pub(super) fn walk_js_while_statement(&mut self, it: &WhileStatement<'a>) {
        if !self.charge_state_bytes(callable_env_bytes(&self.callable_env), it.span()) {
            return;
        }
        let source_entry = self.source_string_state();
        let entry = self.flow_entry();
        let loop_writes = loop_binding_writes(
            &it.body,
            Some(&it.test),
            None,
            HashSet::new(),
            self.functions,
            &self.callable_env,
        );
        self.mark_source_binding_writes_unbounded(&loop_writes);
        self.mark_callable_bindings_unbounded(&loop_writes);
        self.visit_expression(&it.test);

        self.visit_statement(&it.body);

        let source_exit = self.source_string_state();
        self.join_source_string_states(source_entry, source_exit, it.span());
        self.flow_join(entry);
    }

    /// Widen loop-carried writes before the body, which is visited before the test.
    pub(super) fn walk_js_do_while_statement(&mut self, it: &DoWhileStatement<'a>) {
        if !self.charge_state_bytes(callable_env_bytes(&self.callable_env), it.span()) {
            return;
        }
        let source_entry = self.source_string_state();
        let entry = self.flow_entry();
        let loop_writes = loop_binding_writes(
            &it.body,
            Some(&it.test),
            None,
            HashSet::new(),
            self.functions,
            &self.callable_env,
        );
        self.mark_source_binding_writes_unbounded(&loop_writes);
        self.mark_callable_bindings_unbounded(&loop_writes);

        self.visit_statement(&it.body);

        self.visit_expression(&it.test);
        let source_exit = self.source_string_state();
        self.join_source_string_states(source_entry, source_exit, it.span());
        self.flow_join(entry);
    }

    fn for_statement_left_lexical_names(
        &self,
        left: &oxc_ast::ast::ForStatementLeft<'a>,
    ) -> HashSet<String> {
        let mut names = HashSet::new();
        if let oxc_ast::ast::ForStatementLeft::VariableDeclaration(declaration) = left
            && declaration.kind != VariableDeclarationKind::Var
        {
            for declarator in &declaration.declarations {
                collect_binding_names(&declarator.id, &mut names);
            }
        }
        names
    }

    fn for_statement_left_assignment_names(
        &self,
        left: &oxc_ast::ast::ForStatementLeft<'a>,
    ) -> HashSet<String> {
        let mut bindings = AssignmentTargetBindings::default();
        if let Some(target) = left.as_assignment_target() {
            bindings.visit_assignment_target(target);
        }
        bindings.names
    }
}
