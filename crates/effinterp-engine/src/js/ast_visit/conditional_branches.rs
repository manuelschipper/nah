//! Source-string and producer state across JavaScript conditional branches.

use std::collections::HashSet;

use oxc_ast::ast::{
    ConditionalExpression, IfStatement, LabeledStatement, LogicalExpression, Statement,
    SwitchStatement,
};
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;

use crate::js::bindings::collect_scope_binding_names;
use crate::js::control::{
    SequentialStop, statement_sequential_stop, statement_sequential_stop_in_switch,
};
use crate::js::expression_values::literal_truth;
use crate::js::walker::JsWalker;

impl<'a> JsWalker<'_, 'a> {
    /// Join the right operand's state with the state where short circuiting skips it.
    pub(super) fn walk_js_logical_expression(&mut self, it: &LogicalExpression<'a>) {
        self.visit_expression(&it.left);
        let branch_entry = self.source_string_state();

        self.visit_expression(&it.right);

        let right = self.source_string_state();
        self.join_source_string_states(branch_entry, right, it.span());
    }

    /// Both arms start with the state left by evaluating the test.
    pub(super) fn walk_js_conditional_expression(&mut self, it: &ConditionalExpression<'a>) {
        self.visit_expression(&it.test);
        let branch_entry = self.source_string_state();

        self.visit_expression(&it.consequent);

        let consequent = self.source_string_state();
        self.restore_source_string_state(branch_entry);

        self.visit_expression(&it.alternate);

        let alternate = self.source_string_state();
        self.join_source_string_states(consequent, alternate, it.span());
    }

    // Conditionally-executed constructs isolate their def-use bindings: a
    // variable assigned inside a branch or loop body has no single unambiguous
    // producer at the join (the block may not have run, or a sibling branch may
    // assign it differently), so its tracking is dropped there. Within-block
    // producer→consumer edges still form during the walk.
    /// A literal test selects one arm. If only one arm continues, it alone supplies the state past the branch.
    pub(super) fn walk_js_if_statement(&mut self, it: &IfStatement<'a>) {
        if let Some(taken) = literal_truth(&it.test) {
            self.visit_expression(&it.test);
            if taken {
                self.visit_statement(&it.consequent);
            } else if let Some(alternate) = &it.alternate {
                self.visit_statement(alternate);
            }
            return;
        }
        let flow_entry = self.flow_entry();
        self.visit_expression(&it.test);
        let branch_entry = self.source_string_state();

        self.visit_statement(&it.consequent);

        let consequent = self.source_string_state();
        let consequent_stops = statement_sequential_stop(&it.consequent).is_some();
        self.restore_source_string_state(branch_entry.clone());
        let alternate_stops = if let Some(alternate) = &it.alternate {
            self.visit_statement(alternate);

            statement_sequential_stop(alternate).is_some()
        } else {
            false
        };
        let alternate = self.source_string_state();
        match (consequent_stops, alternate_stops) {
            (true, false) => self.restore_source_string_state(alternate),
            (false, true) => self.restore_source_string_state(consequent),
            _ => self.join_source_string_states(consequent, alternate, it.span()),
        }
        self.flow_join(flow_entry);
    }

    /// A labeled switch break can contribute state after the switch.
    pub(super) fn walk_js_labeled_statement(&mut self, it: &LabeledStatement<'a>) {
        if let Statement::SwitchStatement(statement) = &it.body {
            self.labeled_switches
                .push((statement.span.start, it.label.name.as_str().to_string()));
            walk::walk_labeled_statement(self, it);
            self.labeled_switches.pop();
        } else {
            walk::walk_labeled_statement(self, it);
        }
    }

    /// Case tests accumulate state in order. Switch fallthrough joins the previous case's exit with a direct match.
    pub(super) fn walk_js_switch_statement(&mut self, it: &SwitchStatement<'a>) {
        let switch_label = self
            .labeled_switches
            .last()
            .filter(|(span, _)| *span == it.span.start)
            .map(|(_, label)| label.clone());
        let scope_entry = self.source_string_state();
        let mut lexical_names = HashSet::new();
        for case in &it.cases {
            for statement in &case.consequent {
                if let Some(declaration) = statement.as_declaration() {
                    collect_scope_binding_names(declaration, false, &mut lexical_names);
                }
            }
        }
        let entry = self.flow_entry();
        self.visit_expression(&it.discriminant);
        self.shadow_bindings(it.span, &lexical_names);
        self.mark_source_bindings_unbounded(&lexical_names);
        let switch_entry = self.source_string_state();
        let mut matched_entries = Vec::with_capacity(it.cases.len());
        for case in &it.cases {
            if let Some(test) = &case.test {
                self.visit_expression(test);
                matched_entries.push(Some(self.source_string_state()));
            } else {
                matched_entries.push(None);
            }
        }
        let unmatched = self.source_string_state();
        let mut fallthrough = None;
        let mut exits = Vec::new();
        for (case, matched) in it.cases.iter().zip(matched_entries) {
            let matched = matched.unwrap_or_else(|| unmatched.clone());
            self.restore_source_string_state(matched.clone());
            if let Some(previous) = fallthrough {
                self.join_source_string_states(previous, matched, it.span());
            }
            let mut stop = None;
            for statement in &case.consequent {
                self.visit_statement(statement);
                if let Some(statement_stop) =
                    statement_sequential_stop_in_switch(statement, switch_label.as_deref())
                {
                    stop = Some(statement_stop);
                    break;
                }
            }
            let case_exit = self.source_string_state();
            match stop {
                None => {
                    fallthrough = Some(case_exit);
                }
                Some(SequentialStop::SwitchBreak) => {
                    fallthrough = None;
                    exits.push(case_exit);
                }
                Some(SequentialStop::Abrupt) => {
                    fallthrough = None;
                }
            }
        }
        if let Some(fallthrough) = fallthrough {
            exits.push(fallthrough);
        }
        if !it.cases.iter().any(|case| case.test.is_none()) {
            exits.push(unmatched);
        }
        let mut exits = exits.into_iter();
        if let Some(first) = exits.next() {
            self.restore_source_string_state(first);
            for exit in exits {
                let joined = self.source_string_state();
                self.join_source_string_states(joined, exit, it.span());
            }
        } else {
            self.restore_source_string_state(switch_entry);
        }
        self.restore_source_string_names(&scope_entry, &lexical_names);
        self.unshadow_bindings();
        self.flow_join(entry);
    }
}
