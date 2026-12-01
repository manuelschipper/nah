//! The JavaScript effect walk over the syntax tree. Oxc's visitor hooks dispatch
//! to the owners below while expression and statement entry enforce walk limits.

use oxc_ast::ast::{
    AccessorProperty, ArrayExpression, ArrayExpressionElement, AssignmentExpression,
    AssignmentTarget, AwaitExpression, BinaryExpression, BlockStatement, CallExpression,
    CatchClause, ChainExpression, Class, ComputedMemberExpression, ConditionalExpression,
    DoWhileStatement, ExportAllDeclaration, ExportNamedDeclaration, Expression, ForInStatement,
    ForOfStatement, ForStatement, FormalParameters, FunctionBody, IdentifierReference, IfStatement,
    ImportDeclaration, ImportExpression, LabeledStatement, LogicalExpression, MethodDefinition,
    NewExpression, ObjectExpression, ObjectProperty, PrivateInExpression, PropertyDefinition,
    ReturnStatement, Statement, StaticBlock, StaticMemberExpression, SwitchStatement,
    TSImportEqualsDeclaration, TaggedTemplateExpression, TemplateLiteral, ThrowStatement,
    TryStatement, UnaryExpression, UpdateExpression, VariableDeclaration, VariableDeclarator,
    WhileStatement, WithStatement,
};
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;

use super::expression_values::unparen;
use super::walker::JsWalker;

mod aggregate_literals;
mod binding_writes;
mod call_evaluation;
mod class_definitions;
mod conditional_branches;
mod environment_members;
mod exception_paths;
mod lexical_scopes;
mod loop_bindings;
mod module_dependencies;
mod string_concatenation;

impl<'a> Visit<'a> for JsWalker<'_, 'a> {
    fn visit_expression(&mut self, it: &Expression<'a>) {
        if !self.enter_walk() {
            return;
        }
        let guard = self.bindings.guards.at(effinterp_proto::ByteSpan {
            start: it.span().start,
            end: it.span().end,
        });
        if let Some(guard) = &guard {
            self.builder.push_condition(guard.clone());
        }
        let previous_site =
            std::mem::replace(&mut self.condition_site, (it.span().start, it.span().end));
        walk::walk_expression(self, it);
        self.condition_site = previous_site;
        if guard.is_some() {
            self.builder.pop_condition();
        }
        self.observe_state_budget(it.span());
        if matches!(it, Expression::Identifier(identifier)
            if self.runtime_missing_identifier_spans.contains(&identifier.span.start))
        {
            self.retain_exception_source_state(it.span());
        }
        self.walk_depth -= 1;
    }

    fn visit_statement(&mut self, it: &Statement<'a>) {
        if !self.enter_walk() {
            return;
        }
        let enclosing = (self.own_statement, self.direct_statement);
        if let Statement::ExpressionStatement(statement) = it {
            self.own_statement = Some(unparen(&statement.expression).span().start);
            self.direct_statement = self.own_statement.filter(|_| self.statement_depth == 0);
        }
        // A bare block runs its statements as surely as it runs itself.
        let nests = !matches!(it, Statement::BlockStatement(_));
        self.statement_depth += u32::from(nests);
        walk::walk_statement(self, it);
        if self.completion_statement == Some(it.span())
            && let Statement::ExpressionStatement(statement) = it
        {
            self.print_completion_value(&statement.expression);
        }
        self.statement_depth -= u32::from(nests);
        (self.own_statement, self.direct_statement) = enclosing;
        self.observe_state_budget(it.span());
        self.walk_depth -= 1;
    }

    fn visit_variable_declaration(&mut self, it: &VariableDeclaration<'a>) {
        self.walk_js_variable_declaration(it);
    }

    // Function bodies and parameters run only when a call reaches them.
    fn visit_function_body(&mut self, _it: &FunctionBody<'a>) {}

    fn visit_formal_parameters(&mut self, _it: &FormalParameters<'a>) {}

    fn visit_array_expression(&mut self, it: &ArrayExpression<'a>) {
        self.walk_js_array_expression(it);
    }

    fn visit_array_expression_element(&mut self, it: &ArrayExpressionElement<'a>) {
        self.walk_js_array_expression_element(it);
    }

    fn visit_object_expression(&mut self, it: &ObjectExpression<'a>) {
        self.walk_js_object_expression(it);
    }

    fn visit_object_property(&mut self, it: &ObjectProperty<'a>) {
        self.walk_js_object_property(it);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        self.walk_js_variable_declarator(it);
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        self.walk_js_assignment_expression(it);
    }

    fn visit_update_expression(&mut self, it: &UpdateExpression<'a>) {
        self.walk_js_update_expression(it);
    }

    fn visit_unary_expression(&mut self, it: &UnaryExpression<'a>) {
        self.walk_js_unary_expression(it);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        self.walk_js_call_expression(it);
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        self.walk_js_new_expression(it);
    }

    fn visit_return_statement(&mut self, it: &ReturnStatement<'a>) {
        self.walk_js_return_statement(it);
    }

    fn visit_class(&mut self, it: &Class<'a>) {
        self.walk_js_class(it);
    }

    fn visit_method_definition(&mut self, it: &MethodDefinition<'a>) {
        self.walk_js_method_definition(it);
    }

    fn visit_property_definition(&mut self, it: &PropertyDefinition<'a>) {
        self.walk_js_property_definition(it);
    }

    fn visit_accessor_property(&mut self, it: &AccessorProperty<'a>) {
        self.walk_js_accessor_property(it);
    }

    fn visit_static_block(&mut self, it: &StaticBlock<'a>) {
        self.walk_js_static_block(it);
    }

    fn visit_logical_expression(&mut self, it: &LogicalExpression<'a>) {
        self.walk_js_logical_expression(it);
    }

    fn visit_conditional_expression(&mut self, it: &ConditionalExpression<'a>) {
        self.walk_js_conditional_expression(it);
    }

    fn visit_if_statement(&mut self, it: &IfStatement<'a>) {
        self.walk_js_if_statement(it);
    }

    fn visit_labeled_statement(&mut self, it: &LabeledStatement<'a>) {
        self.walk_js_labeled_statement(it);
    }

    fn visit_switch_statement(&mut self, it: &SwitchStatement<'a>) {
        self.walk_js_switch_statement(it);
    }

    fn visit_static_member_expression(&mut self, it: &StaticMemberExpression<'a>) {
        self.walk_js_static_member_expression(it);
    }

    fn visit_computed_member_expression(&mut self, it: &ComputedMemberExpression<'a>) {
        self.walk_js_computed_member_expression(it);
    }

    fn visit_assignment_target(&mut self, it: &AssignmentTarget<'a>) {
        self.walk_js_assignment_target(it);
    }

    fn visit_try_statement(&mut self, it: &TryStatement<'a>) {
        self.walk_js_try_statement(it);
    }

    fn visit_catch_clause(&mut self, it: &CatchClause<'a>) {
        self.walk_js_catch_clause(it);
    }

    fn visit_throw_statement(&mut self, it: &ThrowStatement<'a>) {
        self.walk_js_throw_statement(it);
    }

    fn visit_await_expression(&mut self, it: &AwaitExpression<'a>) {
        self.walk_js_await_expression(it);
    }

    fn visit_private_in_expression(&mut self, it: &PrivateInExpression<'a>) {
        self.walk_js_private_in_expression(it);
    }

    fn visit_tagged_template_expression(&mut self, it: &TaggedTemplateExpression<'a>) {
        self.walk_js_tagged_template_expression(it);
    }

    fn visit_block_statement(&mut self, it: &BlockStatement<'a>) {
        self.walk_js_block_statement(it);
    }

    fn visit_with_statement(&mut self, it: &WithStatement<'a>) {
        self.walk_js_with_statement(it);
    }

    fn visit_for_statement(&mut self, it: &ForStatement<'a>) {
        self.walk_js_for_statement(it);
    }

    fn visit_for_of_statement(&mut self, it: &ForOfStatement<'a>) {
        self.walk_js_for_of_statement(it);
    }

    fn visit_for_in_statement(&mut self, it: &ForInStatement<'a>) {
        self.walk_js_for_in_statement(it);
    }

    fn visit_while_statement(&mut self, it: &WhileStatement<'a>) {
        self.walk_js_while_statement(it);
    }

    fn visit_do_while_statement(&mut self, it: &DoWhileStatement<'a>) {
        self.walk_js_do_while_statement(it);
    }

    fn visit_import_declaration(&mut self, it: &ImportDeclaration<'a>) {
        self.walk_js_import_declaration(it);
    }

    fn visit_export_named_declaration(&mut self, it: &ExportNamedDeclaration<'a>) {
        self.walk_js_export_named_declaration(it);
    }

    fn visit_export_all_declaration(&mut self, it: &ExportAllDeclaration<'a>) {
        self.walk_js_export_all_declaration(it);
    }

    fn visit_ts_import_equals_declaration(&mut self, it: &TSImportEqualsDeclaration<'a>) {
        self.walk_js_ts_import_equals_declaration(it);
    }

    fn visit_import_expression(&mut self, it: &ImportExpression<'a>) {
        self.walk_js_import_expression(it);
    }

    fn visit_binary_expression(&mut self, it: &BinaryExpression<'a>) {
        self.walk_js_binary_expression(it);
    }

    fn visit_template_literal(&mut self, it: &TemplateLiteral<'a>) {
        self.walk_js_template_literal(it);
    }

    fn visit_chain_expression(&mut self, it: &ChainExpression<'a>) {
        self.walk_js_optional_chain(it);
    }

    fn visit_identifier_reference(&mut self, it: &IdentifierReference<'a>) {
        self.walk_js_console_reference(it);
    }
}
