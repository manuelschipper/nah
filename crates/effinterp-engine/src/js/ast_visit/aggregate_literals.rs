//! Evaluation of array and object literals in the JavaScript effect walk.

use oxc_ast::ast::{ArrayExpression, ArrayExpressionElement, ObjectExpression, ObjectProperty};
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;

use crate::js::aggregate_alias::expression_aggregate_alias_paths;
use crate::js::source_string::{SourceStringValue, source_expression_key, source_string_resource};
use crate::js::walker::JsWalker;

impl<'a> JsWalker<'_, 'a> {
    /// An array spread can throw after its elements are evaluated.
    pub(super) fn walk_js_array_expression(&mut self, it: &ArrayExpression<'a>) {
        self.note_untracked_loader(it.span());
        walk::walk_array_expression(self, it);
        if it
            .elements
            .iter()
            .any(|element| matches!(element, ArrayExpressionElement::SpreadElement(_)))
        {
            self.retain_exception_source_state(it.span());
        }
    }

    /// Capture the element's source string and aliases before later elements can mutate them.
    pub(super) fn walk_js_array_expression_element(&mut self, it: &ArrayExpressionElement<'a>) {
        if let Some(expression) = it.as_expression() {
            self.evaluated_source_strings
                .remove(&source_expression_key(expression));
            self.evaluated_aggregate_aliases
                .remove(&source_expression_key(expression));
        }
        walk::walk_array_expression_element(self, it);
        let Some(expression) = it.as_expression() else {
            return;
        };
        let value = SourceStringValue {
            resource: source_string_resource(
                expression,
                &self.source_env,
                &self.unbounded_source_env,
                self.process_runtime,
                &self.evaluated_source_strings,
            ),
            concatenation: self.is_string_concatenation(expression),
        };
        self.evaluated_source_strings
            .insert(source_expression_key(expression), value);
        let aliases = expression_aggregate_alias_paths(
            self.nest.budget,
            expression,
            &self.aggregate_aliases,
            &self.evaluated_aggregate_aliases,
        );
        if !aliases.is_empty() {
            self.evaluated_aggregate_aliases
                .insert(source_expression_key(expression), aliases);
        }
    }

    /// An object spread can throw after its properties are evaluated.
    pub(super) fn walk_js_object_expression(&mut self, it: &ObjectExpression<'a>) {
        self.note_untracked_loader(it.span());
        walk::walk_object_expression(self, it);
        if it.properties.iter().any(|property| {
            matches!(
                property,
                oxc_ast::ast::ObjectPropertyKind::SpreadProperty(_)
            )
        }) {
            self.retain_exception_source_state(it.span());
        }
    }

    /// Evaluate a computed key before its value and capture the value before later properties run.
    pub(super) fn walk_js_object_property(&mut self, it: &ObjectProperty<'a>) {
        self.evaluated_source_strings
            .remove(&source_expression_key(&it.value));
        self.evaluated_aggregate_aliases
            .remove(&source_expression_key(&it.value));
        self.visit_property_key(&it.key);
        if it.computed {
            self.retain_exception_source_state(it.span());
        }
        self.visit_expression(&it.value);
        let value = SourceStringValue {
            resource: source_string_resource(
                &it.value,
                &self.source_env,
                &self.unbounded_source_env,
                self.process_runtime,
                &self.evaluated_source_strings,
            ),
            concatenation: self.is_string_concatenation(&it.value),
        };
        self.evaluated_source_strings
            .insert(source_expression_key(&it.value), value);
        let aliases = expression_aggregate_alias_paths(
            self.nest.budget,
            &it.value,
            &self.aggregate_aliases,
            &self.evaluated_aggregate_aliases,
        );
        if !aliases.is_empty() {
            self.evaluated_aggregate_aliases
                .insert(source_expression_key(&it.value), aliases);
        }
    }
}
