//! Source strings recovered from JavaScript addition and template interpolation.

use effinterp_proto::ResourceExpr;
use oxc_ast::ast::{BinaryExpression, TemplateLiteral};
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;

use crate::js::source_string::{
    SourceStringValue, append_source_string_parts, source_string_resource,
};
use crate::js::walker::JsWalker;

impl<'a> JsWalker<'_, 'a> {
    /// Capture the left operand before the right can mutate its bindings, then follow coercion callbacks.
    pub(super) fn walk_js_binary_expression(&mut self, it: &BinaryExpression<'a>) {
        if it.operator.as_str() != "+" {
            walk::walk_binary_expression(self, it);
            self.retain_exception_source_state(it.span());
            return;
        }
        self.visit_expression(&it.left);
        let left = source_string_resource(
            &it.left,
            &self.source_env,
            &self.unbounded_source_env,
            self.process_runtime,
            &self.evaluated_source_strings,
        );
        self.visit_expression(&it.right);
        let right = source_string_resource(
            &it.right,
            &self.source_env,
            &self.unbounded_source_env,
            self.process_runtime,
            &self.evaluated_source_strings,
        );
        let resource = left.zip(right).map(|(left, right)| {
            let mut parts = Vec::new();
            append_source_string_parts(&mut parts, left);
            append_source_string_parts(&mut parts, right);
            ResourceExpr::Join { parts }
        });
        self.evaluated_source_strings.insert(
            (it.span.start, it.span.end),
            SourceStringValue {
                resource,
                concatenation: true,
            },
        );
        self.follow_plus_coercion_callbacks(&it.left);
        self.follow_plus_coercion_callbacks(&it.right);
        self.retain_exception_source_state(it.span());
    }

    /// Capture each interpolation and follow its coercion callbacks before evaluating the next.
    pub(super) fn walk_js_template_literal(&mut self, it: &TemplateLiteral<'a>) {
        if it.expressions.is_empty() {
            walk::walk_template_literal(self, it);
            return;
        }
        let mut parts = Vec::new();
        let mut bounded = true;
        for (index, quasi) in it.quasis.iter().enumerate() {
            match &quasi.value.cooked {
                Some(cooked) if !cooked.is_empty() => parts.push(ResourceExpr::Literal {
                    value: cooked.as_str().to_string(),
                }),
                Some(_) => {}
                None => bounded = false,
            }
            if let Some(expression) = it.expressions.get(index) {
                self.visit_expression(expression);
                match source_string_resource(
                    expression,
                    &self.source_env,
                    &self.unbounded_source_env,
                    self.process_runtime,
                    &self.evaluated_source_strings,
                ) {
                    Some(resource) => append_source_string_parts(&mut parts, resource),
                    None => bounded = false,
                }
                self.follow_plus_coercion_callbacks(expression);
                self.retain_exception_source_state(it.span());
            }
        }
        self.evaluated_source_strings.insert(
            (it.span.start, it.span.end),
            SourceStringValue {
                resource: bounded.then_some(ResourceExpr::Join { parts }),
                concatenation: true,
            },
        );
    }
}
