//! Expression wrappers erased by JavaScript or TypeScript and literal branch tests.

use oxc_ast::ast::{Expression, TemplateLiteral};

/// The truth of an `if` test that is a literal, whose other arm never runs.
pub(super) fn literal_truth(test: &Expression<'_>) -> Option<bool> {
    match unparen(test) {
        Expression::BooleanLiteral(literal) => Some(literal.value),
        Expression::NullLiteral(_) => Some(false),
        Expression::NumericLiteral(literal) => {
            Some(literal.value != 0.0 && !literal.value.is_nan())
        }
        _ => None,
    }
}

/// Unwrap parentheses and erased TypeScript syntax to reach the runtime expression.
pub(super) fn unparen<'a, 'b>(expr: &'b Expression<'a>) -> &'b Expression<'a> {
    match expr {
        Expression::ParenthesizedExpression(p) => unparen(&p.expression),
        Expression::TSAsExpression(e) => unparen(&e.expression),
        Expression::TSSatisfiesExpression(e) => unparen(&e.expression),
        Expression::TSTypeAssertion(e) => unparen(&e.expression),
        Expression::TSNonNullExpression(e) => unparen(&e.expression),
        Expression::TSInstantiationExpression(e) => unparen(&e.expression),
        other => other,
    }
}

/// A comma expression exposes only its last value as the callee.
pub(super) fn sequence_callee_value<'a, 'b>(expr: &'b Expression<'a>) -> &'b Expression<'a> {
    let expr = unparen(expr);
    match expr {
        Expression::SequenceExpression(sequence) => sequence
            .expressions
            .last()
            .map(sequence_callee_value)
            .unwrap_or(expr),
        _ => expr,
    }
}

/// Strip grouping and `await` so `await import('m')` and `(require('m'))`
/// resolve the same as the bare form.
pub(super) fn unwrap_awaited_expression<'a, 'b>(expr: &'b Expression<'a>) -> &'b Expression<'a> {
    match expr {
        Expression::ParenthesizedExpression(p) => unwrap_awaited_expression(&p.expression),
        Expression::AwaitExpression(a) => unwrap_awaited_expression(&a.argument),
        Expression::TSAsExpression(e) => unwrap_awaited_expression(&e.expression),
        Expression::TSSatisfiesExpression(e) => unwrap_awaited_expression(&e.expression),
        Expression::TSTypeAssertion(e) => unwrap_awaited_expression(&e.expression),
        Expression::TSNonNullExpression(e) => unwrap_awaited_expression(&e.expression),
        Expression::TSInstantiationExpression(e) => unwrap_awaited_expression(&e.expression),
        other => other,
    }
}

/// Recover cooked template text. The caller must check `expressions.is_empty()` first.
/// Returns `None` if any quasi lacks a cooked value.
pub(super) fn cooked_template_string(template: &TemplateLiteral<'_>) -> Option<String> {
    let mut text = String::new();
    for quasi in &template.quasis {
        text.push_str(quasi.value.cooked.as_ref()?.as_str());
    }
    Some(text)
}
