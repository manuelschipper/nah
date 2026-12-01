use std::collections::HashMap;

use oxc_ast::ast::{BindingPattern, Expression};
use oxc_span::GetSpan;

use super::reference_bindings::reference_binding;
use crate::js::bindings::CalleeBinding;
use crate::js::expression_values::unparen;

/// Array methods that call their callback with each element as its first
/// argument and never change the array.
const ELEMENT_CALLBACK_METHODS: &[&str] = &[
    "forEach",
    "map",
    "filter",
    "some",
    "every",
    "find",
    "findIndex",
    "flatMap",
];

/// Each iteration receiver whose array's elements are fixed where it is
/// declared: a never-rebound `name = [...]` binding whose every reference is
/// the receiver of an element-callback method call whose callback cannot
/// reach the array.
pub(super) fn collect_fixed_arrays(semantic: &oxc_semantic::Semantic<'_>) -> HashMap<u32, u32> {
    let scoping = semantic.scoping();
    let nodes = semantic.nodes();
    let mut out = HashMap::new();
    for symbol in scoping.symbol_ids() {
        let oxc_ast::AstKind::VariableDeclarator(declarator) =
            nodes.kind(scoping.symbol_declaration(symbol))
        else {
            continue;
        };
        let BindingPattern::BindingIdentifier(binding) = &declarator.id else {
            continue;
        };
        if !matches!(
            declarator.init.as_ref().map(unparen),
            Some(Expression::ArrayExpression(_))
        ) || !scoping.symbol_redeclarations(symbol).is_empty()
        {
            continue;
        }
        let mut receivers = Vec::new();
        let fixed = scoping
            .get_resolved_reference_ids(symbol)
            .iter()
            .all(|reference| {
                let reference = scoping.get_reference(*reference);
                let oxc_ast::AstKind::IdentifierReference(id) = nodes.kind(reference.node_id())
                else {
                    return false;
                };
                let member = nodes.parent_id(reference.node_id());
                let oxc_ast::AstKind::StaticMemberExpression(member_expr) = nodes.kind(member)
                else {
                    return false;
                };
                let oxc_ast::AstKind::CallExpression(call) = nodes.parent_kind(member) else {
                    return false;
                };
                receivers.push(id.span.start);
                !reference.is_write()
                    && matches!(&member_expr.object, Expression::Identifier(object) if object.span == id.span)
                    && ELEMENT_CALLBACK_METHODS.contains(&member_expr.property.name.as_str())
                    && call.callee.span() == member_expr.span
                    && call
                        .arguments
                        .first()
                        .and_then(|argument| argument.as_expression())
                        .is_some_and(|callback| callback_cannot_reach_array(semantic, callback))
            });
        if fixed {
            out.extend(
                receivers
                    .into_iter()
                    .map(|receiver| (receiver, binding.span.start)),
            );
        }
    }
    out
}

/// Whether an iteration callback provably never receives the array it
/// iterates, which the method passes as its third argument: an inline or
/// symbol-proven function with at most two formals, no rest parameter and no
/// `arguments`.
fn callback_cannot_reach_array(
    semantic: &oxc_semantic::Semantic<'_>,
    callback: &Expression<'_>,
) -> bool {
    let body_span = match unparen(callback) {
        Expression::FunctionExpression(function) => function.body.as_ref().map(|body| body.span),
        Expression::ArrowFunctionExpression(arrow) => Some(arrow.body.span),
        Expression::Identifier(id) => match reference_binding(semantic, id, 0) {
            Some(CalleeBinding::Function((start, end))) => Some(oxc_span::Span::new(start, end)),
            _ => None,
        },
        _ => None,
    };
    let Some(body_span) = body_span else {
        return false;
    };
    let nodes = semantic.nodes();
    let params = nodes.iter().find_map(|node| match node.kind() {
        oxc_ast::AstKind::Function(function)
            if function
                .body
                .as_ref()
                .is_some_and(|body| body.span == body_span) =>
        {
            Some(&function.params)
        }
        oxc_ast::AstKind::ArrowFunctionExpression(arrow) if arrow.body.span == body_span => {
            Some(&arrow.params)
        }
        _ => None,
    });
    params.is_some_and(|params| params.items.len() <= 2 && params.rest.is_none())
        && !nodes.iter().any(|node| {
            matches!(node.kind(), oxc_ast::AstKind::IdentifierReference(id)
                if id.name == "arguments"
                    && body_span.start <= id.span.start
                    && id.span.end <= body_span.end)
        })
}
