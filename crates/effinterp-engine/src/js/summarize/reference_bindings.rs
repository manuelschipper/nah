use std::collections::HashMap;

use oxc_ast::ast::{BindingPattern, Expression};

use super::MAX_ALIAS_HOPS;
use super::import_bindings::commonjs_required_member;
use crate::js::bindings::CalleeBinding;
use crate::js::expression_values::unparen;
use crate::js::resolve;

/// Bind each name a function is called or passed through, from the scope
/// it is read in, so parameters, block and loop variables, catch parameters
/// and hoisted declarations shadow outer namesakes exactly as JavaScript
/// resolves them.
pub(super) fn collect_reference_bindings(
    semantic: &oxc_semantic::Semantic<'_>,
) -> HashMap<u32, CalleeBinding> {
    let mut out = HashMap::new();
    for node in semantic.nodes().iter() {
        let oxc_ast::AstKind::IdentifierReference(id) = node.kind() else {
            continue;
        };
        if let Some(binding) = reference_binding(semantic, id, 0) {
            out.insert(id.span.start, binding);
        }
    }
    out
}

/// The function one reference binds to, following `const alias = name`
/// through each name's own symbol. None for an import, a `require` binding or
/// a global, which the module's imports resolve.
pub(super) fn reference_binding(
    semantic: &oxc_semantic::Semantic<'_>,
    id: &oxc_ast::ast::IdentifierReference<'_>,
    hops: u32,
) -> Option<CalleeBinding> {
    let scoping = semantic.scoping();
    let symbol = scoping.get_reference(id.reference_id.get()?).symbol_id()?;
    if scoping.symbol_flags(symbol).is_import() {
        return None;
    }
    let rebound = !scoping.symbol_redeclarations(symbol).is_empty()
        || scoping
            .get_resolved_reference_ids(symbol)
            .iter()
            .any(|reference| scoping.get_reference(*reference).is_write());
    let body = match semantic.nodes().kind(scoping.symbol_declaration(symbol)) {
        oxc_ast::AstKind::Function(function) => function.body.as_ref().map(|body| body.span),
        oxc_ast::AstKind::VariableDeclarator(declarator) => {
            let alias = matches!(declarator.id, BindingPattern::BindingIdentifier(_));
            match declarator.init.as_ref().map(unparen) {
                Some(Expression::FunctionExpression(function)) if alias => {
                    function.body.as_ref().map(|body| body.span)
                }
                Some(Expression::ArrowFunctionExpression(arrow)) if alias => Some(arrow.body.span),
                Some(Expression::Identifier(target)) if alias && !rebound => {
                    return Some(if hops < MAX_ALIAS_HOPS {
                        reference_binding(semantic, target, hops + 1)
                            .unwrap_or(CalleeBinding::Opaque)
                    } else {
                        CalleeBinding::Opaque
                    });
                }
                // A `require` binding resolves through the module's imports.
                Some(init)
                    if resolve::require_module(init).is_some()
                        || commonjs_required_member(init).is_some() =>
                {
                    return None;
                }
                _ => None,
            }
        }
        _ => None,
    };
    Some(match body {
        Some(span) if !rebound => CalleeBinding::Function((span.start, span.end)),
        _ if rebound && may_hold_function(semantic, symbol) => CalleeBinding::Rebound,
        _ => CalleeBinding::Opaque,
    })
}

/// Whether a declaration or assignment of `symbol` gives it a function or
/// another name's value.
fn may_hold_function(
    semantic: &oxc_semantic::Semantic<'_>,
    symbol: oxc_semantic::SymbolId,
) -> bool {
    let scoping = semantic.scoping();
    let nodes = semantic.nodes();
    let function_like = |expr: &Expression<'_>| {
        matches!(
            unparen(expr),
            Expression::FunctionExpression(_)
                | Expression::ArrowFunctionExpression(_)
                | Expression::Identifier(_)
        )
    };
    let declared = std::iter::once(scoping.symbol_declaration(symbol)).chain(
        scoping
            .symbol_redeclarations(symbol)
            .iter()
            .map(|redeclaration| redeclaration.declaration),
    );
    let assigned = scoping
        .get_resolved_reference_ids(symbol)
        .iter()
        .map(|reference| scoping.get_reference(*reference))
        .filter(|reference| reference.is_write())
        .map(|reference| nodes.parent_id(reference.node_id()));
    declared.chain(assigned).any(|node| match nodes.kind(node) {
        oxc_ast::AstKind::Function(_) => true,
        oxc_ast::AstKind::VariableDeclarator(declarator) => {
            declarator.init.as_ref().is_some_and(function_like)
        }
        oxc_ast::AstKind::AssignmentExpression(assignment) => function_like(&assignment.right),
        _ => false,
    })
}
