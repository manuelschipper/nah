//! What each reference to a function- or block-scoped binding holds, module-wise.
//!
//! `function main() { const fs = require('fs'); fs.rmSync(p) }` binds `fs` in
//! `main`'s scope. The name-keyed module maps of [`Bindings`] cannot tell that
//! local from a same-named parameter, test double or variable of another
//! scope, so a reference that reaches a local binding is answered here alone:
//! the module it holds (function declarations, arrows, async functions,
//! class methods and IIFEs alike), or [`JsLocalReference::Other`], which no
//! name-keyed map may override. Only references to module-scope bindings and
//! globals fall through to those maps. A binding the program writes after its
//! declaration holds no known module at a use.

use oxc_ast::AstKind;
use oxc_ast::ast::{BindingPattern, Expression, VariableDeclarator};

use super::api_module_bindings::resolve_js_api_module;
use crate::js::bindings::Bindings;
use crate::js::expression_values::unparen;

/// What a reference to a local binding holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::js) enum JsLocalReference {
    /// The module itself: `const fs = require('fs')`,
    /// `const fs = await import('node:fs')`, `const fsp = fs.promises`.
    Module(String),
    /// One member of the module: `const { rmSync } = require('fs')`,
    /// `const rm = fs.rmSync`, or `const { promises: fsp } = require('fs')`
    /// as (`fs`, `promises`).
    Member(String, String),
    /// A parameter, a value that is not a module, a rewritten binding, or a
    /// module the runtime's loader did not load (a `require` the program
    /// defines itself).
    Other,
}

/// Record in `bindings.local_references` what every reference to a
/// non-module-scope binding holds, keyed by the reference's span start.
/// Declarations are visited in source order, so a local alias of an earlier
/// local module (`const fsp = fs.promises`) resolves through it. A module is
/// named as [`Bindings`] names a module-scope initializer, so a `require`
/// some scope binds names nothing.
pub(in crate::js) fn bind_js_local_references(
    semantic: &oxc_semantic::Semantic<'_>,
    bindings: &mut Bindings,
) {
    let scoping = semantic.scoping();
    let nodes = semantic.nodes();
    for symbol in scoping.symbol_ids() {
        if scoping.symbol_scope_id(symbol) == scoping.root_scope_id() {
            continue;
        }
        let resolved = scoping.get_resolved_reference_ids(symbol);
        let rewritten = !scoping.symbol_redeclarations(symbol).is_empty()
            || resolved
                .iter()
                .any(|reference| scoping.get_reference(*reference).is_write());
        let holds = match nodes.kind(scoping.symbol_declaration(symbol)) {
            AstKind::VariableDeclarator(declarator) if !rewritten => {
                declared_module(declarator, symbol, bindings)
            }
            _ => JsLocalReference::Other,
        };
        for reference in resolved {
            let span = semantic.reference_span(scoping.get_reference(*reference));
            bindings.local_references.insert(span.start, holds.clone());
        }
    }
}

/// The module part a declarator binds to `symbol`.
fn declared_module(
    declarator: &VariableDeclarator<'_>,
    symbol: oxc_semantic::SymbolId,
    bindings: &Bindings,
) -> JsLocalReference {
    let Some(init) = &declarator.init else {
        return JsLocalReference::Other;
    };
    let module = bindings.js_initializer_module(init);
    match (&declarator.id, module) {
        (BindingPattern::BindingIdentifier(_), Some(module)) => JsLocalReference::Module(module),
        (BindingPattern::BindingIdentifier(_), None) => match unparen(init) {
            Expression::StaticMemberExpression(member) => resolve_js_api_module(
                &member.object,
                bindings,
            )
            .map_or(JsLocalReference::Other, |module| {
                JsLocalReference::Member(module, member.property.name.as_str().to_string())
            }),
            _ => JsLocalReference::Other,
        },
        (BindingPattern::ObjectPattern(pattern), Some(module)) => pattern
            .properties
            .iter()
            .find_map(|property| match &property.value {
                BindingPattern::BindingIdentifier(local)
                    if local.symbol_id.get() == Some(symbol) =>
                {
                    property.key.static_name()
                }
                _ => None,
            })
            .map_or(JsLocalReference::Other, |key| {
                JsLocalReference::Member(module, key.to_string())
            }),
        _ => JsLocalReference::Other,
    }
}
