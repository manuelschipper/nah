//! Rust closure captures used to invalidate bindings across calls.

use std::collections::{HashMap, HashSet};

use syn::Expr;
use syn::visit::Visit;

use crate::lang::rust::deferred_calls::future_name;
use crate::lang::rust::syntax::{closure_expr, single_ident};

use super::RustValueState;
use super::pattern_bindings::rust_pattern_binding_names;

#[derive(Default)]
pub(super) struct RustClosureCaptureVisitor {
    pub(super) names: HashSet<String>,
}

impl<'ast> Visit<'ast> for RustClosureCaptureVisitor {
    fn visit_expr_closure(&mut self, closure: &'ast syn::ExprClosure) {
        let mut nested = RustClosureCaptureVisitor::default();
        nested.visit_expr(&closure.body);
        let unit_variants = HashMap::new();
        for input in &closure.inputs {
            let mut names = Vec::new();
            rust_pattern_binding_names(input, &mut names, &unit_variants);
            for name in names {
                nested.names.remove(&name);
            }
        }
        self.names.extend(nested.names);
    }

    fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
        if let Some(name) = single_ident(&path.path) {
            self.names.insert(name);
        }
    }

    fn visit_macro(&mut self, macro_: &'ast syn::Macro) {
        collect_token_idents(macro_.tokens.clone(), &mut self.names);
    }
}

fn collect_token_idents(tokens: proc_macro2::TokenStream, names: &mut HashSet<String>) {
    for token in tokens {
        match token {
            proc_macro2::TokenTree::Group(group) => collect_token_idents(group.stream(), names),
            proc_macro2::TokenTree::Ident(ident) => {
                names.insert(ident.to_string());
            }
            _ => {}
        }
    }
}

fn literal_closure_captures(expr: &Expr, state: &RustValueState) -> Option<HashSet<String>> {
    let closure = closure_expr(expr)?;
    let mut visitor = RustClosureCaptureVisitor::default();
    visitor.visit_expr(&closure.body);
    let unit_variants = HashMap::new();
    for input in &closure.inputs {
        let mut names = Vec::new();
        rust_pattern_binding_names(input, &mut names, &unit_variants);
        for name in names {
            visitor.names.remove(&name);
        }
    }
    visitor
        .names
        .retain(|name| state.values.contains_key(name) || state.commands.contains_key(name));
    Some(visitor.names)
}

/// Recover Rust closure captures from the literal body or an existing closure binding.
pub(super) fn rust_closure_captures(
    expr: &Expr,
    state: &RustValueState,
) -> Option<HashSet<String>> {
    literal_closure_captures(expr, state)
        .or_else(|| future_name(expr).and_then(|name| state.closures.get(&name).cloned()))
}
