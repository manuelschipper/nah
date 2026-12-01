//! Rust macro values for collections and literal format templates.

use std::collections::HashMap;

use syn::Expr;

use crate::lang::rust::model::rust_unwalked_call_value;
use crate::lang::rust::syntax::{mutated_base_ident, single_ident};
use crate::{SemanticValue, SemanticValueKind};

use super::aggregate_values::rust_collection_value;
use super::{RustValueAnalyzer, RustValueState, invalidate_value_binding};

impl RustValueAnalyzer<'_, '_> {
    /// Recover `vec!` and `format!` values from comma-separated expressions.
    /// Other macros with those arguments invalidate the referenced bindings.
    pub(super) fn rust_macro_value(
        &mut self,
        macro_: &syn::Macro,
        state: &mut RustValueState,
    ) -> SemanticValue {
        let name = macro_
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string())
            .unwrap_or_default();
        let Ok(elements) = macro_
            .parse_body_with(syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated)
        else {
            return SemanticValue::unresolved("macro_value");
        };
        if name == "vec" {
            return rust_collection_value(
                elements
                    .iter()
                    .map(|element| self.expr(element, state))
                    .collect(),
            );
        }
        if name == "format" {
            let Some(Expr::Lit(template)) = elements.first() else {
                for element in &elements {
                    self.expr(element, state);
                }
                return SemanticValue::unresolved("macro_value");
            };
            let syn::Lit::Str(template) = &template.lit else {
                for element in &elements {
                    self.expr(element, state);
                }
                return SemanticValue::unresolved("macro_value");
            };
            let mut arguments = Vec::new();
            let mut named = HashMap::new();
            for element in elements.iter().skip(1) {
                if let Expr::Assign(assign) = element
                    && let Expr::Path(path) = &*assign.left
                    && let Some(name) = single_ident(&path.path)
                {
                    let value = self.expr(&assign.right, state);
                    named.insert(name, rust_unwalked_call_value(&assign.right, value));
                } else {
                    let value = self.expr(element, state);
                    arguments.push(rust_unwalked_call_value(element, value));
                }
            }
            return format_value(&template.value(), &arguments, &named, state);
        }
        for element in &elements {
            self.expr(element, state);
            if let Some(name) = mutated_base_ident(element) {
                invalidate_value_binding(state, &name);
            }
        }
        SemanticValue::unresolved("macro_value")
    }
}

/// A Rust format template needs literal text and accepts only empty or named placeholders.
fn format_value(
    template: &str,
    positional: &[SemanticValue],
    named: &HashMap<String, SemanticValue>,
    state: &RustValueState,
) -> SemanticValue {
    if template.contains("{{") || template.contains("}}") {
        return SemanticValue::unresolved("macro_value");
    }
    let mut parts = Vec::new();
    let mut rest = template;
    let mut positional_index = 0;
    let mut has_literal = false;
    while let Some(open) = rest.find('{') {
        let literal = &rest[..open];
        if literal.contains('}') {
            return SemanticValue::unresolved("macro_value");
        }
        if !literal.is_empty() {
            has_literal = true;
            parts.push(SemanticValue::literal(literal));
        }
        let placeholder = &rest[open + 1..];
        let Some(close) = placeholder.find('}') else {
            return SemanticValue::unresolved("macro_value");
        };
        let name = &placeholder[..close];
        let value = if name.is_empty() {
            let Some(value) = positional.get(positional_index) else {
                return SemanticValue::unresolved("macro_value");
            };
            positional_index += 1;
            value.clone()
        } else if rust_format_ident(name) {
            named
                .get(name)
                .or_else(|| state.values.get(name))
                .cloned()
                .unwrap_or_else(|| SemanticValue::unresolved("value"))
        } else {
            return SemanticValue::unresolved("macro_value");
        };
        parts.push(value);
        rest = &placeholder[close + 1..];
    }
    if rest.contains('}') {
        return SemanticValue::unresolved("macro_value");
    }
    if !rest.is_empty() {
        has_literal = true;
        parts.push(SemanticValue::literal(rest));
    }
    if !has_literal {
        return SemanticValue::unresolved("macro_value");
    }
    SemanticValue::new(SemanticValueKind::Join(parts))
}

fn rust_format_ident(value: &str) -> bool {
    let mut chars = value.chars();
    chars
        .next()
        .is_some_and(|character| character == '_' || character.is_alphabetic())
        && chars.all(|character| character == '_' || character.is_alphanumeric())
}
