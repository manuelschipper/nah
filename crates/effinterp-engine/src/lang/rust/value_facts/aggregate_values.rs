//! Rust struct, variant and collection values and their projections.

use std::collections::BTreeMap;

use syn::Expr;

use crate::{
    ObjectIdentity, ObjectValue, SemanticValue, SemanticValueKind, ValueLimits, join_branches,
    property_access,
};

use super::branch_values::{is_rust_branch, join_live_rust_values, rust_branch_value};
use super::{RustValueAnalyzer, RustValueState};

impl RustValueAnalyzer<'_, '_> {
    /// Evaluate a Rust struct update's base before overwriting its explicitly set fields.
    pub(super) fn rust_struct_value(
        &mut self,
        struct_: &syn::ExprStruct,
        state: &mut RustValueState,
    ) -> SemanticValue {
        let mut properties = BTreeMap::new();
        if let Some(rest) = &struct_.rest
            && let SemanticValueKind::Object(object) = self.expr(rest, state).kind
        {
            properties = object.properties;
        }
        for field in &struct_.fields {
            let name = match &field.member {
                syn::Member::Named(name) => name.to_string(),
                syn::Member::Unnamed(index) => index.index.to_string(),
            };
            properties.insert(name, self.expr(&field.expr, state));
        }
        rust_object_value(
            struct_
                .path
                .segments
                .last()
                .map(|segment| segment.ident.to_string())
                .unwrap_or_default(),
            properties,
        )
    }

    /// Resolve a Rust collection index only with a literal integer position.
    pub(super) fn rust_collection_index(
        &mut self,
        index: &syn::ExprIndex,
        state: &mut RustValueState,
    ) -> SemanticValue {
        let base = self.expr(&index.expr, state);
        let position = integer_literal(&index.index);
        match (&base.kind, position) {
            (SemanticValueKind::Collection { elements, .. }, Some(position)) => elements
                .get(position)
                .cloned()
                .unwrap_or_else(|| SemanticValue::unresolved("collection_element")),
            _ => SemanticValue::unresolved("collection_element"),
        }
    }
}

pub(super) fn rust_object_value(
    name: String,
    properties: BTreeMap<String, SemanticValue>,
) -> SemanticValue {
    SemanticValue::new(SemanticValueKind::Object(ObjectValue {
        identity: ObjectIdentity::Class {
            name,
            constructor: Vec::new(),
        },
        properties,
    }))
}

pub(super) fn rust_variant_value(name: &str, values: Vec<SemanticValue>) -> SemanticValue {
    rust_object_value(
        name.to_string(),
        values
            .into_iter()
            .enumerate()
            .map(|(index, value)| (index.to_string(), value))
            .collect(),
    )
}

pub(super) fn rust_collection_value(elements: Vec<SemanticValue>) -> SemanticValue {
    SemanticValue::new(SemanticValueKind::Collection {
        elements,
        properties: BTreeMap::new(),
    })
}

/// Keep Rust branch aliases on projected fields.
pub(super) fn rust_property_access(
    value: &SemanticValue,
    name: &str,
    limits: ValueLimits,
) -> SemanticValue {
    match &value.kind {
        SemanticValueKind::Alias {
            name: branch,
            value,
        } if is_rust_branch(branch) => {
            rust_branch_value(branch, rust_property_access(value, name, limits))
        }
        SemanticValueKind::Union(alternatives) => join_branches(
            alternatives
                .iter()
                .map(|alternative| rust_property_access(alternative, name, limits)),
            limits,
        ),
        _ => property_access(value, name, limits),
    }
}

/// Join the possible Rust collection elements without dropping their branch aliases.
pub(super) fn rust_collection_element(
    value: &SemanticValue,
    value_limits: crate::ValueLimits,
) -> SemanticValue {
    match &value.kind {
        SemanticValueKind::Collection { elements, .. } => {
            join_live_rust_values(elements.clone(), value_limits)
        }
        SemanticValueKind::Union(alternatives) => join_live_rust_values(
            alternatives
                .iter()
                .map(|value| rust_collection_element(value, value_limits))
                .collect::<Vec<_>>(),
            value_limits,
        ),
        SemanticValueKind::Alias {
            name: branch,
            value,
        } if is_rust_branch(branch) => {
            rust_branch_value(branch, rust_collection_element(value, value_limits))
        }
        _ => SemanticValue::unresolved("collection_element"),
    }
}

/// Project payloads from the selected Rust variants and preserve branch aliases.
pub(super) fn peel_rust_wrapper(
    value: SemanticValue,
    variants: &[&str],
    value_limits: crate::ValueLimits,
) -> SemanticValue {
    match value.kind {
        SemanticValueKind::Alias { name, value } if is_rust_branch(&name) => {
            rust_branch_value(&name, peel_rust_wrapper(*value, variants, value_limits))
        }
        SemanticValueKind::Object(object) => {
            let name = match &object.identity {
                ObjectIdentity::Class { name, .. } => name.as_str(),
                _ => return SemanticValue::new(SemanticValueKind::Object(object)),
            };
            if variants.contains(&name) {
                object
                    .properties
                    .get("0")
                    .cloned()
                    .unwrap_or_else(|| SemanticValue::unresolved("wrapped_value"))
            } else {
                SemanticValue::new(SemanticValueKind::Object(object))
            }
        }
        SemanticValueKind::Union(alternatives) => join_live_rust_values(
            alternatives
                .into_iter()
                .map(|alternative| peel_rust_wrapper(alternative, variants, value_limits))
                .collect::<Vec<_>>(),
            value_limits,
        ),
        _ => value,
    }
}

/// Recover a shell words collection only for a nonempty literal without whitespace.
pub(super) fn rust_shell_words_split_value(
    value: &SemanticValue,
    value_limits: crate::ValueLimits,
) -> SemanticValue {
    match &value.kind {
        SemanticValueKind::Literal(text)
            if !text.is_empty() && !text.chars().any(char::is_whitespace) =>
        {
            rust_collection_value(vec![SemanticValue::literal(text)])
        }
        SemanticValueKind::Literal(_) => SemanticValue::unresolved("collection"),
        SemanticValueKind::Union(alternatives) => join_live_rust_values(
            alternatives
                .iter()
                .map(|value| rust_shell_words_split_value(value, value_limits))
                .collect::<Vec<_>>(),
            value_limits,
        ),
        SemanticValueKind::Alias {
            name: branch,
            value,
        } if is_rust_branch(branch) => {
            rust_branch_value(branch, rust_shell_words_split_value(value, value_limits))
        }
        _ => SemanticValue::unresolved("collection"),
    }
}

pub(super) fn rust_split_first_value(
    value: &SemanticValue,
    value_limits: crate::ValueLimits,
) -> SemanticValue {
    match &value.kind {
        SemanticValueKind::Collection { elements, .. } if !elements.is_empty() => {
            rust_variant_value(
                "Some",
                vec![rust_collection_value(vec![
                    elements[0].clone(),
                    rust_collection_value(elements[1..].to_vec()),
                ])],
            )
        }
        SemanticValueKind::Collection { .. } => rust_variant_value("None", Vec::new()),
        SemanticValueKind::Union(alternatives) => join_live_rust_values(
            alternatives
                .iter()
                .map(|value| rust_split_first_value(value, value_limits))
                .collect::<Vec<_>>(),
            value_limits,
        ),
        SemanticValueKind::Alias {
            name: branch,
            value,
        } if is_rust_branch(branch) => {
            rust_branch_value(branch, rust_split_first_value(value, value_limits))
        }
        _ => SemanticValue::unresolved("option"),
    }
}

fn integer_literal(expr: &Expr) -> Option<usize> {
    match expr {
        Expr::Lit(literal) => match &literal.lit {
            syn::Lit::Int(value) => value.base10_parse().ok(),
            _ => None,
        },
        _ => None,
    }
}
