use super::{SemanticValue, SemanticValueKind, ValueLimits, join_branches};

/// Look up a semantic value's property across each branch of a union. A
/// missing collection property becomes unresolved. Other unknown properties
/// stay symbolic.
pub fn property_access(value: &SemanticValue, name: &str, limits: ValueLimits) -> SemanticValue {
    match &value.kind {
        SemanticValueKind::Object(object) => {
            object.properties.get(name).cloned().unwrap_or_else(|| {
                SemanticValue::new(SemanticValueKind::Property {
                    base: Box::new(value.clone()),
                    name: name.to_string(),
                })
            })
        }
        SemanticValueKind::Collection { properties, .. } => properties
            .get(name)
            .cloned()
            .unwrap_or_else(|| SemanticValue::unresolved("collection_property")),
        SemanticValueKind::Union(alternatives) => join_branches(
            alternatives
                .iter()
                .map(|alternative| property_access(alternative, name, limits)),
            limits,
        ),
        SemanticValueKind::Alias { name: alias, value } => {
            SemanticValue::new(SemanticValueKind::Alias {
                name: alias.clone(),
                value: Box::new(property_access(value, name, limits)),
            })
        }
        _ => SemanticValue::new(SemanticValueKind::Property {
            base: Box::new(value.clone()),
            name: name.to_string(),
        }),
    }
    .canonicalize(limits)
}
