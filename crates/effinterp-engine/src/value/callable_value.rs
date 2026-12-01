use std::collections::BTreeMap;

use super::{ObjectIdentity, SemanticValue, SemanticValueKind};

/// A callable semantic value: a named function, a closure with its captures, or a
/// method bound to its receiver.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CallableValue {
    Function {
        name: String,
    },
    Closure {
        name: String,
        captures: BTreeMap<String, SemanticValue>,
    },
    BoundMethod {
        receiver: Box<SemanticValue>,
        method: String,
    },
}

/// Scan for a callable in collection elements, object properties, and constructor
/// arguments. A property reference checks the named object property, then the
/// matching keyword constructor argument.
pub fn contains_callable(value: &SemanticValue) -> bool {
    match &value.kind {
        SemanticValueKind::Callable(_) => true,
        SemanticValueKind::Union(values)
        | SemanticValueKind::Join(values)
        | SemanticValueKind::Collection {
            elements: values, ..
        } => values.iter().any(contains_callable),
        SemanticValueKind::Object(object) => {
            object.properties.values().any(contains_callable)
                || match &object.identity {
                    ObjectIdentity::Class { constructor, .. } => constructor
                        .iter()
                        .any(|argument| contains_callable(&argument.value)),
                    _ => false,
                }
        }
        SemanticValueKind::Property { base, name } => {
            let property = match &base.kind {
                SemanticValueKind::Object(object) => object.properties.get(name).or_else(|| {
                    let ObjectIdentity::Class { constructor, .. } = &object.identity else {
                        return None;
                    };
                    constructor
                        .iter()
                        .find(|argument| argument.name.as_deref() == Some(name))
                        .map(|argument| &argument.value)
                }),
                _ => None,
            };
            property.is_some_and(contains_callable)
        }
        SemanticValueKind::Alias { value, .. } | SemanticValueKind::Exception(value) => {
            contains_callable(value)
        }
        _ => false,
    }
}
