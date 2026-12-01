use std::collections::HashMap;

use super::canonicalization::{canonicalize_at, semantic_value_family, widened_semantic_value};
use super::{
    CallableValue, ObjectIdentity, SemanticValue, SemanticValueKind, ValueLimits, WidenReason,
    property_access,
};

/// [`substitute_value`], reporting how many value nodes the walk visited so an
/// engine caller can charge those steps against the analysis budget.
pub(crate) fn substitute_value_counted(
    value: &SemanticValue,
    bindings: &HashMap<String, SemanticValue>,
    limits: ValueLimits,
    visited: &mut u64,
) -> SemanticValue {
    let substituted = substitute_at(value, bindings, limits, 0, visited);
    canonicalize_at(substituted, limits, 0, visited)
}

/// Parameter substitution replaces bound parameters and symbols, then
/// canonicalizes the result. Repository composition accounts for its own budget.
pub fn substitute_value(
    value: &SemanticValue,
    bindings: &HashMap<String, SemanticValue>,
    limits: ValueLimits,
) -> SemanticValue {
    substitute_at(value, bindings, limits, 0, &mut 0).canonicalize(limits)
}

fn substitute_at(
    value: &SemanticValue,
    bindings: &HashMap<String, SemanticValue>,
    limits: ValueLimits,
    depth: usize,
    visited: &mut u64,
) -> SemanticValue {
    *visited += 1;
    if depth >= limits.max_depth {
        return widened_semantic_value(
            value.evidence.clone(),
            semantic_value_family(&value.kind),
            WidenReason::Depth,
        );
    }
    let mut out = value.clone();
    out.kind = match &value.kind {
        SemanticValueKind::Parameter(name) | SemanticValueKind::Symbol(name) => {
            return bindings.get(name).cloned().unwrap_or_else(|| value.clone());
        }
        SemanticValueKind::Union(values) => SemanticValueKind::Union(
            values
                .iter()
                .map(|value| substitute_at(value, bindings, limits, depth + 1, visited))
                .collect(),
        ),
        SemanticValueKind::Path { parts, source } => SemanticValueKind::Path {
            parts: parts
                .iter()
                .map(|value| substitute_at(value, bindings, limits, depth + 1, visited))
                .collect(),
            source: source.clone(),
        },
        SemanticValueKind::Process {
            executable,
            path,
            argv,
            cwd,
        } => SemanticValueKind::Process {
            executable: executable.clone(),
            path: path.clone(),
            argv: argv
                .iter()
                .map(|value| substitute_at(value, bindings, limits, depth + 1, visited))
                .collect(),
            cwd: cwd
                .as_ref()
                .map(|value| Box::new(substitute_at(value, bindings, limits, depth + 1, visited))),
        },
        SemanticValueKind::Cwd(inner) => SemanticValueKind::Cwd(Box::new(substitute_at(
            inner,
            bindings,
            limits,
            depth + 1,
            visited,
        ))),
        SemanticValueKind::Collection {
            elements,
            properties,
        } => SemanticValueKind::Collection {
            elements: elements
                .iter()
                .map(|value| substitute_at(value, bindings, limits, depth + 1, visited))
                .collect(),
            properties: properties
                .iter()
                .map(|(name, value)| {
                    (
                        name.clone(),
                        substitute_at(value, bindings, limits, depth + 1, visited),
                    )
                })
                .collect(),
        },
        SemanticValueKind::Property { base, name } => {
            return property_access(
                &substitute_at(base, bindings, limits, depth + 1, visited),
                name,
                limits,
            );
        }
        SemanticValueKind::Object(object) => {
            let mut object = object.clone();
            if let ObjectIdentity::Class { constructor, .. } = &mut object.identity {
                for argument in constructor {
                    argument.value =
                        substitute_at(&argument.value, bindings, limits, depth + 1, visited);
                }
            }
            object.properties = object
                .properties
                .iter()
                .map(|(name, value)| {
                    (
                        name.clone(),
                        substitute_at(value, bindings, limits, depth + 1, visited),
                    )
                })
                .collect();
            SemanticValueKind::Object(object)
        }
        SemanticValueKind::Callable(CallableValue::Closure { name, captures }) => {
            SemanticValueKind::Callable(CallableValue::Closure {
                name: name.clone(),
                captures: captures
                    .iter()
                    .map(|(name, value)| {
                        (
                            name.clone(),
                            substitute_at(value, bindings, limits, depth + 1, visited),
                        )
                    })
                    .collect(),
            })
        }
        SemanticValueKind::Callable(CallableValue::BoundMethod { receiver, method }) => {
            SemanticValueKind::Callable(CallableValue::BoundMethod {
                receiver: Box::new(substitute_at(
                    receiver,
                    bindings,
                    limits,
                    depth + 1,
                    visited,
                )),
                method: method.clone(),
            })
        }
        SemanticValueKind::Alias { name, value } => SemanticValueKind::Alias {
            name: name.clone(),
            value: Box::new(substitute_at(value, bindings, limits, depth + 1, visited)),
        },
        SemanticValueKind::Join(values) => SemanticValueKind::Join(
            values
                .iter()
                .map(|value| substitute_at(value, bindings, limits, depth + 1, visited))
                .collect(),
        ),
        SemanticValueKind::Exception(inner) => SemanticValueKind::Exception(Box::new(
            substitute_at(inner, bindings, limits, depth + 1, visited),
        )),
        kind => kind.clone(),
    };
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn substitution_reaches_properties_collections_and_callables() {
        let value = SemanticValue::new(SemanticValueKind::Collection {
            elements: vec![SemanticValue::parameter("item")],
            properties: BTreeMap::from([(
                "callback".into(),
                SemanticValue::new(SemanticValueKind::Callable(CallableValue::Closure {
                    name: "run".into(),
                    captures: BTreeMap::from([(
                        "captured".into(),
                        SemanticValue::parameter("item"),
                    )]),
                })),
            )]),
        });
        let output = substitute_value(
            &value,
            &HashMap::from([("item".into(), SemanticValue::literal("bound"))]),
            crate::AnalysisLimits::default().value_limits(),
        );
        assert!(!format!("{output:?}").contains("Parameter"));
    }
}
