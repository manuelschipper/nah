use effinterp_proto::{Modality, ResourceIdentity};

use super::{
    CallableValue, Cardinality, ObjectIdentity, SemanticValue, SemanticValueKind, ValueEvidence,
    ValueLimits, WidenReason,
};

fn branch_join(left: &SemanticValue, right: &SemanticValue, limits: ValueLimits) -> SemanticValue {
    if kind_key(&left.kind) == kind_key(&right.kind) {
        let mut joined = left.clone();
        joined.evidence.modality = Modality::MustOnSuccess;
        return joined.canonicalize(limits);
    }
    let mut left = left.clone();
    let mut right = right.clone();
    left.evidence.modality = Modality::May;
    right.evidence.modality = Modality::May;
    SemanticValue::new(SemanticValueKind::Union(vec![left, right])).canonicalize(limits)
}

/// Join the values of alternative control-flow branches into one value within
/// `limits`; no branches joins to an unresolved value.
pub fn join_branches(
    values: impl IntoIterator<Item = SemanticValue>,
    limits: ValueLimits,
) -> SemanticValue {
    let mut values = values.into_iter();
    let Some(first) = values.next() else {
        return SemanticValue::unresolved("unknown");
    };
    values.fold(first, |joined, value| branch_join(&joined, &value, limits))
}

/// Count each visited node and widen at the depth limit, preserving object and
/// callable identities at the boundary.
pub(super) fn canonicalize_at(
    mut value: SemanticValue,
    limits: ValueLimits,
    depth: usize,
    visited: &mut u64,
) -> SemanticValue {
    *visited += 1;
    if depth >= limits.max_depth {
        value.kind = match value.kind {
            SemanticValueKind::Object(mut object) => {
                if let ObjectIdentity::Class { constructor, .. } = &mut object.identity {
                    for argument in constructor {
                        argument.value = widen_value(argument.value.clone(), WidenReason::Depth);
                    }
                }
                object.properties = object
                    .properties
                    .into_iter()
                    .map(|(name, value)| (name, widen_value(value, WidenReason::Depth)))
                    .collect();
                SemanticValueKind::Object(object)
            }
            SemanticValueKind::Callable(CallableValue::Function { name }) => {
                SemanticValueKind::Callable(CallableValue::Function { name })
            }
            SemanticValueKind::Callable(CallableValue::Closure { name, captures }) => {
                SemanticValueKind::Callable(CallableValue::Closure {
                    name,
                    captures: captures
                        .into_iter()
                        .map(|(name, value)| (name, widen_value(value, WidenReason::Depth)))
                        .collect(),
                })
            }
            SemanticValueKind::Callable(CallableValue::BoundMethod { receiver, method }) => {
                SemanticValueKind::Callable(CallableValue::BoundMethod {
                    receiver: Box::new(widen_value(*receiver, WidenReason::Depth)),
                    method,
                })
            }
            kind => {
                return widened_semantic_value(
                    value.evidence,
                    semantic_value_family(&kind),
                    WidenReason::Depth,
                );
            }
        };
        return value;
    }
    value.kind = match value.kind {
        SemanticValueKind::Union(alternatives) => {
            let mut flat = Vec::new();
            for alternative in alternatives {
                match canonicalize_at(alternative, limits, depth + 1, visited) {
                    SemanticValue {
                        kind: SemanticValueKind::Union(nested),
                        ..
                    } => flat.extend(nested),
                    alternative => flat.push(alternative),
                }
            }
            // Each key is a full rendering of its alternative: build it once
            // per alternative, not once per comparison.
            let mut keyed: Vec<_> = flat
                .into_iter()
                .map(|alternative| (stable_key(&alternative), alternative))
                .collect();
            keyed.sort_by(|left, right| left.0.cmp(&right.0));
            keyed.dedup_by(|left, right| left.0 == right.0);
            let mut flat: Vec<_> = keyed
                .into_iter()
                .map(|(_, alternative)| alternative)
                .collect();
            if flat.len() > limits.max_cardinality {
                flat.truncate(limits.max_cardinality.saturating_sub(1));
                flat.push(widened_semantic_value(
                    ValueEvidence {
                        cardinality: Cardinality::UNKNOWN,
                        ..value.evidence.clone()
                    },
                    "union".to_string(),
                    WidenReason::Cardinality,
                ));
            }
            if flat.len() == 1 {
                return flat.pop().unwrap();
            }
            value.evidence.cardinality = Cardinality {
                min: usize::from(!flat.is_empty()),
                max: Some(flat.len()),
            };
            SemanticValueKind::Union(flat)
        }
        SemanticValueKind::Path { parts, source } => SemanticValueKind::Path {
            parts: canonical_values(parts, limits, depth, visited),
            source,
        },
        SemanticValueKind::Process {
            executable,
            path,
            argv,
            cwd,
        } => SemanticValueKind::Process {
            executable,
            path,
            argv: canonical_values(argv, limits, depth, visited),
            cwd: cwd.map(|value| Box::new(canonicalize_at(*value, limits, depth + 1, visited))),
        },
        SemanticValueKind::Cwd(inner) => SemanticValueKind::Cwd(Box::new(canonicalize_at(
            *inner,
            limits,
            depth + 1,
            visited,
        ))),
        SemanticValueKind::Collection {
            mut elements,
            properties,
        } => {
            elements = canonical_values(elements, limits, depth, visited);
            if elements.len() > limits.max_cardinality {
                elements.truncate(limits.max_cardinality.saturating_sub(1));
                elements.push(widened_semantic_value(
                    value.evidence.clone(),
                    "collection".to_string(),
                    WidenReason::Cardinality,
                ));
            }
            value.evidence.cardinality = Cardinality {
                min: elements.len(),
                max: Some(elements.len()),
            };
            SemanticValueKind::Collection {
                elements,
                properties: properties
                    .into_iter()
                    .map(|(name, value)| (name, canonicalize_at(value, limits, depth + 1, visited)))
                    .collect(),
            }
        }
        SemanticValueKind::Property { base, name } => SemanticValueKind::Property {
            base: Box::new(canonicalize_at(*base, limits, depth + 1, visited)),
            name,
        },
        SemanticValueKind::Object(mut object) => {
            if let ObjectIdentity::Class { constructor, .. } = &mut object.identity {
                for argument in constructor {
                    argument.value =
                        canonicalize_at(argument.value.clone(), limits, depth + 1, visited);
                }
            }
            object.properties = object
                .properties
                .into_iter()
                .map(|(name, value)| (name, canonicalize_at(value, limits, depth + 1, visited)))
                .collect();
            SemanticValueKind::Object(object)
        }
        SemanticValueKind::Callable(CallableValue::Closure { name, captures }) => {
            SemanticValueKind::Callable(CallableValue::Closure {
                name,
                captures: captures
                    .into_iter()
                    .map(|(name, value)| (name, canonicalize_at(value, limits, depth + 1, visited)))
                    .collect(),
            })
        }
        SemanticValueKind::Callable(CallableValue::BoundMethod { receiver, method }) => {
            SemanticValueKind::Callable(CallableValue::BoundMethod {
                receiver: Box::new(canonicalize_at(*receiver, limits, depth + 1, visited)),
                method,
            })
        }
        SemanticValueKind::Alias { name, value: inner } => SemanticValueKind::Alias {
            name,
            value: Box::new(canonicalize_at(*inner, limits, depth + 1, visited)),
        },
        SemanticValueKind::Join(parts) => {
            let mut flat = Vec::new();
            for part in canonical_values(parts, limits, depth, visited) {
                match part.kind {
                    SemanticValueKind::Join(nested) => flat.extend(nested),
                    _ => flat.push(part),
                }
            }
            SemanticValueKind::Join(flat)
        }
        SemanticValueKind::Exception(inner) => SemanticValueKind::Exception(Box::new(
            canonicalize_at(*inner, limits, depth + 1, visited),
        )),
        kind => kind,
    };
    value
}

fn canonical_values(
    values: Vec<SemanticValue>,
    limits: ValueLimits,
    depth: usize,
    visited: &mut u64,
) -> Vec<SemanticValue> {
    values
        .into_iter()
        .map(|value| canonicalize_at(value, limits, depth + 1, visited))
        .collect()
}

/// Preserve evidence and set cardinality to unknown when a value widens.
pub(super) fn widened_semantic_value(
    evidence: ValueEvidence,
    family: String,
    reason: WidenReason,
) -> SemanticValue {
    SemanticValue {
        kind: SemanticValueKind::Unresolved {
            family,
            widened_by: Some(reason),
        },
        evidence: ValueEvidence {
            cardinality: Cardinality::UNKNOWN,
            ..evidence
        },
    }
}

fn widen_value(value: SemanticValue, reason: WidenReason) -> SemanticValue {
    let family = semantic_value_family(&value.kind);
    widened_semantic_value(value.evidence, family, reason)
}

/// Preserve the family of an unresolved value when it widens.
pub(super) fn semantic_value_family(kind: &SemanticValueKind) -> String {
    match kind {
        SemanticValueKind::Path { .. } => "filesystem",
        SemanticValueKind::Endpoint { .. } => "network",
        SemanticValueKind::Executable(_) | SemanticValueKind::Process { .. } => "process",
        SemanticValueKind::Environment(_) => "environment",
        SemanticValueKind::Collection { .. } => "collection",
        SemanticValueKind::Object(_) => "object",
        SemanticValueKind::Callable(_) => "callable",
        SemanticValueKind::Pattern { pattern } => pattern.domain(),
        SemanticValueKind::Unresolved { family, .. } => family,
        SemanticValueKind::Resource(identity) => {
            match identity {
                ResourceIdentity::Artifact { .. } => "artifact",
                ResourceIdentity::CredentialStore { .. } => "credential",
                ResourceIdentity::FsPath { .. } | ResourceIdentity::UserHome { .. } => "filesystem",
                ResourceIdentity::EnvironmentVariable { .. } => "environment",
                ResourceIdentity::GitRepository { .. } => "git",
                ResourceIdentity::Process { .. } => "process",
                ResourceIdentity::NetworkEndpoint { .. } => "network",
                ResourceIdentity::Container { .. }
                | ResourceIdentity::KubernetesResource { .. } => "container",
                ResourceIdentity::DatabaseTable { .. }
                | ResourceIdentity::DatabaseSchema { .. } => "database",
                ResourceIdentity::ObjectStore { .. }
                | ResourceIdentity::CloudResource { .. }
                | ResourceIdentity::ManagedInfrastructure { .. } => "cloud",
                ResourceIdentity::MessageTopic { .. } => "messaging",
                ResourceIdentity::ServiceUnit { .. }
                | ResourceIdentity::ScheduledJob { .. }
                | ResourceIdentity::StorageVolume { .. }
                | ResourceIdentity::BlockDevice { .. }
                | ResourceIdentity::HostSystem { .. }
                | ResourceIdentity::RegistryKey { .. } => "system",
            }
        }
        _ => "value",
    }
    .to_string()
}

fn stable_key(value: &SemanticValue) -> String {
    format!("{}\u{1}{:?}", kind_key(&value.kind), value.evidence)
}

fn kind_key(kind: &SemanticValueKind) -> String {
    format!("{kind:?}")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::{ObjectValue, ValueArgument};

    #[test]
    fn canonical_union_flattens_sorts_and_deduplicates() {
        let value = SemanticValue::new(SemanticValueKind::Union(vec![
            SemanticValue::literal("b"),
            SemanticValue::new(SemanticValueKind::Union(vec![
                SemanticValue::literal("a"),
                SemanticValue::literal("b"),
            ])),
        ]))
        .canonicalize(crate::AnalysisLimits::default().value_limits());
        let SemanticValueKind::Union(values) = value.kind else {
            panic!("expected union");
        };
        assert_eq!(
            values,
            [SemanticValue::literal("a"), SemanticValue::literal("b")]
        );
    }

    #[test]
    fn cardinality_widening_is_visible() {
        let value = SemanticValue::new(SemanticValueKind::Union(
            (0..5)
                .map(|index| SemanticValue::literal(index.to_string()))
                .collect(),
        ))
        .canonicalize(ValueLimits {
            max_depth: 8,
            max_cardinality: 3,
        });
        let SemanticValueKind::Union(values) = value.kind else {
            panic!("expected union");
        };
        assert!(matches!(
            values.last().map(|value| &value.kind),
            Some(SemanticValueKind::Unresolved {
                widened_by: Some(WidenReason::Cardinality),
                ..
            })
        ));
    }

    #[test]
    fn depth_widening_preserves_object_and_callable_identity() {
        let nested = SemanticValue::new(SemanticValueKind::Object(ObjectValue {
            identity: ObjectIdentity::Class {
                name: "App".into(),
                constructor: vec![ValueArgument::positional(
                    0,
                    SemanticValue::new(SemanticValueKind::Alias {
                        name: "nested".into(),
                        value: Box::new(SemanticValue::literal("value")),
                    }),
                )],
            },
            properties: BTreeMap::from([(
                "callback".into(),
                SemanticValue::new(SemanticValueKind::Callable(CallableValue::Closure {
                    name: "run".into(),
                    captures: BTreeMap::from([(
                        "object".into(),
                        SemanticValue::object(ObjectIdentity::Receiver),
                    )]),
                })),
            )]),
        }))
        .canonicalize(ValueLimits {
            max_depth: 1,
            max_cardinality: 8,
        });
        let SemanticValueKind::Object(object) = nested.kind else {
            panic!("object identity was widened away");
        };
        assert!(matches!(
            object.identity,
            ObjectIdentity::Class { ref name, .. } if name == "App"
        ));
        assert!(matches!(
            object.properties["callback"].kind,
            SemanticValueKind::Callable(CallableValue::Closure { ref name, .. }) if name == "run"
        ));
    }
}
