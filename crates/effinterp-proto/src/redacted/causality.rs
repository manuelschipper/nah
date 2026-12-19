use super::attributes::{check_attribute_digests, redact_attributes};
use super::{RedactedRealm, RedactedValidationError, ResourceShape, redact_condition};
use crate::{
    AttrValue, BoundaryReason, CausalCardinality, CausalEdge, Causality, Condition, CoverageClaim,
    EffectRef, ExecutionNodeRef, Modality, OccurrenceId, OccurrenceKind, OccurrenceNode, Operation,
    Port, ProvenanceRef,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RedactedOccurrenceKind {
    Value {
        value: ResourceShape,
    },
    Port {
        port: Port,
    },
    ResourceInteraction {
        effect: EffectRef,
        operation: Operation,
        resource: ResourceShape,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        attributes: BTreeMap<String, AttrValue>,
    },
    Boundary {
        reason: BoundaryReason,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<String>,
    },
}

impl RedactedOccurrenceKind {
    fn from(value: &OccurrenceKind) -> Self {
        match value {
            OccurrenceKind::Value { value } => Self::Value {
                value: ResourceShape::from(value),
            },
            OccurrenceKind::Port { port } => Self::Port { port: port.clone() },
            OccurrenceKind::ResourceInteraction {
                effect,
                operation,
                resource,
                attributes,
            } => Self::ResourceInteraction {
                effect: *effect,
                operation: operation.clone(),
                resource: ResourceShape::from(resource),
                attributes: redact_attributes(attributes),
            },
            OccurrenceKind::Boundary { reason, limit, .. } => Self::Boundary {
                reason: reason.clone(),
                limit: limit.clone(),
            },
        }
    }
}

impl RedactedOccurrenceKind {
    fn check_digests(&self, errors: &mut Vec<RedactedValidationError>) {
        match self {
            Self::Value { value, .. } => {
                value.check_digests(errors);
            }
            Self::Port { .. } => {}
            Self::ResourceInteraction {
                resource,
                attributes,
                ..
            } => {
                resource.check_digests(errors);
                check_attribute_digests(attributes, errors);
            }
            Self::Boundary { .. } => {}
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedOccurrenceNode {
    pub id: OccurrenceId,
    #[serde(flatten)]
    pub occurrence: RedactedOccurrenceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<ExecutionNodeRef>,
    #[serde(default, skip_serializing_if = "RedactedRealm::is_host")]
    pub realm: RedactedRealm,
    pub modality: Modality,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<Condition>,
    pub order: u32,
    pub cardinality: CausalCardinality,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<ProvenanceRef>,
}
impl<'de> Deserialize<'de> for RedactedOccurrenceNode {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            pub id: OccurrenceId,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub execution: Option<ExecutionNodeRef>,
            #[serde(default, skip_serializing_if = "RedactedRealm::is_host")]
            pub realm: RedactedRealm,
            pub modality: Modality,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub condition: Option<Condition>,
            pub order: u32,
            pub cardinality: CausalCardinality,
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub provenance: Vec<ProvenanceRef>,
        }
        let mut value = serde_json::Value::deserialize(deserializer)?;
        let object = value
            .as_object_mut()
            .ok_or_else(|| serde::de::Error::custom("expected node object"))?;
        let mut common = serde_json::Map::new();
        for key in [
            "id",
            "execution",
            "realm",
            "modality",
            "condition",
            "order",
            "cardinality",
            "provenance",
        ] {
            if let Some(value) = object.remove(key) {
                common.insert(key.into(), value);
            }
        }
        let common: Wire = serde_json::from_value(serde_json::Value::Object(common))
            .map_err(serde::de::Error::custom)?;
        let occurrence = serde_json::from_value::<RedactedOccurrenceKind>(value)
            .map_err(serde::de::Error::custom)?;
        Ok(Self {
            occurrence,
            id: common.id,
            execution: common.execution,
            realm: common.realm,
            modality: common.modality,
            condition: common.condition,
            order: common.order,
            cardinality: common.cardinality,
            provenance: common.provenance,
        })
    }
}

impl RedactedOccurrenceNode {
    fn from(value: &OccurrenceNode) -> Self {
        Self {
            id: value.id.clone(),
            occurrence: RedactedOccurrenceKind::from(&value.occurrence),
            execution: value.execution,
            realm: RedactedRealm::from(&value.realm),
            modality: value.modality,
            condition: redact_condition(&value.condition),
            order: value.order,
            cardinality: value.cardinality,
            provenance: value.provenance.clone(),
        }
    }
}

impl RedactedOccurrenceNode {
    fn check_digests(&self, errors: &mut Vec<RedactedValidationError>) {
        self.occurrence.check_digests(errors);
        self.realm.check_digests(errors);
    }
}

/// Redacted causality preserves occurrence IDs and edges while redacting their conditions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedCausality {
    pub coverage: CoverageClaim,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graph: Option<RedactedCausalityGraph>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedCausalityGraph {
    pub nodes: Vec<RedactedOccurrenceNode>,
    pub edges: Vec<CausalEdge>,
}

impl RedactedCausality {
    pub(super) fn from(value: &Causality) -> Self {
        Self {
            coverage: value.coverage.clone(),
            graph: value.graph.as_ref().map(|graph| RedactedCausalityGraph {
                nodes: graph
                    .nodes
                    .iter()
                    .map(RedactedOccurrenceNode::from)
                    .collect(),
                edges: graph
                    .edges
                    .iter()
                    .map(|edge| CausalEdge {
                        condition: redact_condition(&edge.condition),
                        ..edge.clone()
                    })
                    .collect(),
            }),
        }
    }

    pub(super) fn check_digests(&self, errors: &mut Vec<RedactedValidationError>) {
        if let Some(graph) = &self.graph {
            for value in &graph.nodes {
                value.check_digests(errors);
            }
        }
    }
}
