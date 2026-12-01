use super::attributes::{check_attribute_digests, redact_attributes};
use super::{RedactedRealm, RedactedValidationError, ResourceShape, redact_condition};
use crate::{
    AttrValue, Condition, Effect, EffectId, ExecutionNodeRef, Modality, Operation, ProvenanceRef,
    RequestAssurance,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A redacted effect keeps its original ID, which depends on the unredacted effect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedEffect {
    pub id: EffectId,
    pub operation: Operation,
    pub resource: ResourceShape,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, AttrValue>,
    pub modality: Modality,
    pub request_assurance: RequestAssurance,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<Condition>,

    #[serde(default, skip_serializing_if = "RedactedRealm::is_host")]
    pub realm: RedactedRealm,

    pub execution: ExecutionNodeRef,

    pub provenance: Vec<ProvenanceRef>,
}

impl RedactedEffect {
    pub(super) fn from(value: &Effect) -> Self {
        Self {
            id: value.id.clone(),
            operation: value.operation.clone(),
            resource: ResourceShape::from(&value.resource),
            attributes: redact_attributes(&value.attributes),
            modality: value.modality,
            request_assurance: value.request_assurance,
            condition: redact_condition(&value.condition),
            realm: RedactedRealm::from(&value.realm),
            execution: value.execution,
            provenance: value.provenance.clone(),
        }
    }
}

impl RedactedEffect {
    pub(super) fn check_digests(&self, errors: &mut Vec<RedactedValidationError>) {
        self.resource.check_digests(errors);
        check_attribute_digests(&self.attributes, errors);
        self.realm.check_digests(errors);
    }
}
