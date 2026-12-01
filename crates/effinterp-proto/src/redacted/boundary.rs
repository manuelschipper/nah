use super::{RedactedValidationError, ResourceShape};
use crate::{Boundary, BoundaryClass, BoundaryReason, CalleeReference, Domain, ProvenanceRef};
use serde::{Deserialize, Serialize};

/// A boundary without its `scope` or `detail`: redacted plans cannot tell apart
/// boundaries that differ only in those fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedBoundary {
    pub reason: BoundaryReason,
    pub class: BoundaryClass,

    pub domains: Vec<Domain>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affected_resource: Option<ResourceShape>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callee: Option<CalleeReference>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<ProvenanceRef>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<String>,
}

impl RedactedBoundary {
    pub(super) fn from(value: &Boundary) -> Self {
        Self {
            reason: value.reason.clone(),
            class: value.class,
            domains: value.domains.clone(),
            affected_resource: value.affected_resource.as_ref().map(ResourceShape::from),
            callee: value.callee.clone(),
            provenance: value.provenance.clone(),
            limit: value.limit.clone(),
        }
    }
}

impl RedactedBoundary {
    pub(super) fn check_digests(&self, errors: &mut Vec<RedactedValidationError>) {
        if let Some(value) = &self.affected_resource {
            value.check_digests(errors);
        }
    }
}
