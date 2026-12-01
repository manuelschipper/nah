use super::{RedactedRealm, RedactedValidationError, ResourceShape};
use crate::{
    NamespaceKind, ResourceScope, ScopeDimension, ScopeEvidence, ScopeEvidenceKind, ScopeValue,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedScopeEvidence {
    pub kind: ScopeEvidenceKind,
    pub value: ResourceShape,

    pub origin: Option<RedactedRealm>,
}

impl RedactedScopeEvidence {
    fn from(value: &ScopeEvidence) -> Self {
        Self {
            kind: value.kind,
            value: ResourceShape::from(&value.value),
            origin: value.origin.as_ref().map(RedactedRealm::from),
        }
    }
}

impl RedactedScopeEvidence {
    fn check_digests(&self, errors: &mut Vec<RedactedValidationError>) {
        self.value.check_digests(errors);
        if let Some(value) = &self.origin {
            value.check_digests(errors);
        }
    }
}

/// Redacted resource scope keeps the namespace kind and separates identity from access evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedResourceScope {
    pub kind: NamespaceKind,
    pub identity: BTreeMap<ScopeDimension, ScopeValue<ResourceShape>>,
    pub access: Vec<RedactedScopeEvidence>,
}

impl RedactedResourceScope {
    pub(super) fn from(value: &ResourceScope) -> Self {
        Self {
            kind: value.kind,
            identity: value
                .identity
                .iter()
                .map(|(key, value)| {
                    (
                        *key,
                        match value {
                            ScopeValue::Unknown => ScopeValue::Unknown,
                            ScopeValue::NotApplicable => ScopeValue::NotApplicable,
                            ScopeValue::Any => ScopeValue::Any,
                            ScopeValue::Value(value) => {
                                ScopeValue::Value(Box::new(ResourceShape::from(value.as_ref())))
                            }
                        },
                    )
                })
                .collect(),
            access: value
                .access
                .iter()
                .map(RedactedScopeEvidence::from)
                .collect(),
        }
    }
}

impl RedactedResourceScope {
    pub(super) fn check_digests(&self, errors: &mut Vec<RedactedValidationError>) {
        for value in self.identity.values() {
            if let ScopeValue::Value(value) = value {
                value.check_digests(errors);
            }
        }
        for value in &self.access {
            value.check_digests(errors);
        }
    }
}
