use super::literal_digest::{check_redacted_digest, redacted_literal_digest};
use super::{RedactedValidationError, ResourceShapeIdentity};
use crate::{ResourceExpr, ResourceFamily};
use serde::{Deserialize, Serialize};

/// Resource shape keeps expression structure and names, with one digest for a whole pattern.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "expr", rename_all = "snake_case", deny_unknown_fields)]
pub enum ResourceShape {
    Concrete {
        identity: ResourceShapeIdentity,
    },
    Literal {
        digest: String,
    },

    Parameter {
        name: String,
    },

    Environment {
        name: String,
    },

    Property {
        base: Box<ResourceShape>,
        name: String,
    },

    Join {
        parts: Vec<ResourceShape>,
    },

    Union {
        alternatives: Vec<ResourceShape>,
    },

    Pattern {
        family: ResourceFamily,
        digest: String,
    },

    Unresolved {
        family: ResourceFamily,
    },
}

impl ResourceShape {
    pub(super) fn from(value: &ResourceExpr) -> Self {
        match value {
            ResourceExpr::Concrete { identity } => Self::Concrete {
                identity: ResourceShapeIdentity::from(identity),
            },
            ResourceExpr::Literal { value } => Self::Literal {
                digest: redacted_literal_digest(value),
            },
            ResourceExpr::Parameter { name } => Self::Parameter { name: name.clone() },
            ResourceExpr::Environment { name } => Self::Environment { name: name.clone() },
            ResourceExpr::Property { base, name } => Self::Property {
                base: Box::new(ResourceShape::from(base.as_ref())),
                name: name.clone(),
            },
            ResourceExpr::Join { parts } => Self::Join {
                parts: parts.iter().map(ResourceShape::from).collect(),
            },
            ResourceExpr::Union { alternatives } => Self::Union {
                alternatives: alternatives.iter().map(ResourceShape::from).collect(),
            },
            ResourceExpr::Pattern { pattern } => Self::Pattern {
                family: pattern.family(),
                digest: redacted_literal_digest(&crate::canonical_json(pattern)),
            },
            ResourceExpr::Unresolved { family } => Self::Unresolved {
                family: family.clone(),
            },
        }
    }
}

impl ResourceShape {
    pub(super) fn check_digests(&self, errors: &mut Vec<RedactedValidationError>) {
        match self {
            Self::Concrete { identity, .. } => {
                identity.check_digests(errors);
            }
            Self::Literal { digest, .. } => {
                check_redacted_digest(digest, 16, errors);
            }
            Self::Parameter { .. } => {}
            Self::Environment { .. } => {}
            Self::Property { base, .. } => {
                base.as_ref().check_digests(errors);
            }
            Self::Join { parts, .. } => {
                for value in parts {
                    value.check_digests(errors);
                }
            }
            Self::Union { alternatives, .. } => {
                for value in alternatives {
                    value.check_digests(errors);
                }
            }
            Self::Pattern { digest, .. } => {
                check_redacted_digest(digest, 16, errors);
            }
            Self::Unresolved { .. } => {}
        }
    }
}
