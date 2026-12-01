use super::literal_digest::{check_redacted_digest, redacted_literal_digest};
use super::{RedactedValidationError, ResourceShape};
use crate::ContainerStorage;
use serde::{Deserialize, Serialize};

/// Container storage keeps the mount mapping and read-only flag while digesting volume names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RedactedContainerStorage {
    BindMount {
        host_path: ResourceShape,
        container_path: ResourceShape,
        read_only: bool,
    },
    Volume {
        name: String,
        container_path: ResourceShape,
    },
}

impl RedactedContainerStorage {
    pub(super) fn from(value: &ContainerStorage) -> Self {
        match value {
            ContainerStorage::BindMount {
                host_path,
                container_path,
                read_only,
            } => Self::BindMount {
                host_path: ResourceShape::from(host_path),
                container_path: ResourceShape::from(container_path),
                read_only: *read_only,
            },
            ContainerStorage::Volume {
                name,
                container_path,
            } => Self::Volume {
                name: redacted_literal_digest(name),
                container_path: ResourceShape::from(container_path),
            },
        }
    }
}

impl RedactedContainerStorage {
    pub(super) fn check_digests(&self, errors: &mut Vec<RedactedValidationError>) {
        match self {
            Self::BindMount {
                host_path,
                container_path,
                ..
            } => {
                host_path.check_digests(errors);
                container_path.check_digests(errors);
            }
            Self::Volume {
                name,
                container_path,
                ..
            } => {
                check_redacted_digest(name, 16, errors);
                container_path.check_digests(errors);
            }
        }
    }
}
