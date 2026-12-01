use super::RedactedValidationError;
use super::literal_digest::{check_redacted_digest, redacted_literal_digest};
use crate::ExecutionRealm;
use serde::{Deserialize, Serialize};

/// Execution realm redaction preserves the realm kind and drops container realm names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "realm", rename_all = "snake_case", deny_unknown_fields)]
pub enum RedactedRealm {
    #[default]
    Host,

    /// Keeps the container runtime only; the container name is not represented.
    Container {
        runtime: String,
    },

    Kubernetes {
        #[serde(skip_serializing_if = "Option::is_none")]
        namespace: Option<String>,
        pod: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        container: Option<String>,
    },

    Chroot {
        #[serde(skip_serializing_if = "Option::is_none")]
        host_root: Option<String>,
    },

    Remote {
        endpoint: String,
    },
}

impl RedactedRealm {
    pub(super) fn from(value: &ExecutionRealm) -> Self {
        match value {
            ExecutionRealm::Container { runtime, .. } => Self::Container {
                runtime: runtime.clone(),
            },
            ExecutionRealm::Kubernetes {
                namespace,
                pod,
                container,
            } => Self::Kubernetes {
                namespace: namespace
                    .as_ref()
                    .map(|value| redacted_literal_digest(value)),
                pod: redacted_literal_digest(pod),
                container: container
                    .as_ref()
                    .map(|value| redacted_literal_digest(value)),
            },
            ExecutionRealm::Chroot { host_root } => Self::Chroot {
                host_root: host_root
                    .as_ref()
                    .map(|value| redacted_literal_digest(value)),
            },
            ExecutionRealm::Remote { endpoint } => Self::Remote {
                endpoint: redacted_literal_digest(endpoint),
            },
            ExecutionRealm::Host => Self::Host,
        }
    }
}

impl RedactedRealm {
    pub(super) fn check_digests(&self, errors: &mut Vec<RedactedValidationError>) {
        match self {
            Self::Container { .. } => {}
            Self::Kubernetes {
                namespace,
                pod,
                container,
                ..
            } => {
                if let Some(value) = namespace {
                    check_redacted_digest(value, 16, errors);
                }
                check_redacted_digest(pod, 16, errors);
                if let Some(value) = container {
                    check_redacted_digest(value, 16, errors);
                }
            }
            Self::Chroot { host_root, .. } => {
                if let Some(value) = host_root {
                    check_redacted_digest(value, 16, errors);
                }
            }
            Self::Remote { endpoint, .. } => {
                check_redacted_digest(endpoint, 16, errors);
            }
            Self::Host => {}
        }
    }
}

impl RedactedRealm {
    /// The wire form omits the host realm where host is the default.
    pub fn is_host(&self) -> bool {
        matches!(self, Self::Host)
    }
}
