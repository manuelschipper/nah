use super::RedactedValidationError;
use super::literal_digest::check_redacted_digest;
use crate::{Subject, canonical_hash};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactedSubjectKind {
    Exec,
    Shell,
    Sql,
    Source,
    ToolCall,
}

/// A redacted subject keeps the kind, the native tool name, and the full canonical digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedSubject {
    pub kind: RedactedSubjectKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    pub digest: String,
}
impl RedactedSubject {
    pub(super) fn from(value: &Subject) -> Self {
        let (kind, tool) = match value {
            Subject::Exec { .. } => (RedactedSubjectKind::Exec, None),
            Subject::Shell { .. } => (RedactedSubjectKind::Shell, None),
            Subject::Sql { .. } => (RedactedSubjectKind::Sql, None),
            Subject::Source { .. } => (RedactedSubjectKind::Source, None),
            Subject::ToolCall { call, .. } => {
                (RedactedSubjectKind::ToolCall, Some(call.name().to_string()))
            }
        };
        Self {
            kind,
            tool,
            digest: canonical_hash(value),
        }
    }
}
impl RedactedSubject {
    pub(super) fn check_digests(&self, errors: &mut Vec<RedactedValidationError>) {
        check_redacted_digest(&self.digest, 64, errors);
    }
}
