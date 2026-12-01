use super::literal_digest::{check_redacted_digest, redacted_literal_digest};
use super::{RedactedSubjectKind, RedactedValidationError};
use crate::{LocaleVariable, ProvenanceKind, ProvenanceNode, ProvenanceRef};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RedactedProvenanceKind {
    SourceInput {
        path: String,
        digest: String,
    },
    HostContext {
        name: String,
    },

    SourceSpan {
        start: u32,
        end: u32,
    },

    Argument {
        index: u32,
    },

    ToolArgument {
        name: String,
    },

    ModelApplication {
        model: String,
    },

    Execution {
        node: u32,
    },

    CaseInsensitiveMatch {
        execution: u32,
        match_kind: String,
        locale: Option<String>,
        locale_variable: Option<String>,
        locale_established: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        locale_observation_variables: Vec<LocaleVariable>,
    },

    SedPosixModeRequest {
        execution: u32,
    },

    SedLineEdits {
        execution: u32,
        count: usize,
    },

    /// One host observation, with its paths digested. Kinds and refusal codes
    /// describe shape, not content, so they survive redaction intact.
    HostObservation {
        query: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        entry_kind: Option<crate::PathKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        followed: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        refusal: Option<String>,
        /// How many entries a listing answer holds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        listed_entries: Option<usize>,
    },
}

impl RedactedProvenanceKind {
    fn from(value: &ProvenanceKind) -> Self {
        match value {
            ProvenanceKind::SourceInput {
                path,
                digest: content_digest,
            } => Self::SourceInput {
                path: redacted_literal_digest(path),
                digest: content_digest.clone(),
            },
            ProvenanceKind::HostContext { name } => Self::HostContext { name: name.clone() },
            ProvenanceKind::SourceSpan { start, end } => Self::SourceSpan {
                start: *start,
                end: *end,
            },
            ProvenanceKind::Argument { index } => Self::Argument { index: *index },
            ProvenanceKind::ToolArgument { name } => Self::ToolArgument { name: name.clone() },
            ProvenanceKind::ModelApplication { model } => Self::ModelApplication {
                model: model.clone(),
            },
            ProvenanceKind::Execution { node } => Self::Execution { node: *node },
            ProvenanceKind::CaseInsensitiveMatch {
                execution,
                match_kind,
                locale,
                locale_variable,
                locale_established,
                locale_observation_variables,
            } => Self::CaseInsensitiveMatch {
                execution: *execution,
                match_kind: match_kind.clone(),
                locale: locale.as_deref().map(redacted_literal_digest),
                locale_variable: locale_variable.clone(),
                locale_established: *locale_established,
                locale_observation_variables: locale_observation_variables.clone(),
            },
            ProvenanceKind::SedPosixModeRequest { execution } => Self::SedPosixModeRequest {
                execution: *execution,
            },
            ProvenanceKind::SedLineEdits { execution, edits } => Self::SedLineEdits {
                execution: *execution,
                count: edits.len(),
            },
            ProvenanceKind::HostObservation { query, outcome } => {
                let (crate::ObservationQuery::Path { path }
                | crate::ObservationQuery::Listing { path, .. }) = query;
                let (kind, followed, refusal, listed_entries) = match outcome {
                    crate::ObservationOutcome::Refused(refusal) => {
                        (None, None, Some(refusal.code().to_string()), None)
                    }
                    crate::ObservationOutcome::Path(fact) => (
                        Some(fact.kind),
                        fact.followed
                            .known()
                            .map(|target| redacted_literal_digest(&target.path)),
                        match &fact.followed {
                            crate::Fact::Unavailable(refusal) => Some(refusal.code().to_string()),
                            crate::Fact::Known(_) => None,
                        },
                        None,
                    ),
                    crate::ObservationOutcome::Listing(fact) => (
                        None,
                        Some(redacted_literal_digest(&fact.directory)),
                        None,
                        Some(fact.entries.len()),
                    ),
                };
                Self::HostObservation {
                    query: redacted_literal_digest(path),
                    entry_kind: kind,
                    followed,
                    refusal,
                    listed_entries,
                }
            }
        }
    }
}

/// Redacted provenance keeps antecedent indices and flattens the evidence kind on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedProvenanceNode {
    #[serde(flatten)]
    pub kind: RedactedProvenanceKind,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub antecedents: Vec<ProvenanceRef>,
}
impl<'de> Deserialize<'de> for RedactedProvenanceNode {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub antecedents: Vec<ProvenanceRef>,
        }
        let mut value = serde_json::Value::deserialize(deserializer)?;
        let object = value
            .as_object_mut()
            .ok_or_else(|| serde::de::Error::custom("expected node object"))?;
        let mut common = serde_json::Map::new();
        for key in ["antecedents"] {
            if let Some(value) = object.remove(key) {
                common.insert(key.into(), value);
            }
        }
        let common: Wire = serde_json::from_value(serde_json::Value::Object(common))
            .map_err(serde::de::Error::custom)?;
        let kind = serde_json::from_value::<RedactedProvenanceKind>(value)
            .map_err(serde::de::Error::custom)?;
        Ok(Self {
            kind,
            antecedents: common.antecedents,
        })
    }
}

impl RedactedProvenanceNode {
    pub(super) fn from(value: &ProvenanceNode) -> Self {
        Self {
            kind: RedactedProvenanceKind::from(&value.kind),
            antecedents: value.antecedents.to_vec(),
        }
    }
}

/// Digest tool argument names for a root subject other than a native tool call.
pub(super) fn redact_tool_argument_names(nodes: &mut [RedactedProvenanceNode]) {
    for node in nodes {
        if let RedactedProvenanceKind::ToolArgument { name } = &mut node.kind {
            *name = redacted_literal_digest(name);
        }
    }
}

/// Source input content keeps its full digest. Tool argument names depend on the root subject.
pub(super) fn check_provenance_digests(
    nodes: &[RedactedProvenanceNode],
    subject_kind: RedactedSubjectKind,
    errors: &mut Vec<RedactedValidationError>,
) {
    for node in nodes {
        if let RedactedProvenanceKind::SourceInput { path, digest } = &node.kind {
            check_redacted_digest(path, 16, errors);
            check_redacted_digest(digest, 64, errors);
        }
        if let RedactedProvenanceKind::CaseInsensitiveMatch {
            locale: Some(locale),
            ..
        } = &node.kind
        {
            check_redacted_digest(locale, 16, errors);
        }
    }
    if subject_kind != RedactedSubjectKind::ToolCall {
        for node in nodes {
            if let RedactedProvenanceKind::ToolArgument { name } = &node.kind {
                check_redacted_digest(name, 16, errors);
            }
        }
    }
}
