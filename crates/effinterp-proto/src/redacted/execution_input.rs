use super::literal_digest::{check_redacted_digest, redacted_literal_digest};
use super::{RedactedValidationError, ResourceShape};
use crate::{
    ExecutionAssurance, ExecutionContent, ExecutionInput, ExecutionInputRole, ExecutionNodeRef,
    ExecutionPhase, ExecutionSelection, ExecutionSelector,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RedactedExecutionSelector {
    InvocationPath,
    Environment { variable: String },
    RuntimeOption { option: String },
    Dependency { specifier: String },
    SearchPath,
    Convention { name: String },
    DecodedFile { steps: Vec<String> },
}

impl RedactedExecutionSelector {
    fn from(value: &ExecutionSelector) -> Self {
        match value {
            ExecutionSelector::Environment { variable } => Self::Environment {
                variable: variable.clone(),
            },
            ExecutionSelector::RuntimeOption { option } => Self::RuntimeOption {
                option: option.clone(),
            },
            ExecutionSelector::Dependency { specifier } => Self::Dependency {
                specifier: redacted_literal_digest(specifier),
            },
            ExecutionSelector::Convention { name } => Self::Convention { name: name.clone() },
            ExecutionSelector::DecodedFile { steps } => Self::DecodedFile {
                steps: steps.clone(),
            },
            ExecutionSelector::InvocationPath => Self::InvocationPath,
            ExecutionSelector::SearchPath => Self::SearchPath,
        }
    }
}

impl RedactedExecutionSelector {
    fn check_digests(&self, errors: &mut Vec<RedactedValidationError>) {
        match self {
            Self::Environment { .. } => {}
            Self::RuntimeOption { .. } => {}
            Self::Dependency { specifier, .. } => {
                check_redacted_digest(specifier, 16, errors);
            }
            Self::Convention { .. } => {}
            Self::DecodedFile { .. } => {}
            Self::InvocationPath => {}
            Self::SearchPath => {}
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RedactedExecutionSelection {
    Direct {
        request: String,
    },
    Search {
        candidates: Vec<ResourceShape>,
        selected: Option<u32>,
    },
}

impl RedactedExecutionSelection {
    fn from(value: &ExecutionSelection) -> Self {
        match value {
            ExecutionSelection::Direct { request } => Self::Direct {
                request: redacted_literal_digest(request),
            },
            ExecutionSelection::Search {
                candidates,
                selected,
            } => Self::Search {
                candidates: candidates.iter().map(ResourceShape::from).collect(),
                selected: selected.as_ref().map(|value| *value),
            },
        }
    }
}

impl RedactedExecutionSelection {
    fn check_digests(&self, errors: &mut Vec<RedactedValidationError>) {
        match self {
            Self::Direct { request, .. } => {
                check_redacted_digest(request, 16, errors);
            }
            Self::Search { candidates, .. } => {
                for value in candidates {
                    value.check_digests(errors);
                }
            }
        }
    }
}

/// Execution input preserves the selected candidate index and content evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedExecutionInput {
    pub role: ExecutionInputRole,
    pub phase: ExecutionPhase,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected: Option<ResourceShape>,
    pub assurance: ExecutionAssurance,
    pub selector: RedactedExecutionSelector,
    pub requester: ExecutionNodeRef,
    pub requester_component: String,
    pub selection: RedactedExecutionSelection,
    pub content: ExecutionContent,
}

impl RedactedExecutionInput {
    pub(super) fn from(value: &ExecutionInput) -> Self {
        Self {
            role: value.role,
            phase: value.phase,
            selected: value.selected.as_ref().map(ResourceShape::from),
            assurance: value.assurance,
            selector: RedactedExecutionSelector::from(&value.selector),
            requester: value.requester,
            requester_component: value.requester_component.clone(),
            selection: RedactedExecutionSelection::from(&value.selection),
            content: value.content.clone(),
        }
    }
}

impl RedactedExecutionInput {
    pub(super) fn check_digests(&self, errors: &mut Vec<RedactedValidationError>) {
        if let Some(value) = &self.selected {
            value.check_digests(errors);
        }
        self.selector.check_digests(errors);
        self.selection.check_digests(errors);
    }

    /// Observed and predicted input content keep the original full digest.
    pub(super) fn check_content_digest(&self, errors: &mut Vec<RedactedValidationError>) {
        if let ExecutionContent::Observed { digest } | ExecutionContent::Predicted { digest, .. } =
            &self.content
        {
            check_redacted_digest(digest, 64, errors);
        }
    }
}
