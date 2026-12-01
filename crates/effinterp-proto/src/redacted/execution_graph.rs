use super::{
    RedactedContainerStorage, RedactedExecutionInput, RedactedRealm, RedactedSubject,
    RedactedValidationError, ResourceShape,
};
use crate::{
    BoundaryRef, ByteSpan, ExecutionAssurance, ExecutionEdge, ExecutionGraph, ExecutionNode,
    ExecutionNodeRef, ExecutionStreamRef, ExecutionStreamValue, ExecutionStreams, ProvenanceRef,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedExecutionStreamValue {
    pub value: ResourceShape,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<ProvenanceRef>,
}

impl RedactedExecutionStreamValue {
    fn from(value: &ExecutionStreamValue) -> Self {
        Self {
            value: ResourceShape::from(&value.value),
            provenance: value.provenance.clone(),
        }
    }
}

impl RedactedExecutionStreamValue {
    fn check_digests(&self, errors: &mut Vec<RedactedValidationError>) {
        self.value.check_digests(errors);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RedactedStreams {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdin: Option<ExecutionStreamRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdin_value: Option<RedactedExecutionStreamValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout: Option<ExecutionStreamRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr: Option<ExecutionStreamRef>,
}

impl RedactedStreams {
    fn from(value: &ExecutionStreams) -> Self {
        Self {
            stdin: value.stdin.clone(),
            stdin_value: value
                .stdin_value
                .as_ref()
                .map(RedactedExecutionStreamValue::from),
            stdout: value.stdout.clone(),
            stderr: value.stderr.clone(),
        }
    }
}

impl RedactedStreams {
    fn check_digests(&self, errors: &mut Vec<RedactedValidationError>) {
        if let Some(value) = &self.stdin_value {
            value.check_digests(errors);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedExecutionNode {
    pub subject: RedactedSubject,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boundary: Option<BoundaryRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub argv: Vec<ResourceShape>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<ResourceShape>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub environment: BTreeMap<String, Option<ResourceShape>>,
    #[serde(default)]
    pub streams: RedactedStreams,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub prints_completion: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<RedactedContainerStorage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_span: Option<ByteSpan>,
    pub realm: RedactedRealm,
    pub assurance: ExecutionAssurance,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<ProvenanceRef>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub input: Option<RedactedExecutionInput>,
}

impl RedactedExecutionNode {
    fn from(value: &ExecutionNode) -> Self {
        Self {
            subject: RedactedSubject::from(&value.subject),
            boundary: value.boundary,
            argv: value.argv.iter().map(ResourceShape::from).collect(),
            cwd: value.cwd.as_ref().map(ResourceShape::from),
            environment: value
                .environment
                .iter()
                .map(|(key, value)| (key.clone(), value.as_ref().map(ResourceShape::from)))
                .collect(),
            streams: RedactedStreams::from(&value.streams),
            prints_completion: value.prints_completion,
            mounts: value
                .mounts
                .iter()
                .map(RedactedContainerStorage::from)
                .collect(),
            source_span: value.source_span,
            realm: RedactedRealm::from(&value.realm),
            assurance: value.assurance,
            evidence: value.evidence.clone(),
            input: value.input.as_ref().map(RedactedExecutionInput::from),
        }
    }
}

impl RedactedExecutionNode {
    fn check_digests(&self, errors: &mut Vec<RedactedValidationError>) {
        self.subject.check_digests(errors);
        for value in &self.argv {
            value.check_digests(errors);
        }
        if let Some(value) = &self.cwd {
            value.check_digests(errors);
        }
        for value in self.environment.values().flatten() {
            value.check_digests(errors);
        }
        self.streams.check_digests(errors);
        for value in &self.mounts {
            value.check_digests(errors);
        }
        self.realm.check_digests(errors);
        if let Some(value) = &self.input {
            value.check_digests(errors);
        }
    }
}

/// The redacted execution graph preserves node positions, stream references, and edges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedExecutionGraph {
    pub entry: ExecutionNodeRef,
    pub nodes: Vec<RedactedExecutionNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edges: Vec<ExecutionEdge>,
}

impl RedactedExecutionGraph {
    pub(super) fn from(value: &ExecutionGraph) -> Self {
        Self {
            entry: value.entry,
            nodes: value
                .nodes
                .iter()
                .map(RedactedExecutionNode::from)
                .collect(),
            edges: value.edges.clone(),
        }
    }
}

impl RedactedExecutionGraph {
    pub(super) fn check_digests(&self, errors: &mut Vec<RedactedValidationError>) {
        for value in &self.nodes {
            value.check_digests(errors);
        }
    }
}
