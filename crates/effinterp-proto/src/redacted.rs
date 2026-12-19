//! The redacted plan preserves effects, boundaries, and graphs while replacing
//! selected literals with digests that correlate across plans. Conformance cases
//! pair a plan with its expected redacted projection.
//!
//! See [`redact_plan`] for the limits of literal redaction as anonymization
//! and [`validate_redacted`] for the checks a consumer can apply to the result.

use crate::{Analysis, Condition, Coverage, Plan, Subject};
use serde::{Deserialize, Serialize};

mod attributes;
mod boundary;
mod causality;
mod container_storage;
mod effect;
mod execution_graph;
mod execution_input;
mod literal_digest;
mod plan_references;
mod provenance;
mod realm;
mod resource_identity;
mod resource_scope;
mod resource_shape;
mod subject;

pub use boundary::RedactedBoundary;
pub use causality::{
    RedactedCausality, RedactedCausalityGraph, RedactedOccurrenceKind, RedactedOccurrenceNode,
};
pub use container_storage::RedactedContainerStorage;
pub use effect::RedactedEffect;
pub use execution_graph::{
    RedactedExecutionGraph, RedactedExecutionNode, RedactedExecutionStreamValue, RedactedStreams,
};
pub use execution_input::{
    RedactedExecutionInput, RedactedExecutionSelection, RedactedExecutionSelector,
};
use plan_references::check_redacted_plan_references;
pub use provenance::{RedactedProvenanceKind, RedactedProvenanceNode};
use provenance::{check_provenance_digests, redact_tool_argument_names};
pub use realm::RedactedRealm;
pub use resource_identity::{RedactedKubernetesNamespace, ResourceShapeIdentity};
pub use resource_scope::{RedactedResourceScope, RedactedScopeEvidence};
pub use resource_shape::ResourceShape;
pub use subject::{RedactedSubject, RedactedSubjectKind};

/// Schema identifier of a redacted plan, versioned with the plan schema
/// (`SCHEMA_V2`).
pub const REDACTED_SCHEMA_V2: &str = "effinterp/plan-redacted/v2";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedPlan {
    pub schema: String,
    pub subject: RedactedSubject,
    pub analysis: Analysis,
    pub effects: Vec<RedactedEffect>,
    pub execution_graph: RedactedExecutionGraph,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<RedactedProvenanceNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub boundaries: Vec<RedactedBoundary>,
    pub coverage: Coverage,

    pub causality: RedactedCausality,
}

impl RedactedPlan {
    fn from(value: &Plan) -> Self {
        Self {
            schema: REDACTED_SCHEMA_V2.to_string(),
            subject: RedactedSubject::from(&value.subject),
            analysis: value.analysis.clone(),
            effects: value.effects.iter().map(RedactedEffect::from).collect(),
            execution_graph: RedactedExecutionGraph::from(&value.execution_graph),
            provenance: value
                .provenance
                .iter()
                .map(RedactedProvenanceNode::from)
                .collect(),
            boundaries: value
                .boundaries
                .iter()
                .map(RedactedBoundary::from)
                .collect(),
            coverage: value.coverage.clone(),
            causality: RedactedCausality::from(&value.causality),
        }
    }
}

impl RedactedPlan {
    fn check_digests(&self, errors: &mut Vec<RedactedValidationError>) {
        self.subject.check_digests(errors);
        for value in &self.effects {
            value.check_digests(errors);
        }
        self.execution_graph.check_digests(errors);
        for value in &self.boundaries {
            value.check_digests(errors);
        }
        self.causality.check_digests(errors);
    }
}

fn redact_condition(condition: &Option<Condition>) -> Option<Condition> {
    condition.as_ref().map(Condition::redacted)
}

/// Redact a plan into its redacted view: a pure, deterministic projection whose
/// literal digests correlate across plans.
///
/// Redaction limits. These stay visible in the output: environment-variable,
/// parameter, and property names; execution environment keys; a process
/// executable's basename; attribute keys and Boolean or integer attribute values
/// (only string attribute values, including list elements, are digested). The
/// projection is also lossy, so a redacted plan is not interchangeable with its
/// source: a container realm keeps its runtime but drops the container name,
/// and a boundary drops its scope and detail. The input is not validated here,
/// and [`validate_redacted`] checks only references and digest syntax, not that
/// retained fields are safe to share.
pub fn redact_plan(plan: &Plan) -> RedactedPlan {
    let mut view = RedactedPlan::from(plan);
    if !matches!(plan.subject, Subject::ToolCall { .. }) {
        redact_tool_argument_names(&mut view.provenance);
    }
    view
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedValidationError {
    pub context: String,
}

/// Validates redacted references and digest syntax. Effect IDs cannot be recomputed
/// without the original literals; only conformance replay detects a well-formed substitution.
pub fn validate_redacted(view: &RedactedPlan) -> Result<(), Vec<RedactedValidationError>> {
    let mut errors = Vec::new();
    view.check_digests(&mut errors);
    check_redacted_plan_references(view, &mut errors);
    for input in view
        .execution_graph
        .nodes
        .iter()
        .filter_map(|node| node.input.as_ref())
    {
        input.check_content_digest(&mut errors);
    }
    check_provenance_digests(&view.provenance, view.subject.kind, &mut errors);
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}
