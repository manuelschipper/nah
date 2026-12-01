mod blake3_digest;
mod boundary_coverage;
mod causality;
mod effect;
mod effect_resource;
mod execution_graph;
mod payload;
mod plan_error;
mod provenance;
pub(crate) mod repo_query;
mod resource_expr;
mod resource_identity;
mod subject;

use boundary_coverage::validate_boundary_coverage;
use causality::validate_causality_graph;
use effect::validate_plan_effects;
pub use effect_resource::validate_effect_resource;
use execution_graph::validate_execution_graph;
pub use plan_error::ValidationError;
use provenance::validate_plan_provenance;
pub use resource_identity::selector_identity_is_valid;
pub use subject::{SubjectValidationError, validate_subject};

use crate::SCHEMA_V1;
use crate::plan::Plan;

/// Check every semantic invariant of a v1 plan, accumulating all violations.
pub fn validate_plan(plan: &Plan) -> Result<(), Vec<ValidationError>> {
    let mut errors = Vec::new();

    if plan.schema != SCHEMA_V1 {
        errors.push(ValidationError::WrongSchema {
            found: plan.schema.clone(),
        });
    }
    if plan.analysis.engine_version.is_empty() {
        errors.push(ValidationError::EmptyAnalysisField {
            field: "engine_version",
        });
    }
    if plan.analysis.model_set.is_empty() {
        errors.push(ValidationError::EmptyAnalysisField { field: "model_set" });
    }
    if let Err(error) = validate_subject(&plan.subject) {
        errors.push(ValidationError::InvalidSubject { error });
    }
    if plan.analysis.command_walk_cuts.iter().any(|cut| {
        let span = cut.span;
        span.start >= span.end
            || plan
                .command_walk_source(cut.execution)
                .is_none_or(|source| source.get(span.start as usize..span.end as usize).is_none())
    }) {
        errors.push(ValidationError::InvalidCommandWalkCut);
    }

    validate_plan_effects(plan, &mut errors);
    validate_plan_provenance(plan, &mut errors);
    validate_execution_graph(plan, &mut errors);
    validate_boundary_coverage(plan, &mut errors);
    validate_causality_graph(plan, &mut errors);

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}
