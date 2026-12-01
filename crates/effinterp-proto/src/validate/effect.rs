use std::collections::BTreeSet;

use super::ValidationError;
use super::effect_resource::validate_effect_resource;
use super::provenance::validate_provenance_refs;
use crate::plan::Plan;
use crate::provenance::ProvenanceKind;

/// Exact request assurance requires exact execution selection and model
/// application evidence and excludes widened conditions.
pub(super) fn validate_plan_effects(plan: &Plan, errors: &mut Vec<ValidationError>) {
    let execution_count = plan.execution_graph.nodes.len() as u32;
    let request_selections = plan.execution_graph.exact_request_selections();
    let expected_ids = plan.expected_effect_ids().ok();
    let mut effect_ids = BTreeSet::new();
    for (i, effect) in plan.effects.iter().enumerate() {
        if effect.request_assurance == crate::RequestAssurance::Exact
            && (request_selections.get(effect.execution.0 as usize) != Some(&true)
                || effect
                    .condition
                    .as_ref()
                    .is_some_and(crate::Condition::is_widened)
                || !effect.provenance.iter().any(|reference| {
                    plan.provenance
                        .get(reference.0 as usize)
                        .is_some_and(|node| {
                            matches!(node.kind, ProvenanceKind::ModelApplication { .. })
                        })
                }))
        {
            errors.push(ValidationError::InvalidRequestAssurance { effect: i });
        }
        if effect.condition.as_ref().is_some_and(|c| {
            !c.is_valid() || (c.is_widened() && effect.modality == crate::Modality::MustOnSuccess)
        }) {
            errors.push(ValidationError::InvalidCondition {
                context: format!("effect[{i}]"),
            });
        }
        if !effect.id.is_well_formed()
            || expected_ids.as_ref().is_some_and(|ids| effect.id != ids[i])
        {
            errors.push(ValidationError::InvalidEffectId { effect: i });
        }
        if !effect_ids.insert(&effect.id) {
            errors.push(ValidationError::DuplicateEffectId { effect: i });
        }
        if effect.execution.0 >= execution_count {
            errors.push(ValidationError::DanglingExecutionRef {
                context: format!("effects[{i}]"),
                node: effect.execution.0,
            });
        } else if plan.execution_graph.nodes[effect.execution.0 as usize].realm != effect.realm {
            errors.push(ValidationError::EffectRealmMismatch { effect: i });
        }
        if !effect.operation.is_well_formed() {
            errors.push(ValidationError::MalformedOperation {
                effect: i,
                operation: effect.operation.0.clone(),
            });
        }
        for (name, value) in &effect.attributes {
            if let crate::AttrValue::List(values) = value
                && values
                    .iter()
                    .any(|value| matches!(value, crate::AttrValue::List(_)))
            {
                errors.push(ValidationError::NestedAttributeList {
                    effect: i,
                    attribute: name.clone(),
                });
            }
        }
        let domain = effect.operation.domain();
        if !plan.coverage.0.keys().any(|d| d.0 == domain) {
            errors.push(ValidationError::UncoveredDomain {
                effect: i,
                domain: domain.to_string(),
            });
        }
        validate_effect_resource(i, &effect.operation, &effect.resource, errors);
        if crate::normalize_resource(effect.resource.clone(), crate::PathPlatform::Posix)
            != effect.resource
            && crate::normalize_resource(effect.resource.clone(), crate::PathPlatform::Windows)
                != effect.resource
        {
            errors.push(ValidationError::NonCanonicalResource { effect: i });
        }
        validate_provenance_refs(
            &plan.provenance,
            format!("effects[{i}]"),
            &effect.provenance,
            errors,
        );
    }
}
