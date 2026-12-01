use super::accumulation::{push_composed_boundary, push_composed_effect};
use super::budget::reserve_effect;
use super::{BoundaryOccurrence, Composition, EffectOccurrence};
use crate::launch::specialize_process_template_with_bindings;
use crate::module::ModuleFile;
use effinterp_engine::SemanticValue;
use effinterp_proto::{BoundaryReason, CoverageLevel, Effect};
use std::collections::HashMap;

/// Expand process templates with the current bindings, retaining a limit boundary when candidates widen.
pub(super) fn push_process_template_effects(
    effect: &Effect,
    bindings: &HashMap<String, SemanticValue>,
    source: &ModuleFile,
    path: &[String],
    out: &mut Composition,
    value_limits: effinterp_engine::ValueLimits,
) {
    if out.budget.saturated.is_some() {
        return;
    }
    let Some((specializations, widened)) =
        specialize_process_template_with_bindings(effect, bindings, value_limits)
    else {
        return;
    };
    if widened {
        push_composed_boundary(
            out,
            BoundaryOccurrence {
                class: effinterp_proto::BoundaryClass::Limit,
                reason: BoundaryReason::new("value_widened"),
                detail: "rust command candidate cardinality exceeded".to_string(),
                source_file: None,
                callee: None,
                domains: vec!["process".to_string()],
                affected_resource: None,
                limit: None,
                path: path.to_vec(),
                via_dispatch: out.walk_via_dispatch.clone(),
            },
        );
        out.coverage
            .push(("process".to_string(), CoverageLevel::Partial));
    }
    for specialized in specializations {
        if !reserve_effect(out, path) {
            return;
        }
        push_composed_effect(
            out,
            EffectOccurrence {
                effect: specialized,
                source_file: source.path.clone(),
                path: path.to_vec(),
                assurance: out.walk_assurance,
                via_dispatch: out.walk_via_dispatch.clone(),
            },
        );
    }
}
