use super::super::accumulation::{
    effect_evidence_key, push_composed_boundary, push_composed_effect_slot, push_coverage,
    replay_summary_transfers,
};
use super::super::budget::{cap_depth, charge_compose_step, reserve_effect};
use super::super::process_template_effects::push_process_template_effects;
use super::super::{BoundaryOccurrence, CompositionWalk, EffectOccurrence};
use crate::launch::is_process_template;
use crate::module::ModuleFile;
use effinterp_engine::{ControlFact, FunctionEntry, SemanticValue, substitute_value};
use effinterp_proto::{BoundaryReason, Effect, PathPlatform, normalize_resource, resource_domain};
use std::collections::{BTreeSet, HashMap, HashSet};

/// Deduplicate function summary effects by provenance, retaining their
/// original slots for control facts and transfer pairings.
pub(super) fn function_summary_effects(func: &FunctionEntry) -> Vec<(usize, &Effect)> {
    let mut seen = HashSet::new();
    func.summary
        .effects
        .iter()
        .enumerate()
        .filter(|(_, effect)| seen.insert(effect_evidence_key(effect)))
        .collect::<Vec<_>>()
}

/// Record inline effect necessity for every occurrence, including optional
/// ones, so the plan can promote the exact occurrence it already carries.
pub(super) fn record_inline_effect_necessity(
    walk: &mut CompositionWalk<'_>,
    next_path: &[String],
    bindings: &HashMap<String, SemanticValue>,
    guarantees: &BTreeSet<ControlFact>,
    summary_effects: &[(usize, &Effect)],
) {
    for (slot, effect) in summary_effects.iter().copied() {
        if !charge_compose_step(walk.out, next_path) {
            break;
        }
        let mut proven = effect.clone();
        proven.modality = if guarantees.contains(&ControlFact::Effect(slot as u32)) {
            effinterp_proto::Modality::MustOnSuccess
        } else {
            effinterp_proto::Modality::May
        };
        let value = SemanticValue::from(&effect.resource);
        let value = substitute_value(&value, bindings, walk.registry.value_limits());
        effinterp_engine::lower_effect_value(&mut proven, &value);
        proven.resource = normalize_resource(cap_depth(proven.resource), PathPlatform::Posix);
        walk.out.local_necessity.push(proven);
    }
}

/// Compose ordinary function summary effects before walking body calls.
/// Replay transfers by their original slots after specializing the effects.
pub(super) fn compose_function_summary_effects(
    walk: &mut CompositionWalk<'_>,
    target: &ModuleFile,
    func: &FunctionEntry,
    next_path: &[String],
    bindings: &HashMap<String, SemanticValue>,
    guarantees: &BTreeSet<ControlFact>,
    summary_effects: &[(usize, &Effect)],
) {
    // Where each summary effect slot landed among the composed occurrences,
    // so the callable's own transfer pairings survive substitution.
    let mut summary_slots: Vec<Option<usize>> = vec![None; func.summary.effects.len()];
    for (slot, effect) in summary_effects.iter().copied() {
        if is_process_template(effect) {
            continue;
        }
        if !reserve_effect(walk.out, next_path) {
            break;
        }
        let mut specialized = effect.clone();
        specialized.modality = if guarantees.contains(&ControlFact::Effect(slot as u32)) {
            effinterp_proto::Modality::MustOnSuccess
        } else {
            effinterp_proto::Modality::May
        };
        let value = SemanticValue::from(&effect.resource);
        let value = substitute_value(&value, bindings, walk.registry.value_limits());
        effinterp_engine::lower_effect_value(&mut specialized, &value);
        specialized.resource =
            normalize_resource(cap_depth(specialized.resource), PathPlatform::Posix);
        let (_, occurrence) = push_composed_effect_slot(
            walk.out,
            EffectOccurrence {
                effect: specialized,
                source_file: target.path.clone(),
                path: next_path.to_vec(),
                assurance: walk.out.walk_assurance,
                via_dispatch: walk.out.walk_via_dispatch.clone(),
            },
        );
        summary_slots[slot] = occurrence;
    }
    replay_summary_transfers(walk.out, &func.summary.transfers, &summary_slots);
    for boundary in &func.summary.boundaries {
        if boundary.reason == BoundaryReason::UNRESOLVED_DECORATOR
            && walk.out.resolved_decorators.iter().any(|resolved| {
                resolved.matches_boundary(
                    &target.path,
                    boundary.callee.as_ref(),
                    boundary.detail.as_deref(),
                )
            })
        {
            continue;
        }
        push_composed_boundary(
            walk.out,
            BoundaryOccurrence {
                class: boundary.class,
                reason: boundary.reason.clone(),
                detail: if boundary.reason == BoundaryReason::CROSS_MODULE {
                    boundary
                        .affected_resource
                        .as_ref()
                        .map(|resource| {
                            let value = substitute_value(
                                &SemanticValue::from(resource),
                                bindings,
                                walk.registry.value_limits(),
                            );
                            format!(
                                "{}; recovered path {}",
                                boundary
                                    .detail
                                    .as_deref()
                                    .unwrap_or_default()
                                    .split("; recovered path ")
                                    .next()
                                    .unwrap_or_default(),
                                effinterp_engine::python_plugin_path_pattern(
                                    &value.lower_resource()
                                )
                                .unwrap_or_else(|| {
                                    effinterp_proto::display_resource_with_scope(
                                        &value.lower_resource(),
                                    )
                                })
                            )
                        })
                        .unwrap_or_else(|| boundary.detail.clone().unwrap_or_default())
                } else {
                    boundary.detail.clone().unwrap_or_default()
                },
                source_file: Some(target.path.clone()),
                callee: boundary.callee.clone(),
                domains: boundary.domains.iter().map(|d| d.0.clone()).collect(),
                affected_resource: boundary.affected_resource.as_ref().and_then(|resource| {
                    let value = SemanticValue::from(resource);
                    let value = substitute_value(&value, bindings, walk.registry.value_limits());
                    let lowered = value.lower_resource();
                    let domain = resource_domain(&lowered)?;
                    boundary
                        .domains
                        .iter()
                        .any(|declared| declared.0 == domain)
                        .then(|| {
                            normalize_resource(
                                value.lower_resource_for_domain(domain),
                                PathPlatform::Posix,
                            )
                        })
                }),
                limit: boundary.limit.clone(),
                path: next_path.to_vec(),
                via_dispatch: walk.out.walk_via_dispatch.clone(),
            },
        );
    }
    let claims: Vec<_> = func
        .summary
        .coverage
        .iter()
        .map(|(domain, level)| (domain.0.clone(), *level))
        .collect();
    for claim in &claims {
        push_coverage(walk.out, claim.clone());
    }
    walk.out
        .coverage_segments
        .push((next_path.to_vec(), claims));
}

/// Compose function process templates after body calls have supplied the
/// completed bindings for values those calls return or write.
pub(super) fn compose_function_process_templates(
    walk: &mut CompositionWalk<'_>,
    target: &ModuleFile,
    next_path: &[String],
    completed_bindings: &HashMap<String, SemanticValue>,
    summary_effects: &[(usize, &Effect)],
) {
    for (_, effect) in summary_effects
        .iter()
        .copied()
        .filter(|(_, effect)| is_process_template(effect))
    {
        push_process_template_effects(
            effect,
            completed_bindings,
            target,
            next_path,
            walk.out,
            walk.registry.value_limits(),
        );
    }
}
