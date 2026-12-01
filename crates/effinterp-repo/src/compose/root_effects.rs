use super::accumulation::push_composed_effect;
use super::budget::{cap_depth, charge_compose_step, reserve_effect};
use super::control_discharge::{ControlOwner, control_requirements, evaluate_flow};
use super::{Composition, EffectOccurrence};
use crate::module::{ModuleFile, ModuleRegistry};
use effinterp_engine::{ControlFact, SemanticValue, substitute_value};
use effinterp_proto::{Effect, PathPlatform, normalize_resource};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Package bindings specialize root function effects. Only entry-file call proofs can require them.
pub(super) fn push_root_function_effects(
    registry: &ModuleRegistry,
    file: &ModuleFile,
    function: &effinterp_engine::FunctionEntry,
    path: &[String],
    out: &mut Composition,
) {
    if out.budget.saturated.is_some() {
        return;
    }
    let mut effect_path = path.to_vec();
    effect_path.push(format!("{}:{}", file.path, function.name));
    let bindings = registry.linker(file.lang).package_bindings(registry, file);
    let module = control_requirements(registry, file, &ControlOwner::Module, out, path);
    let mut required = BTreeSet::new();
    for (effect, call) in function
        .summary
        .control_flow
        .effects_at_calls()
        .filter(|_| path.first() == Some(&file.path))
    {
        if !charge_compose_step(out, path) {
            required.clear();
            break;
        }
        if let Some(edge) = function.calls.get(call as usize)
            && edge.call_site.is_some()
            && let Some(index) = file
                .summary
                .module_calls
                .iter()
                .position(|candidate| candidate == edge)
            && module.on_success.contains(&ControlFact::Call(index as u32))
        {
            required.insert(effect);
        }
    }
    for (slot, effect) in function.summary.effects.iter().enumerate() {
        if !reserve_effect(out, &effect_path) {
            break;
        }
        let mut effect = specialize_effect(effect, &bindings, registry.value_limits());
        if required.contains(&(slot as u32)) {
            effect.modality = effinterp_proto::Modality::MustOnSuccess;
        }
        let previous_required =
            std::mem::replace(&mut out.required, required.contains(&(slot as u32)));
        push_composed_effect(
            out,
            EffectOccurrence {
                effect,
                source_file: file.path.clone(),
                path: effect_path.clone(),
                assurance: out.walk_assurance,
                via_dispatch: out.walk_via_dispatch.clone(),
            },
        );
        out.required = previous_required;
    }
}

fn specialize_effect(
    effect: &Effect,
    bindings: &HashMap<String, SemanticValue>,
    value_limits: effinterp_engine::ValueLimits,
) -> Effect {
    let mut effect = effect.clone();
    let value = SemanticValue::from(&effect.resource);
    let value = substitute_value(&value, bindings, value_limits);
    effinterp_engine::lower_effect_value(&mut effect, &value);
    let resource = normalize_resource(cap_depth(effect.resource.clone()), PathPlatform::Posix);
    if resource != effect.resource {
        effect.request_assurance = effinterp_proto::RequestAssurance::Conservative;
    }
    effect.resource = resource;
    effect
}

/// The root function's effects seen through its package's values, paired with
/// the effect the single-file frontend produced. The caller needs both halves:
/// the specialized effect is the conclusion, and the unspecialized one
/// identifies which occurrence of an identical unknown the package view
/// resolved.
pub(crate) fn go_root_effects(
    registry: &ModuleRegistry,
    file: &ModuleFile,
    function: &str,
    composition: &mut Composition,
) -> Vec<(Effect, Effect)> {
    if !registry.go_packages.contains_key(&file.path) {
        return Vec::new();
    }
    let owner = ControlOwner::Function(function.to_string());
    let Some(function) = file.function(function) else {
        return Vec::new();
    };
    let path = vec![file.path.clone()];
    let module = control_requirements(registry, file, &ControlOwner::Module, composition, &path);
    let plan_module = evaluate_flow(
        &file.summary.module_control_flow,
        &BTreeSet::new(),
        &BTreeMap::new(),
        file,
        composition,
        &path,
    );
    let required = control_requirements(registry, file, &owner, composition, &path);
    let bindings = registry.linker(file.lang).package_bindings(registry, file);
    function
        .summary
        .effects
        .iter()
        .enumerate()
        .map(|(slot, effect)| {
            let required = required
                .on_success
                .contains(&ControlFact::Effect(slot as u32));
            let mut plan = effect.clone();
            let mut resolved = specialize_effect(effect, &bindings, registry.value_limits());
            if required && plan_module.succeeds && !plan_module.may_exit {
                plan.modality = effinterp_proto::Modality::MustOnSuccess;
            }
            if required && module.succeeds && !module.may_exit {
                resolved.modality = effinterp_proto::Modality::MustOnSuccess;
            }
            (plan, resolved)
        })
        .collect()
}
