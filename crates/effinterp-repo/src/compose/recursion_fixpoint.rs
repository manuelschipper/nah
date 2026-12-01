use super::accumulation::{
    EffectOccurrenceKey, composed_effect_id, effect_evidence_key, push_composed_boundary,
    push_composed_effect, push_coverage,
};
use super::budget::{charge_compose_step, check_composition_depth};
use super::function::enter_function_round;
use super::instance::class_entry;
use super::memo::{function_memo_key, memo_checkpoint, memoized_walk, replay_memoized_walk};
use super::{BoundaryOccurrence, CompositionWalk, EffectOccurrence, ReceiverContext};
use crate::module::ModuleFile;
use effinterp_engine::{CallEdge, FunctionEntry, SemanticValue, join_branches};
use effinterp_proto::{BoundaryReason, Condition, CoverageLevel, Modality};
use std::collections::{BTreeSet, HashMap};

// One active root owns its back-edges; nested activations are re-walked with it.
#[derive(Debug, Clone, Default)]
pub(super) struct RecursiveGroup {
    occurrence_start: usize,
    bindings: HashMap<String, SemanticValue>,
    effects: HashMap<EffectOccurrenceKey, EffectOccurrence>,
    back_edge_path: Option<Vec<String>>,
}

/// The recursion fixpoint re-walks the active function until its argument
/// bindings and effect identities settle. Only converged walks enter the memo.
pub(super) fn compose_recursive_function(
    walk: &mut CompositionWalk<'_>,
    (caller, edge): (&ModuleFile, &CallEdge),
    (target, fn_name): (&ModuleFile, &str),
    func: &FunctionEntry,
    dispatch: ReceiverContext,
    inline_only: bool,
    bindings: HashMap<String, SemanticValue>,
) {
    let key = (target.path.clone(), fn_name.to_string());
    if walk.out.recursive_groups.contains_key(&key) && !walk.out.recursive_dispatch_exhaustive {
        return;
    }
    if let Some(group) = walk.out.recursive_groups.get_mut(&key) {
        group
            .back_edge_path
            .get_or_insert_with(|| walk.path.clone());
        for (name, value) in bindings {
            let joined = match group.bindings.get(&name) {
                Some(previous) => {
                    join_branches([previous.clone(), value], walk.registry.value_limits())
                }
                None => value,
            };
            group.bindings.insert(name, joined);
        }
        let occurrence_start = group.occurrence_start;
        let mut effects = group.effects.values().cloned().collect::<Vec<_>>();
        effects.sort_by_key(|effect| {
            (
                effect.source_file.clone(),
                effect_evidence_key(&effect.effect),
                format!("{:?}", effect.via_dispatch),
            )
        });
        let path = walk.path.clone();
        for mut effect in effects {
            effect.path = path.iter().cloned().chain(effect.path).collect();
            // The cache is a set of known facts, not another call site. A
            // concrete walk may already have emitted this recursive path.
            let effect_key = EffectOccurrenceKey {
                source_file: effect.source_file.clone(),
                effect: composed_effect_id(&effect.effect),
                via_dispatch: effect.via_dispatch.clone(),
            };
            if let Some(index) = walk.out.effect_positions.get(&effect_key.effect)
                && walk.out.occurrence_effects[occurrence_start..]
                    .iter()
                    .any(|occurrence| {
                        occurrence.effect == *index
                            && occurrence.path == effect.path
                            && occurrence.assurance == effect.assurance
                    })
            {
                continue;
            }
            if !check_composition_depth(walk.out, &effect.path[..effect.path.len() - 1]) {
                break;
            }
            push_composed_effect(walk.out, effect);
        }
        return;
    }
    let memo_eligible = edge.result_bindings().next().is_none()
        && func.summary.returns.is_none()
        && class_entry(target, fn_name).is_none()
        && func.calls.iter().all(|call| !call.lifecycle_registration);
    let memo_key = memo_eligible
        .then(|| function_memo_key(walk, target, fn_name, &bindings, &dispatch, inline_only));
    if let Some(memo) = memo_key
        .as_ref()
        .and_then(|key| walk.out.memo.get(key))
        .cloned()
    {
        replay_memoized_walk(walk.out, &walk.path, &memo);
        return;
    }
    let checkpoint = memo_checkpoint(walk.out);
    walk.out.recursive_groups.insert(
        key.clone(),
        RecursiveGroup {
            occurrence_start: checkpoint.occurrences,
            bindings,
            ..RecursiveGroup::default()
        },
    );
    let previous_recursive_round = walk.out.recursive_round;
    let mut converged = false;
    let mut round_checkpoint = checkpoint;
    for round in 0..walk.out.budget.limits.max_recursion_rounds.max(1) {
        if !charge_compose_step(walk.out, &walk.path) {
            break;
        }
        let before = walk.out.recursive_groups[&key].clone();
        if round <= 1 {
            walk.out.memo_boundaries.truncate(checkpoint.boundaries + 1);
            round_checkpoint = memo_checkpoint(walk.out);
        }
        let occurrence_start = walk.out.occurrence_effects.len();
        walk.out.recursive_round = previous_recursive_round || round > 0;
        let previous_path = walk.path.clone();
        if round > 0 {
            walk.path = before.back_edge_path.clone().unwrap();
            if !check_composition_depth(walk.out, &walk.path) {
                walk.path = previous_path;
                break;
            }
        }
        if round > 0 {
            walk.out
                .recursive_occurrences
                .push(super::RecursiveOccurrences::new(
                    &walk.out.occurrence_effects[checkpoint.occurrences..],
                ));
        }
        enter_function_round(
            walk,
            caller,
            target,
            fn_name,
            edge,
            dispatch.clone(),
            inline_only,
            &before.bindings,
        );
        if round > 0 {
            walk.out.recursive_occurrences.pop();
        }
        walk.path = previous_path;
        let group = walk.out.recursive_groups.get_mut(&key).unwrap();
        if walk.out.budget.saturated.is_some() {
            break;
        }
        if group.back_edge_path.is_none() {
            converged = true;
            break;
        }
        let mut growing_domains = BTreeSet::new();
        for occurrence in &walk.out.occurrence_effects[occurrence_start..] {
            let mut effect = occurrence.evidence(&walk.out.effects);
            effect.effect.modality = Modality::May;
            effect.effect.condition = Some(Condition::Widened);
            effect.effect.request_assurance = effinterp_proto::RequestAssurance::Conservative;
            effect.path = occurrence
                .path
                .strip_prefix(walk.path.as_slice())
                .unwrap_or(&occurrence.path)
                .to_vec();
            effect.assurance = occurrence.assurance;
            effect.via_dispatch = occurrence.via_dispatch.clone();
            let effect_key = EffectOccurrenceKey {
                source_file: effect.source_file.clone(),
                effect: composed_effect_id(&effect.effect),
                via_dispatch: effect.via_dispatch.clone(),
            };
            if let Some(previous) = group.effects.get_mut(&effect_key) {
                previous.assurance = previous.assurance.max(effect.assurance);
            } else {
                growing_domains.insert(effect.effect.operation.domain().to_string());
                group.effects.insert(effect_key, effect);
            }
        }
        if group.bindings == before.bindings && group.effects.len() == before.effects.len() {
            converged = true;
            break;
        }
        if round + 1 >= walk.out.budget.limits.max_recursion_rounds {
            walk.out.recursion_truncations += 1;
            let domains: Vec<_> = growing_domains.into_iter().collect();
            if domains.is_empty() {
                // Argument growth alone has no effect domain to mark partial.
                break;
            }
            for domain in &domains {
                push_coverage(walk.out, (domain.clone(), CoverageLevel::Partial));
            }
            push_composed_boundary(
                walk.out,
                BoundaryOccurrence {
                    class: effinterp_proto::BoundaryClass::Unmodeled,
                    reason: BoundaryReason::RECURSIVE_CALL,
                    detail: format!("cross-file recursion at {}:{fn_name}", target.path),
                    source_file: Some(target.path.clone()),
                    callee: None,
                    domains,
                    affected_resource: None,
                    limit: None,
                    path: walk.path.clone(),
                    via_dispatch: walk.out.walk_via_dispatch.clone(),
                },
            );
        }
    }
    walk.out.recursive_round = previous_recursive_round;
    let group = walk.out.recursive_groups.remove(&key).unwrap();
    if converged
        && !walk
            .out
            .recursive_groups
            .values()
            .any(|group| group.back_edge_path.is_some())
        && walk.out.recursion_truncations == checkpoint.recursion_truncations
        && walk.out.occurrences - checkpoint.total_occurrences
            == walk.out.occurrence_effects.len() - checkpoint.occurrences
        && let Some(memo_key) = memo_key
    {
        let memo = memoized_walk(walk.out, checkpoint, &walk.path);
        let widened_key = function_memo_key(
            walk,
            target,
            fn_name,
            &group.bindings,
            &dispatch,
            inline_only,
        );
        // Widened callers replay the retained May rounds, excluding the original
        // invocation's MustOnSuccess effects for its narrower arguments.
        let widened_memo = memoized_walk(walk.out, round_checkpoint, &walk.path);
        walk.out.memo.insert(widened_key, widened_memo);
        walk.out.memo.insert(memo_key, memo);
    }
    walk.out.memo_boundaries.truncate(checkpoint.boundaries);
}
