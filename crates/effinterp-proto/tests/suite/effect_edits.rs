//! Tests edit fixture effects; a plan stays valid only when each edited
//! effect's resource interaction copies it again.

use effinterp_proto::{EffectInteractions, OccurrenceKind, Plan};

/// Copies each effect's execution, realm, modality, condition, provenance,
/// operation, resource and attributes into the interaction that names it.
pub(crate) fn copy_effects_into_interactions(plan: &mut Plan) {
    let interactions = EffectInteractions::of_plan(plan);
    let positions: Vec<_> = (0..plan.effects.len())
        .map(|effect| interactions.position(effect))
        .collect();
    let Some(graph) = plan.causality.graph.as_mut() else {
        return;
    };
    for (effect, position) in plan.effects.iter().zip(positions) {
        let Some(node) = position.map(|position| &mut graph.nodes[position]) else {
            continue;
        };
        node.execution = Some(effect.execution);
        node.realm = effect.realm.clone();
        node.modality = effect.modality;
        node.condition = effect.condition.clone();
        node.provenance = effect.provenance.clone();
        let OccurrenceKind::ResourceInteraction {
            operation,
            resource,
            attributes,
            ..
        } = &mut node.occurrence
        else {
            unreachable!("an effect names only an interaction")
        };
        *operation = effect.operation.clone();
        *resource = effect.resource.clone();
        *attributes = effect.attributes.clone();
    }
}

/// Restamps the effect IDs of a plan whose effects a test edited, after
/// their interactions copy them again.
pub(crate) fn restamp_edited_effects(plan: &mut Plan) {
    copy_effects_into_interactions(plan);
    plan.stamp_effect_ids().unwrap();
}
