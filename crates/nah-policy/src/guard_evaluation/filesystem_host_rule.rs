use nah_proto::effects::Reach;
use nah_proto::effinterp_proto::Plan;
use nah_proto::guard_host::{GuardHostFacts, ReachedHostPath};

use crate::filesystem_guards::{HostRule, ReachEndpoint, ReachedPath};

/// A filesystem host rule checks what the bridge observes the effect reaching,
/// including a finite selection's members or a move's destination.
/// Binding clauses use it to screen candidates before the engine query runs.
pub(super) fn filesystem_host_rule_holds(
    plan: &Plan,
    host: &dyn GuardHostFacts,
    rule: &HostRule,
    effect: usize,
) -> bool {
    let effect_index = effect;
    let effect = &plan.effects[effect_index];
    if rule.feasible_condition && host.condition_reach(effect_index) == Reach::No {
        return false;
    }
    // A danger check: the program's name raises its model's effects wherever
    // its path points, so an unestablished model identity does not withhold
    // them. Only the excuses that clear an effect require it.
    // A clause with no reach requirement is decided by its query alone: a
    // chmod mode that grants world-write grants it whichever file receives it.
    let Some(reach) = &rule.reach else {
        return true;
    };
    // A filesystem request names an identified host target only when its
    // resource is typed: an unresolved or unbound expression leaves the
    // target open, and an open destructive target would read as every root.
    if effect.operation.domain() == "filesystem" && !host.target_identified(effect_index) {
        return false;
    }
    let entry = matches!(
        effect.operation.as_str(),
        "filesystem.delete" | "filesystem.move"
    );
    let reached: Vec<ReachedHostPath<'_>> = match reach.endpoint {
        ReachEndpoint::Selected => host.selected_host_paths(effect_index),
        ReachEndpoint::MoveDestination => host.move_destination(effect_index).into_iter().collect(),
    };
    reached.into_iter().any(|reached| {
        reach.matches_reached_path(
            &ReachedPath {
                resource: reached.resource,
                entry,
                recursive: reached.recursive,
                device: reached.device,
                linked_readings: reached.linked_readings.as_deref(),
                matched_entries_taken_whole: reached.matched_entries_taken_whole,
            },
            host,
        )
    })
}
