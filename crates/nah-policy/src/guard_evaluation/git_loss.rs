use nah_proto::effinterp_proto::Effect;
use nah_proto::guard_host::GuardHostFacts;

use super::Qualification;

/// A Git discard with an unknown option qualifies only when the host established
/// the loss. The option may change what the request selects or keeps.
pub(super) fn git_discard_loss_qualifies(
    host: &dyn GuardHostFacts,
    effect_index: usize,
    effect: &Effect,
) -> Qualification {
    if host.git_discard_loses_nothing(effect_index)
        || options_unknown(effect)
            && host.git_discard_loss(effect_index)
                != nah_proto::guard_host::DiscardLoss::Established
    {
        Qualification::NoMatch
    } else {
        Qualification::Match
    }
}

/// A Git history rewrite with an unknown option never qualifies. Like 1.x,
/// the check stops where the option makes the rewrite uncertain.
pub(super) fn git_history_loss_qualifies(
    host: &dyn GuardHostFacts,
    effect_index: usize,
    effect: &Effect,
) -> Qualification {
    if host.git_rewrite_loses_nothing(effect_index) || options_unknown(effect) {
        Qualification::NoMatch
    } else {
        Qualification::Match
    }
}

/// Whether the request `effect` carries an option its model does not know.
fn options_unknown(effect: &nah_proto::effinterp_proto::Effect) -> bool {
    effect.attributes.get("options_unknown")
        == Some(&nah_proto::effinterp_proto::AttrValue::Bool(true))
}
