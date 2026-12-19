use nah_proto::effinterp_proto::Effect;
use nah_proto::guard_host::GuardHostFacts;

use super::Qualification;

/// Pure qualifier decision for a Git discard given host loss observation and
/// whether the request carries an unknown option.
pub(crate) const fn git_discard_loss_qualifies_core(
    loses_nothing: bool,
    options_unknown: bool,
    loss: nah_proto::guard_host::DiscardLoss,
) -> Qualification {
    if loses_nothing
        || (options_unknown && !matches!(loss, nah_proto::guard_host::DiscardLoss::Established))
    {
        Qualification::NoMatch
    } else {
        Qualification::Match
    }
}

/// Pure qualifier decision for a Git history rewrite.
pub(crate) const fn git_history_loss_qualifies_core(
    loses_nothing: bool,
    options_unknown: bool,
) -> Qualification {
    if loses_nothing || options_unknown {
        Qualification::NoMatch
    } else {
        Qualification::Match
    }
}

/// A Git discard with an unknown option qualifies only when the host established
/// the loss. The option may change what the request selects or keeps.
pub(super) fn git_discard_loss_qualifies(
    host: &dyn GuardHostFacts,
    effect_index: usize,
    effect: &Effect,
) -> Qualification {
    let loses_nothing = host.git_discard_loses_nothing(effect_index);
    let unknown = options_unknown(effect);
    let loss = if !loses_nothing && unknown {
        host.git_discard_loss(effect_index)
    } else {
        nah_proto::guard_host::DiscardLoss::Unknown
    };
    git_discard_loss_qualifies_core(loses_nothing, unknown, loss)
}

/// A Git history rewrite with an unknown option never qualifies. Like 1.x,
/// the check stops where the option makes the rewrite uncertain.
pub(super) fn git_history_loss_qualifies(
    host: &dyn GuardHostFacts,
    effect_index: usize,
    effect: &Effect,
) -> Qualification {
    git_history_loss_qualifies_core(
        host.git_rewrite_loses_nothing(effect_index),
        options_unknown(effect),
    )
}

/// Whether the request `effect` carries an option its model does not know.
fn options_unknown(effect: &nah_proto::effinterp_proto::Effect) -> bool {
    effect.attributes.get("options_unknown")
        == Some(&nah_proto::effinterp_proto::AttrValue::Bool(true))
}
