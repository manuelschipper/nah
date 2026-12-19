//! Whether the program an effect's model describes is established: the one
//! question every excuse that needs the program itself asks.

use effinterp_proto::{Effect, Plan};
use nah_proto::ctx::Platform;

/// Whether the model that stated `effect` may not describe the program that
/// actually runs, whatever the effect's domain: the engine marked it
/// (`effinterp_engine::unestablished_identity_effects`: a spelled path outside
/// the standard program directories or with a symbolic directory, a PATH
/// search that ended unresolved or never ran because PATH holds a value Nah
/// cannot read, or one that certified a program outside those directories,
/// or a wrapper
/// whose own identity is unestablished launched it), or its execution
/// launched a path Nah's own rule refuses (`nah_proto::labels::model_path_untrusted`,
/// which also refuses a selection that climbs through `..`).
/// Excuse check: such an effect still raises every danger its model states
/// (the name raises dangers), but it never retires an earlier danger or
/// clears its own, so a Git loss check, a credential authentication or a
/// missing-file proof needs an established program.
pub(super) fn model_identity_unestablished(
    plan: &Plan,
    effect: &Effect,
    platform: Platform,
) -> bool {
    nah_proto::labels::model_path_untrusted(plan, effect, platform)
        || effinterp_engine::unestablished_identity_effects(
            &plan.provenance,
            std::slice::from_ref(effect),
        )[0]
}
