//! The contract between the bridge and shipped guard evaluation: the bridge's
//! per-effect host facts that `nah_policy`'s guard evaluation reads, and the
//! typed shipped guard matches it returns to the reducer.

use std::collections::BTreeMap;

use crate::ctx::Platform;
use crate::effects::{CallId, Domain, EffectResource, Reach};
use effinterp_proto::{Bindings, ExecutionNodeRef};

/// One host path a plan effect reaches, as the bridge labeled it.
pub struct ReachedHostPath<'a> {
    pub resource: &'a EffectResource,
    /// The effect selects the path recursively: a subtree selection or an
    /// explicit recursive request.
    pub recursive: bool,
    /// The path of a typed block device, which carries no path labels.
    pub device: Option<&'a str>,
}

/// The bridge's per-effect host facts for shipped guard evaluation, read from
/// the observation the conversion binds. `effect` is a plan effect index.
pub trait GuardHostFacts {
    /// The engine's execution bindings the matcher evaluates effects under.
    fn matcher_bindings(&self) -> BTreeMap<ExecutionNodeRef, Bindings>;
    fn platform(&self) -> Platform;
    /// The engine's analysis of the literal text this write inserts into a
    /// user shell startup file. No text or unidentified content yields none.
    fn written_shell_plan(&self, effect: usize) -> Option<&effinterp_proto::Plan>;
    /// Whether the effect's condition can hold within the invocation: `No`
    /// only when it is proven impossible, `Unknown` when the condition is
    /// incomplete or too large to decide.
    fn condition_reach(&self, effect: usize) -> Reach;
    /// Whether the conditions of the plan causal nodes and edges at these
    /// positions (in `plan.causality.graph`) can all hold in one run: `No`
    /// only when they are proven mutually impossible.
    fn causal_route_reach(&self, nodes: &[usize], edges: &[usize]) -> Reach;
    /// The effect's target has an identified resource kind.
    fn target_identified(&self, effect: usize) -> bool;
    /// The model that planned the effect is trusted to be the program its
    /// call runs. The bridge records a refusal as a coverage gap on the call.
    fn model_identity_established(&self, effect: usize) -> bool;
    /// What the effect selects: its own selection, each member of a finite
    /// selection, and the paths a Git discard replaces or removes.
    fn selected_host_paths(&self, effect: usize) -> Vec<ReachedHostPath<'_>>;
    /// The effect selects its resource recursively: a subtree selection or an
    /// explicit recursive request.
    fn selects_recursively(&self, effect: usize) -> bool;
    /// Where a move's single certified transfer lands.
    fn move_destination(&self, effect: usize) -> Option<ReachedHostPath<'_>>;
    /// The spellings the observation gives a requested path: the path as
    /// requested, resolved, and its real path, sorted and deduplicated. Empty
    /// for a resource that names no observable path.
    fn observed_path_spellings(&self, resource: &effinterp_proto::ResourceExpr) -> Vec<String>;
    /// The root call's command text holds characters that make the operator's
    /// display of it differ from what runs (`EffectCall::hidden_characters`).
    fn command_has_hidden_characters(&self) -> bool;
    /// The observation establishes that the Git discard the effect requests
    /// has nothing to lose: no uncommitted change, untracked work or stash
    /// entry where it discards, and nothing else in the invocation that could
    /// put one there. False whenever that is not established.
    fn git_discard_loses_nothing(&self, effect: usize) -> bool;
    /// Observed bytes establish that an ordinary recursive grep matches no
    /// selected environment credential file. Unobserved bytes prove nothing.
    fn grep_matches_no_environment_file(&self, effect: usize) -> bool;
    /// The effect is a permission or ownership change that locks nobody out
    /// of what they own: a chmod whose mode leaves the owner's read and write
    /// on every entry it changes and the owner's search on every directory,
    /// or a chown to the observed invoking user. False for any other effect
    /// and whenever that is not established.
    fn permission_change_keeps_owner_access(&self, effect: usize) -> bool;
}

/// A coverage gap a shipped guard names for a call whose query was
/// indeterminate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShippedGuardGap {
    /// The id of the guard whose query was indeterminate.
    pub guard: &'static str,
    pub call: CallId,
    pub domain: Domain,
    pub code: &'static str,
}

/// The shipped guard matches of one conversion: the guards that matched, in
/// evaluation order, the gaps indeterminate guards named, and the guards
/// whose queries needed more matcher work than one evaluation allows.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ShippedGuardMatches {
    pub matched: Vec<&'static str>,
    /// The reason of a matched guard whose match calls for another text than
    /// its definition's, by guard id.
    pub reasons: BTreeMap<&'static str, String>,
    pub gaps: Vec<ShippedGuardGap>,
    /// Guards that matched nothing within the work they were allowed. Their
    /// silence is no evidence of absence, and it never stops another guard
    /// from matching.
    pub exceeded: Vec<&'static str>,
}

impl ShippedGuardMatches {
    /// Whether the shipped guard `id` matched.
    pub fn matched(&self, id: &str) -> bool {
        self.matched.contains(&id)
    }
}
