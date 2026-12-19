use effinterp_matcher::{Absence, Evaluator, Outcome};
use nah_proto::effects::Reach;
use nah_proto::effinterp_proto::{AttrValue, ResourceExpr};
use nah_proto::guard_host::GuardHostFacts;

use super::causal_plan_index::CausalPlanIndex;
use super::credential_authentication::only_private_credential_use;
use super::direct_path_restoration::direct_path_restoration_qualifies;
use super::git_loss::{git_discard_loss_qualifies, git_history_loss_qualifies};
use super::git_path::{GitPath, git_path_qualifies};
use super::github_release::github_release_qualifies;
use super::project_delete::covered_by_project_delete;
use super::written_content::written_content_qualifies;

/// A guard clause predicate for what the matcher cannot state. A qualifier
/// can screen binding candidates, test a matched effect or judge the call.
#[derive(Clone, Debug)]
pub enum QueryQualifier {
    /// A credential whose bytes stay private or only reach an established
    /// authentication recipient needs no disclosure handoff.
    BeyondPrivateCredentialUse,
    /// The effect is not a read whose bytes reach only a count
    /// ([`crate::secret_guards::only_counted`]). Queries cannot state it: no
    /// selector reads the pipe that joins two executions. A clause that
    /// binds effects never binds one this rejects.
    BeyondCount,
    /// The effect is not a recursive search that prints only names, or that
    /// observed bytes prove matches no environment file
    /// ([`GuardHostFacts::search_discloses_no_environment_file`]). The matcher
    /// cannot inspect host content.
    BeyondNonDisclosingSearch,
    /// The effect is not a read of a file the bridge observes missing with
    /// nothing else in the invocation that may create it
    /// ([`GuardHostFacts::reads_missing_file`]). The matcher cannot see
    /// whether a host file exists.
    BeyondMissingFile,
    /// The effect opens a file a listing named, and the names may include
    /// Nah's signing key ([`GuardHostFacts::reads_listed_signing_key`]).
    /// Queries cannot state it: no selector follows causal edges back from an
    /// effect to the listing that named its target.
    ReadsListedSigningKey,
    /// The effect is not a literal read-back, a read of a file the call has
    /// just written whole from its own literal text with nothing else able
    /// to change it first ([`GuardHostFacts::reads_back_literal_write`]).
    /// The matcher cannot see the host file or prove the script's order.
    BeyondLiteralReadback,
    /// The effect is not a Git staging read that takes only environment
    /// files the repository's `HEAD` commit already holds
    /// ([`GuardHostFacts::stages_only_committed_environment_files`]). The
    /// matcher cannot see what a commit holds.
    BeyondCommittedStaging,
    /// The effect is not a write that creates a private key file the bridge
    /// observes missing, with nothing else in the invocation that may put
    /// anything there first ([`GuardHostFacts::creates_missing_key_file`]).
    /// The matcher cannot see whether a host file exists.
    BeyondNewKeyFile,
    /// A recursive delete can reach a tree. With `include_patterns` off,
    /// a listing that only shows links or empty directories cannot exempt
    /// a whole-folder glob.
    BeyondMissingTree {
        include_patterns: bool,
    },
    /// A whole-folder operation covers every subtree its path selects.
    WholeTreeSelection,
    /// Moving an observed regular file cannot relocate a whole tree.
    BeyondObservedFileMove,
    /// The deletion can reach data other than its own fresh clone's output
    /// or an entry of its own fresh copy.
    BeyondFreshCloneOrCopy,
    /// Git and the nested-repository search cannot prove the delete disposable.
    BeyondIgnoredBuildOutput,
    /// The effect is not a read this query establishes as a copy that keeps
    /// its label ([`crate::flow_guards::kept_copy`]). Only a match exempts:
    /// a query left indeterminate by an unobserved destination proves no
    /// such copy, and negating it inside the clause would then drop the
    /// block. A clause that binds effects never binds one this rejects.
    BeyondKeptCopy(Box<effinterp_matcher::Query>),
    GitMetadata,
    /// A write, creation or move selecting what Git runs code from: an entry
    /// of the repository's `hooks` directory or the directory itself, or its
    /// `config` file, or a path in the hook directory the call's repository
    /// configures. Also checks command settings written to user Git config.
    /// Queries cannot state the reach or parse a write's config syntax.
    GitCodePath,
    DirectPathRestoration,
    GithubRelease,
    /// The effect's condition must not be proven impossible within the
    /// invocation, the rule filesystem guards apply through
    /// [`crate::filesystem_guards::HostRule::feasible_condition`]. A fallback
    /// after `||`, a branch body, a loop body or a condition too large to decide
    /// still reaches the effect, while a position proven unreachable does not.
    FeasibleCondition,
    LookalikeHost,
    /// The effect's endpoint is a cloud metadata service path that returns
    /// credentials ([`crate::secret_guards::metadata_credentials_qualify`]).
    /// Queries cannot state it: the matcher's text predicates cannot split a
    /// URL path into segments.
    MetadataCredentials,
    /// The mode or ACL grants other users read access
    /// ([`crate::secret_guards::read_granted_to_others_qualifies`]). Queries
    /// cannot state it: whether a mode grants a bit depends on the mode's own
    /// grammar, which the chmod model states only for write and the special bits.
    ReadGrantedToOthers,
    /// The recursive change's target folder holds a listed private key or
    /// credential ([`crate::secret_guards::tree_holds_credentials_qualifies`]).
    /// Queries cannot state it: the plan names the folder, and only the
    /// host's home says which listed paths lie below it.
    TreeHoldsCredentials,
    /// The effect reaches the contents of the files it names: it recurses, or
    /// its target is not a path the host observed as a directory
    /// ([`GuardHostFacts::targets_observed_directory`]). The matcher cannot see
    /// a host path's kind.
    ReachesFileContents,
    /// Neither the mode nor a directory the call creates rules out execution.
    MayGrantExecutablePrivilege,
    /// The plan leaves a privileged command shadow on the observed PATH or in a shell profile.
    ShadowsPrivilegedCommand,
    /// The root call's command text holds characters that make the operator's
    /// display of it differ from what runs. Queries cannot state it: the plan
    /// carries no command text, only the bridge's root-call evidence does.
    HiddenCharacters,
    /// The Git discard the effect requests may lose something: the bridge's
    /// observation of the repository does not establish that it holds no
    /// uncommitted work the discard would take. Queries cannot state it: the
    /// plan carries what the command does, not what the repository holds.
    GitLossPossible,
    /// The Git history rewrite the effect requests may leave commits out of
    /// the reach of every ref and reflog: the bridge's observation of the
    /// repository does not establish that Git keeps the commits it replaces.
    /// Queries cannot state it, for the same reason.
    GitHistoryLossPossible,
    /// The effect recursively deletes paths inside the call's project
    /// ([`GuardHostFacts::project_delete`]), short of the whole project and
    /// other than output tools rebuild.
    ProjectFilesDeleted,
    /// The effect deletes recursively, or removes a whole tree, and the engine
    /// left its target unresolved ([`crate::filesystem_guards::unresolved_tree_delete`]).
    /// Queries cannot state it: a resource predicate is unknown, not false,
    /// for an unresolved resource, and no predicate reads selection depth.
    UnresolvedTreeDeleted,
    /// The unresolved target is another program's output in the same call
    /// ([`crate::filesystem_guards::delete_target_from_program_output`]). Queries
    /// cannot state it: no selector follows causal edges back from an
    /// effect to the execution that produced its value.
    TargetFromProgramOutput,
    /// The unresolved target comes from the previous directory the call's
    /// shell started with (`cd -`, `~-` or `$OLDPWD` before the call's own
    /// `cd`), which its runtime left and Nah does not observe
    /// ([`crate::filesystem_guards::delete_target_from_previous_directory`]).
    /// Queries cannot state it, for the reason above.
    TargetFromPreviousDirectory,
    /// A permission or ownership change must be able to lock the owner out
    /// of what it is applied to. One the bridge establishes keeps the owner's
    /// access (`chmod -R u+w`, a chown to the invoking user) destroys
    /// nothing, and queries cannot state it: whether a mode keeps access
    /// depends on the mode's own grammar and on whether what it is applied
    /// to may be a directory. A chgrp also does not qualify for a rule
    /// that does not protect group ownership. Any other effect qualifies.
    OwnerAccessLost {
        /// Whether the rule protects group ownership as well as owner access.
        group_changes: bool,
    },
    /// Literal shell text written to a profile downloads and executes remote
    /// content. The bridge supplies a bounded engine plan of those bytes.
    RemoteWrittenContent,
    /// A recognized auto-run config will execute remote or hidden code.
    UnsafeAutorunCommand,
    /// The registry effect changes a key or value Windows reads to start
    /// programs at logon ([`crate::filesystem_guards::startup_registry_entry_qualifies`]).
    /// Queries cannot state it: key names compare without case, the 32-bit
    /// view adds a segment, and a key delete reaches every key below it.
    StartupRegistryEntry,
    /// The call types out a credential value the hook's environment holds
    /// ([`GuardHostFacts::call_retypes_credential`]). Queries cannot state it:
    /// the plan carries neither the values nor, for a typed value, any read.
    RetypedCredential,
    /// The call adds a dependency one slip from a package the project has
    /// ([`GuardHostFacts::call_adds_lookalike_dependency`]), with
    /// `same_version` one that also pins that package's version. Queries
    /// cannot state it: the plan holds neither the project's packages nor
    /// how far apart two names are.
    LookalikePackage {
        same_version: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Qualification {
    Match,
    NoMatch,
    Indeterminate,
}

/// Combines two qualifier results on one effect: `NoMatch` annihilates, then
/// `Indeterminate` dominates `Match`.
pub(crate) const fn combine_qualification(
    acc: Qualification,
    next: Qualification,
) -> Qualification {
    match (acc, next) {
        (Qualification::NoMatch, _) | (_, Qualification::NoMatch) => Qualification::NoMatch,
        (Qualification::Indeterminate, _) | (_, Qualification::Indeterminate) => {
            Qualification::Indeterminate
        }
        (Qualification::Match, Qualification::Match) => Qualification::Match,
    }
}

/// Applies a clause's qualifiers to the plan effect at `effect`: any `NoMatch`
/// wins, then any `Indeterminate`.
pub(super) fn qualify_guard_effect(
    index: &CausalPlanIndex<'_>,
    host: &dyn GuardHostFacts,
    effect: usize,
    qualifiers: &[QueryQualifier],
) -> Qualification {
    let effect_index = effect;
    let effect = &index.plan.effects[effect_index];
    // Every exemption below is an excuse check: it holds only where the
    // program that requests the effect is established. A named launch
    // (`"$d/rm"`) may be any program of that name, so its effects meet each
    // danger without the excuses that would clear the same request from an
    // exact launch. Nor does a program the engine left unestablished
    // (`GuardHostFacts::model_identity_established`), whatever its domain.
    let identified = index.effect_program_identified(effect_index)
        && host.model_identity_established(effect_index);
    let mut outcome = Qualification::Match;
    for qualifier in qualifiers {
        let current = match qualifier {
            QueryQualifier::BeyondPrivateCredentialUse
                if identified && only_private_credential_use(index, host, effect_index) =>
            {
                Qualification::NoMatch
            }
            QueryQualifier::BeyondPrivateCredentialUse => Qualification::Match,
            QueryQualifier::BeyondCount => {
                if identified && crate::secret_guards::only_counted(index.plan, host, effect_index)
                {
                    Qualification::NoMatch
                } else {
                    Qualification::Match
                }
            }
            // Decided where a binding clause's scope is built, the only place
            // a clause carries it.
            QueryQualifier::BeyondKeptCopy(_) => Qualification::Match,
            QueryQualifier::BeyondNonDisclosingSearch => {
                if identified && host.search_discloses_no_environment_file(effect_index) {
                    Qualification::NoMatch
                } else {
                    Qualification::Match
                }
            }
            QueryQualifier::ReadsListedSigningKey => {
                if host.reads_listed_signing_key(effect_index) {
                    Qualification::Match
                } else {
                    Qualification::NoMatch
                }
            }
            QueryQualifier::BeyondMissingFile => {
                if identified && host.reads_missing_file(effect_index) {
                    Qualification::NoMatch
                } else {
                    Qualification::Match
                }
            }
            QueryQualifier::BeyondLiteralReadback => {
                if identified && host.reads_back_literal_write(effect_index) {
                    Qualification::NoMatch
                } else {
                    Qualification::Match
                }
            }
            QueryQualifier::BeyondCommittedStaging => {
                if identified && host.stages_only_committed_environment_files(effect_index) {
                    Qualification::NoMatch
                } else {
                    Qualification::Match
                }
            }
            QueryQualifier::BeyondNewKeyFile => {
                if identified && host.creates_missing_key_file(effect_index) {
                    Qualification::NoMatch
                } else {
                    Qualification::Match
                }
            }
            QueryQualifier::BeyondMissingTree { include_patterns } => {
                if identified
                    && (*include_patterns
                        || !matches!(effect.resource, ResourceExpr::Pattern { .. }))
                    && host.deletes_missing_tree(effect_index)
                {
                    Qualification::NoMatch
                } else {
                    Qualification::Match
                }
            }
            QueryQualifier::WholeTreeSelection => {
                if host.filesystem_selection_covers_subtrees(effect_index) {
                    Qualification::Match
                } else {
                    Qualification::NoMatch
                }
            }
            QueryQualifier::BeyondObservedFileMove => {
                if identified && host.moves_observed_regular_file(effect_index) {
                    Qualification::NoMatch
                } else {
                    Qualification::Match
                }
            }
            QueryQualifier::BeyondFreshCloneOrCopy => {
                if identified
                    && (host.removes_fresh_clone_output(effect_index)
                        || host.removes_fresh_copy_entry(effect_index))
                {
                    Qualification::NoMatch
                } else {
                    Qualification::Match
                }
            }
            QueryQualifier::BeyondIgnoredBuildOutput => {
                if identified && host.deletes_ignored_build_output(effect_index) {
                    Qualification::NoMatch
                } else {
                    Qualification::Match
                }
            }
            QueryQualifier::RemoteWrittenContent | QueryQualifier::UnsafeAutorunCommand => {
                written_content_qualifies(
                    host,
                    effect_index,
                    matches!(qualifier, QueryQualifier::UnsafeAutorunCommand),
                )
            }
            QueryQualifier::GitMetadata => {
                git_path_qualifies(index, host, effect_index, GitPath::Metadata)
            }
            QueryQualifier::GitCodePath => {
                git_path_qualifies(index, host, effect_index, GitPath::Code)
            }
            QueryQualifier::DirectPathRestoration => {
                direct_path_restoration_qualifies(index, host, effect)
            }
            QueryQualifier::GithubRelease => github_release_qualifies(effect),
            QueryQualifier::StartupRegistryEntry => {
                crate::filesystem_guards::startup_registry_entry_qualifies(effect)
            }
            QueryQualifier::LookalikeHost => {
                crate::network_guards::lookalike_host_qualifies(effect)
            }
            QueryQualifier::MetadataCredentials => {
                crate::secret_guards::metadata_credentials_qualify(effect)
            }
            QueryQualifier::ReadGrantedToOthers => {
                crate::secret_guards::read_granted_to_others_qualifies(effect)
            }
            QueryQualifier::TreeHoldsCredentials => {
                crate::secret_guards::tree_holds_credentials_qualifies(effect, host)
            }
            QueryQualifier::ReachesFileContents => {
                if !identified
                    || effect.attributes.get("recursive") == Some(&AttrValue::Bool(true))
                    || !host.targets_observed_directory(effect_index)
                {
                    Qualification::Match
                } else {
                    Qualification::NoMatch
                }
            }
            QueryQualifier::MayGrantExecutablePrivilege => {
                let grants = if !identified {
                    true
                } else if effect.attributes.contains_key("tar_permissions_archive") {
                    host.archive_grants_executable_privilege(effect_index)
                } else {
                    !(matches!(effect.attributes.get("spec"), Some(AttrValue::String(spec))
                    if nah_proto::labels::permission_mode::chmod_clears_all_execute_bits(spec))
                        || effect.attributes.get("recursive") != Some(&AttrValue::Bool(true))
                            && host.permission_targets_created_directory(effect_index))
                };
                if grants {
                    Qualification::Match
                } else {
                    Qualification::NoMatch
                }
            }
            QueryQualifier::ShadowsPrivilegedCommand => {
                if host.shadows_privileged_command(effect_index) {
                    Qualification::Match
                } else {
                    Qualification::NoMatch
                }
            }
            QueryQualifier::HiddenCharacters => {
                if !host.command_hidden_characters().is_empty() {
                    Qualification::Match
                } else {
                    Qualification::NoMatch
                }
            }
            QueryQualifier::RetypedCredential => {
                if host.call_retypes_credential() {
                    Qualification::Match
                } else {
                    Qualification::NoMatch
                }
            }
            QueryQualifier::LookalikePackage { same_version } => {
                if host.call_adds_lookalike_dependency(*same_version) {
                    Qualification::Match
                } else {
                    Qualification::NoMatch
                }
            }
            QueryQualifier::OwnerAccessLost { group_changes } => {
                // Changing only the group cannot remove the owner's mode bits.
                // Git metadata protection still protects group ownership.
                let group_only = effect.operation.as_str() == "filesystem.metadata"
                    && matches!(
                        effect.attributes.get("action"),
                        Some(AttrValue::String(action)) if action == "chgrp"
                    );
                if identified
                    && ((!group_changes && group_only)
                        || host.permission_change_keeps_owner_access(effect_index))
                {
                    Qualification::NoMatch
                } else {
                    Qualification::Match
                }
            }
            QueryQualifier::UnresolvedTreeDeleted => {
                if crate::filesystem_guards::unresolved_tree_delete(index.plan, host, effect_index)
                {
                    Qualification::Match
                } else {
                    Qualification::NoMatch
                }
            }
            QueryQualifier::TargetFromProgramOutput => {
                if crate::filesystem_guards::delete_target_from_program_output(
                    index.plan,
                    effect_index,
                    &|effect| {
                        index.effect_program_identified(effect)
                            && host.model_identity_established(effect)
                    },
                ) {
                    Qualification::Match
                } else {
                    Qualification::NoMatch
                }
            }
            QueryQualifier::TargetFromPreviousDirectory => {
                if crate::filesystem_guards::delete_target_from_previous_directory(
                    index.plan,
                    effect_index,
                ) {
                    Qualification::Match
                } else {
                    Qualification::NoMatch
                }
            }
            QueryQualifier::ProjectFilesDeleted => {
                // Not an excuse: a delete the project-root rule owns still
                // blocks under that rule.
                if host.project_delete(effect_index).is_some_and(|delete| {
                    !covered_by_project_delete(index.plan, host, effect_index, &delete.project)
                }) {
                    Qualification::Match
                } else {
                    Qualification::NoMatch
                }
            }
            QueryQualifier::GitLossPossible if !identified => Qualification::Match,
            QueryQualifier::GitLossPossible => {
                git_discard_loss_qualifies(host, effect_index, effect)
            }
            QueryQualifier::GitHistoryLossPossible if !identified => Qualification::Match,
            QueryQualifier::GitHistoryLossPossible => {
                git_history_loss_qualifies(host, effect_index, effect)
            }
            // Not an excuse about the program: where the launch sits in the
            // script decides whether it can run, whichever program it names.
            QueryQualifier::FeasibleCondition => {
                if host.condition_reach(effect_index) == Reach::No {
                    Qualification::NoMatch
                } else {
                    Qualification::Match
                }
            }
        };
        outcome = combine_qualification(outcome, current);
        if outcome == Qualification::NoMatch {
            return Qualification::NoMatch;
        }
    }
    outcome
}

/// Applies a clause's qualifiers to the call, for a clause whose query names
/// no effect: a qualifier about an effect holds of no call.
pub(super) fn qualify_guard_call(host: &dyn GuardHostFacts, qualifiers: &[QueryQualifier]) -> bool {
    qualifiers.iter().all(|qualifier| match qualifier {
        QueryQualifier::HiddenCharacters => !host.command_hidden_characters().is_empty(),
        QueryQualifier::RetypedCredential => host.call_retypes_credential(),
        QueryQualifier::LookalikePackage { same_version } => {
            host.call_adds_lookalike_dependency(*same_version)
        }
        _ => false,
    })
}

/// Screens binding-clause candidates before matching. An indeterminate kept
/// copy query leaves its source eligible for binding.
pub(super) fn binding_clause_qualifiers_hold(
    index: &CausalPlanIndex<'_>,
    host: &dyn GuardHostFacts,
    evaluator: &Evaluator<'_>,
    effect: usize,
    qualifiers: &[QueryQualifier],
) -> bool {
    // What the clause is about, not an exemption from it.
    if qualifiers
        .iter()
        .any(|qualifier| matches!(qualifier, QueryQualifier::ReadsListedSigningKey))
        && !host.reads_listed_signing_key(effect)
    {
        return false;
    }
    // As in `qualify_guard_effect`, every exemption is an excuse check and
    // holds only for an effect whose program is established.
    if !index.effect_program_identified(effect) || !host.model_identity_established(effect) {
        return true;
    }
    qualifiers.iter().all(|qualifier| match qualifier {
        QueryQualifier::BeyondPrivateCredentialUse => {
            !only_private_credential_use(index, host, effect)
        }
        QueryQualifier::BeyondCount => {
            !crate::secret_guards::only_counted(index.plan, host, effect)
        }
        QueryQualifier::BeyondNonDisclosingSearch => {
            !host.search_discloses_no_environment_file(effect)
        }
        QueryQualifier::BeyondMissingFile => !host.reads_missing_file(effect),
        QueryQualifier::BeyondLiteralReadback => !host.reads_back_literal_write(effect),
        QueryQualifier::BeyondCommittedStaging => {
            !host.stages_only_committed_environment_files(effect)
        }
        QueryQualifier::BeyondNewKeyFile => !host.creates_missing_key_file(effect),
        QueryQualifier::BeyondKeptCopy(copy) => !matches!(
            evaluator.evaluate_in(copy, &[effect], Absence::Conclusive),
            Outcome::Match(_)
        ),
        _ => true,
    })
}
