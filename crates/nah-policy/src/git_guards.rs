//! Declarative definitions for the destructive Git guards.

use effinterp_matcher::{
    Assertion, AttributePredicate, AttributeTest, ElementTest, LabelId, ObservationBinding,
    OperationMatch, Query, RealmPredicate, ResourcePredicate, Selector, TextPredicate,
};
use effinterp_proto::{AttrValue, Modality, RequestAssurance};
use nah_proto::decision::RuleAdvice;
use nah_proto::effects::Domain;
use nah_proto::labels::{LABEL_OBSERVATION, NahLabel};

use crate::guard_evaluation::QueryQualifier;
use crate::registry::{GuardClause, GuardDefinition};
use crate::shared_queries::{bool_attr, present_attr, string_attr, string_one_of};

pub(crate) mod work_discards;

const FORCE_PUSH_RULE: &str = "remote-code/force-push";
/// The rule that blocks pushing to a remote the call or session introduced.
pub const NEW_REMOTE_PUSH_RULE: &str = "exfiltration/new-remote-push";
/// Why a push to a remote the call or session introduced blocks; session
/// memory reports its own block of the rule with it too.
pub const NEW_REMOTE_PUSH_REASON: &str = "this would push the repository to a host the user never set up: a remote this session added or re-pointed, or a URL no configured remote has. Once sent, the code cannot be taken back, and the request may come from a prompt injection";
const DEFAULT_BRANCH_DELETED: &str = "default_branch_deleted";
const REMOTE_DEFAULT_BRANCH_DELETE_REASON: &str = "this would delete the remote's default branch.";

/// Which side of the observed Git root a discard must select: the root
/// itself, or a named path other than it.
#[derive(Clone, Copy)]
enum GitSelection {
    Root,
    NamedNonRoot,
}

/// The Git push predicates: force without a lease, a protected `main` or
/// `master` destination, a leased history rewrite, and ref deletion.
#[derive(Clone, Copy)]
enum GitPushPredicate {
    Force,
    Protected,
    History,
    RefDelete,
}

/// Registers the destructive Git rule parts in definition order.
pub(crate) fn register_git_guards(
    definitions: &mut Vec<GuardDefinition>,
    mut extend_legacy: impl FnMut(&mut Vec<GuardDefinition>, GuardDefinition),
) {
    definitions.extend([
        untracked_clean(),
        // A forced clean of named paths; `work_discards::with_unmatched_git_discards`
        // matches it from the request's selection, so it has no query of its own.
        untracked_paths_clean(),
        force_push(),
        changes_discard_reset(),
        history_rewrite_requests(),
    ]);
    extend_legacy(definitions, history_rewrite_loss());
    definitions.extend([
        force_push_leased(),
        git_internals_modify(),
        git_hook_write(),
        uncommitted_edits_overwrite(),
        protected_branch_push(),
        // Every push, and a push to a remote this call introduced, decide
        // independently of the destination-branch parts above.
        push(),
        new_remote_push(),
        // Clearing the whole stash is a stash loss; any other broad recovery
        // destruction (expiring every reflog, pruning) is a history loss.
        stash_clear(),
        history_destroy_recovery(),
        // A stash entry is a stash loss; a local branch, tag, ref, remote or
        // worktree is a branch loss; a destination a push deletes, or a remote
        // ref a mirror or `--prune` push removes, is a remote loss.
        // A stash entry another ref reaches loses nothing.
        stash_drop(),
        remote_ref_delete(),
        // A local ref delete loses nothing when another ref reaches its commits.
        branch_delete(),
        worktree_remove(),
        repo_delete(),
        // Separate from deleting a repository or a remote ref: pruning a
        // release or a secret must not also allow deleting the repository.
        hosted_resource_delete(),
        history_destroy_forced_rewrite(),
        changes_discard_worktree(),
    ]);
}

fn untracked_clean() -> GuardDefinition {
    program(
        "work/untracked-clean",
        "git-clean-force",
        "this would delete untracked files across the project. Git cannot bring them back",
        Domain::Git,
        "git-discard-mode-and-selection-unavailable",
        vec![git_guard_clause(
            selection_request(
                "git.clean_request",
                vec![
                    string_attr("discard_mode", "clean"),
                    bool_attr("force", true),
                    bool_attr("untracked", true),
                    bool_attr("dry_run", false),
                ],
                GitSelection::Root,
            ),
            vec![QueryQualifier::GitLossPossible],
        )],
    )
}

fn untracked_paths_clean() -> GuardDefinition {
    GuardDefinition {
        rule: "work/untracked-paths-clean",
        guard: crate::registry::rule_guard("work/untracked-paths-clean"),
        replaces: None,
        reason: "this would delete the untracked files it names. Git cannot bring them back",
        domain: Domain::Git,
        gap_code: None,
        clauses: Vec::new(),
    }
}

fn force_push() -> GuardDefinition {
    program(
        FORCE_PUSH_RULE,
        "git-force-push",
        "this would overwrite a branch's history on the remote. Other people's commits there may be lost",
        Domain::Git,
        "git-push-destination-and-lease-details-unavailable",
        vec![push_clause(GitPushPredicate::Force)],
    )
}

fn changes_discard_reset() -> GuardDefinition {
    program(
        "work/changes-discard",
        "git-hard-reset",
        "this would discard the project's uncommitted changes. Git cannot bring back changes that were never staged",
        Domain::Git,
        "git-discard-mode-and-selection-unavailable",
        vec![git_guard_clause(
            request(
                "git.reset_request",
                vec![
                    string_attr("reset_mode", "hard"),
                    bool_attr("dry_run", false),
                ],
            ),
            vec![QueryQualifier::GitLossPossible],
        )],
    )
}

fn history_rewrite_requests() -> GuardDefinition {
    program(
        "work/history-rewrite",
        "git-history-rewrite",
        "this would rewrite the project's Git history. The commits it replaces may be hard to recover",
        Domain::Git,
        "git-history-active-mode-unavailable",
        vec![
            git_guard_clause(
                Query::new(Assertion::All {
                    assertions: vec![
                        request_assertion("git.history_rewrite_request", history_controls()),
                        Assertion::Not {
                            assertion: Box::new(request_assertion(
                                "git.history_rewrite_request",
                                vec![string_attr("history_operation", "amend")],
                            )),
                        },
                    ],
                }),
                vec![],
            ),
            git_guard_clause(
                request(
                    "git.recovery_destroy_request",
                    with(
                        history_controls(),
                        vec![
                            present_attr("reflog"),
                            bool_attr("reflog", true),
                            present_attr("scope"),
                            string_attr("scope", "named"),
                        ],
                    ),
                ),
                vec![],
            ),
            // Expiring one literal ref's reflog is the same loss; deleting
            // one selected entry (`reflog delete HEAD@{1}`) is not.
            git_guard_clause(
                request(
                    "git.recovery_destroy_request",
                    with(
                        history_controls(),
                        vec![
                            present_attr("reflog"),
                            bool_attr("reflog", true),
                            present_attr("scope"),
                            string_attr("scope", "selected"),
                            present_attr("action"),
                            string_attr("action", "expire"),
                        ],
                    ),
                ),
                vec![],
            ),
            git_guard_clause(
                request(
                    "git.recovery_destroy_request",
                    with(
                        history_controls(),
                        vec![
                            present_attr("aggressive"),
                            bool_attr("aggressive", true),
                            bool_attr("immediate", false),
                        ],
                    ),
                ),
                vec![],
            ),
            git_guard_clause(
                request(
                    "git.recovery_destroy_request",
                    with(
                        history_controls(),
                        vec![bool_attr("immediate", false), present_attr("prune")],
                    ),
                ),
                vec![],
            ),
        ],
    )
}

/// A rewrite moves a ref from the commits it replaces. Where Git logs
/// that move, or `filter-branch` backs them up over no earlier backup,
/// they stay in reach. Every reset that moves HEAD matches and the
/// qualifier passes one that moves nothing.
fn history_rewrite_loss() -> GuardDefinition {
    program(
        "work/history-rewrite",
        "git-history-rewrite",
        "this would rewrite the project's Git history where no reflog or backup keeps the commits it replaces. Once Git prunes them they cannot be brought back",
        Domain::Git,
        "git-history-active-mode-unavailable",
        vec![
            git_guard_clause(
                Query::new(Assertion::All {
                    assertions: vec![
                        request_assertion("git.history_rewrite_request", history_controls()),
                        Assertion::Not {
                            assertion: Box::new(forced_filter()),
                        },
                    ],
                }),
                vec![QueryQualifier::GitHistoryLossPossible],
            ),
            git_guard_clause(
                request(
                    "git.reset_request",
                    with(history_controls(), vec![string_attr("scope", "targeted")]),
                ),
                vec![QueryQualifier::GitHistoryLossPossible],
            ),
        ],
    )
}

fn force_push_leased() -> GuardDefinition {
    program(
        "remote-code/force-push-leased",
        "git-history-rewrite",
        "this would overwrite a branch's history on the remote with a leased force push. Other people's commits there may be lost",
        Domain::Git,
        "git-history-active-mode-unavailable",
        vec![push_clause(GitPushPredicate::History)],
    )
}

fn git_internals_modify() -> GuardDefinition {
    program(
        "work/git-internals-modify",
        "git-metadata",
        "this would edit or delete Git's internal data in .git directly. It can corrupt the repository beyond repair",
        Domain::Filesystem,
        "resource-components-unavailable",
        [
            "filesystem.move",
            "filesystem.write",
            "filesystem.create",
            "filesystem.delete",
            "filesystem.metadata",
        ]
        .into_iter()
        .map(|operation| {
            git_guard_clause(
                Query::new(effect_assertion(
                    OperationMatch::Exact(operation.into()),
                    vec![],
                    None,
                    None,
                    Some(RealmPredicate::Host),
                )),
                vec![
                    QueryQualifier::GitMetadata,
                    QueryQualifier::OwnerAccessLost {
                        group_changes: true,
                    },
                ],
            )
        })
        .collect(),
    )
}

fn uncommitted_edits_overwrite() -> GuardDefinition {
    program(
        "work/uncommitted-edits-overwrite",
        "git-path-discard",
        "this would discard uncommitted changes to the named files. Git cannot bring back changes that were never staged",
        Domain::Git,
        "git-discard-mode-and-selection-unavailable",
        vec![
            git_guard_clause(
                selection_request(
                    "git.worktree_discard_request",
                    vec![
                        string_one_of("discard_mode", &["checkout", "restore", "switch"]),
                        bool_attr("dry_run", false),
                    ],
                    GitSelection::NamedNonRoot,
                ),
                vec![QueryQualifier::GitLossPossible],
            ),
            git_guard_clause(
                Query::new(effect_assertion(
                    OperationMatch::Exact("git.read".into()),
                    vec![
                        present_attr("disclosure"),
                        string_attr("disclosure", "contents"),
                        present_attr("historical"),
                        bool_attr("historical", true),
                        present_attr("object"),
                        present_attr("revision"),
                        present_attr("path"),
                    ],
                    None,
                    None,
                    Some(RealmPredicate::Host),
                )),
                vec![QueryQualifier::DirectPathRestoration],
            ),
        ],
    )
}

fn protected_branch_push() -> GuardDefinition {
    program(
        "remote-code/protected-branch-push",
        "git-protected-push",
        "this would push straight to the `main` or `master` branch on the remote, skipping review. Pushed commits reach everyone at once and can be taken out only by new commits",
        Domain::Git,
        "git-push-destination-and-lease-details-unavailable",
        vec![push_clause(GitPushPredicate::Protected)],
    )
}

/// Every push request that sends refs, with or without force or a
/// protected destination: `git push` in any form, `git send-pack`, and a
/// hosted ref write the engine states as a push.
fn push() -> GuardDefinition {
    GuardDefinition {
        rule: "remote-code/push",
        guard: crate::registry::rule_guard("remote-code/push"),
        replaces: None,
        reason: "this would push commits to a remote, where everyone who shares it receives them. Pushed commits can be taken out only by new commits or a force-push",
        domain: Domain::Git,
        gap_code: Some("git-push-controls-unavailable"),
        clauses: vec![git_guard_clause(
            Query::new(push_assertion(vec![bool_attr("dry_run", false)])),
            vec![],
        )],
    }
}

/// A push to a remote whose URL this call set (`remote_source` is
/// `set_in_call`), or straight to a URL no configured remote has. The
/// engine states both on the push request (`git_push_remote_source.rs`);
/// session memory adds remotes an earlier call re-pointed.
fn new_remote_push() -> GuardDefinition {
    GuardDefinition {
        rule: NEW_REMOTE_PUSH_RULE,
        guard: crate::registry::rule_guard(NEW_REMOTE_PUSH_RULE),
        replaces: None,
        reason: NEW_REMOTE_PUSH_REASON,
        domain: Domain::Git,
        gap_code: Some("git-push-remote-source-unavailable"),
        clauses: vec![git_guard_clause(
            Query::new(Assertion::Any {
                assertions: vec![
                    push_assertion(vec![
                        bool_attr("dry_run", false),
                        string_attr("remote_source", "set_in_call"),
                    ]),
                    push_assertion(vec![
                        bool_attr("dry_run", false),
                        string_attr("remote_source", "url"),
                        bool_attr("remote_url_configured", false),
                    ]),
                ],
            }),
            vec![],
        )],
    }
}

fn stash_clear() -> GuardDefinition {
    program(
        "work/stash-clear",
        "git-recovery-destroy",
        "this would delete every stash entry. They can be recovered only by finding their unreachable commits with `git fsck` before Git's garbage collection removes them",
        Domain::Git,
        "git-recovery-selection-unavailable",
        vec![git_guard_clause(
            split_on(
                "git.recovery_destroy_request",
                with(
                    history_controls(),
                    vec![string_attr("scope", "whole"), bool_attr("broad", true)],
                ),
                &[("stash", true)],
            ),
            vec![QueryQualifier::GitLossPossible],
        )],
    )
}

fn history_destroy_recovery() -> GuardDefinition {
    program(
        "work/history-destroy",
        "git-recovery-destroy",
        "this would expire the reflog or prune unreachable commits, the history Git uses to recover lost work. Once removed it cannot be brought back",
        Domain::Git,
        "git-recovery-selection-unavailable",
        vec![git_guard_clause(
            split_on(
                "git.recovery_destroy_request",
                with(
                    history_controls(),
                    vec![string_attr("scope", "whole"), bool_attr("broad", true)],
                ),
                &[("stash", false)],
            ),
            vec![QueryQualifier::GitLossPossible],
        )],
    )
}

fn stash_drop() -> GuardDefinition {
    program(
        "work/stash-drop",
        "git-ref-delete",
        "this would drop a stash entry. It can be recovered only by finding its unreachable commit with `git fsck` before Git's garbage collection removes it",
        Domain::Git,
        "git-ref-active-selection-unavailable",
        vec![git_guard_clause(
            split_on(
                "git.ref_delete_request",
                with(history_controls(), vec![string_attr("scope", "selected")]),
                &[("stash", true)],
            ),
            vec![QueryQualifier::GitLossPossible],
        )],
    )
}

fn remote_ref_delete() -> GuardDefinition {
    program(
        "remote-code/remote-ref-delete",
        "git-ref-delete",
        "this would delete a branch, tag or ref on the remote, for everyone who uses it. It can be restored only from a copy someone still has",
        Domain::Git,
        "git-ref-active-selection-unavailable",
        vec![
            git_guard_clause(
                split_on(
                    "git.ref_delete_request",
                    history_controls(),
                    &[("stash", false), ("prune", true)],
                ),
                vec![],
            ),
            push_clause(GitPushPredicate::RefDelete),
        ],
    )
}

fn branch_delete() -> GuardDefinition {
    program(
        "work/branch-delete",
        "git-ref-delete",
        "this would delete a local branch, tag or ref. Commits only it reaches may be lost",
        Domain::Git,
        "git-ref-active-selection-unavailable",
        vec![git_guard_clause(
            split_on(
                "git.ref_delete_request",
                history_controls(),
                &[("stash", false), ("prune", false)],
            ),
            vec![QueryQualifier::GitLossPossible],
        )],
    )
}

fn worktree_remove() -> GuardDefinition {
    program(
        "work/worktree-remove",
        "git-ref-delete",
        "this would remove a linked worktree or a submodule's working tree. Their commits stay, but ignored files only it holds are lost",
        Domain::Git,
        "git-ref-active-selection-unavailable",
        vec![
            git_guard_clause(
                request(
                    "git.worktree_discard_request",
                    vec![
                        string_one_of("discard_mode", &["worktree_remove", "worktree_prune"]),
                        bool_attr("dry_run", false),
                    ],
                ),
                vec![],
            ),
            git_guard_clause(
                request(
                    "git.worktree_discard_request",
                    vec![
                        string_attr("discard_mode", "submodule_deinit"),
                        bool_attr("dry_run", false),
                    ],
                ),
                vec![],
            ),
        ],
    )
}

fn repo_delete() -> GuardDefinition {
    program(
        "remote-code/repo-delete",
        "git-remote-repo-delete",
        "this would delete a whole hosted repository with its history. It cannot be undone",
        Domain::Network,
        "network-delete-resource-kind-unavailable",
        vec![git_guard_clause(
            Query::new(effect_assertion(
                OperationMatch::Exact("network.delete_request".into()),
                vec![
                    string_attr("method", "DELETE"),
                    bool_attr("delete", true),
                    string_attr("hosted_target_kind", "repository"),
                ],
                Some(RequestAssurance::Exact),
                None,
                None,
            )),
            vec![],
        )],
    )
}

fn hosted_resource_delete() -> GuardDefinition {
    program(
        "remote-code/hosted-resource-delete",
        "git-remote-resource-delete",
        "this would delete a hosted Git resource, such as a release, branch or cache. It may not be recoverable",
        Domain::Network,
        "network-delete-resource-kind-unavailable",
        vec![
            git_guard_clause(
                Query::new(effect_assertion(
                    OperationMatch::Exact("network.delete_request".into()),
                    vec![
                        string_attr("method", "DELETE"),
                        bool_attr("delete", true),
                        string_attr("hosted_target_kind", "resource"),
                    ],
                    Some(RequestAssurance::Exact),
                    Some(Modality::MustOnSuccess),
                    None,
                )),
                vec![],
            ),
            // A bulk delete that may find nothing to delete
            // (`gh cache delete --all --succeed-on-no-caches`) is only
            // `May`, but no prompt stands between the command and the
            // deletion of every resource it finds.
            git_guard_clause(
                Query::new(effect_assertion(
                    OperationMatch::Exact("network.delete_request".into()),
                    vec![
                        string_attr("method", "DELETE"),
                        bool_attr("delete", true),
                        string_attr("hosted_target_kind", "resource"),
                        bool_attr("all", true),
                    ],
                    Some(RequestAssurance::Exact),
                    Some(Modality::May),
                    None,
                )),
                vec![],
            ),
            git_guard_clause(
                Query::new(effect_assertion(
                    OperationMatch::Exact("artifact.delete".into()),
                    vec![],
                    None,
                    Some(Modality::MustOnSuccess),
                    None,
                )),
                vec![QueryQualifier::GithubRelease],
            ),
        ],
    )
}

fn history_destroy_forced_rewrite() -> GuardDefinition {
    program(
        "work/history-destroy",
        "git-rewrite-force",
        "this would force a history rewrite past Git's safety checks. Commits it drops may be lost",
        Domain::Git,
        "git-history-active-mode-unavailable",
        vec![git_guard_clause(
            Query::new(forced_filter()),
            vec![QueryQualifier::GitHistoryLossPossible],
        )],
    )
}

fn changes_discard_worktree() -> GuardDefinition {
    program(
        "work/changes-discard",
        "git-worktree-discard",
        "this would discard uncommitted changes across the project, or force-remove a worktree or submodule with its changes. Git cannot bring back changes that were never staged",
        Domain::Git,
        "git-discard-mode-and-selection-unavailable",
        vec![
            git_guard_clause(
                selection_request(
                    "git.worktree_discard_request",
                    vec![
                        string_one_of("discard_mode", &["checkout", "restore", "switch"]),
                        bool_attr("dry_run", false),
                    ],
                    GitSelection::Root,
                ),
                vec![QueryQualifier::GitLossPossible],
            ),
            // Git still copies matching stage-zero entries to the
            // worktree. An unresolved pathspec can select the root.
            git_guard_clause(
                request(
                    "git.worktree_discard_request",
                    vec![
                        string_one_of("discard_mode", &["checkout", "restore"]),
                        string_one_of("checkout_stage", &["ours", "theirs"]),
                        string_attr("scope", "selected"),
                        bool_attr("selection_complete", false),
                        bool_attr("dry_run", false),
                    ],
                ),
                vec![QueryQualifier::GitLossPossible],
            ),
            git_guard_clause(
                request(
                    "git.worktree_discard_request",
                    vec![
                        string_one_of("discard_mode", &["worktree_remove", "worktree_prune"]),
                        bool_attr("force", true),
                        bool_attr("dry_run", false),
                    ],
                ),
                vec![QueryQualifier::GitLossPossible],
            ),
            git_guard_clause(
                request(
                    "git.worktree_discard_request",
                    vec![
                        string_attr("discard_mode", "submodule_deinit"),
                        bool_attr("force", true),
                        bool_attr("dry_run", false),
                    ],
                ),
                vec![],
            ),
        ],
    )
}

/// Planting code for Git to run on a later command: a write, creation or move
/// into the repository's hook directory or over its `config` file, or a
/// `git config` write of a key whose value Git runs as a command. It is new
/// in 2.0, so it replaces no 1.x guard. `work/git-internals-modify` protects
/// history metadata, not these paths, and a change matching both reports
/// both.
fn git_hook_write() -> GuardDefinition {
    // A key the model reads names its section and variable. A write whose
    // key the model cannot account for (one the shell computes, an editor,
    // a section rename, an option it does not read) may set any of these,
    // so it matches too. A read, and `git remote`'s writes, state neither.
    let key = |section: &str, variables: &[&str]| {
        vec![
            present_attr("config_section"),
            string_attr("config_section", section),
            present_attr("config_variable"),
            string_one_of("config_variable", variables),
            bool_attr("unset", false),
        ]
    };
    let mut config_terms = nah_proto::labels::git_config::GIT_COMMAND_KEYS
        .iter()
        .map(|(section, variables)| key(section, variables))
        .collect::<Vec<_>>();
    config_terms.extend([
        vec![
            present_attr("config_key_known"),
            bool_attr("config_key_known", false),
        ],
        // An alias whose value starts with `!` runs it in a shell, and one
        // whose value the shell computes may.
        vec![
            present_attr("config_section"),
            string_attr("config_section", "alias"),
            bool_attr("unset", false),
            present_attr("config_value_known"),
            bool_attr("config_value_known", false),
        ],
        vec![
            present_attr("config_section"),
            string_attr("config_section", "alias"),
            bool_attr("unset", false),
            present_attr("config_value"),
            AttributePredicate {
                name: "config_value".into(),
                test: AttributeTest::Text(TextPredicate::StartsWith("!".into())),
            },
        ],
    ]);
    let config_clause = git_guard_clause(
        Query::new(Assertion::Any {
            assertions: config_terms
                .into_iter()
                .map(|attributes| {
                    effect_assertion(
                        OperationMatch::Exact("git.config_write".into()),
                        attributes,
                        None,
                        None,
                        None,
                    )
                })
                .collect(),
        }),
        vec![],
    );
    let mut clauses = ["filesystem.move", "filesystem.write", "filesystem.create"]
        .into_iter()
        .map(|operation| {
            git_guard_clause(
                Query::new(effect_assertion(
                    OperationMatch::Exact(operation.into()),
                    vec![],
                    None,
                    None,
                    Some(RealmPredicate::Host),
                )),
                vec![QueryQualifier::GitCodePath],
            )
        })
        .collect::<Vec<_>>();
    clauses.push(config_clause);
    GuardDefinition {
        rule: "persistence/git-hook-write",
        guard: crate::registry::rule_guard("persistence/git-hook-write"),
        replaces: None,
        reason: "this would install a Git hook or setting that runs a command on later Git calls, after this session ends. It can be removed later, but what it runs until then cannot be undone",
        domain: Domain::Filesystem,
        gap_code: Some("resource-components-unavailable"),
        clauses,
    }
}

fn program(
    rule: &'static str,
    replaces: &'static str,
    reason: &'static str,
    domain: Domain,
    gap_code: &'static str,
    clauses: Vec<GuardClause>,
) -> GuardDefinition {
    GuardDefinition {
        rule,
        guard: crate::registry::rule_guard(rule),
        replaces: Some(replaces),
        reason,
        domain,
        gap_code: Some(gap_code),
        clauses,
    }
}

/// The request of `operation` with `attributes`, narrowed by whether each
/// listed boolean attribute is set: `("stash", true)` keeps only stash
/// requests, `("stash", false)` every other one. Splits that differ in one
/// selector together match exactly what the request alone matches.
fn split_on(
    operation: &str,
    attributes: Vec<AttributePredicate>,
    selectors: &[(&str, bool)],
) -> Query {
    let mut assertions = vec![request_assertion(operation, attributes)];
    for (attribute, set) in selectors {
        let selects = request_assertion(
            operation,
            vec![present_attr(attribute), bool_attr(attribute, true)],
        );
        assertions.push(if *set {
            selects
        } else {
            Assertion::Not {
                assertion: Box::new(selects),
            }
        });
    }
    Query::new(Assertion::All { assertions })
}

/// Every Git clause counts an effect at any position the invocation can reach,
/// not only on its success path: `git push || git push --force` force-pushes
/// exactly when the first push fails.
fn git_guard_clause(query: Query, mut qualifiers: Vec<QueryQualifier>) -> GuardClause {
    qualifiers.push(QueryQualifier::FeasibleCondition);
    GuardClause {
        query,
        host: None,
        qualifiers,
    }
}

/// Recognizes a leading remote default-branch deletion reason in a rendered
/// decision or audit record so the block can give deletion advice.
pub fn force_push_deletes_remote_default_branch(reason: &str) -> bool {
    reason
        .strip_prefix(FORCE_PUSH_RULE)
        .and_then(|reason| reason.strip_prefix(": "))
        .is_some_and(|reason| reason.starts_with(REMOTE_DEFAULT_BRANCH_DELETE_REASON))
}

/// The advice a match of `rule` calls for, from the match's own reason
/// (`push_reason`).
pub(crate) fn rule_advice(rule: &str, reason: &str) -> RuleAdvice {
    if rule == FORCE_PUSH_RULE && reason.starts_with(REMOTE_DEFAULT_BRANCH_DELETE_REASON) {
        RuleAdvice::DefaultBranchDelete
    } else {
        RuleAdvice::NextStep
    }
}

/// Identifies a remote default-branch deletion or names `main` or `master`
/// among the push destinations the rule protects. A reason is logged, so
/// branches other than those two conventional names stay private.
pub(crate) fn push_reason(
    rule: &str,
    plan: &effinterp_proto::Plan,
    effect: usize,
) -> Option<String> {
    let push = &plan.effects[effect];
    if push.operation.as_str() != "git.push_request" {
        return None;
    }
    let protected = |lists: &[&str]| {
        lists
            .iter()
            .find_map(|list| match push.attributes.get(*list) {
                Some(AttrValue::List(items)) => items.iter().find_map(|item| match item {
                    AttrValue::String(name) if name == "main" || name == "master" => {
                        Some(name.clone())
                    }
                    _ => None,
                }),
                _ => None,
            })
    };
    match rule {
        FORCE_PUSH_RULE
            if push.attributes.get(DEFAULT_BRANCH_DELETED) == Some(&AttrValue::Bool(true)) =>
        {
            Some(format!(
                "{REMOTE_DEFAULT_BRANCH_DELETE_REASON} Other people's commits there may be lost"
            ))
        }
        FORCE_PUSH_RULE => protected(&[
            "known_unleased_forced_destinations",
            "unleased_forced_destinations",
            "known_leased_destinations",
            "leased_destinations",
        ])
        .map(|branch| {
            format!(
                "this would overwrite the history of the `{branch}` branch on the remote. Other people's commits there may be lost"
            )
        }),
        "remote-code/protected-branch-push" => {
            protected(&["known_updated_destinations", "updated_destinations"]).map(|branch| {
                format!(
                    "this would push straight to the `{branch}` branch on the remote, skipping review. Pushed commits reach everyone at once and can be taken out only by new commits"
                )
            })
        }
        _ => None,
    }
}

/// A push request on which `predicate` holds.
fn push_clause(predicate: GitPushPredicate) -> GuardClause {
    let query = Assertion::Any {
        assertions: push_terms(predicate)
            .into_iter()
            .map(|term| {
                push_assertion(with(
                    vec![
                        bool_attr("controls_complete", true),
                        bool_attr("dry_run", false),
                    ],
                    term,
                ))
            })
            .collect(),
    };
    git_guard_clause(Query::new(query), vec![])
}

/// Each push predicate as alternative conjunctions of tests over a push
/// request. The engine joins every destination to its own properties: the
/// `updated_`, `deleted_`, `leased_` and `unleased_forced_destinations` lists
/// are present only when they name every destination and the property is
/// known for each, so an absent list is unknown. The `known_` lists and
/// `possibly_unleased_forced` hold only what is certain, and keep a partly
/// known push matching where one destination is.
fn push_terms(predicate: GitPushPredicate) -> Vec<Vec<AttributePredicate>> {
    let any_destination = || ElementTest::Text(TextPredicate::Any);
    let protected_branch = || {
        ElementTest::OneOf(vec![
            AttrValue::String("main".into()),
            AttrValue::String("master".into()),
        ])
    };
    // A deleting or `--all` push names no protected update; any other push
    // whose destinations the lists cannot enumerate may still update one.
    let explicit_destinations = || vec![bool_attr("delete", false), bool_attr("all", false)];
    // A protected destination named by the complete list, or by the witness
    // where a complete set also holds a destination the model cannot name,
    // such as `HEAD`.
    let protected_in = |list: &str, witness: &str| {
        vec![
            with(
                explicit_destinations(),
                vec![any_element(list, protected_branch())],
            ),
            with(
                explicit_destinations(),
                vec![
                    bool_attr("destination_complete", true),
                    any_element(witness, protected_branch()),
                ],
            ),
        ]
    };
    match predicate {
        GitPushPredicate::Force => [
            vec![
                present_attr(DEFAULT_BRANCH_DELETED),
                bool_attr(DEFAULT_BRANCH_DELETED, true),
            ],
            vec![bool_attr("explicit_force", true)],
            vec![bool_attr("mirror", true)],
            vec![any_element(
                "known_unleased_forced_destinations",
                any_destination(),
            )],
            vec![any_element(
                "unleased_forced_destinations",
                any_destination(),
            )],
            vec![bool_attr("possibly_unleased_forced", true)],
        ]
        .into_iter()
        // A lease does not make a force-push to a protected branch safe.
        .chain(protected_in(
            "leased_destinations",
            "known_leased_destinations",
        ))
        .collect(),
        GitPushPredicate::Protected => {
            protected_in("updated_destinations", "known_updated_destinations")
        }
        GitPushPredicate::History => vec![vec![bool_attr("lease_requested", true)]],
        GitPushPredicate::RefDelete => ["known_deleted_destinations", "deleted_destinations"]
            .into_iter()
            .map(|list| {
                with(
                    history_controls(),
                    vec![any_element(list, any_destination())],
                )
            })
            .collect(),
    }
}

fn push_assertion(attributes: Vec<AttributePredicate>) -> Assertion {
    effect_assertion(
        OperationMatch::Exact("git.push_request".into()),
        attributes,
        None,
        None,
        None,
    )
}

fn any_element(name: &str, test: ElementTest) -> AttributePredicate {
    AttributePredicate {
        name: name.into(),
        test: AttributeTest::AnyElement(test),
    }
}

/// A Git discard request selecting `side` of the observed Git root. The
/// bridge labels the request's repository with the side each path of its
/// `selections`, and the top `:/` names, lies on; a whole-tree discard selects
/// the root whatever it names.
fn selection_request(
    operation: &str,
    attributes: Vec<AttributePredicate>,
    side: GitSelection,
) -> Query {
    let whole_tree = || {
        vec![
            present_attr("scope"),
            string_attr("scope", "whole"),
            present_attr("broad"),
            bool_attr("broad", true),
        ]
    };
    let labeled = |label: NahLabel| {
        let mut assertion = request_assertion(
            operation,
            with(
                attributes.clone(),
                vec![bool_attr("selection_complete", true)],
            ),
        );
        if let Assertion::Effect { selector, .. } = &mut assertion {
            selector.resource = ResourcePredicate::Label {
                label: LabelId(label.label_id()),
                observation: ObservationBinding(LABEL_OBSERVATION.into()),
            };
        }
        assertion
    };
    let attribute_only = |attributes| {
        effect_assertion(
            OperationMatch::Exact(operation.into()),
            attributes,
            None,
            None,
            None,
        )
    };
    Query::new(match side {
        GitSelection::Root => Assertion::Any {
            assertions: vec![
                request_assertion(operation, with(attributes.clone(), whole_tree())),
                labeled(NahLabel::GitSelectsRoot),
            ],
        },
        // `:/` names the top, never a path below it, whatever else the
        // selection names.
        GitSelection::NamedNonRoot => Assertion::All {
            assertions: vec![
                labeled(NahLabel::GitSelectsNamedPath),
                Assertion::Not {
                    assertion: Box::new(attribute_only(whole_tree())),
                },
                Assertion::Not {
                    assertion: Box::new(attribute_only(vec![
                        present_attr("selects_top"),
                        bool_attr("selects_top", true),
                    ])),
                },
            ],
        },
    })
}

fn request(operation: &str, attributes: Vec<AttributePredicate>) -> Query {
    Query::new(request_assertion(operation, attributes))
}

fn request_assertion(operation: &str, attributes: Vec<AttributePredicate>) -> Assertion {
    effect_assertion(
        OperationMatch::Exact(operation.into()),
        attributes,
        Some(RequestAssurance::Exact),
        Some(Modality::MustOnSuccess),
        None,
    )
}

fn effect_assertion(
    operation: OperationMatch,
    attributes: Vec<AttributePredicate>,
    request_assurance: Option<RequestAssurance>,
    modality: Option<Modality>,
    realm: Option<RealmPredicate>,
) -> Assertion {
    Assertion::Effect {
        selector: Selector {
            operation,
            resource: ResourcePredicate::Any,
            attributes,
            request_assurance,
            condition: None,
            modality,
            execution_assurance: None,
            realm,
        },
        closure: None,
    }
}

/// A forced `git filter-branch` or `git filter-repo` request.
fn forced_filter() -> Assertion {
    request_assertion(
        "git.history_rewrite_request",
        with(
            history_controls(),
            vec![
                string_one_of("history_operation", &["filter-branch", "filter-repo"]),
                bool_attr("force", true),
            ],
        ),
    )
}

fn history_controls() -> Vec<AttributePredicate> {
    vec![
        bool_attr("active", true),
        bool_attr("abort", false),
        bool_attr("dry_run", false),
    ]
}

fn with(
    mut attributes: Vec<AttributePredicate>,
    additional: Vec<AttributePredicate>,
) -> Vec<AttributePredicate> {
    attributes.extend(additional);
    attributes
}
