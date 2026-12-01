//! Host integrity guard parts for authentication and privileged command lookup.

use effinterp_matcher::{Assertion, Query, ResourceVariant};
use nah_proto::ctx::Guard;
use nah_proto::effects::Domain;
use nah_proto::labels::HostIntegrityClass;

use super::filesystem_queries::{
    filesystem_guard_clause, host_effect_assertion, host_filesystem_effect,
};
use super::git_discard_reach::{GIT_DISCARD_MODES, git_discard_reach_clause};
use super::host_path_reach::{HostRule, PathRule, ReachEndpoint};
use crate::guard_evaluation::QueryQualifier;
use crate::registry::{GuardClause, GuardDefinition};
use crate::shared_queries::resource_variant;

/// Protects authentication paths reached by ordinary changes, move destinations or Git discards.
pub(super) fn auth_files_modify() -> GuardDefinition {
    host_integrity_mutation_part(
        "persistence/auth-files-modify",
        "fs-auth-identity",
        "this would change or delete the files that decide who can log in or become root, such as authorized_keys or sudoers. A deleted file cannot be brought back, and until a wrong change is reverted it can lock you out or let someone else in",
        HostIntegrityClass::AuthIdentity,
    )
}

/// Requires evidence that the call shadows privileged command lookup on PATH or in a shell profile.
pub(super) fn privileged_command_shadow() -> GuardDefinition {
    GuardDefinition {
        rule: "persistence/privileged-command-shadow",
        guard: Guard::Persistence,
        replaces: None,
        reason: "this would replace the command a later shell finds for sudo, su, ssh or doas. Credentials it captures cannot be taken back, and the request may come from a prompt injection",
        domain: Domain::Filesystem,
        gap_code: None,
        clauses: vec![GuardClause {
            query: Query::new(Assertion::Any {
                assertions: [
                    "filesystem.write",
                    "filesystem.create",
                    "filesystem.metadata",
                ]
                .map(|operation| {
                    host_effect_assertion(
                        operation,
                        resource_variant(ResourceVariant::FsPath),
                        vec![],
                        None,
                        None,
                    )
                })
                .into(),
            }),
            host: Some(HostRule {
                feasible_condition: true,
                reach: None,
            }),
            qualifiers: vec![QueryQualifier::ShadowsPrivilegedCommand],
        }],
    }
}

const MUTATIONS: [&str; 5] = [
    "filesystem.write",
    "filesystem.create",
    "filesystem.delete",
    "filesystem.move",
    "filesystem.metadata",
];

/// Builds a host integrity part whose reach includes move destinations and Git discards.
pub(super) fn host_integrity_mutation_part(
    rule: &'static str,
    replaces: &'static str,
    reason: &'static str,
    class: HostIntegrityClass,
) -> GuardDefinition {
    let path = PathRule::HostIntegrity(class);
    GuardDefinition {
        rule,
        guard: crate::registry::rule_guard(rule),
        replaces: Some(replaces),
        reason,
        domain: Domain::Filesystem,
        gap_code: None,
        clauses: vec![
            filesystem_guard_clause(
                Assertion::Any {
                    assertions: MUTATIONS
                        .into_iter()
                        .map(|operation| host_filesystem_effect(operation, vec![]))
                        .collect(),
                },
                ReachEndpoint::Selected,
                false,
                path,
            ),
            filesystem_guard_clause(
                host_filesystem_effect("filesystem.move", vec![]),
                ReachEndpoint::MoveDestination,
                false,
                path,
            ),
            git_discard_reach_clause(&GIT_DISCARD_MODES, path),
        ],
    }
}
