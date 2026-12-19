//! Filesystem guard parts for world-writable paths and executable privilege.

use effinterp_matcher::{Assertion, AttributePredicate, Query};
use nah_proto::ctx::Guard;
use nah_proto::effects::Domain;
use nah_proto::effinterp_proto::ExecutionAssurance;

use super::filesystem_queries::{host_effect_assertion, host_filesystem_effect};
use super::host_path_reach::HostRule;
use crate::guard_evaluation::QueryQualifier;
use crate::registry::{GuardClause, GuardDefinition};
use crate::shared_queries::{bool_attr, present_attr, resource_family, string_one_of};

/// An exact grant of world write can qualify even with an unresolved path.
pub(super) fn permissions_weaken() -> GuardDefinition {
    GuardDefinition {
        rule: "machine/permissions-weaken",
        guard: Guard::Machine,
        replaces: Some("fs-permission-weaken"),
        reason: "this would let any user change these files. The old permissions can be restored, but changes another user makes in the meantime cannot be undone",
        domain: Domain::Filesystem,
        gap_code: None,
        clauses: vec![permission_grants(&["world_write"], vec![])],
    }
}

/// The special bits must be able to grant executable privilege, including through archive extraction.
pub(super) fn setuid_setgid() -> GuardDefinition {
    GuardDefinition {
        rule: "persistence/setuid-setgid",
        guard: Guard::Persistence,
        replaces: Some("fs-permission-weaken"),
        reason: "this would set setuid or setgid, which can make a program run with the file owner's or group's privileges. Access another user gains through it cannot be taken back, and the request may come from a prompt injection",
        domain: Domain::Filesystem,
        gap_code: None,
        clauses: vec![
            permission_grants(
                &["setuid", "setgid"],
                vec![
                    QueryQualifier::ReachesFileContents,
                    QueryQualifier::MayGrantExecutablePrivilege,
                ],
            ),
            GuardClause {
                query: Query::new(host_effect_assertion(
                    "filesystem.write",
                    resource_family("filesystem"),
                    vec![present_attr("tar_permissions_archive")],
                    None,
                    Some(ExecutionAssurance::Named),
                )),
                host: Some(HostRule {
                    feasible_condition: true,
                    reach: None,
                }),
                qualifiers: vec![QueryQualifier::MayGrantExecutablePrivilege],
            },
        ],
    }
}

/// Matches permission and ownership actions in filesystem metadata effects.
pub(super) fn permission_change_action() -> AttributePredicate {
    string_one_of("action", &["chmod", "chown", "chgrp", "setfacl"])
}

/// A chmod by a launch that names its program, whichever host files it
/// changes, including one the engine could not name, such as Node's `fchmod`
/// of an open descriptor.
/// A proven grant is the loss whichever file receives it, so only this guard
/// reads it; every other filesystem guard needs the path.
fn executed_chmod(attributes: Vec<AttributePredicate>) -> Assertion {
    host_effect_assertion(
        "filesystem.metadata",
        resource_family("filesystem"),
        attributes,
        None,
        Some(ExecutionAssurance::Named),
    )
}

fn permission_grants(grants: &[&str], qualifiers: Vec<QueryQualifier>) -> GuardClause {
    GuardClause {
        query: Query::new(Assertion::Any {
            assertions: grants
                .iter()
                .flat_map(|grant| {
                    let attributes = vec![permission_change_action(), bool_attr(grant, true)];
                    [
                        host_filesystem_effect("filesystem.metadata", attributes.clone()),
                        executed_chmod(attributes),
                    ]
                })
                .collect(),
        }),
        host: Some(HostRule {
            feasible_condition: true,
            reach: None,
        }),
        qualifiers,
    }
}
