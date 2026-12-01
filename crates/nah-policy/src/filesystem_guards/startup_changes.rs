//! Guard parts for persistent startup items, shell profiles, and services.

use effinterp_matcher::{Assertion, RealmPredicate, ResourcePredicate, SelectionShape};
use nah_proto::ctx::Guard;
use nah_proto::effects::Domain;
use nah_proto::effinterp_proto::{AttrValue, ExecutionAssurance};
use nah_proto::labels::HostIntegrityClass;

use super::filesystem_queries::{
    attribute_absent_or_not_equal, effect_assertion_in_realm, eligible_filesystem_clause,
    filesystem_effect_in_realm, filesystem_guard_clause, host_filesystem_effect,
};
use super::host_integrity::host_integrity_mutation_part;
use super::host_path_reach::{PathRule, ReachEndpoint};
use crate::guard_evaluation::QueryQualifier;
use crate::registry::GuardDefinition;
use crate::shared_queries::{resource_family, resource_selection};

/// Uses the shell-profile label even when the new profile text carries no code evidence.
pub(super) fn shell_profile_write() -> GuardDefinition {
    host_integrity_mutation_part(
        "persistence/shell-profile-write",
        "fs-shell-profile",
        "this would change a shell profile such as .bashrc, which runs in every new shell. The change can be removed later, but what it runs until then cannot be undone",
        HostIntegrityClass::ShellProfile,
    )
}

/// Runtime-only service changes are excluded, including edits in runtime unit directories.
pub(super) fn startup_service_change() -> GuardDefinition {
    GuardDefinition {
        rule: "persistence/startup-service-change",
        guard: Guard::Persistence,
        replaces: Some("fs-startup-management"),
        reason: "this would set a program to run at boot, at login or on a schedule, after this session ends. It can be removed later, but what it runs until then cannot be undone",
        domain: Domain::System,
        gap_code: None,
        clauses: vec![
            eligible_filesystem_clause(Assertion::Any {
                assertions: [
                    "system.service_enable",
                    "system.service_disable",
                    "system.scheduled_job_write",
                    "system.scheduled_job_delete",
                ]
                .into_iter()
                .map(|operation| Assertion::All {
                    // The engine emits these operations only for a startup
                    // change it is carrying out: help, version and dry-run
                    // forms return before any effect, and neither enabling
                    // a unit nor replacing or removing a crontab has a
                    // cancel form. That operation contract is the active,
                    // not-help and not-cancel controls. `--runtime` is the
                    // one modeled qualifier, and it is what keeps the
                    // change out of the boot path, so a change is
                    // persistent exactly when the engine states no
                    // `runtime`. A unit changed on a remote host or a
                    // local container the user administers is the same
                    // loss as on this host.
                    assertions: vec![
                        Assertion::Any {
                            assertions: [
                                RealmPredicate::Host,
                                RealmPredicate::Remote,
                                RealmPredicate::Container,
                            ]
                            .into_iter()
                            .map(|realm| {
                                effect_assertion_in_realm(
                                    realm,
                                    operation,
                                    ResourcePredicate::AnyOf {
                                        predicates: vec![
                                            resource_family("svc"),
                                            resource_family("job"),
                                            ResourcePredicate::All {
                                                predicates: vec![
                                                    resource_family("system"),
                                                    resource_selection(SelectionShape::Pattern),
                                                ],
                                            },
                                        ],
                                    },
                                    vec![],
                                    None,
                                    Some(ExecutionAssurance::Exact),
                                )
                            })
                            .collect(),
                        },
                        attribute_absent_or_not_equal(operation, "runtime", AttrValue::Bool(true)),
                    ],
                })
                .collect(),
            }),
            // `systemctl edit` writes a unit or its drop-in directly, on
            // this host or, with `-M`, in a local container the user
            // administers. The runtime unit directory under /run is left
            // out for the same reason `--runtime` is.
            filesystem_guard_clause(
                Assertion::Any {
                    assertions: [RealmPredicate::Host, RealmPredicate::Container]
                        .into_iter()
                        .map(|realm| filesystem_effect_in_realm(realm, "filesystem.write", vec![]))
                        .collect(),
                },
                ReachEndpoint::Selected,
                false,
                PathRule::SystemdUnitDirectory,
            ),
        ],
    }
}

/// Also covers remote code written to a shell profile and unsafe commands in autorun files.
pub(super) fn startup_item_add() -> GuardDefinition {
    let mut guard = host_integrity_mutation_part(
        "persistence/startup-item-add",
        "fs-startup-persistence",
        "this would add or change a startup item, or plant downloaded or hidden code in a configuration that runs it later. It can be removed later, but what it runs until then cannot be undone",
        HostIntegrityClass::StartupPersistence,
    );
    let writes = Assertion::Any {
        assertions: ["filesystem.write", "filesystem.create"]
            .into_iter()
            .map(|operation| host_filesystem_effect(operation, vec![]))
            .collect(),
    };
    let mut clause = filesystem_guard_clause(
        writes.clone(),
        ReachEndpoint::Selected,
        false,
        PathRule::HostIntegrity(HostIntegrityClass::ShellProfile),
    );
    clause.qualifiers.push(QueryQualifier::RemoteWrittenContent);
    guard.clauses.push(clause);
    let mut autorun = eligible_filesystem_clause(writes);
    autorun
        .qualifiers
        .push(QueryQualifier::UnsafeAutorunCommand);
    guard.clauses.push(autorun);
    guard
}
