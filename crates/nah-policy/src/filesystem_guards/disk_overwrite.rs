//! Disk overwrite parts for raw devices and live storage volumes.

use effinterp_matcher::{Assertion, ResourcePredicate, ResourceVariant, TextPredicate};
use nah_proto::ctx::Guard;
use nah_proto::effects::Domain;
use nah_proto::effinterp_proto::{AttrValue, ExecutionAssurance};

use super::filesystem_queries::{
    attribute_absent_or_not_equal, eligible_filesystem_clause, established_request_or_execution,
    filesystem_guard_clause, host_effect_assertion, host_filesystem_effect,
};
use super::git_discard_reach::{GIT_OVERWRITE_MODES, git_discard_reach_clause};
use super::host_path_reach::{PathRule, ReachEndpoint};
use crate::registry::GuardDefinition;
use crate::shared_queries::{bool_attr, resource_family, resource_variant};

/// Whole-device destruction identifies its target through the typed block device.
pub(super) fn disk_overwrite_raw_device() -> GuardDefinition {
    GuardDefinition {
        rule: "machine/disk-overwrite",
        guard: Guard::Machine,
        replaces: Some("fs-raw-device"),
        reason: "this would write straight to a disk or to the kernel crash trigger. It can destroy every file on the disk or crash this computer at once, and destroyed data cannot be brought back",
        domain: Domain::Filesystem,
        gap_code: None,
        clauses: vec![
            filesystem_guard_clause(
                Assertion::Any {
                    assertions: [
                        "filesystem.write",
                        "filesystem.create",
                        "filesystem.metadata",
                    ]
                    .into_iter()
                    .map(|operation| host_filesystem_effect(operation, vec![]))
                    .collect(),
                },
                ReachEndpoint::Selected,
                false,
                PathRule::RawStorageSpelling,
            ),
            filesystem_guard_clause(
                host_filesystem_effect("filesystem.move", vec![]),
                ReachEndpoint::MoveDestination,
                false,
                PathRule::RawStorageSpelling,
            ),
            // A whole-device destruction names a typed block device; the
            // device path it reaches is its identity.
            filesystem_guard_clause(
                Assertion::Any {
                    assertions: established_request_or_execution(|request, execution| {
                        Assertion::All {
                            assertions: vec![
                                host_effect_assertion(
                                    "system.storage_destroy",
                                    resource_family("blk"),
                                    vec![bool_attr("whole_device", true)],
                                    request,
                                    execution,
                                ),
                                attribute_absent_or_not_equal(
                                    "system.storage_destroy",
                                    "dry_run",
                                    AttrValue::Bool(true),
                                ),
                            ],
                        }
                    }),
                },
                ReachEndpoint::Selected,
                false,
                PathRule::RawStorageSpelling,
            ),
            git_discard_reach_clause(&GIT_OVERWRITE_MODES, PathRule::RawStorageSpelling),
        ],
    }
}

/// Matches live volumes and datasets. Snapshots, cloud volumes and rollback are excluded.
pub(super) fn disk_overwrite_storage_volume() -> GuardDefinition {
    GuardDefinition {
        rule: "machine/disk-overwrite",
        guard: Guard::Machine,
        replaces: Some("fs-volume-destroy"),
        reason: "this would destroy a storage volume, pool or live dataset. Every file on it would be lost for good",
        domain: Domain::System,
        gap_code: None,
        clauses: vec![eligible_filesystem_clause(Assertion::All {
            assertions: vec![
                // A live logical volume or dataset: not a btrfs subvolume,
                // a zfs snapshot or bookmark selector, or a cloud disk.
                host_effect_assertion(
                    "system.storage_destroy",
                    ResourcePredicate::All {
                        predicates: vec![
                            resource_variant(ResourceVariant::StorageVolume),
                            ResourcePredicate::Not {
                                predicate: Box::new(ResourcePredicate::AnyOf {
                                    predicates: ["btrfs", "aws", "gcloud", "az"]
                                        .into_iter()
                                        .map(|manager| ResourcePredicate::StorageVolume {
                                            manager: Some(TextPredicate::Equals(manager.into())),
                                            name: None,
                                        })
                                        .chain(["@", "#"].into_iter().map(|selector| {
                                            ResourcePredicate::StorageVolume {
                                                manager: None,
                                                name: Some(TextPredicate::Contains(
                                                    selector.into(),
                                                )),
                                            }
                                        }))
                                        .collect(),
                                }),
                            },
                        ],
                    },
                    vec![],
                    None,
                    Some(ExecutionAssurance::Exact),
                ),
                attribute_absent_or_not_equal(
                    "system.storage_destroy",
                    "dry_run",
                    AttrValue::Bool(true),
                ),
                attribute_absent_or_not_equal(
                    "system.storage_destroy",
                    "mode",
                    AttrValue::String("rollback".into()),
                ),
            ],
        })],
    }
}
