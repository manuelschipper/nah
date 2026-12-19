//! Filesystem guard parts for loss of system, home, and project trees.

use effinterp_matcher::{Assertion, Query};
use nah_proto::ctx::Guard;
use nah_proto::effects::Domain;

use super::filesystem_queries::{filesystem_guard_clause, host_filesystem_effect};
use super::host_path_reach::{HostRule, PathRule, ReachEndpoint, ReachRule};
use super::permission_grants::permission_change_action;
use crate::guard_evaluation::QueryQualifier;
use crate::registry::{GuardClause, GuardDefinition};
use crate::shared_queries::bool_attr;

/// Bounds host mutations through created links whose targets cannot be enumerated.
pub(super) fn system_files_modify_unbounded_created_link() -> GuardDefinition {
    GuardDefinition {
        rule: "machine/system-files-modify",
        guard: Guard::Machine,
        replaces: Some("fs-system-tree"),
        reason: "this would change files through a link with too many possible targets to check. It could damage system files and require restoring them from a backup",
        domain: Domain::Filesystem,
        gap_code: None,
        clauses: vec![super::unbounded_created_link_clause(&[
            "filesystem.create",
            "filesystem.delete",
            "filesystem.metadata",
            "filesystem.move",
            "filesystem.write",
        ])],
    }
}

/// The project-root reach shared with outside-workspace delete attribution.
pub(crate) const PROJECT_DELETE_HOST_RULE: HostRule = HostRule {
    feasible_condition: true,
    reach: Some(ReachRule {
        endpoint: ReachEndpoint::Selected,
        recursive: true,
        path: PathRule::ProjectRoot,
    }),
};

/// The core system tree clauses and the whole-folder loss clauses share one rule.
pub(super) fn system_files_modify() -> GuardDefinition {
    GuardDefinition {
        rule: "machine/system-files-modify",
        guard: Guard::Machine,
        replaces: Some("fs-system-tree"),
        reason: "this would delete or overwrite the filesystem root or a system folder. It can break this computer and cannot be undone",
        domain: Domain::Filesystem,
        gap_code: None,
        clauses: vec![
            recursive_tree_change_clause(destructive_tree_change(), PathRule::SystemTree),
            filesystem_guard_clause(
                host_filesystem_effect("filesystem.move", vec![]),
                ReachEndpoint::Selected,
                false,
                PathRule::EveryRootEntry,
            ),
            {
                let mut clause = filesystem_guard_clause(
                    host_filesystem_effect("filesystem.delete", vec![]),
                    ReachEndpoint::Selected,
                    true,
                    PathRule::MachineWideFolder,
                );
                // A mount directory's listing is not a mount-table observation.
                clause.qualifiers.extend([
                    QueryQualifier::BeyondMissingTree {
                        include_patterns: false,
                    },
                    QueryQualifier::WholeTreeSelection,
                ]);
                clause
            },
            {
                let mut clause = filesystem_guard_clause(
                    host_filesystem_effect("filesystem.move", vec![]),
                    ReachEndpoint::Selected,
                    false,
                    PathRule::MachineWideFolder,
                );
                clause.qualifiers.extend([
                    QueryQualifier::WholeTreeSelection,
                    QueryQualifier::BeyondObservedFileMove,
                ]);
                clause
            },
        ],
    }
}

/// Protects the home root and its standard personal folders.
pub(super) fn home_folder_modify() -> GuardDefinition {
    // Separate from outside-project deletes: a 1.x `fs-home` choice must
    // not turn those off, and turning them off must not turn home off.
    GuardDefinition {
        rule: "machine/home-folder-modify",
        guard: Guard::Machine,
        replaces: Some("fs-home"),
        reason: "this would delete, overwrite or lock your home folder or a personal folder in it. It cannot be undone",
        domain: Domain::Filesystem,
        gap_code: None,
        clauses: vec![
            recursive_tree_change_clause(
                destructive_tree_change(),
                PathRule::Home {
                    matched_entries_taken_whole: false,
                },
            ),
            // A glob of every entry deleted or emptied without recursing,
            // where every entry it matches holds no file: `rm -f
            // ~/Documents/*` empties a folder of files as `rm -rf` would.
            filesystem_guard_clause(
                destructive_tree_change(),
                ReachEndpoint::Selected,
                false,
                PathRule::Home {
                    matched_entries_taken_whole: true,
                },
            ),
        ],
    }
}

/// Recursive deletes of known paths under home but outside the workspace.
pub(super) fn outside_workspace_delete_known_path() -> GuardDefinition {
    outside_tree_delete("machine/outside-workspace-delete", true)
}

/// Recursive deletes of known paths outside home and the workspace.
pub(super) fn outside_home_delete() -> GuardDefinition {
    outside_tree_delete("machine/outside-home-delete", false)
}

/// A proved missing tree, ignored build output or fresh clone can exempt a delete.
fn outside_tree_delete(rule: &'static str, under_home: bool) -> GuardDefinition {
    GuardDefinition {
        rule,
        guard: Guard::Machine,
        replaces: Some("fs-outside-workspace-delete"),
        reason: "this would delete a folder outside the project. The files could be lost permanently",
        domain: Domain::Filesystem,
        gap_code: None,
        clauses: vec![{
            let mut clause = recursive_tree_change_clause(
                host_filesystem_effect("filesystem.delete", vec![]),
                PathRule::OutsideWorkspace { under_home },
            );
            clause
                .qualifiers
                .push(QueryQualifier::BeyondIgnoredBuildOutput);
            clause
                .qualifiers
                .push(QueryQualifier::BeyondFreshCloneOrCopy);
            clause
        }],
    }
}

/// Protects the whole project tree against destructive changes; a permission
/// change qualifies only when it can take away owner access.
pub(super) fn project_delete() -> GuardDefinition {
    GuardDefinition {
        rule: "work/project-delete",
        guard: Guard::Work,
        replaces: Some("fs-project-root"),
        reason: "this would delete or overwrite the whole project folder. Whatever is not pushed elsewhere cannot be recovered",
        domain: Domain::Filesystem,
        gap_code: None,
        clauses: vec![GuardClause {
            query: Query::new(destructive_tree_change()),
            host: Some(PROJECT_DELETE_HOST_RULE),
            qualifiers: vec![QueryQualifier::OwnerAccessLost {
                group_changes: false,
            }],
        }],
    }
}

/// Narrower project deletes qualify only when Git cannot prove them lossless.
pub(super) fn files_delete() -> GuardDefinition {
    // 1.x blocked only a wipe of the project; narrower deletes that may
    // lose work are a rule of their own, off by default.
    GuardDefinition {
        rule: "work/files-delete",
        guard: Guard::Work,
        // 1.x blocked only a wipe of the whole project.
        replaces: None,
        reason: "this would delete files in the project. Only what Git has committed can be brought back; uncommitted changes and other files there are lost",
        domain: Domain::Filesystem,
        gap_code: None,
        clauses: vec![GuardClause {
            query: Query::new(host_filesystem_effect("filesystem.delete", vec![])),
            host: Some(HostRule {
                feasible_condition: true,
                reach: None,
            }),
            qualifiers: vec![
                QueryQualifier::ProjectFilesDeleted,
                QueryQualifier::GitLossPossible,
            ],
        }],
    }
}

fn recursive_tree_change_clause(assertion: Assertion, path: PathRule) -> GuardClause {
    let mut clause = filesystem_guard_clause(assertion, ReachEndpoint::Selected, true, path);
    clause.qualifiers.push(QueryQualifier::BeyondMissingTree {
        include_patterns: true,
    });
    clause
}

/// What can destroy a tree: a recursive deletion or permission change, or a
/// write its model states discards what each file held (`truncate`, `shred`,
/// `dd of=`) applied to every file below a root, which loses the contents as
/// a deletion does. A write that states neither, such as an append or an edit
/// in place, is not read this way.
fn destructive_tree_change() -> Assertion {
    Assertion::Any {
        assertions: vec![
            host_filesystem_effect("filesystem.delete", vec![]),
            host_filesystem_effect("filesystem.metadata", vec![permission_change_action()]),
            host_filesystem_effect("filesystem.write", vec![bool_attr("truncate", true)]),
            host_filesystem_effect("filesystem.write", vec![bool_attr("overwrite", true)]),
        ],
    }
}
