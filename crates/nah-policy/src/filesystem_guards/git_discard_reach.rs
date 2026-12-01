//! Git discards whose physical reach is protected by filesystem guard clauses.

use effinterp_matcher::{Assertion, OperationMatch, Query, ResourcePredicate, Selector};
use nah_proto::effinterp_proto::RequestAssurance;

use super::host_path_reach::{HostRule, PathRule, ReachEndpoint, ReachRule};
use crate::registry::GuardClause;
use crate::shared_queries::{bool_attr, string_one_of};

/// Every discard mode for which the bridge summarizes physical reach, and the
/// subset that overwrites the selected paths rather than removing them.
pub(super) const GIT_DISCARD_MODES: [&str; 8] = [
    "clean",
    "reset",
    "restore",
    "checkout",
    "switch",
    "worktree_remove",
    "worktree_prune",
    "submodule_deinit",
];
pub(super) const GIT_OVERWRITE_MODES: [&str; 4] = ["reset", "restore", "checkout", "switch"];

/// The paths an exact, active, non-rehearsal Git discard selects. Git performs
/// the replacement or removal, so this reach is protected wherever the request
/// appears, whatever its realm or condition.
pub(super) fn git_discard_reach_clause(modes: &[&str], path: PathRule) -> GuardClause {
    GuardClause {
        query: Query::new(Assertion::Any {
            assertions: ["git.clean_request", "git.worktree_discard_request"]
                .into_iter()
                .map(|operation| Assertion::Effect {
                    selector: Selector {
                        operation: OperationMatch::Exact(operation.into()),
                        resource: ResourcePredicate::Any,
                        attributes: vec![
                            bool_attr("active", true),
                            bool_attr("dry_run", false),
                            string_one_of("discard_mode", modes),
                        ],
                        request_assurance: Some(RequestAssurance::Exact),
                        condition: None,
                        modality: None,
                        execution_assurance: None,
                        realm: None,
                    },
                    closure: None,
                })
                .collect(),
        }),
        host: Some(HostRule {
            feasible_condition: false,
            reach: Some(ReachRule {
                endpoint: ReachEndpoint::Selected,
                recursive: false,
                path,
            }),
        }),
        qualifiers: Vec::new(),
    }
}
