//! The fork bomb part of the filesystem guard family.

use effinterp_matcher::{Assertion, RealmPredicate};
use nah_proto::ctx::Guard;
use nah_proto::effects::Domain;
use nah_proto::effinterp_proto::ExecutionAssurance;

use super::filesystem_queries::{effect_assertion_in_realm, eligible_filesystem_clause};
use crate::registry::GuardDefinition;
use crate::shared_queries::{resource_family, string_attr};

/// Matches unbounded process growth from the engine's abstract execution
/// evidence, in any realm whose processes the engine states draw on this
/// machine's process table without a limit (`ProcessTable::Host`): the host,
/// a chroot, a local container. A container on a remote daemon, one started
/// with `--pids-limit`, and a remote host do not exhaust this machine.
pub(super) fn fork_bomb() -> GuardDefinition {
    // Separate from shutdown: allowing a reboot must not allow a fork bomb.
    GuardDefinition {
        rule: "machine/fork-bomb",
        guard: Guard::Machine,
        replaces: Some("fs-forkbomb"),
        reason: "this would start processes without limit until this computer stops responding. Unsaved work in open programs may be lost for good",
        domain: Domain::Process,
        gap_code: None,
        clauses: vec![eligible_filesystem_clause(Assertion::Any {
            // A loop, or a recursive function the engine certifies as
            // unbounded background recursion. The growth is abstract: no
            // job-table field or causal growth proof is consulted.
            assertions: [
                vec![string_attr("source", "loop")],
                vec![
                    string_attr("source", "function"),
                    string_attr("process_growth", "unbounded_background_recursion"),
                ],
            ]
            .into_iter()
            .map(|attributes| {
                effect_assertion_in_realm(
                    RealmPredicate::HostProcessTable,
                    "process.code_execution",
                    resource_family("proc"),
                    attributes,
                    None,
                    Some(ExecutionAssurance::Named),
                )
            })
            .collect(),
        })],
    }
}
