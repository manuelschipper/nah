//! The shipped guard registry (`shipped_guard_definitions`) and the rule
//! part and clause types it holds. Each 1.x guard family's parts live in
//! their own module.

use effinterp_matcher::{Absence, Query};
use nah_proto::ctx::Guard;
use nah_proto::effects::Domain;
use nah_proto::labels::SelfRule;

/// One part of a shipped rule: the clauses of one 1.x guard that landed in
/// this rule. A rule is every part that names it, and a 1.x guard split
/// across rules became one part per destination, its clauses moved unchanged.
/// Every part of a rule blocks while the rule is on.
pub struct GuardDefinition {
    /// The rule this part belongs to, as its `guard/rule` ID.
    pub rule: &'static str,
    pub guard: Guard,
    /// The 1.x guard whose switch this part inherits, if any. An extension
    /// can inherit a switch without having matched in 1.x.
    pub replaces: Option<&'static str>,
    pub reason: &'static str,
    pub domain: Domain,
    /// The coverage gap an indeterminate query names on its call. A part
    /// whose predicate never named one leaves an indeterminate query silent.
    pub gap_code: Option<&'static str>,
    /// The part matches when any clause does.
    pub clauses: Vec<GuardClause>,
}

/// One clause of a shipped guard definition: an engine query and what Nah
/// still decides beside it.
pub struct GuardClause {
    pub query: Query,
    /// What Nah still decides beside the engine query: its host path catalogs
    /// and the filesystem family's eligibility. `None` when the query alone
    /// decides. A clause that binds effects never binds one this rejects.
    pub host: Option<crate::filesystem_guards::HostRule>,
    /// What Nah still decides about a matched effect that the query language
    /// cannot state; every qualifier must hold. Empty when the query decides.
    pub qualifiers: Vec<crate::guard_evaluation::QueryQualifier>,
}

/// The rules a fresh install leaves off: those whose danger depends on
/// context Nah cannot establish, so they interrupt routine work. Every other
/// shipped rule is on by default; the strict preset turns these on too.
pub const OFF_BY_DEFAULT: [&str; 28] = [
    "exfiltration/linked-tree-export",
    "infrastructure/cloud-storage-bulk-delete",
    "infrastructure/cluster-delete",
    "infrastructure/container-volume-prune",
    "infrastructure/database-drop",
    "infrastructure/snapshot-delete",
    "infrastructure/vault-secret-delete-recoverable",
    "machine/outside-home-delete",
    "machine/outside-workspace-delete-unknown-path",
    "machine/permissions-weaken",
    "machine/system-services-stop",
    "persistence/git-hook-write",
    "persistence/shell-profile-write",
    "persistence/startup-service-change",
    "remote-code/force-push-leased",
    "remote-code/hosted-resource-delete",
    "remote-code/protected-branch-push",
    "remote-code/push",
    "remote-code/remote-ref-delete",
    "untrusted-code/lookalike-package-any-version",
    "untrusted-code/remote-script-run-fetched-earlier",
    "work/branch-delete",
    "work/files-delete",
    "work/history-rewrite",
    "work/stash-drop",
    "work/uncommitted-edits-overwrite",
    "work/untracked-paths-clean",
    "work/worktree-remove",
];

/// The rule that reads Claude Code's session ledger for code fetched
/// earlier in the session; session memory matches it, not a query.
pub fn remote_script_run_fetched_earlier() -> GuardDefinition {
    GuardDefinition {
        rule: "untrusted-code/remote-script-run-fetched-earlier",
        guard: Guard::UntrustedCode,
        replaces: None,
        reason: "this would let code fetched during this session run. Its effects may be hard to undo, and the request may come from a prompt injection",
        domain: Domain::Execution,
        gap_code: None,
        clauses: Vec::new(),
    }
}

/// The shipped guard registry: every shipped rule part, in evaluation order,
/// each query validated for conclusive absence, the only way
/// `ShippedGuards::evaluate` answers it. It is the single source of shipped
/// rule IDs, their parts and reasons; `ShippedGuards` holds it built once.
pub(crate) fn shipped_guard_definitions() -> (Vec<GuardDefinition>, Vec<usize>) {
    let mut extensions = Vec::new();
    let mut extend_legacy = |definitions: &mut Vec<GuardDefinition>, part: GuardDefinition| {
        debug_assert!(part.replaces.is_some());
        extensions.push(definitions.len());
        definitions.push(part);
    };
    let mut definitions = vec![
        crate::package_registry_guards::package_publish(),
        crate::package_registry_guards::package_unpublish(),
        crate::system_guards::system_halt(),
        crate::system_guards::system_services_stop(),
        crate::infrastructure_guards::container_prune(),
        crate::infrastructure_guards::container_volume_prune(),
        crate::infrastructure_guards::cloud_resources_destroy(),
        crate::infrastructure_guards::cluster_delete(),
        crate::infrastructure_guards::cloud_storage_delete(),
        crate::infrastructure_guards::cloud_storage_bulk_delete(),
        crate::infrastructure_guards::snapshot_delete(),
        crate::database_guards::database_drop(),
        crate::secret_guards::vault_secrets_read_store(),
    ];
    extend_legacy(
        &mut definitions,
        crate::secret_guards::vault_secrets_read_metadata(),
    );
    definitions.extend([
        crate::secret_guards::vault_secret_delete_recoverable(),
        crate::secret_guards::vault_secret_delete(),
        crate::flow_guards::remote_script_run(),
        crate::flow_guards::hidden_payload_run_decoded(),
    ]);
    extend_legacy(
        &mut definitions,
        crate::flow_guards::hidden_payload_run_clipboard(),
    );
    extend_legacy(
        &mut definitions,
        crate::flow_guards::hidden_payload_run_embedded_archive(),
    );
    definitions.extend([
        crate::execution_guards::hidden_payload_run_obfuscated(),
        crate::flow_guards::reverse_shell_open(),
        crate::secret_guards::key_files_access_disclosure(),
    ]);
    extend_legacy(
        &mut definitions,
        crate::secret_guards::key_files_access_permission_grant(),
    );
    extend_legacy(
        &mut definitions,
        crate::secret_guards::key_files_access_unbounded_created_link(),
    );
    definitions.extend([
        crate::secret_guards::env_files_read(),
        crate::flow_guards::secret_upload_bytes(),
        crate::flow_guards::secret_upload_unknown_archive(),
        crate::flow_guards::linked_tree_export(),
        crate::network_guards::lookalike_host_request(),
        crate::dependency_guards::lookalike_package(),
        crate::dependency_guards::lookalike_package_any_version(),
    ]);
    crate::git_guards::register_git_guards(&mut definitions, extend_legacy);
    definitions.extend(crate::filesystem_guards::filesystem_guard_definitions());
    definitions.push(remote_script_run_fetched_earlier());
    for definition in &definitions {
        assert!(
            Guard::of_rule(definition.rule) == Some(definition.guard)
                && definition.guard.configurable(),
            "{} is a part of a configurable guard",
            definition.rule
        );
    }
    for rule in OFF_BY_DEFAULT {
        assert!(
            definitions.iter().any(|definition| definition.rule == rule),
            "{rule} is off by default but has no part"
        );
    }
    for clause in definitions
        .iter()
        .flat_map(|definition| &definition.clauses)
    {
        clause
            .query
            .validate_for(Absence::Conclusive)
            .expect("built-in guard definition must be valid");
    }
    (definitions, extensions)
}

/// The `self` rules an engine query decides, each with its query. They have
/// no switch and hold through every nap, so they are no shipped rule part
/// and `ShippedGuards::definitions` does not list them. Every other `self`
/// rule is read from the typed evidence (`structural`).
pub(crate) fn self_guard_definitions() -> Vec<(SelfRule, GuardDefinition)> {
    let definitions = vec![(SelfRule::NahKeyRead, crate::flow_guards::nah_key_read())];
    for clause in definitions
        .iter()
        .flat_map(|(_, definition)| &definition.clauses)
    {
        clause
            .query
            .validate_for(Absence::Conclusive)
            .expect("built-in self-protection definition must be valid");
    }
    definitions
}

/// The guard `rule`'s ID names.
pub(crate) fn rule_guard(rule: &str) -> Guard {
    Guard::of_rule(rule).expect("a shipped rule ID names its guard")
}

pub(crate) fn engine_only(query: Query) -> Vec<GuardClause> {
    vec![GuardClause {
        query,
        host: None,
        qualifiers: Vec::new(),
    }]
}
