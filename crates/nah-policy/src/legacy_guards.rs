//! The frozen table of nah 1.x's 48 shipped guards and their 1.x factory
//! defaults. Each rule part's `replaces` names one of them. Only the 1.x
//! import and the CLI's error for a 1.x name read it; nothing else reads 1.x
//! names.

/// Every 1.x shipped guard, by name, with whether 1.x shipped it on.
pub const LEGACY_GUARDS: [(&str, bool); 48] = [
    ("db-destroy", false),
    ("exec-decoded", true),
    ("exec-network-shell", true),
    ("exec-obfuscated", true),
    ("exec-remote", true),
    ("fs-auth-identity", true),
    ("fs-forkbomb", true),
    ("fs-home", true),
    ("fs-outside-workspace-delete", false),
    ("fs-permission-weaken", false),
    ("fs-project-root", true),
    ("fs-raw-device", true),
    ("fs-shell-profile", false),
    ("fs-startup-management", false),
    ("fs-startup-persistence", true),
    ("fs-system-tree", true),
    ("fs-volume-destroy", true),
    ("git-clean-force", true),
    ("git-force-push", true),
    ("git-hard-reset", true),
    ("git-history-rewrite", false),
    ("git-metadata", true),
    ("git-path-discard", false),
    ("git-protected-push", false),
    ("git-recovery-destroy", true),
    ("git-ref-delete", false),
    ("git-remote-repo-delete", true),
    ("git-remote-resource-delete", false),
    ("git-rewrite-force", true),
    ("git-worktree-discard", true),
    ("infra-container-reset", true),
    ("infra-container-volume-delete", false),
    ("infra-iac-destroy", false),
    ("infra-k8s-delete", false),
    ("net-lookalike-host", true),
    ("registry-publish", false),
    ("registry-unpublish", true),
    ("secrets-credentials", true),
    ("secrets-env", true),
    ("secrets-exfil", true),
    ("secrets-store-delete", false),
    ("secrets-store-destroy", true),
    ("secrets-store-read", true),
    ("storage-backup-destroy", true),
    ("storage-recursive-delete", false),
    ("storage-snapshot-delete", false),
    ("sys-power", true),
    ("sys-service-stop", false),
];

#[cfg(test)]
mod tests {
    use super::LEGACY_GUARDS;

    /// Rules and their 1.x counterparts whose default changes to on.
    /// For resolved recursive deletes outside the project, this protects
    /// paths under the observed home.
    const INTENDED_DEFAULT_CHANGES: [(&str, &str); 4] = [
        (
            "infrastructure/cloud-resources-destroy",
            "infra-iac-destroy",
        ),
        (
            "machine/outside-workspace-delete",
            "fs-outside-workspace-delete",
        ),
        ("persistence/setuid-setgid", "fs-permission-weaken"),
        ("remote-code/package-publish", "registry-publish"),
    ];

    /// Rules new in 2.0 whose part with no 1.x guard is on by default.
    const NEW_ON_BY_DEFAULT: [&str; 3] = [
        "exfiltration/new-remote-push",
        "persistence/privileged-command-shadow",
        "untrusted-code/lookalike-package",
    ];

    /// Each 1.x guard became at least one part, and a part's rule is on by
    /// default exactly when its 1.x guard shipped on, so a fresh install
    /// keeps the 1.x factory posture, except for the intended default
    /// change. A part new in 2.0 belongs to a rule that is off by default,
    /// so it changes no 1.x decision either, except in the rules
    /// `NEW_ON_BY_DEFAULT` names.
    #[test]
    fn every_part_replaces_a_legacy_guard_at_its_factory_default() {
        let shipped = crate::ShippedGuards::new();
        let definitions = shipped.definitions();
        for definition in definitions {
            let on = shipped.on_by_default(definition.rule);
            let Some(replaces) = definition.replaces else {
                assert_eq!(
                    on,
                    NEW_ON_BY_DEFAULT.contains(&definition.rule),
                    "{}",
                    definition.rule
                );
                continue;
            };
            let (_, legacy_on) = LEGACY_GUARDS
                .iter()
                .find(|(name, _)| *name == replaces)
                .unwrap_or_else(|| panic!("{} replaces no 1.x guard", definition.rule));
            if INTENDED_DEFAULT_CHANGES.contains(&(definition.rule, replaces)) {
                assert!(!legacy_on && on, "{replaces} already shipped on");
                continue;
            }
            assert_eq!(
                on, *legacy_on,
                "{} part replacing {}",
                definition.rule, replaces
            );
        }
        for (name, _) in LEGACY_GUARDS {
            assert!(
                definitions
                    .iter()
                    .any(|definition| definition.replaces == Some(name)),
                "{name} has no part"
            );
        }
    }
}
