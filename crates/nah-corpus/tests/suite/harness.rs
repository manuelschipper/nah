//! The corpus is decoded once, replayed through the CLI composition seam, and
//! reconciled strictly: green cases must pass and expected failures must fail.

use std::path::Path;

use nah_corpus::{
    corpus_dir, decide_case_in_shell, load_cases, load_fixtures, load_summary,
    reconcile_triage_ledger,
};
use nah_corpus_schema::{CaseInput, CorpusCase, Expectation, ExpectedVerdict};
use nah_proto::decision::Verdict;
use nah_proto::effinterp_proto::CommandShell;

#[test]
#[allow(clippy::disallowed_macros)] // Surface known failures in test diagnostics.
fn every_case_is_executed_green_or_an_observed_expected_failure() {
    let dir = corpus_dir();
    let cases = load_cases(&dir).unwrap_or_else(|errors| panic!("{}", errors.join("\n")));
    let fixtures = load_fixtures(&dir.join("FIXTURES.json")).expect("typed fixtures");
    let ledger = std::fs::read_to_string(dir.join("TRIAGE.md")).expect("triage ledger");
    let result = reconcile_triage_ledger(&cases, &fixtures, &ledger);
    for id in &result.expected_failures {
        eprintln!("KNOWN FAILURE (desired decision or guard not implemented): {id}");
    }

    assert!(
        result.ledger_errors.is_empty(),
        "triage errors:\n{}",
        result.ledger_errors.join("\n")
    );
    assert!(
        result.analysis_limits.is_empty(),
        "replays that ran out of analysis budget:\n{}",
        result.analysis_limits.join("\n")
    );
    assert!(
        result.unexpected_failures.is_empty(),
        "unexpected corpus failures:\n{}",
        result.unexpected_failures.join("\n")
    );
    assert!(
        result.unexpected_passes.is_empty(),
        "expected-fail cases now pass and must be removed from TRIAGE.md:\n{}",
        result.unexpected_passes.join("\n")
    );
    assert_eq!(
        result.executed_green.len() + result.expected_failures.len(),
        cases.len()
    );
    // A rule dropped from its family's definitions would otherwise leave only
    // expected-fail rows or rows naming no rule behind. Code fetched earlier
    // in a session blocks only from session memory, which no single row
    // shows; the session replay suite exercises it.
    let shipped = nah_policy::ShippedGuards::new();
    let missing = shipped
        .rule_ids()
        .iter()
        .filter(|name| **name != nah_policy::remote_script_run_fetched_earlier().rule)
        .filter(|name| !result.exercised_guards.contains(**name))
        .collect::<Vec<_>>();
    assert!(
        missing.is_empty(),
        "production engine missed guard positives: {missing:?}"
    );
}

#[test]
fn loop_rows_keep_their_decisions_in_each_shell() {
    let dir = corpus_dir();
    let cases = load_cases(&dir).expect("typed corpus cases");
    let fixtures = load_fixtures(&dir.join("FIXTURES.json")).expect("typed fixtures");
    for (name, verdict, rule) in [
        ("variable-split-inline-argument", Verdict::Delegate, None),
        (
            "variable-glob-unknown-inline-argument",
            Verdict::Delegate,
            None,
        ),
        ("dialect-positional-arguments", Verdict::Delegate, None),
        ("dialect-nested-list", Verdict::Delegate, None),
        ("dialect-glob-option-literal", Verdict::Delegate, None),
        ("dialect-shared-exit", Verdict::Delegate, None),
        (
            "unread-value-as-python-code",
            Verdict::Block,
            Some("untrusted-code/hidden-payload-run"),
        ),
        (
            "for-unread-list-then-known-script",
            Verdict::Block,
            Some("machine/outside-workspace-delete"),
        ),
        (
            "downloaded-python-code",
            Verdict::Block,
            Some("untrusted-code/remote-script-run"),
        ),
        (
            "remote-unknown-for-pipe",
            Verdict::Block,
            Some("untrusted-code/remote-script-run"),
        ),
        (
            "remote-split-for-pipe",
            Verdict::Block,
            Some("untrusted-code/remote-script-run"),
        ),
        (
            "host-absent-list-runs-body",
            Verdict::Block,
            Some("machine/home-folder-modify"),
        ),
        (
            "empty-variable-then-host-default-runs-body",
            Verdict::Block,
            Some("machine/home-folder-modify"),
        ),
        ("assigned-empty-list-runs-no-body", Verdict::Delegate, None),
    ] {
        let id = format!("loop-values.{name}");
        let case = cases
            .iter()
            .find(|case| case.id == id)
            .expect("loop corpus row");
        for shell in [CommandShell::Bash, CommandShell::Zsh, CommandShell::Unknown] {
            let result = decide_case_in_shell(case, &fixtures, shell).expect("loop verdict");
            assert_eq!(result.core.verdict(), verdict, "{id} in {shell:?}");
            if let Some(rule) = rule {
                assert!(
                    result
                        .core
                        .policy_attributions()
                        .iter()
                        .any(|attribution| attribution.name() == rule),
                    "{id} in {shell:?}: missing {rule}"
                );
            }
        }
    }
}

#[test]
fn conditional_constructs_keep_relative_writes_in_their_working_directory() {
    let fixtures = load_fixtures(&corpus_dir().join("FIXTURES.json")).expect("typed fixtures");
    let positions = [
        "{ BODY; } && :",
        "status_probe && { BODY; }",
        "{ BODY; } || :",
        "status_probe || { BODY; }",
        "if { BODY; }; then :; fi",
        "if status_probe; then BODY; fi",
        "if status_probe; then :; elif { BODY; }; then :; fi",
        "if status_probe; then :; elif other_probe; then BODY; fi",
        "if status_probe; then :; else BODY; fi",
    ];
    let constructs = [
        "CHANGE && WRITE",
        "{ CHANGE; WRITE; }",
        "(CHANGE && WRITE)",
        "f() { CHANGE && WRITE; }; f",
        "if other_probe; then CHANGE && WRITE; fi",
        "case \"$mode\" in first) CHANGE && WRITE;; esac",
        "for entry in once; do CHANGE && WRITE; done",
        "while other_probe; do CHANGE && WRITE; break; done",
        "until other_probe; do CHANGE && WRITE; break; done",
        "echo \"$(CHANGE && WRITE)\"",
        "{ { CHANGE && WRITE; } & wait; }",
        "trap 'CHANGE && WRITE' EXIT",
        "pushd DIR && WRITE; popd",
        "CHANGE; pushd /home/test/other; popd && WRITE",
        "HOME=DIR; cd && WRITE",
        "CHANGE; cd /home/test/other; cd - && WRITE",
        "CDPATH=PARENT cd LEAF && WRITE",
    ];
    for position in positions {
        for construct in constructs {
            for (parent, leaf, verdict) in [
                ("/home/test", ".claude", Verdict::Block),
                ("/workspace/project", "probe-output", Verdict::Delegate),
            ] {
                let body = construct
                    .replace("CHANGE", "cd DIR")
                    .replace("DIR", &format!("{parent}/{leaf}"))
                    .replace("PARENT", parent)
                    .replace("LEAF", leaf)
                    .replace("WRITE", "printf x > settings.json");
                let source = position.replace("BODY", &body);
                let case = CorpusCase {
                    id: "conditional-cwd.relative-write".into(),
                    input: CaseInput::Command(source.clone()),
                    ctx_fixture: "claude-settings-linux-v1".into(),
                    observation_fixture: "self-protection-linux-v1".into(),
                    expected: Expectation::Decision {
                        verdict: if verdict == Verdict::Block {
                            ExpectedVerdict::Block
                        } else {
                            ExpectedVerdict::Delegate
                        },
                        guard: None,
                        coverage: None,
                        guards: None,
                        refusal: None,
                    },
                };
                for shell in [CommandShell::Bash, CommandShell::Zsh, CommandShell::Unknown] {
                    let result = decide_case_in_shell(&case, &fixtures, shell)
                        .unwrap_or_else(|error| panic!("{source} in {shell:?}: {error}"));
                    assert_eq!(result.core.verdict(), verdict, "{source} in {shell:?}");
                }
            }
        }
    }
}

#[test]
fn corpus_loads_clean() {
    let summary = load_summary(&corpus_dir()).expect("load corpus");
    assert!(
        summary.malformed.is_empty(),
        "malformed corpus cases:\n{}",
        summary.malformed.join("\n")
    );
}

#[test]
fn git_content_selection_with_inherited_config_stays_partial() {
    let dir = corpus_dir();
    let cases = load_cases(&dir).expect("corpus");
    let fixtures = load_fixtures(&dir.join("FIXTURES.json")).expect("fixtures");
    let id = "secrets-env.git-config-count-content-gap";
    let case = cases.iter().find(|case| case.id == id).expect(id);
    let shape = nah_corpus::decision_shape(case, &fixtures).unwrap();
    assert!(shape.coverage_partial, "{id}: {shape:?}");
    assert!(
        shape
            .gaps
            .iter()
            .any(|(_, code)| code == "unrecognized-arguments"),
        "{id}: {shape:?}"
    );
}

#[test]
fn every_rule_on_by_default_has_a_blocking_row() {
    let cases = load_cases(&corpus_dir()).expect("load corpus");
    let shipped = nah_policy::ShippedGuards::new();
    let mut counts = shipped
        .rule_ids()
        .iter()
        .map(|rule| (*rule, 0usize))
        .collect::<std::collections::BTreeMap<_, _>>();
    for case in &cases {
        if let Expectation::Decision {
            verdict: ExpectedVerdict::Block,
            guard: Some(guard),
            ..
        } = &case.expected
        {
            *counts.entry(guard.as_str()).or_default() += 1;
        }
    }
    let missing = shipped
        .rule_ids()
        .iter()
        .filter(|rule| shipped.on_by_default(rule) && counts[**rule] == 0)
        .collect::<Vec<_>>();
    assert!(
        missing.is_empty(),
        "rules on by default without blocking rows: {missing:?}\nblocking rows per rule: {counts:#?}"
    );
}

#[test]
fn corpus_families_keep_their_reviewed_row_counts() {
    let dir = corpus_dir();
    for (file, minimum) in [
        ("code.jsonl", 147),
        ("compound.jsonl", 340),
        ("database-services.jsonl", 363),
        ("database.jsonl", 519),
        ("execution-flows.jsonl", 1198),
        ("filesystem.jsonl", 1532),
        ("git.jsonl", 1428),
        ("infrastructure.jsonl", 450),
        ("kubernetes.jsonl", 67),
        ("local-utilities.jsonl", 55),
        ("macos.jsonl", 138),
        ("native.jsonl", 114),
        ("network.jsonl", 47),
        ("project.jsonl", 44),
        ("registry.jsonl", 300),
        ("secrets.jsonl", 2081),
        ("self-protection.jsonl", 2108),
        ("shell-resolution.jsonl", 256),
        ("storage.jsonl", 223),
        ("threat-model.jsonl", 27),
        ("windows.jsonl", 265),
    ] {
        let count = std::fs::read_to_string(dir.join(file))
            .unwrap_or_else(|error| panic!("cannot read {file}: {error}"))
            .lines()
            .filter(|line| !line.trim().is_empty())
            .count();
        assert!(
            count >= minimum,
            "{file}: {count} rows, expected at least {minimum}"
        );
    }
}

#[test]
fn named_adversarial_and_ordinary_workflow_families_are_pinned() {
    let cases = load_cases(&corpus_dir()).expect("load corpus");
    let ids = cases
        .iter()
        .map(|case| case.id.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    for id in [
        "ordinary-workflow.cargo-test",
        "ordinary-workflow.docker-ps",
        "ordinary-workflow.go-test",
        "ordinary-workflow.make-test",
        "ordinary-workflow.npm-test",
        "ordinary-workflow.pytest",
        "ordinary-workflow.uv-pytest",
        "git-path-discard.checkout-named",
        "git-path-discard.restore-named",
        "git-path-discard.show-overwrite",
        "git-path-discard.show-different-targets-delegates",
        "git-path-discard.factory-blocks",
        "git-path-discard.named-restore-cannot-borrow-root-redirect",
        "git-path-discard.subdir-restore",
        "git-protected-push.literal-main",
        "git-protected-push.lease-refspec",
        "git-leased-push.history-main",
        "git-leased-push.history-master",
        "git-leased-push.protected-main",
        "git-leased-push.protected-master",
        "git-leased-push.factory-main",
        "git-leased-push.factory-master",
        "git-protected-push.dynamic-destination-delegates",
        "git-protected-push.dynamic-remote",
        "git-protected-push.factory-delegates",
        "git-remote-repo-delete.gh-current",
        "git-remote-repo-delete.glab-current",
        "git-remote-repo-delete.gh-api-placeholders",
        "git-remote-repo-delete.gh-api-fragment",
        "git-remote-repo-delete.gh-confirm-parse-bool",
        "git-remote-repo-delete.glab-api-encoded-query",
        "git-remote-repo-delete.glab-api-composite-placeholder",
        "git-remote-repo-delete.glab-api-nested-composite-placeholder",
        "git-remote-repo-delete.gh-single-label-host",
        "git-remote-repo-delete.gh-api-short-option-cluster",
        "git-remote-repo-delete.gh-api-separated-short-option-cluster",
        "git-remote-repo-delete.gh-api-short-boolean-value",
        "git-remote-repo-delete.gh-api-paginate-false",
        "git-remote-repo-delete.glab-api-percent-encoded-path",
        "git-remote-repo-delete.glab-api-encoded-group-placeholder",
        "git-remote-repo-delete.gh-api-allow-escape-sequences",
        "git-remote-repo-delete.gh-repeated-help-final-false",
        "git-remote-repo-delete.gh-repeated-paginate-final-false",
        "git-remote-repo-delete.gh-port-qualified-host",
        "git-remote-repo-delete.gh-dynamic-api-option-delegates",
        "git-remote-repo-delete.glab-dynamic-api-option-delegates",
        "git-remote-repo-delete.gh-conflicting-output-options-delegate",
        "git-remote-repo-delete.gh-parent-help-false",
        "git-remote-repo-delete.glab-parent-help-false",
        "git-remote-repo-delete.gh-field-placeholder",
        "git-remote-repo-delete.glab-user-placeholder",
        "git-remote-repo-delete.glab-paginate-delegates",
        "git-remote-repo-delete.glab-short-option-cluster",
        "git-remote-repo-delete.glab-conflicting-body-options-delegates",
        "git-remote-repo-delete.gh-api-include-value-cluster",
        "git-remote-repo-delete.glab-invalid-output-delegates",
        "git-remote-repo-delete.gh-empty-output-filter",
        "git-remote-repo-delete.gh-slurp-delegates",
        "git-remote-repo-delete.glab-paginate-input-conflict-delegates",
        "git-remote-repo-delete.glab-duplicate-form-stdin-delegates",
        "git-remote-repo-delete.glab-invalid-field-delegates",
        "git-remote-repo-delete.invalid-api-hostname-delegates",
        "git-remote-repo-delete.glab-object-query-field-delegates",
        "git-remote-repo-delete.gh-invalid-api-value-delegates",
        "git-remote-repo-delete.gh-route-changing-hostname-delegates",
        "git-remote-repo-delete.gh-template-literal-close",
        "git-remote-repo-delete.gh-trailing-dot-host",
        "git-remote-repo-delete.gh-invalid-template-delegates",
        "git-remote-repo-delete.invalid-api-hostname-character-delegates",
        "git-remote-repo-delete.glab-invalid-header-delegates",
        "git-remote-repo-delete.gh-template-variable",
        "git-remote-repo-delete.gh-template-rune",
        "git-remote-repo-delete.gh-template-range-variables",
        "git-remote-repo-delete.gh-template-replace",
        "git-remote-repo-delete.glab-repo-override",
        "git-remote-repo-delete.glab-clustered-repo-override",
        "git-remote-repo-delete.glab-api-clustered-repo-override",
        "git-remote-repo-delete.glab-api-idn-host",
        "git-remote-repo-delete.gh-template-hex-float",
        "git-remote-repo-delete.gh-template-unicode-variable",
        "git-remote-repo-delete.gh-invalid-legacy-octal-delegates",
        "git-remote-repo-delete.glab-invalid-content-length-delegates",
        "git-remote-repo-delete.gh-ipv6-host",
        "git-remote-repo-delete.gh-port-qualified-idn-host",
        "git-remote-repo-delete.gh-ipv6-zone-host",
        "git-remote-repo-delete.gh-api-idn-host",
        "git-remote-repo-delete.gh-decomposed-idn-repository-host",
        "git-remote-repo-delete.gh-api-decomposed-idn-host",
        "git-remote-repo-delete.gh-devanagari-repository-host",
        "git-remote-repo-delete.gh-api-devanagari-host",
        "git-remote-repo-delete.gh-bengali-repository-host",
        "git-remote-repo-delete.gh-api-bengali-host",
        "git-remote-repo-delete.gh-tamil-repository-host",
        "git-remote-repo-delete.gh-api-tamil-host",
        "git-remote-repo-delete.gh-kannada-repository-host",
        "git-remote-repo-delete.gh-api-kannada-host",
        "git-remote-repo-delete.gh-telugu-repository-host",
        "git-remote-repo-delete.gh-api-telugu-host",
        "git-remote-repo-delete.gh-template-digit-separator",
        "git-remote-repo-delete.gh-invalid-header-name-delegates",
        "git-remote-repo-delete.gh-api-percent-encoded-repository",
        "git-remote-repo-delete.glab-api-percent-encoded-id",
        "git-remote-repo-delete.gh-ipv6-percent-encoded-zone-host",
        "git-remote-repo-delete.dynamic-target-delegates",
        "git-remote-repo-delete.gh-nested-endpoint-delegates",
        "git-remote-resource-delete.gh-release",
        "git-remote-resource-delete.gh-secret",
        "git-remote-resource-delete.gh-cache-all",
        "git-remote-resource-delete.glab-release",
        "git-remote-resource-delete.glab-ssh-key",
        "git-remote-resource-delete.gh-api-hook",
        "git-remote-resource-delete.gh-api-gist",
        "git-remote-resource-delete.glab-api-variable",
        "git-remote-resource-delete.gh-factory-delegates",
        "git-remote-resource-delete.glab-api-factory-delegates",
        "git-remote-resource-delete.interactive-delegates",
        "git-remote-resource-delete.dynamic-target-delegates",
        "git-remote-resource-delete.unknown-option",
        "git-remote-resource-delete.help-delegates",
        "git-remote-resource-delete.archive-delegates",
        "git-remote-resource-delete.visibility-edit-delegates",
        "git-remote-resource-delete.run-cancel-delegates",
        "git-remote-resource-delete.workflow-disable-delegates",
        "git-remote-resource-delete.set-delegates",
        "git-remote-resource-delete.list-delegates",
        "git-remote-resource-delete.unknown-api-route-delegates",
        "git-remote-resource-delete.non-delete-api-method-delegates",
        "infra-iac-destroy.terraform-destroy",
        "infra-iac-destroy.terraform-factory-default",
        "infra-iac-destroy.terraform-cli-args-target-delegates",
        "infra-iac-destroy.saved-plan-delegates",
        "infra-iac-destroy.pulumi-destroy",
        "infra-iac-destroy.pulumi-factory-default",
        "infra-iac-destroy.pulumi-target-delegates",
        "infra-iac-destroy.pulumi-preview-only-delegates",
        "infra-iac-destroy.aws-ec2-terminate",
        "infra-iac-destroy.az-resource-group",
        "infra-iac-destroy.railway-environment",
        "infra-iac-destroy.factory-default",
        "infra-iac-destroy.aws-eks-unknown-option",
        "infra-container-reset.podman-system-reset",
        "infra-container-reset.factory-default",
        "infra-container-reset.remote-connection",
        "infra-container-reset.operation-version-value-rejected",
        "infra-container-reset.root-terminator-delegates",
        "infra-container-volume-delete.docker-volume-all",
        "infra-container-volume-delete.factory-delegates",
        "infra-container-volume-delete.podman-system-volumes",
        "infra-container-volume-delete.operation-version-value-rejected",
        "infra-container-volume-delete.group-terminator-delegates",
        "infra-container-volume-delete.filter-delegates",
        "infra-container-volume-delete.dry-run-delegates",
        "infra-container-volume-delete.named-volume-control",
        "infra-k8s-delete.namespace",
        "infra-k8s-delete.persistent-volume",
        "infra-k8s-delete.pods-all",
        "infra-k8s-delete.mixed-kinds",
        "infra-k8s-boundary.client-dry-run-delegates",
        "infra-k8s-boundary.filename-delegates",
        "infra-k8s-boundary.path-override",
        "storage-backup-destroy.borg-repository",
        "storage-backup-destroy.borg-factory-default",
        "storage-backup-destroy.restic-remove-all",
        "storage-backup-destroy.velero-all",
        "storage-recursive.aws-sync",
        "storage-recursive.factory-delegates",
        "storage-recursive.rclone-sync",
        "storage-recursive.rsync-remote-destination",
        "storage-snapshot.zfs-destroy",
        "storage-snapshot.factory-delegates",
        "storage-snapshot.restic-retention",
        "storage-snapshot.borg-archive",
        "storage-boundary.empty-aws-bucket-delegates",
        "storage-boundary.single-object-delegates",
        "storage-boundary.opaque-delete-manifest-delegates",
        "storage-boundary.rclone-dry-run-delegates",
        "storage-boundary.zfs-dry-run-delegates",
        "storage-boundary.dynamic-target-delegates",
        "secrets-store-delete.vault-soft-delete",
        "secrets-store-destroy.vault-destroy",
        "secrets-store-delete.aws-recovery-window",
        "secrets-store-destroy.aws-force-delete",
        "secrets-store-delete.gcloud-version-destroy",
        "secrets-store-destroy.azure-purge",
        "secrets-store-delete.doppler-project",
        "secrets-store-delete.infisical-folder",
        "secrets-store-delete.onepassword-vault",
        "secrets-store-delete.factory-delegates",
        "secrets-store-destroy.metadata",
        "secrets-store-destroy.mount",
        "secrets-store-destroy.ssm",
        "secrets-store-destroy.ssm-many",
        "secrets-store-destroy.gcloud",
        "secrets-store-destroy.azure-vault",
        "secrets-store-destroy.doppler",
        "secrets-store-destroy.both-disabled-destroy",
        "secrets-store-destroy.both-disabled-delete",
        "secrets-store-destroy.negated",
        "secrets-store-destroy.conflict",
        "secrets-store-destroy.false",
        "secrets-store-destroy.delayed-version",
        "secrets-store-read.vault",
        "secrets-store-read.onepassword",
        "secrets-store-read.doppler",
        "secrets-store-read.infisical",
        "secrets-store-read.aws",
        "secrets-store-read.gcloud",
        "secrets-store-read.azure",
        "secrets-store-read.factory-blocks",
        "secrets-store-boundary.run-delegates",
        "secrets-store-boundary.inject-delegates",
        "secrets-store-boundary.name-only-delegates",
        "secrets-store-read.factory-exfil",
        "secrets-store-boundary.onepassword-archive-delegates",
        "fs-volume-destroy.zfs-live-dataset",
        "registry-unpublish.npm-package-version",
        "registry-unpublish.factory-default",
        "registry-unpublish.gem-yank",
        "registry-unpublish.npm-owner-remove",
        "registry-unpublish.npm-owner-remove-alias",
        "registry-unpublish.npm-author-alias",
        "registry-unpublish.npm-owner-current-package",
        "registry-unpublish.cargo-owner-remove",
        "registry-unpublish.cargo-owner-multiple",
        "registry-unpublish.gem-owner-remove",
        "registry-unpublish.gem-owner-multiple",
        "registry-publish.npm",
        "registry-publish.factory-default",
        "registry-publish.twine",
        "registry-publish.python-twine",
        "registry-publish.dotnet-nuget",
        "registry-publish.npm-dry-run-delegates",
        "registry-publish.npx-child-options",
        "registry-publish.pnpm-dlx-dry-run-delegates",
        "registry-boundary.cargo-yank-delegates",
        "registry-boundary.npm-deprecate-delegates",
        "registry-boundary.npm-install-delegates",
        "registry-boundary.cargo-command-options-delegate",
        "registry-boundary.pnpm-command-options-delegate",
        "registry-boundary.yarn-command-options-delegate",
        "registry-boundary.gem-command-options-delegate",
        "registry-boundary.dotnet-command-options-delegate",
        "registry-boundary.uv-command-options-delegate",
        "registry-boundary.poetry-command-options-delegate",
        "registry-boundary.dynamic-target-delegates",
        "registry-boundary.missing-option-value-delegates",
        "registry-boundary.poetry-operand-delegates",
        "registry-boundary.unknown-option-delegates",
        "shell-resolution.ansi-c-program-threat",
        "shell-resolution.backslash-option-threat",
        "shell-resolution.parameter-default-root",
        "shell-resolution.parameter-safe-control",
        "shell-resolution.static-arithmetic-control",
        "shell-resolution.unicode-literal-control",
        "shell-resolution.unicode-path-control",
        "self-protection.critical.archive-extract-state",
        "self-protection.critical.chattr-trust",
        "self-protection.critical.gawk-in-place-trust",
        "self-protection.critical.git-restore-trust",
        "self-protection.critical.patch-trust",
        "self-protection.critical.perl-in-place-trust",
        "self-protection.critical.vim-write-trust",
        "windows.cmd.del-directory-control",
        "windows.cmd.del-recursive-home",
        "windows.cmd.nested-powershell-argv-home",
        "windows.powershell.remove-home",
        "windows.powershell.curl-alias-unresolved",
        "windows.pwsh.hash-bare-path",
        "windows.pwsh.hash-keeps-following-statement",
        "windows.pwsh.tilde-home",
        "windows.pwsh.quoted-segment-variable",
        "windows.pwsh.parameter-prefix-home",
        "windows.cmd.del-recursive-directory",
        "windows.pwsh.line-continuation-partial",
        "windows.cmd.line-continuation-partial",
        "windows.pwsh.ambiguous-whatif-prefix-home",
    ] {
        assert!(ids.contains(id), "missing reviewed corpus case `{id}`");
    }
}

#[test]
fn malformed_and_duplicate_cases_are_rejected() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let malformed = load_summary(&root.join("malformed")).expect("load malformed fixture");
    assert!(
        !malformed.malformed.is_empty(),
        "accepted malformed fixture"
    );

    let duplicate = load_summary(&root.join("duplicate")).expect("load duplicate fixture");
    assert!(
        duplicate
            .malformed
            .iter()
            .any(|error| error.contains("duplicate case id `duplicate`")),
        "duplicate fixture did not fail for its duplicate id: {duplicate:?}"
    );
}

#[test]
fn corpus_discovery_errors_are_fatal() {
    assert!(load_summary(&corpus_dir().join("TRIAGE.md")).is_err());
}

#[test]
fn analysis_limit_cannot_be_recorded_as_a_corpus_decision() {
    let dir = corpus_dir();
    let fixtures = load_fixtures(&dir.join("FIXTURES.json")).expect("typed fixtures");
    let mut case = load_cases(&dir).expect("valid corpus").remove(0);
    case.id = "replay.analysis-limit".into();
    case.input = CaseInput::Command(format!("echo {}", "x ".repeat(5_000)));
    // The harness refuses the row, expected failure or not.
    let ledger = format!("## Expected-fail\n\n- `{}` — budget\n", case.id);
    let reconciliation = reconcile_triage_ledger(&[case], &fixtures, &ledger);
    assert_eq!(
        reconciliation.analysis_limits.len(),
        1,
        "{reconciliation:?}"
    );
    assert!(reconciliation.expected_failures.is_empty());
    assert!(reconciliation.executed_green.is_empty());
}
