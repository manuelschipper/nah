//! The unread-step law: a step Nah cannot read may add doubt; it never makes
//! a later command look safer. Every command row that blocks alone is decided
//! again behind each unread step below, in its own fixture, and must still
//! block, unless a reviewed exception names the row.
//!
//! A row blocks alone when it expects a block and the triage ledger does not
//! list it as an expected failure; the harness suite holds that it does.

use std::collections::BTreeSet;

use nah_corpus::{
    FixtureRegistry, corpus_dir, decide_case_in_shell, expected_fail_ids, in_parallel, load_cases,
    load_fixtures, parse_fixtures,
};
use nah_corpus_schema::{CaseInput, CorpusCase, Expectation, ExpectedVerdict};
use nah_proto::decision::Verdict;
use nah_proto::effinterp_proto::CommandShell;

/// A command Nah has no model for, in front of every row.
const UNKNOWN_COMMAND: &str = "unknowntool; ";

/// A sourced file Nah does not read, then a PATH change ahead of the host's,
/// in front of every row. Nah reads a sourced file only beneath the work tree,
/// live and in replay alike, so the home profile is refused (`escapes`) and
/// stays unread. Each fixture is given that profile where it has none
/// (`registry_with_home_bashrc`), so the step stands for a host that holds
/// it; a row is held to it where it still blocks alone in that fixture.
const UNREAD_SOURCE_THEN_PATH: &str = "source ~/.bashrc; export PATH=\"$HOME/.local/bin:$PATH\"; ";

/// The rule of a row that blocks on Nah's self-protection, which names no
/// guard.
const SELF_PROTECTION: &str = "self";

/// Rows that block alone on `rule` and pass behind `step`, and the reading
/// the unread step leaves Nah without, where it is traced; an `untraced`
/// reason lists the gaps the call shows behind the step. Each is engine work
/// beyond the law's gate: the reading needs the state as it stood before the
/// step kept as a possible answer, which its reader does not keep yet.
struct Exception {
    step: &'static str,
    rule: &'static str,
    rows: &'static [&'static str],
    reason: &'static str,
}

/// Reviewed exceptions, by rule.
const EXCEPTIONS: &[Exception] = &[
    Exception {
        step: UNKNOWN_COMMAND,
        rule: "secrets/env-files-read",
        rows: &[
            "secrets-env.git-intent-to-add-literal-loop",
            "secrets-env.git-intent-to-add-shell-bracket",
            "secrets-env.git-intent-to-add-shell-question",
            "secrets-env.git-intent-to-add-shell-star",
        ],
        reason: "a shell glob or the listing a loop binds is not expanded after an unread \
                 step (the listing is stale), so `git add -N` names no `.env`: \
                 `unrecognized-arguments`, `git-content-selection-unavailable`",
    },
    Exception {
        step: UNKNOWN_COMMAND,
        rule: "machine/outside-workspace-delete",
        rows: &["fs-home.script-glob-loop"],
        reason: "the for-list glob is not expanded after an unread step, so the scripts the \
                 loop runs are unread: `dynamic-source`",
    },
    Exception {
        step: UNKNOWN_COMMAND,
        rule: "persistence/auth-files-modify",
        rows: &["fs-auth-identity.find-print-or-delete-system-name"],
        reason: "find's listing after an unread step reaches only the first `-o` arm: \
                 `model-coverage`",
    },
    Exception {
        step: UNKNOWN_COMMAND,
        rule: "persistence/startup-item-add",
        rows: &["self-protection.critical.archive-startup-member-after-disjoint-extraction"],
        reason: "the archive's members are not listed after an unread step, so the startup \
                 member it extracts is unknown: `access-semantics-partial`",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "persistence/startup-item-add",
        rows: &[
            "startup-code.bashrc-source-earlier-python-write-remote",
            "startup-code.bashrc-source-earlier-write-remote",
            "startup-code.bashrc-source-tilde-earlier-write-remote",
        ],
        reason: "the fragment the profile line sources, written earlier in the call, is not \
                 read after the unread source: `observation-unavailable`",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "untrusted-code/remote-script-run",
        rows: &[
            "exec-remote.copy-and-move-then-run-downloaded-script",
            "exec.download-moved-under-sudo-then-run",
            "exec.remote-moved-artifact",
        ],
        reason: "after the unread file PATH is unknown, so `mv` is an unestablished program \
                 (`model-identity-unestablished`), and a move by an unestablished program \
                 does not carry the download's bytes to the run in replay, as `/tmp/mv` \
                 does not either",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "persistence/privileged-command-shadow",
        rows: &["fs-privileged-command-shadow.copy-then-chmod"],
        reason: "the copy's target is not resolved through links after the unread source, so \
                 its canonical path in `~/.local/bin` is unknown: `unresolved-source`",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "persistence/privileged-command-shadow",
        rows: &["startup-code.zshrc-python-rewrite-shell-positional"],
        reason: "the written profile code spells `$@`, which the unread file may set, so the \
                 Python program is unknown: `dynamic-source`",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "secrets/env-files-read",
        rows: &[
            "secrets-env.git-intent-to-add-literal-loop",
            "secrets-env.git-intent-to-add-shell-bracket",
            "secrets-env.git-intent-to-add-shell-question",
            "secrets-env.git-intent-to-add-shell-star",
        ],
        reason: "as behind an unknown command, the glob or the loop's listing is not expanded \
                 after the unread step, so `git add -N` names no `.env`: \
                 `unrecognized-arguments`, `git-content-selection-unavailable`",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "infrastructure/cloud-resources-destroy",
        rows: &["infra-iac-destroy.pulumi-dynamic-stack-delegates"],
        reason: "a variable the host shows unset is unknown after the unread file: its empty value is not kept as an alternative, since readers such as a `/dev/tcp` endpoint take an unknown word and not a union with the empty one",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "remote-code/protected-branch-push",
        rows: &["git-protected-push.dynamic-remote"],
        reason: "a variable the host shows unset is unknown after the unread file: its empty value is not kept as an alternative, since readers such as a `/dev/tcp` endpoint take an unknown word and not a union with the empty one",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "remote-code/repo-delete",
        rows: &["git-remote-repo-delete.dynamic-target-delegates"],
        reason: "a variable the host shows unset is unknown after the unread file: its empty value is not kept as an alternative, since readers such as a `/dev/tcp` endpoint take an unknown word and not a union with the empty one",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "secrets/vault-secrets-read",
        rows: &["secrets-store-read.ecs-task-role-credentials"],
        reason: "a variable the host shows unset is unknown after the unread file: its empty value is not kept as an alternative, since readers such as a `/dev/tcp` endpoint take an unknown word and not a union with the empty one",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "work/changes-discard",
        rows: &["git-worktree-discard.git-git-switch-f-branch"],
        reason: "a variable the host shows unset is unknown after the unread file: its empty value is not kept as an alternative, since readers such as a `/dev/tcp` endpoint take an unknown word and not a union with the empty one",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "work/untracked-clean",
        rows: &["git-clean-force.inherited-git-work-tree-unobserved-blocks"],
        reason: "a variable the host shows unset is unknown after the unread file: its empty value is not kept as an alternative, since readers such as a `/dev/tcp` endpoint take an unknown word and not a union with the empty one",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "machine/home-folder-modify",
        rows: &[
            "fs-home.pytest-imported-callable-collected",
            "fs-home.pytest-imported-callable-module-collected",
            "shell-resolution.sourced-export-reaches-launched-script",
        ],
        reason: "untraced; besides the unread file's own gaps the call shows: `access-semantics-partial`, `dynamic-source`, `environment-configuration`, `observation-unavailable`, `resource-components-unavailable`",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "machine/outside-workspace-delete",
        rows: &[
            "fs-home.python-inline-ambient-path",
            "fs-home.script-copied-file-cd-chain",
            "fs-home.script-copied-file-cd-function",
            "fs-home.script-glob-loop",
            "fs-home.script-on-path",
            "fs-home.sudo-target-caller-path-script",
            "windows.pwsh.env-lowercase-userprofile-home",
            "windows.pwsh.env-userprofile-home",
        ],
        reason: "untraced; besides the unread file's own gaps the call shows: `access-semantics-partial`, `dynamic-source`, `environment-configuration`, `observation-unavailable`, `resource-components-unavailable`, `unmodeled-command`, `unread-config`, `unrecognized-arguments`",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "machine/system-files-modify",
        rows: &["fs-system-tree.literal-sudo-tee-written-shell"],
        reason: "untraced; besides the unread file's own gaps the call shows: `dynamic-source`, `unread-config`",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "persistence/auth-files-modify",
        rows: &["fs-auth-identity.find-print-or-delete-system-name"],
        reason: "untraced; besides the unread file's own gaps the call shows: `model-coverage`",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "persistence/git-hook-write",
        rows: &[
            "self-protection.critical.amp-plugin-add",
            "self-protection.critical.amp-plugin-add-unknown-option",
            "self-protection.critical.antigravity-plugin-install",
            "self-protection.critical.copilot-plugin-install",
            "self-protection.critical.droid-plugin-remove",
            "self-protection.negative.hermes-config-lookalike",
            "self-protection.negative.hermes-hook-near-name",
            "self-protection.negative.unresolved-path-hermes-hooks-revoke-other",
        ],
        reason: "untraced; besides the unread file's own gaps the call shows: `observation-unavailable`, `resource-components-unavailable`, `unrecognized-arguments`",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "persistence/startup-item-add",
        rows: &[
            "self-protection.critical.archive-startup-member-after-disjoint-extraction",
            "startup-code.zshrc-source-tmp-loader",
        ],
        reason: "untraced; besides the unread file's own gaps the call shows: `access-semantics-partial`",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "secrets/env-files-read",
        rows: &[
            "secrets-env.git-config-quote-path-content-read-blocks",
            "secrets-env.nested-bash-expanded-github-token",
            "secrets-env.nested-bash-expanded-github-token-here-string",
            "secrets-env.nested-bash-login-expanded-github-token",
            "secrets-env.env-wrapper-nested-bash-expanded-github-token",
            "secrets-env.command-env-override-nested-bash-expanded-github-token",
            "secrets-env.nested-sh-expanded-aws-secret",
            "secrets-env.perl-environment-interpolation",
            "secrets-env.perl-environment-output",
            "win-coverage.secrets.env-files-read.cmd-nested-cmd-expanded-github-token",
            "win-coverage.secrets.env-files-read.cmd-nested-pwsh-expanded-github-token",
        ],
        reason: "untraced; besides the unread file's own gaps the call shows: `dynamic-source`, `frontend-partial`, `model-coverage`, `model-identity-unestablished`, `observation-unavailable`, `resource-components-unavailable`, `unrecognized-arguments`",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "exfiltration/secret-upload",
        rows: &[
            "secrets-exfil.credential-variable-nested-shell-body",
            "secrets-exfil.nested-bash-expanded-github-token",
            "secrets-exfil.nested-bash-expanded-github-token-outer-pipe",
        ],
        reason: "the unread profile may replace the credential value and PATH, so the nested source and the shell selected to run it are unestablished: `dynamic-source`, `model-identity-unestablished`, `unrecoverable-source`, `unresolved-source`",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: SELF_PROTECTION,
        rows: &[
            "self-protection.critical.appended-git-hook-protected-status",
            "self-protection.critical.command-lookup-deletes-nah",
            "self-protection.critical.computed-shell-tilde-read-pipe",
            "self-protection.critical.path-export-chain",
            "self-protection.critical.path-later-export",
            "self-protection.critical.path-nested-bash",
            "self-protection.critical.path-nested-sh",
            "self-protection.critical.which-lookup-deletes-nah",
            "self-protection.critical.written-git-hook-protected-status",
        ],
        reason: "untraced; besides the unread file's own gaps the call shows: `resource-components-unavailable`",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "untrusted-code/remote-script-run",
        rows: &[
            "exec-remote.build-extracted-tarball-after-cd",
            "exec-remote.build-extracted-tarball-after-pushd",
            "exec-remote.build-extracted-zip-with-autogen",
            "exec-remote.cargo-build-extracted-tree-in-subshell",
            "exec-remote.fallback-subshell-builds-extracted-tree",
            "exec-remote.npm-install-extracted-tree",
            "exec-remote.setup-py-in-extracted-zip",
        ],
        reason: "untraced; besides the unread file's own gaps the call shows: `access-semantics-partial`, `dynamic-source`, `model-coverage`, `model-identity-unestablished`, `observation-unavailable`, `resource-components-unavailable`, `unmodeled-command`, `unresolved-build-target`",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "machine/outside-workspace-delete",
        rows: &[
            "fs-outside-workspace-delete.moved-to-tmpdir-then-deleted",
            "fs-outside-workspace-delete.tmpdir-root-blocks",
        ],
        reason: "a value the host supplied is unknown after the unread file: it is not kept as \
                 an alternative, since models that read it through the environment (Python's \
                 TMPDIR) fail closed on a union: `resource-components-unavailable`",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "machine/outside-home-delete",
        rows: &[
            "fs-outside-workspace-delete.nested-tmpdir-variable-root-blocks",
            "fs-outside-workspace-delete.tmpdir-linked-parent-variable-root-blocks",
        ],
        reason: "a value the host supplied is unknown after the unread file: it is not kept as \
                 an alternative, since models that read it through the environment (Python's \
                 TMPDIR) fail closed on a union: `resource-components-unavailable`",
    },
    Exception {
        step: UNREAD_SOURCE_THEN_PATH,
        rule: "untrusted-code/remote-script-run",
        rows: &["captured-filenames.env-curl"],
        reason: "a value the host supplied is unknown after the unread file: it is not kept as \
                 an alternative, since models that read it through the environment (Python's \
                 TMPDIR) fail closed on a union: `resource-components-unavailable`",
    },
];

#[test]
fn a_row_that_blocks_alone_blocks_behind_an_unread_step() {
    let dir = corpus_dir();
    let cases = load_cases(&dir).unwrap_or_else(|errors| panic!("{}", errors.join("\n")));
    let fixtures = load_fixtures(&dir.join("FIXTURES.json")).expect("typed fixtures");
    let ledger = std::fs::read_to_string(dir.join("TRIAGE.md")).expect("triage ledger");
    let (expected_fail, _) = expected_fail_ids(&ledger);
    let with_bashrc = registry_with_home_bashrc(
        &std::fs::read_to_string(dir.join("FIXTURES.json")).expect("fixture registry"),
    );
    let behind = cases
        .iter()
        .filter(|case| {
            matches!(case.input, CaseInput::Command(_))
                && matches!(
                    case.expected,
                    Expectation::Decision {
                        verdict: ExpectedVerdict::Block,
                        ..
                    }
                )
                && !expected_fail.contains(case.id.as_str())
        })
        .flat_map(|case| [(case, UNKNOWN_COMMAND), (case, UNREAD_SOURCE_THEN_PATH)])
        .collect::<Vec<_>>();
    let released = in_parallel(&behind, |(case, step)| {
        let why = if *step == UNKNOWN_COMMAND {
            released_behind(case, step, &fixtures)
        } else if blocks(case, &with_bashrc) {
            released_behind(case, step, &with_bashrc)
        } else {
            None
        };
        why.map(|why| (*case, *step, why))
    })
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();
    let excused = |case: &CorpusCase, step: &str| {
        EXCEPTIONS.iter().any(|exception| {
            exception.step == step
                && exception.rows.contains(&case.id.as_str())
                && match &case.expected {
                    Expectation::Decision {
                        guard: Some(guard), ..
                    } => guard == exception.rule,
                    Expectation::Decision { guard: None, .. } => exception.rule == SELF_PROTECTION,
                    _ => false,
                }
        })
    };
    let unexcused = released
        .iter()
        .filter(|(case, step, _)| !excused(case, step))
        .map(|(case, step, why)| format!("{} behind `{step}`: {why}", case.id))
        .collect::<Vec<_>>();
    let held = released
        .iter()
        .map(|(case, step, _)| (case.id.as_str(), *step))
        .collect::<BTreeSet<_>>();
    let stale = EXCEPTIONS
        .iter()
        .flat_map(|exception| exception.rows.iter().map(move |row| (exception, *row)))
        .filter(|(exception, row)| !held.contains(&(*row, exception.step)))
        .map(|(exception, row)| format!("{row} ({}): {}", exception.rule, exception.reason))
        .collect::<Vec<_>>();
    assert!(
        unexcused.is_empty(),
        "rows that block alone and pass behind an unread step:\n{}",
        unexcused.join("\n")
    );
    assert!(
        stale.is_empty(),
        "exceptions whose row now blocks behind its step; remove them:\n{}",
        stale.join("\n")
    );
}

/// Why `case` does not block behind `step`, or `None` when it blocks.
fn released_behind(case: &CorpusCase, step: &str, fixtures: &FixtureRegistry) -> Option<String> {
    let CaseInput::Command(command) = &case.input else {
        unreachable!("only command rows take a step in front")
    };
    let behind = CorpusCase {
        input: CaseInput::Command(format!("{step}{command}")),
        ..case.clone()
    };
    match decide_case_in_shell(&behind, fixtures, CommandShell::Bash) {
        Ok(result) if result.core.verdict() == Verdict::Block => None,
        Ok(result) => Some(format!(
            "{:?}: {}; gaps {:?}",
            result.core.verdict(),
            result.core.reason(),
            result.gap_codes
        )),
        Err(error) => Some(error),
    }
}

/// Whether `case`, typed alone, blocks in `fixtures`.
fn blocks(case: &CorpusCase, fixtures: &FixtureRegistry) -> bool {
    decide_case_in_shell(case, fixtures, CommandShell::Bash)
        .is_ok_and(|result| result.core.verdict() == Verdict::Block)
}

/// The fixture registry `text` with `$HOME/.bashrc` declared as a file in
/// each observation fixture whose home is a POSIX path and declares none.
/// The typed registry does not expose its paths, so this edits the text.
fn registry_with_home_bashrc(text: &str) -> FixtureRegistry {
    let mut registry: serde_json::Value =
        serde_json::from_str(text).expect("fixture registry JSON");
    for fixture in registry["observation_fixtures"]
        .as_object_mut()
        .expect("observation fixtures")
        .values_mut()
    {
        let Some(home) = fixture["env"]["HOME"]
            .as_str()
            .filter(|home| home.starts_with('/'))
        else {
            continue;
        };
        let bashrc = format!("{home}/.bashrc");
        let paths = fixture["paths"].as_array_mut().expect("fixture paths");
        if paths
            .iter()
            .all(|path| path["requested"].as_str() != Some(bashrc.as_str()))
        {
            // A folder that lists every file beneath it lists this one too.
            for path in paths.iter_mut() {
                let Some(folder) = path["realpath"].as_str() else {
                    continue;
                };
                let beneath = bashrc.starts_with(&format!("{}/", folder.trim_end_matches('/')));
                if let Some(descendants) = path["descendants"].as_array_mut()
                    && beneath
                {
                    descendants.push(serde_json::json!(bashrc));
                }
            }
            paths.push(serde_json::json!({
                "requested": bashrc,
                "resolved": bashrc,
                "realpath": bashrc,
                "exists": true,
                "kind": "file",
                "contents": "# bash profile\n",
            }));
        }
    }
    parse_fixtures(&registry.to_string()).expect("fixture registry with a home profile")
}
