#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use crate::support;

use support::{bash_path, nah, repo};

fn decide(home: &std::path::Path, cwd: &std::path::Path, command: &str) -> serde_json::Value {
    let payload = serde_json::json!({
        "v": 1,
        "tool": "Bash",
        "input": {"command": command},
        "cwd": cwd,
    })
    .to_string();
    let output = nah(home, cwd, &["decide"], Some(&payload));
    serde_json::from_slice(&output.stdout).unwrap()
}

fn rules(decision: &serde_json::Value) -> Vec<&str> {
    decision["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|rule| rule["id"].as_str().unwrap())
        .collect()
}

fn saved(home: &std::path::Path) -> String {
    std::fs::read_to_string(home.join(".nah/built-ins.json")).unwrap()
}

#[test]
fn shipped_catalog_lists_docs_and_persists_guard_settings() {
    let temp = tempfile::tempdir().unwrap();
    // macOS temp directories sit under a symlinked /var, and nah resolves
    // paths before matching them
    let home = support::test_temp_path(temp.path());
    let project = support::repo_with_work(&home);

    let guards = nah(&home, &project, &["guards"], None);
    assert!(guards.status.success(), "{guards:?}");
    let guards = String::from_utf8(guards.stdout).unwrap();
    let shipped = nah_policy::ShippedGuards::new();
    fn listed_rules<'a>(section: &'a str, prefix: &str) -> std::collections::BTreeSet<&'a str> {
        section
            .lines()
            .filter_map(|line| line.strip_prefix(prefix))
            .filter_map(|rest| rest.split_whitespace().next())
            .collect()
    }
    let (protected, not_protected) = guards
        .split_once("\nNot protected ")
        .expect("factory default listing splits Protected from Not protected");
    assert!(protected.starts_with("Protected ("), "{guards}");
    assert!(
        protected.contains("self: no permanent switch\n"),
        "{guards}"
    );
    let protected_rules = listed_rules(protected, "- [x] ");
    let unprotected_rules = listed_rules(not_protected, "- [ ] ");
    for record in nah_cli::guard_knowledge() {
        let rule = record.name;
        if shipped.on_by_default(rule) {
            assert!(
                protected_rules.contains(rule),
                "missing on-by-default {rule} in Protected:\n{guards}"
            );
            assert!(
                !unprotected_rules.contains(rule),
                "on-by-default {rule} listed under Not protected:\n{guards}"
            );
        } else {
            assert!(
                !protected_rules.contains(rule),
                "off-by-default {rule} listed under Protected:\n{guards}"
            );
            assert!(
                unprotected_rules.contains(rule),
                "missing off-by-default {rule} in Not protected:\n{guards}"
            );
            assert!(
                not_protected.contains(record.summary.trim()),
                "missing rule summary for {rule} in Not protected:\n{guards}"
            );
        }
    }

    let docs = nah(&home, &project, &["docs", "guards"], None);
    assert!(docs.status.success(), "{docs:?}");
    let docs = String::from_utf8(docs.stdout).unwrap();
    assert!(docs.contains("# work: 6 of 13 rules on\n"));
    assert!(docs.contains("## work/changes-discard\n\nStatus: on"));
    assert!(docs.contains("## persistence/shell-profile-write\n\nStatus: off"));
    assert!(
        docs.contains(
            "Examples this rule blocks when enabled:\n\n- `git reset --hard`\n- `git reset --hard HEAD~1`\n"
        )
    );
    assert!(docs.contains("While off, matching calls are no longer blocked"));
    assert!(!docs.contains("approval prompt"));

    // A switch turns one rule off and back on.
    for (rule, command) in [
        ("work/untracked-clean", "git clean -f"),
        (
            "infrastructure/vault-secret-delete",
            "vault kv destroy -versions=2 secret/api",
        ),
        (
            "remote-code/repo-delete",
            "gh repo delete owner/project --yes",
        ),
        ("remote-code/package-publish", "cargo publish"),
        (
            "infrastructure/cloud-resources-destroy",
            "terraform destroy",
        ),
        ("work/changes-discard", "git restore ."),
    ] {
        assert_eq!(
            rules(&decide(&home, &project, command)),
            [rule],
            "{command}"
        );
        let off = nah(&home, &project, &["rule", "off", rule], None);
        assert!(off.status.success(), "{off:?}");
        assert_eq!(off.stdout, format!("turned {rule} off\n").as_bytes());
        assert_eq!(
            decide(&home, &project, command)["verdict"],
            "delegate",
            "{command}"
        );
        let on = nah(&home, &project, &["rule", "on", rule], None);
        assert!(on.status.success(), "{on:?}");
        assert_eq!(
            decide(&home, &project, command)["verdict"],
            "block",
            "{command}"
        );
    }
    assert_eq!(saved(&home), "{\"v\":4,\"rules\":{}}\n");

    // The strict preset, a guard switch and a rule switch each decide the
    // rules they name; the reset returns every rule to its default.
    let delete = "vault kv delete secret/api";
    let destroy = "vault kv destroy -versions=2 secret/api";
    for (args, delete_blocks, destroy_blocks) in [
        (vec!["guards", "strict"], true, true),
        (vec!["guard", "off", "infrastructure"], false, false),
        (
            vec![
                "rule",
                "on",
                "infrastructure/vault-secret-delete-recoverable",
            ],
            true,
            false,
        ),
        (
            vec!["rule", "on", "infrastructure/vault-secret-delete"],
            true,
            true,
        ),
        (vec!["guards", "reset"], false, true),
    ] {
        let output = nah(&home, &project, &args, None);
        assert!(output.status.success(), "{args:?}: {output:?}");
        for (command, blocks) in [(delete, delete_blocks), (destroy, destroy_blocks)] {
            assert_eq!(
                decide(&home, &project, command)["verdict"],
                if blocks { "block" } else { "delegate" },
                "{args:?}: {command}"
            );
        }
    }
    let set = nah(&home, &project, &["guard", "on", "work"], None);
    assert_eq!(set.stdout, b"turned every work rule on\n");
    let off = nah(
        &home,
        &project,
        &["rule", "off", "work/changes-discard"],
        None,
    );
    assert!(off.status.success(), "{off:?}");
    // Only switches that differ from a rule's default are stored.
    assert_eq!(
        saved(&home),
        concat!(
            "{\"v\":4,\"rules\":{\"work/branch-delete\":\"on\",\"work/changes-discard\":\"off\",",
            "\"work/files-delete\":\"on\",\"work/history-rewrite\":\"on\",",
            "\"work/stash-drop\":\"on\",\"work/uncommitted-edits-overwrite\":\"on\",",
            "\"work/untracked-paths-clean\":\"on\",\"work/worktree-remove\":\"on\"}}\n"
        )
    );
    assert_eq!(
        decide(&home, &project, "git reset --hard")["verdict"],
        "delegate"
    );
    let guards = String::from_utf8(nah(&home, &project, &["guards"], None).stdout).unwrap();
    let (protected, not_protected) = guards
        .split_once("\nNot protected ")
        .expect("mixed settings keep Protected and Not protected sections");
    let protected_rules = listed_rules(protected, "- [x] ");
    let unprotected_rules = listed_rules(not_protected, "- [ ] ");
    assert!(protected.contains("work: 12 of 13 rules on\n"), "{guards}");
    assert!(
        not_protected.contains("- [ ] work/changes-discard (changed)\n"),
        "{guards}"
    );
    assert!(
        !protected_rules.contains("work/changes-discard"),
        "{guards}"
    );
    for rule in shipped
        .rule_ids()
        .iter()
        .copied()
        .filter(|rule| rule.starts_with("work/") && !shipped.on_by_default(rule))
    {
        assert!(
            protected.contains(&format!("- [x] {rule} (changed)\n")),
            "turned-on {rule} missing from Protected:\n{guards}"
        );
        assert!(
            !unprotected_rules.contains(rule),
            "turned-on {rule} still in Not protected:\n{guards}"
        );
    }

    assert!(
        nah(&home, &project, &["guards", "strict"], None)
            .status
            .success()
    );
    let strict_guards = String::from_utf8(nah(&home, &project, &["guards"], None).stdout).unwrap();
    assert!(!strict_guards.contains("Not protected"), "{strict_guards}");
    assert!(
        nah(&home, &project, &["guards", "reset"], None)
            .status
            .success()
    );

    let removed = nah(&home, &project, &["guards", "--docs"], None);
    assert_eq!(removed.status.code(), Some(4), "{removed:?}");

    // An ordinary command is never approved by nah, only left to the runtime.
    assert_eq!(decide(&home, &project, "echo hello")["verdict"], "delegate");

    for (args, needle) in [
        (vec!["rule", "off", "project-read"], "project-read"),
        (vec!["guard", "off", "self"], "no permanent switch"),
        // A 1.x name says which rule it became.
        (
            vec!["rule", "off", "git-hard-reset"],
            "`git-hard-reset` is a nah 1.x guard; it is now `work/changes-discard`",
        ),
        (
            vec!["guard", "on", "git-hard-reset"],
            "`git-hard-reset` is a nah 1.x guard; it is now `work/changes-discard`",
        ),
    ] {
        let refused = nah(&home, &project, &args, None);
        assert!(!refused.status.success(), "{args:?}: {refused:?}");
        let error = String::from_utf8_lossy(&refused.stderr);
        assert!(error.contains(needle), "{args:?}: {error}");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = &home.join(".nah/built-ins.json");
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

/// The first command to load a 1.x settings file and nap converts them in
/// place, the file beside a byte-exact backup. A 1.x choice its rule cannot
/// carry keeps the rule blocking, and `nah guards` names it with the command
/// that changes it, the nap's as well as the settings'. When a command other
/// than a decision converted, the next decision records the import in the
/// audit log, once. An unknown rule in a current file is reported and
/// dropped by the next change, which keeps the valid switches.
#[test]
fn a_1x_settings_file_converts_once_and_unknown_rules_are_reported() {
    let temp = tempfile::tempdir().unwrap();
    let project = support::repo_with_work(temp.path());
    let state = temp.path().join(".nah/built-ins.json");
    std::fs::create_dir(temp.path().join(".nah")).unwrap();
    let legacy = "{\"v\":2,\"overrides\":{\"git-hard-reset\":false}}\n";
    std::fs::write(&state, legacy).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    support::write_signed_nap(
        temp.path(),
        2,
        serde_json::json!({"guards": ["git-hard-reset"]}),
        now,
        now + 600,
    );
    let settings_notice = "nah rule off work/changes-discard";
    let nap_notice = "nah nap work/changes-discard";

    let listed = nah(temp.path(), &project, &["guards"], None);
    let stdout = String::from_utf8_lossy(&listed.stdout);
    let stderr = String::from_utf8_lossy(&listed.stderr);
    assert!(stdout.contains(settings_notice), "{listed:?}");
    assert!(stdout.contains(nap_notice), "{listed:?}");
    // The converting run lists each notice once, above the catalog.
    assert_eq!(stdout.matches(settings_notice).count(), 1, "{listed:?}");
    assert!(!stderr.contains(settings_notice), "{listed:?}");
    assert!(!stderr.contains(nap_notice), "{listed:?}");
    assert!(
        stderr.contains("imported the nah 1.x configuration"),
        "{listed:?}"
    );
    assert_eq!(
        std::fs::read_to_string(temp.path().join(".nah/built-ins.json.1x")).unwrap(),
        legacy
    );
    assert_eq!(
        std::fs::read_to_string(&state).unwrap(),
        "{\"v\":4,\"rules\":{}}\n"
    );

    let payload = serde_json::json!({
        "v": 1,
        "tool": "Bash",
        "input": {"command": "git reset --hard"},
        "cwd": project,
    })
    .to_string();
    let decided = nah(temp.path(), &project, &["decide"], Some(&payload));
    let stderr = String::from_utf8_lossy(&decided.stderr);
    assert!(
        stderr.contains("imported the nah 1.x configuration"),
        "{stderr}"
    );
    let decision: serde_json::Value = serde_json::from_slice(&decided.stdout).unwrap();
    assert_eq!(rules(&decision), ["work/changes-discard"]);
    let audit = std::fs::read_to_string(temp.path().join(".nah/audit.jsonl")).unwrap();
    assert!(audit.contains(settings_notice), "{audit}");
    assert!(audit.contains(nap_notice), "{audit}");
    let again = nah(temp.path(), &project, &["decide"], Some(&payload));
    assert!(
        !String::from_utf8_lossy(&again.stderr).contains("imported"),
        "{again:?}"
    );
    let audit = std::fs::read_to_string(temp.path().join(".nah/audit.jsonl")).unwrap();
    assert_eq!(audit.matches(settings_notice).count(), 1, "{audit}");
    let listed = nah(temp.path(), &project, &["guards"], None);
    assert!(
        String::from_utf8_lossy(&listed.stdout).contains(nap_notice),
        "{listed:?}"
    );

    std::fs::write(
        &state,
        "{\"v\":4,\"rules\":{\"retired/rule\":\"off\",\"work/changes-discard\":\"off\",\"work/untracked-clean\":\"off\"}}\n",
    )
    .unwrap();
    let decided = nah(temp.path(), &project, &["decide"], Some(&payload));
    assert!(
        String::from_utf8_lossy(&decided.stderr).contains("retired/rule"),
        "{decided:?}"
    );
    let decision: serde_json::Value = serde_json::from_slice(&decided.stdout).unwrap();
    assert_eq!(decision["verdict"], "delegate");
    let on = nah(
        temp.path(),
        &project,
        &["rule", "on", "work/changes-discard"],
        None,
    );
    assert!(on.status.success(), "{on:?}");
    assert_eq!(
        std::fs::read_to_string(&state).unwrap(),
        "{\"v\":4,\"rules\":{\"work/untracked-clean\":\"off\"}}\n"
    );
    assert_eq!(
        decide(temp.path(), &project, "git reset --hard")["verdict"],
        "block"
    );
}

/// A nah 1.x user's custom guards stop blocking in 2.0, so `nah guards` and
/// every hook install name them from `activations.json` alone, even when that
/// record cannot be read.
#[test]
fn custom_guards_nah_1x_ran_are_named_as_stopped() {
    let temp = tempfile::tempdir().unwrap();
    let home = support::test_temp_path(temp.path());
    let project = support::repo_with_work(&home);
    let baseline = String::from_utf8(nah(&home, &project, &["guards"], None).stdout).unwrap();
    // On Windows every nah command, the one above included, creates the state
    // directory with its protection.
    std::fs::create_dir_all(home.join(".nah")).unwrap();
    // The shape nah 1.x writes: a project guard's `trusted_root` is `root:`
    // and the project's absolute path.
    let activation = |identity: serde_json::Value| {
        serde_json::json!({
            "projection": {
                "identity": identity,
                "bundle_hash": "a".repeat(64),
                "protocol": 2,
                "match_programs": ["deploy"]
            },
            "actor": "tester",
            "activated_unix_ms": 1
        })
    };
    let root = format!("root:{}", project.display());
    let records = serde_json::json!({"v": 1, "records": [
        activation(serde_json::json!({"scope": "user", "name": "corp"})),
        activation(serde_json::json!({"scope": "project", "trusted_root": root, "name": "deploy"})),
    ]});
    std::fs::write(home.join(".nah/activations.json"), records.to_string()).unwrap();
    let deploy = project.join(".nah").join("guards").join("deploy");

    let listed = nah(&home, &project, &["guards"], None);
    assert!(listed.status.success(), "{listed:?}");
    let listed = String::from_utf8(listed.stdout).unwrap();
    // The notice closes the catalog.
    assert!(listed.starts_with(&baseline), "{listed}");
    let installed = nah(&home, &project, &["hook", "claude", "install"], None);
    assert!(installed.status.success(), "{installed:?}");
    for output in [listed, String::from_utf8(installed.stderr).unwrap()] {
        assert!(output.contains("custom/corp"), "{output}");
        assert!(output.contains("custom/deploy"), "{output}");
        assert!(output.contains(&deploy.display().to_string()), "{output}");
    }

    std::fs::write(home.join(".nah/activations.json"), "not-json").unwrap();
    let listed = nah(&home, &project, &["guards"], None);
    let output = String::from_utf8(listed.stdout).unwrap();
    let activations = home.join(".nah").join("activations.json");
    assert!(
        output.contains(&activations.display().to_string()),
        "{output}"
    );

    std::fs::remove_file(&activations).unwrap();
    let listed = nah(&home, &project, &["guards"], None);
    assert_eq!(String::from_utf8(listed.stdout).unwrap(), baseline);
}

/// Nah does not enforce project files: a `.nah/project.toml` that names a
/// guard turns nothing on. The first hook reply that shows the user a notice, or the
/// first `nah hook <runtime> status`, says once that the file is not read; a
/// dry run says nothing and claims nothing, and processes racing on the first
/// meeting tell it once between them.
#[test]
fn a_project_file_turns_nothing_on_and_is_told_once() {
    let temp = tempfile::tempdir().unwrap();
    let project = repo(temp.path());
    let command = format!("printf x > {}", bash_path(&temp.path().join(".bashrc")));
    let declare = |project: &std::path::Path| {
        std::fs::create_dir_all(project.join(".nah")).unwrap();
        std::fs::write(
            project.join(".nah/project.toml"),
            "enable-guards = [\"fs-shell-profile\", \"git-ref-delete\", \"missing-guard\"]\n",
        )
        .unwrap();
    };
    let told = |output: &std::process::Output| {
        String::from_utf8_lossy(&output.stdout).contains("is not read")
            || String::from_utf8_lossy(&output.stderr).contains("is not read")
    };
    let hook = || {
        let payload = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_input": {"file_path": "src/lib.rs"},
            "cwd": project,
            "session_id": "session-1",
        })
        .to_string();
        nah(
            temp.path(),
            &project,
            &["hook", "claude", "run"],
            Some(&payload),
        )
    };

    declare(&project);
    assert_eq!(
        decide(temp.path(), &project, &command)["verdict"],
        "delegate"
    );
    let dry = nah(temp.path(), &project, &["test", &command], None);
    assert!(dry.status.success(), "{dry:?}");
    assert!(!told(&dry), "{dry:?}");
    let first = hook();
    assert!(first.status.success(), "{first:?}");
    let reply: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert!(
        reply["systemMessage"]
            .as_str()
            .is_some_and(|message| message.contains("is not read")),
        "{reply}"
    );
    let message = reply["systemMessage"].as_str().unwrap();
    for rule in [
        "persistence/shell-profile-write",
        "remote-code/remote-ref-delete",
        "work/branch-delete",
        "work/stash-drop",
        "work/worktree-remove",
    ] {
        assert!(
            message.contains(&format!("nah rule on {rule}")),
            "{message}"
        );
    }
    assert!(
        message.contains("missing-guard") && message.contains("No 2.0 counterpart"),
        "{message}"
    );
    assert!(reply["hookSpecificOutput"]["permissionDecision"].is_null());
    let later = hook();
    assert!(later.status.success() && !told(&later), "{later:?}");
    let status = nah(temp.path(), &project, &["hook", "claude", "status"], None);
    assert!(status.status.success() && !told(&status), "{status:?}");

    let second = temp.path().join("second");
    std::fs::create_dir(&second).unwrap();
    let other = repo(&second);
    declare(&other);
    let racing = (0..8)
        .map(|_| {
            std::process::Command::new(env!("CARGO_BIN_EXE_nah"))
                .args(["hook", "claude", "status"])
                .current_dir(&other)
                .env("HOME", temp.path())
                .env("USERPROFILE", temp.path())
                .env_remove("XDG_CONFIG_HOME")
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect::<Vec<_>>();
    let outputs = racing
        .into_iter()
        .map(|child| child.wait_with_output().unwrap())
        .collect::<Vec<_>>();
    assert!(outputs.iter().all(|output| output.status.success()));
    assert_eq!(outputs.iter().filter(|output| told(output)).count(), 1);
    let notice = outputs.iter().find(|output| told(output)).unwrap();
    assert!(
        String::from_utf8_lossy(&notice.stdout)
            .contains("nah rule on persistence/shell-profile-write"),
        "{notice:?}"
    );
}

/// 1.x rejected malformed declarations as a whole. The upgrade notice
/// must not suggest globally enabling rules that the file never enabled.
#[test]
fn malformed_project_files_do_not_suggest_enabling_rules() {
    for declaration in [
        "enable-guards = [\"git-ref-delete\", \"git-ref-delete\"]",
        "enable-guards = [\"git-ref-delete\"]\nversion = 1",
        "enable-guards = [\"git-ref-delete\", \"\"]",
        "enable-guards = [\"git-ref-delete\", 1]",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let project = repo(temp.path());
        std::fs::create_dir_all(project.join(".nah")).unwrap();
        std::fs::write(project.join(".nah/project.toml"), declaration).unwrap();
        let status = nah(temp.path(), &project, &["hook", "claude", "status"], None);
        let notice = String::from_utf8_lossy(&status.stdout);
        assert!(
            status.status.success() && notice.contains("is not read"),
            "{declaration}: {status:?}"
        );
        assert!(!notice.contains("nah rule on"), "{declaration}: {notice}");
    }
}

/// A rule split off a two-part rule ships off beside the part that keeps
/// the name, which blocks by default; the strict preset or its own switch
/// turns it on, and the reset turns it off again.
#[cfg(not(windows))]
#[test]
fn a_split_rule_ships_off_beside_the_rule_it_came_from() {
    let service_stop = if cfg!(target_os = "macos") {
        "launchctl stop com.example.backup"
    } else {
        "systemctl stop sshd"
    };
    for (rule, off, parent, on) in [
        (
            "remote-code/remote-ref-delete",
            "git push origin :old",
            "remote-code/repo-delete",
            "gh repo delete owner/project --yes",
        ),
        (
            "machine/system-services-stop",
            service_stop,
            "machine/system-halt",
            "shutdown -h now",
        ),
        (
            "infrastructure/container-volume-prune",
            "docker volume prune --all",
            "infrastructure/container-prune",
            "podman system reset",
        ),
        (
            "infrastructure/cloud-storage-bulk-delete",
            "aws s3 rm s3://bucket --recursive",
            "infrastructure/cloud-storage-delete",
            "borg delete /srv/backups/repo",
        ),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let project = repo(temp.path());
        assert_eq!(
            decide(temp.path(), &project, off)["verdict"],
            "delegate",
            "{off}"
        );
        assert_eq!(rules(&decide(temp.path(), &project, on)), [parent], "{on}");
        for raise in [vec!["guards", "strict"], vec!["rule", "on", rule]] {
            assert!(nah(temp.path(), &project, &raise, None).status.success());
            let decision = decide(temp.path(), &project, off);
            let mut matched = rules(&decision);
            // Strict also turns on `remote-code/push`, which blocks every push.
            if raise[0] == "guards" {
                matched.retain(|matched| *matched != "remote-code/push");
            }
            assert_eq!(matched, [rule], "{raise:?}: {off}");
            let reset = nah(temp.path(), &project, &["guards", "reset"], None);
            assert!(reset.status.success());
        }
    }
}

/// Applying an intent preset turns on exactly its members and never turns any
/// rule off; presets combine additively; `nah guards` and `nah guards preset`
/// show exact switches before and after applying, and unknown presets fail.
#[test]
fn intent_presets_turn_on_exact_members_combine_and_never_turn_rules_off() {
    use std::collections::BTreeMap;

    let temp = tempfile::tempdir().unwrap();
    let home = support::test_temp_path(temp.path());
    let project = repo(&home);

    let presets = nah_cli::guard_presets();
    let preset_ids = presets
        .iter()
        .map(|preset| preset.id.as_str())
        .collect::<Vec<_>>();
    let (local_git, other_presets) = presets.split_first().unwrap();

    // `nah guards preset` lists all presets, their rules, and one-line reasons.
    let listed = nah(&home, &project, &["guards", "preset"], None);
    assert!(listed.status.success(), "{listed:?}");
    let listed_text = String::from_utf8(listed.stdout).unwrap();
    let listed_ids = listed_text
        .lines()
        .filter(|line| !line.starts_with(char::is_whitespace))
        .filter_map(|line| line.split_once(" — ").map(|(id, _)| id))
        .collect::<Vec<_>>();
    assert_eq!(listed_ids, preset_ids);
    for preset in presets {
        for member in &preset.rules {
            let prefix = format!("  [ ] {} — ", member.rule);
            assert!(
                listed_text.lines().any(|line| line
                    .strip_prefix(&prefix)
                    .is_some_and(|reason| !reason.trim().is_empty())),
                "missing off switch or reason for {}:\n{listed_text}",
                member.rule
            );
        }
    }

    // `nah guards` shows every preset member as off before applying.
    let before = String::from_utf8(nah(&home, &project, &["guards"], None).stdout).unwrap();
    for member in presets.iter().flat_map(|preset| &preset.rules) {
        assert!(
            before.contains(&format!("  [ ] {}\n", member.rule)),
            "expected off switch for {} before applying:\n{before}",
            member.rule
        );
    }

    // Pre-existing choices (one unrelated off-by-default rule turned on, one
    // default-on rule turned off) must survive applying presets untouched.
    let unrelated_on = "machine/permissions-weaken";
    let manually_off = "work/changes-discard";
    assert!(
        nah(&home, &project, &["rule", "on", unrelated_on], None)
            .status
            .success()
    );
    assert!(
        nah(&home, &project, &["rule", "off", manually_off], None)
            .status
            .success()
    );

    // Apply `local-git` and verify exact saved switches and printed report.
    let apply = nah(&home, &project, &["guards", "preset", &local_git.id], None);
    assert!(apply.status.success(), "{apply:?}");
    let apply_out = String::from_utf8(apply.stdout).unwrap();
    for member in &local_git.rules {
        assert!(
            apply_out.contains(&format!("- [x] {} (turned on)\n", member.rule)),
            "{apply_out}"
        );
    }

    let parse_rules = |home: &std::path::Path| -> BTreeMap<String, String> {
        let value: serde_json::Value = serde_json::from_str(&saved(home)).unwrap();
        value["rules"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
            .collect()
    };

    let mut expected = BTreeMap::from([
        (unrelated_on.to_owned(), "on".to_owned()),
        (manually_off.to_owned(), "off".to_owned()),
    ]);
    for member in &local_git.rules {
        expected.insert(member.rule.clone(), "on".to_owned());
    }
    assert_eq!(parse_rules(&home), expected);

    // `nah guards` shows `local-git` on and the other presets still off.
    let after_local_git =
        String::from_utf8(nah(&home, &project, &["guards"], None).stdout).unwrap();
    for member in &local_git.rules {
        assert!(
            after_local_git.contains(&format!("  [x] {}\n", member.rule)),
            "expected on switch for {} after applying local-git:\n{after_local_git}",
            member.rule
        );
    }
    for member in other_presets.iter().flat_map(|preset| &preset.rules) {
        assert!(
            after_local_git.contains(&format!("  [ ] {}\n", member.rule)),
            "expected off switch for {} after applying local-git:\n{after_local_git}",
            member.rule
        );
    }

    // Re-applying a preset reports every member already on and changes nothing.
    let reapply = nah(&home, &project, &["guards", "preset", &local_git.id], None);
    assert!(reapply.status.success(), "{reapply:?}");
    let reapply_out = String::from_utf8(reapply.stdout).unwrap();
    for member in &local_git.rules {
        assert!(
            reapply_out.contains(&format!("- [x] {} (already on)\n", member.rule)),
            "{reapply_out}"
        );
    }
    assert_eq!(parse_rules(&home), expected);

    // Each remaining preset adds its own members and preserves earlier choices.
    for preset in other_presets {
        let out = nah(&home, &project, &["guards", "preset", &preset.id], None);
        assert!(out.status.success(), "{}: {out:?}", preset.id);
        for member in &preset.rules {
            expected.insert(member.rule.clone(), "on".to_owned());
        }
        assert_eq!(parse_rules(&home), expected, "{}", preset.id);
    }

    // `nah docs guards` includes the generated presets section.
    let docs = String::from_utf8(nah(&home, &project, &["docs", "guards"], None).stdout).unwrap();
    let (_, preset_docs) = docs.split_once("\n# Presets\n").unwrap();
    let documented_ids = preset_docs
        .lines()
        .filter_map(|line| line.strip_prefix("## "))
        .filter_map(|line| line.split_once(" — ").map(|(id, _)| id))
        .collect::<Vec<_>>();
    assert_eq!(documented_ids, preset_ids);
    for preset in presets {
        assert!(
            preset_docs.contains(&format!("nah guards preset {}", preset.id)),
            "{preset_docs}"
        );
    }

    // Former preset IDs are unknown and the error names the available presets.
    for id in ["work", "production", "untrusted-repos"] {
        let unknown = nah(&home, &project, &["guards", "preset", id], None);
        assert_eq!(unknown.status.code(), Some(2), "{unknown:?}");
        let stderr = String::from_utf8(unknown.stderr).unwrap();
        assert!(stderr.contains(&format!("`{id}`")), "{stderr}");
        assert!(stderr.contains(&preset_ids.join(", ")), "{stderr}");
    }
}
