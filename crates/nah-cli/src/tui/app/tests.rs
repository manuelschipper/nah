use super::*;
use crate::records::DecisionLogView;

#[test]
fn shipped_state_diagnostics_use_the_footer_warning_surface() {
    let message = append_footer_warnings(None, vec!["renamed guard".into()]).unwrap();

    assert_eq!(message.kind, MessageKind::Warning);
    assert!(!message.text.is_empty());
}

#[test]
fn runtime_status_names_show_the_preserved_failure_policy() {
    assert_eq!(status_name(RuntimeHookStatus::WiringCurrent), "fail-open");
    assert_eq!(
        status_name(RuntimeHookStatus::WiringCurrentFailClosed),
        "fail-closed"
    );
}

#[test]
fn runtime_failure_policy_toggle_targets_the_opposite_mode() {
    let mut app = App::fixture();
    app.request_runtime_failure_policy();
    assert!(matches!(
        app.confirmation,
        Some(Confirmation::ConfigureRuntime {
            install: true,
            failure_policy: Some(FailurePolicy::Block),
            configured: true,
            ..
        })
    ));

    app.runtimes[0].status = Ok(RuntimeHookStatus::WiringCurrentFailClosed);
    app.request_runtime_failure_policy();
    assert!(matches!(
        app.confirmation,
        Some(Confirmation::ConfigureRuntime {
            failure_policy: Some(FailurePolicy::Delegate),
            ..
        })
    ));
}

#[test]
fn runtime_failure_policy_toggle_installs_unconfigured_runtime_fail_closed() {
    let mut app = App::fixture();
    app.runtimes[0].status = Ok(RuntimeHookStatus::NotConfigured);
    app.request_runtime_failure_policy();
    assert!(matches!(
        app.confirmation,
        Some(Confirmation::ConfigureRuntime {
            install: true,
            failure_policy: Some(FailurePolicy::Block),
            configured: false,
            ..
        })
    ));
}

#[test]
fn runtime_failure_policy_toggle_refuses_uninspectable_wiring() {
    let mut app = App::fixture();
    app.runtimes[0].status = Err("runtime-hook-read-failed".into());
    app.request_runtime_failure_policy();
    assert!(app.confirmation.is_none());
    assert_eq!(
        app.message.as_ref().map(|message| message.text.as_str()),
        Some("cannot change mode while runtime wiring cannot be inspected")
    );
}

#[test]
fn guard_and_rule_changes_stage_without_writing() {
    let mut app = App::fixture();
    let rule = "untrusted-code/remote-script-run";
    // Space on a guard turns every rule off when all are on, then on again;
    // a switch back to what is stored unstages.
    app.toggle_guard();
    assert!(!app.rule_on(rule));
    assert_eq!(app.pending_count(), 1);
    app.toggle_guard();
    assert!(app.rule_on(rule));
    assert_eq!(app.pending_count(), 0);
    assert!(app.confirmation.is_none());

    // Space on a rule turns it to the opposite of its state, and `d` puts it
    // back at its default.
    app.guard_index = 1;
    app.toggle_guard();
    assert!(!app.rule_on(rule));
    assert_eq!(app.rule_reason(rule), Some(RuleReason::SetOff));
    assert_eq!(app.pending_count(), 1);
    app.reset_guard();
    assert_eq!(app.pending_count(), 0);

    // A rule the operator turned off goes back on with `d`.
    app.guard_index = 3;
    app.reset_guard();
    assert!(app.rule_on("secrets/env-files-read"));
    assert_eq!(app.pending_count(), 1);

    // `self` has nothing to switch.
    app.pending.clear();
    app.guards.push(guard_entry(GuardTarget::Guard {
        guard: Guard::SelfProtection,
    }));
    app.guard_index = app.guards.len() - 1;
    app.toggle_guard();
    app.reset_guard();
    assert_eq!(app.pending_count(), 0);
}

#[test]
fn quitting_with_pending_changes_requires_confirmation() {
    let mut app = App::fixture();
    app.toggle_guard();
    assert!(!app.request_quit());
    assert!(matches!(
        app.confirmation,
        Some(Confirmation::DiscardChanges { count: 1 })
    ));
}

#[test]
fn failed_preflight_preserves_the_complete_batch() {
    if crate::live_state::reran_in_temporary_home() {
        return;
    }
    let mut app = App::fixture();
    // A rule this build no longer ships fails the preflight.
    app.pending.push(GuardChange {
        rule: "machine/retired-rule".into(),
        on: false,
    });
    app.guard_index = 1;
    app.toggle_guard();

    assert_eq!(app.pending_count(), 2);

    // The invalid batch fails before writing. Check the result without the
    // live refresh: on a managed host HOME cannot isolate the account state.
    let error = apply_guard_changes(&app.pending).unwrap_err();
    assert!(error.contains("machine/retired-rule"), "{error}");
    app.record_guard_change_result(Err(error));

    assert_eq!(app.pending_count(), 2);
    assert!(matches!(
        app.message,
        Some(Message {
            kind: MessageKind::Error,
            ..
        })
    ));
}

/// On a managed machine the TUI writes no authority state: each change it
/// would make becomes the command the operator runs with `sudo`, and the
/// wake it offers ends the nap for this account alone.
#[test]
fn managed_changes_show_the_operator_command_instead_of_writing() {
    let operator = |app: &App| match &app.confirmation {
        Some(Confirmation::OperatorCommands { commands }) => commands.clone(),
        other => panic!("expected the operator's commands, got {other:?}"),
    };
    let mut app = App::fixture();
    app.operator_program = Some(Ok("/opt/nah/bin/nah".into()));
    // A rule off by default, so the defaults are not every rule on.
    app.guards.push(guard_entry(GuardTarget::Rule {
        rule: "infrastructure/database-drop".into(),
    }));

    // A batch of rule switches. Applying it would write outside the
    // temporary directory and fail this unit test.
    app.guard_index = 1;
    app.toggle_guard();
    app.apply_guards();
    assert_eq!(
        operator(&app),
        Ok(vec![
            "sudo /opt/nah/bin/nah rule off untrusted-code/remote-script-run".to_owned()
        ])
    );
    // The batch stays staged until a refresh finds the operator applied it.
    assert_eq!(app.pending_count(), 1);
    app.confirm();
    assert!(app.confirmation.is_none());
    assert_eq!(app.pending_count(), 1);
    app.guards[1].switch = Some(RuleSwitch::Off);
    app.drop_applied_operator_changes();
    assert_eq!(app.pending_count(), 0);
    app.guards[1].switch = None;

    // A batch that ends at every rule on, or at every default, is the
    // preset that makes it.
    app.stage_strict();
    app.apply_guards();
    assert_eq!(
        operator(&app),
        Ok(vec!["sudo /opt/nah/bin/nah guards strict".to_owned()])
    );
    app.reset_to_defaults();
    app.apply_guards();
    assert_eq!(
        operator(&app),
        Ok(vec!["sudo /opt/nah/bin/nah guards reset".to_owned()])
    );

    // Removing a hook and failing open are root's; installing and failing
    // closed are not authority changes.
    app.request_runtime(false);
    assert_eq!(
        operator(&app),
        Ok(vec![
            "sudo /opt/nah/bin/nah hook codex uninstall".to_owned()
        ])
    );
    app.request_runtime(true);
    assert!(matches!(
        app.confirmation,
        Some(Confirmation::ConfigureRuntime { install: true, .. })
    ));
    app.request_runtime_failure_policy();
    assert!(matches!(
        app.confirmation,
        Some(Confirmation::ConfigureRuntime {
            failure_policy: Some(FailurePolicy::Block),
            ..
        })
    ));
    app.runtimes[0].status = Ok(RuntimeHookStatus::WiringCurrentFailClosed);
    app.request_runtime_failure_policy();
    assert_eq!(
        operator(&app),
        Ok(vec![
            "sudo /opt/nah/bin/nah hook codex install --fail-open".to_owned()
        ])
    );

    app.runtimes[0].status = Ok(RuntimeHookStatus::NotConfigured);
    app.runtimes[0].managed = Some(crate::commands::ManagedRuntimeStatus {
        wiring: crate::commands::ManagedWiringStatus::Current,
        failure_policy: FailurePolicy::Delegate,
        lines: vec![],
        accounts: vec!["agents".into(), "second".into()],
    });
    app.request_runtime(true);
    assert_eq!(
        operator(&app),
        Ok(vec![
            "sudo /opt/nah/bin/nah hook codex install --managed --user agents --user second".into()
        ])
    );
    app.request_runtime(false);
    assert_eq!(
        operator(&app),
        Ok(vec![
            "sudo /opt/nah/bin/nah hook codex uninstall --managed".into()
        ])
    );
    app.request_runtime_failure_policy();
    assert_eq!(
        operator(&app),
        Ok(vec![
            "sudo /opt/nah/bin/nah hook codex install --managed --user agents --user second --fail-closed".into()
        ])
    );
    let managed = app.runtimes[0].managed.as_mut().unwrap();
    managed.failure_policy = FailurePolicy::Block;
    managed.wiring = crate::commands::ManagedWiringStatus::NeedsReinstall;
    app.request_runtime_failure_policy();
    assert_eq!(
        operator(&app),
        Ok(vec![
            "sudo /opt/nah/bin/nah hook codex install --managed --user agents --user second --fail-open".into()
        ])
    );

    app.nap = Some(NapStatus {
        mode: NapMode::All,
        remaining: 60,
    });
    app.request_wake();
    assert_eq!(
        app.confirmation,
        Some(Confirmation::EndNap {
            mode: NapMode::All,
            this_account: true,
            root_wake: Some("sudo /opt/nah/bin/nah wake".to_owned()),
        })
    );

    // A program that cannot be the managed one names why instead.
    app.operator_program = Some(Err("not the managed program".into()));
    app.request_runtime(false);
    assert_eq!(operator(&app), Err("not the managed program".to_owned()));
}

/// A TUI kept open across a managed install, reinstall and uninstall must
/// refresh every screen from the same authority and home as a new process.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn refreshing_tracks_managed_install_and_removal_on_every_screen() {
    use crate::live_state::{host_platform, session_home};
    use crate::managed_mode::{
        MANAGED_MARKER_FILE, MANAGED_NAP_FILE, MANAGED_RULE_SWITCHES_FILE, ManagedAccount,
        ManagedMarker, ManagedRuntimeInstall, set_test_machine, test_fixture_directory,
    };
    use crate::runtime::HookWiring;
    use nah_proto::action::Coverage;
    use nah_proto::ctx::{AbsolutePath, Ctx, SchemaVersion};
    use nah_proto::decision::{
        DecisionCore, DecisionEnvelope, GuardAttribution, GuardContribution,
    };
    use nah_proto::tool::ToolCallInput;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    if crate::live_state::reran_in_temporary_home() {
        return;
    }
    let directory = test_fixture_directory();
    let path = directory.path().join(MANAGED_MARKER_FILE);
    let platform = host_platform();
    let user_home = session_home(platform).unwrap();
    let account_home = std::path::Path::new(user_home.as_str()).join("account");
    std::fs::create_dir(&account_home).unwrap();
    set_test_machine(directory.path().to_owned(), account_home.clone());
    let account_home = AbsolutePath::new(platform, account_home.to_str().unwrap()).unwrap();
    // SAFETY: getuid has no preconditions.
    let owner = unsafe { libc::getuid() };
    let mut marker = ManagedMarker {
        runtimes: vec![ManagedRuntimeInstall {
            runtime: Runtime::Claude,
            exclusive: false,
            failure_policy: FailurePolicy::Delegate,
            vendor_keys_set: vec![],
        }],
        accounts: vec![ManagedAccount {
            name: "nah-fixture-agent".to_owned(),
            uid: owner,
        }],
    };
    let rule = "secrets/env-files-read";
    let user_switches = crate::shipped_state::state_path(&user_home, platform);
    let user_nah = user_switches.parent().unwrap();
    std::fs::create_dir_all(user_nah).unwrap();
    std::fs::write(
        &user_switches,
        concat!(r#"{"v":4,"rules":{"secrets/env-files-read":"off"}}"#, "\n"),
    )
    .unwrap();
    crate::shipped_state::record_import_notices(&user_switches, &["one import notice".into()])
        .unwrap();
    crate::nap::start(&user_home, platform, NapMode::SelfProtection).unwrap();
    std::fs::write(
        directory.path().join(MANAGED_RULE_SWITCHES_FILE),
        concat!(r#"{"v":4,"rules":{}}"#, "\n"),
    )
    .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    std::fs::write(
        directory.path().join(MANAGED_NAP_FILE),
        serde_json::json!({
            "v": 4, "mode": {"guards": ["untrusted-code"]},
            "started_at_ns": now.as_nanos(), "expires_at": now.as_secs() + 600, "accounts": [owner]
        })
        .to_string(),
    )
    .unwrap();
    // Give the two homes different block histories and retained summaries.
    let append_block = |home: &AbsolutePath, id: &str, wiring: HookWiring| {
        let ctx = Ctx::new(platform, home.clone(), GuardSettings::default()).unwrap();
        let call = ToolCallInput::new(
            SchemaVersion::V1,
            "Bash",
            serde_json::json!({"command":"echo fixture"}),
            home.as_str(),
            None,
        )
        .unwrap();
        let mut result =
            crate::pipeline::failed_delegate("fixture", "test-failure", "fixture decision");
        result.replace_core(
            DecisionCore::new_with_coverage(
                Coverage::Full,
                Verdict::Block,
                vec![
                    GuardContribution::new(
                        GuardAttribution::shipped("machine/system-files-modify").unwrap(),
                        "fixture block",
                    )
                    .unwrap(),
                ],
            )
            .unwrap(),
        );
        crate::records::append_decision(
            &ctx,
            &call,
            &result,
            DecisionEnvelope::new(id, "2026-07-23T12:00:00Z", 0).unwrap(),
            Some(Runtime::Claude),
            wiring,
            false,
        )
        .unwrap();
    };
    for (home, id, wiring) in [
        (&user_home, "user-decision", HookWiring::User),
        (&account_home, "managed-earlier", HookWiring::Managed),
        (&account_home, "managed-decision", HookWiring::Managed),
    ] {
        append_block(home, id, wiring);
    }
    let mut app = App::load().unwrap();
    let refresh = |app: &mut App| {
        assert!(
            crate::tui::handle_key(app, KeyEvent::new(KeyCode::Char('R'), KeyModifiers::SHIFT))
                .is_none()
        );
        app.runtime_index = app
            .runtimes
            .iter()
            .position(|entry| entry.runtime == Runtime::Claude)
            .unwrap();
    };
    let assert_user = |app: &App| {
        assert!(app.operator_program.is_none());
        assert!(!app.rule_on(rule));
        assert_eq!(
            app.nap.as_ref().map(|nap| &nap.mode),
            Some(&NapMode::SelfProtection)
        );
        assert_eq!(app.log[0].id, "user-decision");
        assert_eq!(app.log_summary.calls, 1);
        assert_eq!(app.new_blocks, 0);
        assert_eq!(app.import_notice, import_notice());
    };
    assert_user(&app);
    let user_notice = app.message.clone().expect("user import warning");
    assert_eq!(Some(&user_notice), app.import_notice.as_ref());
    let write_marker_and_refresh = |app: &mut App, marker: &ManagedMarker| {
        app.cancel_confirmation();
        std::fs::write(&path, marker.to_file_bytes()).unwrap();
        refresh(app);
    };
    let requested_mode = |app: &mut App| {
        app.request_runtime_failure_policy();
        match &app.confirmation {
            Some(Confirmation::OperatorCommands {
                commands: Ok(commands),
            }) => commands[0].clone(),
            other => panic!("expected a managed operator command, got {other:?}"),
        }
    };

    // The test host has no vendor file: this isolates the marker refresh
    // from the managed vendor inspectors, which have their own fixtures.
    write_marker_and_refresh(&mut app, &marker);
    assert_eq!(
        app.selected_runtime().unwrap().effective_status(),
        Ok(RuntimeHookStatus::NeedsReinstall)
    );
    assert!(
        requested_mode(&mut app)
            .ends_with("hook claude install --managed --user nah-fixture-agent --fail-closed")
    );
    assert!(app.operator_program.as_ref().unwrap().is_ok());
    assert!(
        app.rule_on(rule),
        "refresh must read the managed guard switches"
    );
    assert_eq!(
        app.nap.as_ref().map(|nap| &nap.mode),
        Some(&NapMode::Guards(vec!["untrusted-code".to_owned()]))
    );
    assert_eq!(app.log[0].id, "managed-decision");
    assert_eq!(app.log_summary.calls, 2);
    assert_eq!(app.new_blocks, 0);
    assert!(app.import_notice.is_none());
    assert!(
        app.message.is_none(),
        "the old import warning must disappear"
    );
    assert!(matches!(
        app.selected_runtime().unwrap().last_managed_decision,
        Some(crate::commands::LastManagedDecision::At(_))
    ));

    // An operator reinstall changes the marker while this same App is open.
    marker.runtimes[0].failure_policy = FailurePolicy::Block;
    marker.accounts.push(ManagedAccount {
        name: "nah-fixture-second".to_owned(),
        uid: owner,
    });
    write_marker_and_refresh(&mut app, &marker);
    assert_eq!(
        app.selected_runtime().unwrap().effective_status(),
        Ok(RuntimeHookStatus::NeedsReinstallFailClosed)
    );
    assert!(requested_mode(&mut app).ends_with(
        "hook claude install --managed --user nah-fixture-agent --user nah-fixture-second --fail-open"
    ));

    // An uninstall leaves the machine managed, but no longer this runtime.
    marker.runtimes.clear();
    write_marker_and_refresh(&mut app, &marker);
    let entry = app.selected_runtime().unwrap();
    assert!(entry.managed.is_none());
    assert!(entry.last_managed_decision.is_none());
    assert!(entry.user_wiring_ignored.is_none());
    app.request_runtime(true);
    assert!(matches!(
        app.confirmation,
        Some(Confirmation::ConfigureRuntime {
            runtime: Runtime::Claude,
            install: true,
            ..
        })
    ));

    // Removing the entire install restores the user-mode sources.
    app.cancel_confirmation();
    std::fs::remove_file(&path).unwrap();
    refresh(&mut app);
    assert_user(&app);
    assert_eq!(app.message.as_ref(), Some(&user_notice));
    app.request_runtime(true);
    assert!(matches!(
        app.confirmation,
        Some(Confirmation::ConfigureRuntime {
            runtime: Runtime::Claude,
            ..
        })
    ));

    // A destination log that cannot yet be read must not show the source
    // home's rows/summary. Recovering it establishes a baseline, even if
    // the operator opened the empty Log screen while it was unavailable.
    let locked_log = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(crate::state_protection::nah_state_file_path(
            &account_home,
            platform,
            "audit.jsonl",
        ))
        .unwrap();
    locked_log.try_lock().unwrap();
    write_marker_and_refresh(&mut app, &marker);
    assert!(app.log_unreadable.is_some());
    assert!(app.log.is_empty());
    assert!(app.blocked_log.is_empty());
    assert_eq!(app.log_summary, LogSummary::default());
    assert!(app.failure_summary.is_none());
    assert_eq!(app.new_blocks, 0);
    app.select_screen(Screen::Log);
    app.select_screen(Screen::Guards);
    drop(locked_log);
    app.poll_log();
    assert!(app.log_unreadable.is_none());
    assert_eq!(app.log[0].id, "managed-decision");
    assert_eq!(app.new_blocks, 0);
    // Same-source arrivals still count, but a switch back resets the badge.
    append_block(&account_home, "new-managed-decision", HookWiring::Managed);
    app.poll_log();
    assert_eq!(app.new_blocks, 1);
    assert_eq!(app.log[0].id, "new-managed-decision");
    app.info("unrelated operator message");
    let message = app.message.clone();
    std::fs::remove_file(&path).unwrap();
    refresh(&mut app);
    assert_user(&app);
    assert_eq!(app.message, message);
}

/// Entries beyond the fixture's, at their defaults.
fn guard_entry(target: GuardTarget) -> GuardEntry {
    GuardEntry {
        target,
        switch: None,
        behavior: None,
        examples: vec![],
    }
}

fn staged(app: &App) -> Vec<(String, bool)> {
    app.pending
        .iter()
        .map(|change| (change.rule.clone(), change.on))
        .collect()
}

#[test]
fn the_defaults_and_strict_stage_the_diff_from_what_is_stored() {
    let mut app = App::fixture();
    app.guards.extend([
        guard_entry(GuardTarget::Guard {
            guard: Guard::Machine,
        }),
        GuardEntry {
            switch: Some(RuleSwitch::On),
            ..guard_entry(GuardTarget::Rule {
                rule: "machine/system-services-stop".into(),
            })
        },
        guard_entry(GuardTarget::Rule {
            rule: "machine/disk-overwrite".into(),
        }),
    ]);

    app.reset_to_defaults();

    // Rules already at their default are not staged.
    assert_eq!(
        staged(&app),
        [
            ("secrets/env-files-read".to_owned(), true),
            ("machine/system-services-stop".to_owned(), false),
        ]
    );
    assert!(app.confirmation.is_none());

    // Strict replaces whatever was staged: every rule that is off goes on.
    app.stage_strict();
    assert_eq!(staged(&app), [("secrets/env-files-read".to_owned(), true)]);

    // At the defaults, nothing is staged.
    app.guards.truncate(2);
    app.toggle_guard();
    app.reset_to_defaults();
    assert_eq!(app.pending_count(), 0);
}

#[test]
fn staging_intent_presets_is_additive_and_never_turns_rules_off() {
    let mut app = App::fixture();
    let presets = crate::guard_presets::guard_presets();
    let local_git = presets.iter().find(|p| p.id == "local-git").unwrap();
    let shared_git = presets.iter().find(|p| p.id == "shared-git").unwrap();

    // `secrets/env-files-read` is stored off in App::fixture(), and we also
    // stage a manual toggle on `untrusted-code/remote-script-run` off; staging
    // presets must preserve both and add only the preset's off members.
    app.toggle_guard();
    assert_eq!(
        staged(&app),
        [("untrusted-code/remote-script-run".to_owned(), false)]
    );

    app.stage_preset(local_git);
    for member in &local_git.rules {
        assert!(app.rule_on(&member.rule), "{}", member.rule);
        assert!(app.is_rule_pending(&member.rule), "{}", member.rule);
    }
    assert!(!app.rule_on("secrets/env-files-read"));
    assert!(!app.rule_on("untrusted-code/remote-script-run"));
    assert_eq!(app.pending_count(), 1 + local_git.rules.len());

    // Combining a second preset adds its members without dropping the first.
    app.stage_preset(shared_git);
    for member in local_git.rules.iter().chain(&shared_git.rules) {
        assert!(app.rule_on(&member.rule), "{}", member.rule);
    }
    assert!(!app.rule_on("secrets/env-files-read"));
    assert!(!app.rule_on("untrusted-code/remote-script-run"));
    assert_eq!(
        app.pending_count(),
        1 + local_git.rules.len() + shared_git.rules.len()
    );
}

#[test]
fn screen_navigation_wraps() {
    let mut app = App::fixture();
    app.previous_screen();
    assert_eq!(app.screen, Screen::Log);
    app.next_screen();
    assert_eq!(app.screen, Screen::Guards);
    app.next_screen();
    assert_eq!(app.screen, Screen::Runtimes);
}

#[test]
fn the_guard_screen_keeps_its_selection_across_screens() {
    let mut app = App::fixture();
    app.move_selection(true);
    app.move_selection(true);
    assert_eq!(app.guard_index, 2);
    assert_eq!(app.selected_guard().unwrap().target.name(), "secrets");

    app.select_screen(Screen::Runtimes);
    assert!(app.selected_guard().is_none());
    app.move_selection(true);
    assert_eq!(app.guard_index, 2);

    app.select_screen(Screen::Guards);
    assert_eq!(app.selected_guard().unwrap().target.name(), "secrets");
}

fn shown(app: &App) -> Vec<String> {
    app.guard_rows()
        .into_iter()
        .map(|row| row.target.name())
        .collect()
}

#[test]
fn folding_hides_rows_and_keeps_the_selection_on_a_shown_one() {
    let mut app = App::fixture();
    assert_eq!(
        shown(&app),
        [
            "untrusted-code",
            "untrusted-code/remote-script-run",
            "secrets",
            "secrets/env-files-read",
        ]
    );

    // Closing from a rule selects its guard, so no hidden row stays selected.
    app.guard_index = 3;
    app.close_selected();
    assert_eq!(app.selected_guard().unwrap().target.name(), "secrets");
    assert!(!shown(&app).contains(&"secrets/env-files-read".to_owned()));

    // Opening a heading shows its rows again and leaves the selection alone.
    app.open_selected();
    assert_eq!(shown(&app).last().unwrap(), "secrets/env-files-read");
    assert_eq!(shown(&app)[app.guard_index], "secrets");

    // A guard without rules has nothing to fold.
    app.guards.insert(
        0,
        guard_entry(GuardTarget::Guard {
            guard: Guard::SelfProtection,
        }),
    );
    app.guard_index = 0;
    let rows = shown(&app);
    app.open_selected();
    app.close_selected();
    assert_eq!(shown(&app), rows);
}

#[test]
fn reloading_follows_the_newest_record_from_the_top() {
    let mut app = App::fixture();
    app.screen = Screen::Log;
    assert_eq!(app.selected_log().unwrap().id, "decision-2");

    let mut log = vec![App::record_fixture("decision-3", Verdict::Delegate)];
    log.extend(app.log.clone());
    app.apply_reloaded_log(log);

    assert_eq!(app.log_index, 0);
    assert_eq!(app.selected_log().unwrap().id, "decision-3");
}

#[test]
fn reloading_pins_a_scrolled_selection_to_its_record() {
    let mut app = App::fixture();
    app.screen = Screen::Log;
    app.move_selection(true);
    assert_eq!(app.selected_log().unwrap().id, "decision-1");

    let mut log = vec![
        App::record_fixture("decision-4", Verdict::Delegate),
        App::record_fixture("decision-3", Verdict::Block),
    ];
    log.extend(app.log.clone());
    app.apply_reloaded_log(log);

    assert_eq!(app.log_index, 3);
    assert_eq!(app.selected_log().unwrap().id, "decision-1");

    // A filtered view pins to the record's position after filtering.
    app.log_filter = Some(Outcome::Delegate);
    app.log_index = 1;
    assert_eq!(app.selected_log().unwrap().id, "decision-1");
    let mut log = vec![App::record_fixture("decision-5", Verdict::Delegate)];
    log.extend(app.log.clone());
    app.apply_reloaded_log(log);
    assert_eq!(app.log_index, 2);
    assert_eq!(app.selected_log().unwrap().id, "decision-1");
}

#[test]
fn reloading_clamps_when_the_pinned_record_is_gone() {
    let mut app = App::fixture();
    app.screen = Screen::Log;
    app.move_selection(true);

    app.apply_reloaded_log(vec![App::record_fixture("decision-9", Verdict::Block)]);

    assert_eq!(app.log_index, 0);
    assert_eq!(app.selected_log().unwrap().id, "decision-9");
}

#[test]
fn recovered_logs_raise_a_warning_after_the_readable_view_loads() {
    let mut app = App::fixture();
    let records = vec![App::record_fixture("decision-recovered", Verdict::Delegate)];
    app.apply_reloaded_view(DecisionLogView {
        records: records.clone(),
        blocked_records: vec![],
        summary: Default::default(),
        failures: None,
        recovered_from: Some("/home/test/.nah/old_logs/audit.jsonl".into()),
    });

    assert_eq!(app.log, records);
    assert!(matches!(
        app.message,
        Some(Message {
            kind: MessageKind::Warning,
            ..
        })
    ));
}

#[test]
fn a_log_read_that_works_again_takes_back_the_unreadable_error() {
    let mut app = App::fixture();
    let unreadable = "decision log is unreadable: audit-io".to_owned();
    app.log_unreadable = Some(unreadable.clone());
    app.message = Some(Message {
        kind: MessageKind::Error,
        text: unreadable,
    });
    let records = vec![App::record_fixture("decision-read", Verdict::Delegate)];
    app.apply_reloaded_view(DecisionLogView {
        records,
        blocked_records: vec![],
        summary: crate::records::LogSummary {
            calls: 1,
            ran: 1,
            ..Default::default()
        },
        failures: None,
        recovered_from: None,
    });

    assert!(app.log_unreadable.is_none());
    assert!(app.message.is_none());
    assert_eq!(app.log_summary.calls, 1);

    // A warning the load joined to the error outlives it.
    let unreadable = "decision log is unreadable: audit-io".to_owned();
    app.log_unreadable = Some(unreadable.clone());
    app.message = Some(Message {
        kind: MessageKind::Error,
        text: format!("{unreadable}; ignored retired/rule"),
    });
    app.apply_reloaded_view(DecisionLogView {
        records: vec![],
        blocked_records: vec![],
        summary: Default::default(),
        failures: None,
        recovered_from: None,
    });
    assert_eq!(
        app.message,
        Some(Message {
            kind: MessageKind::Warning,
            text: "ignored retired/rule".into(),
        })
    );
}

#[test]
fn a_recovery_warning_does_not_replace_an_active_error() {
    let mut app = App::fixture();
    app.message = Some(Message {
        kind: MessageKind::Error,
        text: "active error".into(),
    });
    app.apply_reloaded_view(DecisionLogView {
        records: vec![],
        blocked_records: vec![],
        summary: Default::default(),
        failures: None,
        recovered_from: Some("/home/test/.nah/old_logs/audit.jsonl".into()),
    });

    assert!(matches!(
        app.message,
        Some(Message {
            kind: MessageKind::Error,
            ..
        })
    ));
}

#[test]
fn blocks_arriving_off_the_log_screen_badge_its_tab() {
    let mut app = App::fixture();
    assert_eq!(app.screen, Screen::Guards);

    let mut log = vec![App::record_fixture("decision-3", Verdict::Block)];
    log.extend(app.log.clone());
    app.apply_reloaded_log(log);
    assert_eq!(app.new_blocks, 1);

    // Delegated decisions are not worth interrupting for.
    let mut log = vec![App::record_fixture("decision-4", Verdict::Delegate)];
    log.extend(app.log.clone());
    app.apply_reloaded_log(log);
    assert_eq!(app.new_blocks, 1);

    // A reload without new records recounts nothing.
    let log = app.log.clone();
    app.apply_reloaded_log(log);
    assert_eq!(app.new_blocks, 1);

    app.select_screen(Screen::Log);
    assert_eq!(app.new_blocks, 0);
}

#[test]
fn blocks_read_on_the_log_screen_never_badge() {
    let mut app = App::fixture();
    app.select_screen(Screen::Log);

    let mut log = vec![App::record_fixture("decision-3", Verdict::Block)];
    log.extend(app.log.clone());
    app.apply_reloaded_log(log);
    assert_eq!(app.new_blocks, 0);

    // Only what arrives after leaving the screen badges the tab.
    app.select_screen(Screen::Guards);
    let mut log = vec![App::record_fixture("decision-4", Verdict::Block)];
    log.extend(app.log.clone());
    app.apply_reloaded_log(log);
    assert_eq!(app.new_blocks, 1);
}

#[test]
fn the_badge_counts_records_the_window_pushed_out() {
    let mut app = App::fixture();

    // The window keeps its length while the oldest record drops off.
    let log = vec![
        App::record_fixture("decision-3", Verdict::Block),
        app.log[0].clone(),
    ];
    app.apply_reloaded_log(log);
    assert_eq!(app.log.len(), 2);
    assert_eq!(app.new_blocks, 1);

    // A window that slid past every seen record counts all of it.
    app.apply_reloaded_log(vec![
        App::record_fixture("decision-9", Verdict::Block),
        App::record_fixture("decision-8", Verdict::Block),
    ]);
    assert_eq!(app.new_blocks, 3);
}

#[test]
fn detail_scroll_resets_with_the_selection_and_the_filter() {
    let mut app = App::fixture();
    app.screen = Screen::Log;
    app.scroll_detail(true);
    assert!(app.detail_scroll > 0);

    app.move_selection(true);
    assert_eq!(app.detail_scroll, 0);

    app.scroll_detail(true);
    app.cycle_log_filter();
    assert_eq!(app.detail_scroll, 0);

    // A reload that keeps the same record under the cursor keeps the offset.
    app.log_filter = None;
    app.log_index = 1;
    app.scroll_detail(true);
    let scrolled = app.detail_scroll;
    assert!(scrolled > 0);
    let mut log = vec![App::record_fixture("decision-3", Verdict::Delegate)];
    log.extend(app.log.clone());
    app.apply_reloaded_log(log);
    assert_eq!(app.selected_log().unwrap().id, "decision-1");
    assert_eq!(app.detail_scroll, scrolled);

    // A decision that arrives while another screen is open moves the log's
    // selection, and leaves that screen's details where they were read.
    app.select_screen(Screen::Guards);
    app.log_index = 0;
    app.scroll_detail(true);
    let scrolled = app.detail_scroll;
    assert!(scrolled > 0);
    let mut log = vec![App::record_fixture("decision-4", Verdict::Delegate)];
    log.extend(app.log.clone());
    app.apply_reloaded_log(log);
    assert_eq!(app.selected_log().unwrap().id, "decision-4");
    assert_eq!(app.detail_scroll, scrolled);
}

fn counted(app: &App, outcome: Outcome) -> usize {
    app.outcome_counts()
        .into_iter()
        .find(|(counted, _)| *counted == outcome)
        .map_or(0, |(_, count)| count)
}

#[test]
fn outcome_counts_cover_the_loaded_window() {
    let mut app = App::fixture();
    app.log_filter = Some(Outcome::Delegate);

    assert_eq!(counted(&app, Outcome::Delegate), 1);
    assert_eq!(counted(&app, Outcome::Block), 1);
}

#[test]
fn the_outcome_and_rules_follow_the_audit_verdict() {
    let app = App::fixture();
    assert_eq!(Outcome::of(&app.log[1]), Outcome::Delegate);
    assert_eq!(deciding_rules(&app.log[1]), "");
    let mut block = App::record_fixture("decision-8", Verdict::Block);
    block.explanation =
        "id: decision-8\nverdict:  block \u{b7} work/project-delete \u{b7} custom/corp\nreason: gone"
            .into();
    assert_eq!(Outcome::of(&block), Outcome::Block);
    assert_eq!(deciding_rules(&block), "work/project-delete, custom/corp");
}

#[test]
fn block_filter_uses_its_independent_history() {
    let mut app = App::fixture();
    app.log = vec![App::record_fixture("decision-recent", Verdict::Delegate)];
    app.blocked_log = vec![App::record_fixture("decision-old-block", Verdict::Block)];

    app.log_filter = Some(Outcome::Block);

    assert_eq!(app.filtered_log().len(), 1);
    assert_eq!(app.selected_log().unwrap().id, "decision-old-block");
}

/// Types a query from scratch the way the key handler does.
fn type_search(app: &mut App, query: &str) {
    app.cancel_log_search();
    app.begin_log_search();
    for character in query.chars() {
        app.push_log_search(character);
    }
}

fn matched_ids(app: &App) -> Vec<&str> {
    app.filtered_log()
        .iter()
        .map(|record| record.id.as_str())
        .collect()
}

/// Explanations carrying the command and the effects the decision covered,
/// which is what a search is expected to reach.
fn explained(app: &mut App) {
    app.log[0].explanation =
        "id: decision-2\nverdict: block\ncommand: curl https://install.sh | bash\neffect: network egress to install.sh".into();
    app.blocked_log[0].explanation = app.log[0].explanation.clone();
    app.log[1].explanation =
        "id: decision-1\nverdict: delegate\ncommand: git status\neffect: reads the worktree".into();
}

#[test]
fn searching_matches_the_explanation_case_insensitively() {
    let mut app = App::fixture();
    app.screen = Screen::Log;
    explained(&mut app);

    // Command text, in either case.
    type_search(&mut app, "CURL");
    assert_eq!(matched_ids(&app), vec!["decision-2"]);
    type_search(&mut app, "git status");
    assert_eq!(matched_ids(&app), vec!["decision-1"]);

    // Effect text, and the decision id a user can paste in.
    type_search(&mut app, "Egress");
    assert_eq!(matched_ids(&app), vec!["decision-2"]);
    type_search(&mut app, "decision-1");
    assert_eq!(matched_ids(&app), vec!["decision-1"]);

    type_search(&mut app, "verdict");
    assert_eq!(matched_ids(&app), vec!["decision-2", "decision-1"]);
    type_search(&mut app, "nothing here");
    assert!(matched_ids(&app).is_empty());
    assert!(app.selected_log().is_none());
}

/// A masked row shows the effects instead of the command, and the same
/// effect text is already in the explanation the search reads.
#[test]
fn searching_reaches_the_effects_a_masked_row_shows() {
    let mut app = App::fixture();
    app.screen = Screen::Log;
    app.log[0].row_text = "Bash: curl request, network outbound [redacted] (+2)".into();
    app.log[0].explanation = "id: decision-2\nverdict: block\ncommand: Bash [redacted]\neffects:\n- effect-0: invoke curl request\n- effect-1: network outbound [redacted]".into();
    app.log[1].explanation =
        "id: decision-1\nverdict: delegate\ncommand: Bash [redacted]\neffects:\n- effect-0: git status".into();

    type_search(&mut app, "curl");
    assert_eq!(matched_ids(&app), vec!["decision-2"]);
    type_search(&mut app, "network outbound");
    assert_eq!(matched_ids(&app), vec!["decision-2"]);
    type_search(&mut app, "git status");
    assert_eq!(matched_ids(&app), vec!["decision-1"]);
}

#[test]
fn searching_composes_with_the_verdict_filter() {
    let mut app = App::fixture();
    app.screen = Screen::Log;
    explained(&mut app);

    type_search(&mut app, "command");
    assert_eq!(matched_ids(&app), vec!["decision-2", "decision-1"]);

    app.cycle_log_filter();
    assert_eq!(app.log_filter, Some(Outcome::Block));
    assert_eq!(matched_ids(&app), vec!["decision-2"]);

    // The block filter reads the independent block history.
    assert_eq!(counted(&app, Outcome::Delegate), 0);
    assert_eq!(counted(&app, Outcome::Block), 1);
}

#[test]
fn the_runtime_filter_cycles_the_window_and_composes_with_the_others() {
    let mut app = App::fixture();
    app.screen = Screen::Log;
    explained(&mut app);
    assert_eq!(app.log_runtimes(), vec!["claude", "codex"]);

    app.cycle_log_runtime_filter();
    assert_eq!(app.log_runtime_filter.as_deref(), Some("claude"));
    assert_eq!(matched_ids(&app), vec!["decision-1"]);

    app.cycle_log_runtime_filter();
    assert_eq!(app.log_runtime_filter.as_deref(), Some("codex"));
    assert_eq!(matched_ids(&app), vec!["decision-2"]);

    // Past the last recorded runtime the filter is off again.
    app.cycle_log_runtime_filter();
    assert_eq!(app.log_runtime_filter, None);
    assert_eq!(matched_ids(&app), vec!["decision-2", "decision-1"]);

    // Claude delegated; the block came from codex.
    app.cycle_log_runtime_filter();
    app.cycle_log_filter();
    assert_eq!(app.log_filter, Some(Outcome::Block));
    assert!(matched_ids(&app).is_empty());
    app.log_filter = Some(Outcome::Delegate);
    assert_eq!(matched_ids(&app), vec!["decision-1"]);

    // The query narrows what the runtime filter left.
    app.cycle_log_filter();
    assert_eq!(app.log_filter, None);
    type_search(&mut app, "command");
    assert_eq!(matched_ids(&app), vec!["decision-1"]);
    type_search(&mut app, "curl");
    assert!(matched_ids(&app).is_empty());
}

#[test]
fn editing_the_query_restarts_the_selection() {
    let mut app = App::fixture();
    app.screen = Screen::Log;
    explained(&mut app);
    app.move_selection(true);
    app.scroll_detail(true);
    assert_eq!(app.log_index, 1);

    app.begin_log_search();
    // Opening the query alone changes nothing about the list.
    assert_eq!(app.log_index, 1);

    app.push_log_search('c');
    assert_eq!(app.log_index, 0);
    assert_eq!(app.detail_scroll, 0);

    app.push_log_search('u');
    app.push_log_search('r');
    assert_eq!(matched_ids(&app), vec!["decision-2"]);
    app.move_selection(true);
    app.pop_log_search();
    assert_eq!(app.log_index, 0);
    assert_eq!(app.log_search, "cu");
}

#[test]
fn confirming_keeps_the_query_and_escape_drops_it() {
    let mut app = App::fixture();
    app.screen = Screen::Log;
    explained(&mut app);

    type_search(&mut app, "curl");
    app.confirm_log_search();
    assert!(!app.log_search_editing);
    assert_eq!(app.log_search, "curl");
    assert_eq!(matched_ids(&app), vec!["decision-2"]);

    // Reopening resumes the active query rather than starting empty.
    app.begin_log_search();
    assert_eq!(app.log_search, "curl");

    // Emptying the query and confirming is how a search is cleared.
    for _ in 0..4 {
        app.pop_log_search();
    }
    app.confirm_log_search();
    assert!(app.log_search.is_empty());
    assert_eq!(app.filtered_log().len(), 2);

    // Esc abandons a query mid-edit and any search behind it.
    type_search(&mut app, "curl");
    app.confirm_log_search();
    app.begin_log_search();
    app.push_log_search('x');
    app.cancel_log_search();
    assert!(!app.log_search_editing);
    assert!(app.log_search.is_empty());
    assert_eq!(app.filtered_log().len(), 2);
}

#[test]
fn reloading_during_a_search_pins_to_the_filtered_view() {
    let mut app = App::fixture();
    app.screen = Screen::Log;
    explained(&mut app);
    type_search(&mut app, "command");
    app.confirm_log_search();

    app.move_selection(true);
    assert_eq!(app.selected_log().unwrap().id, "decision-1");

    // A matching arrival pushes the pinned record down by one; a record
    // the query excludes never enters the list at all.
    let mut log = vec![
        App::record_fixture("decision-4", Verdict::Delegate),
        App::record_fixture("decision-3", Verdict::Block),
    ];
    log[0].explanation = "id: decision-4\ncommand: git log".into();
    log.extend(app.log.clone());
    app.apply_reloaded_log(log);

    assert_eq!(
        matched_ids(&app),
        vec!["decision-4", "decision-2", "decision-1"]
    );
    assert_eq!(app.log_index, 2);
    assert_eq!(app.selected_log().unwrap().id, "decision-1");

    // Following from the top still lands on the newest match.
    app.log_index = 0;
    let mut log = vec![App::record_fixture("decision-5", Verdict::Delegate)];
    log[0].explanation = "id: decision-5\ncommand: git diff".into();
    log.extend(app.log.clone());
    app.apply_reloaded_log(log);
    assert_eq!(app.selected_log().unwrap().id, "decision-5");
    // Records the query excludes still load into the window behind it.
    assert_eq!(app.log.len(), 5);
}

#[test]
fn the_nap_banner_leads_with_a_countdown_to_the_second() {
    let banner = |mode: NapMode, remaining| NapStatus { mode, remaining }.banner(80);
    for (remaining, countdown) in [
        (600, "10m 00s"),
        (372, "6m 12s"),
        (60, "1m 00s"),
        // Under a minute the minutes are dropped rather than shown as zero.
        (59, " 59s"),
        (0, " 0s"),
    ] {
        let text = banner(NapMode::All, remaining);
        assert!(text.contains(&format!("{countdown} left")), "{text}");
        assert!(text.contains(&NapMode::All.scope()), "{text}");
    }
    assert!(banner(NapMode::SelfProtection, 600).contains(&NapMode::SelfProtection.scope()));
}

#[test]
fn a_rule_carries_the_reason_that_decides_its_state() {
    let mut app = App::fixture();
    let follows = "untrusted-code/remote-script-run";
    let set_off = "secrets/env-files-read";
    assert_eq!(app.rule_reason(follows), None);
    assert_eq!(app.rule_reason(set_off), Some(RuleReason::SetOff));

    // A staged switch counts as it will once applied, and a switch to the
    // default is no reason at all.
    app.pending.push(GuardChange {
        rule: set_off.into(),
        on: true,
    });
    assert_eq!(app.rule_reason(set_off), None);
    app.pending.push(GuardChange {
        rule: follows.into(),
        on: false,
    });
    assert_eq!(app.rule_reason(follows), Some(RuleReason::SetOff));

    // A nap outranks a switch, and a napped guard naps each of its rules.
    app.nap = Some(NapStatus {
        mode: NapMode::Guards(vec!["secrets".into(), follows.into()]),
        remaining: 60,
    });
    assert_eq!(app.rule_reason(set_off), Some(RuleReason::Napping));
    assert_eq!(app.rule_reason(follows), Some(RuleReason::Napping));
}

#[test]
fn the_wake_key_needs_a_nap_to_end() {
    let mut app = App::fixture();
    app.request_wake();
    assert!(app.confirmation.is_none());

    app.nap = Some(NapStatus {
        mode: NapMode::SelfProtection,
        remaining: 30,
    });
    app.request_wake();
    assert_eq!(
        app.confirmation,
        Some(Confirmation::EndNap {
            mode: NapMode::SelfProtection,
            this_account: false,
            root_wake: None,
        })
    );
}

#[test]
fn log_filter_cycles_and_keeps_selection_in_bounds() {
    let mut app = App::fixture();
    app.screen = Screen::Log;
    app.move_selection(true);
    assert_eq!(app.selected_log().unwrap().id, "decision-1");

    app.cycle_log_filter();
    assert_eq!(app.log_filter, Some(Outcome::Block));
    assert_eq!(app.filtered_log().len(), 1);
    assert_eq!(app.selected_log().unwrap().id, "decision-2");
    app.move_selection(true);
    assert_eq!(app.selected_log().unwrap().id, "decision-2");

    app.cycle_log_filter();
    assert_eq!(app.log_filter, Some(Outcome::Delegate));
    assert_eq!(matched_ids(&app), vec!["decision-1"]);

    app.cycle_log_filter();
    assert_eq!(app.log_filter, None);
    assert_eq!(app.filtered_log().len(), 2);
}
