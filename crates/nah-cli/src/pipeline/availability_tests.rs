use nah_proto::ctx::{AbsolutePath, Ctx, Platform, SchemaVersion};
use nah_proto::decision::Verdict;
use nah_proto::tool::ToolCallInput;
use serde_json::json;
use std::time::{Duration, Instant};

use super::analysis_refusal::failure_recovery;
use super::{EvaluationFailure, RecoveryAdvice, decide_with, production_evidence_deadline};

// A stalled Git observation must leave the hook time to answer, and a host
// without a CPU clock must not keep waiting after its short analysis budget
// expires.
#[test]
fn production_evidence_deadline_bounds_observations_inside_the_hook_budget() {
    let started = Instant::now();
    for (cpu_clock_available, hook_time_left, wall_budget) in [
        (true, Duration::from_secs(4), Duration::from_secs(2)),
        (true, Duration::from_millis(500), Duration::from_millis(500)),
        (false, Duration::from_secs(4), Duration::from_millis(100)),
        (false, Duration::from_millis(50), Duration::from_millis(50)),
        (true, Duration::ZERO, Duration::ZERO),
        (false, Duration::ZERO, Duration::ZERO),
    ] {
        assert_eq!(
            production_evidence_deadline(started, started + hook_time_left, cpu_clock_available),
            started + wall_budget,
        );
    }
}

// Written-content judgments run the same decision pipeline. A debug hook
// must not reject a benign write merely because its nested analysis takes
// longer than an optimized hook's wall budget.
#[cfg(debug_assertions)]
#[test]
fn debug_session_memory_uses_the_replay_evidence_budget() {
    let started = Instant::now();
    let deadline = super::session_memory_deadline();
    assert!(deadline >= started + super::REPLAY_EVIDENCE_BUDGET);
    assert!(deadline <= Instant::now() + super::REPLAY_EVIDENCE_BUDGET);
}

#[test]
fn observation_failure_delegates_with_typed_failure() {
    let temp = tempfile::tempdir().unwrap();
    let (ctx, input) = context_and_input(temp.path());

    let result = decide_with(&input, &ctx, |_| Err("observer offline".into()));

    assert_eq!(result.core().verdict(), Verdict::Delegate);
    assert_eq!(result.failures()[0].component(), "observation");
    assert_eq!(result.failures()[0].code(), "failed");
    assert!(result.observation().is_none());

    // Source effects established before observation fails remain actionable,
    // even though the input does not match the no-plan shell screen.
    let home = ctx.home().clone();
    let ctx = Ctx::new(
        ctx.platform(),
        home.clone(),
        nah_proto::ctx::GuardSettings::default(),
    )
    .unwrap();
    let input = ToolCallInput::new(
        SchemaVersion::V1,
        "Bash",
        json!({"command": format!("python3 -c 'import shutil; shutil.rmtree(\"{}\")'", home.as_str())}),
        input.cwd(),
        None,
    )
    .unwrap();
    let result = decide_with(&input, &ctx, |_| Err("observer offline".into()));
    assert_eq!(
        result.core().verdict(),
        Verdict::Block,
        "{:?}",
        result.effinterp().map(|analysis| &analysis.plan().effects)
    );
    assert!(result.evaluation_failed());
    assert!(result.effinterp().is_some());
    assert!(result.core().policy_attributions().is_empty());
}

#[test]
fn malformed_pre_policy_inputs_delegate_without_health_failures() {
    let temp = tempfile::tempdir().unwrap();
    let (ctx, _) = context_and_input(temp.path());
    let relative = ToolCallInput::new(
        SchemaVersion::V1,
        "Bash",
        json!({"command":"rm -rf /"}),
        "relative",
        None,
    )
    .unwrap();
    let malformed = ToolCallInput::new(
        SchemaVersion::V1,
        "Bash",
        json!({}),
        temp.path().to_str().unwrap(),
        None,
    )
    .unwrap();

    for input in [relative, malformed] {
        let result = decide_with(&input, &ctx, |_| {
            unreachable!("invalid input must stop before observation")
        });
        assert_eq!(result.core().verdict(), Verdict::Delegate);
        assert!(result.failures().is_empty());
        assert!(result.observation().is_none());
    }
}

#[test]
fn recovery_categories_are_fixed_and_severity_ordered() {
    assert_eq!(
        failure_recovery(&EvaluationFailure::nah("observation", "failed")),
        RecoveryAdvice::RetryOnce
    );
    assert_eq!(
        failure_recovery(&EvaluationFailure::nah("effinterp", "failed")),
        RecoveryAdvice::OperatorRequired
    );
    assert_eq!(
        failure_recovery(&EvaluationFailure::nah(
            "effinterp-engine",
            "command-walk-limit"
        )),
        RecoveryAdvice::SplitCommand
    );
    assert!(RecoveryAdvice::OperatorRequired > RecoveryAdvice::CorrectOrSimplify);
    assert!(RecoveryAdvice::CorrectOrSimplify > RecoveryAdvice::RetryOnce);
    for advice in [
        RecoveryAdvice::RetryOnce,
        RecoveryAdvice::CorrectOrSimplify,
        RecoveryAdvice::SplitCommand,
        RecoveryAdvice::OperatorRequired,
    ] {
        let message = advice.message();
        assert!(!message.contains("stderr"));
        assert!(!message.contains("cache"));
        assert!(!message.contains("retry until"));
    }
}

#[test]
fn command_walk_cut_is_a_typed_failure_even_with_no_guard_match() {
    let temp = tempfile::tempdir().unwrap();
    let (ctx, _) = context_and_input(temp.path());
    let ctx = Ctx::new(
        ctx.platform(),
        ctx.home().clone(),
        nah_proto::ctx::GuardSettings::default(),
    )
    .unwrap();
    let command = "echo first; echo second";
    let input = ToolCallInput::new(
        SchemaVersion::V1,
        "Bash",
        json!({"command": command}),
        temp.path().to_str().unwrap(),
        None,
    )
    .unwrap();
    let mut limits = effinterp_engine::default_limits();
    limits.insert("max_analysis_steps".into(), 0);
    let plan = effinterp_engine::Engine::with_limits(limits)
        .unwrap()
        .analyze(&nah_proto::effinterp_proto::Subject::Shell {
            source: command.into(),
            cwd: Some(input.cwd().into()),
            context: Default::default(),
        })
        .unwrap();
    let mut result = super::decision_result::delegated_with_refusals("".into(), vec![]);
    result.effinterp = Some(super::decision_result::EffinterpAnalysis {
        annotations: vec![Default::default(); plan.effects.len()],
        plan,
        engine_time_us: 0,
        gap: true,
    });
    result.record_command_walk_failure();
    super::failure_suspicion::block_suspicious_failure(
        &mut result,
        &input,
        &ctx,
        nah_policy::EnforcementMode::Normal,
        Some(&[]),
    );
    assert_eq!(result.core().verdict(), Verdict::Delegate);
    assert_eq!(result.failures().len(), 1);
    assert_eq!(result.failures()[0].code(), "command-walk-limit");
    assert_eq!(result.recovery_advice(), RecoveryAdvice::SplitCommand);
    assert!(result.evaluation_failed());
}

fn context_and_input(path: &std::path::Path) -> (Ctx, ToolCallInput) {
    let home = AbsolutePath::new(Platform::Linux, path.to_str().unwrap()).unwrap();
    let ctx = Ctx::new(
        Platform::Linux,
        home.clone(),
        crate::catalog::all_rules_disabled(),
    )
    .unwrap();
    let input = ToolCallInput::new(
        SchemaVersion::V1,
        "Bash",
        json!({"command":"unknown-tool"}),
        home.as_str(),
        None,
    )
    .unwrap();
    (ctx, input)
}

#[test]
fn late_observation_deadline_preserves_completed_guard_exemptions() {
    for (command, expected) in [
        ("wc -l .env", Verdict::Delegate),
        ("cp .env .env.bak", Verdict::Delegate),
        ("docker compose --env-file .env up -d", Verdict::Delegate),
        ("cat .env", Verdict::Block),
    ] {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join(".env"), "A=1\n").unwrap();
        let home = AbsolutePath::new(Platform::Linux, temp.path().to_str().unwrap()).unwrap();
        let ctx = Ctx::new(
            Platform::Linux,
            home.clone(),
            nah_proto::ctx::GuardSettings::default(),
        )
        .unwrap();
        let input = ToolCallInput::new(
            SchemaVersion::V1,
            "Bash",
            json!({"command":command}),
            home.as_str(),
            None,
        )
        .unwrap();
        let healthy = decide_with(&input, &ctx, |request| {
            nah_observe::fulfill_with_git_timeout(request, nah_observe::TEST_GIT_TIMEOUT)
                .map_err(|error| error.to_string())
        });
        let deadline = nah_effinterp::InvocationDeadline::after(Duration::from_secs(30));
        let expire = deadline.clone();
        let late = super::decide_with_evidence_budget(
            &input,
            None,
            &ctx,
            &nah_proto::runtime_protection::SelfProtectionProjection::default(),
            nah_policy::EnforcementMode::Normal,
            false,
            &|words| crate::operator_hint::OperatorHint::Bare.command(words),
            nah_effinterp::EvidenceBudget::with_deadline(deadline),
            None,
            move |request| {
                expire.expire();
                nah_observe::fulfill_with_git_timeout(request, nah_observe::TEST_GIT_TIMEOUT)
                    .map_err(|error| error.to_string())
            },
        );
        assert_eq!(healthy.core().verdict(), expected, "{command}");
        assert_eq!(late.core().verdict(), expected, "{command}");
        assert!(
            late.guard_evidence().is_some(),
            "guards must have run: {command}"
        );
        assert!(
            late.refusals()
                .iter()
                .any(|refusal| refusal.code() == "deadline-exceeded")
        );
        assert!(late.evaluation_failed());
        assert!(
            !late
                .failures()
                .iter()
                .any(|failure| failure.code() == "command-walk-limit")
        );
        if command == "docker compose --env-file .env up -d" {
            // Exhaustion in another guard cannot revoke secrets-env's exemption.
            let mut work_limited = late;
            work_limited.refusals = vec![super::AnalysisRefusal::new(
                "shipped-guards",
                "guard-work-limit",
                RecoveryAdvice::CorrectOrSimplify,
            )];
            if let Some(Ok(evidence)) = work_limited.guard_evidence.as_mut() {
                evidence.refuse_evaluation("shipped-guards", "guard-work-limit");
            }
            super::failure_suspicion::block_suspicious_failure(
                &mut work_limited,
                &input,
                &ctx,
                nah_policy::EnforcementMode::Normal,
                Some(&["machine/outside-workspace-delete"]),
            );
            assert_eq!(work_limited.core().verdict(), Verdict::Delegate);
            super::failure_suspicion::block_suspicious_failure(
                &mut work_limited,
                &input,
                &ctx,
                nah_policy::EnforcementMode::Normal,
                Some(&["secrets/env-files-read"]),
            );
            assert_eq!(work_limited.core().verdict(), Verdict::Block);
        }
    }
}

/// The deadline runs out at the first observation, before the walks of the
/// project's folders begin, as it does on a large tree. What Nah evaluated of
/// a recursive read of the project shows no operation an enabled rule
/// judges, so the delegate does not warn; a recursive delete does, until its
/// rules are off or an all-paused nap runs none.
#[test]
fn an_incomplete_evaluation_warns_only_on_guarded_evidence() {
    let temp = tempfile::tempdir().unwrap();
    let home = AbsolutePath::new(Platform::Linux, temp.path().to_str().unwrap()).unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::create_dir_all(project.join("node_modules/pkg")).unwrap();
    std::fs::write(project.join("src/lib.txt"), "TODO\n").unwrap();
    std::fs::write(project.join("node_modules/pkg/index.js"), "\n").unwrap();
    let decide = |command: &str, settings, mode| {
        let ctx = Ctx::new(Platform::Linux, home.clone(), settings).unwrap();
        let input = ToolCallInput::new(
            SchemaVersion::V1,
            "Bash",
            json!({"command":command}),
            project.to_str().unwrap(),
            None,
        )
        .unwrap();
        let deadline = nah_effinterp::InvocationDeadline::after(Duration::from_secs(30));
        let expire = deadline.clone();
        let result = super::decide_with_evidence_budget(
            &input,
            None,
            &ctx,
            &nah_proto::runtime_protection::SelfProtectionProjection::default(),
            mode,
            false,
            &|words| crate::operator_hint::OperatorHint::Bare.command(words),
            nah_effinterp::EvidenceBudget::with_deadline(deadline),
            None,
            move |request| {
                expire.expire();
                nah_observe::DecisionObservation::until(Instant::now())
                    .fulfill(request)
                    .map_err(|error| error.to_string())
            },
        );
        assert!(result.evaluation_failed(), "{command}");
        assert_eq!(result.core().verdict(), Verdict::Delegate, "{command}");
        result.warns_delegated_failure()
    };
    let normal = nah_policy::EnforcementMode::Normal;
    for (command, warns) in [
        ("grep -r TODO .", false),
        ("rg TODO", false),
        ("du -sh .", false),
        ("rm -rf node_modules", true),
        ("curl -o page.html https://example.invalid/", true),
    ] {
        let settings = nah_proto::ctx::GuardSettings::default();
        assert_eq!(decide(command, settings, normal), warns, "{command}");
    }
    let delete = "rm -rf node_modules";
    assert!(!decide(
        delete,
        crate::catalog::all_rules_disabled(),
        normal
    ));
    assert!(!decide(
        delete,
        nah_proto::ctx::GuardSettings::default(),
        nah_policy::EnforcementMode::AllPaused,
    ));

    // Text a command walk left unread keeps the split-command advice with
    // every rule off; only an all-paused nap, which runs nothing, drops it.
    let mut limits = effinterp_engine::default_limits();
    limits.insert("max_analysis_steps".into(), 0);
    let cut = effinterp_engine::Engine::with_limits(limits)
        .unwrap()
        .analyze(&nah_proto::effinterp_proto::Subject::Shell {
            source: "echo first; echo second".into(),
            cwd: Some(project.to_str().unwrap().into()),
            context: Default::default(),
        })
        .unwrap();
    assert!(!cut.analysis.command_walk_cuts.is_empty());
    let all_off = Ctx::new(
        Platform::Linux,
        home.clone(),
        crate::catalog::all_rules_disabled(),
    )
    .unwrap();
    for (mode, warns) in [
        (normal, true),
        (nah_policy::EnforcementMode::AllPaused, false),
    ] {
        assert_eq!(
            super::guarded_evidence::shows_guarded_evidence(Some(&cut), None, &all_off, mode),
            warns
        );
    }
}
