use nah_proto::action::Coverage;
use nah_proto::decision::{
    BlockCause, BlockingRule, CheckFailure, Decision, DecisionCore, DecisionEnvelope,
    DecisionError, DecisionOutput, ExitCode, GuardAttribution, GuardContribution, NamedRule,
    RuleAdvice, RuleKind, Verdict,
};
use nah_proto::nap_status::{NapScope, NapStatus};

#[test]
fn decision_wire_type_round_trips_its_cause_and_rules() {
    let guard = GuardAttribution::shipped("machine/system-files-modify").unwrap();
    let core = DecisionCore::new_with_coverage(
        Coverage::Full,
        Verdict::Block,
        vec![GuardContribution::new(guard, "fs-system-tree blocked a root delete").unwrap()],
    )
    .unwrap();
    let envelope = DecisionEnvelope::new("decision-1", "2026-07-22T12:34:56.123Z", 42).unwrap();
    let decision = Decision::new(core, envelope);
    assert_eq!(
        serde_json::to_value(&decision).unwrap(),
        serde_json::json!({
            "v": 1,
            "core": {
                "verdict": "block",
                "reason": "machine/system-files-modify: fs-system-tree blocked a root delete.",
                "cause": "rules",
                "rules": [{"id": "machine/system-files-modify"}],
                "policy_attributions": [{
                    "kind": "shipped",
                    "name": "machine/system-files-modify"
                }],
                "coverage": "full"
            },
            "envelope": {
                "id": "decision-1",
                "timestamp_rfc3339": "2026-07-22T12:34:56.123Z",
                "duration_us": 42
            }
        })
    );
    assert_eq!(
        serde_json::from_value::<Decision>(serde_json::to_value(decision.clone()).unwrap())
            .unwrap(),
        decision
    );
}

/// The `nah/decide/v1` object: `policy_attributions` as nah 2.0.0 printed it,
/// with the matched shipped rules only, beside `rules`, which also names
/// `self` rules and the rule an unfinished check only suspects.
#[test]
fn decide_output_has_an_exact_v1_projection() {
    let describe = |rule: &NamedRule| BlockingRule {
        id: rule.id.clone(),
        kind: if rule.id.starts_with("self/") {
            RuleKind::Injection
        } else {
            RuleKind::Mistake
        },
        next_step: format!("{:?} of {}.", rule.advice, rule.id),
    };
    let contribution = |rule: &str| {
        GuardContribution::new(GuardAttribution::shipped(rule).unwrap(), "shipped reason").unwrap()
    };
    let core = DecisionCore::structural_block_keeping(
        Coverage::Full,
        Verdict::Block,
        &["self/nah-config-change", "self/agent-config-change"],
        "protected state",
        vec![contribution("remote-code/force-push").with_advice(RuleAdvice::DefaultBranchDelete)],
    )
    .unwrap();
    let nap = NapStatus {
        scope: NapScope::Rules {
            rules: vec!["work/stash-clear".into()],
        },
        expires_at: 1_797_000_600,
    };
    let failure = CheckFailure {
        source: "analysis".into(),
        component: "effinterp-engine".into(),
        code: "deadline-exceeded".into(),
    };
    let output =
        DecisionOutput::new(&core, "decision-1", 42, vec![failure], Some(nap), describe).unwrap();
    assert_eq!(
        serde_json::to_value(&output).unwrap(),
        serde_json::json!({
            "schema": "nah/decide/v1",
            "v": 1,
            "verdict": "block",
            "reason": "self/nah-config-change: protected state. Also blocked by self/agent-config-change and remote-code/force-push.",
            "policy_attributions": [{"kind": "shipped", "name": "remote-code/force-push"}],
            "cause": "rules",
            "rules": [
                {"id": "self/nah-config-change", "kind": "injection", "next_step": "NextStep of self/nah-config-change."},
                {"id": "self/agent-config-change", "kind": "injection", "next_step": "NextStep of self/agent-config-change."},
                {"id": "remote-code/force-push", "kind": "mistake", "next_step": "DefaultBranchDelete of remote-code/force-push."},
            ],
            "failures": [{"source": "analysis", "component": "effinterp-engine", "code": "deadline-exceeded"}],
            "nap": {"scope": "rules", "rules": ["work/stash-clear"], "expires_at": 1_797_000_600},
            "id": "decision-1",
            "coverage": "full",
            "duration_us": 42,
        })
    );
    let suspected = DecisionCore::structural_block_with_coverage(
        Coverage::Partial,
        BlockCause::UnfinishedCheck,
        Some("machine/outside-workspace-delete"),
        "the check did not finish",
    )
    .unwrap();
    let suspected =
        DecisionOutput::new(&suspected, "decision-2", 1, vec![], None, describe).unwrap();
    let suspected = serde_json::to_value(suspected).unwrap();
    assert_eq!(suspected["cause"], "unfinished-check");
    assert_eq!(suspected["policy_attributions"], serde_json::json!([]));
    assert_eq!(
        suspected["rules"][0]["id"],
        "machine/outside-workspace-delete"
    );

    assert_eq!(
        DecisionOutput::new(&core, "", 42, vec![], None, describe),
        Err(DecisionError::EmptyText)
    );
    assert_eq!(ExitCode::from(Verdict::Block).value(), 1);
    assert_eq!(ExitCode::from(Verdict::Delegate).value(), 2);
}

#[test]
fn decision_deserialization_rejects_noncanonical_and_invalid_envelopes() {
    let guard = |name| {
        serde_json::json!({
            "kind": "shipped",
            "name": name
        })
    };
    let unsorted_core = serde_json::json!({
        "verdict": "block",
        "reason": "blocked",
        "cause": "rules",
        "rules": [{"id": "a"}, {"id": "z"}],
        "policy_attributions": [guard("z"), guard("a")],
        "coverage": "full"
    });
    assert!(serde_json::from_value::<DecisionCore>(unsorted_core).is_err());

    let stored_allow = serde_json::json!({
        "verdict": "allow",
        "reason": "project write approved",
        "cause": null,
        "rules": [],
        "policy_attributions": [],
        "coverage": "full"
    });
    assert!(serde_json::from_value::<DecisionCore>(stored_allow).is_err());

    let old_attribution = serde_json::json!({
        "verdict": "block",
        "reason": "blocked",
        "cause": "rules",
        "rules": [{"id": "machine/system-files-modify"}],
        "policy_attributions": [{
            "kind": "shipped",
            "name": "machine/system-files-modify",
            "policy_version": 1
        }],
        "coverage": "full"
    });
    assert!(serde_json::from_value::<DecisionCore>(old_attribution).is_err());

    let old_declines = serde_json::json!({
        "verdict": "delegate",
        "reason": "no guard blocked this call",
        "cause": null,
        "rules": [],
        "policy_attributions": [],
        "decline_reasons": [],
        "coverage": "full"
    });
    assert!(serde_json::from_value::<DecisionCore>(old_declines).is_err());

    let structural = DecisionCore::structural_block_with_coverage(
        Coverage::Partial,
        BlockCause::UnfinishedCheck,
        Some("machine/outside-workspace-delete"),
        "nah critical state is protected",
    )
    .unwrap();
    assert!(structural.policy_attributions().is_empty());
    assert_eq!(
        serde_json::from_value::<DecisionCore>(serde_json::to_value(&structural).unwrap()).unwrap(),
        structural
    );

    for timestamp in ["not-a-time", "2025-02-29T00:00:00Z", "2026-07-22 12:00:00Z"] {
        assert!(DecisionEnvelope::new("decision-1", timestamp, 0).is_err());
    }
    assert!(DecisionEnvelope::new("", "2026-07-22T12:00:00Z", 0).is_err());
}
