use std::time::Instant;

use nah_effinterp::SelectedInput;
use nah_proto::action::Coverage;
use nah_proto::ctx::Ctx;
use nah_proto::decision::{DecisionCore, Verdict};
use nah_proto::guard_host::ShippedGuardMatches;
use nah_proto::observation::{Observation, ObservationRequest};
use nah_proto::runtime_protection::SelfProtectionProjection;
use nah_proto::tool::ToolCallInput;

use super::analysis_refusal::{AnalysisRefusal, EvaluationFailure, RecoveryAdvice, push_refusal};
use super::decision_result::{
    DecisionResult, EffinterpAnalysis, delegated_with_refusals, failed_delegate,
};
use super::failure_suspicion;
use super::guarded_evidence;
use super::observed_evidence::build_observed_evidence;

/// Decide one selected input and return its written startup code for the
/// caller to judge under the same evidence budget.
#[allow(clippy::too_many_arguments)]
pub(super) fn decide_selected_input<F>(
    selected: nah_effinterp::SelectedInput<'_>,
    input: &ToolCallInput,
    ctx: &Ctx,
    self_protection: &SelfProtectionProjection,
    mode: nah_policy::EnforcementMode,
    rules_paused: bool,
    operator_command: &dyn Fn(&[&str]) -> String,
    budget: &nah_effinterp::EvidenceBudget,
    sources: Option<&dyn nah_effinterp::SourceProvider>,
    observe: &mut F,
    mut refusals: Vec<AnalysisRefusal>,
    started: Instant,
) -> (DecisionResult, Vec<nah_effinterp::StartupCode>)
where
    F: FnMut(&ObservationRequest) -> Result<Observation, String>,
{
    let mut failed_plan = None;
    let analysis = match build_observed_evidence(
        selected,
        ctx,
        budget,
        self_protection,
        sources,
        observe,
        &mut failed_plan,
    ) {
        Ok(analysis) => analysis,
        // An observation the host could not answer, or an analysis the engine
        // could not complete, is an evaluation failure: a fail-closed hook
        // blocks on it. An input or environment the engine declines is a
        // refusal the caller can correct.
        Err(refusal) => {
            use nah_effinterp::RefusalKind;
            let mut result = match refusal.kind {
                RefusalKind::InvalidObservation => {
                    failed_delegate("observation", "failed", "observation failed")
                }
                RefusalKind::AnalysisFailed | RefusalKind::InvalidGraph => {
                    failed_delegate("effinterp", refusal.code, "effinterp analysis failed")
                }
                RefusalKind::DeadlineExceeded => {
                    push_refusal(
                        &mut refusals,
                        AnalysisRefusal::new(
                            refusal.component,
                            refusal.code,
                            RecoveryAdvice::CorrectOrSimplify,
                        ),
                    );
                    delegated_with_refusals(
                        format!("effinterp analysis unavailable: {}", refusal.code),
                        std::mem::take(&mut refusals),
                    )
                }
                RefusalKind::UnsupportedInput
                | RefusalKind::UnsupportedContext
                | RefusalKind::InvalidInput
                | RefusalKind::EnvironmentLimit
                | RefusalKind::EnvironmentDrift => {
                    push_refusal(
                        &mut refusals,
                        AnalysisRefusal::new(
                            "effinterp",
                            refusal.code,
                            if refusal.kind == RefusalKind::EnvironmentDrift {
                                RecoveryAdvice::RetryOnce
                            } else {
                                RecoveryAdvice::CorrectOrSimplify
                            },
                        ),
                    );
                    delegated_with_refusals(
                        format!("effinterp analysis unavailable: {}", refusal.code),
                        std::mem::take(&mut refusals),
                    )
                }
            };
            result.refusals.splice(0..0, refusals);
            result.effinterp = failed_plan.map(|plan| EffinterpAnalysis {
                annotations: vec![Default::default(); plan.effects.len()],
                plan,
                engine_time_us: started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64,
                gap: true,
            });
            if matches!(selected, SelectedInput::Shell(_)) {
                result.record_command_walk_failure();
            }
            failure_suspicion::block_suspicious_failure(&mut result, input, ctx, mode, None);
            result.guarded_evidence = guarded_evidence::shows_guarded_evidence(
                result.effinterp().map(EffinterpAnalysis::plan),
                None,
                ctx,
                mode,
            );
            // A call past the input byte limit that nah cannot judge on a
            // target alone was never analyzed: padding must not buy a delegate.
            if refusal.code == "input-byte-limit"
                && mode != nah_policy::EnforcementMode::AllPaused
                && result.core().verdict() == Verdict::Delegate
            {
                result.replace_core(
                    DecisionCore::structural_block_with_coverage(
                        result.core().coverage(),
                        None,
                        result.recovery_advice().message(),
                    )
                    .expect("fixed input-byte-limit reason is valid"),
                );
            }
            return (result, Vec::new());
        }
    };
    if let Some(refusal) = &analysis.evaluation_refusal {
        push_refusal(
            &mut refusals,
            AnalysisRefusal::new(
                refusal.component,
                refusal.code,
                RecoveryAdvice::CorrectOrSimplify,
            ),
        );
    }
    let settings = ctx.guard_settings();
    let coverage = analysis.evidence.coverage();
    // An adapter that could not fully normalize its call, for example one that
    // had to guess the directory, leaves the engine analysing something it
    // cannot confirm will run, so the decision never claims full coverage.
    let decision_coverage = if input.normalization_complete() {
        coverage
    } else {
        Coverage::Partial
    };
    // Work rules also cover lossy discards that no shipped part matches.
    let guard_matches = if matches!(
        selected,
        SelectedInput::Startup { code, .. } if code.self_protection_only()
    ) {
        ShippedGuardMatches::default()
    } else {
        crate::work_discards::with_unmatched(
            &analysis.guard_matches,
            &analysis.plan,
            &analysis.discard_loses_nothing,
            &|rule| crate::catalog::is_on(settings, rule),
        )
    };
    let mut failures = Vec::new();
    let core = match nah_policy::reduce_policy_decision(
        &analysis.evidence,
        crate::catalog::shipped_guards(),
        &guard_matches,
        decision_coverage,
        settings,
        mode,
        rules_paused,
        operator_command,
    ) {
        Ok(core) => core,
        Err(_) => {
            failures.push(EvaluationFailure::nah("shipped-policy", "failed"));
            DecisionCore::new_with_coverage(decision_coverage, Verdict::Delegate, vec![])
                .expect("failed policy delegates")
        }
    };
    let mut warnings = Vec::new();
    if let Some(refusal) = &analysis.evaluation_refusal {
        warnings.push(format!("effinterp evaluation stopped: {}", refusal.code));
    } else if coverage == Coverage::Partial {
        warnings.push(
            "effinterp analysis is incomplete; only established effects were evaluated".into(),
        );
    }
    let matched_parts = analysis
        .guard_matches
        .matched
        .iter()
        .map(|matched| matched.part)
        .collect();
    let exceeded = analysis.guard_matches.exceeded;
    let written_startup = analysis.written_startup;
    let audit = EffinterpAnalysis {
        plan: analysis.plan,
        annotations: analysis.annotations,
        engine_time_us: started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64,
        gap: coverage == Coverage::Partial,
    };
    let mut result = DecisionResult {
        evidence_provenance: Some(analysis.provenance),
        guard_evidence: Some(Ok(analysis.evidence)),
        core,
        observation: Some(analysis.observation),
        settings: Some(settings.clone()),
        ignored_project_file: None,
        warnings,
        failures,
        refusals,
        blocking_refusal: None,
        effinterp: Some(audit),
        matched_parts,
        guarded_evidence: false,
    };
    if matches!(selected, SelectedInput::Shell(_)) {
        result.record_command_walk_failure();
    }
    let unfinished = if result
        .failures()
        .iter()
        .any(|failure| failure.component() == "shipped-policy")
    {
        None
    } else {
        Some(exceeded.as_slice())
    };
    failure_suspicion::block_suspicious_failure(&mut result, input, ctx, mode, unfinished);
    // The startup code this call writes is decided next; when that decision
    // fails, the evidence of this call counts with its own.
    if result.evaluation_failed() || !written_startup.is_empty() {
        result.guarded_evidence = guarded_evidence::shows_guarded_evidence(
            result.effinterp().map(EffinterpAnalysis::plan),
            Some(&guard_matches),
            ctx,
            mode,
        );
    }
    let blocking = result
        .refusals()
        .iter()
        .find_map(|refusal| match refusal.code() {
            "nesting-limit" => Some(nah_proto::effinterp_proto::AnalysisRefusalKind::NestingLimit),
            "executed-input-limit" | "startup-target-observation-limit" => {
                Some(nah_proto::effinterp_proto::AnalysisRefusalKind::ExecutedInputLimit)
            }
            "unpinned-source" => {
                Some(nah_proto::effinterp_proto::AnalysisRefusalKind::UnpinnedSource)
            }
            _ => None,
        });
    if let Some(blocking) = blocking
        && mode != nah_policy::EnforcementMode::AllPaused
        && result.core().verdict() == Verdict::Delegate
    {
        // Startup code may run anything at a later start, and a write an
        // observation limit could not locate may land in a startup file.
        let reason = if result
            .refusals()
            .iter()
            .any(|refusal| refusal.code() == "startup-target-observation-limit")
        {
            "reached its observation limit before establishing whether this call writes startup code, such as a shell profile or a Python startup file. Split the intended operation into smaller independently reviewable calls; do not encode, obfuscate, move it into an existing script, or change nah state"
        } else {
            result.recovery_advice().message()
        };
        result.replace_core(
            DecisionCore::structural_block_with_coverage(result.core().coverage(), None, reason)
                .expect("fixed refusal reason is valid"),
        );
        result.blocking_refusal = Some(blocking);
    }
    (result, written_startup)
}
