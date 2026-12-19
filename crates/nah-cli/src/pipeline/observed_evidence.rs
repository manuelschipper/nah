use nah_effinterp::SelectedInput;
use nah_proto::ctx::Ctx;
use nah_proto::observation::{Observation, ObservationRequest};
use nah_proto::runtime_protection::SelfProtectionProjection;

use super::MAX_ENVIRONMENT_ROUNDS;
use super::decision_result::EvidenceProvenance;

/// Non-enforcing evidence seam for the pipeline tests. It has no
/// record append, resolver, daemon, or operator-switch side effects.
#[cfg(test)]
pub(super) fn build_observed_evidence_for_test<F>(
    input: nah_effinterp::SelectedInput<'_>,
    ctx: &Ctx,
    budget: &nah_effinterp::EvidenceBudget,
    mut observe: F,
) -> Result<EvidenceAnalysis, nah_effinterp::AdapterRefusal>
where
    F: FnMut(&ObservationRequest) -> Result<Observation, String>,
{
    build_observed_evidence(
        input,
        ctx,
        budget,
        &SelfProtectionProjection::default(),
        None,
        &mut observe,
        &mut None,
    )
}

/// Build guard evidence only after environment binding stabilizes. An early
/// failure retains any established plan for failure-only protection.
pub(super) fn build_observed_evidence<F>(
    input: nah_effinterp::SelectedInput<'_>,
    ctx: &Ctx,
    budget: &nah_effinterp::EvidenceBudget,
    self_protection: &SelfProtectionProjection,
    sources: Option<&dyn nah_effinterp::SourceProvider>,
    observe: &mut F,
    failed_plan: &mut Option<nah_proto::effinterp_proto::Plan>,
) -> Result<EvidenceAnalysis, nah_effinterp::AdapterRefusal>
where
    F: FnMut(&ObservationRequest) -> Result<Observation, String>,
{
    let observation_failed = |_| nah_effinterp::AdapterRefusal {
        kind: nah_effinterp::RefusalKind::InvalidObservation,
        root_tool: input.input().tool().to_owned(),
        component: "observation",
        code: "observation-failed",
    };
    let deadline = |component| {
        budget
            .deadline_exceeded()
            .then(|| nah_effinterp::AdapterRefusal {
                kind: nah_effinterp::RefusalKind::DeadlineExceeded,
                root_tool: input.input().tool().to_owned(),
                component,
                code: "deadline-exceeded",
            })
    };
    let mut host = nah_effinterp::ObservedHost::default();
    let mut previous_cut_walk: Option<nah_effinterp::WalkedEvidence<'_>> = None;
    let first_round_budget = budget.first_round();
    for round in 0..MAX_ENVIRONMENT_ROUNDS {
        let round_budget = if round == 0 {
            &first_round_budget
        } else {
            budget
        };
        // Walk the subject without running `PlanBuilder::finish()`,
        // `build_causality()`, or `validate_plan()`. Bind the environment from
        // its own queries first so a round whose host still changes is
        // discarded before spending finalization budget.
        let walked = match nah_effinterp::walk_evidence(input, ctx, host, round_budget, sources) {
            Ok(walked) => {
                previous_cut_walk = None;
                *failed_plan = None;
                walked
            }
            Err(refusal) => {
                if let Some(previous) = previous_cut_walk.take()
                    && let Ok(plan) = previous.finish_plan()
                {
                    *failed_plan = Some(plan);
                }
                return Err(refusal);
            }
        };
        let environment_observation = match walked.environment_request() {
            Some(request) => match observe(&request) {
                Ok(observation) => Some(observation),
                Err(error) => {
                    if let Ok(plan) = walked.finish_plan() {
                        *failed_plan = Some(plan);
                    }
                    return Err(observation_failed(error));
                }
            },
            None => None,
        };
        let environment = match &environment_observation {
            Some(observation) => match walked.observed_environment(observation) {
                Ok(environment) => environment,
                Err(refusal) => {
                    if let Ok(plan) = walked.finish_plan() {
                        *failed_plan = Some(plan);
                    }
                    return Err(refusal);
                }
            },
            None => nah_effinterp::ObservedHost::default(),
        };
        // Once the observed host binds this walk, an expired deadline stops
        // re-planning but never evaluation: structural protection and the
        // shipped guards still read the effects the engine established, and
        // the expiry becomes an evaluation refusal on the evidence.
        let expired = deadline("observation");
        if &environment != walked.host() {
            if let Some(refusal) = expired.or_else(|| deadline("environment-binding")) {
                if let Ok(plan) = walked.finish_plan() {
                    *failed_plan = Some(plan);
                }
                return Err(refusal);
            }
            if !walked.command_walk_cuts().is_empty() {
                previous_cut_walk = Some(walked);
            }
            host = environment;
            continue;
        }
        let mut plan = walked.finish()?;
        if let Some(observation) = &environment_observation {
            plan.observe_temporary_directory_path(observation, ctx.platform());
            plan.observe_repository_markers(observation, ctx.platform());
        }
        let mut retain = |plan: &nah_proto::effinterp_proto::Plan, refusal| {
            *failed_plan = Some(plan.clone());
            refusal
        };
        // A walk the deadline stopped still yields the effects it established.
        // Once the observed host binds the plan they are evaluated like any
        // other, and the expiry becomes the evaluation refusal.
        let walk_expired = plan
            .deadline_exceeded()
            .then(|| nah_effinterp::AdapterRefusal {
                kind: nah_effinterp::RefusalKind::DeadlineExceeded,
                root_tool: input.input().tool().to_owned(),
                component: "effinterp-engine",
                code: "deadline-exceeded",
            });
        // Evaluate established effects, then block an unread nest even under
        // the default failure policy.
        let nesting_limited = plan
            .nesting_limited()
            .then(|| nah_effinterp::AdapterRefusal {
                kind: nah_effinterp::RefusalKind::UnsupportedInput,
                root_tool: input.input().tool().to_owned(),
                component: "effinterp-engine",
                code: "nesting-limit",
            });
        let step_limited = plan.step_limited().then(|| nah_effinterp::AdapterRefusal {
            kind: nah_effinterp::RefusalKind::UnsupportedInput,
            root_tool: input.input().tool().to_owned(),
            component: "effinterp-engine",
            code: "analysis-step-limit",
        });
        // An execution left unread past the depth bound, or a launched script
        // past the size bound, may run anything: evaluate the established
        // effects, then block it like an unread nest.
        let executed_input_limited =
            plan.executed_input_limited()
                .then(|| nah_effinterp::AdapterRefusal {
                    kind: nah_effinterp::RefusalKind::UnsupportedInput,
                    root_tool: input.input().tool().to_owned(),
                    component: "effinterp-engine",
                    code: "executed-input-limit",
                });
        // A write whose landing an observation limit left unknown may write
        // any startup file: evaluate the established effects, then block it.
        let startup_target_unlocated =
            plan.startup_target_unlocated()
                .then(|| nah_effinterp::AdapterRefusal {
                    kind: nah_effinterp::RefusalKind::UnsupportedInput,
                    root_tool: input.input().tool().to_owned(),
                    component: "effinterp",
                    code: "startup-target-observation-limit",
                });
        // Code read from a file a write of the same command reaches at a point
        // the walk cannot order may be either version, or neither: block it
        // like an unread launch.
        let source_unpinned = plan
            .source_unpinned()
            .then(|| nah_effinterp::AdapterRefusal {
                kind: nah_effinterp::RefusalKind::UnsupportedInput,
                root_tool: input.input().tool().to_owned(),
                component: "effinterp-engine",
                code: "unpinned-source",
            });
        // A write judged without its oversize content stays a refused,
        // partial evaluation, which a fail-closed hook still blocks.
        let content_withheld = plan
            .content_withheld()
            .then(|| nah_effinterp::AdapterRefusal {
                kind: nah_effinterp::RefusalKind::UnsupportedInput,
                root_tool: input.input().tool().to_owned(),
                component: "effinterp",
                code: "written-content-withheld",
            });
        let observation = plan
            .observe_with(ctx, self_protection, &mut *observe)
            .map_err(observation_failed)
            .map_err(|refusal| retain(plan.plan(), refusal))?;
        let expired = expired.or_else(|| deadline("observation"));
        // Derive the host again from the full observation, so a value that
        // changed since the environment observation re-plans as before.
        host = nah_effinterp::observed_host(&plan, &observation)
            .map_err(|refusal| retain(plan.plan(), refusal))?;
        if &host != plan.host() {
            if let Some(refusal) = expired.or_else(|| deadline("environment-binding")) {
                return Err(retain(plan.plan(), refusal));
            }
            if !plan.plan().analysis.command_walk_cuts.is_empty() {
                *failed_plan = Some(plan.plan().clone());
            }
        } else {
            let expired = walk_expired
                .or(nesting_limited)
                .or(executed_input_limited)
                .or(startup_target_unlocated)
                .or(source_unpinned)
                .or(step_limited)
                .or(content_withheld)
                .or(expired)
                .or_else(|| deadline("annotation"));
            let (model, limits) = plan.analysis_identity();
            let provenance = EvidenceProvenance {
                producer: nah_effinterp::producer_identity().to_owned(),
                model: Some(model.to_owned()),
                limits: limits.clone(),
                input_fingerprint: plan.input_fingerprint(),
            };
            #[cfg(all(test, unix))]
            let source_observations = plan.source_observations().to_vec();
            #[cfg(all(test, unix))]
            let path_observations = plan.path_observations().to_vec();
            let mut written_startup = plan.written_startup().to_vec();
            // Project the plan, evaluate the shipped guards over it, then
            // complete the evidence with the gaps those guards named.
            let projection = nah_effinterp::project_guard_evidence(
                &plan,
                &observation,
                ctx,
                self_protection,
                &nah_effinterp::ShippedGuardPolicy {
                    gap_owners: shipped_gap_owners(),
                },
            )
            .map_err(|refusal| retain(plan.plan(), refusal))?;
            let expired = expired.or_else(|| {
                projection
                    .startup_target_unjudged()
                    .then(|| nah_effinterp::AdapterRefusal {
                        kind: nah_effinterp::RefusalKind::UnsupportedInput,
                        root_tool: input.input().tool().to_owned(),
                        component: "effinterp-engine",
                        code: "executed-input-limit",
                    })
            });
            written_startup.extend(projection.written_git_hooks(input));
            let self_only = matches!(
                input,
                SelectedInput::Startup { code, .. } if code.self_protection_only()
            );
            let shipped = crate::catalog::shipped_guards();
            let guard_matches = {
                let (guarded, labels, host, limits) = (
                    projection.plan(),
                    projection.labels(),
                    projection.host_facts(),
                    budget.guard_work(),
                );
                if self_only {
                    shipped.evaluate_self_guards_within(guarded, &labels, &host, limits)
                } else {
                    shipped.evaluate_within(guarded, &labels, &host, limits)
                }
            }
            .map_err(|_| nah_effinterp::AdapterRefusal {
                kind: nah_effinterp::RefusalKind::InvalidGraph,
                root_tool: input.input().tool().to_owned(),
                component: "effinterp",
                code: "evidence-graph",
            })
            .map_err(|refusal| retain(plan.plan(), refusal))?;
            let plan_snapshot = projection.plan().clone();
            let discard_loses_nothing = {
                use nah_proto::guard_host::{DiscardLoss, GuardHostFacts};
                let facts = projection.host_facts();
                (0..plan_snapshot.effects.len())
                    .map(|effect| facts.git_discard_loss(effect) == DiscardLoss::Nothing)
                    .collect()
            };
            let (mut evidence, annotations) = projection
                .complete(&guard_matches)
                .map_err(|refusal| retain(plan.plan(), refusal))?;
            // A guard that ran out of matcher work is no evidence of absence:
            // like an expired deadline, it leaves the guards that did match in
            // force and becomes the evaluation refusal.
            let evaluation_refusal = expired
                .or_else(|| deadline("evidence-finalization"))
                .or_else(|| {
                    (!guard_matches.exceeded.is_empty()).then(|| nah_effinterp::AdapterRefusal {
                        kind: nah_effinterp::RefusalKind::AnalysisFailed,
                        root_tool: input.input().tool().to_owned(),
                        component: "shipped-guards",
                        code: "guard-work-limit",
                    })
                });
            if let Some(refusal) = &evaluation_refusal {
                evidence.refuse_evaluation(refusal.component, refusal.code);
            }
            return Ok(EvidenceAnalysis {
                evidence,
                guard_matches,
                observation,
                provenance,
                #[cfg(all(test, unix))]
                source_observations,
                #[cfg(all(test, unix))]
                path_observations,
                plan: plan_snapshot,
                discard_loses_nothing,
                annotations,
                evaluation_refusal,
                written_startup,
            });
        }
    }
    if let Some(previous) = previous_cut_walk.take()
        && let Ok(plan) = previous.finish_plan()
    {
        *failed_plan = Some(plan);
    }
    Err(nah_effinterp::AdapterRefusal {
        kind: nah_effinterp::RefusalKind::EnvironmentDrift,
        root_tool: input.input().tool().to_owned(),
        component: "environment-binding",
        code: "environment-rounds",
    })
}

/// Index the immutable shipped catalog once, borrowing its selectors for projection.
fn shipped_gap_owners() -> &'static [nah_effinterp::GapOwner<'static>] {
    static OWNERS: std::sync::OnceLock<Vec<nah_effinterp::GapOwner<'static>>> =
        std::sync::OnceLock::new();
    OWNERS.get_or_init(|| crate::catalog::shipped_guards().gap_owners())
}

/// Evidence output, never a policy verdict.
#[derive(Debug)]
pub(super) struct EvidenceAnalysis {
    pub(super) evidence: nah_proto::effects::GuardEvidence,
    /// The shipped guard matches evaluated over `evidence`'s plan; the reducer
    /// reads them beside the evidence.
    pub(super) guard_matches: nah_proto::guard_host::ShippedGuardMatches,
    pub(super) observation: Observation,
    pub(super) provenance: EvidenceProvenance,
    /// Every script and import the engine demanded, with the identity of exactly
    /// the bytes it was given. Raw source is never retained here. Only the
    /// tests read it.
    #[cfg(all(test, unix))]
    pub(super) source_observations: Vec<nah_effinterp::SourceObservation>,
    #[cfg(all(test, unix))]
    pub(super) path_observations: Vec<nah_proto::effinterp_proto::ProvenanceKind>,
    pub(super) evaluation_refusal: Option<nah_effinterp::AdapterRefusal>,
    pub(super) plan: nah_proto::effinterp_proto::Plan,
    /// For each effect of `plan`, whether it is a Git discard or recursive
    /// project delete the observation shows has nothing to lose
    /// (`GuardHostFacts::git_discard_loss`).
    pub(super) discard_loses_nothing: Vec<bool>,
    pub(super) annotations: Vec<nah_proto::effect_annotation::EffectAnnotation>,
    /// The code the call's writes hand a later program start.
    pub(super) written_startup: Vec<nah_effinterp::StartupCode>,
}
