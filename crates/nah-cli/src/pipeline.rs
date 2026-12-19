//! Exact decision pipeline shared by live calls and frozen corpus execution.

use std::time::{Duration, Instant};

use nah_effinterp::REPLAY_EVIDENCE_BUDGET;
use nah_proto::ctx::Ctx;
use nah_proto::observation::{Observation, ObservationRequest};
use nah_proto::runtime_protection::SelfProtectionProjection;
use nah_proto::tool::ToolCallInput;

use crate::code_input::CodeInput;
use crate::live_state::LiveState;
use crate::nap::NapMode;
use crate::operator_hint::OperatorHint;

mod analysis_refusal;
mod call_input;
mod decision_result;
mod failure_suspicion;
mod observed_evidence;
mod selected_input_decision;
mod startup_code;

pub(crate) use analysis_refusal::RecoveryAdvice;
pub use analysis_refusal::{AnalysisRefusal, EvaluationFailure};
pub use decision_result::{DecisionResult, EvidenceProvenance};
pub(crate) use decision_result::{EffinterpAnalysis, failed_delegate};

use call_input::select_tool_call_inputs;
use decision_result::delegated_with_refusals;
use selected_input_decision::decide_selected_input;
use startup_code::decide_written_startup_code;

/// Interactive calls get this much process CPU time where available; expiry is a typed
/// refusal, never a verdict. An optimised release build finishes a `/`-walking
/// analysis well inside 100 ms of CPU time. Waiting for scheduling or Git does
/// not spend it, but the whole hook's deadline still caps the wall time.
/// Unoptimised builds take the replay wall budget so end-to-end verdicts do not
/// depend on host speed; deadline tests expire the budget explicitly.
const PRODUCTION_EVIDENCE_BUDGET: Duration = Duration::from_millis(100);
/// A login shell's startup files get this much process CPU time of their own,
/// on top of [`PRODUCTION_EVIDENCE_BUDGET`] and never out of it, shared by
/// every startup walk and planning round of one decision. Startup files still
/// unread when it ends are left unread, as before Nah read them. Equal to the
/// command's budget: a large profile costs about 40 ms optimized per walk, and
/// a decision walks it once in each of its usual two rounds. A login shell's
/// decision may so take up to 200 ms of CPU, inside the wall ceiling.
const STARTUP_FILES_BUDGET: Duration = Duration::from_millis(100);
/// The share of [`PRODUCTION_EVIDENCE_BUDGET`] the decision may have spent
/// when the name-only search for labeled files past a cut descendant walk
/// stops (`nah_observe::LabeledSearchStop`). The decision's work after its
/// observation of a large tree, labeling and judging what the walk listed,
/// takes up to about as much again, so the search spends only what is left
/// of this share once the walk is cut, and nothing where the walk ends past
/// it.
const LABELED_SEARCH_BUDGET: Duration = Duration::from_millis(40);
// Caps the wall time analysis may spend waiting off CPU, inside the hook's
// decision budget.
const PRODUCTION_WALL_CEILING: Duration = Duration::from_secs(2);
// Reserve one second of the hosts' five-second hook limit for synchronous
// audit, reply serialization and process exit, including startup in the budget.
const HOOK_DECISION_BUDGET: Duration = Duration::from_secs(4);

/// The time left for session memory to complete inside the hook budget.
/// Debug builds use the replay budget for session memory as well as the
/// primary decision, so judging written content is not host-speed dependent.
pub(crate) fn session_memory_deadline() -> Instant {
    if cfg!(debug_assertions) {
        Instant::now() + REPLAY_EVIDENCE_BUDGET
    } else {
        *crate::dispatch::HOOK_STARTED + HOOK_DECISION_BUDGET
    }
}
const MAX_ENVIRONMENT_ROUNDS: usize = 64;

/// Whether a test harness runs this debug build's hook on a host that may be
/// loaded (`NAH_TEST_LOADED_HOST`): then the decision's git calls wait
/// [`nah_observe::TEST_GIT_TIMEOUT`] so load does not change the decision.
/// The deadline tests leave it unset.
/// Release builds never look.
pub(crate) fn loaded_test_host() -> bool {
    cfg!(debug_assertions) && std::env::var_os("NAH_TEST_LOADED_HOST").is_some()
}

fn production_evidence_budget(wall_ceiling: Instant) -> nah_effinterp::EvidenceBudget {
    if cfg!(debug_assertions) {
        nah_effinterp::EvidenceBudget::after(REPLAY_EVIDENCE_BUDGET)
    } else {
        nah_effinterp::EvidenceBudget::with_deadline(nah_effinterp::InvocationDeadline::after_cpu(
            PRODUCTION_EVIDENCE_BUDGET,
            STARTUP_FILES_BUDGET,
            wall_ceiling,
            crate::cpu_clock::process_cpu_time,
        ))
    }
}

fn production_evidence_deadline(
    started: Instant,
    hook_deadline: Instant,
    cpu_clock_available: bool,
) -> Instant {
    let wall_budget = if cpu_clock_available {
        PRODUCTION_WALL_CEILING
    } else {
        PRODUCTION_EVIDENCE_BUDGET
    };
    (started + wall_budget).min(hook_deadline)
}

/// Where an interactive decision's labeled search stops: once the process
/// has spent [`LABELED_SEARCH_BUDGET`] of CPU time from now, or on a host
/// without a CPU clock, whose evidence budget is wall time, once that much
/// wall time has passed.
fn labeled_search_stop() -> nah_observe::LabeledSearchStop {
    match crate::cpu_clock::process_cpu_time() {
        Some(spent) => nah_observe::LabeledSearchStop::Cpu {
            clock: crate::cpu_clock::process_cpu_time,
            at: spent + LABELED_SEARCH_BUDGET,
        },
        None => nah_observe::LabeledSearchStop::Wall(Instant::now() + LABELED_SEARCH_BUDGET),
    }
}

/// Run the application pipeline with a supplied observation source and no
/// live state: normal enforcement and an empty self-protection projection.
/// Live hooks enter through `decide_live_with_self_protection`, which adds
/// the nap posture and runtime self-protection; frozen corpus replay enters
/// through `decide_replay_with_protection` and `decide_replay_code`.
pub fn decide_with<F>(input: &ToolCallInput, ctx: &Ctx, observe: F) -> DecisionResult
where
    F: FnMut(&ObservationRequest) -> Result<Observation, String>,
{
    decide_in_mode(
        input,
        None,
        ctx,
        &SelfProtectionProjection::default(),
        nah_policy::EnforcementMode::Normal,
        observe,
    )
}

#[cfg(all(test, unix))]
fn decide_with_code<F>(
    input: &ToolCallInput,
    code: &CodeInput,
    ctx: &Ctx,
    observe: F,
) -> DecisionResult
where
    F: FnMut(&ObservationRequest) -> Result<Observation, String>,
{
    decide_in_mode(
        input,
        Some(code),
        ctx,
        &SelfProtectionProjection::default(),
        nah_policy::EnforcementMode::Normal,
        observe,
    )
}

pub(crate) fn decide_live_with_self_protection(
    input: &ToolCallInput,
    code: Option<&CodeInput>,
    state: &LiveState,
    self_protection: &SelfProtectionProjection,
) -> DecisionResult {
    // A guard nap already paused its rules in the live state, so the rest of
    // enforcement runs normally.
    let mode = match state.nap.as_ref().map(|nap| nap.mode()) {
        None | Some(NapMode::Guards(_)) => nah_policy::EnforcementMode::Normal,
        Some(NapMode::SelfProtection) => nah_policy::EnforcementMode::SelfProtectionPaused,
        Some(NapMode::All) => nah_policy::EnforcementMode::AllPaused,
    };
    let rules_paused = state
        .nap
        .as_ref()
        .is_some_and(|active| matches!(active.mode(), NapMode::Guards(_)));
    let managed_runtimes = crate::managed_mode::machine_mode()
        .marker()
        .map(|marker| {
            marker
                .runtimes
                .iter()
                .map(|install| install.runtime.cli_name().to_owned())
                .collect()
        })
        .unwrap_or_default();
    let self_protection = self_protection
        .clone()
        .with_installed_executables(crate::live_state::nah_executable_paths(
            state.ctx.platform(),
        ))
        .with_managed_runtimes(managed_runtimes);
    // Unit tests use a fresh replay budget; deadline tests expire it explicitly.
    let deadline = if cfg!(test) {
        Instant::now() + REPLAY_EVIDENCE_BUDGET
    } else {
        *crate::dispatch::HOOK_STARTED + HOOK_DECISION_BUDGET
    };
    let evidence_deadline = if cfg!(debug_assertions) {
        Instant::now() + REPLAY_EVIDENCE_BUDGET
    } else {
        production_evidence_deadline(
            Instant::now(),
            deadline,
            crate::cpu_clock::process_cpu_time().is_some(),
        )
    };
    let budget = production_evidence_budget(evidence_deadline);
    let mut observation = nah_observe::DecisionObservation::until(evidence_deadline)
        .with_listings(budget.decision_listings());
    if !cfg!(debug_assertions) {
        observation = observation.with_labeled_search_stop(labeled_search_stop());
    }
    if loaded_test_host() {
        observation = observation.with_git_timeout(nah_observe::TEST_GIT_TIMEOUT);
    }
    let mut result = decide_with_evidence_budget(
        input,
        code,
        &state.ctx,
        &self_protection,
        mode,
        rules_paused,
        &|words| crate::operator_hint::operator_hint().command(words),
        budget,
        None,
        |request| {
            observation
                .fulfill(request)
                .map_err(|error| error.to_string())
        },
    );
    if let Some(error) = state.shipped_state_error {
        result.push_failure(EvaluationFailure::nah("built-ins.json", error.code()));
    }
    let mut state_warnings = state.warnings.clone();
    if let Some(active) = &state.nap {
        state_warnings.push(format!(
            "{} nap active globally until unix timestamp {}",
            active.mode().scope(),
            active.expires_at()
        ));
    }
    result.prepend_warnings(&state_warnings);
    result.ignored_project_file = result
        .observation
        .as_ref()
        .and_then(|observation| crate::ignored_project_file::find(observation, deadline));
    result
}

/// Apply the production evidence budget to a caller-supplied observer.
fn decide_in_mode<F>(
    input: &ToolCallInput,
    code: Option<&CodeInput>,
    ctx: &Ctx,
    self_protection: &SelfProtectionProjection,
    mode: nah_policy::EnforcementMode,
    observe: F,
) -> DecisionResult
where
    F: FnMut(&ObservationRequest) -> Result<Observation, String>,
{
    let started = Instant::now();
    decide_bounded(
        input,
        code,
        ctx,
        self_protection,
        mode,
        production_evidence_budget(production_evidence_deadline(
            started,
            started + HOOK_DECISION_BUDGET,
            crate::cpu_clock::process_cpu_time().is_some(),
        )),
        None,
        None,
        observe,
    )
}

/// Attach any supplied path resolver before entering the shared decision path.
#[allow(clippy::too_many_arguments)]
fn decide_bounded<F>(
    input: &ToolCallInput,
    code: Option<&CodeInput>,
    ctx: &Ctx,
    self_protection: &SelfProtectionProjection,
    mode: nah_policy::EnforcementMode,
    mut budget: nah_effinterp::EvidenceBudget,
    sources: Option<&dyn nah_effinterp::SourceProvider>,
    observations: Option<std::sync::Arc<dyn nah_effinterp::ObservationResolver>>,
    observe: F,
) -> DecisionResult
where
    F: FnMut(&ObservationRequest) -> Result<Observation, String>,
{
    if let Some(observations) = observations {
        budget = budget.with_observations(observations);
    }
    decide_with_evidence_budget(
        input,
        code,
        ctx,
        self_protection,
        mode,
        false,
        &|words| OperatorHint::Bare.command(words),
        budget,
        sources,
        observe,
    )
}

/// Shared decision path for live calls and replays. Validate the call input
/// before asking the engine to analyze it.
#[allow(clippy::too_many_arguments)]
fn decide_with_evidence_budget<F>(
    input: &ToolCallInput,
    code: Option<&CodeInput>,
    ctx: &Ctx,
    self_protection: &SelfProtectionProjection,
    mode: nah_policy::EnforcementMode,
    rules_paused: bool,
    operator_command: &dyn Fn(&[&str]) -> String,
    budget: nah_effinterp::EvidenceBudget,
    sources: Option<&dyn nah_effinterp::SourceProvider>,
    mut observe: F,
) -> DecisionResult
where
    F: FnMut(&ObservationRequest) -> Result<Observation, String>,
{
    let started = Instant::now();
    let mut refusals = Vec::new();
    let selected =
        match select_tool_call_inputs(input, code, ctx, &budget, &mut observe, &mut refusals) {
            Ok(selected) => selected,
            Err(warning) => return delegated_with_refusals(warning.into(), refusals),
        };
    let mut candidates = selected.into_iter();
    let first = candidates
        .next()
        .expect("select_tool_call_inputs yields at least one candidate");
    let (mut result, written_startup) = decide_selected_input(
        first.selected(),
        input,
        ctx,
        self_protection,
        mode,
        rules_paused,
        operator_command,
        &budget,
        sources,
        &mut observe,
        refusals,
        started,
    );
    decide_written_startup_code(
        &mut result,
        written_startup,
        input,
        ctx,
        self_protection,
        mode,
        rules_paused,
        operator_command,
        &budget,
        sources,
        &mut observe,
    );
    if let Some(label) = first.label() {
        result.core.name_blocking_shell(label);
    }
    for candidate in candidates {
        if result.core().verdict() == nah_proto::decision::Verdict::Block {
            break;
        }
        let (mut next, written_startup) = decide_selected_input(
            candidate.selected(),
            input,
            ctx,
            self_protection,
            mode,
            rules_paused,
            operator_command,
            &budget,
            sources,
            &mut observe,
            Vec::new(),
            Instant::now(),
        );
        decide_written_startup_code(
            &mut next,
            written_startup,
            input,
            ctx,
            self_protection,
            mode,
            rules_paused,
            operator_command,
            &budget,
            sources,
            &mut observe,
        );
        fold_candidate_decision(&mut result, next, candidate.label());
    }
    result
}

/// Fold another shell candidate's decision into the primary decision: a block
/// replaces the delegated primary so its reason, attributions, and plan name
/// the blocking launch while keeping earlier refusals, failures, and candidate
/// analyses; a delegated candidate preserves its analysis for session memory,
/// carries over refusals, failures and warnings, and folds
/// its boundaries into the primary plan whenever it leaves a coverage gap.
fn fold_candidate_decision(
    primary: &mut DecisionResult,
    mut candidate: DecisionResult,
    candidate_label: Option<&str>,
) {
    if candidate.core().verdict() == nah_proto::decision::Verdict::Block {
        if let Some(label) = candidate_label {
            candidate.core.name_blocking_shell(label);
        }
        for refusal in std::mem::take(&mut primary.refusals) {
            analysis_refusal::push_refusal(&mut candidate.refusals, refusal);
        }
        candidate
            .failures
            .splice(0..0, std::mem::take(&mut primary.failures));
        let mut earlier = Vec::new();
        if let Some(analysis) = primary.effinterp.take() {
            earlier.push(analysis);
        }
        earlier.extend(std::mem::take(&mut primary.candidate_effinterp));
        candidate.candidate_effinterp.splice(0..0, earlier);
        *primary = candidate;
        return;
    }
    for refusal in candidate.refusals {
        analysis_refusal::push_refusal(&mut primary.refusals, refusal);
    }
    primary.failures.extend(candidate.failures);
    let primary_was_full = primary.core().coverage() == nah_proto::action::Coverage::Full;
    let candidate_had_warnings = !candidate.warnings.is_empty();
    let candidate_partial = candidate.core.coverage() == nah_proto::action::Coverage::Partial
        || candidate
            .effinterp
            .as_ref()
            .is_some_and(EffinterpAnalysis::gap);
    if candidate_partial {
        if primary_was_full {
            primary.replace_core(
                nah_proto::decision::DecisionCore::new_with_coverage(
                    nah_proto::action::Coverage::Partial,
                    nah_proto::decision::Verdict::Delegate,
                    vec![],
                )
                .expect("a partial delegate has no attributions"),
            );
        }
        for warning in candidate.warnings {
            if !primary.warnings.contains(&warning) {
                primary.push_warning(warning);
            }
        }
    }
    match candidate.effinterp.take() {
        Some(candidate_analysis) => {
            if primary.effinterp.is_none() {
                primary.effinterp = Some(candidate_analysis);
            } else {
                if candidate_partial {
                    let had_boundaries = !candidate_analysis.plan().boundaries.is_empty();
                    if let Some(primary_analysis) = primary.effinterp.as_mut() {
                        primary_analysis.gap = true;
                        fold_candidate_boundaries(
                            &mut primary_analysis.plan,
                            candidate_analysis.plan(),
                            candidate_label,
                        );
                    }
                    if primary_was_full
                        && !had_boundaries
                        && !candidate_had_warnings
                        && let Some(label) = candidate_label
                    {
                        let note = format!("candidate `{label}` had partial coverage");
                        if !primary.warnings.contains(&note) {
                            primary.push_warning(note);
                        }
                    }
                }
                primary.candidate_effinterp.push(candidate_analysis);
            }
        }
        None if candidate_partial => {
            if let Some(primary_analysis) = primary.effinterp.as_mut() {
                primary_analysis.gap = true;
            }
            if primary_was_full
                && !candidate_had_warnings
                && let Some(label) = candidate_label
            {
                let note = format!("candidate `{label}` had partial coverage");
                if !primary.warnings.contains(&note) {
                    primary.push_warning(note);
                }
            }
        }
        None => {}
    }
    primary
        .candidate_effinterp
        .extend(candidate.candidate_effinterp);
}

/// Fold a partial candidate's boundaries into `primary` while preserving
/// `effinterp_proto::validate_plan` invariants (cleared cross-plan provenance
/// refs and matching domain coverage gaps).
fn fold_candidate_boundaries(
    primary: &mut nah_proto::effinterp_proto::Plan,
    candidate: &nah_proto::effinterp_proto::Plan,
    candidate_label: Option<&str>,
) {
    use nah_proto::effinterp_proto::{BoundaryRef, CoverageClaim, CoverageLevel};

    for boundary in &candidate.boundaries {
        let mut folded = boundary.clone();
        folded.provenance.clear();
        if let Some(label) = candidate_label {
            folded.detail = Some(match &folded.detail {
                Some(detail) => format!("[{label}] {detail}"),
                None => format!("[{label}]"),
            });
        }
        let already_present = primary.boundaries.iter().any(|existing| {
            existing.reason == folded.reason
                && existing.class == folded.class
                && existing.scope == folded.scope
                && existing.affected_resource == folded.affected_resource
                && existing.callee == folded.callee
                && existing.domains == folded.domains
                && existing.limit == folded.limit
                && existing.detail == folded.detail
        });
        if already_present {
            continue;
        }
        let index = BoundaryRef(primary.boundaries.len() as u32);
        let domains = folded.domains.clone();
        primary.boundaries.push(folded);
        for domain in domains {
            if domain.0 == "dataflow" {
                let target = if candidate.causality.coverage.level == CoverageLevel::None {
                    CoverageLevel::None
                } else {
                    CoverageLevel::Partial
                };
                if primary.causality.coverage.level == CoverageLevel::Full
                    || target == CoverageLevel::None
                {
                    primary.causality.coverage.level = target;
                }
                if primary.causality.coverage.gaps.last() != Some(&index) {
                    primary.causality.coverage.gaps.push(index);
                }
            } else {
                let candidate_level = candidate
                    .coverage
                    .0
                    .get(&domain)
                    .map(|claim| claim.level)
                    .unwrap_or(CoverageLevel::Partial);
                let target = if candidate_level == CoverageLevel::None {
                    CoverageLevel::None
                } else {
                    CoverageLevel::Partial
                };
                let claim = primary
                    .coverage
                    .0
                    .entry(domain)
                    .or_insert_with(|| CoverageClaim {
                        level: target,
                        gaps: Vec::new(),
                    });
                if claim.level == CoverageLevel::Full || target == CoverageLevel::None {
                    claim.level = target;
                }
                if claim.gaps.last() != Some(&index) {
                    claim.gaps.push(index);
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn decide_with_expired_budget(
    input: &ToolCallInput,
    ctx: &Ctx,
    mode: nah_policy::EnforcementMode,
) -> DecisionResult {
    let budget = nah_effinterp::EvidenceBudget::after(Duration::from_secs(30));
    budget.expire();
    decide_with_evidence_budget(
        input,
        None,
        ctx,
        &SelfProtectionProjection::default(),
        mode,
        false,
        &|words| OperatorHint::Bare.command(words),
        budget,
        None,
        |_| panic!("an expired budget must not request observations"),
    )
}

/// Replay the production path from one frozen world: the caller answers the
/// engine's source and path requests as well as host observations, supplies
/// the enforcement posture a live nap would, and the replay budget replaces
/// the interactive deadline.
pub fn decide_replay<F>(
    input: &ToolCallInput,
    ctx: &Ctx,
    mode: nah_policy::EnforcementMode,
    sources: &dyn nah_effinterp::SourceProvider,
    observations: std::sync::Arc<dyn nah_effinterp::ObservationResolver>,
    observe: F,
) -> DecisionResult
where
    F: FnMut(&ObservationRequest) -> Result<Observation, String>,
{
    decide_replay_with_protection(
        input,
        ctx,
        &SelfProtectionProjection::default(),
        mode,
        sources,
        observations,
        observe,
    )
}

/// `decide_replay` with the protected paths a fixture says are installed.
/// An empty projection is the uninstalled case: hook files then stay ordinary
/// paths, which is how `self-protection.critical.cursor-hook-write` delegates.
pub fn decide_replay_with_protection<F>(
    input: &ToolCallInput,
    ctx: &Ctx,
    protection: &SelfProtectionProjection,
    mode: nah_policy::EnforcementMode,
    sources: &dyn nah_effinterp::SourceProvider,
    observations: std::sync::Arc<dyn nah_effinterp::ObservationResolver>,
    observe: F,
) -> DecisionResult
where
    F: FnMut(&ObservationRequest) -> Result<Observation, String>,
{
    decide_bounded(
        input,
        None,
        ctx,
        protection,
        mode,
        nah_effinterp::EvidenceBudget::after(REPLAY_EVIDENCE_BUDGET),
        Some(sources),
        Some(observations),
        observe,
    )
}

/// `decide_replay_with_protection` for a normalized call in a supplied world.
/// A code tool call carries its `code`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn decide_supplied<F>(
    input: &ToolCallInput,
    code: Option<&CodeInput>,
    ctx: &Ctx,
    protection: &SelfProtectionProjection,
    mode: nah_policy::EnforcementMode,
    sources: &dyn nah_effinterp::SourceProvider,
    observations: std::sync::Arc<dyn nah_effinterp::ObservationResolver>,
    observe: F,
) -> DecisionResult
where
    F: FnMut(&ObservationRequest) -> Result<Observation, String>,
{
    decide_with_evidence_budget(
        input,
        code,
        ctx,
        protection,
        mode,
        false,
        &|words| OperatorHint::Bare.command(words),
        nah_effinterp::EvidenceBudget::after(REPLAY_EVIDENCE_BUDGET)
            .with_observations(observations),
        Some(sources),
        observe,
    )
}

/// Replay a runtime code tool call from one frozen world, as
/// `decide_replay_with_protection` does: the source in `language` (`python`,
/// `powershell`, `javascript` or `typescript`) takes the code route its hook
/// takes, with the protected paths the fixture says are installed, as a live
/// code hook decides with the runtime's self-protection. Fails only on an
/// unknown language or an input that is not a tool call.
#[allow(clippy::too_many_arguments)]
pub fn decide_replay_code<F>(
    language: &str,
    source: &str,
    cwd: &str,
    ctx: &Ctx,
    protection: &SelfProtectionProjection,
    mode: nah_policy::EnforcementMode,
    sources: &dyn nah_effinterp::SourceProvider,
    observations: std::sync::Arc<dyn nah_effinterp::ObservationResolver>,
    observe: F,
) -> Result<DecisionResult, String>
where
    F: FnMut(&ObservationRequest) -> Result<Observation, String>,
{
    let (tool, code) = CodeInput::for_replay(language, source.to_owned())
        .ok_or_else(|| format!("unknown code language `{language}`"))?;
    let input = ToolCallInput::new(
        nah_proto::ctx::SchemaVersion::V1,
        tool,
        code.canonical_input(),
        cwd,
        None,
    )
    .map_err(|error| error.to_string())?;
    Ok(decide_bounded(
        &input,
        Some(&code),
        ctx,
        protection,
        mode,
        nah_effinterp::EvidenceBudget::after(REPLAY_EVIDENCE_BUDGET),
        Some(sources),
        Some(observations),
        observe,
    ))
}

#[cfg(all(test, unix))]
mod availability_tests;
#[cfg(test)]
mod environment_tests;
#[cfg(all(test, unix))]
mod performance_tests;
#[cfg(all(test, unix))]
mod source_evidence_tests;
