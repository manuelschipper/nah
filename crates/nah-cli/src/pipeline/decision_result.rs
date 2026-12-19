use std::collections::BTreeMap;

use nah_proto::action::Coverage;
use nah_proto::ctx::GuardSettings;
use nah_proto::decision::{CheckFailure, DecisionCore, Verdict};
use nah_proto::observation::Observation;

use super::analysis_refusal::{
    AnalysisRefusal, EvaluationFailure, RecoveryAdvice, failure_recovery,
};

/// Analysis identity stays outside the predicate-visible graph.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceProvenance {
    pub producer: String,
    pub model: Option<String>,
    pub limits: BTreeMap<String, u64>,
    pub input_fingerprint: String,
}

/// The evidence and observation describe the original tool call, even when a
/// decision on written startup code supplies the verdict.
#[derive(Clone)]
pub struct DecisionResult {
    pub(super) evidence_provenance: Option<EvidenceProvenance>,
    pub(super) guard_evidence:
        Option<Result<nah_proto::effects::GuardEvidence, nah_proto::effects::EvidenceError>>,
    pub(super) core: DecisionCore,
    pub(super) observation: Option<Observation>,
    pub(super) settings: Option<GuardSettings>,
    /// The project file a live decision found in the call's project, which
    /// Nah does not read; the adapter's reply says so once.
    pub(super) ignored_project_file: Option<std::path::PathBuf>,
    pub(super) warnings: Vec<String>,
    pub(super) failures: Vec<EvaluationFailure>,
    pub(super) refusals: Vec<AnalysisRefusal>,
    pub(super) blocking_refusal: Option<nah_proto::effinterp_proto::AnalysisRefusalKind>,
    pub(super) effinterp: Option<EffinterpAnalysis>,
    /// Additional candidate analyses evaluated for one call (Codex Windows
    /// `Bash`), kept alongside `effinterp` so session memory sees every
    /// candidate's effects.
    pub(super) candidate_effinterp: Vec<EffinterpAnalysis>,
    pub(super) matched_parts: Vec<usize>,
}

#[derive(Clone)]
pub(crate) struct EffinterpAnalysis {
    pub(super) plan: nah_proto::effinterp_proto::Plan,
    pub(super) annotations: Vec<nah_proto::effect_annotation::EffectAnnotation>,
    /// Whole decision pipeline time, not engine time alone; see the accessor.
    pub(super) engine_time_us: u64,
    pub(super) gap: bool,
}

impl DecisionResult {
    pub fn evidence_provenance(&self) -> Option<&EvidenceProvenance> {
        self.evidence_provenance.as_ref()
    }
    /// Typed guard evidence the decision was reduced from. Consumers project
    /// display facts from it.
    pub fn guard_evidence(
        &self,
    ) -> Option<Result<&nah_proto::effects::GuardEvidence, &nah_proto::effects::EvidenceError>>
    {
        self.guard_evidence.as_ref().map(Result::as_ref)
    }
    pub fn core(&self) -> &DecisionCore {
        &self.core
    }

    /// The shipped rule parts that matched the call, by position among
    /// `ShippedGuards::definitions`, whichever of them the settings ran;
    /// empty when the call was not analysed.
    pub fn matched_parts(&self) -> &[usize] {
        &self.matched_parts
    }

    pub fn observation(&self) -> Option<&Observation> {
        self.observation.as_ref()
    }

    pub(crate) fn settings(&self) -> Option<&GuardSettings> {
        self.settings.as_ref()
    }

    pub(crate) fn ignored_project_file(&self) -> Option<&std::path::Path> {
        self.ignored_project_file.as_deref()
    }

    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    pub fn failures(&self) -> &[EvaluationFailure] {
        &self.failures
    }

    pub fn refusals(&self) -> &[AnalysisRefusal] {
        &self.refusals
    }

    /// Every typed reason the check stopped short of a full evaluation, as
    /// `nah decide` and `nah test --json` report them: components that failed,
    /// then what the analysis refused or had no budget left for
    /// (`deadline-exceeded`).
    pub(crate) fn check_failures(&self) -> Vec<CheckFailure> {
        let failure = |source: &str, component: &str, code: &str| CheckFailure {
            source: source.to_owned(),
            component: component.to_owned(),
            code: code.to_owned(),
        };
        self.failures
            .iter()
            .map(|failed| failure(failed.source(), failed.component(), failed.code()))
            .chain(
                self.refusals
                    .iter()
                    .filter(|refused| refused.stopped_check())
                    .map(|refused| failure(refused.source(), refused.component(), refused.code())),
            )
            .collect()
    }

    /// The refusal that changed a delegated decision into a structural block.
    pub fn blocking_refusal(&self) -> Option<nah_proto::effinterp_proto::AnalysisRefusalKind> {
        self.blocking_refusal
    }

    pub(crate) fn evaluation_failed(&self) -> bool {
        !self.failures.is_empty()
            || self
                .refusals
                .iter()
                .any(AnalysisRefusal::leaves_evaluation_unfinished)
    }

    pub(crate) fn command_walk_limited(&self) -> bool {
        self.failures
            .iter()
            .any(|failure| failure.code() == "command-walk-limit")
    }

    pub(crate) fn effinterp(&self) -> Option<&EffinterpAnalysis> {
        self.effinterp.as_ref()
    }

    /// The primary engine analysis followed by any additional candidate
    /// analyses evaluated for the same call.
    pub(crate) fn effinterp_analyses(&self) -> impl Iterator<Item = &EffinterpAnalysis> {
        self.effinterp.iter().chain(self.candidate_effinterp.iter())
    }

    pub(crate) fn replace_core(&mut self, core: DecisionCore) {
        self.core = core;
        self.blocking_refusal = None;
    }

    pub(crate) fn recovery_advice(&self) -> RecoveryAdvice {
        self.failures
            .iter()
            .map(failure_recovery)
            .chain(self.refusals.iter().map(|refusal| refusal.recovery))
            .max()
            .unwrap_or(RecoveryAdvice::OperatorRequired)
    }

    pub(crate) fn prepend_warnings(&mut self, warnings: &[String]) {
        self.warnings.splice(0..0, warnings.iter().cloned());
    }

    pub(crate) fn push_warning(&mut self, warning: String) {
        self.warnings.push(warning);
    }

    pub(crate) fn push_failure(&mut self, failure: EvaluationFailure) {
        self.failures.push(failure);
    }

    /// A limit that left the request's own shell text unread is a failure,
    /// independently of any other refusal or later observation limit.
    pub(super) fn record_command_walk_failure(&mut self) {
        if self
            .effinterp()
            .is_some_and(|analysis| !analysis.plan().analysis.command_walk_cuts.is_empty())
        {
            self.push_failure(EvaluationFailure::nah(
                "effinterp-engine",
                "command-walk-limit",
            ));
            self.push_warning(RecoveryAdvice::SplitCommand.message().into());
            if let Some(Ok(evidence)) = &mut self.guard_evidence
                && evidence.evaluation() == nah_proto::effects::EvaluationStatus::Completed
            {
                evidence.refuse_evaluation("effinterp-engine", "command-walk-limit");
            }
        }
    }
}

impl EffinterpAnalysis {
    pub(crate) fn plan(&self) -> &nah_proto::effinterp_proto::Plan {
        &self.plan
    }

    pub(crate) fn annotations(&self) -> &[nah_proto::effect_annotation::EffectAnnotation] {
        &self.annotations
    }

    /// Decision pipeline elapsed wall time in microseconds, despite the name:
    /// measured from the start of `decide_with_evidence_budget` until this
    /// analysis is built, so it covers observation, projection, guard
    /// evaluation and verdict reduction. Live-state preparation before the pipeline and
    /// dispatch or audit work after it are excluded.
    pub(crate) const fn engine_time_us(&self) -> u64 {
        self.engine_time_us
    }

    pub(crate) const fn gap(&self) -> bool {
        self.gap
    }
}

/// An unanalyzed call delegates with partial coverage and no attributions.
pub(super) fn delegated_with_refusals(
    warning: String,
    refusals: Vec<AnalysisRefusal>,
) -> DecisionResult {
    let core = DecisionCore::new_with_coverage(Coverage::Partial, Verdict::Delegate, vec![])
        .expect("an unanalyzed call delegates without attributions");
    DecisionResult {
        guard_evidence: None,
        evidence_provenance: None,
        core,
        observation: None,
        settings: None,
        ignored_project_file: None,
        warnings: vec![warning],
        failures: vec![],
        refusals,
        blocking_refusal: None,
        effinterp: None,
        candidate_effinterp: vec![],
        matched_parts: vec![],
    }
}

/// Records a component failure for the runtime's failure policy.
pub(crate) fn failed_delegate(
    component: &'static str,
    code: &'static str,
    warning: &'static str,
) -> DecisionResult {
    let mut result = delegated_with_refusals(warning.to_owned(), vec![]);
    result
        .failures
        .push(EvaluationFailure::nah(component, code));
    result
}
