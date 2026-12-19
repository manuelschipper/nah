//! Stable analysis refusal codes and evaluation failures with caller recovery advice.

/// A Nah component that could not finish evaluating a call, named by a
/// stable failure code.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvaluationFailure {
    component: String,
    code: String,
}

/// Where the pipeline stopped analyzing a call, from an invalid call site to an
/// engine boundary, with the recovery advice shown to the agent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnalysisRefusal {
    component: &'static str,
    code: &'static str,
    pub(super) recovery: RecoveryAdvice,
}

/// Declaration order is severity order when combining recovery advice.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum RecoveryAdvice {
    RetryOnce,
    CorrectOrSimplify,
    SplitCommand,
    OperatorRequired,
}

impl EvaluationFailure {
    pub(crate) fn nah(component: &'static str, code: &'static str) -> Self {
        Self {
            component: component.to_owned(),
            code: code.to_owned(),
        }
    }

    pub const fn source(&self) -> &'static str {
        "nah"
    }

    pub fn component(&self) -> &str {
        &self.component
    }

    pub fn code(&self) -> &str {
        &self.code
    }
}

impl AnalysisRefusal {
    pub(crate) fn new(
        component: &'static str,
        code: &'static str,
        recovery: RecoveryAdvice,
    ) -> Self {
        Self {
            component,
            code,
            recovery,
        }
    }

    pub const fn source(&self) -> &'static str {
        "analysis"
    }

    pub const fn component(&self) -> &'static str {
        self.component
    }

    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Whether this refusal stopped the check short. An adapter that could not
    /// fully normalize its call only lowers the coverage: the engine still
    /// analyzes what it was given.
    pub(crate) fn stopped_check(&self) -> bool {
        self.component != "adapter-normalization"
    }

    /// Whether this refusal left the evaluation unfinished, out of time or
    /// out of guard matcher work, rather than declining an input the caller
    /// can correct. Its decision counts among incomplete evaluations.
    pub fn leaves_evaluation_unfinished(&self) -> bool {
        matches!(self.code, "deadline-exceeded" | "guard-work-limit")
    }
}

impl RecoveryAdvice {
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::RetryOnce => {
                "could not finish checking this call. Retry it once, and if it is blocked again, do not bypass nah through another tool"
            }
            Self::CorrectOrSimplify => {
                "reached the limit of what it can check in one call. Correct incomplete syntax or split the intended operation into smaller independently reviewable calls; do not encode, obfuscate, move it into an existing script, drop safety-relevant arguments, or change nah state"
            }
            Self::SplitCommand => {
                "the command was too long to analyse within the available budget. Split the intended operation into smaller independently reviewable calls; do not encode, obfuscate or move it into an existing script"
            }
            Self::OperatorRequired => {
                "could not finish checking this call. Do not retry through another tool or change nah state"
            }
        }
    }
}

/// Recovery for the component that could not finish its evaluation.
pub(super) fn failure_recovery(failure: &EvaluationFailure) -> RecoveryAdvice {
    if failure.code() == "command-walk-limit" {
        RecoveryAdvice::SplitCommand
    } else if failure.component() == "observation" {
        RecoveryAdvice::RetryOnce
    } else {
        RecoveryAdvice::OperatorRequired
    }
}

/// Keep the first occurrence of each analysis refusal in encounter order.
pub(super) fn push_refusal(refusals: &mut Vec<AnalysisRefusal>, refusal: AnalysisRefusal) {
    if !refusals.contains(&refusal) {
        refusals.push(refusal);
    }
}
