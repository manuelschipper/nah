use std::time::Instant;

use nah_effinterp::SelectedInput;
use nah_proto::action::Coverage;
use nah_proto::ctx::Ctx;
use nah_proto::decision::{DecisionCore, Verdict};
use nah_proto::observation::{Observation, ObservationRequest};
use nah_proto::runtime_protection::SelfProtectionProjection;
use nah_proto::tool::ToolCallInput;

use super::analysis_refusal::push_refusal;
use super::decision_result::DecisionResult;
use super::selected_input_decision::decide_selected_input;

/// Judge written startup code as a later call with no working directory.
/// Written Git hooks contribute only a self-protection block.
#[allow(clippy::too_many_arguments)]
pub(super) fn decide_written_startup_code<F>(
    result: &mut DecisionResult,
    written_startup: Vec<nah_effinterp::StartupCode>,
    input: &ToolCallInput,
    ctx: &Ctx,
    self_protection: &SelfProtectionProjection,
    mode: nah_policy::EnforcementMode,
    rules_paused: bool,
    operator_command: &dyn Fn(&[&str]) -> String,
    budget: &nah_effinterp::EvidenceBudget,
    sources: Option<&dyn nah_effinterp::SourceProvider>,
    observe: &mut F,
) where
    F: FnMut(&ObservationRequest) -> Result<Observation, String>,
{
    // Code written into a startup file runs at a later program start that
    // Nah does not see, so it is judged now, as a call of its own from an
    // unknown directory, by the shipped guards.
    // Its block, a limit it reaches and what it could not evaluate carry
    // over as they would for a direct call, and under an all-paused nap its
    // permanent self-protection still blocks.
    // Startup code that writes further startup code is judged in turn, until
    // a level past the execution depth blocks.
    let mut pending = std::collections::VecDeque::from(written_startup);
    while let Some(code) = pending.pop_front() {
        if result.core().verdict() == Verdict::Block {
            break;
        }
        let (startup, nested) = decide_selected_input(
            SelectedInput::Startup { input, code: &code },
            input,
            ctx,
            self_protection,
            mode,
            rules_paused,
            operator_command,
            budget,
            sources,
            observe,
            Vec::new(),
            Instant::now(),
        );
        if code.self_protection_only() {
            if nah_proto::decision::led_by_self_rule(startup.core().reason()) {
                result.replace_core(startup.core);
                result.push_warning(
                    "blocked for the protected change in a Git hook this call writes".into(),
                );
            }
        } else {
            fold_startup_decision(result, startup);
        }
        pending.extend(nested);
    }
}

/// Carries the decision on written startup code into the writing call's: a
/// block and its refusal, or else the code's refusals, failures and partial
/// coverage, so a fail-closed hook treats them as it would a direct call's.
fn fold_startup_decision(result: &mut DecisionResult, startup: DecisionResult) {
    for refusal in startup.refusals {
        push_refusal(&mut result.refusals, refusal);
    }
    result.failures.extend(startup.failures);
    result.guarded_evidence |= startup.guarded_evidence;
    if startup.core.verdict() == Verdict::Block {
        result.replace_core(startup.core);
        result.blocking_refusal = startup.blocking_refusal;
        result.push_warning(
            "blocked for the code this call writes into a startup file, which a later shell or Python start runs".into(),
        );
    } else if startup.core.coverage() == Coverage::Partial
        && result.core().coverage() == Coverage::Full
    {
        result.replace_core(
            DecisionCore::new_with_coverage(Coverage::Partial, Verdict::Delegate, vec![])
                .expect("a partial delegate has no attributions"),
        );
        result.push_warning(
            "the code this call writes into a startup file was only partly evaluated".into(),
        );
    }
}
