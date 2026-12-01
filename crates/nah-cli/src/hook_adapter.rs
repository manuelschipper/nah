//! Shared runtime-hook input normalization over the `nah decide` seam.

use std::io::{Read, Write};

use nah_proto::ctx::SchemaVersion;
use nah_proto::decision::{DecisionOutput, ExitCode, GuardAttribution, Verdict};
use nah_proto::tool::ToolCallInput;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::dispatch::{current_timestamp_rfc3339, decision_id, run_decide_for_runtime};
use crate::runtime::{FailurePolicy, Runtime};
use crate::{
    adapter_fields::runtime_field_names_covered, code_input::CodeInput, guard_knowledge,
    live_state, records,
};

pub(crate) const DELEGATED_FAILURE_MESSAGE: &str = "nah - could not finish safety evaluation; this call was delegated to the runtime; inspect `nah log`, then `nah why <ID>` for details";
pub(crate) const BLOCK_FAILURE_MESSAGE: &str =
    "nah - evaluation was incomplete; this call was blocked";

#[derive(Clone, Copy)]
pub(crate) enum IntegrationUnavailable {
    MalformedInput,
    Evaluation,
    InternalEvaluation,
}

impl IntegrationUnavailable {
    const fn component(self) -> &'static str {
        match self {
            Self::MalformedInput => "hook-input",
            Self::Evaluation | Self::InternalEvaluation => "decision",
        }
    }

    const fn code(self) -> &'static str {
        match self {
            Self::MalformedInput => "malformed",
            Self::Evaluation => "unavailable",
            Self::InternalEvaluation => "internal",
        }
    }

    const fn reason(self) -> &'static str {
        match self {
            Self::MalformedInput => {
                "nah could not validate the runtime hook input; ask the operator to inspect the nah integration; do not retry through another tool or change nah state"
            }
            Self::Evaluation => {
                "nah could not complete required safety evaluation; retry once; if it is blocked again, ask the operator; do not bypass nah through another tool"
            }
            Self::InternalEvaluation => {
                "nah could not complete required safety evaluation; ask the operator to inspect the nah integration; do not retry through another tool or change nah state"
            }
        }
    }
}

#[derive(Deserialize)]
struct HookInput {
    #[serde(rename = "hook_event_name")]
    _hook_event_name: String,
    tool_name: String,
    tool_input: Value,
    cwd: String,
    #[serde(default)]
    session_id: Option<String>,
}

pub(crate) enum HookOutcome {
    Decision(HookDecision),
    IrrelevantEvent,
    MalformedInput,
    EvaluationUnavailable(IntegrationUnavailable),
}

pub(crate) struct HookDecision {
    output: DecisionOutput,
    /// Whether the runtime is told the evaluation failed
    /// (`DecisionResult::reports_evaluation_failure`): every block whose
    /// evaluation failed, and a delegated call only where the evidence
    /// evaluated shows an operation an enabled guard judges.
    reports_evaluation_failure: bool,
    fail_closed_block: bool,
    /// Whether the decision log holds the decision. A message names its ID
    /// for `nah why` only then.
    recorded: bool,
}

impl HookDecision {
    pub(crate) const fn verdict(&self) -> Verdict {
        self.output.verdict()
    }

    pub(crate) const fn reports_evaluation_failure(&self) -> bool {
        self.reports_evaluation_failure
    }

    pub(crate) const fn guard_block_incomplete(&self) -> bool {
        self.reports_evaluation_failure && !self.fail_closed_block
    }

    pub(crate) fn delegated_failure_message(&self) -> String {
        if self.recorded {
            format!(
                "nah - could not finish safety evaluation; this call was delegated to the runtime; run `nah why {}` for details",
                self.output.id()
            )
        } else {
            DELEGATED_FAILURE_MESSAGE.to_owned()
        }
    }

    pub(crate) fn plugin_reply(&self) -> Value {
        let blocked = self.verdict() == Verdict::Block;
        let mut output =
            json!({"block":blocked,"evaluation_failed":self.reports_evaluation_failure});
        if blocked {
            output["reason"] = json!(format!("nah - {}", feedback(self)));
        } else if self.reports_evaluation_failure {
            output["reason"] = json!(self.delegated_failure_message());
        }
        output
    }
}

/// Each adapter names itself, so the decision it produces is recorded against
/// the runtime that sent it. Parse, validation and decision-decoding errors are
/// dropped on purpose: their text can echo raw hook input, so a failure reaches
/// the runtime only as its fixed `HookOutcome` classification.
pub(crate) fn decide<R: Read, E: Write>(
    stdin: &mut R,
    stderr: &mut E,
    runtime: Runtime,
    failure_policy: FailurePolicy,
) -> HookOutcome {
    let input = match read_event::<_, HookInput>(stdin, "hook_event_name", "PreToolUse") {
        Ok(Some(input)) => input,
        Ok(None) => return HookOutcome::IrrelevantEvent,
        Err(_) => return HookOutcome::MalformedInput,
    };
    let request = match normalize_call(
        runtime,
        input.tool_name,
        input.tool_input,
        input.cwd,
        input.session_id,
    ) {
        Ok(request) => request,
        Err(_) => return HookOutcome::MalformedInput,
    };
    let code = powershell_code(runtime, &request);
    decide_input((request, code.as_ref()), stderr, runtime, failure_policy)
}

/// The source of a Claude Code `PowerShell` tool call. It is PowerShell, not
/// a native tool the engine models, so it takes the code route.
pub(crate) fn powershell_code(runtime: Runtime, request: &ToolCallInput) -> Option<CodeInput> {
    if runtime != Runtime::Claude || request.tool() != "PowerShell" {
        return None;
    }
    let source = request.input().get("command")?.as_str()?;
    Some(CodeInput::PowerShell {
        source: source.into(),
    })
}

/// The tool call of a runtime whose hook sends canonical tool names, such as
/// Claude Code and Codex, which `decide` hands to the pipeline unchanged.
pub(crate) fn normalize_call(
    runtime: Runtime,
    tool_name: String,
    mut tool_input: Value,
    cwd: String,
    session_id: Option<String>,
) -> Result<ToolCallInput, String> {
    let normalization_complete =
        runtime_field_names_covered(runtime.cli_name(), &tool_name, &tool_input);
    let original_input = tool_input.clone();
    // Claude Code runs its search as ripgrep without `--no-ignore`, so it
    // opens nothing an ignore file names. The call itself cannot say so.
    if let (Runtime::Claude, "Grep", Some(object)) =
        (runtime, tool_name.as_str(), tool_input.as_object_mut())
    {
        object.insert("ignore_files".into(), Value::Bool(true));
    }
    match ToolCallInput::new(SchemaVersion::V1, tool_name, tool_input, cwd, session_id) {
        Ok(request) if normalization_complete && *request.input() == original_input => Ok(request),
        Ok(request) => Ok(request.with_original_input(original_input, normalization_complete)),
        Err(error) => Err(error.to_string()),
    }
}

pub(crate) fn read_event<R: Read, T: DeserializeOwned>(
    stdin: &mut R,
    field: &str,
    expected: &str,
) -> Result<Option<T>, serde_json::Error> {
    // `None` means only that the runtime named a different lifecycle event.
    let value = serde_json::from_reader::<_, Value>(stdin)?;
    if irrelevant_event(&value, field, expected) {
        return Ok(None);
    }
    serde_json::from_value(value).map(Some)
}

pub(crate) fn irrelevant_event(value: &Value, field: &str, expected: &str) -> bool {
    value
        .get(field)
        .and_then(Value::as_str)
        .is_some_and(|actual| actual != expected)
}

pub(crate) fn decide_input<'a, E: Write>(
    request: impl Into<crate::code_input::HookDecisionInput<'a>>,
    stderr: &mut E,
    runtime: Runtime,
    failure_policy: FailurePolicy,
) -> HookOutcome {
    let (request, code) = request.into().into_parts();
    let request = serde_json::to_vec(&request).expect("validated tool input serializes");
    let mut decision_bytes = Vec::new();
    let outcome = run_decide_for_runtime(
        &mut request.as_slice(),
        &mut decision_bytes,
        stderr,
        Some(runtime),
        failure_policy,
        code,
    );
    if outcome.code == ExitCode::UNAVAILABLE.value() {
        // `nah decide` reports no decision body when it cannot decide at all.
        return HookOutcome::EvaluationUnavailable(if outcome.operator_required_unavailable {
            IntegrationUnavailable::InternalEvaluation
        } else {
            IntegrationUnavailable::Evaluation
        });
    }
    match serde_json::from_slice::<DecisionOutput>(&decision_bytes) {
        Ok(decision) if outcome.code == ExitCode::from(decision.verdict()).value() => {
            HookOutcome::Decision(HookDecision {
                output: decision,
                reports_evaluation_failure: outcome.reports_evaluation_failure,
                fail_closed_block: outcome.fail_closed_block,
                recorded: outcome.recorded,
            })
        }
        // A decision whose verdict disagrees with the exit status, or that does
        // not decode, is as unusable as no decision.
        Ok(_) | Err(_) => HookOutcome::EvaluationUnavailable(IntegrationUnavailable::Evaluation),
    }
}

/// Decides every call one runtime tool call lowered to, such as the operations
/// of a filesystem batch. The runtime performs all of them or none, so the
/// first guard block decides. A block that only converts a failed evaluation
/// under the fail-closed policy does not end the search: a later call's guard
/// finding is the one to report. Without a guard block, the first such
/// conversion is reported, then the first outcome that reports a failed
/// evaluation, and a quiet delegation only when every call delegated
/// quietly.
pub(crate) fn decide_each<E: Write>(
    requests: Vec<ToolCallInput>,
    stderr: &mut E,
    runtime: Runtime,
    failure_policy: FailurePolicy,
) -> HookOutcome {
    // How much an outcome that is not a guard block weighs against a clean
    // delegation.
    let weight = |outcome: &HookOutcome| match outcome {
        HookOutcome::Decision(decision) if decision.verdict() == Verdict::Block => 2,
        HookOutcome::Decision(decision) if !decision.reports_evaluation_failure() => 0,
        _ => 1,
    };
    let mut reported = None;
    for request in requests {
        let outcome = decide_input(request, stderr, runtime, failure_policy);
        if matches!(&outcome, HookOutcome::Decision(decision)
            if decision.verdict() == Verdict::Block && !decision.fail_closed_block)
        {
            return outcome;
        }
        if reported
            .as_ref()
            .is_none_or(|reported| weight(reported) < weight(&outcome))
        {
            reported = Some(outcome);
        }
    }
    reported.expect("a tool call lowers to at least one call")
}

pub(crate) fn feedback(decision: &HookDecision) -> String {
    let reason = decision.output.reason();
    let feedback = match override_hint(decision.output.policy_attributions()) {
        Some(hint) => format!("{reason}; {hint}"),
        None => reason.to_owned(),
    };
    if decision.reports_evaluation_failure && decision.recorded {
        format!(
            "{feedback}; run `nah why {}` for details",
            decision.output.id()
        )
    } else {
        feedback
    }
}

/// How the user can allow a built-in block: one guard-scoped nap naming every
/// blocking guard (a new nap replaces the current one, and it applies to every
/// session of this user), and, when no blocking guard is `nap_only`,
/// `nah guard disable` for all of them, since disabling only some leaves the
/// block in place. Without it, the only way past a block users find is
/// pausing or removing nah entirely. Self-protection and evaluation failures
/// carry no attribution, and a custom guard has its own controls, so they keep
/// their own text.
fn override_hint(attributions: &[GuardAttribution]) -> Option<String> {
    let mut guards = Vec::new();
    for attribution in attributions {
        let GuardAttribution::Shipped { name } = attribution else {
            return None;
        };
        if !guards.contains(&name.as_str()) {
            guards.push(name.as_str());
        }
    }
    if guards.is_empty() {
        return None;
    }
    let nap = format!("`nah nap {}` (10 min, in every session)", guards.join(" "));
    let nap_only = guards.iter().any(|guard| {
        guard_knowledge::guard_knowledge()
            .iter()
            .any(|knowledge| knowledge.name == *guard && knowledge.nap_only)
    });
    if nap_only {
        return Some(format!("if intended, the user can run {nap}"));
    }
    let disable = guards
        .iter()
        .map(|guard| format!("`nah guard disable {guard}`"))
        .collect::<Vec<_>>();
    Some(format!(
        "if intended, the user can run {nap} or {} (off until re-enabled)",
        disable.join(" and ")
    ))
}

/// Delegate policy returns `None` without recording. Fail-closed feedback
/// generates a decision ID, resolves home state, and attempts to append an
/// unavailable audit record before returning the reason.
pub(crate) fn unavailable_feedback(
    failure_policy: FailurePolicy,
    runtime: Runtime,
    unavailable: IntegrationUnavailable,
) -> Option<String> {
    if failure_policy == FailurePolicy::Delegate {
        return None;
    }
    Some(record_unavailable(runtime, unavailable))
}

/// Records a call Nah could not decide as an `unavailable` audit row and
/// returns the reason to show, naming the row's ID where it was recorded.
pub(crate) fn record_unavailable(runtime: Runtime, unavailable: IntegrationUnavailable) -> String {
    let id = decision_id();
    let envelope = nah_proto::decision::DecisionEnvelope::new(&id, &current_timestamp_rfc3339(), 0)
        .expect("generated decision envelope is valid");
    let platform = live_state::host_platform();
    let recorded = live_state::home(platform).is_ok_and(|home| {
        records::append_unavailable(
            &home,
            platform,
            envelope,
            runtime,
            unavailable.component(),
            unavailable.code(),
            unavailable.reason(),
        )
        .is_ok()
    });
    if recorded {
        format!("{}; run `nah why {id}` for details", unavailable.reason())
    } else {
        unavailable.reason().to_owned()
    }
}

/// Writes one hook reply as a single JSON line on stdout; a failed write is ignored because the
/// runtime has no other channel to hear about it.
pub(crate) fn write_hook_reply_line<W: Write>(stdout: &mut W, value: Value) {
    let _ = serde_json::to_writer(&mut *stdout, &value);
    let _ = writeln!(stdout);
}

/// The blocking reply for the runtimes whose plugin reads a
/// `{"block":..,"evaluation_failed":..}` object (Amp, OpenClaw, OpenCode and
/// Pi) when Nah could not decide; `None` when the failure policy
/// delegates. See [`unavailable_feedback`] for the reason text and recording.
pub(crate) fn unavailable_plugin_reply(
    failure_policy: FailurePolicy,
    runtime: Runtime,
    unavailable: IntegrationUnavailable,
) -> Option<Value> {
    unavailable_feedback(failure_policy, runtime, unavailable).map(
        |reason| json!({"block":true,"reason":format!("nah - {reason}"),"evaluation_failed":true}),
    )
}

/// The reply that hands a call back to its runtime, for the same plugin
/// runtimes as [`unavailable_plugin_reply`].
pub(crate) fn delegated_plugin_reply(evaluation_failed: bool) -> Value {
    let mut output = json!({"block": false, "evaluation_failed": evaluation_failed});
    if evaluation_failed {
        output["reason"] = json!(DELEGATED_FAILURE_MESSAGE);
    }
    output
}

/// Denies a call Nah could not decide for the runtimes that read the reason
/// from stderr and block on exit status 2 (Factory Droid and Kiro). Returns
/// that status, or `None` when the failure policy delegates.
pub(crate) fn deny_unavailable_on_stderr<E: Write>(
    stderr: &mut E,
    failure_policy: FailurePolicy,
    runtime: Runtime,
    unavailable: IntegrationUnavailable,
) -> Option<u8> {
    unavailable_feedback(failure_policy, runtime, unavailable).map(|reason| {
        let _ = writeln!(stderr, "nah - {reason}");
        2
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{IntegrationUnavailable, normalize_call, powershell_code};
    use crate::code_input::CodeInput;
    use crate::runtime::Runtime;

    #[test]
    fn claude_powershell_tool_takes_the_code_route() {
        let call = |runtime, tool: &str| {
            let input = json!({"command":"Remove-Item C:\\tmp\\x"});
            normalize_call(runtime, tool.into(), input, "/repo".into(), None).unwrap()
        };
        let request = call(Runtime::Claude, "PowerShell");
        assert!(request.normalization_complete());
        assert!(matches!(
            powershell_code(Runtime::Claude, &request),
            Some(CodeInput::PowerShell { .. })
        ));
        assert!(powershell_code(Runtime::Claude, &call(Runtime::Claude, "Bash")).is_none());
        assert!(powershell_code(Runtime::Codex, &call(Runtime::Codex, "PowerShell")).is_none());
    }

    #[test]
    fn internal_and_adapter_unavailability_have_distinct_recovery() {
        let retryable = IntegrationUnavailable::Evaluation.reason();
        assert!(retryable.contains("retry once"));
        let internal = IntegrationUnavailable::InternalEvaluation.reason();
        assert!(internal.contains("ask the operator"));
        assert!(!internal.contains("retry once"));
    }
}
