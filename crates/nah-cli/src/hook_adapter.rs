//! Shared runtime-hook input normalization over the `nah decide` seam, and
//! the adapters' pre-call decisions and session-memory settlement.

use std::io::{Read, Write};

use nah_proto::ctx::{Guard, SchemaVersion};
use nah_proto::decision::{DecisionOutput, ExitCode, GuardAttribution, Verdict};
use nah_proto::tool::ToolCallInput;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::dispatch::{current_timestamp_rfc3339, decision_id, run_decide_for_runtime};
use crate::operator_hint::OperatorHint;
use crate::runtime::{FailurePolicy, HookWiring, Runtime};
use crate::{
    adapter_fields::runtime_field_names_covered, code_input::CodeInput, guard_knowledge,
    live_state, records,
};

/// Why a call was delegated when Nah could not finish evaluating it; see
/// [`delegated_failure_message`].
pub(crate) const DELEGATED_FAILURE: &str = "could not finish safety evaluation";
pub(crate) const BLOCK_FAILURE_MESSAGE: &str =
    "nah · evaluation was incomplete; this call was blocked";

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
                "could not validate the runtime hook input; ask the operator to inspect the nah integration; do not retry through another tool or change nah state"
            }
            Self::Evaluation => {
                "could not complete required safety evaluation; retry once; if it is blocked again, ask the operator; do not bypass nah through another tool"
            }
            Self::InternalEvaluation => {
                "could not complete required safety evaluation; ask the operator to inspect the nah integration; do not retry through another tool or change nah state"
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
    evaluation_failed: bool,
    warns_delegated_failure: bool,
    command_walk_limited: bool,
    fail_closed_block: bool,
    /// Whether the decision log holds this decision, so its messages may
    /// name its ID.
    recorded: bool,
    /// The call's `.nah/project.toml`, read only to name rule-on commands for
    /// the 1.x guards it enabled; see [`once_report`].
    ignored_project_file: Option<std::path::PathBuf>,
}

impl HookDecision {
    pub(crate) const fn verdict(&self) -> Verdict {
        self.output.verdict()
    }

    /// Whether this delegate shows the runtime [`Self::delegated_failure_message`]:
    /// Nah could not finish evaluating the call, and what it evaluated shows
    /// guarded evidence or the decision log could not record it. Otherwise
    /// the decision log alone records it.
    pub(crate) const fn warns_delegated_failure(&self) -> bool {
        self.warns_delegated_failure
    }

    pub(crate) const fn guard_block_incomplete(&self) -> bool {
        self.evaluation_failed && !self.fail_closed_block
    }

    pub(crate) fn delegated_failure_message(&self) -> String {
        let cause = if self.command_walk_limited {
            crate::pipeline::RecoveryAdvice::SplitCommand.message()
        } else {
            DELEGATED_FAILURE
        };
        delegated_failure_message(cause, self.recorded_id())
    }

    /// The decision's ID when the decision log holds its record.
    fn recorded_id(&self) -> Option<&str> {
        self.recorded.then(|| self.output.id())
    }

    pub(crate) fn plugin_reply(&self) -> Value {
        let blocked = self.verdict() == Verdict::Block;
        // A plugin shows `reason` as a warning when `evaluation_failed` is
        // set, so a delegate that does not warn leaves it unset.
        let warned = if blocked {
            self.evaluation_failed
        } else {
            self.warns_delegated_failure
        };
        let mut output = json!({"block":blocked,"evaluation_failed":warned});
        if blocked {
            output["reason"] = json!(feedback(self));
        } else if warned {
            output["reason"] = json!(self.delegated_failure_message());
        }
        output
    }

    /// Adds the project-file notice for plugins that pass it to the agent.
    pub(crate) fn noting_plugin_reply(&self) -> Value {
        let mut output = self.plugin_reply();
        let notice = once_report(self);
        if self.verdict() == Verdict::Block {
            if notice.is_some() {
                output["reason"] = json!(block_reason(self, notice.as_deref()));
            }
        } else if let Some(notice) = notice {
            output["note"] = json!(notice);
        }
        output
    }
}

/// Each adapter names itself and the wiring that ran it, so the decision it
/// produces is recorded against the runtime that sent it. Parse, validation and decision-decoding errors are
/// dropped on purpose: their text can echo raw hook input, so a failure reaches
/// the runtime only as its fixed `HookOutcome` classification. `project_dir`
/// is the project directory the runtime reports outside its payload.
pub(crate) fn decide<R: Read, E: Write>(
    stdin: &mut R,
    stderr: &mut E,
    runtime: Runtime,
    wiring: HookWiring,
    project_dir: Option<&str>,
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
        Ok(request) => {
            request.with_project_dirs(project_dir.map(str::to_owned).into_iter().collect())
        }
        Err(_) => return HookOutcome::MalformedInput,
    };
    let code = powershell_code(runtime, &request);
    decide_input(
        (request, code.as_ref()),
        stderr,
        runtime,
        wiring,
        failure_policy,
    )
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
    wiring: HookWiring,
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
        wiring,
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
                evaluation_failed: outcome.evaluation_failed,
                warns_delegated_failure: outcome.warns_delegated_failure,
                command_walk_limited: outcome.command_walk_limited,
                fail_closed_block: outcome.fail_closed_block,
                recorded: outcome.recorded,
                ignored_project_file: outcome.ignored_project_file,
            })
        }
        // A decision whose verdict disagrees with the exit status, or that does
        // not decode, is as unusable as no decision.
        Ok(_) | Err(_) => HookOutcome::EvaluationUnavailable(IntegrationUnavailable::Evaluation),
    }
}

/// The session fields a normalized post-call event needs to settle a call.
pub(crate) fn finished_call(request: &ToolCallInput, failed: bool, call: Option<&str>) -> Value {
    json!({
        "hook_event_name": if failed { "PostToolUseFailure" } else { "PostToolUse" },
        "cwd": request.cwd(),
        "session_id": request.session(),
        "tool_use_id": call,
    })
}

/// What a Nah plugin sends `nah hook <runtime> run` (OpenClaw, OpenCode,
/// Pi): the call in the runtime's words, its id, and for a finished call
/// `hook_event_name`, `PostToolUse` or, when the runtime marks the call
/// failed, `PostToolUseFailure`. A plugin sends no id for a finished call
/// whose outcome says nothing about what ran.
#[derive(Deserialize)]
pub(crate) struct PluginEvent<T> {
    #[serde(default)]
    hook_event_name: Option<String>,
    #[serde(default)]
    tool_use_id: Option<String>,
    #[serde(flatten)]
    call: T,
}

impl<T> PluginEvent<T> {
    /// The call to decide, with its id recorded for session memory; or,
    /// for a finished call, `None` once `normalize`, the pre-call hook's
    /// normalization, has let session memory settle the call.
    /// This is the plugin runtimes' post-call handler as well as their
    /// pre-call one.
    pub(crate) fn call_to_decide(
        self,
        runtime: Runtime,
        normalize: impl FnOnce(T) -> Option<ToolCallInput>,
    ) -> Option<T> {
        let Some(event) = self.hook_event_name else {
            if let Some(call) = &self.tool_use_id {
                crate::session_memory::set_call(call, None);
            }
            return Some(self.call);
        };
        if let Some(request) = normalize(self.call) {
            let failed = event == "PostToolUseFailure";
            let finished = finished_call(&request, failed, self.tool_use_id.as_deref());
            crate::session_memory::post_call::settle(&finished, runtime, HookWiring::User);
        }
        None
    }
}

/// A blocked call's reason, followed by the project-file notice if due.
pub(crate) fn block_reason(decision: &HookDecision, notice: Option<&str>) -> String {
    let reason = feedback(decision);
    match notice {
        Some(notice) => format!("{reason}\n{notice}"),
        None => reason,
    }
}

/// The reply to `decision` of a runtime whose pre-call hook speaks Claude
/// Code's `PreToolUse` protocol, as Codex's does: a deny with the block's
/// reason, or for a delegate a project-file notice or evaluation warning.
pub(crate) fn pre_tool_use_reply(decision: &HookDecision) -> Option<Value> {
    let notice = once_report(decision);
    if decision.verdict() == Verdict::Block {
        let reason = block_reason(decision, notice.as_deref());
        let mut reply = pre_tool_use_deny(&reason, decision.guard_block_incomplete());
        if let Some(notice) = notice {
            reply["systemMessage"] = json!(notice);
        }
        return Some(reply);
    }
    let mut reply = json!({});
    if let Some(context) = &notice {
        reply["hookSpecificOutput"] = json!({
            "hookEventName": "PreToolUse",
            "additionalContext": context,
        });
    }
    if decision.warns_delegated_failure() {
        reply["systemMessage"] = json!(decision.delegated_failure_message());
    } else if let Some(notice) = notice {
        reply["systemMessage"] = json!(notice);
    }
    (reply != json!({})).then_some(reply)
}

/// The `PreToolUse` deny of [`pre_tool_use_reply`]'s runtimes.
pub(crate) fn pre_tool_use_deny(reason: &str, incomplete: bool) -> Value {
    let mut output = json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason
        }
    });
    if incomplete {
        output["systemMessage"] = json!(BLOCK_FAILURE_MESSAGE);
    }
    output
}

/// Claims the ignored-project-file notice once, when a hook delivers a reply.
pub(crate) fn once_report(decision: &HookDecision) -> Option<String> {
    decision
        .ignored_project_file
        .as_deref()
        .and_then(crate::ignored_project_file::claim_notice)
}

/// The prefix of every message Nah gives a runtime.
pub(crate) const PREFIX: &str = "nah · ";

/// The message for a blocked call, as the agent, `nah test` and `nah why`
/// show it: `nah · <rule-id>: <risk>. <recovery>. <rule's next step>
/// <operator's step>.` The decision reason holds everything before the next
/// steps (see `nah_proto::decision`). The rule that leads the reason gives
/// its record's next step, and `attributions` decide what the operator can
/// run.
///
/// When the nap file holds another Nah version's nap, which pauses nothing
/// here, the message ends by saying so: a block is where the operator looks
/// when a nap seems to have no effect.
pub(crate) fn block_message(reason: &str, attributions: &[GuardAttribution]) -> String {
    block_message_with_posture(
        reason,
        attributions,
        current_nap(),
        &crate::operator_hint::operator_hint(),
    )
}

/// Render a block using the caller's nap and operator command spelling,
/// without reading any machine or user state.
pub(crate) fn block_message_with_posture(
    reason: &str,
    attributions: &[GuardAttribution],
    nap: Result<Option<crate::nap::NapMode>, crate::nap::NapError>,
    hint: &OperatorHint,
) -> String {
    let mode = nap.as_ref().ok().and_then(Option::as_ref);
    let knowledge = |name: &str| {
        guard_knowledge::guard_knowledge()
            .iter()
            .find(|knowledge| knowledge.name == name)
    };
    let lead = attributions
        .iter()
        .find(|guard| {
            reason
                .strip_prefix(guard.name())
                .is_some_and(|rest| rest.starts_with(':'))
        })
        .and_then(|guard| knowledge(guard.name()));
    // A blocking injection rule, or a self rule, outweighs any safer step a
    // mistake rule beside it offers: the agent is told to stop, whichever
    // rule leads the reason.
    let stop = if nah_proto::decision::led_by_self_rule(reason) {
        guard_knowledge::guard_record(Guard::SelfProtection)
            .next_step
            .as_deref()
    } else {
        attributions
            .iter()
            .filter_map(|guard| knowledge(guard.name()))
            .find(|knowledge| knowledge.kind == guard_knowledge::RuleKind::Injection)
            .map(|knowledge| knowledge.next_step.as_str())
    };
    let (step, operator) = match (stop, lead) {
        (Some(stop), _) => (format!("{} ", stop.trim()), "Only the operator"),
        (None, Some(knowledge)) => (
            format!("{} ", knowledge.next_step.trim()),
            "Or ask the operator, who",
        ),
        (None, None) => (String::new(), "Ask the operator, who"),
    };
    let mut follow = next_step(reason, attributions, mode, operator, hint);
    // The stop step already sends the agent to the operator.
    if stop.is_some() && follow == ASK_THE_OPERATOR {
        follow.clear();
    }
    let mut message = format!("{PREFIX}{reason} {step}{follow}");
    message.truncate(message.trim_end().len());
    if nap == Err(crate::nap::NapError::UnsupportedVersion) {
        message.push(' ');
        message.push_str(&crate::nap::other_version_notice(&hint.command(&["nap"])));
    }
    message
}

/// The nap running now, as far as it can be read. A unit test that has not
/// moved into a temporary home reads none: it must not touch the developer's
/// nap, and a suggestion with no nap is the one those tests already pin down.
fn current_nap() -> Result<Option<crate::nap::NapMode>, crate::nap::NapError> {
    #[cfg(test)]
    if std::env::var_os("NAH_UNIT_TEST_TEMPORARY_HOME").is_none() {
        return Ok(None);
    }
    let platform = live_state::host_platform();
    let Ok(home) = live_state::account_home(platform) else {
        return Ok(None);
    };
    crate::nap::load(&home, platform).map(|nap| nap.map(|nap| nap.mode().clone()))
}

pub(crate) fn feedback(decision: &HookDecision) -> String {
    let message = block_message(
        decision.output.reason(),
        decision.output.policy_attributions(),
    );
    match decision.recorded_id() {
        Some(id) if decision.evaluation_failed => {
            format!("{message} Run `nah why {id}` for details.")
        }
        _ => message,
    }
}

/// What to do about a block. Nothing releases a single call yet, so it is
/// always to ask the operator. For shipped rules it says how the operator
/// can allow it. A new nap replaces the current one, so during a nap suggest
/// an extension that keeps the existing pause, or tell the operator how to
/// end it. Permanent disables are only offered while awake and only if they
/// can clear every blocking rule.
/// Self-protection and evaluation failures say in their reason how the
/// operator allows them, even when a self rule leads shipped rules that are
/// named after it. `operator` opens each sentence that says what the
/// operator can run, and `hint` spells each command it names.
const ASK_THE_OPERATOR: &str = "Ask the operator.";

fn next_step(
    reason: &str,
    attributions: &[GuardAttribution],
    nap: Option<&crate::nap::NapMode>,
    operator: &str,
    hint: &OperatorHint,
) -> String {
    use crate::nap::NapMode;
    let ask = if nap.is_some() {
        format!(
            "{operator} can end the current nap with `{}`.",
            hint.command(&["wake"])
        )
    } else {
        ASK_THE_OPERATOR.to_owned()
    };
    if attributions.is_empty()
        || matches!(nap, Some(NapMode::All))
        || nah_proto::decision::led_by_self_rule(reason)
    {
        return ask;
    }
    if matches!(nap, Some(NapMode::SelfProtection)) {
        // Only an all nap can keep both self-protection and guards paused.
        return extend_nap(operator, &["all"], hint);
    }
    let mut guards = Vec::new();
    for attribution in attributions {
        if !guards.contains(&attribution.name()) {
            guards.push(attribution.name());
        }
    }
    if let Some(NapMode::Guards(paused)) = nap {
        guards.extend(paused.iter().map(String::as_str));
        guards.sort_unstable();
        guards.dedup();
        return extend_nap(operator, &guards, hint);
    }
    nap_or_disable(operator, &guards, hint)
}

/// `nah nap GUARDS...` as `hint` spells it.
fn nap_command(guards: &[&str], hint: &OperatorHint) -> String {
    let words = std::iter::once("nap")
        .chain(guards.iter().copied())
        .collect::<Vec<_>>();
    hint.command(&words)
}

fn extend_nap(operator: &str, guards: &[&str], hint: &OperatorHint) -> String {
    format!(
        "{operator} can run `{}` (10 min, in every session) if it is intended, or end the current nap with `{}`.",
        nap_command(guards, hint),
        hint.command(&["wake"])
    )
}

fn nap_or_disable(operator: &str, guards: &[&str], hint: &OperatorHint) -> String {
    let command = format!("`{}` (10 min, in every session)", nap_command(guards, hint));
    let nap_only = guards.iter().any(|guard| {
        guard_knowledge::guard_knowledge()
            .iter()
            .any(|knowledge| knowledge.name == *guard && knowledge.nap_only)
    });
    if nap_only {
        return format!("{operator} can run {command} if it is intended.");
    }
    let disable = guards
        .iter()
        .map(|guard| format!("`{}`", hint.command(&["rule", "off", guard])))
        .collect::<Vec<_>>();
    format!(
        "{operator} can run {command} or {} (off until turned on) if it is intended.",
        disable.join(" and ")
    )
}

/// Delegate policy returns `None` without recording. Fail-closed feedback
/// generates a decision ID, resolves home state, and attempts to append an
/// unavailable audit record before returning the message.
pub(crate) fn unavailable_feedback(
    failure_policy: FailurePolicy,
    runtime: Runtime,
    wiring: HookWiring,
    unavailable: IntegrationUnavailable,
) -> Option<String> {
    if failure_policy == FailurePolicy::Delegate {
        return None;
    }
    Some(record_unavailable(runtime, wiring, unavailable))
}

/// Records a call Nah could not decide as an `unavailable` audit row and
/// returns the message to show, which names the row's ID only when the
/// decision log holds it.
pub(crate) fn record_unavailable(
    runtime: Runtime,
    wiring: HookWiring,
    unavailable: IntegrationUnavailable,
) -> String {
    let reason = unavailable.reason();
    match append_unavailable_record(runtime, wiring, unavailable, reason) {
        Some(id) => format!("{PREFIX}{reason}; run `nah why {id}` for details"),
        None => format!("{PREFIX}{reason}"),
    }
}

/// Records a call Nah could not decide and handed back to its runtime under
/// the delegate policy as an `unavailable` audit row, and returns the
/// message to show.
pub(crate) fn delegated_unavailable_message(
    runtime: Runtime,
    wiring: HookWiring,
    unavailable: IntegrationUnavailable,
) -> String {
    let reason = format!("{DELEGATED_FAILURE}; this call was delegated to the runtime");
    let id = append_unavailable_record(runtime, wiring, unavailable, &reason);
    delegated_failure_message(DELEGATED_FAILURE, id.as_deref())
}

/// The message of a call delegated to its runtime because of `cause`. It
/// sends the reader to `nah why` only with the ID of a decision the log
/// holds; with none, as when a plugin's `nah` process died, it names none.
pub(crate) fn delegated_failure_message(cause: &str, recorded_id: Option<&str>) -> String {
    match recorded_id {
        Some(id) => format!(
            "{PREFIX}{cause}; this call was delegated to the runtime; run `nah why {id}` for details"
        ),
        None => format!("{PREFIX}{cause}; this call was delegated to the runtime"),
    }
}

/// Appends an `unavailable` audit row for `unavailable` with `reason`, and
/// returns its decision ID when the decision log holds it.
fn append_unavailable_record(
    runtime: Runtime,
    wiring: HookWiring,
    unavailable: IntegrationUnavailable,
    reason: &str,
) -> Option<String> {
    let id = decision_id();
    let envelope = nah_proto::decision::DecisionEnvelope::new(&id, &current_timestamp_rfc3339(), 0)
        .expect("generated decision envelope is valid");
    let platform = live_state::host_platform();
    let home = live_state::account_home(platform).ok()?;
    records::append_unavailable(
        &home,
        platform,
        envelope,
        runtime,
        wiring,
        unavailable.component(),
        unavailable.code(),
        reason,
    )
    .ok()
    .map(|()| id)
}

/// Writes one hook reply as a single JSON line on stdout; a failed write is ignored because the
/// runtime has no other channel to hear about it.
pub(crate) fn write_hook_reply_line<W: Write>(stdout: &mut W, value: Value) {
    let _ = serde_json::to_writer(&mut *stdout, &value);
    let _ = writeln!(stdout);
}

/// The blocking reply for the runtimes whose plugin reads a
/// `{"block":..,"evaluation_failed":..}` object (OpenClaw, OpenCode and Pi)
/// when Nah could not decide; `None` when the failure policy
/// delegates. See [`unavailable_feedback`] for the reason text and recording.
/// These runtimes have no managed wiring.
pub(crate) fn unavailable_plugin_reply(
    failure_policy: FailurePolicy,
    runtime: Runtime,
    unavailable: IntegrationUnavailable,
) -> Option<Value> {
    unavailable_feedback(failure_policy, runtime, HookWiring::User, unavailable)
        .map(|reason| json!({"block":true,"reason":reason,"evaluation_failed":true}))
}

/// The reply that hands a call back to its runtime, for the same plugin
/// runtimes as [`unavailable_plugin_reply`]: with the reason of a call Nah
/// could not decide, which marks its evaluation failed.
pub(crate) fn delegated_plugin_reply(failure_reason: Option<String>) -> Value {
    let mut output = json!({"block": false, "evaluation_failed": failure_reason.is_some()});
    if let Some(reason) = failure_reason {
        output["reason"] = json!(reason);
    }
    output
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        IntegrationUnavailable, block_message, block_message_with_posture, next_step,
        normalize_call, powershell_code,
    };
    use crate::code_input::CodeInput;
    use crate::guard_knowledge::{guard_record, knowledge_for_rule};
    use crate::nap::NapMode;
    use crate::operator_hint::OperatorHint;
    use crate::runtime::Runtime;
    use nah_proto::ctx::Guard;
    use nah_proto::decision::GuardAttribution;

    fn shipped(name: &str) -> GuardAttribution {
        GuardAttribution::shipped(name).unwrap()
    }

    #[test]
    fn a_suggested_nap_keeps_the_pause_already_running() {
        let blocking = [shipped("remote-code/force-push")];
        let reason = "remote-code/force-push: this would rewrite the remote branch";
        let guards = NapMode::Guards(vec![
            "work".into(),
            "work/project-delete".into(),
            "secrets".into(),
        ]);
        for (nap, expected) in [
            (
                None,
                vec![
                    "nah nap remote-code/force-push",
                    "nah rule off remote-code/force-push",
                ],
            ),
            (
                Some(&NapMode::SelfProtection),
                vec!["nah nap all", "nah wake"],
            ),
            (
                Some(&guards),
                vec![
                    "nah nap remote-code/force-push secrets work work/project-delete",
                    "nah wake",
                ],
            ),
            (Some(&NapMode::All), vec!["nah wake"]),
        ] {
            let commands = |hint| {
                let message = next_step(reason, &blocking, nap, "Ask the operator, who", &hint);
                message
                    .split('`')
                    .skip(1)
                    .step_by(2)
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            };
            let bare = commands(OperatorHint::Bare);
            for command in &bare {
                assert!(
                    crate::args::parse_from(command.split_whitespace()).is_ok(),
                    "{command}"
                );
            }
            assert_eq!(bare, expected);
            // A managed machine names the operator's root command instead.
            let root = commands(OperatorHint::Root("/opt/nah/bin/nah".into()));
            let expected_root = expected
                .iter()
                .map(|command| format!("sudo /opt/nah/bin/{command}"))
                .collect::<Vec<_>>();
            assert_eq!(root, expected_root);
        }
        // The renderer reports the supplied posture, including an incompatible
        // nap only when the caller supplies that error. No nap file is needed.
        let awake = block_message_with_posture(reason, &blocking, Ok(None), &OperatorHint::Bare);
        let incompatible = block_message_with_posture(
            reason,
            &blocking,
            Err(crate::nap::NapError::UnsupportedVersion),
            &OperatorHint::Bare,
        );
        assert!(incompatible.starts_with(&awake));
        assert!(incompatible.len() > awake.len());
    }

    /// An injection rule or a self rule that blocks tells the agent to stop,
    /// even when a mistake rule leads the reason and would offer a safer step.
    #[test]
    fn any_blocking_injection_or_self_rule_gives_its_stop_step() {
        let stop = knowledge_for_rule("secrets/env-files-read")
            .next_step
            .trim();
        let safer = knowledge_for_rule("work/untracked-clean").next_step.trim();
        let mixed = block_message(
            "work/untracked-clean: this would delete untracked files across the project. Git cannot bring them back. Also blocked by secrets/env-files-read.",
            &[
                shipped("work/untracked-clean"),
                shipped("secrets/env-files-read"),
            ],
        );
        assert!(mixed.contains(stop), "{mixed}");
        assert!(!mixed.contains(safer), "{mixed}");
        let own = guard_record(Guard::SelfProtection)
            .next_step
            .as_deref()
            .expect("self has a next step")
            .trim();
        let protected = block_message(
            "self/nah-config-change: this would change nah's own settings, state or program, which could switch nah off. Do not retry it another way; if it is intended, the operator can run `nah nap` in a separate terminal first.",
            &[],
        );
        assert!(protected.contains(own), "{protected}");
    }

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
