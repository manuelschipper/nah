//! Native Claude Code PreToolUse adapter over the `nah decide` seam, and the
//! post-call events that settle session memory.

use std::io::{Read, Write};

use serde_json::{Value, json};

use crate::{
    hook_adapter,
    runtime::{FailurePolicy, HookWiring, Runtime},
    session_memory,
};

pub(crate) fn run<R: Read, W: Write, E: Write>(
    stdin: &mut R,
    stdout: &mut W,
    stderr: &mut E,
    project_dir: Option<&str>,
    failure_policy: FailurePolicy,
    wiring: HookWiring,
) -> u8 {
    let mut payload = Vec::new();
    if stdin.read_to_end(&mut payload).is_err() {
        // An empty payload is malformed input, which `decide` reports.
        payload.clear();
    }
    if let Ok(event) = serde_json::from_slice::<Value>(&payload) {
        match event["hook_event_name"].as_str() {
            Some("PreToolUse") => {
                if let Some(call) = event["tool_use_id"].as_str() {
                    session_memory::set_call(call, event["agent_id"].as_str());
                }
            }
            Some("PostToolUse" | "PostToolUseFailure" | "PostToolBatch") => {
                session_memory::post_call::settle(&event, Runtime::Claude, wiring);
                return 0;
            }
            _ => {}
        }
    }
    match hook_adapter::decide(
        &mut payload.as_slice(),
        stderr,
        Runtime::Claude,
        wiring,
        project_dir,
        failure_policy,
    ) {
        hook_adapter::HookOutcome::Decision(decision) => {
            if let Some(reply) = hook_adapter::pre_tool_use_reply(&decision) {
                hook_adapter::write_hook_reply_line(stdout, reply);
            }
        }
        hook_adapter::HookOutcome::IrrelevantEvent => {}
        hook_adapter::HookOutcome::MalformedInput => {
            if let Some(reason) = hook_adapter::unavailable_feedback(
                failure_policy,
                Runtime::Claude,
                wiring,
                hook_adapter::IntegrationUnavailable::MalformedInput,
            ) {
                hook_adapter::write_hook_reply_line(
                    stdout,
                    hook_adapter::pre_tool_use_deny(&reason, false),
                );
            }
        }
        hook_adapter::HookOutcome::EvaluationUnavailable(kind) => {
            match hook_adapter::unavailable_feedback(failure_policy, Runtime::Claude, wiring, kind)
            {
                Some(reason) => hook_adapter::write_hook_reply_line(
                    stdout,
                    hook_adapter::pre_tool_use_deny(&reason, false),
                ),
                None => {
                    let message =
                        hook_adapter::delegated_unavailable_message(Runtime::Claude, wiring, kind);
                    hook_adapter::write_hook_reply_line(stdout, json!({"systemMessage":message}));
                }
            }
        }
    }
    0
}
