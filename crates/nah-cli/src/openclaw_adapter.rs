//! Native OpenClaw tool-call adapter over the shared `nah decide` seam, and
//! the `after_tool_call` events that settle session memory.

use std::io::{Read, Write};

use nah_proto::ctx::SchemaVersion;
use nah_proto::tool::ToolCallInput;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::adapter_fields::{
    runtime_field_names_covered, tool_input_non_empty_string, tool_input_optional_non_empty_string,
    tool_input_string, tool_input_text_edits,
};
use crate::code_input::{CodeInput, CodeIntake};
use crate::hook_adapter::{self, HookOutcome};
use crate::runtime::{FailurePolicy, HookWiring, Runtime};

const INVALID_OPENCLAW_TOOL_INPUT: &str = "invalid-openclaw-tool-input";

#[derive(Deserialize)]
struct OpenClawHookInput {
    tool_name: String,
    tool_input: Value,
    cwd: String,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    tool_kind: Option<String>,
    #[serde(default)]
    tool_input_kind: Option<String>,
}

pub(crate) fn run<R: Read, W: Write, E: Write>(
    stdin: &mut R,
    stdout: &mut W,
    stderr: &mut E,
    failure_policy: FailurePolicy,
) -> u8 {
    let event = serde_json::from_reader::<_, hook_adapter::PluginEvent<OpenClawHookInput>>(stdin)
        .map(|event| {
            event.call_to_decide(Runtime::OpenClaw, |call| {
                normalize_openclaw_hook_input(call)
                    .ok()
                    .map(|(request, _)| request)
            })
        });
    let request = match event {
        Ok(Some(call)) => normalize_openclaw_hook_input(call),
        Ok(None) => return 0,
        Err(error) => Err(error.to_string()),
    };
    let outcome = match request {
        Ok((request, code)) => hook_adapter::decide_input(
            (request, code.as_ref()),
            stderr,
            Runtime::OpenClaw,
            HookWiring::User,
            failure_policy,
        ),
        Err(_) => HookOutcome::MalformedInput,
    };
    let output = match outcome {
        HookOutcome::Decision(decision) => decision.noting_plugin_reply(),
        HookOutcome::IrrelevantEvent => return 0,
        HookOutcome::MalformedInput => hook_adapter::unavailable_plugin_reply(
            stderr,
            failure_policy,
            Runtime::OpenClaw,
            hook_adapter::IntegrationUnavailable::MalformedInput,
        ),
        HookOutcome::EvaluationUnavailable(kind) => {
            hook_adapter::unavailable_plugin_reply(stderr, failure_policy, Runtime::OpenClaw, kind)
        }
    };
    hook_adapter::write_hook_reply_line(stdout, output);
    0
}

/// The tool call `run` hands the pipeline for this OpenClaw tool call.
/// Code mode exec needs its tool kinds, which only `--source js|ts` supplies.
pub(crate) fn normalize_call(
    tool_name: &str,
    tool_input: Value,
    cwd: &str,
) -> Result<(ToolCallInput, Option<CodeInput>), String> {
    normalize_openclaw_hook_input(OpenClawHookInput {
        tool_name: tool_name.into(),
        tool_input,
        cwd: cwd.into(),
        session_id: None,
        tool_kind: None,
        tool_input_kind: None,
    })
}

fn normalize_openclaw_hook_input(
    input: OpenClawHookInput,
) -> Result<(ToolCallInput, Option<CodeInput>), String> {
    let original_input = input.tool_input.clone();
    let (lowered, code) = match crate::code_input::openclaw(
        &input.tool_name,
        input.tool_kind.as_deref(),
        input.tool_input_kind.as_deref(),
        &input.tool_input,
    ) {
        CodeIntake::Code(code) => (
            Ok(("OpenClawCodeModeExec", code.canonical_input())),
            Some(code),
        ),
        CodeIntake::NotCode => (
            input
                .tool_input
                .as_object()
                .ok_or_else(|| INVALID_OPENCLAW_TOOL_INPUT.to_owned())
                .and_then(|object| {
                    lower_openclaw_tool(&input.tool_name, &input.tool_input, object)
                }),
            None,
        ),
        CodeIntake::Invalid => (Err(INVALID_OPENCLAW_TOOL_INPUT.into()), None),
    };
    let (tool, tool_input, normalization_complete) = match lowered {
        Ok((tool, tool_input)) => (
            tool,
            tool_input,
            code.is_some()
                || (runtime_field_names_covered("openclaw", &input.tool_name, &original_input)
                    // A paired node runs it, a host Nah does not observe.
                    && input.tool_name != "node_exec"),
        ),
        Err(_) => (input.tool_name.as_str(), original_input.clone(), false),
    };
    ToolCallInput::new(
        SchemaVersion::V1,
        tool,
        tool_input,
        input.cwd,
        input.session_id,
    )
    .map(|input| input.with_original_input(original_input, normalization_complete))
    .map(|input| (input, code))
    .map_err(|error| error.to_string())
}

fn lower_openclaw_tool<'a>(
    tool_name: &'a str,
    tool_input: &Value,
    object: &Map<String, Value>,
) -> Result<(&'a str, Value), String> {
    Ok(match tool_name {
        // The Codex harness (OpenClaw 2026.12.1) gives Codex `gateway_exec`,
        // a shell on the Gateway host in its workspace, and `node_exec`, a
        // shell on a paired node.
        "exec" | "gateway_exec" | "node_exec" => (
            "Bash",
            json!({"command": tool_input_string(object, "command", INVALID_OPENCLAW_TOOL_INPUT)?}),
        ),
        "read" => (
            "Read",
            json!({"file_path": tool_input_non_empty_string(object, "path", INVALID_OPENCLAW_TOOL_INPUT)?}),
        ),
        "write" => (
            "Write",
            json!({
                "file_path":tool_input_non_empty_string(object, "path", INVALID_OPENCLAW_TOOL_INPUT)?,
                "content":tool_input_string(object, "content", INVALID_OPENCLAW_TOOL_INPUT)?
            }),
        ),
        "edit" => (
            "Edit",
            json!({"file_path":tool_input_non_empty_string(object, "path", INVALID_OPENCLAW_TOOL_INPUT)?,"edits":tool_input_text_edits(object, INVALID_OPENCLAW_TOOL_INPUT)?}),
        ),
        "apply_patch" => (
            "apply_patch",
            json!({"command":tool_input_non_empty_string(object, "input", INVALID_OPENCLAW_TOOL_INPUT)?}),
        ),
        "grep" => ("Grep", openclaw_search_input(object)?),
        "find" => ("Find", openclaw_search_input(object)?),
        "ls" => (
            "Ls",
            json!({"path":tool_input_optional_non_empty_string(object, "path", INVALID_OPENCLAW_TOOL_INPUT)?.unwrap_or_else(|| ".".into())}),
        ),
        "plugins" => ("OpenClawPlugins", openclaw_plugins_input(object)?),
        // OpenClaw 2026.12.1's `web_fetch` GETs `url` (`docs/tools/web-fetch.md`);
        // `extractMode` and `maxChars` shape only what it returns. Headers an
        // operator configures under `tools.web.fetch.headers` are not in the
        // call.
        "web_fetch" => (
            "WebFetch",
            json!({"url": tool_input_non_empty_string(object, "url", INVALID_OPENCLAW_TOOL_INPUT)?}),
        ),
        "process" => {
            reject_process_input(object)?;
            (tool_name, tool_input.clone())
        }
        // `code_execution` (2026.12.1, the bundled `xai` plugin) runs its
        // Python on xAI's servers, with no access to this host's files or
        // shell, so nothing here can judge it and it delegates.
        _ => (tool_name, tool_input.clone()),
    })
}

fn openclaw_search_input(object: &Map<String, Value>) -> Result<Value, String> {
    Ok(json!({
        "pattern":tool_input_string(object, "pattern", INVALID_OPENCLAW_TOOL_INPUT)?,
        "path":tool_input_optional_non_empty_string(object, "path", INVALID_OPENCLAW_TOOL_INPUT)?.unwrap_or_else(|| ".".into())
    }))
}

/// The fields of OpenClaw's owner-only `plugins` tool that say which plugin
/// lifecycle change it asks for (OpenClaw 2026.12.1, `PluginsToolSchema`):
/// `action`, and `pluginId`, which OpenClaw also reads as `plugin_id` when
/// `pluginId` is absent. OpenClaw trims both values before it acts on them.
fn openclaw_plugins_input(object: &Map<String, Value>) -> Result<Value, String> {
    let action = tool_input_string(object, "action", INVALID_OPENCLAW_TOOL_INPUT)?;
    let plugin_key = if object.contains_key("pluginId") {
        "pluginId"
    } else {
        "plugin_id"
    };
    let plugin_id =
        tool_input_optional_non_empty_string(object, plugin_key, INVALID_OPENCLAW_TOOL_INPUT)?;
    let mut input = json!({"action": action.trim()});
    if let Some(plugin_id) = plugin_id {
        input["pluginId"] = json!(plugin_id.trim());
    }
    Ok(input)
}

fn reject_process_input(object: &Map<String, Value>) -> Result<(), String> {
    match object.get("action").and_then(Value::as_str) {
        Some("list" | "poll" | "log" | "kill" | "clear" | "remove") => Ok(()),
        Some("write" | "send-keys" | "submit" | "paste") => {
            Err("unsupported-openclaw-process-input".into())
        }
        _ => Err(INVALID_OPENCLAW_TOOL_INPUT.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn normalized(tool_name: &str, tool_input: Value) -> ToolCallInput {
        normalize_openclaw_hook_input(OpenClawHookInput {
            tool_name: tool_name.into(),
            tool_input,
            cwd: "/repo".into(),
            session_id: Some("session-1".into()),
            tool_kind: None,
            tool_input_kind: None,
        })
        .unwrap()
        .0
    }

    #[test]
    fn normalizes_verified_openclaw_builtins() {
        for (name, input, expected) in [
            ("exec", json!({"command":"echo ok"}), "Bash"),
            ("gateway_exec", json!({"command":"echo ok"}), "Bash"),
            ("read", json!({"path":"src/lib.rs"}), "Read"),
            (
                "write",
                json!({"path":"src/new.rs","content":"new"}),
                "Write",
            ),
            (
                "edit",
                json!({"path":"src/lib.rs","edits":[{"oldText":"a","newText":"b"}]}),
                "Edit",
            ),
            (
                "apply_patch",
                json!({"input":"*** Begin Patch\n*** End Patch"}),
                "apply_patch",
            ),
            ("grep", json!({"pattern":"needle"}), "Grep"),
            ("find", json!({"pattern":"*.rs","path":"src"}), "Find"),
            ("ls", json!({}), "Ls"),
            (
                "web_fetch",
                json!({"url":"https://docs.example.com","extractMode":"text","maxChars":2000}),
                "WebFetch",
            ),
        ] {
            let call = normalized(name, input);
            assert_eq!(call.tool(), expected, "{name}");
            assert_eq!(call.session(), Some("session-1"));
        }
    }

    #[test]
    fn normalizes_verified_code_mode_for_later_analysis() {
        let source = "await tools.read({path:'x'})";
        for restart_safe in [None, Some(false), Some(true)] {
            let mut original = json!({"code":source,"command":source});
            if let Some(restart_safe) = restart_safe {
                original["restartSafe"] = json!(restart_safe);
            }
            let code = normalize_openclaw_hook_input(OpenClawHookInput {
                tool_name: "exec".into(),
                tool_input: original.clone(),
                cwd: "/repo".into(),
                session_id: None,
                tool_kind: Some("code_mode_exec".into()),
                tool_input_kind: Some("javascript".into()),
            })
            .unwrap();
            let mut expected = json!({"code":source,"language":"javascript"});
            if let Some(restart_safe) = restart_safe {
                expected["restartSafe"] = json!(restart_safe);
            }
            assert_eq!(code.0.tool(), "OpenClawCodeModeExec");
            assert_eq!(code.0.input(), &expected);
            assert_eq!(code.0.invocation_input(), &original);
            assert!(code.0.normalization_complete());
            assert_eq!(
                code.1,
                Some(CodeInput::OpenClawJavaScript {
                    source: source.into(),
                    restart_safe,
                })
            );
        }
    }

    #[test]
    fn code_mode_mismatches_stay_incomplete_and_never_become_bash() {
        let source = "await tools.read({path:'x'})";
        for (tool_kind, input_kind, input) in [
            (
                None,
                Some("javascript"),
                json!({"code":source,"command":source}),
            ),
            (
                Some("code_mode_exec"),
                None,
                json!({"code":source,"command":source}),
            ),
            (
                Some("code_mode_exec"),
                Some("typescript"),
                json!({"code":source,"command":source,"language":"javascript"}),
            ),
            (
                Some("code_mode_exec"),
                Some("javascript"),
                json!({"code":source,"command":source,"futureBehavior":"execute"}),
            ),
        ] {
            let call = normalize_openclaw_hook_input(OpenClawHookInput {
                tool_name: "exec".into(),
                tool_input: input.clone(),
                cwd: "/repo".into(),
                session_id: None,
                tool_kind: tool_kind.map(str::to_owned),
                tool_input_kind: input_kind.map(str::to_owned),
            })
            .unwrap();
            assert_eq!(call.0.tool(), "exec");
            assert_eq!(call.0.input(), &input);
            assert!(!call.0.normalization_complete());
            assert_eq!(call.1, None);
        }

        let unknown = normalized("process", json!({"action":"poll","sessionId":"p1"}));
        assert_eq!(unknown.tool(), "process");
    }

    #[test]
    fn plugins_names_the_plugin_openclaw_acts_on() {
        for (input, expected) in [
            (
                json!({"action":" disable ","pluginId":" nah ","plugin_id":"other"}),
                json!({"action":"disable","pluginId":"nah"}),
            ),
            (
                json!({"action":"reload","plugin_id":"nah"}),
                json!({"action":"reload","pluginId":"nah"}),
            ),
            (json!({"action":"list"}), json!({"action":"list"})),
        ] {
            let call = normalized("plugins", input);
            assert_eq!(call.tool(), "OpenClawPlugins");
            assert_eq!(call.input(), &expected);
        }
    }

    #[test]
    fn gateway_exec_is_complete_and_node_exec_runs_elsewhere() {
        let gateway = normalized("gateway_exec", json!({"command":"rm -rf build"}));
        assert_eq!(gateway.input(), &json!({"command":"rm -rf build"}));
        assert!(gateway.normalization_complete());
        let node = normalized("node_exec", json!({"command":"rm -rf build"}));
        assert_eq!(node.tool(), "Bash");
        assert_eq!(node.input(), &json!({"command":"rm -rf build"}));
        assert!(!node.normalization_complete());
    }

    #[test]
    fn process_input_actions_stay_opaque() {
        for action in ["write", "send-keys", "submit", "paste"] {
            let input = json!({"action":action,"sessionId":"p1","data":"echo unsafe\n"});
            let call = normalize_openclaw_hook_input(OpenClawHookInput {
                tool_name: "process".into(),
                tool_input: input.clone(),
                cwd: "/repo".into(),
                session_id: None,
                tool_kind: None,
                tool_input_kind: None,
            })
            .unwrap()
            .0;
            assert_eq!(call.tool(), "process");
            assert_eq!(call.input(), &input);
            assert!(!call.normalization_complete());
        }
    }

    #[test]
    fn malformed_known_tools_stay_opaque() {
        for (name, input) in [
            ("exec", json!({"command":7})),
            ("read", json!({"path":""})),
            ("write", json!({"path":"x"})),
            ("edit", json!({"path":"x","edits":[]})),
            ("apply_patch", json!({"input":""})),
            ("grep", json!({"pattern":7})),
            ("find", json!({"pattern":"x","path":7})),
            ("ls", json!({"path":7})),
        ] {
            let call = normalize_openclaw_hook_input(OpenClawHookInput {
                tool_name: name.into(),
                tool_input: input.clone(),
                cwd: "/repo".into(),
                session_id: None,
                tool_kind: None,
                tool_input_kind: None,
            })
            .unwrap()
            .0;
            assert_eq!(call.tool(), name);
            assert_eq!(call.input(), &input);
            assert!(!call.normalization_complete());
        }
    }
}
