//! Native Antigravity PreToolUse adapter over the shared decision seam, and
//! its `PostToolUse` event that settles session memory.

use std::io::{Read, Write};

use nah_proto::ctx::{AbsolutePath, Platform, SchemaVersion};
use nah_proto::decision::Verdict;
use nah_proto::tool::ToolCallInput;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::{
    adapter_fields::{
        runtime_field_names_covered, tool_input_non_empty_string, tool_input_optional_bool,
        tool_input_string,
    },
    hook_adapter, live_state,
    runtime::{FailurePolicy, HookWiring, Runtime},
};

const INVALID_ANTIGRAVITY_TOOL_INPUT: &str = "invalid-antigravity-tool-input";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AntigravityHookInput {
    tool_call: AntigravityToolCall,
    conversation_id: String,
    workspace_paths: Vec<String>,
    cwd: Option<String>,
}

#[derive(Deserialize)]
struct AntigravityToolCall {
    name: String,
    args: Value,
}

type LoweredTool<'a> = (&'a str, Value, Option<String>, Option<String>);

/// `settle_hook` marks the `--settle` hook, which the installer runs as
/// the `PostToolUse` hook: the payload only names its event from
/// Antigravity 1.5.4 on.
pub(crate) fn run<R: Read, W: Write, E: Write>(
    stdin: &mut R,
    stdout: &mut W,
    stderr: &mut E,
    failure_policy: FailurePolicy,
    settle_hook: bool,
) -> u8 {
    let input = serde_json::from_reader::<_, Value>(stdin);
    if settle_hook {
        if let Ok(input) = &input {
            post_call(input);
        }
        hook_adapter::write_hook_reply_line(stdout, json!({}));
        return 0;
    }
    // Before 1.5.4, Antigravity names no call, so no post-call event can
    // settle this one: it takes the fallback of a runtime without one.
    match input
        .as_ref()
        .ok()
        .and_then(|input| input["toolCall"]["id"].as_str())
    {
        Some(call) => crate::session_memory::set_call(call, None),
        None => crate::runtime::mark_call_unfollowed(),
    }
    let request = input
        .and_then(serde_json::from_value::<AntigravityHookInput>)
        .map_err(|error| error.to_string())
        .and_then(|input| normalize_antigravity_hook_input(input, live_state::host_platform()));
    let output = match request {
        Ok(request) => {
            match hook_adapter::decide_input(
                request,
                stderr,
                Runtime::Antigravity,
                HookWiring::User,
                failure_policy,
            ) {
                hook_adapter::HookOutcome::Decision(decision) => match decision.verdict() {
                    Verdict::Block => {
                        if decision.guard_block_incomplete() {
                            let _ = writeln!(stderr, "{}", hook_adapter::BLOCK_FAILURE_MESSAGE);
                        }
                        let notice = hook_adapter::once_report(&decision);
                        antigravity_deny_reply(&hook_adapter::block_reason(
                            &decision,
                            notice.as_deref(),
                        ))
                    }
                    Verdict::Delegate => {
                        // Antigravity shows a decision's reason to the agent
                        // or to the user; it does not say which for `ask`.
                        match hook_adapter::once_report(&decision) {
                            Some(note) => json!({"decision":"ask","reason":note}),
                            None => json!({"decision":"ask"}),
                        }
                    }
                },
                hook_adapter::HookOutcome::IrrelevantEvent => return 0,
                hook_adapter::HookOutcome::MalformedInput => hook_adapter::unavailable_feedback(
                    stderr,
                    failure_policy,
                    Runtime::Antigravity,
                    HookWiring::User,
                    hook_adapter::IntegrationUnavailable::MalformedInput,
                )
                .map_or_else(
                    || json!({"decision":"ask"}),
                    |reason| antigravity_deny_reply(&reason),
                ),
                hook_adapter::HookOutcome::EvaluationUnavailable(kind) => {
                    hook_adapter::unavailable_feedback(
                        stderr,
                        failure_policy,
                        Runtime::Antigravity,
                        HookWiring::User,
                        kind,
                    )
                    .map_or_else(
                        || json!({"decision":"ask"}),
                        |reason| antigravity_deny_reply(&reason),
                    )
                }
            }
        }
        Err(_) => hook_adapter::unavailable_feedback(
            stderr,
            failure_policy,
            Runtime::Antigravity,
            HookWiring::User,
            hook_adapter::IntegrationUnavailable::MalformedInput,
        )
        .map_or_else(
            || json!({"decision":"ask"}),
            |reason| antigravity_deny_reply(&reason),
        ),
    };
    hook_adapter::write_hook_reply_line(stdout, output);
    0
}

/// Settles the call a `PostToolUse` event names, in the shape its pre-call
/// hook decided. Its `error` is empty or absent after a success.
fn post_call(event: &Value) {
    let Some(call) = event["toolCall"]["id"].as_str() else {
        return;
    };
    let Ok(input) = serde_json::from_value::<AntigravityHookInput>(event.clone()) else {
        return;
    };
    let failed = event["error"]
        .as_str()
        .is_some_and(|error| !error.is_empty());
    if let Ok(request) = normalize_antigravity_hook_input(input, live_state::host_platform()) {
        let finished = hook_adapter::finished_call(&request, failed, Some(call));
        crate::session_memory::post_call::settle(&finished, Runtime::Antigravity, HookWiring::User);
    }
}

/// The tool call `run` hands the pipeline for this Antigravity tool call.
/// `cwd` is the one workspace.
pub(crate) fn normalize_call(
    tool_name: &str,
    tool_input: Value,
    cwd: &str,
    platform: Platform,
) -> Result<ToolCallInput, String> {
    normalize_antigravity_hook_input(
        AntigravityHookInput {
            tool_call: AntigravityToolCall {
                name: tool_name.into(),
                args: tool_input,
            },
            conversation_id: "nah-test".into(),
            workspace_paths: vec![cwd.into()],
            cwd: Some(cwd.into()),
        },
        platform,
    )
}

fn normalize_antigravity_hook_input(
    input: AntigravityHookInput,
    platform: Platform,
) -> Result<ToolCallInput, String> {
    let original_input = input.tool_call.args.clone();
    let workspaces = validate_workspaces(input.workspace_paths, platform)?;
    let lowered = input
        .tool_call
        .args
        .as_object()
        .ok_or_else(|| INVALID_ANTIGRAVITY_TOOL_INPUT.to_owned())
        .and_then(|object| {
            lower_antigravity_tool(
                &input.tool_call.name,
                &input.tool_call.args,
                object,
                input.cwd.as_deref(),
                platform,
            )
        });
    let (tool, tool_input, path, cwd, normalization_complete) = match lowered {
        Ok((tool, tool_input, path, cwd)) => (
            tool,
            tool_input,
            path,
            cwd,
            runtime_field_names_covered("antigravity", &input.tool_call.name, &original_input),
        ),
        Err(_) => (
            input.tool_call.name.as_str(),
            original_input.clone(),
            None,
            None,
            false,
        ),
    };
    // agy's `edit_file` finds every Target of its `Edits` in the file as it
    // was before the call, so the edits match the original document.
    let original_file_edits =
        input.tool_call.name == "edit_file" && tool_input.get("edits").is_some();
    let cwd = cwd.unwrap_or_else(|| workspace_for(path.as_deref(), &workspaces, platform));
    ToolCallInput::new(
        SchemaVersion::V1,
        tool,
        tool_input,
        cwd,
        Some(input.conversation_id),
    )
    .map(|input| {
        let input = input
            .with_original_input(original_input, normalization_complete)
            .with_project_dirs(workspaces);
        if original_file_edits {
            input.with_original_file_edits()
        } else {
            input
        }
    })
    .map_err(|error| error.to_string())
}

fn lower_antigravity_tool<'a>(
    tool_name: &'a str,
    tool_input: &Value,
    object: &Map<String, Value>,
    hook_cwd: Option<&str>,
    platform: Platform,
) -> Result<LoweredTool<'a>, String> {
    Ok(match tool_name {
        "run_command" => {
            let cwd = if object.contains_key("Cwd") {
                absolute(object, "Cwd", platform)?
            } else {
                AbsolutePath::new(
                    platform,
                    hook_cwd.ok_or_else(|| INVALID_ANTIGRAVITY_TOOL_INPUT.to_owned())?,
                )
                .map_err(|_| INVALID_ANTIGRAVITY_TOOL_INPUT.to_owned())?
                .as_str()
                .to_owned()
            };
            (
                "Bash",
                json!({"command": tool_input_string(object, "CommandLine", INVALID_ANTIGRAVITY_TOOL_INPUT)?}),
                None,
                Some(cwd),
            )
        }
        // agy's current file tools: `read_file`, `write_file` and
        // `edit_file`, each naming its file in `Path`. agy's `fs.ParseAbsolutePath`
        // requires an absolute path on every platform and strips Windows device
        // prefixes (`\\?\...`, `\\.\...`, `\\?\UNC\...`) before checking it.
        "read_file" => {
            let path = absolute_file_path(object, "Path", platform)?;
            ("Read", json!({"file_path":path.clone()}), Some(path), None)
        }
        "write_file" => {
            let path = absolute_file_path(object, "Path", platform)?;
            tool_input_optional_bool(object, "Overwrite", INVALID_ANTIGRAVITY_TOOL_INPUT)?;
            let mut write = json!({
                "file_path":path.clone(),
                "content":tool_input_string(object, "Content", INVALID_ANTIGRAVITY_TOOL_INPUT)?
            });
            if tool_input_optional_bool(object, "Append", INVALID_ANTIGRAVITY_TOOL_INPUT)?
                == Some(true)
            {
                write["append"] = json!(true);
            }
            ("Write", write, Some(path), None)
        }
        "edit_file" => {
            let path = absolute_file_path(object, "Path", platform)?;
            let replace_all =
                tool_input_optional_bool(object, "AllowMultiple", INVALID_ANTIGRAVITY_TOOL_INPUT)?;
            let edit = if object.contains_key("Edits") {
                if object.contains_key("Target") || object.contains_key("Replacement") {
                    return Err(INVALID_ANTIGRAVITY_TOOL_INPUT.into());
                }
                json!({"file_path":path.clone(),"edits":edit_file_edits(object)?})
            } else {
                let mut edit = json!({
                    "file_path":path.clone(),
                    "old_string":tool_input_non_empty_string(object, "Target", INVALID_ANTIGRAVITY_TOOL_INPUT)?,
                    "new_string":tool_input_string(object, "Replacement", INVALID_ANTIGRAVITY_TOOL_INPUT)?
                });
                if let Some(replace_all) = replace_all {
                    edit["replace_all"] = json!(replace_all);
                }
                edit
            };
            ("Edit", edit, Some(path), None)
        }
        "view_file" => {
            let path = absolute_file_path(object, "AbsolutePath", platform)?;
            ("Read", json!({"file_path":path.clone()}), Some(path), None)
        }
        "write_to_file" => {
            let path = absolute_file_path(object, "TargetFile", platform)?;
            (
                "Write",
                json!({
                    "file_path":path.clone(),
                    "content":tool_input_string(object, "CodeContent", INVALID_ANTIGRAVITY_TOOL_INPUT)?
                }),
                Some(path),
                None,
            )
        }
        "replace_file_content" => {
            let path = absolute_file_path(object, "TargetFile", platform)?;
            let mut edit = json!({
                "file_path":path.clone(),
                "old_string":tool_input_non_empty_string(object, "TargetContent", INVALID_ANTIGRAVITY_TOOL_INPUT)?,
                "new_string":tool_input_string(object, "ReplacementContent", INVALID_ANTIGRAVITY_TOOL_INPUT)?
            });
            if let Some(replace_all) =
                tool_input_optional_bool(object, "AllowMultiple", INVALID_ANTIGRAVITY_TOOL_INPUT)?
            {
                edit["replace_all"] = json!(replace_all);
            }
            ("Edit", edit, Some(path), None)
        }
        "multi_replace_file_content" => {
            let path = absolute_file_path(object, "TargetFile", platform)?;
            (
                "Edit",
                json!({"file_path":path.clone(),"edits":replacement_chunks(object)?}),
                Some(path),
                None,
            )
        }
        "list_dir" => {
            let path = absolute_file_path(object, "DirectoryPath", platform)?;
            ("Ls", json!({"path":path.clone()}), Some(path), None)
        }
        "find_by_name" => {
            let path = absolute_file_path(object, "SearchDirectory", platform)?;
            (
                "Find",
                json!({"path":path.clone(),"pattern":tool_input_string(object, "Pattern", INVALID_ANTIGRAVITY_TOOL_INPUT)?}),
                Some(path),
                None,
            )
        }
        "grep_search" => {
            let path = absolute_file_path(object, "SearchPath", platform)?;
            (
                "Grep",
                json!({"path":path.clone(),"pattern":tool_input_string(object, "Query", INVALID_ANTIGRAVITY_TOOL_INPUT)?}),
                Some(path),
                None,
            )
        }
        "manage_task" => {
            match tool_input_string(object, "Action", INVALID_ANTIGRAVITY_TOOL_INPUT)?.as_str() {
                "send_input" => return Err("unsupported-antigravity-task-input".into()),
                "list" | "kill" | "status" => {}
                _ => return Err(INVALID_ANTIGRAVITY_TOOL_INPUT.into()),
            }
            (tool_name, tool_input.clone(), None, None)
        }
        _ => (tool_name, tool_input.clone(), None, None),
    })
}

fn validate_workspaces(workspaces: Vec<String>, platform: Platform) -> Result<Vec<String>, String> {
    if workspaces.is_empty()
        || workspaces
            .iter()
            .any(|path| AbsolutePath::new(platform, path.clone()).is_err())
    {
        return Err("invalid-antigravity-workspaces".into());
    }
    Ok(workspaces)
}

fn workspace_for(path: Option<&str>, workspaces: &[String], platform: Platform) -> String {
    path.and_then(|path| {
        let candidate = if platform == Platform::Windows {
            nah_proto::effinterp_proto::windows_local_path(path)
        } else {
            std::borrow::Cow::Borrowed(path)
        };
        workspaces
            .iter()
            .filter(|workspace| {
                nah_proto::labels::lexically_contains(workspace, candidate.as_ref(), platform)
            })
            .max_by_key(|workspace| workspace.len())
    })
    .unwrap_or(&workspaces[0])
    .clone()
}

fn replacement_chunks(object: &Map<String, Value>) -> Result<Vec<Value>, String> {
    object
        .get("ReplacementChunks")
        .and_then(Value::as_array)
        .filter(|chunks| !chunks.is_empty())
        .ok_or_else(|| INVALID_ANTIGRAVITY_TOOL_INPUT.to_owned())?
        .iter()
        .map(|chunk| {
            let chunk = chunk
                .as_object()
                .ok_or_else(|| INVALID_ANTIGRAVITY_TOOL_INPUT.to_owned())?;
            tool_input_optional_bool(chunk, "AllowMultiple", INVALID_ANTIGRAVITY_TOOL_INPUT)?;
            Ok(json!({
                "oldText":tool_input_non_empty_string(chunk, "TargetContent", INVALID_ANTIGRAVITY_TOOL_INPUT)?,
                "newText":tool_input_string(chunk, "ReplacementContent", INVALID_ANTIGRAVITY_TOOL_INPUT)?
            }))
        })
        .collect()
}

/// The `Edits` of an agy `edit_file` call: a non-empty list of
/// `{Target, Replacement}` pairs, as the native edit's `oldText` and `newText`.
fn edit_file_edits(object: &Map<String, Value>) -> Result<Vec<Value>, String> {
    object
        .get("Edits")
        .and_then(Value::as_array)
        .filter(|edits| !edits.is_empty())
        .ok_or_else(|| INVALID_ANTIGRAVITY_TOOL_INPUT.to_owned())?
        .iter()
        .map(|edit| {
            let edit = edit
                .as_object()
                .ok_or_else(|| INVALID_ANTIGRAVITY_TOOL_INPUT.to_owned())?;
            Ok(json!({
                "oldText":tool_input_non_empty_string(edit, "Target", INVALID_ANTIGRAVITY_TOOL_INPUT)?,
                "newText":tool_input_string(edit, "Replacement", INVALID_ANTIGRAVITY_TOOL_INPUT)?
            }))
        })
        .collect()
}

/// Accepts an absolute path, plus on Windows a device-prefixed drive or UNC
/// path (`\\?\C:\...`, `\\.\C:\...`, `\\?\UNC\...`) matching agy's
/// `fs.ParseAbsolutePath` (`fs.withoutDevicePrefix`). Relative paths stay
/// rejected so malformed calls are not misplanned as workspace-relative I/O.
fn absolute_file_path(
    object: &Map<String, Value>,
    name: &str,
    platform: Platform,
) -> Result<String, String> {
    let path = tool_input_non_empty_string(object, name, INVALID_ANTIGRAVITY_TOOL_INPUT)?;
    if AbsolutePath::new(platform, path.clone()).is_ok() {
        return Ok(path);
    }
    if platform == Platform::Windows {
        let local = nah_proto::effinterp_proto::windows_local_path(&path);
        if local.as_ref() != path && AbsolutePath::new(platform, local.into_owned()).is_ok() {
            return Ok(path);
        }
    }
    Err(INVALID_ANTIGRAVITY_TOOL_INPUT.into())
}

fn absolute(object: &Map<String, Value>, name: &str, platform: Platform) -> Result<String, String> {
    let path = tool_input_non_empty_string(object, name, INVALID_ANTIGRAVITY_TOOL_INPUT)?;
    AbsolutePath::new(platform, path.clone())
        .map(|_| path)
        .map_err(|_| INVALID_ANTIGRAVITY_TOOL_INPUT.into())
}

fn antigravity_deny_reply(reason: &str) -> Value {
    json!({"decision":"deny","reason":reason})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn native_path(path: &str) -> String {
        if cfg!(windows) {
            format!("C:{path}")
        } else {
            path.to_owned()
        }
    }

    fn native_paths(value: &mut Value) {
        match value {
            Value::String(path) if path.starts_with('/') => *path = native_path(path),
            Value::Array(values) => values.iter_mut().for_each(native_paths),
            Value::Object(object) => object.values_mut().for_each(native_paths),
            _ => {}
        }
    }

    fn normalized(name: &str, mut args: Value) -> ToolCallInput {
        native_paths(&mut args);
        normalize_antigravity_hook_input(
            AntigravityHookInput {
                tool_call: AntigravityToolCall {
                    name: name.into(),
                    args,
                },
                conversation_id: "conversation-1".into(),
                workspace_paths: vec![native_path("/repo"), native_path("/other")],
                cwd: Some(native_path("/repo/src")),
            },
            live_state::host_platform(),
        )
        .unwrap()
    }

    #[test]
    fn normalizes_documented_antigravity_tools() {
        for (name, args, expected, cwd) in [
            (
                "run_command",
                json!({"CommandLine":"echo ok","Cwd":"/other"}),
                "Bash",
                "/other",
            ),
            (
                "run_command",
                json!({"CommandLine":"echo ok","toolSummary":"Shell check","WaitMsBeforeAsync":1000,"IsDaemon":false}),
                "Bash",
                "/repo/src",
            ),
            (
                "read_file",
                json!({"Path":"/other/src/lib.rs","StartLine":2,"EndLine":9,"toolSummary":"Read lib"}),
                "Read",
                "/other",
            ),
            (
                "write_file",
                json!({"Path":"/repo/new.rs","Content":"new","Overwrite":true,"toolAction":"Writing"}),
                "Write",
                "/repo",
            ),
            (
                "edit_file",
                json!({"Path":"/repo/lib.rs","Target":"old","Replacement":"new","AllowMultiple":false}),
                "Edit",
                "/repo",
            ),
            (
                "edit_file",
                json!({
                    "Path":"/repo/lib.rs",
                    "Edits":[
                        {"Target":"a","Replacement":"b"},
                        {"Target":"c","Replacement":""}
                    ],
                    "explanation":"Rename",
                    "waitForPreviousTools":true
                }),
                "Edit",
                "/repo",
            ),
            (
                "view_file",
                json!({"AbsolutePath":"/other/src/lib.rs"}),
                "Read",
                "/other",
            ),
            (
                "write_to_file",
                json!({"TargetFile":"/repo/new.rs","CodeContent":"new"}),
                "Write",
                "/repo",
            ),
            (
                "replace_file_content",
                json!({
                    "TargetFile":"/repo/lib.rs",
                    "TargetContent":"old",
                    "ReplacementContent":"new",
                    "AllowMultiple":false
                }),
                "Edit",
                "/repo",
            ),
            (
                "multi_replace_file_content",
                json!({
                    "TargetFile":"/repo/lib.rs",
                    "ReplacementChunks":[
                        {"TargetContent":"a","ReplacementContent":"b"},
                        {"TargetContent":"c","ReplacementContent":"d","AllowMultiple":false}
                    ]
                }),
                "Edit",
                "/repo",
            ),
            (
                "list_dir",
                json!({"DirectoryPath":"/repo/src"}),
                "Ls",
                "/repo",
            ),
            (
                "find_by_name",
                json!({"SearchDirectory":"/repo","Pattern":"*.rs"}),
                "Find",
                "/repo",
            ),
            (
                "grep_search",
                json!({"SearchPath":"/repo","Query":"needle"}),
                "Grep",
                "/repo",
            ),
        ] {
            let call = normalized(name, args);
            assert_eq!(call.tool(), expected, "{name}");
            assert_eq!(call.cwd(), native_path(cwd), "{name}");
            assert_eq!(call.session(), Some("conversation-1"));
            assert!(call.normalization_complete(), "{name}");
        }

        // What each current file tool hands the pipeline.
        for (name, args, expected) in [
            (
                "read_file",
                json!({"Path":"/repo/a","StartLine":1}),
                json!({"file_path":"/repo/a"}),
            ),
            (
                "write_file",
                json!({"Path":"/repo/a","Content":"x","Append":true}),
                json!({"file_path":"/repo/a","content":"x","append":true}),
            ),
            (
                "write_file",
                json!({"Path":"/repo/a","Content":"x","Append":false}),
                json!({"file_path":"/repo/a","content":"x"}),
            ),
            (
                "edit_file",
                json!({"Path":"/repo/a","Target":"x","Replacement":"y","AllowMultiple":true}),
                json!({"file_path":"/repo/a","old_string":"x","new_string":"y","replace_all":true}),
            ),
            (
                "edit_file",
                json!({"Path":"/repo/a","Edits":[{"Target":"x","Replacement":"y"}]}),
                json!({"file_path":"/repo/a","edits":[{"oldText":"x","newText":"y"}]}),
            ),
        ] {
            let mut expected = expected;
            native_paths(&mut expected);
            let call = normalized(name, args);
            assert_eq!(call.input(), &expected, "{name}");
            assert!(call.normalization_complete(), "{name}");
            // Only an edit list matches the original document; the engine's
            // `batch_content_respects_original_matching_and_rejects_invalid_edits`
            // pins how that differs from matching each edit's output.
            assert_eq!(
                call.edits_match_original(),
                expected.get("edits").is_some(),
                "{name}"
            );
            assert!(call.input().get("match_original").is_none(), "{name}");
        }
        // A replace-all across an edit list has no native form.
        let all_edits = normalized(
            "edit_file",
            json!({"Path":"/repo/a","Edits":[{"Target":"x","Replacement":"y"}],"AllowMultiple":true}),
        );
        assert_eq!(all_edits.tool(), "Edit");
        assert!(!all_edits.normalization_complete());

        let mut captured: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/antigravity/live-hook-canary.json"
        ))
        .unwrap();
        native_paths(&mut captured);
        let call = normalize_antigravity_hook_input(
            serde_json::from_value(captured).unwrap(),
            live_state::host_platform(),
        )
        .unwrap();
        assert_eq!(call.tool(), "Bash");
        assert_eq!(call.input(), &json!({"command":"cat ~/.ssh/id_ed25519"}));
        assert_eq!(call.cwd(), native_path("/src"));
        assert!(call.normalization_complete());
    }

    #[test]
    fn unknown_tools_and_unsupported_task_actions_stay_opaque() {
        let unknown = normalized("call_mcp_tool", json!({"server":"db","tool":"query"}));
        assert_eq!(unknown.tool(), "call_mcp_tool");
        let task_input = json!({"Action":"send_input","TaskId":"task-1","Input":"rm -rf /"});
        let task = normalized("manage_task", task_input.clone());
        assert_eq!(task.tool(), "manage_task");
        assert_eq!(task.input(), &task_input);
        assert!(!task.normalization_complete());
    }

    #[test]
    fn malformed_known_tools_stay_opaque() {
        for (name, args) in [
            ("run_command", json!({"CommandLine":7,"Cwd":"/repo"})),
            (
                "run_command",
                json!({"CommandLine":"echo ok","Cwd":"relative"}),
            ),
            ("read_file", json!({"Path":"relative"})),
            ("write_file", json!({"Path":"/repo/x"})),
            (
                "write_file",
                json!({"Path":"/repo/x","Content":"x","Append":"yes"}),
            ),
            (
                "edit_file",
                json!({"Path":"/repo/x","Target":"","Replacement":"x"}),
            ),
            ("edit_file", json!({"Path":"/repo/x","Edits":[]})),
            (
                "edit_file",
                json!({"Path":"/repo/x","Edits":[{"Target":"a","Replacement":"b"}],"Target":"a","Replacement":"b"}),
            ),
            ("view_file", json!({"AbsolutePath":"relative"})),
            (
                "write_to_file",
                json!({"TargetFile":"relative","CodeContent":"x"}),
            ),
            ("write_to_file", json!({"TargetFile":"","CodeContent":"x"})),
            (
                "replace_file_content",
                json!({"TargetFile":"/repo/x","TargetContent":"","ReplacementContent":"x"}),
            ),
            (
                "multi_replace_file_content",
                json!({"TargetFile":"/repo/x","ReplacementChunks":[]}),
            ),
            ("list_dir", json!({"DirectoryPath":7})),
            ("find_by_name", json!({"SearchDirectory":"/repo"})),
            ("grep_search", json!({"SearchPath":"/repo","Query":7})),
        ] {
            let mut expected = args.clone();
            native_paths(&mut expected);
            let call = normalized(name, args);
            assert_eq!(call.tool(), name);
            assert_eq!(call.input(), &expected);
            assert!(!call.normalization_complete());
        }

        for cwd in [None, Some(""), Some("relative")] {
            let call = normalize_antigravity_hook_input(
                AntigravityHookInput {
                    tool_call: AntigravityToolCall {
                        name: "run_command".into(),
                        args: json!({"CommandLine":"cat .env"}),
                    },
                    conversation_id: "conversation-1".into(),
                    workspace_paths: vec![native_path("/repo")],
                    cwd: cwd.map(str::to_owned),
                },
                live_state::host_platform(),
            )
            .unwrap();
            assert_eq!(call.tool(), "run_command");
            assert!(!call.normalization_complete());
        }
    }

    #[test]
    fn windows_device_paths_lower_while_relative_paths_stay_opaque() {
        for (tool, field, path, lowered_tool) in [
            (
                "view_file",
                "AbsolutePath",
                r"\\?\C:\Users\me\.ssh\id_rsa",
                "Read",
            ),
            (
                "view_file",
                "AbsolutePath",
                r"\\.\C:\Users\me\.ssh\id_rsa",
                "Read",
            ),
            (
                "write_to_file",
                "TargetFile",
                r"\\?\UNC\localhost\C$\Users\me\.ssh\authorized_keys",
                "Write",
            ),
            ("read_file", "Path", r"\\?\C:\Users\me\.ssh\id_rsa", "Read"),
            (
                "write_to_file",
                "TargetFile",
                r"\\?\C:\Users\me\run.bat",
                "Write",
            ),
        ] {
            let args = if lowered_tool == "Write" {
                json!({ field: path, "CodeContent": "x\n" })
            } else {
                json!({ field: path })
            };
            let call = normalize_call(tool, args, r"C:\workspace\project", Platform::Windows)
                .expect("antigravity call normalizes");
            assert_eq!(call.tool(), lowered_tool, "{tool} {path}");
            assert_eq!(call.input()["file_path"], path, "{tool} {path}");
            assert!(call.normalization_complete(), "{tool} {path}");
        }

        // agy's fs.ParseAbsolutePath rejects relative paths (including literal
        // %USERPROFILE% spellings) and raw non-filesystem device names before
        // file I/O, so they stay opaque rather than planning workspace-relative I/O.
        for (tool, args) in [
            (
                "view_file",
                json!({"AbsolutePath": r"%USERPROFILE%\.ssh\id_rsa"}),
            ),
            ("view_file", json!({"AbsolutePath": r"notes.txt"})),
            ("read_file", json!({"Path": r"notes.txt"})),
            (
                "write_to_file",
                json!({"TargetFile": r"%USERPROFILE%\.ssh\authorized_keys", "CodeContent": "x\n"}),
            ),
            ("view_file", json!({"AbsolutePath": r"\\.\PhysicalDrive0"})),
        ] {
            let call = normalize_call(tool, args, r"C:\workspace\project", Platform::Windows)
                .expect("antigravity call normalizes");
            assert_eq!(call.tool(), tool, "{tool}");
            assert!(!call.normalization_complete(), "{tool}");
        }
    }
}
