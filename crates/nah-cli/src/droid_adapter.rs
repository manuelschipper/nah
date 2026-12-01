//! Native Factory Droid PreToolUse adapter over the shared decision seam.

use std::io::{Read, Write};

use nah_proto::ctx::SchemaVersion;
use nah_proto::decision::Verdict;
use nah_proto::tool::ToolCallInput;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::adapter_fields::{
    runtime_field_names_covered, tool_input_non_empty_string, tool_input_optional_bool,
    tool_input_optional_non_empty_string, tool_input_string,
};
use crate::hook_adapter::{self, HookOutcome};
use crate::runtime::{FailurePolicy, Runtime};

const INVALID_DROID_TOOL_INPUT: &str = "invalid-droid-tool-input";

#[derive(Deserialize)]
struct DroidHookInput {
    hook_event_name: String,
    tool_name: String,
    tool_input: Value,
    cwd: String,
    #[serde(default)]
    session_id: Option<String>,
}

pub(crate) fn run<R: Read, W: Write, E: Write>(
    stdin: &mut R,
    stdout: &mut W,
    stderr: &mut E,
    failure_policy: FailurePolicy,
) -> u8 {
    let request =
        match hook_adapter::read_event::<_, DroidHookInput>(stdin, "hook_event_name", "PreToolUse")
        {
            Ok(Some(input)) => normalize_droid_hook_input(input),
            Ok(None) => return 0,
            Err(error) => Err(error.to_string()),
        };
    match request {
        Ok(request) => {
            match hook_adapter::decide_input(request, stderr, Runtime::Droid, failure_policy) {
                HookOutcome::Decision(decision) if decision.verdict() == Verdict::Block => {
                    let _ = writeln!(stderr, "nah - {}", hook_adapter::feedback(&decision));
                    if decision.guard_block_incomplete() {
                        let _ = writeln!(stderr, "{}", hook_adapter::BLOCK_FAILURE_MESSAGE);
                    }
                    2
                }
                HookOutcome::Decision(decision) => {
                    if decision.reports_evaluation_failure() {
                        let _ = writeln!(stdout, "{}", decision.delegated_failure_message());
                    }
                    0
                }
                HookOutcome::IrrelevantEvent => 0,
                HookOutcome::MalformedInput => hook_adapter::deny_unavailable_on_stderr(
                    stderr,
                    failure_policy,
                    Runtime::Droid,
                    hook_adapter::IntegrationUnavailable::MalformedInput,
                )
                .unwrap_or(0),
                HookOutcome::EvaluationUnavailable(kind) => {
                    hook_adapter::deny_unavailable_on_stderr(
                        stderr,
                        failure_policy,
                        Runtime::Droid,
                        kind,
                    )
                    .unwrap_or_else(|| {
                        let _ = writeln!(stdout, "{}", hook_adapter::DELEGATED_FAILURE_MESSAGE);
                        0
                    })
                }
            }
        }
        Err(_) => hook_adapter::deny_unavailable_on_stderr(
            stderr,
            failure_policy,
            Runtime::Droid,
            hook_adapter::IntegrationUnavailable::MalformedInput,
        )
        .unwrap_or(0),
    }
}

/// The tool call `run` hands the pipeline for this Factory Droid tool call.
pub(crate) fn normalize_call(
    tool_name: &str,
    tool_input: Value,
    cwd: &str,
) -> Result<ToolCallInput, String> {
    normalize_droid_hook_input(DroidHookInput {
        hook_event_name: "PreToolUse".into(),
        tool_name: tool_name.into(),
        tool_input,
        cwd: cwd.into(),
        session_id: None,
    })
}

fn normalize_droid_hook_input(input: DroidHookInput) -> Result<ToolCallInput, String> {
    let original_input = input.tool_input.clone();
    if input.hook_event_name != "PreToolUse" {
        return Err("invalid-droid-hook-event".into());
    }
    let lowered = input
        .tool_input
        .as_object()
        .ok_or_else(|| INVALID_DROID_TOOL_INPUT.to_owned())
        .and_then(|object| {
            lower_droid_tool(&input.tool_name, &input.tool_input, object, &input.cwd)
        });
    let (tool, tool_input, normalization_complete) = match lowered {
        Ok((tool, tool_input)) => (
            tool,
            tool_input,
            runtime_field_names_covered("droid", &input.tool_name, &original_input),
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
    .map_err(|error| error.to_string())
}

fn lower_droid_tool<'a>(
    tool_name: &'a str,
    tool_input: &Value,
    object: &Map<String, Value>,
    cwd: &str,
) -> Result<(&'a str, Value), String> {
    Ok(match tool_name {
        "Execute" => (
            "Bash",
            json!({"command": tool_input_string(object, "command", INVALID_DROID_TOOL_INPUT)?}),
        ),
        "Read" => (
            "Read",
            json!({"file_path": tool_input_non_empty_string(object, "file_path", INVALID_DROID_TOOL_INPUT)?}),
        ),
        "Create" => (
            "Write",
            json!({
                "file_path": tool_input_non_empty_string(object, "file_path", INVALID_DROID_TOOL_INPUT)?,
                "content": tool_input_string(object, "content", INVALID_DROID_TOOL_INPUT)?
            }),
        ),
        "Edit" => ("Edit", edit_input(object)?),
        "ApplyPatch" => (
            "apply_patch",
            json!({"command": tool_input_non_empty_string(object, "input", INVALID_DROID_TOOL_INPUT)?}),
        ),
        "Grep" => {
            let mut normalized =
                json!({"pattern": tool_input_string(object, "pattern", INVALID_DROID_TOOL_INPUT)?});
            if let Some(path) =
                tool_input_optional_non_empty_string(object, "path", INVALID_DROID_TOOL_INPUT)?
            {
                normalized["path"] = json!(path);
            }
            ("Grep", normalized)
        }
        "Glob" => glob_input(object)?,
        "LS" => (
            "Ls",
            json!({"path": tool_input_optional_non_empty_string(object, "directory_path", INVALID_DROID_TOOL_INPUT)?
                .unwrap_or_else(|| cwd.to_owned())}),
        ),
        _ => (tool_name, tool_input.clone()),
    })
}

fn edit_input(object: &Map<String, Value>) -> Result<Value, String> {
    let path = tool_input_non_empty_string(object, "file_path", INVALID_DROID_TOOL_INPUT)?;
    if let Some(changes) = object.get("changes") {
        let changes = changes
            .as_array()
            .filter(|changes| !changes.is_empty())
            .ok_or_else(|| INVALID_DROID_TOOL_INPUT.to_owned())?;
        let edits = changes
            .iter()
            .map(|change| {
                let change = change
                    .as_object()
                    .ok_or_else(|| INVALID_DROID_TOOL_INPUT.to_owned())?;
                tool_input_optional_bool(change, "change_all", INVALID_DROID_TOOL_INPUT)?;
                Ok(json!({
                    "oldText": tool_input_string(change, "old_str", INVALID_DROID_TOOL_INPUT)?,
                    "newText": tool_input_string(change, "new_str", INVALID_DROID_TOOL_INPUT)?
                }))
            })
            .collect::<Result<Vec<_>, String>>()?;
        return Ok(json!({"file_path":path,"edits":edits}));
    }
    let mut normalized = json!({
        "file_path": path,
        "old_string": tool_input_string(object, "old_str", INVALID_DROID_TOOL_INPUT)?,
        "new_string": tool_input_string(object, "new_str", INVALID_DROID_TOOL_INPUT)?
    });
    if let Some(change_all) =
        tool_input_optional_bool(object, "change_all", INVALID_DROID_TOOL_INPUT)?
    {
        normalized["replace_all"] = json!(change_all);
    }
    Ok(normalized)
}

fn glob_input(object: &Map<String, Value>) -> Result<(&'static str, Value), String> {
    optional_strings(object, "excludePatterns")?;
    let folder = tool_input_optional_non_empty_string(object, "folder", INVALID_DROID_TOOL_INPUT)?;
    let Some(patterns) = optional_strings(object, "patterns")? else {
        return Ok(("DroidGlob", Value::Object(object.clone())));
    };
    if patterns.len() != 1 || patterns[0].is_empty() {
        return Ok(("DroidGlob", Value::Object(object.clone())));
    }
    let mut normalized = json!({"pattern":patterns[0]});
    if let Some(folder) = folder {
        normalized["path"] = json!(folder);
    }
    Ok(("Glob", normalized))
}

fn optional_strings(
    object: &Map<String, Value>,
    name: &str,
) -> Result<Option<Vec<String>>, String> {
    match object.get(name) {
        Some(Value::Array(values)) if values.iter().all(Value::is_string) => Ok(Some(
            values
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
        )),
        None => Ok(None),
        Some(_) => Err(INVALID_DROID_TOOL_INPUT.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn normalized(tool_name: &str, tool_input: Value) -> ToolCallInput {
        normalize_droid_hook_input(DroidHookInput {
            hook_event_name: "PreToolUse".into(),
            tool_name: tool_name.into(),
            tool_input,
            cwd: "/repo".into(),
            session_id: Some("session-1".into()),
        })
        .unwrap()
    }

    #[test]
    fn normalizes_current_droid_tools() {
        let cases = [
            (
                "Execute",
                json!({"command":"echo ok","riskLevel":"low"}),
                "Bash",
                json!({"command":"echo ok"}),
            ),
            (
                "Create",
                json!({"file_path":"src/new.rs","content":"new"}),
                "Write",
                json!({"file_path":"src/new.rs","content":"new"}),
            ),
            (
                "ApplyPatch",
                json!({"input":"*** Begin Patch\n*** End Patch"}),
                "apply_patch",
                json!({"command":"*** Begin Patch\n*** End Patch"}),
            ),
            (
                "Grep",
                json!({"pattern":"needle","path":"src","output_mode":"files_with_matches"}),
                "Grep",
                json!({"pattern":"needle","path":"src"}),
            ),
            (
                "Glob",
                json!({"patterns":["lib.rs"],"folder":"src"}),
                "Glob",
                json!({"pattern":"lib.rs","path":"src"}),
            ),
            (
                "LS",
                json!({"directory_path":"src","ignorePatterns":["target"]}),
                "Ls",
                json!({"path":"src"}),
            ),
        ];
        for (name, input, expected_tool, expected_input) in cases {
            let call = normalized(name, input);
            assert_eq!(call.tool(), expected_tool);
            assert_eq!(call.input(), &expected_input);
            assert_eq!(call.session(), Some("session-1"));
        }
    }

    #[test]
    fn normalizes_single_and_multi_edit_shapes() {
        assert_eq!(
            normalized(
                "Edit",
                json!({
                    "file_path":"src/lib.rs",
                    "old_str":"old",
                    "new_str":"new",
                    "change_all":true
                })
            )
            .input(),
            &json!({
                "file_path":"src/lib.rs",
                "old_string":"old",
                "new_string":"new",
                "replace_all":true
            })
        );
        assert_eq!(
            normalized(
                "Edit",
                json!({
                    "file_path":"src/lib.rs",
                    "changes":[
                        {"old_str":"a","new_str":"b"},
                        {"old_str":"c","new_str":"d","change_all":false}
                    ]
                })
            )
            .input(),
            &json!({
                "file_path":"src/lib.rs",
                "edits":[
                    {"oldText":"a","newText":"b"},
                    {"oldText":"c","newText":"d"}
                ]
            })
        );
    }

    #[test]
    fn preserves_unmapped_and_non_exact_glob_tools() {
        let task = normalized("Task", json!({"prompt":"inspect"}));
        assert_eq!(task.tool(), "Task");
        let glob = normalized("Glob", json!({"patterns":["a","b"],"folder":"src"}));
        assert_eq!(glob.tool(), "DroidGlob");
    }

    #[test]
    fn preserves_malformed_known_tools_as_opaque_calls() {
        for (name, input) in [
            ("Execute", json!({"command":7})),
            ("Create", json!({"file_path":"","content":"x"})),
            ("ApplyPatch", json!({"input":""})),
            (
                "Edit",
                json!({"file_path":"x","old_str":"a","new_str":"b","change_all":"yes"}),
            ),
            ("Grep", json!({"pattern":7})),
            ("Glob", json!({"patterns":"*.rs"})),
            ("LS", json!({"directory_path":7})),
        ] {
            let call = normalize_droid_hook_input(DroidHookInput {
                hook_event_name: "PreToolUse".into(),
                tool_name: name.into(),
                tool_input: input.clone(),
                cwd: "/repo".into(),
                session_id: None,
            })
            .unwrap();
            assert_eq!(call.tool(), name);
            assert_eq!(call.input(), &input);
            assert!(!call.normalization_complete());
        }
    }
}
