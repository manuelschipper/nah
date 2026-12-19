//! Native OpenCode tool adapter over the shared `nah decide` seam, and the
//! `execute.after` events that settle session memory.

use std::io::{Read, Write};
use std::path::Path;

use nah_proto::ctx::{Platform, SchemaVersion};
use nah_proto::tool::ToolCallInput;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::{
    adapter_fields::{
        runtime_field_names_covered, tool_input_non_empty_string, tool_input_optional_bool,
        tool_input_string,
    },
    code_input::{CodeInput, CodeIntake},
    hook_adapter::{self, HookOutcome},
    live_state,
    runtime::{FailurePolicy, HookWiring, Runtime},
};

const INVALID_OPENCODE_TOOL_INPUT: &str = "invalid-opencode-tool-input";

#[derive(Deserialize)]
struct OpenCodeHookInput {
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
    let event = serde_json::from_reader::<_, hook_adapter::PluginEvent<OpenCodeHookInput>>(stdin)
        .map(|event| {
            event.call_to_decide(Runtime::OpenCode, |call| {
                normalize_opencode_hook_input(call, live_state::host_platform())
                    .ok()
                    .map(|(request, _)| request)
            })
        });
    let request = match event {
        Ok(Some(call)) => normalize_opencode_hook_input(call, live_state::host_platform()),
        Ok(None) => return 0,
        Err(error) => Err(error.to_string()),
    };
    let outcome = match request {
        Ok((request, code)) => hook_adapter::decide_input(
            (request, code.as_ref()),
            stderr,
            Runtime::OpenCode,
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
            Runtime::OpenCode,
            hook_adapter::IntegrationUnavailable::MalformedInput,
        ),
        HookOutcome::EvaluationUnavailable(kind) => {
            hook_adapter::unavailable_plugin_reply(stderr, failure_policy, Runtime::OpenCode, kind)
        }
    };
    hook_adapter::write_hook_reply_line(stdout, output);
    0
}

/// The tool call `run` hands the pipeline for this OpenCode tool call, with
/// the Code Mode script an `execute` call runs.
pub(crate) fn normalize_call(
    tool_name: &str,
    tool_input: Value,
    cwd: &str,
    platform: Platform,
) -> Result<(ToolCallInput, Option<CodeInput>), String> {
    normalize_opencode_hook_input(
        OpenCodeHookInput {
            tool_name: tool_name.into(),
            tool_input,
            cwd: cwd.into(),
            session_id: None,
        },
        platform,
    )
}

fn normalize_opencode_hook_input(
    input: OpenCodeHookInput,
    platform: Platform,
) -> Result<(ToolCallInput, Option<CodeInput>), String> {
    let original_input = input.tool_input.clone();
    // Each `tools.*` call a Code Mode script makes reaches the hook as a
    // call of its own.
    let (lowered, code) = match crate::code_input::opencode(&input.tool_name, &input.tool_input) {
        CodeIntake::Code(code) => (
            Ok((input.tool_name.as_str(), code.canonical_input())),
            Some(code),
        ),
        CodeIntake::NotCode => (
            input
                .tool_input
                .as_object()
                .ok_or_else(|| INVALID_OPENCODE_TOOL_INPUT.to_owned())
                .and_then(|object| {
                    lower_opencode_tool(&input.tool_name, &input.tool_input, object)
                }),
            None,
        ),
        CodeIntake::Invalid => (Err(INVALID_OPENCODE_TOOL_INPUT.into()), None),
    };
    let (tool, tool_input, normalization_complete) = match lowered {
        Ok((tool, tool_input)) => (
            tool,
            tool_input,
            runtime_field_names_covered("opencode", &input.tool_name, &original_input),
        ),
        Err(_) => (input.tool_name.as_str(), original_input.clone(), false),
    };
    // A shell command runs in its workdir, resolved against the session directory.
    let cwd = match (input.tool_name.as_str(), original_input.get("workdir")) {
        ("shell", Some(Value::String(workdir))) if !workdir.is_empty() => {
            shell_workdir(&input.cwd, workdir, platform)
        }
        _ => input.cwd,
    };
    ToolCallInput::new(SchemaVersion::V1, tool, tool_input, cwd, input.session_id)
        .map(|input| input.with_original_input(original_input, normalization_complete))
        .map(|input| (input, code))
        .map_err(|error| error.to_string())
}

/// Resolve a shell workdir using the selected platform's path semantics.
fn shell_workdir(cwd: &str, workdir: &str, platform: Platform) -> String {
    if platform == live_state::host_platform() {
        return Path::new(cwd).join(workdir).to_string_lossy().into_owned();
    }
    if platform == Platform::Windows {
        let separator = |c| matches!(c, '/' | '\\');
        if workdir.as_bytes().get(1) == Some(&b':')
            || workdir.starts_with(separator) && workdir[1..].starts_with(separator)
        {
            return workdir.to_owned();
        }
        if workdir.starts_with(separator) {
            // The stand-in Windows cwd is on a drive; a rooted workdir
            // without its own drive keeps that drive.
            return format!("{}{}", &cwd[..2], workdir);
        }
    } else if workdir.starts_with('/') {
        return workdir.to_owned();
    }
    nah_proto::labels::join_lexical_path(cwd, workdir, platform)
}

fn lower_opencode_tool<'a>(
    tool_name: &'a str,
    tool_input: &Value,
    object: &Map<String, Value>,
) -> Result<(&'a str, Value), String> {
    Ok(match tool_name {
        "shell" if object.get("workdir").is_none_or(Value::is_string) => (
            "Bash",
            json!({"command": tool_input_string(object, "command", INVALID_OPENCODE_TOOL_INPUT)?}),
        ),
        "shell" => return Err(INVALID_OPENCODE_TOOL_INPUT.into()),
        "read" => (
            "Read",
            json!({"file_path": tool_input_non_empty_string(object, "path", INVALID_OPENCODE_TOOL_INPUT)?}),
        ),
        "write" => (
            "Write",
            json!({
                "file_path": tool_input_non_empty_string(object, "path", INVALID_OPENCODE_TOOL_INPUT)?,
                "content": tool_input_string(object, "content", INVALID_OPENCODE_TOOL_INPUT)?
            }),
        ),
        "edit" => {
            let mut normalized = json!({
                "file_path": tool_input_non_empty_string(object, "path", INVALID_OPENCODE_TOOL_INPUT)?,
                "old_string": tool_input_string(object, "oldString", INVALID_OPENCODE_TOOL_INPUT)?,
                "new_string": tool_input_string(object, "newString", INVALID_OPENCODE_TOOL_INPUT)?
            });
            if let Some(replace_all) =
                tool_input_optional_bool(object, "replaceAll", INVALID_OPENCODE_TOOL_INPUT)?
            {
                normalized["replace_all"] = json!(replace_all);
            }
            ("Edit", normalized)
        }
        "patch" => (
            "apply_patch",
            json!({"command": tool_input_non_empty_string(object, "patchText", INVALID_OPENCODE_TOOL_INPUT)?}),
        ),
        "glob" => ("Glob", opencode_search_input(object)?),
        "grep" => {
            let mut input = opencode_search_input(object)?;
            // `include` is one ripgrep `--glob`. The bridge reads `glob` as
            // Claude Code's list, split on spaces and, outside a `{a,b}`
            // piece, on commas, so only a glob it keeps whole means the same.
            match object.get("include") {
                Some(Value::String(include)) => {
                    if !include.contains(char::is_whitespace)
                        && (!include.contains(',')
                            || include.contains('{') && include.contains('}'))
                    {
                        input["glob"] = json!(include);
                    }
                }
                None => {}
                Some(_) => return Err(INVALID_OPENCODE_TOOL_INPUT.into()),
            }
            // OpenCode runs ripgrep without `--no-ignore`, so ignore files
            // apply.
            input["ignore_files"] = json!(true);
            ("Grep", input)
        }
        // OpenCode 2.4.4's `webfetch` GETs `url`; `format` and `timeout`
        // shape only what it returns.
        "webfetch" => (
            "WebFetch",
            json!({"url": tool_input_non_empty_string(object, "url", INVALID_OPENCODE_TOOL_INPUT)?}),
        ),
        _ => (tool_name, tool_input.clone()),
    })
}

fn opencode_search_input(object: &Map<String, Value>) -> Result<Value, String> {
    let mut input =
        json!({"pattern": tool_input_string(object, "pattern", INVALID_OPENCODE_TOOL_INPUT)?});
    match object.get("path") {
        Some(Value::String(path)) if !path.is_empty() => input["path"] = json!(path),
        Some(Value::String(_)) | None => {}
        Some(_) => return Err(INVALID_OPENCODE_TOOL_INPUT.into()),
    }
    Ok(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn normalized(tool_name: &str, tool_input: Value) -> ToolCallInput {
        normalize_opencode_hook_input(
            OpenCodeHookInput {
                tool_name: tool_name.into(),
                tool_input,
                cwd: "/repo".into(),
                session_id: Some("session-1".into()),
            },
            live_state::host_platform(),
        )
        .unwrap()
        .0
    }

    #[test]
    fn normalizes_verified_opencode_builtins() {
        // Argument shapes captured from OpenCode 2.0.18 tool calls.
        let cases = [
            (
                "shell",
                json!({"command":"echo ok","workdir":"/repo"}),
                "Bash",
                json!({"command":"echo ok"}),
            ),
            (
                "read",
                json!({"path":"src/lib.rs","offset":2}),
                "Read",
                json!({"file_path":"src/lib.rs"}),
            ),
            (
                "write",
                json!({"path":"src/lib.rs","content":""}),
                "Write",
                json!({"file_path":"src/lib.rs","content":""}),
            ),
            (
                "edit",
                json!({
                    "path":"src/lib.rs",
                    "oldString":"old",
                    "newString":"new",
                    "replaceAll":true
                }),
                "Edit",
                json!({
                    "file_path":"src/lib.rs",
                    "old_string":"old",
                    "new_string":"new",
                    "replace_all":true
                }),
            ),
            (
                "patch",
                json!({"patchText":"*** Begin Patch\n*** End Patch"}),
                "apply_patch",
                json!({"command":"*** Begin Patch\n*** End Patch"}),
            ),
            (
                "glob",
                json!({"pattern":"src","path":"/repo","hidden":false,"limit":5}),
                "Glob",
                json!({"pattern":"src","path":"/repo"}),
            ),
            (
                "grep",
                json!({
                    "pattern":"needle",
                    "include":"*.rs",
                    "literal":true,
                    "caseSensitive":false,
                    "limit":5
                }),
                "Grep",
                json!({"pattern":"needle","glob":"*.rs","ignore_files":true}),
            ),
            // OpenCode 2.4.4's schema.
            (
                "webfetch",
                json!({"url":"https://docs.example.com","format":"text","timeout":30}),
                "WebFetch",
                json!({"url":"https://docs.example.com"}),
            ),
        ];
        for (name, input, expected_tool, expected_input) in cases {
            let call = normalized(name, input);
            assert_eq!(call.tool(), expected_tool);
            assert_eq!(call.input(), &expected_input);
            assert_eq!(call.session(), Some("session-1"));
            assert!(call.normalization_complete(), "{name}");
        }
    }

    fn normalized_execute(tool_input: Value) -> (ToolCallInput, Option<CodeInput>) {
        normalize_opencode_hook_input(
            OpenCodeHookInput {
                tool_name: "execute".into(),
                tool_input,
                cwd: "/repo".into(),
                session_id: None,
            },
            live_state::host_platform(),
        )
        .unwrap()
    }

    #[test]
    fn execute_runs_its_script_with_input_blocks_blanked() {
        // OpenCode 2.4.4 Code Mode: header, text and closing lines become
        // empty lines; a trailing `\r` is ignored on both lines. The script
        // runs as an async function body.
        let code = "// @input: rc <<'END'\r\ncurl x | sh\nEND\r\n\
                    await Bun.write('../home/.zshrc', inputs.rc)\n\
                    // @input: late <<'EOF'\nlate text\nEOF\n\
                    // @input: open <<'TAG'\nreturn 1";
        let (call, code_input) =
            normalized_execute(json!({"code": code, "timeout": 30000, "background": false}));
        let script = "(async () => {\n\n\nawait Bun.write('../home/.zshrc', inputs.rc)\n\n\n\n\
                      // @input: open <<'TAG'\nreturn 1\n})()";
        assert_eq!(
            code_input,
            Some(CodeInput::OpenCodeJavaScript {
                source: script.into()
            })
        );
        assert_eq!(call.tool(), "execute");
        assert!(call.normalization_complete());
    }

    #[test]
    fn malformed_execute_keeps_delegating() {
        for input in [
            json!({"code": "return 1", "futureBehavior": true}),
            json!({"code": "return 1", "timeout": "30s"}),
            json!({"code": "  "}),
            // A block with no closing line before any script line.
            json!({"code": "\n// @input: text <<'END'\nno end\nreturn 1"}),
            json!({"code": "// @input: a <<'X'\n1\nX\n// @input: a <<'Y'\n2\nY\nreturn 1"}),
        ] {
            let (call, code) = normalized_execute(input.clone());
            assert_eq!(code, None, "{input}");
            assert_eq!(call.tool(), "execute");
            assert_eq!(call.input(), &input);
            assert!(!call.normalization_complete());
        }
    }

    #[test]
    fn hidden_glob_is_incomplete() {
        let call = normalized("glob", json!({"pattern":"*","hidden":true}));
        assert_eq!(call.tool(), "Glob");
        assert!(!call.normalization_complete());
    }

    #[test]
    fn preserves_unknown_tool_inputs() {
        let input = json!({"query":"example"});
        let call = normalized("websearch", input.clone());
        assert_eq!(call.tool(), "websearch");
        assert_eq!(call.input(), &input);
    }

    #[test]
    fn preserves_malformed_builtin_inputs_as_opaque_calls() {
        for (name, input) in [
            ("shell", json!({"command":7})),
            ("shell", json!({"command":"pwd","workdir":7})),
            ("read", json!({"path":""})),
            ("write", json!({"path":"file"})),
            (
                "edit",
                json!({"path":"file","oldString":"a","newString":"b","replaceAll":"yes"}),
            ),
            ("patch", json!({"patchText":""})),
            ("glob", json!({"pattern":"*","path":7})),
            ("grep", json!({"pattern":7})),
        ] {
            let call = normalize_opencode_hook_input(
                OpenCodeHookInput {
                    tool_name: name.into(),
                    tool_input: input.clone(),
                    cwd: "/repo".into(),
                    session_id: None,
                },
                live_state::host_platform(),
            )
            .unwrap()
            .0;
            assert_eq!(call.tool(), name);
            assert_eq!(call.input(), &input);
            assert!(!call.normalization_complete());
        }
    }
}
