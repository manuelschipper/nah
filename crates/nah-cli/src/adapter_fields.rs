//! Declares the runtime fields preserved by each documented tool adapter, and
//! the tool input field readers the adapters share. Each reader returns the
//! calling adapter's `invalid-<runtime>-tool-input` error code as `invalid`.

use serde_json::{Map, Value};

/// Arguments Antigravity adds to every tool call to label it and order it
/// among parallel calls; the tool itself never receives them. agy 1.5.2's
/// changelog names all four, and captured hook input carries `toolSummary`.
const ANTIGRAVITY_CALL_LABELS: &[&str] = &[
    "toolSummary",
    "toolAction",
    "explanation",
    "waitForPreviousTools",
];

/// Checks field-name coverage for listed runtime/tool pairs, including modeled
/// nested fields. Missing known fields are permitted; unlisted pairs return true.
/// Adapters separately validate required fields and value types. This result alone
/// does not establish that the input is a valid tool invocation.
pub(crate) fn runtime_field_names_covered(runtime: &str, tool: &str, input: &Value) -> bool {
    let allowed: &[&str] = match (runtime, tool) {
        ("claude" | "codex", "Bash") | ("claude", "PowerShell") => {
            &["command", "description", "timeout", "run_in_background"]
        }
        // Claude Code 2.1.337 also sends `pages`, a PDF page range, and
        // `allow_large`, which lifts its size cap; neither changes the file.
        ("claude" | "codex", "Read") => &["file_path", "offset", "limit", "pages", "allow_large"],
        // Claude Code 2.1.337's `Monitor` with a `command`; its `ws` form
        // is not lowered.
        ("claude", "Monitor") => &["command", "description", "timeout_ms", "persistent"],
        // Claude Code 2.1.337's `NotebookEdit` names the notebook it rewrites.
        ("claude", "NotebookEdit") => &[
            "notebook_path",
            "cell_id",
            "new_source",
            "cell_type",
            "edit_mode",
        ],
        // Codex 0.172.0's `view_image`; `detail` sets only the resolution.
        ("codex", "view_image") => &["path", "detail"],
        // Claude Code 2.1.337's `WebFetch`; `prompt` and `offset` shape what
        // its model reads from the page, not the request.
        ("claude", "WebFetch") => &["url", "prompt", "offset"],
        ("claude" | "codex", "Write") => &["file_path", "content"],
        ("claude" | "codex", "Edit") => &[
            "file_path",
            "old_string",
            "new_string",
            "replace_all",
            "edits",
        ],
        ("claude" | "codex", "Glob") => &["pattern", "path"],
        ("claude" | "codex", "Grep") => &[
            "pattern",
            "path",
            "glob",
            "output_mode",
            "-A",
            "-B",
            "-C",
            "context",
            "-n",
            "-i",
            "-o",
            "type",
            "head_limit",
            "offset",
            "multiline",
        ],
        ("claude" | "codex", "apply_patch") => &["command"],
        ("antigravity", "run_command") => &["CommandLine", "Cwd", "WaitMsBeforeAsync", "IsDaemon"],
        // A read range narrows the read; the lowering reads the whole file.
        ("antigravity", "read_file") => &["Path", "StartLine", "EndLine"],
        ("antigravity", "write_file") => &["Path", "Content", "Overwrite", "Append"],
        ("antigravity", "edit_file") => {
            &["Path", "Target", "Replacement", "AllowMultiple", "Edits"]
        }
        ("antigravity", "view_file") => &["AbsolutePath"],
        ("antigravity", "write_to_file") => &["TargetFile", "CodeContent"],
        ("antigravity", "replace_file_content") => &[
            "TargetFile",
            "TargetContent",
            "ReplacementContent",
            "AllowMultiple",
        ],
        ("antigravity", "multi_replace_file_content") => &["TargetFile", "ReplacementChunks"],
        ("antigravity", "list_dir") => &["DirectoryPath"],
        ("antigravity", "find_by_name") => &["SearchDirectory", "Pattern"],
        ("antigravity", "grep_search") => &["SearchPath", "Query"],
        // Grok Build 2.0.9's own tools, from the input schemas its binary
        // carries; `cwd` is a shell call's own directory when an external
        // runtime runs the tools.
        ("grok", "run_terminal_command") => &[
            "command",
            "timeout",
            "description",
            "is_background",
            "block_until_ms",
            "cwd",
        ],
        // What Grok sends Cursor's own `preToolUse` entries for its shell.
        ("grok", "Shell") => &["command", "cwd", "timeout"],
        ("grok", "read_file" | "hashline_read") => {
            &["target_file", "offset", "limit", "pages", "format"]
        }
        ("grok", "write") => &["file_path", "content"],
        // On the daemon route a hashline edit arrives as `search_replace`.
        ("grok", "hashline_edit") => &["file_path", "edits"],
        ("grok", "search_replace") if input.get("edits").is_some() => &["file_path", "edits"],
        ("grok", "search_replace") => &["file_path", "old_string", "new_string", "replace_all"],
        // The Cursor preset's file tools name the file in `path`.
        ("grok", "Delete") => &["path"],
        ("grok", "Write") => &["path", "contents"],
        ("grok", "StrReplace") => &["path", "old_string", "new_string", "replace_all"],
        ("grok", "grep") => &[
            "pattern",
            "path",
            "glob",
            "type",
            "output_mode",
            "-A",
            "-B",
            "-C",
            "-i",
            "-n",
            "head_limit",
            "multiline",
        ],
        ("grok", "list_dir") => &["path"],
        ("grok", "monitor") => &["command", "description", "timeout_ms", "persistent"],
        ("grok", "view_image") => &["path"],
        ("grok", "web_fetch") => &["url"],
        ("hermes", "terminal") => &["command", "timeout", "workdir"],
        ("hermes", "read_file") => &["path", "offset", "limit"],
        ("hermes", "write_file") => &["path", "content", "cross_profile"],
        ("hermes", "patch") => &[
            "mode",
            "path",
            "old_string",
            "new_string",
            "replace_all",
            "patch",
            "cross_profile",
        ],
        ("hermes", "search_files") => &[
            "target",
            "pattern",
            "path",
            "file_glob",
            "limit",
            "offset",
            "output_mode",
            "context",
            "order",
        ],
        ("hermes", "execute_code") => &["code", "reset"],
        ("hermes", "web_extract") => &["urls", "char_limit"],
        ("hermes", "browser_exec") => &["code", "session", "timeout_s", "local"],
        // The schema's keys and the `compat_args` its handler forwards.
        ("hermes", "cronjob_manage") => &[
            "action",
            "job_id",
            "prompt",
            "schedule",
            "name",
            "repeat",
            "deliver",
            "failure_deliver",
            "skill",
            "skills",
            "reason",
            "script",
            "monitor",
            "monitor_script",
            "monitor_url",
            "no_agent",
            "context_from",
            "continuity",
            "enabled_toolsets",
            "workdir",
            "timezone",
            "attach_to_session",
            "paused",
            "paused_reason",
            "pinned",
            "grace_minutes",
            "catch_up",
            "wrap_response",
            "include_disabled",
        ],
        ("openclaw", "exec" | "gateway_exec" | "node_exec") => &["command"],
        ("openclaw", "read") => &["path", "offset", "limit"],
        ("openclaw", "write") => &["path", "content"],
        ("openclaw", "edit") => &["path", "edits"],
        ("openclaw", "apply_patch") => &["input"],
        ("openclaw", "grep" | "find") => &["pattern", "path"],
        ("openclaw", "ls") => &["path", "depth"],
        ("openclaw", "plugins") => &["action", "pluginId", "plugin_id"],
        ("openclaw", "web_fetch") => &["url", "extractMode", "maxChars"],
        ("opencode", "shell") => &["command", "workdir", "timeout", "background"],
        ("opencode", "execute") => &["code", "timeout", "background"],
        ("opencode", "read") => &["path", "offset", "limit"],
        ("opencode", "write") => &["path", "content"],
        ("opencode", "edit") => &["path", "oldString", "newString", "replaceAll"],
        ("opencode", "patch") => &["patchText"],
        ("opencode", "webfetch") => &["url", "format", "timeout"],
        // The lowering keeps only `pattern` and `path`. Dropping `include`
        // widens the read, and the rest select matches or output, not files.
        ("opencode", "glob") => &["pattern", "path", "hidden", "limit"],
        ("opencode", "grep") => &[
            "pattern",
            "path",
            "include",
            "literal",
            "caseSensitive",
            "limit",
        ],
        ("pi", "bash" | "powershell") => &["command", "timeout"],
        ("pi", "read") => &["path", "offset", "limit"],
        ("pi", "write") => &["path", "content"],
        ("pi", "edit") => &["path", "edits"],
        ("pi", "grep") => &[
            "pattern",
            "path",
            "glob",
            "ignoreCase",
            "literal",
            "context",
            "limit",
        ],
        ("pi", "find") => &["pattern", "path", "limit"],
        ("pi", "ls") => &["path", "depth", "limit"],
        _ => return true,
    };
    let call_labels: &[&str] = if runtime == "antigravity" {
        ANTIGRAVITY_CALL_LABELS
    } else {
        &[]
    };
    input.as_object().is_some_and(|object| {
        object
            .keys()
            .all(|field| allowed.contains(&field.as_str()) || call_labels.contains(&field.as_str()))
    }) && match (runtime, tool) {
        // The native edit list has no per-edit replace-all, so `AllowMultiple`
        // is covered only for a single edit.
        ("antigravity", "edit_file") => {
            array_fields(input.get("Edits"), &["Target", "Replacement"])
                && (input.get("Edits").is_none()
                    || matches!(input.get("AllowMultiple"), None | Some(Value::Bool(false))))
        }
        ("antigravity", "multi_replace_file_content") => array_fields(
            input.get("ReplacementChunks"),
            &["TargetContent", "ReplacementContent", "AllowMultiple"],
        ),
        // Nah reads a glob's leading `*` as skipping hidden entries, so
        // `hidden: true` would select files Nah does not model.
        // Neither option changes what the command does.
        ("opencode", "shell") => {
            input.get("timeout").is_none_or(Value::is_u64)
                && input.get("background").is_none_or(Value::is_boolean)
        }
        ("opencode", "glob") => matches!(input.get("hidden"), None | Some(Value::Bool(false))),
        // Pi's time limit in seconds does not change what the command does.
        ("pi", "bash" | "powershell") => input.get("timeout").is_none_or(Value::is_number),
        // Nah lowers only a whole-file `write` op.
        ("grok", "hashline_edit" | "search_replace") => {
            array_fields(input.get("edits"), &["op", "content"])
        }
        ("openclaw" | "pi", "edit") => array_fields(input.get("edits"), &["oldText", "newText"]),
        _ => true,
    }
}

/// Reads a runtime tool input as a JSON object.
pub(crate) fn tool_input_object<'a>(
    input: &'a Value,
    invalid: &str,
) -> Result<&'a Map<String, Value>, String> {
    input.as_object().ok_or_else(|| invalid.to_owned())
}

/// Reads a required tool input field that must be a string; it may be empty.
pub(crate) fn tool_input_string(
    object: &Map<String, Value>,
    name: &str,
    invalid: &str,
) -> Result<String, String> {
    object
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| invalid.to_owned())
}

/// Reads a required tool input field that must be a non-empty string.
pub(crate) fn tool_input_non_empty_string(
    object: &Map<String, Value>,
    name: &str,
    invalid: &str,
) -> Result<String, String> {
    tool_input_string(object, name, invalid).and_then(|value| {
        if value.is_empty() {
            Err(invalid.into())
        } else {
            Ok(value)
        }
    })
}

/// Reads an optional string tool input field. A missing field and an empty
/// string are both `None`; any other type, including null, is invalid.
pub(crate) fn tool_input_optional_non_empty_string(
    object: &Map<String, Value>,
    name: &str,
    invalid: &str,
) -> Result<Option<String>, String> {
    match object.get(name) {
        Some(Value::String(value)) if !value.is_empty() => Ok(Some(value.clone())),
        Some(Value::String(_)) | None => Ok(None),
        Some(_) => Err(invalid.into()),
    }
}

/// Reads an optional boolean tool input field. A missing field is `None`; any
/// other type, including null, is invalid.
pub(crate) fn tool_input_optional_bool(
    object: &Map<String, Value>,
    name: &str,
    invalid: &str,
) -> Result<Option<bool>, String> {
    match object.get(name) {
        Some(Value::Bool(value)) => Ok(Some(*value)),
        None => Ok(None),
        Some(_) => Err(invalid.into()),
    }
}

/// Reads the required `edits` tool input field that OpenClaw and Pi send: a
/// non-empty array of text edits, each an object whose `oldText` and `newText`
/// are strings. Returns the array unchanged.
pub(crate) fn tool_input_text_edits(
    object: &Map<String, Value>,
    invalid: &str,
) -> Result<Value, String> {
    let edits = object
        .get("edits")
        .and_then(Value::as_array)
        .filter(|edits| !edits.is_empty())
        .ok_or_else(|| invalid.to_owned())?;
    edits
        .iter()
        .all(|edit| {
            edit.as_object().is_some_and(|edit| {
                edit.get("oldText").is_some_and(Value::is_string)
                    && edit.get("newText").is_some_and(Value::is_string)
            })
        })
        .then(|| Value::Array(edits.clone()))
        .ok_or_else(|| invalid.to_owned())
}

fn only_fields(input: &Value, allowed: &[&str]) -> bool {
    input
        .as_object()
        .is_some_and(|object| object.keys().all(|field| allowed.contains(&field.as_str())))
}

fn array_fields(input: Option<&Value>, allowed: &[&str]) -> bool {
    input.is_none_or(|input| {
        input
            .as_array()
            .is_some_and(|items| items.iter().all(|item| only_fields(item, allowed)))
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::runtime_field_names_covered;

    #[test]
    fn every_runtime_rejects_an_unknown_field_for_a_documented_tool() {
        for (runtime, tool, input) in [
            ("claude", "Read", json!({"file_path":"file"})),
            ("codex", "Read", json!({"file_path":"file"})),
            (
                "antigravity",
                "run_command",
                json!({"CommandLine":"pwd","Cwd":"/repo"}),
            ),
            ("grok", "run_terminal_command", json!({"command":"pwd"})),
            ("hermes", "terminal", json!({"command":"pwd"})),
            ("openclaw", "exec", json!({"command":"pwd"})),
            ("opencode", "shell", json!({"command":"pwd"})),
            ("pi", "bash", json!({"command":"pwd"})),
        ] {
            assert!(
                runtime_field_names_covered(runtime, tool, &input),
                "{runtime}"
            );
            let mut unknown = input;
            unknown["futureBehavior"] = json!("execute");
            assert!(
                !runtime_field_names_covered(runtime, tool, &unknown),
                "{runtime}"
            );
        }
    }
}
