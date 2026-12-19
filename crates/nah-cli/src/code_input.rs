//! Strict runtime payloads normalized for later language analysis.

use serde_json::{Map, Value, json};

use nah_proto::tool::ToolCallInput;

/// Source code a runtime tool call carries, tagged with its language.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum CodeInput {
    Python {
        source: String,
    },
    PowerShell {
        source: String,
    },
    /// A Windows shell command whose runtime hook omits the selected shell:
    /// Codex `Bash` (`exec_command`) on Windows defaults to PowerShell
    /// (`pwsh.exe` or `powershell.exe -Command`, falling back to `cmd.exe /c`)
    /// and lets the model pass a per-call `shell` override (`powershell`,
    /// `pwsh`, `cmd`, `bash`, `sh`, `zsh`) that `PreToolUse` strips. Every
    /// candidate frontend (PowerShell, `cmd.exe`, and POSIX shell) is judged.
    WindowsShellCandidates {
        command: String,
    },
    OpenClawJavaScript {
        source: String,
        restart_safe: Option<bool>,
    },
    OpenClawTypeScript {
        source: String,
        restart_safe: Option<bool>,
    },
    /// An OpenCode Code Mode `execute` script after OpenCode blanks its input
    /// blocks, as the body of an async function, run with Bun's file APIs and
    /// `fetch` (`opencode` below).
    OpenCodeJavaScript {
        source: String,
    },
}

impl CodeInput {
    /// The code input a replayed `language` tag names, with a tool name for
    /// it: Hermes `execute_code`, `powershell`, and OpenClaw code mode.
    pub(crate) fn for_replay(language: &str, source: String) -> Option<(&'static str, Self)> {
        Some(match language {
            "python" => ("execute_code", Self::Python { source }),
            "powershell" => ("powershell", Self::PowerShell { source }),
            "javascript" => (
                "OpenClawCodeModeExec",
                Self::OpenClawJavaScript {
                    source,
                    restart_safe: None,
                },
            ),
            "typescript" => (
                "OpenClawCodeModeExec",
                Self::OpenClawTypeScript {
                    source,
                    restart_safe: None,
                },
            ),
            _ => return None,
        })
    }

    pub(crate) fn canonical_input(&self) -> Value {
        let (language, source, restart_safe) = match self {
            Self::Python { source } => ("python", source, None),
            Self::PowerShell { source } => ("powershell", source, None),
            Self::OpenClawJavaScript {
                source,
                restart_safe,
            } => ("javascript", source, *restart_safe),
            Self::OpenClawTypeScript {
                source,
                restart_safe,
            } => ("typescript", source, *restart_safe),
            Self::OpenCodeJavaScript { source } => ("javascript", source, None),
            Self::WindowsShellCandidates { command } => return json!({"command": command}),
        };
        let mut input = json!({"code":source,"language":language});
        if let Some(restart_safe) = restart_safe {
            input["restartSafe"] = Value::Bool(restart_safe);
        }
        input
    }
}

pub(crate) struct HookDecisionInput<'a> {
    request: ToolCallInput,
    code: Option<&'a CodeInput>,
}

impl<'a> HookDecisionInput<'a> {
    pub(crate) fn into_parts(self) -> (ToolCallInput, Option<&'a CodeInput>) {
        (self.request, self.code)
    }
}

impl<'a> From<ToolCallInput> for HookDecisionInput<'a> {
    fn from(request: ToolCallInput) -> Self {
        Self {
            request,
            code: None,
        }
    }
}

impl<'a> From<(ToolCallInput, Option<&'a CodeInput>)> for HookDecisionInput<'a> {
    fn from((request, code): (ToolCallInput, Option<&'a CodeInput>)) -> Self {
        Self { request, code }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum CodeIntake {
    NotCode,
    Code(CodeInput),
    Invalid,
}

/// The modules Hermes's browser harness binds before it runs `browser_exec`
/// code. `browser_harness/run.py` (0.23.6) imports `json, os, sys, time,
/// urllib.request` and `StringIO`, star-imports `helpers`, which has no
/// `__all__` and imports `base64, importlib.util, json, math, os, time,
/// urllib.request`, `Path` and `urlparse`, and ends in `exec(code,
/// globals())`, so the model's code uses these names without importing them.
const BROWSER_HARNESS_MODULES: &str = "import base64, importlib.util, json, math, os, sys, time, urllib.request\n\
from io import StringIO\n\
from pathlib import Path\n\
from urllib.parse import urlparse\n";

/// Hermes `execute_code` and `browser_exec`, both Python (Hermes 0.23.6).
/// `execute_code`'s `reset` only restarts the kernel before the code runs.
/// `browser_exec` pipes its `code` to a local `browser_harness.run` process
/// (`tools/browser_use_cli.py`), which runs it with the harness modules bound;
/// its `session`, `timeout_s` and `local` only pick the browser and the wait.
/// Unsupported: the `_OWN_TAB_PREAMBLE` Hermes prepends to a named session's
/// code on a shared browser, which is Hermes's own tab-pinning code.
pub(crate) fn hermes(tool: &str, input: &Value) -> CodeIntake {
    let fields: &[&str] = match tool {
        "execute_code" => &["code", "reset"],
        "browser_exec" => &["code", "session", "timeout_s", "local"],
        _ => return CodeIntake::NotCode,
    };
    let Some(object) = input.as_object() else {
        return CodeIntake::Invalid;
    };
    if !only_fields(object, fields) || object.get("reset").is_some_and(|reset| !reset.is_boolean())
    {
        return CodeIntake::Invalid;
    }
    match non_blank_string(object, "code") {
        Some(code) if tool == "browser_exec" => CodeIntake::Code(CodeInput::Python {
            source: format!("{BROWSER_HARNESS_MODULES}{code}"),
        }),
        Some(source) => CodeIntake::Code(CodeInput::Python { source }),
        None => CodeIntake::Invalid,
    }
}

/// Pi's `powershell` tool (Pi 1.7.0, native Windows only, opted into through
/// `defaultTools`) runs `command` as PowerShell; it shares `bash`'s input
/// schema, whose fields `adapter_fields` checks.
pub(crate) fn pi(tool: &str, input: &Value) -> CodeIntake {
    if tool != "powershell" {
        return CodeIntake::NotCode;
    }
    match input
        .as_object()
        .and_then(|object| non_blank_string(object, "command"))
    {
        Some(source) => CodeIntake::Code(CodeInput::PowerShell { source }),
        None => CodeIntake::Invalid,
    }
}

pub(crate) fn openclaw(
    tool: &str,
    tool_kind: Option<&str>,
    tool_input_kind: Option<&str>,
    input: &Value,
) -> CodeIntake {
    let object = input.as_object();
    let has_code_field = tool == "exec"
        && object.is_some_and(|object| {
            ["code", "language", "restartSafe"]
                .iter()
                .any(|field| object.contains_key(*field))
        });
    if tool_kind.is_none() && tool_input_kind.is_none() && !has_code_field {
        return CodeIntake::NotCode;
    }
    let Some(object) = object else {
        return CodeIntake::Invalid;
    };
    if tool != "exec"
        || tool_kind != Some("code_mode_exec")
        || !only_fields(
            object,
            &["code", "command", "language", "restartSafe", "title"],
        )
        || object
            .get("restartSafe")
            .is_some_and(|value| !value.is_boolean())
    {
        return CodeIntake::Invalid;
    }
    let Some(source) = non_blank_string(object, "code") else {
        return CodeIntake::Invalid;
    };
    if object.get("command").and_then(Value::as_str) != Some(source.as_str()) {
        return CodeIntake::Invalid;
    }
    let restart_safe = object.get("restartSafe").and_then(Value::as_bool);
    match (tool_input_kind, object.get("language")) {
        (Some("javascript"), None) => CodeIntake::Code(CodeInput::OpenClawJavaScript {
            source,
            restart_safe,
        }),
        (Some("javascript"), Some(Value::String(language))) if language == "javascript" => {
            CodeIntake::Code(CodeInput::OpenClawJavaScript {
                source,
                restart_safe,
            })
        }
        (Some("typescript"), Some(Value::String(language))) if language == "typescript" => {
            CodeIntake::Code(CodeInput::OpenClawTypeScript {
                source,
                restart_safe,
            })
        }
        _ => CodeIntake::Invalid,
    }
}

/// OpenCode Code Mode's `execute {code, timeout?, background?}`. `timeout`
/// and `background` decide only when the script's result returns.
pub(crate) fn opencode(tool: &str, input: &Value) -> CodeIntake {
    if tool != "execute" {
        return CodeIntake::NotCode;
    }
    let Some(object) = input.as_object() else {
        return CodeIntake::Invalid;
    };
    if !only_fields(object, &["code", "timeout", "background"])
        || object
            .get("timeout")
            .is_some_and(|value| !value.is_number())
        || object
            .get("background")
            .is_some_and(|value| !value.is_boolean())
    {
        return CodeIntake::Invalid;
    }
    match non_blank_string(object, "code")
        .as_deref()
        .and_then(opencode_code_mode_source)
    {
        Some(source) => CodeIntake::Code(CodeInput::OpenCodeJavaScript { source }),
        None => CodeIntake::Invalid,
    }
}

/// The JavaScript OpenCode runs for `code`, or None where OpenCode rejects it.
///
/// A line `// @input: NAME <<'TAG'` opens an input block that the next line
/// equal to `TAG` closes. OpenCode runs the script with the block's lines
/// emptied, so line numbers hold, and gives the text between them as
/// `inputs.NAME`. A trailing `\r` is ignored on both lines. A header with no
/// closing line is an error until the first non-blank script line, and an
/// ordinary line after it; a repeated NAME is an error. This follows the
/// input block parser of OpenCode 2.4.4's Code Mode, which then parses the
/// script with top-level `return` and `await` allowed: it runs as an async
/// function body, which the source states on the first line.
///
/// Unsupported: `inputs.NAME` values. The engine reads no member of an object
/// literal as written content, so the text would stay unknown anyway.
fn opencode_code_mode_source(code: &str) -> Option<String> {
    fn without_carriage_return(line: &str) -> &str {
        line.strip_suffix('\r').unwrap_or(line)
    }
    let lines: Vec<&str> = code.split('\n').collect();
    let mut names = std::collections::BTreeSet::new();
    let mut script = Vec::with_capacity(lines.len());
    let mut script_started = false;
    let mut index = 0;
    while index < lines.len() {
        let line = lines[index];
        let header = opencode_input_block_header(without_carriage_return(line));
        let closing = header.and_then(|(_, tag)| {
            lines[index + 1..]
                .iter()
                .position(|later| without_carriage_return(later) == tag)
                .map(|offset| index + 1 + offset)
        });
        match (header, closing) {
            (Some((name, _)), Some(closing)) => {
                if !names.insert(name) {
                    return None;
                }
                script.extend(std::iter::repeat_n("", closing - index + 1));
                index = closing + 1;
            }
            (Some(_), None) if !script_started => return None,
            _ => {
                // JavaScript's `trim` also strips a byte order mark.
                if !line
                    .trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
                    .is_empty()
                {
                    script_started = true;
                }
                script.push(line);
                index += 1;
            }
        }
    }
    let script = script.join("\n");
    Some(format!("(async () => {{{script}\n}})()"))
}

/// The `(NAME, TAG)` of a line matching OpenCode's input block header
/// `^// @input: ([A-Za-z_$][\w$]*) <<'([A-Za-z_$][\w$]*)'$`.
fn opencode_input_block_header(line: &str) -> Option<(&str, &str)> {
    fn identifier(text: &str) -> bool {
        let mut characters = text.chars();
        characters
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || matches!(first, '_' | '$'))
            && characters.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$'))
    }
    let (name, tag) = line
        .strip_prefix("// @input: ")?
        .strip_suffix('\'')?
        .split_once(" <<'")?;
    (identifier(name) && identifier(tag)).then_some((name, tag))
}

fn non_blank_string(object: &Map<String, Value>, field: &str) -> Option<String> {
    object
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(str::to_owned)
}

fn only_fields(object: &Map<String, Value>, allowed: &[&str]) -> bool {
    object.keys().all(|field| allowed.contains(&field.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_verified_runtime_code_payloads() {
        for input in [
            json!({"code":"print('ok')"}),
            json!({"code":"print('ok')","reset":true}),
        ] {
            assert_eq!(
                hermes("execute_code", &input),
                CodeIntake::Code(CodeInput::Python {
                    source: "print('ok')".into()
                })
            );
        }
        assert_eq!(
            openclaw(
                "exec",
                Some("code_mode_exec"),
                Some("javascript"),
                &json!({"code":"return 1","command":"return 1"}),
            ),
            CodeIntake::Code(CodeInput::OpenClawJavaScript {
                source: "return 1".into(),
                restart_safe: None,
            })
        );
        // OpenClaw 2026.9.6 Code Mode cells carry a model-written `title`
        assert_eq!(
            openclaw(
                "exec",
                Some("code_mode_exec"),
                Some("javascript"),
                &json!({
                    "title":"Run one cell",
                    "code":"return 1",
                    "restartSafe":false,
                    "command":"return 1"
                }),
            ),
            CodeIntake::Code(CodeInput::OpenClawJavaScript {
                source: "return 1".into(),
                restart_safe: Some(false),
            })
        );
        assert_eq!(
            openclaw(
                "exec",
                Some("code_mode_exec"),
                Some("typescript"),
                &json!({
                    "code":"const value: number = 1",
                    "command":"const value: number = 1",
                    "language":"typescript",
                    "restartSafe":true
                }),
            ),
            CodeIntake::Code(CodeInput::OpenClawTypeScript {
                source: "const value: number = 1".into(),
                restart_safe: Some(true),
            })
        );
    }

    #[test]
    fn rejects_non_exact_hermes_code_payloads() {
        for input in [
            json!({}),
            json!({"code":7}),
            json!({"code":"  \n"}),
            json!({"code":"print('ok')","futureBehavior":"execute"}),
            json!({"code":"print('ok')","reset":"yes"}),
        ] {
            assert_eq!(hermes("execute_code", &input), CodeIntake::Invalid);
        }
        for input in [
            json!({"code":"print(1)","reset":true}),
            json!({"code":" "}),
            json!({"code":"print(1)","futureBehavior":"execute"}),
        ] {
            assert_eq!(
                hermes("browser_exec", &input),
                CodeIntake::Invalid,
                "{input}"
            );
        }
        assert_eq!(
            hermes("terminal", &json!({"command":"pwd"})),
            CodeIntake::NotCode
        );
    }

    #[test]
    fn pi_powershell_is_powershell_code() {
        assert_eq!(
            pi(
                "powershell",
                &json!({"command":"Remove-Item C:\\x","timeout":5})
            ),
            CodeIntake::Code(CodeInput::PowerShell {
                source: "Remove-Item C:\\x".into()
            })
        );
        for input in [json!({}), json!({"command":7}), json!({"command":" "})] {
            assert_eq!(pi("powershell", &input), CodeIntake::Invalid, "{input}");
        }
        assert_eq!(pi("bash", &json!({"command":"pwd"})), CodeIntake::NotCode);
    }

    #[test]
    fn rejects_openclaw_discriminator_and_payload_mismatches() {
        let source = "await tools.read({path: '.env'})";
        for (tool, tool_kind, input_kind, input) in [
            (
                "exec",
                None,
                Some("javascript"),
                json!({"code":source,"command":source}),
            ),
            (
                "exec",
                Some("code_mode_exec"),
                None,
                json!({"code":source,"command":source}),
            ),
            (
                "exec",
                Some("future_exec"),
                Some("javascript"),
                json!({"code":source,"command":source}),
            ),
            (
                "read",
                Some("code_mode_exec"),
                Some("javascript"),
                json!({"code":source,"command":source}),
            ),
            (
                "exec",
                Some("code_mode_exec"),
                Some("python"),
                json!({"code":source,"command":source}),
            ),
            (
                "exec",
                Some("code_mode_exec"),
                Some("javascript"),
                json!({"code":source,"command":"different"}),
            ),
            (
                "exec",
                Some("code_mode_exec"),
                Some("javascript"),
                json!({"code":source,"command":source,"language":"typescript"}),
            ),
            (
                "exec",
                Some("code_mode_exec"),
                Some("typescript"),
                json!({"code":source,"command":source}),
            ),
            (
                "exec",
                Some("code_mode_exec"),
                Some("javascript"),
                json!({"code":source,"command":source,"restartSafe":"yes"}),
            ),
            (
                "exec",
                Some("code_mode_exec"),
                Some("javascript"),
                json!({"code":source,"command":source,"futureBehavior":"execute"}),
            ),
        ] {
            assert_eq!(
                openclaw(tool, tool_kind, input_kind, &input),
                CodeIntake::Invalid
            );
        }
        assert_eq!(
            openclaw("exec", None, None, &json!({"command":"pwd"})),
            CodeIntake::NotCode
        );
    }
}
