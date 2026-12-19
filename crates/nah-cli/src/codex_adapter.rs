//! Native Codex PreToolUse adapter over the shared hook decision seam, and
//! its `PostToolUse` event that settles session memory.

use std::io::{Read, Write};

use nah_proto::ctx::Platform;
use nah_proto::tool::ToolCallInput;
use serde_json::Value;

use crate::code_input::CodeInput;
use crate::{
    hook_adapter, live_state,
    runtime::{FailurePolicy, HookWiring, Runtime},
    session_memory,
};

pub(crate) fn run<R: Read, W: Write, E: Write>(
    stdin: &mut R,
    stdout: &mut W,
    stderr: &mut E,
    failure_policy: FailurePolicy,
    wiring: HookWiring,
) -> u8 {
    run_codex_for_platform(
        stdin,
        stdout,
        stderr,
        live_state::host_platform(),
        failure_policy,
        wiring,
    )
}

fn run_codex_for_platform<R: Read, W: Write, E: Write>(
    stdin: &mut R,
    stdout: &mut W,
    stderr: &mut E,
    platform: Platform,
    failure_policy: FailurePolicy,
    wiring: HookWiring,
) -> u8 {
    let input = match serde_json::from_reader::<_, Value>(stdin) {
        Ok(input) => input,
        Err(_) => {
            if let Some(reason) = hook_adapter::unavailable_feedback(
                stderr,
                failure_policy,
                Runtime::Codex,
                wiring,
                hook_adapter::IntegrationUnavailable::MalformedInput,
            ) {
                hook_adapter::write_hook_reply_line(
                    stdout,
                    hook_adapter::pre_tool_use_deny(&reason, false),
                );
            }
            return 0;
        }
    };
    // Codex fires `PostToolUse` after a shell command whatever its exit
    // status, but after no failed MCP call or `apply_patch`; it has no
    // failure or batch event, so a call it never reports stays counted as
    // having run.
    match input["hook_event_name"].as_str() {
        Some("PreToolUse") => {
            if let Some(call) = input["tool_use_id"].as_str() {
                session_memory::set_call(call, None);
            }
        }
        Some("PostToolUse") => {
            session_memory::post_call::settle(&input, Runtime::Codex, wiring);
            return 0;
        }
        _ => {}
    }
    if hook_adapter::irrelevant_event(&input, "hook_event_name", "PreToolUse") {
        return 0;
    }
    let encoded = serde_json::to_vec(&input).expect("JSON value serializes");
    match hook_adapter::decide_for_platform(
        &mut encoded.as_slice(),
        stderr,
        Runtime::Codex,
        wiring,
        None,
        failure_policy,
        platform,
    ) {
        hook_adapter::HookOutcome::Decision(decision) => {
            if let Some(reply) = hook_adapter::pre_tool_use_reply(&decision) {
                hook_adapter::write_hook_reply_line(stdout, reply);
            }
        }
        hook_adapter::HookOutcome::IrrelevantEvent => {}
        hook_adapter::HookOutcome::MalformedInput => {
            if let Some(reason) = hook_adapter::unavailable_feedback(
                stderr,
                failure_policy,
                Runtime::Codex,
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
            if let Some(reason) = hook_adapter::unavailable_feedback(
                stderr,
                failure_policy,
                Runtime::Codex,
                wiring,
                kind,
            ) {
                hook_adapter::write_hook_reply_line(
                    stdout,
                    hook_adapter::pre_tool_use_deny(&reason, false),
                );
            }
        }
    }
    0
}

/// The tool call and optional code input `run` hands the pipeline for this
/// Codex tool call.
pub(crate) fn normalize_call(
    tool_name: &str,
    tool_input: Value,
    cwd: &str,
    platform: Platform,
) -> Result<(ToolCallInput, Option<CodeInput>), String> {
    let request = hook_adapter::normalize_call(
        Runtime::Codex,
        tool_name.into(),
        tool_input,
        cwd.into(),
        None,
    )?;
    let code = windows_shell_code(&request, platform);
    Ok((request, code))
}

/// The Windows shell candidates for a Codex `Bash` (`exec_command`) call.
///
/// Codex 0.177.3 (`codex-rs/core/src/tools/handlers/unified_exec/exec_command.rs`,
/// `ExecCommandHandler::pre_tool_use_payload`) strips `ExecCommandArgs.shell`
/// and `login` and sends only `{"command": args.cmd}`. On Windows,
/// `default_user_shell` (`codex-rs/shell-command/src/shell_detect.rs`) picks
/// PowerShell (`CODEX_POWERSHELL_PATH`, `pwsh`, or `powershell`) or falls back
/// to `cmd.exe`, while `args.shell` can also select `cmd.exe` or
/// `bash`/`sh`/`zsh` on `PATH`, each launched via `Shell::derive_exec_args`
/// (`codex-rs/core/src/shell.rs`). Because the hook payload does not name the
/// selected shell, nah judges every candidate frontend.
pub(crate) fn windows_shell_code(request: &ToolCallInput, platform: Platform) -> Option<CodeInput> {
    if platform != Platform::Windows || request.tool() != "Bash" {
        return None;
    }
    let command = request.input().get("command")?.as_str()?;
    Some(CodeInput::WindowsShellCandidates {
        command: command.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn irrelevant_events_still_short_circuit_on_windows() {
        let bytes = json!({"hook_event_name":"SessionStart","tool_name":"Bash"})
            .to_string()
            .into_bytes();
        let mut input = bytes.as_slice();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        assert_eq!(
            run_codex_for_platform(
                &mut input,
                &mut stdout,
                &mut stderr,
                Platform::Windows,
                FailurePolicy::Delegate,
                HookWiring::User,
            ),
            0
        );
        assert!(stdout.is_empty());
        assert!(stderr.is_empty());
    }

    #[test]
    fn windows_shell_candidates_apply_only_to_windows_bash() {
        let (win_bash, win_code) = normalize_call(
            "Bash",
            json!({"command": "git status"}),
            r"C:\workspace",
            Platform::Windows,
        )
        .unwrap();
        assert_eq!(win_bash.tool(), "Bash");
        assert!(win_bash.normalization_complete());
        assert_eq!(
            win_code,
            Some(CodeInput::WindowsShellCandidates {
                command: "git status".into(),
            })
        );

        for platform in [Platform::Linux, Platform::Macos] {
            let (unix_bash, unix_code) = normalize_call(
                "Bash",
                json!({"command": "git status"}),
                "/workspace",
                platform,
            )
            .unwrap();
            assert_eq!(unix_bash.tool(), "Bash");
            assert_eq!(unix_code, None);
        }

        for tool in ["Read", "Write", "apply_patch"] {
            let (_, code) =
                normalize_call(tool, json!({}), r"C:\workspace", Platform::Windows).unwrap();
            assert_eq!(code, None, "{tool}");
        }
    }
}
