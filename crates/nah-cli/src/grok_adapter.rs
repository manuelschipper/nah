//! Grok Build's `PreToolUse` adapter over the shared decision seam, and its
//! `PostToolUse`, `PostToolUseFailure` and `PermissionDenied` events that
//! settle session memory.
//!
//! Grok also runs the hooks of Claude Code's settings files and of Cursor's
//! `hooks.json`, each with Grok's own payload. So every nah hook process Grok
//! starts comes here (`dispatch.rs` routes any `nah hook claude|cursor run`
//! that sees `GROK_HOOK_EVENT`), and the first of them to claim a call
//! decides it (`claim_grok_call`): a call Grok sends to any of them gets one
//! decision, recorded as `grok`. The others hand it back. Only nah's own
//! Grok hook is sent every call.
//!
//! A hand-back answers `{}` and exits 0. Grok reads that as no decision,
//! which only lets the call past the hook: its own permission flow still
//! asks wherever it would have (hooks documentation, "Output (Blocking
//! Hooks)"). A block exits 2 with a deny reply.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use nah_proto::ctx::{Platform, SchemaVersion};
use nah_proto::decision::Verdict;
use nah_proto::tool::ToolCallInput;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::adapter_fields::{
    runtime_field_names_covered, tool_input_non_empty_string, tool_input_object,
    tool_input_optional_bool, tool_input_optional_non_empty_string, tool_input_string,
};
use crate::hook_adapter::{self, HookOutcome, IntegrationUnavailable};
use crate::ignored_project_file::{CLAIM_WAIT, claim};
use crate::live_state;
use crate::runtime::{FailurePolicy, HookWiring, Runtime};
use crate::state_protection::nah_state_file_path;

const INVALID_GROK_TOOL_INPUT: &str = "invalid-grok-tool-input";

/// How long a session's call claims stay after its last claim.
const CLAIMS_KEPT: Duration = Duration::from_secs(24 * 60 * 60);

/// Whose reply format Grok reads from this hook process. Grok reads a hook
/// of a Cursor `hooks.json` entry by Cursor's rules (its flat `permission`
/// fields, and an exit status other than 0 discards the reply), and every
/// other hook by its own, which accepts Claude Code's replies.
#[derive(Clone, Copy, Eq, PartialEq)]
enum GrokReply {
    Grok,
    CursorEntry,
}

/// One Grok tool event: Grok's own payload, which also spells its fields
/// in Claude Code's snake case, or the Cursor-shaped one Grok gives Cursor's
/// own `preToolUse` entries (always its shell tool, as `Shell`).
struct GrokToolEvent {
    tool_name: String,
    tool_input: Value,
    cwd: Option<String>,
    workspace_roots: Vec<String>,
    session: Option<String>,
    call: Option<String>,
    /// Grok cut a string of the tool input to fit its 128 KiB payload.
    truncated: bool,
}

impl GrokToolEvent {
    fn read(event: &Value) -> Option<Self> {
        let text = |camel: &str, snake: &str| {
            event
                .get(camel)
                .or_else(|| event.get(snake))
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        };
        let mut workspace_roots: Vec<String> = event["workspace_roots"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|root| !root.is_empty())
            .map(str::to_owned)
            .collect();
        workspace_roots.extend(text("workspaceRoot", "workspace_root"));
        Some(Self {
            tool_name: text("toolName", "tool_name")?,
            tool_input: event
                .get("toolInput")
                .or_else(|| event.get("tool_input"))?
                .clone(),
            cwd: text("cwd", "cwd"),
            workspace_roots,
            session: text("sessionId", "session_id")
                .or_else(|| text("conversation_id", "conversation_id"))
                .or_else(|| std::env::var("GROK_SESSION_ID").ok()),
            call: text("toolUseId", "tool_use_id"),
            truncated: event
                .get("toolInputTruncated")
                .or_else(|| event.get("tool_input_truncated"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
        })
    }
}

/// Whether Grok started this hook process: Grok gives every hook process
/// `GROK_HOOK_EVENT`, including those of Claude Code's and Cursor's files.
pub(crate) fn started_by_grok() -> bool {
    std::env::var_os("GROK_HOOK_EVENT").is_some()
}

pub(crate) fn run<R: Read, W: Write, E: Write>(
    stdin: &mut R,
    stdout: &mut W,
    stderr: &mut E,
    failure_policy: FailurePolicy,
) -> u8 {
    let event = serde_json::from_reader::<_, Value>(stdin).unwrap_or(Value::Null);
    let platform = live_state::host_platform();
    let reply = match event["hook_event_name"].as_str() {
        Some("preToolUse") => GrokReply::CursorEntry,
        Some("PreToolUse") | None => GrokReply::Grok,
        Some(name @ ("PostToolUse" | "PostToolUseFailure" | "PermissionDenied")) => {
            post_call(&event, name != "PostToolUse", platform);
            return 0;
        }
        Some(_) => return 0,
    };
    let call = GrokToolEvent::read(&event);
    if let Some(GrokToolEvent {
        session: Some(session),
        call: Some(id),
        ..
    }) = &call
    {
        if !claim_grok_call(session, id) {
            hook_adapter::write_hook_reply_line(stdout, json!({}));
            return 0;
        }
        crate::session_memory::set_call(id, None);
    }
    let outcome = match call
        .ok_or_else(|| "invalid-grok-hook-input".to_owned())
        .and_then(|call| normalize_grok_call(call, platform))
    {
        Ok(request) => hook_adapter::decide_input(
            request,
            stderr,
            Runtime::Grok,
            HookWiring::User,
            failure_policy,
        ),
        Err(_) => HookOutcome::MalformedInput,
    };
    answer(outcome, reply, stdout, stderr, failure_policy)
}

fn answer<W: Write, E: Write>(
    outcome: HookOutcome,
    reply: GrokReply,
    stdout: &mut W,
    stderr: &mut E,
    failure_policy: FailurePolicy,
) -> u8 {
    let unavailable = match outcome {
        HookOutcome::Decision(decision) if decision.verdict() == Verdict::Block => {
            if decision.guard_block_incomplete() {
                let _ = writeln!(stderr, "{}", hook_adapter::BLOCK_FAILURE_MESSAGE);
            }
            return match reply {
                GrokReply::Grok => {
                    let deny =
                        hook_adapter::pre_tool_use_reply(&decision).expect("a block has a reply");
                    hook_adapter::write_hook_reply_line(stdout, deny);
                    2
                }
                GrokReply::CursorEntry => {
                    let notice = hook_adapter::once_report(&decision);
                    cursor_entry_deny(
                        stdout,
                        &hook_adapter::block_reason(&decision, notice.as_deref()),
                    )
                }
            };
        }
        HookOutcome::Decision(decision) => {
            let delegate = match reply {
                GrokReply::Grok => hook_adapter::pre_tool_use_reply(&decision),
                GrokReply::CursorEntry => {
                    if let Some(note) = hook_adapter::once_report(&decision) {
                        let _ = writeln!(stderr, "{note}");
                    }
                    None
                }
            };
            hook_adapter::write_hook_reply_line(stdout, delegate.unwrap_or_else(|| json!({})));
            return 0;
        }
        HookOutcome::IrrelevantEvent => {
            hook_adapter::write_hook_reply_line(stdout, json!({}));
            return 0;
        }
        HookOutcome::MalformedInput => IntegrationUnavailable::MalformedInput,
        HookOutcome::EvaluationUnavailable(kind) => kind,
    };
    if let Some(reason) = hook_adapter::unavailable_feedback(
        stderr,
        failure_policy,
        Runtime::Grok,
        HookWiring::User,
        unavailable,
    ) {
        return match reply {
            GrokReply::Grok => {
                hook_adapter::write_hook_reply_line(
                    stdout,
                    hook_adapter::pre_tool_use_deny(&reason, false),
                );
                2
            }
            GrokReply::CursorEntry => cursor_entry_deny(stdout, &reason),
        };
    }
    hook_adapter::write_hook_reply_line(stdout, json!({}));
    0
}

/// A deny Grok reads from a Cursor entry. It exits 0, because Grok, as
/// Cursor does, ignores the reply of an entry that exits otherwise, and
/// would then give the agent only the first line of its stderr.
fn cursor_entry_deny<W: Write>(stdout: &mut W, reason: &str) -> u8 {
    hook_adapter::write_hook_reply_line(
        stdout,
        json!({
            "permission": "deny",
            "user_message": reason,
            "agent_message": reason
        }),
    );
    0
}

/// Settles the call a post-call event names, in the shape its pre-call
/// hook decided. Grok fires `PostToolUse` for a call that ran, a tool's
/// own error included, `PostToolUseFailure` for one that failed to start
/// or an MCP error, and `PermissionDenied` for one its permission system
/// refused. It never answers Grok, which hands `PostToolUse` stdout to the
/// model.
fn post_call(event: &Value, failed: bool, platform: Platform) {
    let Some(mut call) = GrokToolEvent::read(event) else {
        return;
    };
    let id = call.call.take();
    // A post-call event's input is not judged, only located.
    call.truncated = false;
    if let Ok(request) = normalize_grok_call(call, platform) {
        let finished = hook_adapter::finished_call(&request, failed, id.as_deref());
        crate::session_memory::post_call::settle(&finished, Runtime::Grok, HookWiring::User);
    }
}

/// Whether this hook process is the first to claim the call `id` of
/// `session`. Grok runs each matching nah hook in turn, so the first claims
/// the call and decides it, and later ones see the claim. Each claim is a
/// marker under `~/.nah/grok-calls/<session>/`; a session's markers are
/// removed once it has made no claim for a day. A claim that cannot be made
/// counts as made, so the call is still decided.
fn claim_grok_call(session: &str, id: &str) -> bool {
    let platform = live_state::host_platform();
    let Ok(home) = live_state::account_home(platform) else {
        return true;
    };
    let claims = nah_state_file_path(&home, platform, "grok-calls");
    let session_claims = claims.join(format!("{:x}", Sha256::digest(session.as_bytes())));
    let marker = session_claims.join(format!("{:x}", Sha256::digest(id.as_bytes())));
    nah_observe::observe_within_deadline(Instant::now() + CLAIM_WAIT, move || {
        if !session_claims.exists() {
            remove_idle_session_claims(&claims);
        }
        claim(&marker)
    })
    .unwrap_or(true)
}

fn remove_idle_session_claims(claims: &Path) {
    let Ok(sessions) = std::fs::read_dir(claims) else {
        return;
    };
    let idle = |path: &PathBuf| {
        std::fs::symlink_metadata(path)
            .ok()
            .filter(std::fs::Metadata::is_dir)
            .and_then(|metadata| metadata.modified().ok())
            .and_then(|modified| SystemTime::now().duration_since(modified).ok())
            .is_some_and(|age| age > CLAIMS_KEPT)
    };
    for session in sessions.flatten().map(|entry| entry.path()) {
        if idle(&session) {
            let _ = std::fs::remove_dir_all(session);
        }
    }
}

/// The tool call `nah test --runtime grok` hands the pipeline for this Grok
/// tool call. `cwd` is also the workspace root.
pub(crate) fn normalize_call(
    tool_name: &str,
    tool_input: Value,
    cwd: &str,
    platform: Platform,
) -> Result<ToolCallInput, String> {
    normalize_grok_call(
        GrokToolEvent {
            tool_name: tool_name.into(),
            tool_input,
            cwd: Some(cwd.into()),
            workspace_roots: vec![cwd.into()],
            session: None,
            call: None,
            truncated: false,
        },
        platform,
    )
}

/// The shell tool: Grok's own, or the one it gives a Cursor entry.
fn shell_tool(name: &str) -> bool {
    matches!(name, "run_terminal_command" | "Shell")
}

fn normalize_grok_call(call: GrokToolEvent, platform: Platform) -> Result<ToolCallInput, String> {
    // A cut string hides its end, and the hidden part may be what matters.
    if call.truncated {
        return Err(INVALID_GROK_TOOL_INPUT.into());
    }
    let original_input = call.tool_input.clone();
    let own_cwd = call
        .tool_input
        .as_object()
        .filter(|_| shell_tool(&call.tool_name))
        .and_then(|object| {
            tool_input_optional_non_empty_string(object, "cwd", INVALID_GROK_TOOL_INPUT)
                .ok()
                .flatten()
        });
    let fallback_cwd = own_cwd
        .clone()
        .or(call.cwd)
        .or_else(|| call.workspace_roots.first().cloned())
        .ok_or_else(|| "invalid-grok-hook-input".to_owned())?;
    // A shell call with no directory of its own runs where the event's
    // `cwd` says. Grok's shell keeps its directory across calls, and its
    // documentation says only that its own shell "sends the session's
    // directory"; whether that follows an earlier `cd` is not stated.
    let monitors_command = call.tool_name == "monitor" && call.tool_input.get("command").is_some();
    if platform == Platform::Windows && (shell_tool(&call.tool_name) || monitors_command) {
        return ToolCallInput::new(
            SchemaVersion::V1,
            "GrokWindowsShell",
            original_input.clone(),
            fallback_cwd,
            call.session,
        )
        .map(|input| input.with_original_input(original_input, false))
        .map_err(|error| error.to_string());
    }
    let (tool, tool_input, normalization_complete) =
        match lower_grok_tool(&call.tool_name, &call.tool_input) {
            Ok((tool, tool_input)) => (
                tool,
                tool_input,
                runtime_field_names_covered("grok", &call.tool_name, &original_input),
            ),
            Err(_) => (call.tool_name.as_str(), original_input.clone(), false),
        };
    ToolCallInput::new(
        SchemaVersion::V1,
        tool,
        tool_input,
        fallback_cwd,
        call.session,
    )
    .map(|input| {
        input
            .with_original_input(original_input, normalization_complete)
            .with_project_dirs(call.workspace_roots)
    })
    .map_err(|error| error.to_string())
}

/// Grok's tools in nah's canonical names and fields. A relative path is
/// relative to the workspace, which is the event's `cwd`.
fn lower_grok_tool<'a>(tool_name: &'a str, tool_input: &Value) -> Result<(&'a str, Value), String> {
    let object = || tool_input_object(tool_input, INVALID_GROK_TOOL_INPUT);
    let string = |object: &Map<String, Value>, name| {
        tool_input_string(object, name, INVALID_GROK_TOOL_INPUT)
    };
    let path = |object: &Map<String, Value>, name| {
        tool_input_non_empty_string(object, name, INVALID_GROK_TOOL_INPUT)
    };
    // `search_replace`, and under the Cursor preset `StrReplace`, which
    // names its file in `path`.
    let string_edit = |object: &Map<String, Value>, path_field| -> Result<Value, String> {
        let mut edit = json!({
            "file_path": path(object, path_field)?,
            "old_string": string(object, "old_string")?,
            "new_string": string(object, "new_string")?,
        });
        if let Some(replace_all) =
            tool_input_optional_bool(object, "replace_all", INVALID_GROK_TOOL_INPUT)?
        {
            edit["replace_all"] = json!(replace_all);
        }
        Ok(edit)
    };
    // A hashline edit list Nah can follow: one `write` op, which replaces the
    // whole file. Grok refuses a `write` op beside any other, and a `replace`
    // or `insert_after` op names lines by hashes of the file Nah does not
    // have, so those stay unknown.
    let hashline_write = |object: &Map<String, Value>| -> Result<Value, String> {
        let content = match object
            .get("edits")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
        {
            Some([edit]) if edit.get("op").and_then(Value::as_str) == Some("write") => edit
                .get("content")
                .and_then(Value::as_str)
                .ok_or_else(|| INVALID_GROK_TOOL_INPUT.to_owned())?,
            _ => return Err(INVALID_GROK_TOOL_INPUT.into()),
        };
        Ok(json!({"file_path": path(object, "file_path")?, "content": content}))
    };
    Ok(match tool_name {
        "run_terminal_command" | "Shell" => {
            ("Bash", json!({"command": string(object()?, "command")?}))
        }
        // The hashline toolset reads with `read_file`'s input.
        "read_file" | "hashline_read" => (
            "Read",
            json!({"file_path": path(object()?, "target_file")?}),
        ),
        "write" => {
            let object = object()?;
            (
                "Write",
                json!({"file_path": path(object, "file_path")?, "content": string(object, "content")?}),
            )
        }
        // On the daemon route a hashline edit reaches the hook as
        // `search_replace`, carrying `edits`.
        "search_replace" if object()?.contains_key("edits") => {
            ("Write", hashline_write(object()?)?)
        }
        "search_replace" => ("Edit", string_edit(object()?, "file_path")?),
        "hashline_edit" => ("Write", hashline_write(object()?)?),
        // The Cursor preset's file tools.
        "Delete" => ("Delete", json!({"file_path": path(object()?, "path")?})),
        "Write" => {
            let object = object()?;
            (
                "Write",
                json!({"file_path": path(object, "path")?, "content": string(object, "contents")?}),
            )
        }
        "StrReplace" => ("Edit", string_edit(object()?, "path")?),
        "grep" => {
            let object = object()?;
            let mut search = json!({"pattern": string(object, "pattern")?});
            for field in ["path", "glob", "type"] {
                if let Some(value) =
                    tool_input_optional_non_empty_string(object, field, INVALID_GROK_TOOL_INPUT)?
                {
                    search[field] = json!(value);
                }
            }
            if let Some(multiline) =
                tool_input_optional_bool(object, "multiline", INVALID_GROK_TOOL_INPUT)?
            {
                search["multiline"] = json!(multiline);
            }
            // Grok searches with ripgrep without `--no-ignore`, so ignore
            // files apply.
            search["ignore_files"] = json!(true);
            ("Grep", search)
        }
        "list_dir" => ("Ls", json!({"path": path(object()?, "path")?})),
        // Grok Build 2.0.9's `monitor` runs `command` in its shell and turns
        // each output line into a notification. Without one it stays opaque.
        "monitor" if object()?.contains_key("command") => {
            ("Bash", json!({"command": string(object()?, "command")?}))
        }
        // Grok Build 2.0.15's `view_image` reads a local image file, its path
        // absolute or relative to the workspace, and attaches it to the turn.
        // Its binary does not settle the key, so only Codex's `path` is read.
        // The default toolset does not offer it (seen live, 9 Dec 2026): Grok
        // reads an image with `read_file` there.
        "view_image" => ("Read", json!({"file_path": path(object()?, "path")?})),
        // Grok Build 2.0.15's `web_fetch {url}` fetches the page, directly or
        // through the egress proxy its configuration names.
        "web_fetch" => ("WebFetch", json!({"url": path(object()?, "url")?})),
        // Left as Grok sends them, so they delegate. `lsp` (2.0.15) asks a
        // language server Grok runs for the workspace, which reads files of
        // its own choosing and may build the project; the call names neither.
        // `workflow` and `scheduler_create` start subagents (now, or on each
        // fire of a schedule) whose own tool calls reach this hook one by one.
        _ => (tool_name, tool_input.clone()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(tool_name: &str, tool_input: Value) -> GrokToolEvent {
        GrokToolEvent {
            tool_name: tool_name.into(),
            tool_input,
            cwd: Some("/repo".into()),
            workspace_roots: vec!["/repo".into()],
            session: Some("session-1".into()),
            call: None,
            truncated: false,
        }
    }

    #[test]
    fn normalizes_grok_tools() {
        let cases = [
            (
                "read_file",
                json!({"target_file":"src/lib.rs","offset":1,"limit":20}),
                "Read",
                json!({"file_path":"src/lib.rs"}),
            ),
            (
                "write",
                json!({"file_path":"/repo/a.txt","content":""}),
                "Write",
                json!({"file_path":"/repo/a.txt","content":""}),
            ),
            (
                "search_replace",
                json!({"file_path":"a.rs","old_string":"x","new_string":"y","replace_all":true}),
                "Edit",
                json!({"file_path":"a.rs","old_string":"x","new_string":"y","replace_all":true}),
            ),
            (
                "hashline_read",
                json!({"target_file":"src/lib.rs","offset":1,"limit":20}),
                "Read",
                json!({"file_path":"src/lib.rs"}),
            ),
            (
                "hashline_edit",
                json!({"file_path":"a.rs","edits":[{"op":"write","content":"fn main() {}\n"}]}),
                "Write",
                json!({"file_path":"a.rs","content":"fn main() {}\n"}),
            ),
            (
                "search_replace",
                json!({"file_path":"a.rs","edits":[{"op":"write","content":""}]}),
                "Write",
                json!({"file_path":"a.rs","content":""}),
            ),
            (
                "Delete",
                json!({"path":"/repo/a.txt"}),
                "Delete",
                json!({"file_path":"/repo/a.txt"}),
            ),
            (
                "Write",
                json!({"path":"/repo/a.txt","contents":"text"}),
                "Write",
                json!({"file_path":"/repo/a.txt","content":"text"}),
            ),
            (
                "StrReplace",
                json!({"path":"/repo/a.rs","old_string":"x","new_string":"y","replace_all":false}),
                "Edit",
                json!({"file_path":"/repo/a.rs","old_string":"x","new_string":"y","replace_all":false}),
            ),
            (
                "grep",
                json!({"pattern":"needle","path":"src","glob":"*.rs","-i":true,"output_mode":"content"}),
                "Grep",
                json!({"pattern":"needle","path":"src","glob":"*.rs","ignore_files":true}),
            ),
            (
                "list_dir",
                json!({"path":"src"}),
                "Ls",
                json!({"path":"src"}),
            ),
            (
                "monitor",
                json!({"command":"tail -f log.txt","description":"log","timeout_ms":1000,"persistent":true}),
                "Bash",
                json!({"command":"tail -f log.txt"}),
            ),
            (
                "view_image",
                json!({"path":"shots/ui.png"}),
                "Read",
                json!({"file_path":"shots/ui.png"}),
            ),
            (
                "web_fetch",
                json!({"url":"https://docs.example.com"}),
                "WebFetch",
                json!({"url":"https://docs.example.com"}),
            ),
        ];
        for (name, input, tool, expected) in cases {
            let call = normalize_grok_call(event(name, input), Platform::Linux).unwrap();
            assert_eq!(call.tool(), tool, "{name}");
            assert_eq!(call.input(), &expected, "{name}");
            assert_eq!(call.cwd(), "/repo");
            assert_eq!(call.session(), Some("session-1"));
            assert!(call.normalization_complete(), "{name}");
        }
    }

    /// A shell call's own directory comes before the event's.
    #[test]
    fn a_shell_call_runs_in_its_own_directory_or_the_events() {
        let event_cwd = normalize_grok_call(
            event(
                "run_terminal_command",
                json!({"command":"rm -rf build","timeout":1000}),
            ),
            Platform::Linux,
        )
        .unwrap();
        assert_eq!(event_cwd.tool(), "Bash");
        assert_eq!(event_cwd.input(), &json!({"command":"rm -rf build"}));
        assert_eq!(event_cwd.cwd(), "/repo");
        assert!(event_cwd.normalization_complete());

        let located = normalize_grok_call(
            event("Shell", json!({"command":"rm -rf build","cwd":"/repo/sub"})),
            Platform::Linux,
        )
        .unwrap();
        assert_eq!(located.cwd(), "/repo/sub");
        assert!(located.normalization_complete());
    }

    #[test]
    fn unknown_malformed_and_cut_calls_are_not_normalized() {
        let opaque = normalize_grok_call(
            event("EditNotebook", json!({"target_notebook":"a.ipynb"})),
            Platform::Linux,
        )
        .unwrap();
        assert_eq!(opaque.tool(), "EditNotebook");
        assert!(opaque.normalization_complete());
        let watch = normalize_grok_call(
            event("monitor", json!({"description":"log"})),
            Platform::Linux,
        )
        .unwrap();
        assert_eq!(watch.tool(), "monitor");

        // Only a lone whole-file `write` op is lowered: an anchored op names
        // lines by hashes of a file Nah does not have.
        let anchored = json!({"op":"replace","anchor":"3#ab","content":"x"});
        let write = json!({"op":"write","content":"x"});
        for (name, edits) in [
            ("hashline_edit", json!([anchored])),
            ("hashline_edit", json!([write, anchored])),
            ("hashline_edit", json!([])),
            (
                "search_replace",
                json!([{"op":"insert_after","anchor":"1#cd","content":"x"}]),
            ),
        ] {
            let call = normalize_grok_call(
                event(name, json!({"file_path":"a","edits":edits})),
                Platform::Linux,
            )
            .unwrap();
            assert_eq!(call.tool(), name, "{edits}");
            assert!(!call.normalization_complete(), "{name} {edits}");
        }

        for (name, input) in [
            ("read_file", json!({"target_file":""})),
            ("write", json!({"file_path":"a"})),
            (
                "search_replace",
                json!({"file_path":"a","old_string":"x","new_string":"y","replace_all":"yes"}),
            ),
            ("read_file", json!({"target_file":"a","future":true})),
            ("Write", json!({"path":"a","content":"text"})),
            ("Delete", json!({"file_path":"a"})),
            (
                "search_replace",
                json!({"file_path":"a","old_string":"x","edits":[{"op":"write","content":""}]}),
            ),
            (
                "hashline_edit",
                json!({"file_path":"a","edits":[{"op":"write","content":"","anchor":"1#ab"}]}),
            ),
        ] {
            let call = normalize_grok_call(event(name, input.clone()), Platform::Linux).unwrap();
            assert!(!call.normalization_complete(), "{name} {input}");
        }

        let mut cut = event("run_terminal_command", json!({"command":"echo"}));
        cut.truncated = true;
        assert!(normalize_grok_call(cut, Platform::Linux).is_err());
    }

    #[test]
    fn native_windows_shell_calls_remain_opaque() {
        let input = json!({"command":"Remove-Item -Recurse C:\\repo"});
        for tool in ["run_terminal_command", "monitor"] {
            let call = normalize_grok_call(event(tool, input.clone()), Platform::Windows).unwrap();
            assert_eq!(call.tool(), "GrokWindowsShell", "{tool}");
            assert_eq!(call.input(), &input);
            assert!(!call.normalization_complete());
        }
    }

    /// Grok's payload spells each field in camel case and in Claude Code's
    /// snake case; Cursor's entries get only the snake case.
    #[test]
    fn reads_both_payload_spellings() {
        let grok = GrokToolEvent::read(&json!({
            "hookEventName":"pre_tool_use","hook_event_name":"PreToolUse",
            "toolName":"read_file","tool_name":"read_file",
            "toolInput":{"target_file":"a"},"tool_input":{"target_file":"a"},
            "sessionId":"s","session_id":"s","toolUseId":"c","tool_use_id":"c",
            "cwd":"/repo","workspaceRoot":"/repo","toolInputTruncated":false
        }))
        .unwrap();
        assert_eq!(grok.session.as_deref(), Some("s"));
        assert_eq!(grok.call.as_deref(), Some("c"));
        assert_eq!(grok.workspace_roots, ["/repo"]);
        let cursor = GrokToolEvent::read(&json!({
            "hook_event_name":"preToolUse","tool_name":"Shell",
            "tool_input":{"command":"ls","cwd":""},"cwd":"",
            "workspace_roots":["/repo"],"session_id":"s","tool_use_id":"c",
            "tool_input_truncated":true
        }))
        .unwrap();
        assert_eq!(cursor.cwd, None);
        assert!(cursor.truncated);
        assert_eq!(cursor.workspace_roots, ["/repo"]);
    }
}
