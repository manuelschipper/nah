//! `nah hook` for the runtimes Nah 2.0 dropped (`RetiredRuntime`). A user who
//! upgrades from 1.x, or from a 2.0 beta for Cursor, may still have one hooked, and some of those runtimes
//! deny every call whose hook fails, so `run` answers each call with the
//! runtime's own "go on" reply, and says once per session that Nah no longer
//! checks it. `uninstall` removes the old wiring; status reports whether
//! that wiring remains, and install refuses.

mod amp;
mod cline;
mod copilot;
mod cursor;
mod devin;
mod droid;
mod kiro;

use std::io::{Read, Write};
use std::time::Instant;

use nah_proto::ctx::Platform;
use nah_proto::decision::ExitCode;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::args::HookAction;
use crate::hook_adapter::write_hook_reply_line;
use crate::ignored_project_file::{CLAIM_WAIT, claim};
use crate::live_state;
use crate::operator_hint::operator_hint;
use crate::runtime::RetiredRuntime;
use crate::state_protection::nah_state_file_path;

use super::RuntimeMutation;

pub(crate) fn dispatch<R: Read, W: Write, E: Write>(
    runtime: RetiredRuntime,
    action: &HookAction,
    stdin: &mut R,
    stdout: &mut W,
    stderr: &mut E,
) -> u8 {
    let display = runtime.display_name();
    match action {
        HookAction::Run(_) => run(runtime, stdin, stdout, stderr),
        HookAction::Status => {
            let _ = writeln!(stdout, "{display}: no longer supported");
            let error = match retired_wiring_status(runtime) {
                Ok(RetiredWiringStatus::Present { conflict }) => {
                    match retired_uninstall_hint(runtime) {
                        Ok(command) => {
                            let _ = writeln!(stdout, "remove: {command}");
                        }
                        Err(error) => {
                            let _ = writeln!(
                                stdout,
                                "remove: ask the operator to remove this account's hook ({error})"
                            );
                        }
                    }
                    conflict
                }
                Ok(RetiredWiringStatus::Absent) => {
                    let _ = writeln!(stdout, "no nah wiring remains");
                    None
                }
                Err(error) => Some(error),
            };
            if let Some(error) = error {
                let _ = writeln!(stderr, "nah: could not inspect retired wiring: {error}");
                ExitCode::COMMAND_FAILURE.value()
            } else {
                0
            }
        }
        HookAction::Install(_) => {
            let _ = writeln!(
                stderr,
                "nah: nah 2.0 no longer supports {display}; nah 1.x still does"
            );
            ExitCode::COMMAND_FAILURE.value()
        }
        HookAction::Uninstall(_) => match uninstall(runtime) {
            Ok(mutation) => {
                for line in mutation.lines() {
                    let _ = writeln!(stdout, "{line}");
                }
                0
            }
            Err(error) => {
                let _ = writeln!(stderr, "nah: {error}");
                ExitCode::COMMAND_FAILURE.value()
            }
        },
    }
}

enum RetiredWiringStatus {
    Absent,
    /// At least one owned hook remains, even if another needs manual removal.
    Present {
        conflict: Option<String>,
    },
}

/// Whether a retired runtime's old wiring is still present, using the
/// uninstallers' ownership checks but never mutating the hook files.
fn retired_wiring_status(runtime: RetiredRuntime) -> Result<RetiredWiringStatus, String> {
    let platform = live_state::host_platform();
    if platform == Platform::Windows
        && matches!(runtime, RetiredRuntime::Amp | RetiredRuntime::Droid)
    {
        return Ok(RetiredWiringStatus::Absent);
    }
    let home = live_state::session_home(platform)?;
    let present = match runtime {
        RetiredRuntime::Amp => amp::amp_hook_status(&home),
        RetiredRuntime::Cline => return cline::cline_hook_status(&home, platform),
        RetiredRuntime::Copilot => copilot::copilot_hook_status(&home),
        RetiredRuntime::Cursor => cursor::cursor_hook_status(&home),
        RetiredRuntime::Devin => devin::devin_hook_status(&home),
        RetiredRuntime::Droid => droid::droid_hook_status(&home),
        RetiredRuntime::Kiro => kiro::kiro_hook_status(&home, platform),
    }?;
    Ok(if present {
        RetiredWiringStatus::Present { conflict: None }
    } else {
        RetiredWiringStatus::Absent
    })
}

/// On a managed machine the operator must uninstall the agent account's
/// wiring, not the root account's own hook.
fn retired_uninstall_hint(runtime: RetiredRuntime) -> Result<String, String> {
    let hint = operator_hint();
    let name = runtime.cli_name();
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if crate::managed_mode::machine_mode().marker().is_some()
        && crate::managed_authority::real_uid() != crate::managed_mode::ROOT_UID
    {
        // A retired hook can run in a local account the operator did not
        // name in the managed marker. Resolve the real account instead.
        let account = live_state::account_database_name()?;
        return Ok(hint.command(&["hook", name, "uninstall", "--user", &account]));
    }
    Ok(hint.command(&["hook", name, "uninstall"]))
}

fn uninstall(runtime: RetiredRuntime) -> Result<RuntimeMutation, String> {
    match runtime {
        RetiredRuntime::Amp => amp::uninstall(),
        RetiredRuntime::Cline => cline::uninstall(),
        RetiredRuntime::Copilot => copilot::uninstall(),
        RetiredRuntime::Cursor => cursor::uninstall(),
        RetiredRuntime::Devin => devin::uninstall(),
        RetiredRuntime::Droid => droid::uninstall(),
        RetiredRuntime::Kiro => kiro::uninstall(),
    }
}

/// Answers one hook event so that the runtime lets the call go on, whatever
/// its own failure handling would do. The notice goes on a pre-call event
/// only, since a runtime may drop what a post-call hook prints.
fn run<R: Read, W: Write, E: Write>(
    runtime: RetiredRuntime,
    stdin: &mut R,
    stdout: &mut W,
    stderr: &mut E,
) -> u8 {
    let mut payload = Vec::new();
    let _ = stdin.read_to_end(&mut payload);
    let event = serde_json::from_slice::<Value>(&payload).unwrap_or(Value::Null);
    let notice = (pre_call(&event) && notice_due(runtime, session(&event))).then(|| {
        let removal = match retired_uninstall_hint(runtime) {
            Ok(command) => format!("Remove it with `{command}`"),
            Err(error) => format!("Ask the operator to remove this account's hook ({error})"),
        };
        format!(
            "nah · nah 2.0 no longer supports {display}, so this hook checks no calls. {removal}, or keep nah 1.x for {display}.",
            display = runtime.display_name(),
        )
    });
    match runtime {
        // The plugin shows the reason of a failed evaluation as a warning
        // and allows the call.
        RetiredRuntime::Amp => {
            let reply = match &notice {
                Some(notice) => json!({"block":false,"evaluation_failed":true,"reason":notice}),
                None => json!({"block":false,"evaluation_failed":false}),
            };
            write_hook_reply_line(stdout, reply);
            0
        }
        RetiredRuntime::Cline => {
            let reply = match &notice {
                Some(notice) => json!({"cancel":false,"contextModification":notice}),
                None => json!({"cancel":false}),
            };
            write_hook_reply_line(stdout, reply);
            0
        }
        // The CLI's payload names no event and shows a progress message;
        // VS Code's names one and shows a system message.
        RetiredRuntime::Copilot => {
            if let Some(notice) = notice {
                let reply = if event.get("hook_event_name").is_some() {
                    json!({"systemMessage":notice})
                } else {
                    json!({"type":"progress","message":notice})
                };
                write_hook_reply_line(stdout, reply);
            }
            0
        }
        // A hook that prints nothing fails under Cursor's `failClosed`, and
        // stderr reaches Cursor's Hooks output channel.
        RetiredRuntime::Cursor => {
            if let Some(notice) = notice {
                let _ = writeln!(stderr, "{notice}");
            }
            write_hook_reply_line(stdout, json!({}));
            0
        }
        RetiredRuntime::Devin => {
            if let Some(notice) = notice {
                let _ = writeln!(stderr, "{notice}");
            }
            0
        }
        RetiredRuntime::Droid => {
            if let Some(notice) = notice {
                let _ = writeln!(stdout, "{notice}");
            }
            0
        }
        // Kiro shows a hook's stderr as a warning when it exits 1, and lets
        // the call go on; only exit 2 blocks.
        RetiredRuntime::Kiro => match notice {
            Some(notice) => {
                let _ = writeln!(stderr, "{notice}");
                1
            }
            None => 0,
        },
    }
}

/// Whether `event` comes before a call: every one of these runtimes names a
/// post-call event in `hook_event_name` or `hookName`, but for Copilot CLI,
/// whose post-call events carry `toolResult` or `error` instead, and Amp
/// 1.x, which sends none.
fn pre_call(event: &Value) -> bool {
    let named = event
        .get("hook_event_name")
        .or_else(|| event.get("hookName"))
        .and_then(Value::as_str);
    named.is_none_or(|name| matches!(name, "PreToolUse" | "preToolUse" | "tool_call"))
        && event.get("toolResult").is_none()
        && event.get("error").is_none()
}

/// The session `event` belongs to, in the field each runtime names it by.
fn session(event: &Value) -> Option<&str> {
    ["session_id", "sessionId", "taskId", "conversation_id"]
        .into_iter()
        .find_map(|field| event.get(field).and_then(Value::as_str))
        .filter(|session| !session.is_empty())
}

/// Whether this call is the first of its session to claim the notice. Each
/// session claims a marker under `~/.nah/retired-<runtime>-sessions/`, so
/// interleaved sessions are each told once and two first calls of one session
/// cannot both claim it. A call that names no session is always told.
fn notice_due(runtime: RetiredRuntime, session: Option<&str>) -> bool {
    let Some(session) = session else {
        return true;
    };
    let platform = live_state::host_platform();
    let Ok(home) = live_state::account_home(platform) else {
        return true;
    };
    let marker = nah_state_file_path(
        &home,
        platform,
        &format!("retired-{}-sessions", runtime.cli_name()),
    )
    .join(format!("{:x}", Sha256::digest(session.as_bytes())));
    nah_observe::observe_within_deadline(Instant::now() + CLAIM_WAIT, move || claim(&marker))
        .unwrap_or(true)
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests {
    use super::*;
    use crate::managed_mode::{
        MANAGED_MARKER_FILE, ManagedAccount, ManagedMarker, ROOT_UID, set_test_machine,
        test_fixture_directory,
    };

    /// A retired hook must name the operator's uninstall command for the
    /// account the hook runs in, not the root account's own wiring.
    #[test]
    fn managed_retired_hook_notice_names_the_unlisted_local_account() {
        if live_state::reran_in_temporary_home() {
            return;
        }
        let directory = test_fixture_directory();
        let home = std::path::PathBuf::from(std::env::var_os("HOME").unwrap());
        set_test_machine(directory.path().to_owned(), home);
        let uid = crate::managed_authority::real_uid();
        let marker = ManagedMarker {
            runtimes: vec![],
            accounts: vec![ManagedAccount {
                name: "nah-fixture-other-account".to_owned(),
                uid: uid + 1,
            }],
        };
        std::fs::write(
            directory.path().join(MANAGED_MARKER_FILE),
            marker.to_file_bytes(),
        )
        .unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run(
                RetiredRuntime::Droid,
                &mut "{}".as_bytes(),
                &mut stdout,
                &mut stderr
            ),
            0
        );
        let program = std::env::current_exe().unwrap().canonicalize().unwrap();
        let account = live_state::account_database_name().unwrap();
        let mut arguments = vec!["hook", "droid", "uninstall"];
        if uid != ROOT_UID {
            arguments.extend(["--user", &account]);
        }
        let expected = crate::operator_hint::OperatorHint::Root(program).command(&arguments);
        let notice = String::from_utf8(stdout).unwrap();
        assert!(notice.contains(&format!("`{expected}`")), "{notice}");
    }
}
