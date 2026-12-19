//! The post-call half of session memory: how each call ended, as its
//! runtime's post-call event reports it, and which of the changes it
//! proposed the disk confirms. The pre-call half (`super::apply`) proposes
//! them; [`settle`] keeps the confirmed ones in the session's state.

use serde_json::Value;

use nah_proto::ctx::{AbsolutePath, Platform};

use super::base_name;
use super::ledger::{self, Change, Intent, Outcome, Record, Row};
use super::world::{self, World};
use crate::runtime::{HookWiring, Runtime};

/// Keeps what finished calls of `runtime` left, as its post-call events
/// report them: a call that ran settles in its own `PostToolUse` event, or
/// in Claude Code's `PostToolUseFailure`, and Claude Code's
/// `PostToolBatch`, which fires once every call of an agent's turn has
/// resolved, settles each call of that agent still in flight as not run: the
/// user or a rule denied it. The batch's responses are no evidence, since it
/// lists a failure's or a denial's text as one. The other runtimes'
/// adapters hand it their event in Claude Code's shape. None of them says
/// whether a shell command it reports as `PostToolUse` exited zero: Codex
/// reports every end that way, and Grok, Hermes, OpenClaw, OpenCode, Pi
/// and Antigravity report a failure the runtime states as
/// `PostToolUseFailure`. So such a command's changes are kept only where
/// the disk shows them, as for a failed one; their file tools report
/// success there. It never answers the runtime.
///
/// Managed wiring settles only on a managed machine. Elsewhere its pre-call
/// decision blocks every call (`managed-marker-missing`), so none of them
/// ran, and an account that runs `nah hook <runtime> run --managed` itself
/// must not rewrite its own session ledger through it.
pub(crate) fn settle(event: &Value, runtime: Runtime, wiring: HookWiring) {
    let posture = crate::dispatch::MachinePosture::of(crate::managed_mode::machine_mode().as_ref());
    if !crate::dispatch::post_call_settle_allowed(posture, wiring) {
        return;
    }
    let event = event.clone();
    let deadline = crate::pipeline::session_memory_deadline();
    let _ = nah_observe::observe_within_deadline(deadline, move || {
        let platform = crate::live_state::host_platform();
        let Ok(home) = crate::live_state::account_home(platform) else {
            return;
        };
        let world = world::Live::until(deadline);
        let append_only_memory =
            crate::tamper_evidence::live_append_only_session_memory(&home, platform)
                .map(super::AppendOnlySessionMemory::at);
        let _recorded = settle_in(
            &event,
            runtime,
            &home,
            platform,
            append_only_memory.as_ref(),
            &world,
        );
        #[cfg(debug_assertions)]
        if !world.expired() {
            crate::session_replay::call_facts::append_debug_facts(
                || serde_json::json!({ "recorded": _recorded }),
            );
        }
    });
}

/// `settle` with the ledgers under `ledgers`, and the account's
/// `append_only_memory` when tamper evidence keeps one, confirming changes
/// in `world`. Returns the records it appended.
pub(crate) fn settle_in(
    event: &Value,
    runtime: Runtime,
    ledgers: &AbsolutePath,
    platform: Platform,
    append_only_memory: Option<&super::AppendOnlySessionMemory>,
    world: &dyn World,
) -> Vec<Record> {
    if world.expired() {
        return Vec::new();
    }
    let key = ledger::session_key(
        runtime.cli_name(),
        event["session_id"].as_str(),
        event["cwd"].as_str().unwrap_or_default(),
    );
    let Ok(mut ledger) = ledger::Locked::open(
        &ledger::log_path(ledgers, platform, &key),
        append_only_memory,
        world,
    ) else {
        return Vec::new();
    };
    let one = |outcome| {
        event["tool_use_id"]
            .as_str()
            .map(|call| vec![(call.to_owned(), outcome)])
            .unwrap_or_default()
    };
    let ended: Vec<(String, Outcome)> = match event["hook_event_name"].as_str() {
        Some("PostToolUse") if runtime != Runtime::Claude => one(Outcome::Ended),
        Some("PostToolUse") => one(Outcome::Succeeded),
        Some("PostToolUseFailure") => one(Outcome::Failed),
        Some("PostToolBatch") => {
            let agent = event["agent_id"].as_str();
            ledger
                .state
                .in_flight
                .iter()
                .filter(|intent| intent.agent.as_deref() == agent)
                .map(|intent| (intent.call.clone(), Outcome::NotRun))
                .collect()
        }
        _ => Vec::new(),
    };
    let at = crate::dispatch::current_timestamp_rfc3339();
    let mut rows = Vec::new();
    for (call, outcome) in ended {
        if world.expired() {
            return Vec::new();
        }
        let Some(position) = ledger
            .state
            .in_flight
            .iter()
            .position(|intent| intent.call == call)
        else {
            continue;
        };
        let intent = ledger.state.in_flight.remove(position);
        let outcome = effective_outcome(outcome, intent.file_tool);
        let kept: Vec<Change> = intent
            .changes
            .iter()
            .filter(|change| confirmed(change, &intent, outcome, world))
            .cloned()
            .collect();
        for change in &kept {
            ledger.state.apply(change, world);
        }
        rows.push(Row {
            at: at.clone(),
            record: Record::Settled {
                call,
                outcome,
                kept,
            },
        });
    }
    if !rows.is_empty() {
        let _ = ledger.record(&rows, world);
    }
    rows.into_iter().map(|row| row.record).collect()
}

/// Normalizes a runtime-reported outcome for a call: a file tool whose
/// runtime reports only `Ended` (without an exit status) succeeded.
pub(super) const fn effective_outcome(outcome: Outcome, file_tool: bool) -> Outcome {
    match outcome {
        Outcome::Ended if file_tool => Outcome::Succeeded,
        outcome => outcome,
    }
}

/// The change-specific disk facts consulted when confirming a settled call.
#[derive(Clone, Copy, Debug)]
pub(super) enum ChangeConfirmation {
    WroteOrUnlabel {
        digest_matches: bool,
    },
    Launch {
        scheduled: bool,
        is_crontab: bool,
        in_crontab: bool,
        still_running: bool,
    },
    LabelOrFetched {
        exists: bool,
        changed: bool,
    },
}

/// Pure confirmation decision for one proposed change once its call has ended.
pub(super) const fn change_confirmed_core(
    change: ChangeConfirmation,
    file_tool: bool,
    background: bool,
    outcome: Outcome,
) -> bool {
    // A file tool that failed wrote nothing; a shell command that failed,
    // or whose success its event does not say, may have done part of its
    // work, which the disk shows.
    if matches!(outcome, Outcome::NotRun) || (matches!(outcome, Outcome::Failed) && file_tool) {
        return false;
    }
    match change {
        ChangeConfirmation::WroteOrUnlabel { digest_matches } => digest_matches,
        // A launch in the foreground ran and ended with the call. One that
        // failed counts only where it is still there to run: a process that
        // names its file, or a crontab entry.
        ChangeConfirmation::Launch {
            scheduled,
            is_crontab,
            in_crontab,
            still_running,
        } => match (outcome, scheduled) {
            (Outcome::Succeeded, _) => scheduled || background,
            (_, true) if is_crontab => in_crontab,
            // A load nothing lists by path counts as done.
            (_, true) => true,
            (_, false) => background && still_running,
        },
        // A shell command that failed before its write, such as a refused
        // redirection, left the file as it was.
        ChangeConfirmation::LabelOrFetched { exists, changed } => {
            exists && (matches!(outcome, Outcome::Succeeded) || changed)
        }
    }
}

/// Whether the disk confirms a change a call proposed, now that it ended.
fn confirmed(change: &Change, intent: &Intent, outcome: Outcome, world: &dyn World) -> bool {
    // Avoid disk probes when the outcome alone rejects the change.
    if matches!(outcome, Outcome::NotRun)
        || (matches!(outcome, Outcome::Failed) && intent.file_tool)
    {
        return false;
    }
    let confirmation = match change {
        Change::Wrote { path, digest } | Change::Unlabel { path, digest } => {
            ChangeConfirmation::WroteOrUnlabel {
                digest_matches: world.digest(path).as_ref() == Some(digest),
            }
        }
        Change::Launch {
            path,
            via,
            scheduled,
        } => {
            let is_crontab = via == "crontab";
            let in_crontab = *scheduled
                && is_crontab
                && !matches!(outcome, Outcome::Succeeded)
                && installed_in_crontab(path, world);
            let running = !*scheduled
                && intent.background
                && !matches!(outcome, Outcome::Succeeded)
                && still_running(path, world);
            ChangeConfirmation::Launch {
                scheduled: *scheduled,
                is_crontab,
                in_crontab,
                still_running: running,
            }
        }
        Change::Label { path, found } => {
            let now = file_state(path, world);
            ChangeConfirmation::LabelOrFetched {
                exists: now.is_some(),
                changed: now != *found,
            }
        }
        Change::Fetched {
            path,
            tree,
            pattern,
            found,
            ..
        } => {
            let now = fetched_fingerprint(path, *tree, *pattern, world);
            ChangeConfirmation::LabelOrFetched {
                exists: now.is_some(),
                changed: now != *found,
            }
        }
        // Without its configuration file, only a call that succeeded
        // counts.
        Change::RepointedRemote { config, found, .. } => {
            let now = config.as_deref().and_then(|config| world.digest(config));
            ChangeConfirmation::LabelOrFetched {
                exists: config.is_none() || now.is_some(),
                changed: config.is_some() && now != *found,
            }
        }
    };
    change_confirmed_core(confirmation, intent.file_tool, intent.background, outcome)
}

/// What `path` holds, to tell whether a call changed it: a file's digest,
/// or a folder's modification time. The pre-call hook records it as a
/// change's `found`, and [`settle`] compares it with the disk.
pub(super) fn fingerprint(path: &str, tree: bool, world: &dyn World) -> Option<String> {
    if !tree {
        return world.digest(path);
    }
    Some(format!("mtime:{}", world.modified_ns(path)?))
}

/// What a fetched change's path holds before and after its call: for a
/// pattern, its folder's modification time, which storing a new file there
/// changes.
pub(super) fn fetched_fingerprint(
    path: &str,
    tree: bool,
    pattern: bool,
    world: &dyn World,
) -> Option<String> {
    match path.rsplit_once('/').filter(|_| pattern) {
        Some(("", _)) => fingerprint("/", true, world),
        Some((folder, _)) => fingerprint(folder, true, world),
        None => fingerprint(path, tree, world),
    }
}

/// A file's digest and modification time, to tell whether a call wrote it,
/// identical bytes too.
pub(super) fn file_state(path: &str, world: &dyn World) -> Option<String> {
    let modified = fingerprint(path, true, world)?;
    Some(match world.digest(path) {
        Some(digest) => format!("{digest} {modified}"),
        None => modified,
    })
}

/// Whether a running process's command line names `path`'s file. Unknown
/// counts as running.
pub(super) fn still_running(path: &str, world: &dyn World) -> bool {
    world
        .running_commands()
        .is_none_or(|commands| commands.contains(base_name(path)))
}

/// Whether the user's crontab names `path`. Unknown counts as installed.
fn installed_in_crontab(path: &str, world: &dyn World) -> bool {
    world.crontab().is_none_or(|crontab| crontab.contains(path))
}

#[cfg(kani)]
mod kani_proofs;
