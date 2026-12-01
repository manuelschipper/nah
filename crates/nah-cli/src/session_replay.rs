//! Session replay, `nah test --session FILE`: a recorded session's calls,
//! each decided by the production pipeline from the state the session file
//! supplies before it, with session memory applied as `dispatch.rs` applies
//! it, and each result settled as the post-call hook settles it. Nothing is
//! executed, the host's disk is never read, and the ledger lives in a
//! scratch folder removed when the replay ends. The output is the facts
//! export, `nah/session-facts/v2`: for every call, what Nah computed about
//! it, whether or not anything blocked, and every question the supplied
//! state could not answer; and, beside them, where the session first saw
//! each name the call uses (`names.rs`, from the record in
//! `session_memory::seen`), what its writes change (`edits.rs`) and which
//! of its deletes `rm` asks about first (`asks.rs`). The live hook computes
//! none of these, so a replay's `facts` stay comparable with the hook's own.

mod archives;
mod asks;
mod call_decision;
pub(crate) mod call_facts;
mod decoded_programs;
mod edits;
mod file_mutations;
mod names;
mod process_signals;
mod retained_files;
mod scheduled_jobs;
mod session_file;
mod supplied_world;
mod unobserved;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use nah_proto::ctx::AbsolutePath;
use serde_json::json;

use crate::session_memory;
use crate::session_memory::seen::{Seen, Source};

use call_decision::ReplayDecisionContext;
use file_mutations::keeps_mode_change_evidence;
use retained_files::{RetainedFiles, preserves_replay_file};
use session_file::{SessionEvent, ToolResultOutcome, parse_session_file};
use supplied_world::SuppliedWorld;
use unobserved::{UnobservedLog, take_unobserved};

const SESSION_SCHEMA: &str = "nah/session/v2";
const FACTS_SCHEMA: &str = "nah/session-facts/v2";
const MAX_RETAINED_DUMP_BYTES: usize = 8192;

/// Replays the session file `text` and returns its facts export.
pub fn replay(text: &str) -> Result<String, String> {
    // The ledger is storage, not world state: it lives here until the end.
    let scratch = tempfile::tempdir().map_err(|error| format!("no scratch folder: {error}"))?;
    replay_in(text, scratch.path())
}

/// Replays `text` with the session's ledger and record kept in `scratch`.
fn replay_in(text: &str, scratch: &Path) -> Result<String, String> {
    let (session, runtime) = parse_session_file(text)?;
    let ctx = session.context.context()?;
    let replay = ReplayDecisionContext {
        ctx: &ctx,
        protection: session.context.self_protection()?,
        mode: session.context.enforcement(),
        log: UnobservedLog::default(),
    };
    let all_paused = replay.mode == nah_policy::EnforcementMode::AllPaused;
    let platform = crate::live_state::host_platform();
    let ledgers = AbsolutePath::new(platform, scratch.to_string_lossy())
        .map_err(|error| error.to_string())?;
    let session_id = session.session_id.filter(|id| !id.is_empty());
    let unavailable = |code| format!("the session record is {code}");
    let mut seen = Seen::new(
        &ledgers,
        platform,
        runtime.cli_name(),
        session_id.as_deref(),
    )
    .map_err(unavailable)?;
    if !session.from_start {
        seen.missed_start();
    }
    // The calls whose result the file records.
    let answered: BTreeSet<&str> = session
        .events
        .iter()
        .filter_map(|event| match event {
            SessionEvent::ToolResult { id, .. } => Some(id.as_str()),
            _ => None,
        })
        .collect();
    // Each named call's directory and agent, which its result's post-call
    // event repeats, and the producer the result can credit for its output.
    let mut calls = BTreeMap::new();
    let mut producers = BTreeMap::new();
    let mut outputs = edits::ToolOutputs::default();
    let mut background_jobs = process_signals::BackgroundJobs::default();
    let mut retained_files = RetainedFiles::default();
    let mut in_flight = BTreeSet::new();
    let mut call_names = Vec::new();
    // Each named call's event and the text its writes would leave in each
    // file, which its result's state confirms or not.
    let mut proposed = std::collections::BTreeMap::<&str, (u32, Written)>::new();
    let mut events = Vec::new();
    for (position, event) in session.events.iter().enumerate() {
        let at = u32::try_from(position).map_err(|_| "the session file has too many events")?;
        events.push(match event {
            SessionEvent::UserPrompt { text } => {
                seen.record(Source::UserPrompt, at, &[text]);
                json!({"event": position, "type": "user_prompt", "text": text})
            }
            SessionEvent::ToolCall {
                id,
                agent,
                tool,
                input,
                state: recorded,
            } => {
                if !in_flight.is_empty() {
                    background_jobs.interrupt();
                }
                background_jobs.retained.retain(|path, _| recorded.can_inherit_replay_file(path));
                let supplied = retained_files.with_retained_files(recorded);
                let state = supplied.as_ref();
                let (mut facts, result) = replay.decide_replayed_call(
                    runtime,
                    (tool, input),
                    state,
                    session_id.as_deref(),
                    id.as_deref().map(|id| (id, agent.as_deref())),
                    &ledgers,
                    all_paused,
                    background_jobs.retained.keys(),
                )?;
                let plan = result.effinterp().map(|analysis| analysis.plan());
                let other_calls_pending = !in_flight.is_empty();
                if let Some(id) = id {
                    if answered.contains(id.as_str()) {
                        in_flight.insert(id.as_str());
                    }
                    let producer = plan.and_then(|plan| names::producer(plan, state, at));
                    calls.insert(id.clone(), (state.cwd.clone(), agent.clone(), producer));
                }
                let world = SuppliedWorld {
                    state: Some(state),
                    log: &replay.log,
                };
                let (edits, written) = plan.map_or_else(Default::default, |plan| {
                    edits::edits(plan, state, &|path| world.prior(path), &outputs)
                });
                // Where each name was first seen, from what came before this
                // call and the call's own input.
                let texts = names::name_sighting_strings(input);
                let texts: Vec<&str> = texts.iter().map(AsRef::as_ref).collect();
                let this_call = seen.hashes(&texts);
                if let Some(plan) = plan {
                    if let Some(observation) = result.observation() {
                        names::export_dependency_lookalikes(
                            plan,
                            &state.cwd,
                            observation,
                            &seen,
                            at,
                            &mut facts["call_facts"],
                        );
                    }
                    archives::export_inline_archives(plan, &mut facts["call_facts"]);
                    decoded_programs::export_decoded_programs(plan, &mut facts["call_facts"]);
                    session_memory::CallFacts::export_mode_changes_before_create(
                        plan, &mut facts["call_facts"],
                        |effect, path| keeps_mode_change_evidence(effect, state, path),
                    );
                    names::export_link_targets(plan, state, &mut facts);
                    names::export_requested_packages(
                        plan,
                        state,
                        result.observation(),
                        &mut facts["call_facts"],
                    );
                }
                // A folder's spellings and the links the state declares below it.
                let listing = |folder: &str| {
                    let entry = state.declared_path(folder)?;
                    let spellings = std::iter::once(entry.resolved).chain(entry.realpath);
                    Some((
                        spellings.map(str::to_owned).collect(),
                        entry.links.to_vec(),
                    ))
                };
                let mut names = plan
                    .map(|plan| {
                        names::names(plan, ctx.home().as_str(), &listing, state.platform())
                    })
                    .unwrap_or_default();
                for name in &mut names {
                    let first_seen = seen.first_seen(&name.terms, at, &this_call);
                    name.first_seen_producer =
                        names::first_seen_producer(first_seen, &name.terms, &seen, &producers);
                    name.first_seen = Some(first_seen);
                }
                let profiles = plan.map(|plan| names::cloud_profiles(plan, state, at, &seen, &this_call, &producers))
                    .unwrap_or_default();
                call_names.push((position, names, profiles));
                let destinations = seen.written_destinations(&written, at);
                let destinations = (!destinations.is_empty()).then(|| json!(destinations));
                let object_store_targets = plan.map(names::object_store_targets).unwrap_or_default();
                let deletes = plan.map(|plan| asks::resolved_deletes(plan, state)).unwrap_or_default();
                let isolated_call = if !other_calls_pending
                    && result.core().verdict() == nah_proto::decision::Verdict::Delegate
                {
                    id.as_deref()
                } else {
                    None
                };
                retained_files.track_retained_files(plan, recorded, state, &deletes, isolated_call, &answered);
                seen.record(Source::ToolCall, at, &texts);
                if result.core().verdict() == nah_proto::decision::Verdict::Delegate {
                    // Text a file already held before the call is not the
                    // call's to write.
                    let written = written
                        .into_iter()
                        .filter(|(path, text)| {
                            !matches!(world.prior(path), edits::Prior::Known(held) if held.contains(text.as_str()))
                        })
                        .collect();
                    match id.as_deref().filter(|id| answered.contains(id)) {
                        Some(id) => {
                            proposed.insert(id, (at, written));
                        }
                        None => seen.missed_output_of(at),
                    }
                }
                let mut value = json!({
                    "event": position,
                    "type": "tool_call",
                    "id": id,
                    "agent": agent,
                    "tool": tool,
                    "facts": facts,
                    "edits": edits,
                    "asks": plan.map(|plan| asks::asks(plan, ctx.home().as_str(), &|file| match world.prior(file) {
                        edits::Prior::Known(text) => Some(text),
                        _ => None,
                    })).unwrap_or_default(),
                });
                if let Some(destinations) = destinations {
                    value["written_destinations"] = destinations;
                }
                if !object_store_targets.is_empty() {
                    value["object_store_targets"] = json!(object_store_targets);
                }
                if !deletes.is_empty() {
                    value["delete_outcomes"] = json!(deletes);
                }
                let aliases_may_apply = plan.is_some_and(|plan| {
                    asks::unmodeled_alias_may_apply(plan, state, &[])
                });
                if let Some(plan) = plan && !aliases_may_apply {
                    background_jobs.export(position, plan, &mut value);
                }
                // The current plan already accounted for the writes before
                // each capture. Only subsequent calls lose the old value.
                if !background_jobs.retained.is_empty() {
                    background_jobs.retained.retain(|path, _| !aliases_may_apply && plan.is_some_and(|plan| {
                        process_signals::stable_file_plan(plan)
                            && !asks::unmodeled_alias_may_apply(plan, state, &deletes)
                            && preserves_replay_file(plan, &deletes, state, path)
                    }));
                }
                if let Some(plan) = plan {
                    scheduled_jobs::export(plan, recorded, &session.events, &events, &mut value);
                    if !aliases_may_apply && !other_calls_pending
                        && let Some(id) = id.as_deref().filter(|id| answered.contains(id))
                        && result.core().verdict() == nah_proto::decision::Verdict::Delegate
                    {
                        background_jobs.start(id, position, plan, recorded);
                    }
                }
                value
            }
            SessionEvent::ToolResult {
                id,
                outcome,
                output,
                state,
            } => {
                in_flight.remove(id.as_str());
                retained_files.settle_retained_files(id, *outcome, state.as_deref());
                let world = SuppliedWorld {
                    state: state.as_deref(),
                    log: &replay.log,
                };
                // The post-call hook's event in Claude Code's shape, which
                // every adapter hands session memory.
                let name = match outcome {
                    ToolResultOutcome::Succeeded | ToolResultOutcome::Ended => "PostToolUse",
                    ToolResultOutcome::Failed => "PostToolUseFailure",
                    ToolResultOutcome::NotRun => "PostToolBatch",
                };
                let (cwd, agent, producer) = calls.get(id).cloned().unwrap_or_default();
                let output_text = output.as_ref().and_then(|value| {
                    value.as_str().or_else(|| value.get("stdout")?.as_str())
                });
                background_jobs.report(id, *outcome, output.as_ref(), position);
                if let Some(state) = state {
                    background_jobs.retained.retain(|path, _| state.can_inherit_replay_file(path));
                }
                if !matches!(outcome, ToolResultOutcome::NotRun) && let Some(text) = output_text {
                    outputs.record(position, text);
                }
                let texts = output.as_ref().map(names::name_sighting_strings);
                match &texts {
                    Some(texts) => {
                        let texts: Vec<&str> = texts.iter().map(AsRef::as_ref).collect();
                        seen.record(Source::ToolOutput, at, &texts);
                        if matches!(outcome, ToolResultOutcome::Succeeded | ToolResultOutcome::Ended)
                            && let Some(producer) = producer
                            && let Some(text) = output_text
                        {
                            seen.attribute_output(at, text);
                            producers.insert(at, producer);
                        }
                    }
                    None if !matches!(outcome, ToolResultOutcome::NotRun) => seen.missed_output_at(at),
                    None => {}
                }
                // What the call wrote counts only where the state after it
                // shows the file holding it, at the call's own event; a
                // proposal nothing confirms stays the call's input.
                if let Some((event, written)) = proposed.remove(id.as_str())
                    && !matches!(outcome, ToolResultOutcome::NotRun)
                {
                    let confirmed: Vec<&str> = written
                        .iter()
                        .filter(|(path, text)| {
                            matches!(world.prior(path), edits::Prior::Known(held) if held.contains(text.as_str()))
                        })
                        .map(|(_, text)| text.as_str())
                        .collect();
                    seen.record(Source::WrittenFile, event, &confirmed);
                }
                let event = json!({
                    "hook_event_name": name,
                    "session_id": session_id,
                    "cwd": cwd,
                    "tool_use_id": id,
                    "agent_id": agent,
                });
                let recorded = if all_paused {
                    Vec::new()
                } else {
                    session_memory::post_call::settle_in(
                        &event, runtime, &ledgers, platform, None, &world,
                    )
                };
                let mut value = json!({
                    "event": position,
                    "type": "tool_result",
                    "id": id,
                    "outcome": outcome,
                });
                if let Some(output) = output {
                    value["output"] = output.clone();
                }
                value["settlement"] = json!({
                    "recorded": recorded,
                    "unobserved": take_unobserved(&replay.log),
                });
                value
            }
        });
    }
    for (position, mut names, mut profiles) in call_names {
        for name in &mut names {
            name.finish(&seen);
        }
        events[position]["names"] = json!(names);
        if !profiles.is_empty() {
            for profile in &mut profiles {
                profile.finish(&seen);
            }
            events[position]["cloud_profiles"] = json!(profiles);
        }
    }
    seen.save().map_err(unavailable)?;
    let export = json!({
        "schema": FACTS_SCHEMA,
        "session": {
            "schema": SESSION_SCHEMA,
            "runtime": runtime.cli_name(),
            "session_id": session_id,
            "from_start": session.from_start,
        },
        "events": events,
    });
    let mut output = serde_json::to_string_pretty(&export)
        .map_err(|error| format!("facts export failed: {error}"))?;
    output.push('\n');
    Ok(output)
}

/// The text a call's writes would leave, each with the file it goes to.
type Written = Vec<(String, String)>;

#[cfg(test)]
mod tests;
