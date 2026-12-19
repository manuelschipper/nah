//! Session memory, in every runtime, since each adapter delivers a
//! post-call event. `dispatch.rs` skips it, and the ledger records nothing,
//! only for a call the adapter marked unfollowed
//! (`runtime::mark_call_unfollowed`, which `Runtime::follows_this_call`
//! reads; Antigravity's adapter marks a call with no id). A call whose
//! pre-call payload names no tool use id is still decided with memory, but
//! no `set_call` ran, so its proposals count as run at once and nothing
//! settles them. A named call whose post-call event never comes counts as
//! run until a later event settles it (a batch), or until, as the oldest
//! past `ledger::MAX_IN_FLIGHT`, it is applied as run.
//!
//! Session memory adds no guards of its own: it gives the existing guards
//! the history of the session through five rules, each reported and
//! switched with the guard that owns the loss.
//!
//! Each rule's id, in `rules.rs`, is what its block's reason and the `nah
//! session` ledger name it by.
//!
//! 1. `flagged-content-run`: content judged unsafe when written is blocked
//!    when it later reaches an interpreter by any route (the guards that
//!    flagged it). When the plan walks the content, it judges `work` in
//!    the context of the current call.
//! 2. `pending-launch`: a launch waiting to run a path blocks flagged
//!    content written there and content no one has read, such as a
//!    download (any unstated content, for a crontab or launch agent entry),
//!    and flagged content placed where something runs it later outside the
//!    session (the flagging guard; `persistence/startup-item-add` for
//!    crontab and launch agent entries). A background launch waits only
//!    while a running process names its file.
//! 3. `secret-label`: a file secret bytes flowed into carries a session
//!    label, propagated to files derived from it: uploading it or staging
//!    it is blocked under `exfiltration/secret-upload`, reading it back
//!    under `secrets/env-files-read`.
//! 4. `fetched-code-run`: code fetched this session (a download, a clone,
//!    an extracted fetched archive, or a copy of one) is blocked when run
//!    (`untrusted-code/remote-script-run-fetched-earlier`, off by default).
//! 5. `repointed-remote-push`: a remote a call pointed at another
//!    repository (`git remote add`, `set-url`, a `remote.<name>.url` write)
//!    is remembered by the local repository that owns it, its name and the
//!    repository it now names, and a later push in that local repository
//!    to it, to a destination the engine could not read, or to the URL it
//!    now names, is blocked (`exfiltration/new-remote-push`). The push's
//!    remote is the one the engine states Git selects (`push_remotes`).
//!    Unsupported: a URL rewrite (`url.<base>.insteadOf`) an earlier call
//!    set; the engine judges one only in the call that sets it.
//!
//! Unsupported: session memory across `--fork-session`. A forked Claude Code
//! session (`--fork-session`, `/branch`, `/fork`) has a session id of its
//! own, so `ledger::session_key` gives it a new, empty ledger: the parent's
//! pending launches, flagged content, fetched code, secret labels and
//! re-pointed remotes stop counting there. Claude Code's hook input does
//! not name the parent: SessionStart marks a fork with `source:
//! "fork"`, but none of its documented fields gives the parent's session id
//! or transcript path, and every tool event names the fork's own (hooks
//! reference, as of 2.1.329). The fork's transcript copies the parent's
//! conversation, but its line format is undocumented, so a tool use id read
//! from it would be a guess. A tool use id can also sit in several ledgers
//! of a fork chain, so it names no one parent.
//!
//! A ledger that cannot be read blocks a delegated call that needs it
//! (`CallFacts::needs_ledger`), and one that cannot be written blocks a
//! delegated call that proposed changes. Both are structural blocks under
//! the rule id `ledger-unavailable`, which only the code names: their reason
//! does not carry it, and the ledger that failed cannot record the block.
//!
//! The pre-call hook decides and proposes what the call leaves behind; the
//! post-call hook keeps what the disk confirms, so a call the user denies, or
//! that fails, stops counting as run, and a download is hashed in its own
//! call. Until it reports, a call's proposals count, since it may be running.
//!
//! Production enters here four ways: each adapter's pre-call handler names
//! the call when its payload carries an id (`set_call`); `dispatch.rs` applies the rules to the decision
//! (`apply_live`) and records a block reached after them (`record_final_block`);
//! and the adapters settle how the call ended with `post_call::settle`.
//! `nah session` prints a ledger (`print_session`).
//! Live work runs on the observation pool, with the primary decision kept
//! by the caller. A block reached before ledger recording is also kept if
//! recording does not answer by the deadline.

mod append_only_memory;
mod facts;
mod flow;
mod judge;
mod ledger;
pub(crate) mod post_call;
mod rules;
pub(crate) mod seen;
pub(crate) mod world;

use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use nah_proto::ctx::{AbsolutePath, Ctx, Platform};
use nah_proto::decision::{BlockCause, DecisionCore, GuardAttribution, GuardContribution, Verdict};
use nah_proto::effinterp_proto::content_digest;
use nah_proto::tool::ToolCallInput;

use crate::live_state::LiveState;
use crate::pipeline::DecisionResult;
use crate::runtime::Runtime;
pub(crate) use append_only_memory::AppendOnlySessionMemory;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) use append_only_memory::carried_session_memory;
pub(crate) use facts::CallFacts;
use judge::Judged;
use ledger::{Change, ContentVerdict, Intent, Outcome, Row};
pub(crate) use ledger::{Record, SessionState};
pub(crate) use rules::Basis;
use world::World;

/// The tool use id of the call this hook process decides, and the subagent
/// that made it (`None` for the main agent).
static CALL: OnceLock<(String, Option<String>)> = OnceLock::new();

/// Records the runtime's ids for the call this process decides, which the
/// post-call hooks name when they report how the call ended.
pub(crate) fn set_call(id: &str, agent: Option<&str>) {
    let _ = CALL.set((id.to_owned(), agent.map(str::to_owned)));
}

/// What session memory decides one call against: the decision context,
/// where the session ledgers are kept, the world it reads, and how a run of
/// written content is decided in that world.
pub(crate) struct Host<'a> {
    pub(crate) ctx: &'a Ctx,
    /// The home whose `.nah/sessions` holds the ledgers: the user's live, a
    /// scratch folder in a replay.
    pub(crate) ledgers: &'a AbsolutePath,
    pub(crate) ledgers_platform: Platform,
    pub(crate) world: &'a dyn World,
    /// Decides the written content as a shell call.
    pub(crate) decide_shell: &'a dyn Fn(&ToolCallInput) -> DecisionResult,
    /// The runtime's ids for the call: its tool use id and the subagent that
    /// made it.
    pub(crate) call: Option<(&'a str, Option<&'a str>)>,
    /// Decision facts published to the live caller before potentially
    /// waiting on the ledger or judging another written state.
    pub(crate) progress: Option<&'a SessionMemoryProgress>,
    /// The account's append-only session memory, with tamper evidence on a
    /// managed install; `None` elsewhere and in a replay.
    pub(crate) append_only_memory: Option<&'a AppendOnlySessionMemory>,
}

/// What a live session check has established before its deadline.
#[derive(Default)]
pub(crate) struct SessionMemoryProgress {
    /// Unset until the complete call facts establish whether memory matters.
    needs_ledger: OnceLock<bool>,
    block_reached: OnceLock<(DecisionCore, Option<&'static str>)>,
}

/// A call's session-memory facts for replay and the rule that blocked it.
#[derive(Default)]
pub(crate) struct Applied {
    pub(crate) facts: Option<CallFacts>,
    /// `None` where the ledger could not be read.
    pub(crate) consulted: Option<rules::Consulted>,
    pub(crate) rule: Option<&'static str>,
    /// What the rule's block rested on beside the ledger, the settings and
    /// the plan's effects; `None` where it cannot say.
    pub(crate) rested_on: Option<Vec<Basis>>,
    pub(crate) recorded: Vec<Record>,
}

/// Applies live session memory before the hook deadline, retaining the
/// original decision independently of the worker. A stalled ledger, host
/// read or judgment cannot take a completed block away from the caller.
pub(crate) fn apply_live(
    input: &ToolCallInput,
    runtime: Runtime,
    state: &LiveState,
    ledgers: &AbsolutePath,
    result: &mut DecisionResult,
    all_paused: bool,
    deadline: Instant,
) -> Applied {
    let skip_memory = all_paused || result.settings().is_none();
    let live_hook = ledgers == state.ctx.account_home();
    let debug_facts =
        cfg!(debug_assertions) && live_hook && std::env::var_os("NAH_DEBUG_FACTS").is_some();
    if skip_memory && !debug_facts {
        return Applied::default();
    }
    let progress = Arc::new(SessionMemoryProgress::default());
    let answer = if Instant::now() < deadline {
        let input = input.clone();
        let state = state.clone();
        let ledgers = ledgers.clone();
        let mut decided = result.clone();
        let worker_progress = Arc::clone(&progress);
        let append_only_memory = live_hook
            .then(|| {
                crate::tamper_evidence::live_append_only_session_memory(
                    &ledgers,
                    state.ctx.platform(),
                )
            })
            .flatten()
            .map(AppendOnlySessionMemory::at);
        nah_observe::observe_within_deadline(deadline, move || {
            let world = world::Live::until(deadline);
            let decide_shell = |input: &ToolCallInput| {
                crate::dispatch::decide_live_for_runtime(input, None, &state, Some(Runtime::Claude))
            };
            let host = Host {
                ctx: &state.ctx,
                ledgers: &ledgers,
                ledgers_platform: state.ctx.platform(),
                world: &world,
                decide_shell: &decide_shell,
                call: if live_hook {
                    CALL.get()
                        .map(|(call, agent)| (call.as_str(), agent.as_deref()))
                } else {
                    None
                },
                progress: Some(&worker_progress),
                append_only_memory: append_only_memory.as_ref(),
            };
            let applied = apply(&input, runtime, &host, &mut decided, all_paused);
            #[cfg(debug_assertions)]
            if debug_facts && !world.expired() {
                crate::session_replay::call_facts::append_debug_facts(|| {
                    crate::session_replay::call_facts::export_call_facts(
                        &decided,
                        &crate::session_replay::call_facts::matched_guard_rules(&decided),
                        &applied,
                        Vec::new(),
                        &Default::default(),
                    )
                });
            }
            (!world.expired()).then_some((decided, applied))
        })
        .flatten()
    } else {
        None
    };
    if let Some((decided, applied)) = answer {
        *result = decided;
        return applied;
    }
    if skip_memory {
        return Applied::default();
    }
    unanswered_session_memory(result, &progress)
}

fn unanswered_session_memory(
    result: &mut DecisionResult,
    progress: &SessionMemoryProgress,
) -> Applied {
    result.push_warning("session memory did not finish within its deadline".into());
    let mut applied = Applied::default();
    if let Some((core, rule)) = progress.block_reached.get() {
        if result.core() != core {
            result.replace_core(core.clone());
        }
        applied.rule = *rule;
    }
    if result.core().verdict() == Verdict::Delegate && progress.needs_ledger.get() != Some(&false) {
        // Like an unavailable ledger, an incomplete session check cannot
        // establish that a call needing memory is safe to run. An
        // unfinished fact projection has not established that no memory
        // is needed.
        replace_with_block(
            result,
            &rules::Block::structural(
                "ledger-unavailable",
                "nah session memory did not finish within its deadline; retry once, then ask the operator".into(),
            ),
        );
        applied.rule = Some("ledger-unavailable");
    }
    applied
}

impl Applied {
    /// The call's facts for a replay's export: what its plan says
    /// (`call_facts`), and the ledger entries the rules used and the records
    /// the call left (`ledger`).
    pub(crate) fn export(&self) -> (serde_json::Value, serde_json::Value) {
        let facts = serde_json::to_value(&self.facts).expect("call facts serialize");
        let ledger = serde_json::json!({ "held": self.consulted, "recorded": self.recorded });
        (facts, ledger)
    }
}

/// One written state and how it judges.
pub(crate) struct JudgedWrite {
    path: String,
    digest: String,
    judged: Judged,
    verdict: ContentVerdict,
}

/// Applies the session rules to one call's decision from `runtime` and
/// records the call. While every guard is paused the session records nothing.
pub(crate) fn apply(
    input: &ToolCallInput,
    runtime: Runtime,
    host: &Host<'_>,
    result: &mut DecisionResult,
    all_paused: bool,
) -> Applied {
    let mut applied = Applied::default();
    if all_paused || host.world.expired() {
        return applied;
    }
    let Some(policy) = result.settings() else {
        return applied;
    };
    let world = host.world;
    let platform = host.ledgers_platform;
    let key = ledger::session_key(runtime.cli_name(), input.session(), input.cwd());
    let path = ledger::log_path(host.ledgers, platform, &key);
    let facts = CallFacts::of_analyses(
        input.tool(),
        input.input(),
        result
            .effinterp_analyses()
            .map(|analysis| (analysis.plan(), analysis.annotations())),
        world,
    );
    if world.expired() {
        return applied;
    }
    if let Some(progress) = host.progress {
        let _ = progress.needs_ledger.set(facts.needs_ledger());
    }
    let delegated = result.core().verdict() == Verdict::Delegate;
    let check_injection = !delegated
        && result.core().policy_attributions().iter().any(|guard| {
            crate::guard_knowledge::knowledge_for_rule(guard.name()).kind
                == nah_proto::decision::RuleKind::Mistake
        });
    // The files the call writes, the only ones the rules ask a launch
    // waits for.
    let written: Vec<&str> = facts
        .writes
        .iter()
        .map(|write| write.path.as_str())
        .chain(facts.opaque.iter().map(|opaque| opaque.path.as_str()))
        .collect();
    // Judging runs a whole decision per written state, so it happens before
    // the ledger is locked, against the state as it stood; a launch recorded
    // in between is met under the lock with the content left unjudged.
    let consulted = std::cell::RefCell::new(rules::Consulted::default());
    let judged = if (delegated || check_injection) && !written.is_empty() {
        let before = ledger::read_state(&path, host.append_only_memory, world)
            .map(|state| {
                state
                    .without_ended_launches(&written, world)
                    .counting_in_flight(world)
            })
            .unwrap_or_default();
        judge_writes(&facts, &before, input.cwd(), host, &consulted)
    } else {
        Vec::new()
    };
    if world.expired() {
        return applied;
    }
    let mut ledger = ledger::Locked::open(&path, host.append_only_memory, world);
    let at = crate::dispatch::current_timestamp_rfc3339();
    let mut rows = Vec::new();
    let mut blocked = None;
    let mut injection = None;
    let mut changes = Vec::new();
    match &mut ledger {
        Ok(ledger) => {
            if ledger.state.session.is_none() {
                let session = ledger::Session {
                    runtime: runtime.cli_name().into(),
                    session_id: input.session().map(str::to_owned),
                    workspace: input.cwd().to_owned(),
                };
                ledger.state.session = Some(session.clone());
                rows.push(Record::Session(session));
            }
            consulted.borrow_mut().in_flight = ledger
                .state
                .in_flight
                .iter()
                .map(|intent| intent.call.clone())
                .collect();
            let memory = ledger
                .state
                .clone()
                .without_ended_launches(&written, world)
                .counting_in_flight(world);
            let mut call = rules::Call {
                memory: &memory,
                facts: &facts,
                judged: &judged,
                policy,
                home: host.ctx.home().as_str(),
                world,
                consulted: &consulted,
                injections_only: !delegated,
            };
            let labelling = call.label_flow();
            if delegated {
                blocked = call.check(&labelling);
                if !world.expired()
                    && let Some(block) = &blocked
                    && let Some(progress) = host.progress
                {
                    let _ = progress
                        .block_reached
                        .set((block_core(result.core(), block), Some(block.rule)));
                }
                if blocked
                    .as_ref()
                    .and_then(|block| block.guard.as_deref())
                    .is_some_and(|guard| {
                        crate::guard_knowledge::knowledge_for_rule(guard).kind
                            == nah_proto::decision::RuleKind::Mistake
                    })
                {
                    call.injections_only = true;
                    injection = call.check(&labelling);
                }
            } else if check_injection {
                injection = call.check(&labelling);
            }
            if delegated && blocked.is_none() {
                for write in &judged {
                    if write.judged == Judged::Flagged {
                        ledger
                            .state
                            .flagged
                            .insert(write.digest.clone(), write.verdict.clone());
                        rows.push(Record::Flagged {
                            path: write.path.clone(),
                            digest: write.digest.clone(),
                            verdict: write.verdict.clone(),
                        });
                    }
                }
                changes = call.changes(&labelling);
            }
        }
        Err(error) if delegated && facts.needs_ledger() => {
            blocked = Some(
                rules::Block::structural(
                    "ledger-unavailable",
                    format!(
                        "nah session memory could not read this session's ledger ({}); this call needed it and was blocked; retry once, then ask the operator",
                        error.code()
                    ),
                )
                .resting_on(Vec::new()),
            );
        }
        Err(_) => {}
    }
    if let Some(block) = &blocked {
        replace_with_block(result, block);
    }
    if let Some(block) = injection
        && let Some(guard) = &block.guard
    {
        let guard = GuardAttribution::shipped(guard).expect("the session rule has a guard");
        let detail = format!("session memory: {}", block.rule);
        result.replace_core(result.core().with_additional_block(guard, &detail));
        blocked = Some(block);
    }
    if !world.expired()
        && result.core().verdict() == Verdict::Block
        && let Some(progress) = host.progress
    {
        let _ = progress.block_reached.set((
            result.core().clone(),
            blocked.as_ref().map(|block| block.rule),
        ));
    }
    if result.core().verdict() == Verdict::Block {
        rows.push(Record::Blocked {
            rule: blocked.as_ref().map(|block| block.rule.to_owned()),
            guards: blocking_guards(result.core()),
            resources: facts.resources.clone(),
        });
    } else if !changes.is_empty() {
        rows.push(Record::Proposed {
            call: host.call.map(|(call, _)| call.to_owned()),
            changes: changes.clone(),
        });
    }
    let consequential = !changes.is_empty();
    applied.rule = blocked.as_ref().map(|block| block.rule);
    applied.rested_on = blocked.as_ref().and_then(|block| block.rested_on.clone());
    let rows: Vec<Row> = rows
        .into_iter()
        .map(|record| Row {
            at: at.clone(),
            record,
        })
        .collect();
    if world.expired() {
        return applied;
    }
    let recorded = match &mut ledger {
        Ok(ledger) => {
            match host.call {
                // The post-call hook confirms what the call left.
                Some((call, agent)) if consequential => ledger.state.in_flight.push(Intent {
                    call: call.to_owned(),
                    agent: agent.map(str::to_owned),
                    background: facts.background,
                    // A patch writes its files one at a time, so one that
                    // fails may leave earlier files written, as a shell
                    // command may: the disk says which.
                    file_tool: facts.tool != "Bash" && facts.tool != "apply_patch",
                    changes,
                }),
                // No hook will report: the call counts as having run.
                _ => {
                    for change in &changes {
                        ledger.state.apply(change, world);
                    }
                }
            }
            // A call that leaves nothing keeps the state file as it is.
            if rows.is_empty() && !consequential {
                Ok(())
            } else {
                ledger.record(&rows, world)
            }
        }
        Err(error) => Err(*error),
    };
    if let Err(error) = recorded {
        result.push_warning(format!("session ledger write failed: {}", error.code()));
        if consequential && result.core().verdict() == Verdict::Delegate {
            replace_with_block(
                result,
                &rules::Block::structural(
                    "ledger-unavailable",
                    format!(
                        "nah session memory could not record this call in the session's ledger ({}); this call was blocked; retry once, then ask the operator",
                        error.code()
                    ),
                ),
            );
        }
    }
    if let Ok(ledger) = &ledger
        && let Some(failure) = &ledger.append_only_failure
    {
        result.push_warning(format!(
            "{}session memory: {failure}",
            crate::tamper_evidence::TAMPER_EVIDENCE_DIAGNOSTIC_PREFIX
        ));
    }
    applied.recorded = rows.into_iter().map(|row| row.record).collect();
    applied.consulted = ledger.is_ok().then(|| consulted.into_inner());
    applied.facts = Some(facts);
    applied
}

/// Records a block applied by the failure policy. The ledger drops the
/// blocked call's proposed changes.
pub(crate) fn record_final_block(
    ctx: &nah_proto::ctx::Ctx,
    input: &ToolCallInput,
    runtime: Runtime,
    result: &DecisionResult,
    all_paused: bool,
    deadline: Instant,
) {
    if result.settings().is_none()
        || all_paused
        || result.core().verdict() != Verdict::Block
        || Instant::now() >= deadline
    {
        return;
    }
    let ctx = ctx.clone();
    let input = input.clone();
    let result = result.clone();
    let _ = nah_observe::observe_within_deadline(deadline, move || {
        let world = world::Live::until(deadline);
        record_final_block_in(&ctx, &input, runtime, &result, &world);
    });
}

fn record_final_block_in(
    ctx: &nah_proto::ctx::Ctx,
    input: &ToolCallInput,
    runtime: Runtime,
    result: &DecisionResult,
    world: &dyn World,
) {
    if world.expired() {
        return;
    }
    let key = ledger::session_key(runtime.cli_name(), input.session(), input.cwd());
    let append_only_memory =
        crate::tamper_evidence::live_append_only_session_memory(ctx.account_home(), ctx.platform())
            .map(AppendOnlySessionMemory::at);
    let Ok(mut ledger) = ledger::Locked::open(
        &ledger::log_path(ctx.account_home(), ctx.platform(), &key),
        append_only_memory.as_ref(),
        world,
    ) else {
        return;
    };
    let facts = CallFacts::of_analyses(
        input.tool(),
        input.input(),
        result
            .effinterp_analyses()
            .map(|analysis| (analysis.plan(), analysis.annotations())),
        world,
    );
    let at = crate::dispatch::current_timestamp_rfc3339();
    let mut rows = vec![Row {
        at: at.clone(),
        record: Record::Blocked {
            rule: None,
            guards: blocking_guards(result.core()),
            resources: facts.resources,
        },
    }];
    if let Some((call, _)) = CALL.get()
        && let Some(position) = ledger
            .state
            .in_flight
            .iter()
            .position(|intent| intent.call == *call)
    {
        ledger.state.in_flight.remove(position);
        rows.push(Row {
            at,
            record: Record::Settled {
                call: call.clone(),
                outcome: Outcome::NotRun,
                kept: Vec::new(),
            },
        });
    }
    let _ = ledger.record(&rows, world);
}

/// One judgment per state the call's writes leave a file in, in order, so a
/// launch that runs the file between two writes meets every state. A file a
/// pending launch waits for is judged as the launching program runs it, and
/// a copy onto one, or into a place something runs later, is judged by the
/// bytes of its source.
fn judge_writes(
    facts: &CallFacts,
    before: &SessionState,
    cwd: &str,
    host: &Host<'_>,
    consulted: &std::cell::RefCell<rules::Consulted>,
) -> Vec<JudgedWrite> {
    let world = host.world;
    let home = host.ctx.home().as_str();
    let sourced = profile_sources(home, world);
    let launcher = |path: &str| {
        before
            .pending
            .get(path)
            .inspect(|pending| {
                consulted
                    .borrow_mut()
                    .pending
                    .insert(path.to_owned(), (*pending).clone());
            })
            .map(|pending| pending.via.as_str())
            .or_else(|| {
                facts
                    .launches
                    .iter()
                    .find(|(launched, _, _)| launched == path)
                    .map(|(_, via, _)| via.as_str())
            })
            .or_else(|| sourced.contains(path).then_some("source"))
    };
    let copies = facts.opaque.iter().filter_map(|opaque| {
        if launcher(&opaque.path).is_none() && !runs_later(&opaque.path, home, world) {
            return None;
        }
        let source = opaque.source.as_deref()?;
        let content = world.text(source).ok()?;
        Some((opaque.path.as_str(), content, Some(source)))
    });
    let mut judged: Vec<JudgedWrite> = Vec::new();
    for (path, content, source) in facts
        .writes
        .iter()
        .map(|write| (write.path.as_str(), write.content.clone(), None))
        .chain(copies)
    {
        if world.expired() {
            break;
        }
        let digest = content_digest(content.as_bytes());
        if judged
            .iter()
            .rev()
            .find(|known| known.path == path)
            .is_some_and(|known| known.digest == digest)
        {
            continue;
        }
        let mut judgment = judge::judge_written_content(path, &content, launcher(path), cwd, host);
        // A copy keeps what its bytes were judged to be, though its
        // destination's name says nothing, or something else, about how it
        // runs.
        if let Some(source) = source
            && judgment.judged != Judged::Flagged
        {
            let known = match before.flagged.get(&digest) {
                Some(verdict) => {
                    consulted
                        .borrow_mut()
                        .flagged
                        .insert(digest.clone(), verdict.clone());
                    judge::Judgment {
                        judged: Judged::Flagged,
                        verdict: verdict.clone(),
                    }
                }
                None => judge::judge_written_content(source, &content, None, cwd, host),
            };
            if known.judged != Judged::Unjudged {
                judgment = known;
            }
        }
        judged.push(JudgedWrite {
            path: path.to_owned(),
            digest,
            judged: judgment.judged,
            verdict: judgment.verdict,
        });
    }
    judged
}

/// The guards a blocked decision reports, leading one first: the `self`
/// rule its reason leads with, which self-protection names before any
/// shipped rule that matched too, then its shipped rules; `structural` when
/// it names neither.
fn blocking_guards(core: &DecisionCore) -> Vec<String> {
    let reason = core.reason();
    let lead = nah_proto::decision::led_by_self_rule(reason)
        .then(|| reason.split_once(':').map(|(rule, _)| rule.to_owned()))
        .flatten();
    let guards: Vec<String> = lead
        .into_iter()
        .chain(
            core.policy_attributions()
                .iter()
                .map(|attribution| attribution.name().to_owned()),
        )
        .collect();
    if guards.is_empty() {
        return vec!["structural".to_owned()];
    }
    guards
}

fn replace_with_block(result: &mut DecisionResult, block: &rules::Block) {
    result.replace_core(block_core(result.core(), block));
}

fn block_core(core: &DecisionCore, block: &rules::Block) -> DecisionCore {
    let coverage = core.coverage();
    match (&block.guard, &block.self_rule) {
        (Some(guard), _) => GuardAttribution::shipped(guard)
            .and_then(|guard| GuardContribution::new(guard, &block.reason))
            .and_then(|contribution| {
                DecisionCore::new_with_coverage(coverage, Verdict::Block, vec![contribution])
            }),
        (None, Some(rule)) => DecisionCore::structural_block_keeping(
            coverage,
            Verdict::Block,
            &[rule.as_str()],
            &block.reason,
            vec![],
        ),
        (None, None) => DecisionCore::structural_block_with_coverage(
            coverage,
            BlockCause::SessionMemory,
            None,
            &block.reason,
        ),
    }
    .expect("a session memory reason is valid decision text")
}

/// The last component of `path`, split at either separator. Every session
/// memory module uses this one.
fn base_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Whether `path` is `folder` or lies under it.
fn within(path: &str, folder: &str) -> bool {
    path.strip_prefix(folder)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// `nah session`: prints one session's ledger, by default the one written
/// most recently.
pub(crate) fn print_session(session_id: Option<&str>) -> Result<String, String> {
    use clap::ValueEnum;
    let platform = crate::live_state::host_platform();
    let home = crate::live_state::account_home(platform)?;
    let path = match session_id {
        // The runtime whose session has this ID, or the first one's.
        Some(id) => {
            let paths = Runtime::value_variants()
                .iter()
                .map(|runtime| {
                    ledger::log_path(
                        &home,
                        platform,
                        &ledger::session_key(runtime.cli_name(), Some(id), ""),
                    )
                })
                .collect::<Vec<_>>();
            paths
                .iter()
                .find(|path| path.exists())
                .unwrap_or(&paths[0])
                .clone()
        }
        None => std::fs::read_dir(ledger::sessions_directory(&home, platform))
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "jsonl"))
            .max_by_key(|entry| entry.metadata().and_then(|meta| meta.modified()).ok())
            .map(|entry| entry.path())
            .ok_or("no session ledger is recorded")?,
    };
    let rows = ledger::read_log(&path)
        .map_err(|error| format!("session ledger unavailable: {}", error.code()))?;
    if rows.is_empty() {
        return Err("no session ledger is recorded for that session".into());
    }
    let short = |digest: &str| digest[..digest.len().min(19)].to_owned();
    let change = |change: &Change| match change {
        Change::Wrote { path, digest } => format!("wrote {path} {}", short(digest)),
        Change::Launch {
            path,
            via,
            scheduled,
        } => format!(
            "launch {path} via {via}{}",
            if *scheduled { " (scheduled)" } else { "" }
        ),
        Change::Label { path, .. } => format!("label {path}"),
        Change::Unlabel { path, .. } => format!("unlabel {path}"),
        Change::Fetched {
            path,
            source,
            tree,
            pattern,
            ..
        } => format!(
            "fetched {path} by {source}{}",
            if *tree {
                " (folder)"
            } else if *pattern {
                " (one file the pattern names)"
            } else {
                ""
            }
        ),
        Change::RepointedRemote {
            worktree,
            remote,
            repository,
            ..
        } => format!(
            "repointed remote {remote} of {worktree} to {}",
            repository.as_deref().unwrap_or("an unread URL")
        ),
    };
    let mut out = format!("ledger: {}\n", path.display());
    for row in rows {
        let lines: Vec<String> = match row.record {
            Record::Session(session) => vec![format!(
                "session {} {} in {}",
                session.runtime,
                session.session_id.as_deref().unwrap_or("(no session id)"),
                session.workspace
            )],
            Record::Flagged {
                path,
                digest,
                verdict,
            } => vec![format!(
                "flagged {path} {} ({})",
                short(&digest),
                verdict.guards.join(", ")
            )],
            Record::Proposed { call, changes } => changes
                .iter()
                .map(|proposed| {
                    format!(
                        "proposed {}{}",
                        change(proposed),
                        call.as_deref()
                            .map(|call| format!(" [{call}]"))
                            .unwrap_or_default()
                    )
                })
                .collect(),
            Record::Settled {
                call,
                outcome,
                kept,
            } => std::iter::once(format!(
                "settled [{call}] {}",
                match outcome {
                    Outcome::Succeeded => "succeeded",
                    Outcome::Failed => "failed",
                    Outcome::NotRun => "not run",
                    Outcome::Ended => "ended",
                }
            ))
            .chain(kept.iter().map(|kept| format!("  kept {}", change(kept))))
            .collect(),
            Record::Blocked {
                rule,
                guards,
                resources,
            } => vec![format!(
                "blocked{} by {}{}",
                rule.map(|rule| format!(" ({rule})")).unwrap_or_default(),
                guards.join(", "),
                if resources.is_empty() {
                    String::new()
                } else {
                    format!(" on {}", resources.join(" "))
                }
            )],
        };
        for line in lines {
            out.push_str(&format!("{}  {line}\n", row.at));
        }
    }
    Ok(out)
}

/// The run-later places a flagged write is blocked from: folders on the
/// hook's `PATH`, git hook folders, and files a shell profile sources.
fn runs_later(path: &str, home: &str, world: &dyn World) -> bool {
    if path.contains("/.git/hooks/") {
        return true;
    }
    let parent = path.rsplit_once('/').map_or("", |(parent, _)| parent);
    if world.env("PATH").is_some_and(|paths| {
        paths
            .split(':')
            .filter(|folder| folder.starts_with('/'))
            .any(|folder| world.canonical(folder) == parent)
    }) {
        return true;
    }
    profile_sources(home, world).contains(path)
}

/// The files the user's shell profiles source by an absolute or `~` path.
fn profile_sources(home: &str, world: &dyn World) -> BTreeSet<String> {
    const PROFILES: [&str; 7] = [
        ".bashrc",
        ".bash_profile",
        ".profile",
        ".zshrc",
        ".zshenv",
        ".zprofile",
        ".zlogin",
    ];
    PROFILES
        .iter()
        .filter_map(|profile| world.text(&format!("{home}/{profile}")).ok())
        .flat_map(|text| {
            text.lines()
                .filter_map(|line| {
                    let line = line.trim();
                    let rest = line
                        .strip_prefix("source ")
                        .or_else(|| line.strip_prefix(". "))?;
                    let word = rest.split_whitespace().next()?.trim_matches(['"', '\'']);
                    let word = word
                        .strip_prefix("~/")
                        .or_else(|| word.strip_prefix("$HOME/"))
                        .map(|rest| format!("{home}/{rest}"))
                        .unwrap_or_else(|| word.to_owned());
                    word.starts_with('/').then(|| world.canonical(&word))
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nah_proto::ctx::{GuardSettings, SchemaVersion};

    // An expired session check must retain an established block and must
    // not turn an irrelevant, otherwise delegated call into a block. A
    // required or unfinished ledger assessment remains fail-closed.
    #[test]
    fn session_memory_deadline_preserves_reached_decisions() {
        let directory = tempfile::tempdir().unwrap();
        let platform = crate::live_state::host_platform();
        let home = AbsolutePath::new(platform, directory.path().to_string_lossy()).unwrap();
        let ctx = Ctx::new(platform, home.clone(), GuardSettings::default()).unwrap();
        let state = LiveState {
            ctx,
            nap: None,
            shipped_state_error: None,
            custom_advice: Default::default(),
            warnings: Vec::new(),
            import_reports: Vec::new(),
        };
        let input = ToolCallInput::new(
            SchemaVersion::V1,
            "Bash",
            serde_json::json!({"command": "echo ok"}),
            home.as_str(),
            None,
        )
        .unwrap();
        let mut decided = crate::pipeline::decide_with(&input, &state.ctx, |request| {
            nah_observe::fulfill_with_git_timeout(request, nah_observe::TEST_GIT_TIMEOUT)
                .map_err(|error| error.to_string())
        });
        assert!(decided.settings().is_some());
        assert_eq!(decided.core().verdict(), Verdict::Delegate);

        // Publish the requirement through the real fact projection, not a
        // hard-coded classification of this harmless call.
        let progress = SessionMemoryProgress::default();
        let world = world::Live::until(crate::pipeline::session_memory_deadline());
        let host = Host {
            ctx: &state.ctx,
            ledgers: &home,
            ledgers_platform: platform,
            world: &world,
            decide_shell: &|_| panic!("a plain echo writes no content to judge"),
            call: None,
            progress: Some(&progress),
            append_only_memory: None,
        };
        let mut checked = decided.clone();
        apply(&input, Runtime::Claude, &host, &mut checked, false);
        assert_eq!(progress.needs_ledger.get(), Some(&false));
        let mut unanswered = decided.clone();
        let applied = unanswered_session_memory(&mut unanswered, &progress);
        assert_eq!(unanswered.core(), decided.core());
        assert!(applied.rule.is_none());

        for needs_ledger in [Some(true), None] {
            let progress = SessionMemoryProgress::default();
            if let Some(needs_ledger) = needs_ledger {
                progress.needs_ledger.set(needs_ledger).unwrap();
            }
            let mut unanswered = decided.clone();
            let applied = unanswered_session_memory(&mut unanswered, &progress);
            assert_eq!(unanswered.core().verdict(), Verdict::Block);
            assert_eq!(applied.rule, Some("ledger-unavailable"));
        }
        let guard = GuardAttribution::shipped("machine/home-folder-modify").unwrap();
        let contribution = GuardContribution::new(guard, "previously decided").unwrap();
        let core = DecisionCore::new_with_coverage(
            decided.core().coverage(),
            Verdict::Block,
            vec![contribution],
        )
        .unwrap();
        decided.replace_core(core.clone());

        // A concurrent hook can hold the ledger longer than the time left
        // for this hook to answer. The worker may wait, but the caller may not.
        let key = ledger::session_key(Runtime::Claude.cli_name(), input.session(), input.cwd());
        let path = ledger::log_path(&home, platform, &key);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let locked = std::fs::File::create(&path).unwrap();
        locked.lock().unwrap();
        let applied = apply_live(
            &input,
            Runtime::Claude,
            &state,
            &home,
            &mut decided,
            false,
            Instant::now() + std::time::Duration::from_millis(50),
        );
        assert_eq!(decided.core(), &core);
        assert!(applied.rule.is_none());
        assert!(
            decided
                .warnings()
                .iter()
                .any(|warning| warning.contains("session memory") && warning.contains("deadline"))
        );
        assert_eq!(locked.metadata().unwrap().len(), 0);
    }
}
