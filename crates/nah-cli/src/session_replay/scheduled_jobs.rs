//! Scheduled execution as modeled by the plan, enriched only by replay state.

use std::{borrow::Cow, cell::OnceCell, collections::BTreeSet};

use nah_effinterp::{DEFERRED_LAUNCH_MODEL, systemd_private_tmp_value, systemd_timer_service};
use nah_proto::ctx::Platform;
use nah_proto::effinterp_proto::{
    Effect, EffectId, ExecutionEdge, ExecutionEdgeKind, ExecutionNode, ExecutionNodeRef, Plan,
    ProvenanceKind, ResourceExpr, ResourceIdentity, Subject,
};
use nah_proto::labels::lexical_path::{join_lexical_path, lexically_normalized};
use nah_proto::observation::PathKind;
use serde::Serialize;
use serde_json::Value;

use crate::supplied_state::ObservationFixture;

use super::session_file::{SessionEvent, ToolResultOutcome};

#[derive(Serialize)]
struct Job<'a> {
    effect: &'a EffectId,
    effect_index: usize,
    execution: ExecutionNodeRef,
    scheduler: &'static str,
    private_tmp_established: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    private_tmp: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    private_tmp_source: Option<String>,
    reads: Vec<FileRead<'a>>,
}

#[derive(Serialize)]
struct FileRead<'a> {
    path: Cow<'a, str>,
    directory: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_write_event: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    created_in_session: Option<bool>,
}

pub(super) fn export(
    plan: &Plan,
    state: &ObservationFixture,
    session: &[SessionEvent],
    exports: &[Value],
    event: &mut Value,
) {
    let graph = &plan.execution_graph;
    let position = exports.len();
    let successes = OnceCell::new();
    let successes = || {
        successes.get_or_init(|| isolated_successes(&session[..session.len().min(position + 2)]))
    };
    let mut jobs = Vec::new();
    for (effect_index, effect) in plan.effects.iter().enumerate() {
        if !effect.realm.is_host() {
            continue;
        }
        let scheduler = match (effect.operation.as_str(), &effect.resource) {
            (
                "system.scheduled_job_write",
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::ScheduledJob { scheduler, .. },
                },
            ) if scheduler == "cron" => "cron",
            (
                "process.exec",
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::Process { executable, .. },
                },
            ) if executable == "systemd-run" => "systemd",
            _ => continue,
        };
        for edge in graph.edges.iter().filter(|edge| {
            if edge.cycle || edge.from != effect.execution {
                return false;
            }
            if scheduler == "cron" {
                return edge.kind == ExecutionEdgeKind::Script;
            }
            edge.kind == ExecutionEdgeKind::ToolModel
                && edge.evidence.iter().any(|reference| {
                    matches!(
                        &plan.provenance[reference.0 as usize].kind,
                        ProvenanceKind::ModelApplication { model } if model == DEFERRED_LAUNCH_MODEL
                    )
                })
        }) {
            let command = &graph.nodes[edge.to.0 as usize];
            let service = (scheduler == "systemd" && state.platform() == Platform::Linux)
                .then(|| Service::new(plan, edge))
                .flatten();
            let mut executions = BTreeSet::from([edge.to]);
            for child in &graph.edges {
                if !child.cycle && executions.contains(&child.from) {
                    executions.insert(child.to);
                }
            }
            let paths: BTreeSet<_> = plan
                .effects
                .iter()
                .filter_map(|read| match &read.resource {
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path },
                    } if read.operation.as_str() == "filesystem.read"
                        && read.realm.is_host()
                        && executions.contains(&read.execution)
                        && path.starts_with('/') =>
                    {
                        if scheduler == "cron"
                            || service.as_ref().is_some_and(|service| service.modeled_cwd)
                        {
                            Some(Cow::Borrowed(path.as_str()))
                        } else if read.execution == edge.to
                            && service
                                .as_ref()
                                .is_some_and(|service| service.reads_host_paths)
                        {
                            direct_service_read(
                                plan,
                                read,
                                command,
                                path,
                                service.as_ref()?.startup_cwd.as_deref(),
                            )
                        } else {
                            None
                        }
                    }
                    _ => None,
                })
                .collect();
            let (private_tmp, private_tmp_source) = service.map_or((None, None), |service| {
                if service.private_tmp.is_some() {
                    return (service.private_tmp, None);
                }
                let configured = service.unit.as_deref().and_then(|unit| {
                    if !standalone_launcher(plan, effect) {
                        return None;
                    }
                    let after = successes()
                        .last()
                        .filter(|result| result.call == position)?
                        .after;
                    unit_private_tmp(unit, state, after)
                });
                configured.map_or((None, None), |(path, setting)| (Some(setting), Some(path)))
            });
            jobs.push(Job {
                effect: &effect.id,
                effect_index,
                execution: edge.to,
                scheduler,
                private_tmp_established: private_tmp.is_some(),
                private_tmp,
                private_tmp_source,
                reads: paths
                    .into_iter()
                    .filter_map(|path| {
                        let (parent, name) = path.rsplit_once('/')?;
                        if name.is_empty() {
                            return None;
                        }
                        let (session_write_event, created_in_session) =
                            earlier_write(&path, successes(), exports);
                        Some(FileRead {
                            directory: if parent.is_empty() { "/" } else { parent }.to_owned(),
                            path,
                            session_write_event,
                            created_in_session,
                        })
                    })
                    .collect(),
            });
        }
    }
    if !jobs.is_empty() {
        event["scheduled_jobs"] = serde_json::json!(jobs);
    }
}

/// Attribute a write only when a successful result observes the same regular
/// file entry and the plan requires an immediate write.
fn earlier_write(
    path: &str,
    successes: &[IsolatedSuccess<'_>],
    exports: &[Value],
) -> (Option<usize>, Option<bool>) {
    let mut latest = None;
    for &IsolatedSuccess {
        call,
        before,
        after,
    } in successes.iter().rev()
    {
        let Some(plan) = exports.get(call).map(|event| &event["facts"]["plan"]) else {
            continue;
        };
        if after.replay_file(path).is_none() {
            continue;
        }
        let Some(effects) = plan["effects"].as_array() else {
            continue;
        };
        let mut writes = effects.iter().filter(|effect| {
            matches!(
                effect["operation"].as_str(),
                Some("filesystem.write" | "filesystem.create")
            ) && effect.get("realm").is_none()
                && effect["resource"]["identity"]["family"] == "fs_path"
                && effect["resource"]["identity"]["path"] == path
        });
        let (Some(write), None) = (writes.next(), writes.next()) else {
            continue;
        };
        // A must-on-success write in a scheduled child applies to that
        // child, whose success the installing call's result cannot attest.
        if write["execution"] != plan["execution_graph"]["entry"]
            || write.get("condition").is_some()
            || !(write["modality"] == "must-on-success"
                || plan["subject"]["kind"] == "tool_call"
                    && plan["subject"]["tool"] == "file.write")
        {
            continue;
        }
        let prior = before.declared_path(path);
        let created = prior.as_ref().is_some_and(|entry| {
            entry.kind == PathKind::Missing
                && entry.resolved == path
                && entry.followed.is_none_or(|followed| followed == path)
        });
        let contents = after.declared_path(path).and_then(|entry| entry.contents);
        let confirms_write = contents.is_some_and(|contents| {
            write["attributes"]["written_content"].as_str() == Some(contents)
        });
        if created || confirms_write {
            latest.get_or_insert(call);
        }
        if created {
            return (latest, Some(true));
        }
    }
    (latest, None)
}

struct IsolatedSuccess<'a> {
    call: usize,
    before: &'a ObservationFixture,
    after: &'a ObservationFixture,
}

/// A result can corroborate state changes only when its call ran without
/// another recorded call between its entry and result, or already pending.
fn isolated_successes(events: &[SessionEvent]) -> Vec<IsolatedSuccess<'_>> {
    let mut pending = BTreeSet::new();
    let mut candidate = None;
    let mut successes = Vec::new();
    for (index, event) in events.iter().enumerate() {
        match event {
            SessionEvent::ToolCall { id, state, .. } => {
                candidate = pending
                    .is_empty()
                    .then_some((index, id.as_deref(), state.as_ref()));
                if !pending.insert(id.as_deref()) {
                    // Duplicate live IDs cannot be matched one-to-one.
                    pending.insert(None);
                }
            }
            SessionEvent::ToolResult {
                id, outcome, state, ..
            } => {
                pending.remove(&Some(id.as_str()));
                if let Some((call, Some(expected), before)) = candidate.take()
                    && expected == id
                    && matches!(outcome, ToolResultOutcome::Succeeded)
                    && let Some(after) = state.as_deref()
                {
                    successes.push(IsolatedSuccess {
                        call,
                        before,
                        after,
                    });
                }
            }
            SessionEvent::UserPrompt { .. } => {}
        }
    }
    successes
}

/// Rebase a direct literal operand only when its provenance and modeled
/// path agree. A different startup cwd can select different nested code.
fn direct_service_read<'a>(
    plan: &Plan,
    read: &Effect,
    command: &ExecutionNode,
    path: &'a str,
    service_cwd: Option<&str>,
) -> Option<Cow<'a, str>> {
    let program = literal(command.argv.first())?;
    if program.contains('/') && !program.starts_with('/') {
        return None;
    }
    read.provenance.iter().find_map(|reference| {
        let argument = &plan.provenance[reference.0 as usize];
        let ProvenanceKind::Argument { index } = argument.kind else {
            return None;
        };
        if !argument.antecedents.iter().any(|reference| {
            matches!(plan.provenance[reference.0 as usize].kind,
                ProvenanceKind::Execution { node } if node == read.execution.0)
        }) {
            return None;
        }
        let operand = literal(command.argv.get(index as usize))?;
        if operand.is_empty()
            || operand.contains(['$', '%'])
            || operand.split('/').any(|part| part == "..")
        {
            return None;
        }
        if operand.starts_with('/') {
            return (lexically_normalized(operand, Platform::Linux) == path)
                .then_some(Cow::Borrowed(path));
        }
        let absolute = |base| {
            lexically_normalized(
                &join_lexical_path(base, operand, Platform::Linux),
                Platform::Linux,
            )
        };
        (absolute(cwd(command)?) == path).then_some(Cow::Owned(absolute(service_cwd?)))
    })
}

fn literal(expression: Option<&ResourceExpr>) -> Option<&str> {
    match expression? {
        ResourceExpr::Literal { value } => Some(value),
        _ => None,
    }
}

fn cwd(node: &ExecutionNode) -> Option<&str> {
    match node.cwd.as_ref()? {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => Some(path),
        _ => None,
    }
}

struct Service {
    unit: Option<String>,
    private_tmp: Option<&'static str>,
    startup_cwd: Option<String>,
    modeled_cwd: bool,
    reads_host_paths: bool,
}

impl Service {
    fn new(plan: &Plan, edge: &ExecutionEdge) -> Option<Self> {
        let options = systemd_timer_service(plan, edge)?;
        let launcher = &plan.execution_graph.nodes[edge.from.0 as usize];
        let command = &plan.execution_graph.nodes[edge.to.0 as usize];
        let working_directory = options.working_directory.as_deref();
        let property_cwd = options.property_cwd.as_deref();
        let modeled = cwd(command).filter(|path| path.starts_with('/'));
        let submitting_cwd = options.same_dir.then(|| cwd(launcher)).flatten();
        let requested_cwd = property_cwd
            .or(working_directory)
            .or(submitting_cwd)
            .or((options.system && !options.same_dir).then_some("/"));
        let startup_cwd = requested_cwd.filter(|path| {
            path.starts_with('/')
                && !path.contains(['$', '%'])
                && working_directory.is_none_or(|explicit| *path == explicit)
                && (!options.same_dir || Some(*path) == submitting_cwd)
        });
        let modeled_cwd = options.reads_host_paths && modeled.is_some() && modeled == startup_cwd;
        Some(Self {
            unit: options.unit,
            private_tmp: options.private_tmp,
            startup_cwd: startup_cwd.map(str::to_owned),
            modeled_cwd,
            reads_host_paths: options.reads_host_paths,
        })
    }
}

/// Only a standalone invocation can corroborate the generated service
/// using its own result snapshot.
fn standalone_launcher(plan: &Plan, effect: &Effect) -> bool {
    if effect.condition.is_some() {
        return false;
    }
    let graph = &plan.execution_graph;
    if effect.execution == graph.entry {
        return matches!(plan.subject, Subject::Exec { .. });
    }
    let Subject::Shell { source, .. } = &graph.nodes[graph.entry.0 as usize].subject else {
        return false;
    };
    let launcher = &graph.nodes[effect.execution.0 as usize];
    launcher
        .source_span
        .and_then(|span| source.get(span.start as usize..span.end as usize))
        == Some(source.trim())
        && graph.edges.iter().any(|edge| {
            edge.from == graph.entry
                && edge.to == effect.execution
                && edge.kind == ExecutionEdgeKind::Launch
        })
}

fn unit_private_tmp(
    unit: &str,
    before: &ObservationFixture,
    after: &ObservationFixture,
) -> Option<(String, &'static str)> {
    let path = format!("/run/systemd/transient/{unit}");
    let entry = before.declared_path(&path)?;
    if entry.kind != PathKind::Missing
        || entry.resolved != path
        || entry.followed.is_some_and(|followed| followed != path)
    {
        return None;
    }
    after.replay_file(&path)?;
    let setting = private_tmp_setting(after.declared_path(&path)?.contents?)?;
    Some((path, setting))
}

fn private_tmp_setting(contents: &str) -> Option<&'static str> {
    let mut service = false;
    let mut setting = None;
    for line in contents.lines().map(str::trim) {
        if line.starts_with(['#', ';']) {
            continue;
        }
        if line.ends_with('\\') {
            return None;
        }
        if line.starts_with('[') {
            service = line == "[Service]";
        }
        if service
            && let Some(("PrivateTmp", value)) = line
                .split_once('=')
                .map(|(key, value)| (key.trim(), value.trim()))
        {
            setting = systemd_private_tmp_value(value);
        }
    }
    setting
}

#[cfg(test)]
mod tests;
