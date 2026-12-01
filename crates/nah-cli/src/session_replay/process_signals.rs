//! Associate signal requests with the runtime PID values and launches the
//! engine proves, including PID bindings established by replayed results.

use std::{cell::OnceCell, collections::BTreeMap};

use nah_effinterp::{
    DETACHED_LAUNCH_MODEL, literal_kill_pid, positive_pid, shell_disowned_commands,
};
use nah_proto::effinterp_proto::{
    AttrValue, BackgroundPidOutput, Effect, ExecutionAssurance, ExecutionEdgeKind, ExecutionNode,
    ExecutionNodeRef, Modality, Plan, ProvenanceKind, ProvenanceRef, ResourceExpr,
    ResourceIdentity, Subject,
};
use serde::Serialize;
use serde_json::{Value, json};

use crate::supplied_state::ObservationFixture;

use super::file_mutations::{disjoint_replay_mutation, mutates_host_files};
use super::session_file::ToolResultOutcome;

#[derive(Default)]
pub(super) struct BackgroundJobs<'a> {
    pending: Option<(&'a str, PendingJobs)>,
    pub(super) retained: BTreeMap<String, Job>,
    reported: BTreeMap<u32, ReportedJob>,
}

#[derive(Clone, Serialize)]
pub(super) struct Job {
    event: usize,
    execution: ExecutionNodeRef,
    argv: Vec<String>,
    unreached_processes: Vec<DetachedProcess>,
}

#[derive(Clone, Serialize)]
struct DetachedProcess {
    execution: ExecutionNodeRef,
    argv: Vec<String>,
    detachment: &'static str,
}

struct ReportedJob {
    job: Job,
    output_event: usize,
}

#[derive(Default)]
struct PendingJobs {
    output: Option<BackgroundPidOutput>,
    launches: BTreeMap<ExecutionNodeRef, Job>,
    files: BTreeMap<String, Job>,
}

impl<'a> BackgroundJobs<'a> {
    pub(super) fn interrupt(&mut self) {
        self.pending = None;
        self.retained.clear();
    }

    pub(super) fn start(
        &mut self,
        id: &'a str,
        event: usize,
        plan: &Plan,
        state: &ObservationFixture,
    ) {
        let mut pending = PendingJobs::default();
        if let Some(output) = &plan.execution_graph.background_pid_output {
            for launch in output
                .parts
                .iter()
                .filter_map(ResourceExpr::background_launch)
            {
                if let Some(job) = launched_job(event, plan, launch) {
                    pending.launches.insert(launch, job);
                }
            }
            pending.output = (!pending.launches.is_empty()).then(|| output.clone());
        }
        if stable_file_plan(plan) {
            for (index, effect) in plan.effects.iter().enumerate() {
                let Some(AttrValue::Int(launch)) = effect.attributes.get("written_background_pid")
                else {
                    continue;
                };
                let ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } = &effect.resource
                else {
                    continue;
                };
                if effect.condition.is_some() || effect.modality != Modality::MustOnSuccess || !effect.realm.is_host()
                    || plan.effects.iter().enumerate().any(|(other, mutation)| {
                        other != index && mutates_host_files(mutation)
                            && !matches!(&mutation.resource, ResourceExpr::Concrete {
                                identity: ResourceIdentity::FsPath { path }
                            } if path == "/dev/null" && mutation.operation.as_str() == "filesystem.write")
                            && !disjoint_replay_mutation(mutation, state, path)
                    })
                {
                    continue;
                }
                if let Ok(launch) = u32::try_from(*launch)
                    && let Some(job) = launched_job(event, plan, ExecutionNodeRef(launch))
                {
                    pending.files.insert(path.clone(), job);
                }
            }
        }
        if pending.output.is_some() || !pending.files.is_empty() {
            self.pending = Some((id, pending));
        }
    }

    pub(super) fn report(
        &mut self,
        id: &str,
        outcome: ToolResultOutcome,
        output: Option<&Value>,
        output_event: usize,
    ) {
        if let Some((call, pending)) = self.pending.take()
            && call == id
            && matches!(
                outcome,
                ToolResultOutcome::Succeeded | ToolResultOutcome::Ended
            )
        {
            if let Some((shape, output)) = pending.output.as_ref().zip(output)
                && let Some(text) = output
                    .get("stdout")
                    .and_then(Value::as_str)
                    .or_else(|| (!shape.requires_stdout).then(|| output.as_str()).flatten())
                && let Some(bindings) = reported_pids(shape, text)
            {
                for (launch, pid) in bindings {
                    if let Some(job) = pending.launches.get(&launch) {
                        self.reported.insert(
                            pid,
                            ReportedJob {
                                job: job.clone(),
                                output_event,
                            },
                        );
                    }
                }
            }
            // A trailing successful command can mask a writer's failure.
            // A result reporting diagnostics cannot confirm the write.
            if matches!(outcome, ToolResultOutcome::Succeeded)
                && output.is_none_or(|value| {
                    value
                        .get("stderr")
                        .and_then(Value::as_str)
                        .or_else(|| value.as_str())
                        .is_none_or(str::is_empty)
                })
            {
                self.retained.extend(pending.files);
            }
        }
    }

    pub(super) fn export(&self, at: usize, plan: &Plan, event: &mut Value) {
        let signals: Vec<_> = plan
            .effects
            .iter()
            .enumerate()
            .filter_map(|(index, effect)| {
                if !effect.realm.is_host()
                    || effect.operation.as_str() != "process.signal"
                    || !is_model(plan, &effect.provenance, "util/kill@v0")
                {
                    return None;
                }
                let mut signal = json!({"effect": effect.id, "effect_index": index});
                signal["background_job"] = if let Some(launch) = effect.resource.background_launch()
                {
                    json!(launched_job(at, plan, launch)?)
                } else if let Some(launch) = effect.resource.selected_background_job() {
                    let mut job = launched_job(at, plan, launch)?;
                    job.unreached_processes.clear();
                    json!(job)
                } else if let Some(path) = effect.resource.captured_file_path() {
                    json!(self.retained.get(path)?)
                } else {
                    let pid = signal_pid(plan, effect)?;
                    let matched = self.reported.get(&pid)?;
                    signal["pid"] = json!(pid);
                    signal["pid_output_event"] = json!(matched.output_event);
                    json!(matched.job)
                };
                Some(signal)
            })
            .collect();
        if !signals.is_empty() {
            event["process_signals"] = json!(signals);
        }
    }
}

pub(super) fn stable_file_plan(plan: &Plan) -> bool {
    plan.boundaries.iter().all(|boundary| {
        boundary.reason == nah_proto::effinterp_proto::BoundaryReason::OBSERVATION_UNAVAILABLE
            && boundary
                .detail
                .as_deref()
                .is_some_and(|detail| detail.starts_with("path identity unobserved:"))
    })
}

fn reported_pids(
    shape: &BackgroundPidOutput,
    output: &str,
) -> Option<BTreeMap<ExecutionNodeRef, u32>> {
    let output = if shape.leading_line {
        output.split_once('\n')?.1
    } else {
        output
    };
    let mut remaining = output.trim();
    let mut found = BTreeMap::new();
    for (index, part) in shape.parts.iter().enumerate() {
        if let ResourceExpr::Literal { value } = part {
            let prefix = if index == 0 {
                value.trim_start()
            } else {
                value.as_str()
            };
            let prefix = if index + 1 == shape.parts.len() {
                prefix.trim_end()
            } else {
                prefix
            };
            remaining = remaining.strip_prefix(prefix)?;
        } else {
            let launch = part.background_launch()?;
            let suffix_digits = match shape.parts.get(index + 1) {
                Some(ResourceExpr::Literal { value }) => {
                    let digits = value.bytes().take_while(u8::is_ascii_digit).count();
                    if digits == value.len() && index + 2 < shape.parts.len() {
                        return None;
                    }
                    digits
                }
                None => 0,
                _ => return None,
            };
            let digits = remaining
                .bytes()
                .take_while(u8::is_ascii_digit)
                .count()
                .checked_sub(suffix_digits)?;
            let pid = positive_pid(&remaining[..digits])?;
            remaining = &remaining[digits..];
            if found
                .insert(launch, pid)
                .is_some_and(|previous| previous != pid)
            {
                return None;
            }
        }
    }
    if !remaining.is_empty()
        || found
            .values()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != found.len()
    {
        return None;
    }
    Some(found)
}

fn launched_job(event: usize, plan: &Plan, execution: ExecutionNodeRef) -> Option<Job> {
    let node = plan.execution_graph.nodes.get(execution.0 as usize)?;
    Some(Job {
        event,
        execution,
        argv: literal_argv(node)?,
        unreached_processes: detached_processes(plan, execution),
    })
}

fn detached_processes(plan: &Plan, job: ExecutionNodeRef) -> Vec<DetachedProcess> {
    let graph = &plan.execution_graph;
    let mut processes = Vec::new();
    for script in graph.edges.iter().filter(|edge| {
        edge.from == job
            && matches!(
                edge.kind,
                ExecutionEdgeKind::Script | ExecutionEdgeKind::Interpreter
            )
    }) {
        let node = &graph.nodes[script.to.0 as usize];
        let Subject::Shell { source, .. } = &node.subject else {
            continue;
        };
        if !node.realm.is_host() || node.assurance != ExecutionAssurance::Exact {
            continue;
        }
        let disowned = OnceCell::new();
        for launch in graph
            .edges
            .iter()
            .filter(|edge| edge.from == script.to && edge.kind == ExecutionEdgeKind::Launch)
        {
            let node = &graph.nodes[launch.to.0 as usize];
            let Some(argv) = literal_argv(node) else {
                continue;
            };
            if !unconditional_exec(plan, launch.to) {
                continue;
            }
            let background = is_model(plan, &launch.evidence, DETACHED_LAUNCH_MODEL);
            let mechanism = if background
                && source.contains("disown")
                && node.source_span.is_some_and(|span| {
                    disowned
                        .get_or_init(|| shell_disowned_commands(source))
                        .contains(&span)
                }) {
                Some("disown")
            } else {
                background.then_some("background")
            };
            let program = argv[0].rsplit('/').next().unwrap_or_default();
            let wrapper = match program {
                "nohup" if background => Some(("coreutils/nohup@v0", "nohup")),
                "setsid" if background || explicitly_forks(&argv[1..]) => {
                    Some(("util-linux/setsid@v0", "setsid"))
                }
                _ => None,
            };
            if let Some((wrapper, detachment)) = wrapper
                && let Some(child) = graph.edges.iter().find(|edge| {
                    edge.from == launch.to
                        && edge.kind == ExecutionEdgeKind::ToolModel
                        && is_model(plan, &edge.evidence, wrapper)
                        && unconditional_exec(plan, edge.to)
                })
                && let Some(argv) = literal_argv(&graph.nodes[child.to.0 as usize])
            {
                processes.push(DetachedProcess {
                    execution: child.to,
                    argv,
                    detachment: mechanism
                        .filter(|&kind| kind == "disown")
                        .unwrap_or(detachment),
                });
            } else if let Some(detachment) = mechanism {
                processes.push(DetachedProcess {
                    execution: launch.to,
                    argv,
                    detachment,
                });
            }
        }
    }
    processes
}

fn unconditional_exec(plan: &Plan, execution: ExecutionNodeRef) -> bool {
    let mut effects = plan.effects.iter().filter(|effect| {
        effect.execution == execution && effect.operation.as_str() == "process.exec"
    });
    matches!((effects.next(), effects.next()), (Some(effect), None) if effect.condition.is_none())
}

fn explicitly_forks(args: &[String]) -> bool {
    args.iter()
        .take_while(|arg| arg.starts_with('-') && arg.as_str() != "--")
        .any(|arg| matches!(arg.as_str(), "-f" | "--fork"))
}

fn literal_argv(node: &ExecutionNode) -> Option<Vec<String>> {
    if !node.realm.is_host() || node.assurance != ExecutionAssurance::Exact || node.argv.is_empty()
    {
        return None;
    }
    node.argv
        .iter()
        .map(|arg| match arg {
            ResourceExpr::Literal { value } => Some(value.clone()),
            _ => None,
        })
        .collect()
}

fn is_model(plan: &Plan, references: &[ProvenanceRef], expected: &str) -> bool {
    references.iter().any(|reference| {
        matches!(
            &plan.provenance[reference.0 as usize].kind,
            ProvenanceKind::ModelApplication { model } if model == expected
        )
    })
}

fn signal_pid(plan: &Plan, effect: &Effect) -> Option<u32> {
    let index = effect.provenance.iter().find_map(|reference| {
        match plan.provenance[reference.0 as usize].kind {
            ProvenanceKind::Argument { index } => Some(index as usize),
            _ => None,
        }
    })?;
    let graph = &plan.execution_graph;
    let shell_launch = graph.edges.iter().any(|edge| {
        edge.to == effect.execution
            && edge.kind == ExecutionEdgeKind::Launch
            && matches!(
                graph.nodes[edge.from.0 as usize].subject,
                Subject::Shell { .. }
            )
    });
    literal_kill_pid(
        &graph.nodes[effect.execution.0 as usize].argv,
        index,
        shell_launch,
    )
}

#[cfg(test)]
mod tests;
