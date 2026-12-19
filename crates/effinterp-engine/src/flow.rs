//! Plan dataflow and causality. Shell pipelines first record effect and port
//! bindings after ordered descriptor redirections. The causality graph then
//! projects execution, stage and resource evidence from the whole plan.
//! Consumers decide what those causal edges mean.

mod bind_mount_aliases;
mod causal_graph;
mod command_bindings;
mod descriptor_redirections;
mod effect_occurrences;
mod execution_causality;
mod fifo_transfers;
mod http_request_bindings;
mod pipeline_edges;
mod pipeline_stages;
mod program_input;
mod resource_transfer_edges;
mod resource_transitions;
mod stage_causality;
mod stdin_arguments;
mod value_flows;

use std::collections::HashMap;

use effinterp_proto::{
    Boundary, BoundaryReason, ByteSpan, CausalAssurance, CausalCardinality, CausalityGraph, Effect,
    ExecutionNodeRef, ExecutionRealm, Modality, OccurrenceKind, Port, ProvenanceRef, ResourceExpr,
};

use crate::builder::PlanBuilder;
use crate::models::ModelCausalBinding;
use crate::resource_transfer::TransferBinding;
use crate::word::Word;

use bind_mount_aliases::add_bind_mount_aliases;
use causal_graph::{
    CausalGraphBuilder, causal_budget_saturation, normalize_causal_edges, occurrence_origin,
};
use command_bindings::{command_bindings, echo_printf_has_producers, environment_stdout_stage};
use descriptor_redirections::{
    DescriptorDestination, descriptor_redirection_bindings, resolve_descriptor_redirections,
};
use effect_occurrences::record_effect_occurrences;
use execution_causality::{
    add_execution_source_and_launch_edges, add_spawn_interpretation_edges,
    record_execution_occurrences,
};
use fifo_transfers::add_fifo_transfers;
use http_request_bindings::http_request_needs_stage;
use pipeline_edges::wire_pipeline_edges;
use pipeline_stages::{pipeline_has_pending_flows, register_pipeline_stages};
use resource_transfer_edges::add_resource_transfer_edges;
use resource_transitions::add_resource_transitions;
use stage_causality::add_stage_causality;

pub(crate) use command_bindings::{environment_stdout_effect, stdout_producer_bindings};
pub(crate) use descriptor_redirections::{
    Descriptor, DupTarget, RedirRole, Redirection, StdoutDestination, descriptor_channel,
    descriptor_open, descriptor_stream, restore_descriptors, stdin_file_read, stdout_destination,
    stdout_is_parent_stdout, stdout_is_redirected,
};
pub(crate) use http_request_bindings::http_request_client;
pub(crate) use stdin_arguments::{channel_writers, settle_stdin_arguments};
pub(crate) use value_flows::{ValueFlowStageWriter, effects_to_stdout, observe_shell_values};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct FlowRef {
    pub stage: u32,
    pub port: Port,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct FlowReason(pub String);

pub(crate) const ARGUMENT_OBSERVATION: &str = "argument observation";

impl FlowReason {
    pub(crate) fn new(reason: impl Into<String>) -> Self {
        Self(reason.into())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Flow {
    pub assurance: effinterp_proto::CausalAssurance,
    pub from: FlowRef,
    pub to: FlowRef,
    pub reason: FlowReason,
    pub provenance: Vec<ProvenanceRef>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BindEnd {
    Port(Port),
    Effect(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PortBinding {
    pub assurance: effinterp_proto::CausalAssurance,
    pub from: BindEnd,
    pub to: BindEnd,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FlowStage {
    pub execution: Option<ExecutionNodeRef>,
    pub effects: Vec<u32>,
    pub bindings: Vec<PortBinding>,
    pub provenance: Vec<ProvenanceRef>,
}

/// One command stage handed to the flow builder. Effect ranges are captured
/// around the stage's analysis; shell stages also carry source provenance.
#[derive(Clone)]
pub(crate) struct StageSpec {
    pub name: Option<String>,
    pub words: Vec<Word>,
    /// Pending value producers carried by each argv word.
    pub argument_producers: Vec<Vec<FlowRef>>,
    /// Whether the corresponding argv word is a lone unquoted command
    /// substitution whose resource selection may span several fields.
    pub unquoted_substitutions: Vec<bool>,
    pub execution: Option<ExecutionNodeRef>,
    pub stdin_value: bool,
    pub effect_start: u32,
    pub effect_end: u32,
    pub redirs: Vec<Redirection>,
    pub inherited_redirs: Vec<Redirection>,
    /// Shell-resolved descriptor paths, paired with the descriptor in this stage.
    pub descriptor_operands: Vec<(ResourceExpr, Descriptor)>,
    pub span_node: Option<ProvenanceRef>,
    pub model_bindings: Vec<ModelCausalBinding>,
    /// The argv its model was also read without rejected words, with the
    /// written position of each word it kept (`exec::rejected_words`).
    pub reading: Option<(Vec<Word>, Vec<u32>)>,
    /// The resource selection the command prints, as its model declares it
    /// for a substitution that captures stdout.
    pub stdout_selections: Vec<ModelCausalBinding>,
    /// Each program the stage launched, when it launched more than one, as
    /// a head naming a choice of programs does (`"$d/cat"` after a branch
    /// chose `d`). Empty otherwise: `execution`, `name`, `words` and
    /// `model_bindings` then describe the one program.
    pub launches: Vec<StageLaunch>,
}

/// The program a stage runs, by the name its flow bindings follow: a system
/// standard program directory path (`/usr/bin/curl`) selects its model by
/// basename.
pub(crate) fn stage_program_name(
    head: &Word,
    dialect: effinterp_proto::OsDialect,
) -> Option<String> {
    let path = head.as_literal()?;
    Some(
        if crate::exec::established_program(&Word::literal(path), dialect) {
            path.rsplit('/').next().unwrap_or(path).to_string()
        } else {
            path.to_string()
        },
    )
}

/// Whether the stage's program is `program` for a binding that raises its
/// flows: by its established name, or by the name its execution's word
/// fixes, as a path outside the system program directories names it
/// (`/opt/homebrew/bin/tee`, `"$TOOLS/echo"`). A danger reading only:
/// what excuses keys on `StageSpec::name`, which only an established program
/// gives.
pub(crate) fn stage_runs_program(builder: &PlanBuilder, spec: &StageSpec, program: &str) -> bool {
    spec.name.as_deref() == Some(program)
        || spec
            .execution
            .and_then(|execution| builder.launch_name(execution))
            == Some(program)
}

/// One program of a stage that launched several (`StageSpec::launches`):
/// what its own argv and model bind, judged as if it were the stage's only
/// program.
#[derive(Clone)]
pub(crate) struct StageLaunch {
    pub execution: ExecutionNodeRef,
    pub name: Option<String>,
    pub words: Vec<Word>,
    pub model_bindings: Vec<ModelCausalBinding>,
}

impl StageSpec {
    /// The stage as each program it launched: itself when it launched one,
    /// otherwise one view per launch whose program, words, model bindings
    /// and execution are that launch's own. A launch's effects are the run
    /// of the stage's effects up to its last; the first also keeps those
    /// that ran before any launch, as a stage with one program does.
    pub(crate) fn launch_views(&self, builder: &PlanBuilder) -> Vec<std::borrow::Cow<'_, Self>> {
        if self.launches.len() < 2 {
            return vec![std::borrow::Cow::Borrowed(self)];
        }
        let mut start = self.effect_start;
        let count = self.launches.len();
        // Each view is one launch: clone the stage's own fields once, not
        // every launch's words once per launch.
        let stage = Self {
            launches: Vec::new(),
            ..self.clone()
        };
        self.launches
            .iter()
            .enumerate()
            .map(|(index, launch)| {
                let end = if index + 1 == count {
                    self.effect_end
                } else {
                    (self.effect_start..self.effect_end)
                        .rev()
                        .find(|effect| {
                            builder
                                .effect_execution(*effect as usize)
                                .is_some_and(|owner| {
                                    builder.execution_is_within(launch.execution, owner)
                                })
                        })
                        .map_or(start, |last| (last + 1).max(start))
                };
                let view = Self {
                    name: launch.name.clone(),
                    words: launch.words.clone(),
                    execution: Some(launch.execution),
                    effect_start: start,
                    effect_end: end,
                    model_bindings: launch.model_bindings.clone(),
                    reading: None,
                    ..stage.clone()
                };
                start = end;
                std::borrow::Cow::Owned(view)
            })
            .collect()
    }
}

/// Build the flow graph for one multi-stage pipeline and record it on the
/// builder. Stages are registered in position order; pipe edges are emitted
/// only after each stage's ordered redirections are applied.
pub(crate) fn build_pipeline(builder: &mut PlanBuilder, stages: Vec<StageSpec>) {
    let n = stages.len();
    let has_pending_flows = pipeline_has_pending_flows(builder, &stages);
    let fd_tables: Vec<HashMap<Descriptor, DescriptorDestination>> = stages
        .iter()
        .enumerate()
        .map(|(i, s)| resolve_descriptor_redirections(i, n, &s.inherited_redirs, &s.redirs))
        .collect();

    let stage_ids = register_pipeline_stages(builder, &stages, &fd_tables, has_pending_flows);
    wire_pipeline_edges(builder, &stages, &fd_tables, &stage_ids, has_pending_flows);
}

/// Single commands need a stage only when their internal data path matters,
/// for any program the command launched.
pub(crate) fn needs_single_stage(builder: &PlanBuilder, spec: &StageSpec) -> bool {
    spec.launch_views(builder)
        .iter()
        .any(|view| launch_needs_single_stage(builder, view))
}

fn launch_needs_single_stage(builder: &PlanBuilder, spec: &StageSpec) -> bool {
    let has = |operation| {
        (spec.effect_start..spec.effect_end).any(|index| {
            effect_is_within_stage_execution(builder, spec, index)
                && builder.effect_operation(index as usize) == Some(operation)
        })
    };
    let request_values = http_request_needs_stage(builder, spec);
    environment_stdout_stage(builder, spec)
        || spec
            .argument_producers
            .iter()
            .zip(&spec.unquoted_substitutions)
            .any(|(producers, unquoted)| *unquoted && !producers.is_empty())
        || spec
            .redirs
            .iter()
            .chain(&spec.inherited_redirs)
            .any(|redir| {
                redir.read_effect.is_some()
                    || redir.write_effect.is_some()
                    || matches!(redir.role, RedirRole::Channel { .. })
            })
        || spec.stdin_value
        || request_values
        || echo_printf_has_producers(builder, spec)
        || !command_bindings(builder, spec).is_empty()
        || has("process.code_execution")
        || has("network.download") && has("filesystem.write")
}

/// Register the internal bindings of a root exec without reclassifying its
/// declared stdin source as an interactive shell stage. `provenance` is the
/// scope this invocation came from, so the stage's stream occurrences stay
/// explained on a causal path through them.
pub(crate) fn build_root_exec_stage(
    builder: &mut PlanBuilder,
    spec: StageSpec,
    provenance: Vec<ProvenanceRef>,
) {
    let mut bindings = command_bindings(builder, &spec);
    let descriptors = resolve_descriptor_redirections(0, 1, &spec.inherited_redirs, &spec.redirs);
    bindings.extend(descriptor_redirection_bindings(
        builder,
        &descriptors,
        spec.words.is_empty(),
    ));
    builder.flow_stage(FlowStage {
        execution: spec.execution,
        effects: (spec.effect_start..spec.effect_end).collect(),
        bindings,
        provenance,
    });
}

/// Assemble causality in occurrence order, then canonicalize edges and report saturated limits.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_causality(
    subject: &effinterp_proto::Subject,
    effects: &[Effect],
    execution_graph: &effinterp_proto::ExecutionGraph,
    provenance: &[effinterp_proto::ProvenanceNode],
    boundaries: &[Boundary],
    stages: &[FlowStage],
    stage_edges: &[Flow],
    transfer_bindings: &[TransferBinding],
    budget: &crate::nest::Budget,
    path_platform: effinterp_proto::PathPlatform,
    mut coverage: effinterp_proto::CoverageLevel,
    max_nodes: usize,
    max_edges: usize,
    max_depth: usize,
    max_pairs: usize,
) -> effinterp_proto::Causality {
    let mut graph = CausalGraphBuilder::new(subject, provenance, max_nodes, max_edges);
    let mut execution_occurrences =
        record_execution_occurrences(&mut graph, subject, execution_graph, effects, provenance);
    let effect_occurrences = record_effect_occurrences(
        &mut graph,
        subject,
        execution_graph,
        &execution_occurrences,
        effects,
        boundaries,
    );
    add_stage_causality(
        &mut graph,
        subject,
        execution_graph,
        &mut execution_occurrences,
        effects,
        &effect_occurrences,
        stages,
        stage_edges,
    );

    let effect_nodes = &effect_occurrences.effect_nodes;
    add_spawn_interpretation_edges(&mut graph, effects, effect_nodes);
    add_fifo_transfers(
        &mut graph,
        effects,
        execution_graph,
        provenance,
        boundaries,
        effect_nodes,
        transfer_bindings,
        path_platform,
    );
    add_resource_transitions(
        &mut graph,
        effects,
        provenance,
        execution_graph,
        effect_nodes,
        transfer_bindings,
        stages,
        budget,
        path_platform,
    );
    add_resource_transfer_edges(&mut graph, effects, effect_nodes, transfer_bindings);
    add_execution_source_and_launch_edges(
        &mut graph,
        execution_graph,
        &execution_occurrences,
        effects,
        effect_nodes,
    );
    add_bind_mount_aliases(&mut graph, effects, effect_nodes);

    if graph.saturated_conditions {
        coverage = effinterp_proto::CoverageLevel::Partial;
        let old_limit = graph.max_nodes;
        graph.max_nodes = usize::MAX;
        graph.add_occurrence(
            occurrence_origin(subject, execution_graph, None),
            ByteSpan { start: 0, end: 0 },
            "boundary:condition_widened".to_string(),
            OccurrenceKind::Boundary {
                reason: BoundaryReason::LIMIT_SATURATED,
                limit: Some("max_causal_condition".to_string()),
                detail: Some("causal condition composition widened".to_string()),
            },
            None,
            ExecutionRealm::Host,
            Modality::May,
            None,
            Vec::new(),
        );
        graph.nodes.last_mut().unwrap().cardinality = CausalCardinality::WIDENED;
        graph.max_nodes = old_limit;
    }
    if graph.saturated_nodes || graph.saturated_edges {
        coverage = effinterp_proto::CoverageLevel::Partial;
        let detail = match (graph.saturated_nodes, graph.saturated_edges) {
            (true, true) => "causality node and edge limits saturated",
            (true, false) => "causality node limit saturated",
            (false, true) => "causality edge limit saturated",
            (false, false) => unreachable!(),
        };
        let old_limit = graph.max_nodes;
        graph.max_nodes = usize::MAX;
        graph.add_occurrence(
            occurrence_origin(subject, execution_graph, None),
            ByteSpan { start: 0, end: 0 },
            "boundary:causality_widened".to_string(),
            OccurrenceKind::Boundary {
                reason: BoundaryReason::LIMIT_SATURATED,
                limit: Some(effinterp_proto::CAUSAL_GRAPH_LIMIT.to_string()),
                detail: Some(detail.to_string()),
            },
            None,
            ExecutionRealm::Host,
            Modality::May,
            None,
            Vec::new(),
        );
        graph.nodes.last_mut().unwrap().cardinality = CausalCardinality::WIDENED;
        graph.max_nodes = old_limit;
    }

    graph.edges = normalize_causal_edges(graph.edges);
    let (depth_saturated, pairs_saturated) =
        causal_budget_saturation(&graph.nodes, &graph.edges, max_depth, max_pairs);
    for (saturated, semantic_kind, limit, detail) in [
        (
            depth_saturated,
            "boundary:causal_depth_widened",
            "max_causal_depth",
            "causal path depth widened",
        ),
        (
            pairs_saturated,
            "boundary:causal_pairs_widened",
            "max_causal_pairs",
            "reachable resource pair set widened",
        ),
    ] {
        if !saturated {
            continue;
        }
        coverage = effinterp_proto::CoverageLevel::Partial;
        let old_limit = graph.max_nodes;
        graph.max_nodes = usize::MAX;
        graph.add_occurrence(
            occurrence_origin(subject, execution_graph, None),
            ByteSpan { start: 0, end: 0 },
            semantic_kind.to_string(),
            OccurrenceKind::Boundary {
                reason: BoundaryReason::LIMIT_SATURATED,
                limit: Some(limit.to_string()),
                detail: Some(detail.to_string()),
            },
            None,
            ExecutionRealm::Host,
            Modality::May,
            None,
            Vec::new(),
        );
        graph.nodes.last_mut().unwrap().cardinality = CausalCardinality::WIDENED;
        graph.max_nodes = old_limit;
    }
    effinterp_proto::Causality {
        graph: Some(CausalityGraph {
            nodes: graph.nodes,
            edges: graph.edges,
        }),
        coverage: effinterp_proto::CoverageClaim {
            level: coverage,
            gaps: Vec::new(),
        },
    }
}

fn effect_is_within_stage_execution(builder: &PlanBuilder, spec: &StageSpec, index: u32) -> bool {
    let (Some(root), Some(candidate)) = (spec.execution, builder.effect_execution(index as usize))
    else {
        return false;
    };
    builder.execution_is_within(root, candidate)
}

fn effect_is_owned_by_execution(
    builder: &PlanBuilder,
    execution: Option<ExecutionNodeRef>,
    index: u32,
) -> bool {
    execution.is_some_and(|execution| builder.effect_execution(index as usize) == Some(execution))
}

/// A stage may launch separately in different directories. The stage's own
/// source span is the leading evidence of every direct launch.
pub(crate) fn stage_executions(builder: &PlanBuilder, spec: &StageSpec) -> Vec<ExecutionNodeRef> {
    if let Some(execution) = spec.execution {
        return vec![execution];
    }
    let Some(span) = spec.span_node else {
        return Vec::new();
    };
    let mut executions = Vec::new();
    for effect in spec.effect_start..spec.effect_end {
        if let Some(execution) = builder.effect_execution(effect as usize)
            && !executions.contains(&execution)
            && builder.execution_at(execution).is_some_and(|node| {
                matches!(node.subject, effinterp_proto::Subject::Exec { .. })
                    && node.evidence.first() == Some(&span)
            })
        {
            executions.push(execution);
        }
    }
    executions
}

fn port_binding(from: BindEnd, to: BindEnd, assurance: CausalAssurance) -> PortBinding {
    PortBinding {
        assurance,
        from,
        to,
    }
}

fn port_to_port_binding(from: Port, to: Port, assurance: CausalAssurance) -> PortBinding {
    PortBinding {
        assurance,
        from: BindEnd::Port(from),
        to: BindEnd::Port(to),
    }
}

/// The concrete filesystem path an effect names, if it names one exactly.
fn effect_fs_path(effect: &Effect) -> Option<&str> {
    concrete_path(&effect.resource)
}

/// Whether `member` lies strictly inside the directory `directory`.
fn fs_path_contains(directory: &str, member: &str) -> bool {
    let directory = directory.strip_suffix('/').unwrap_or(directory);
    member
        .strip_prefix(directory)
        .is_some_and(|rest| rest.starts_with('/') && rest.len() > 1)
}

fn concrete_path(resource: &ResourceExpr) -> Option<&str> {
    match resource {
        ResourceExpr::Concrete {
            identity: effinterp_proto::ResourceIdentity::FsPath { path },
        } => Some(path),
        _ => None,
    }
}
