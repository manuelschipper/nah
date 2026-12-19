use std::collections::{BTreeMap, BTreeSet};

use effinterp_proto::{CoverageLevel, Domain, ExecutionNodeRef, ProvenanceRef};

use super::PlanBuilder;

/// Saved builder state for a speculative walk (e.g. measuring a case arm's
/// budget demand). Every plan vector is append-only during a walk, so a
/// rollback truncates them; the small merge maps are cloned outright.
pub(crate) struct BuilderCheckpoint {
    waited: bool,
    outcome: effinterp_proto::AnalysisOutcome,
    command_walk_cuts: Vec<effinterp_proto::CommandWalkCut>,
    effects: usize,
    execution_nodes: usize,
    execution_edges: usize,
    background_waits: usize,
    execution_stack: usize,
    execution_saturated: BTreeSet<ExecutionNodeRef>,
    effect_id_subjects: BTreeSet<ExecutionNodeRef>,
    provenance: usize,
    boundaries: usize,
    coverage: BTreeMap<Domain, CoverageLevel>,
    saturated: BTreeMap<&'static str, bool>,
    realm_stack: usize,
    accounted_effect_bytes: u64,
    condition_stack: usize,
    condition_overflow: usize,
    flow_stages: usize,
    flow_edges: usize,
    flow_coverage: CoverageLevel,
    pending_flow_stages: usize,
    pending_flow_edges: usize,
    pending_flow_keep: BTreeSet<u32>,
    environment_value_producers: BTreeMap<ProvenanceRef, Vec<crate::flow::FlowRef>>,
    argument_source_values: BTreeMap<ProvenanceRef, Vec<crate::nest::SourceValueProducer>>,
    launch_argument_source_values:
        BTreeMap<ExecutionNodeRef, Vec<Vec<crate::nest::SourceValueProducer>>>,
    program_environment_output_executions: BTreeMap<u32, ExecutionNodeRef>,
    stdin_arguments: usize,
    channel_arguments: usize,
    stdout_paths: usize,
    launch_names: usize,
    printed_texts: usize,
    transfer_bindings: usize,
    pub(super) source_writes: usize,
    source_hazards: usize,
    git_config_writes: usize,
    git_config_hazards: usize,
    script_reads: usize,
    code_reads: usize,
    argument_rejections: usize,
    rejected_arguments: usize,
    control: crate::control_flow::ControlCheckpoint,
}

impl PlanBuilder {
    /// Snapshot for a speculative walk; undo it with
    /// [`PlanBuilder::rollback`]. Refs handed out after the checkpoint become
    /// dangling on rollback, so the caller must not retain any.
    pub(crate) fn checkpoint(&self) -> BuilderCheckpoint {
        BuilderCheckpoint {
            waited: self.waited,
            outcome: self.analysis.outcome,
            command_walk_cuts: self.analysis.command_walk_cuts.clone(),
            effects: self.effects.len(),
            execution_nodes: self.execution_nodes.len(),
            execution_edges: self.execution_edges.len(),
            background_waits: self.background_waits.len(),
            execution_stack: self.execution_stack.len(),
            execution_saturated: self.execution_saturated.clone(),
            effect_id_subjects: self.effect_id_subjects.clone(),
            provenance: self.provenance.len(),
            boundaries: self.boundaries.len(),
            coverage: self.coverage.clone(),
            saturated: self.saturated.clone(),
            realm_stack: self.realm_stack.len(),
            accounted_effect_bytes: self.accounted_effect_bytes,
            condition_stack: self.condition_stack.len(),
            condition_overflow: self.condition_overflow,
            flow_stages: self.flow_stages.len(),
            flow_edges: self.flow_edges.len(),
            flow_coverage: self.flow_coverage,
            pending_flow_stages: self.pending_flow_stages.len(),
            pending_flow_edges: self.pending_flow_edges.len(),
            pending_flow_keep: self.pending_flow_keep.clone(),
            environment_value_producers: self.environment_value_producers.clone(),
            argument_source_values: self.argument_source_values.clone(),
            launch_argument_source_values: self.launch_argument_source_values.clone(),
            program_environment_output_executions: self
                .program_environment_output_executions
                .clone(),
            stdin_arguments: self.stdin_arguments.len(),
            channel_arguments: self.channel_arguments.len(),
            stdout_paths: self.stdout_paths.len(),
            launch_names: self.launch_names.len(),
            printed_texts: self.printed_texts.len(),
            transfer_bindings: self.transfer_bindings.len(),
            source_writes: self.source_writes.len(),
            source_hazards: self.source_hazards.len(),
            git_config_writes: self.git_config_writes.len(),
            git_config_hazards: self.git_config_hazards.len(),
            script_reads: self.script_reads.len(),
            code_reads: self.code_reads.len(),
            argument_rejections: self.argument_rejections.len(),
            rejected_arguments: self.rejected_arguments.len(),
            control: self.control.checkpoint(),
        }
    }

    pub(crate) fn rollback(&mut self, cp: BuilderCheckpoint) {
        self.budget.forget_shared_path_searches();
        self.budget
            .release_bytes(self.accounted_effect_bytes - cp.accounted_effect_bytes);
        self.accounted_effect_bytes = cp.accounted_effect_bytes;
        self.effects.truncate(cp.effects);
        self.bind_mount_effect_sources
            .retain(|(projected, source)| *projected < cp.effects && *source < cp.effects);
        self.alias_reading_slots
            .retain(|slots| slots.end as usize <= cp.effects);
        self.stdin_consumers.retain(|at| *at <= cp.effects);
        if let Some(slots) = &mut self.effects_printing_to_launch_stdout {
            slots.retain(|slot| (*slot as usize) < cp.effects);
        }
        self.execution_nodes.truncate(cp.execution_nodes);
        self.analysis
            .command_walk_cuts
            .retain(|cut| (cut.execution.0 as usize) < cp.execution_nodes);
        self.execution_source_authorship
            .truncate(cp.execution_nodes);
        self.js_evaluations
            .retain(|execution, _| (execution.0 as usize) < cp.execution_nodes);
        // Each removed edge is the last one recorded into its execution.
        for edge in self.execution_edges[cp.execution_edges..].iter().rev() {
            if !edge.cycle
                && let Some(launchers) = self.execution_launchers.get_mut(&edge.to)
            {
                launchers.pop();
            }
        }
        self.execution_edges.truncate(cp.execution_edges);
        self.background_waits.truncate(cp.background_waits);
        self.execution_stack.truncate(cp.execution_stack);
        self.runtime_shells
            .retain(|node, _| (node.0 as usize) < cp.execution_nodes);
        self.readings_without
            .retain(|node, _| (node.0 as usize) < cp.execution_nodes);
        self.file_stdin
            .retain(|node| (node.0 as usize) < cp.execution_nodes);
        self.execution_saturated = cp.execution_saturated;
        self.effect_id_subjects = cp.effect_id_subjects;
        self.provenance.truncate(cp.provenance);
        self.request_computations
            .retain(|r| (r.0 as usize) < cp.provenance);
        self.provenance_memo
            .retain(|_, r| (r.0 as usize) < cp.provenance);
        self.delayed_launch = self
            .delayed_launch
            .filter(|r| (r.0 as usize) < cp.provenance);
        self.waited = cp.waited;
        self.boundaries.truncate(cp.boundaries);
        self.coverage = cp.coverage;
        self.saturated = cp.saturated;
        self.realm_stack.truncate(cp.realm_stack);
        self.condition_stack.truncate(cp.condition_stack);
        self.condition_reservations.truncate(cp.condition_stack);
        self.condition_overflow = cp.condition_overflow;
        self.flow_stages.truncate(cp.flow_stages);
        self.flow_edges.truncate(cp.flow_edges);
        self.flow_coverage = cp.flow_coverage;
        self.pending_flow_stages.truncate(cp.pending_flow_stages);
        self.pending_flow_edges.truncate(cp.pending_flow_edges);
        self.pending_flow_keep = cp.pending_flow_keep;
        self.environment_value_producers = cp.environment_value_producers;
        self.argument_source_values = cp.argument_source_values;
        self.launch_argument_source_values = cp.launch_argument_source_values;
        self.program_environment_output_executions = cp.program_environment_output_executions;
        self.stdin_arguments.truncate(cp.stdin_arguments);
        self.channel_arguments.truncate(cp.channel_arguments);
        self.stdout_paths.truncate(cp.stdout_paths);
        self.launch_names.truncate(cp.launch_names);
        self.printed_texts.truncate(cp.printed_texts);
        self.transfer_bindings.truncate(cp.transfer_bindings);
        self.link_making_effects.borrow_mut().clear();
        self.link_free_effects.set(0);
        self.source_writes.truncate(cp.source_writes);
        self.source_hazards.truncate(cp.source_hazards);
        self.git_config_writes.truncate(cp.git_config_writes);
        self.git_config_hazards.truncate(cp.git_config_hazards);
        self.script_reads.truncate(cp.script_reads);
        self.code_reads.truncate(cp.code_reads);
        self.argument_rejections.truncate(cp.argument_rejections);
        self.rejected_arguments.truncate(cp.rejected_arguments);
        self.control.rollback(cp.control);
    }
}

impl PlanBuilder {
    /// [`PlanBuilder::rollback`], and also restore the analysis outcome: a
    /// refusal the abandoned walk reached no longer stands. Speculative
    /// probes keep theirs, because the walk they measure meets it again.
    pub(crate) fn rollback_with_outcome(&mut self, mut cp: BuilderCheckpoint) {
        self.analysis.outcome = cp.outcome;
        self.analysis.command_walk_cuts = std::mem::take(&mut cp.command_walk_cuts);
        self.rollback(cp);
    }
}
