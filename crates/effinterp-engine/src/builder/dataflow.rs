use std::collections::BTreeSet;

use std::ops::Range;

use effinterp_proto::{
    Effect, ExecutionNodeRef, ExecutionStream, ProvenanceRef, ResourceExpr, ResourceIdentity,
    Subject,
};

use super::PlanBuilder;
use crate::flow::{Flow, FlowStage};

impl PlanBuilder {
    pub(crate) fn record_wget_option_order(&mut self, order: crate::models::WgetOptionOrder) {
        self.wget_option_orders
            .insert(self.current_execution(), order);
    }

    pub(crate) fn wget_option_order(
        &self,
        execution: Option<ExecutionNodeRef>,
    ) -> Option<crate::models::WgetOptionOrder> {
        execution
            .and_then(|execution| self.wget_option_orders.get(&execution))
            .copied()
    }

    /// The program prints this variable to its stdout. A shell still has to
    /// follow that stream through redirections and captures.
    pub(crate) fn mark_program_environment_output(&mut self, read: u32) {
        if matches!(
            self.effect_resource(read as usize),
            Some(ResourceExpr::Concrete {
                identity: ResourceIdentity::EnvironmentVariable { .. },
            })
        ) {
            if self.current_execution() == ExecutionNodeRef(0) {
                self.set_effect_string_attribute(read as usize, "output", "stdout");
            } else {
                self.note_program_environment_output(read);
            }
        }
    }

    /// This environment read reaches the program's own stdout before shell routing.
    pub(crate) fn note_program_environment_output(&mut self, read: u32) {
        self.set_effect_string_attribute(read as usize, "output", "program_stdout");
        self.program_environment_output_executions
            .insert(read, self.current_execution());
    }

    /// Environment reads printed to the stdout inherited by `execution`.
    /// Its caller still decides where that stream goes.
    pub(crate) fn inherited_program_environment_output(
        &self,
        execution: ExecutionNodeRef,
        effects: Range<usize>,
    ) -> impl Iterator<Item = usize> + '_ {
        effects
            .map(|read| read as u32)
            .chain(self.program_environment_output_executions.keys().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|read| read as usize)
            .filter(move |&read| {
                self.effect_string_attribute(read, "output") == Some("program_stdout")
                    && self
                        .program_environment_output_executions
                        .get(&(read as u32))
                        .copied()
                        .or_else(|| self.effect_execution(read))
                        .is_some_and(|owner| {
                            self.execution_inherits_output(
                                execution,
                                owner,
                                ExecutionStream::Stdout,
                            )
                        })
            })
    }

    /// Route a Windows shell command's inherited stdout. Nested shells leave
    /// forwarded reads for their caller to route through its own redirections.
    pub(crate) fn route_program_environment_output(&mut self, start: usize, forwards: bool) {
        let output = match (forwards, self.current_execution()) {
            (true, ExecutionNodeRef(0)) => "stdout",
            (true, _) => return,
            (false, _) => "none",
        };
        let reads: Vec<_> = self
            .inherited_program_environment_output(
                self.current_execution(),
                start..self.effects_len(),
            )
            .collect();
        for read in reads {
            self.set_effect_string_attribute(read, "output", output);
        }
    }

    /// Record that the command model being applied consumes its standard
    /// input as program input.
    pub(crate) fn note_stdin_consumed(&mut self) {
        self.stdin_consumers.push(self.effects.len());
    }

    /// Whether a model applied after effect `start` and up to `end`, one
    /// stage's range, consumes standard input.
    pub(crate) fn stdin_consumed_within(&self, start: u32, end: u32) -> bool {
        self.stdin_consumers
            .iter()
            .any(|at| (start as usize) < *at && *at <= end as usize)
    }

    pub(crate) fn effect_has_flow_input(&self, index: u32) -> bool {
        self.flow_stages.iter().any(|stage| {
            stage
                .bindings
                .iter()
                .any(|binding| binding.to == crate::flow::BindEnd::Effect(index))
        })
    }

    /// Record an internal stage occurrence within the causal node budget.
    pub(crate) fn flow_stage(&mut self, stage: FlowStage) -> Option<u32> {
        if self.flow_stages.len() as u64 >= self.limits.max_causal_nodes {
            self.note_causality_saturated("max_causal_nodes");
            return None;
        }
        self.flow_stages.push(stage);
        Some((self.flow_stages.len() - 1) as u32)
    }

    /// Record an internal binding within the causal edge budget.
    pub(crate) fn flow_edge(&mut self, edge: Flow) {
        if self.flow_edges.len() as u64 >= self.limits.max_causal_edges {
            self.note_causality_saturated("max_causal_edges");
            return;
        }
        self.flow_edges.push(edge);
    }

    /// Buffer a deferred def-use flow stage, returning its pending id. Pending
    /// stages materialize in `finish` only when a pending edge references
    /// them or [`PlanBuilder::keep_pending_flow_stage`] pins them, so a
    /// producer with no consumer leaves the graph untouched.
    pub(crate) fn pending_flow_stage(&mut self, stage: FlowStage) -> usize {
        self.pending_flow_stages.push(stage);
        self.pending_flow_stages.len() - 1
    }

    /// The effects a deferred producer stage carries, so a consumer that
    /// holds only the producer's [`crate::flow::FlowRef`] can describe what
    /// the value it supplies discloses.
    pub(crate) fn pending_flow_stage_effects(&self, stage: u32) -> &[u32] {
        self.pending_flow_stages
            .get(stage as usize)
            .map_or(&[], |stage| stage.effects.as_slice())
    }

    /// The pending value produced by an environment read. Frontends use it
    /// when they expand a value before handing an argv word to another
    /// frontend, so an inline program assembled from that word keeps the
    /// read as its byte source.
    pub(crate) fn environment_read_value_producer(
        &mut self,
        effect: u32,
        provenance: ProvenanceRef,
    ) -> crate::flow::FlowRef {
        use crate::flow::{BindEnd, FlowRef, FlowStage, PortBinding};
        use effinterp_proto::Port;

        let stage = self.pending_flow_stage(FlowStage {
            execution: None,
            effects: vec![effect],
            bindings: vec![PortBinding {
                assurance: effinterp_proto::CausalAssurance::Exact,
                from: BindEnd::Effect(effect),
                to: BindEnd::Port(Port::Value),
            }],
            provenance: vec![provenance],
        });
        FlowRef {
            stage: stage as u32,
            port: Port::Value,
        }
    }

    /// Exact value ranges carried by argv provenance into nested source.
    pub(crate) fn nested_source_value_producers(
        &self,
        provenance: &[ProvenanceRef],
    ) -> Vec<crate::nest::SourceValueProducer> {
        provenance
            .iter()
            .filter_map(|node| self.argument_source_values.get(node))
            .flatten()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Whether an environment value producer came from an execution outside
    /// the one now consuming nested source text.
    pub(crate) fn environment_value_producer_crosses_execution(
        &self,
        producer: &crate::flow::FlowRef,
        execution: ExecutionNodeRef,
    ) -> bool {
        producer.port == effinterp_proto::Port::Value
            && self
                .pending_flow_stage_effects(producer.stage)
                .iter()
                .any(|effect| {
                    self.effect_operation(*effect as usize) == Some("environment.read")
                        && self.effect_execution(*effect as usize) != Some(execution)
                })
    }

    /// Carry an exact resource selection emitted on stdout into the effect
    /// attributed to the unquoted substitution that supplied its operand.
    /// The shell still leaves the argv word unresolved because field splitting
    /// may yield any number of fields; only the modeled set identity moves.
    pub(crate) fn apply_exact_argument_selection(
        &mut self,
        producers: &[crate::flow::FlowRef],
        effects: std::ops::Range<u32>,
        argument: u32,
    ) {
        let candidates = producers
            .iter()
            .filter(|producer| producer.port == effinterp_proto::Port::Stdout)
            .filter_map(|producer| self.pending_flow_stages.get(producer.stage as usize))
            .flat_map(|stage| &stage.bindings)
            .filter_map(|binding| {
                (binding.assurance == effinterp_proto::CausalAssurance::Exact
                    && binding.to == crate::flow::BindEnd::Port(effinterp_proto::Port::Stdout))
                .then_some(match binding.from {
                    crate::flow::BindEnd::Effect(effect) => Some(effect),
                    crate::flow::BindEnd::Port(_) => None,
                })
                .flatten()
            })
            .collect::<BTreeSet<_>>();
        let mut candidates = candidates.into_iter();
        let Some(source) = candidates.next() else {
            return;
        };
        if candidates.next().is_some() {
            return;
        }
        self.apply_argument_selection(source, effects, argument);
    }

    pub(crate) fn record_stdout_paths(&mut self, paths: crate::models::PrintedPaths) {
        self.stdout_paths.push((self.current_execution(), paths));
    }

    pub(crate) fn stdout_path_record_count(&self) -> usize {
        self.stdout_paths.len()
    }

    /// The printed paths recorded since record `from`, when exactly one
    /// producer recorded any: what a loop reading that walk's output binds.
    pub(crate) fn sole_stdout_paths_since(
        &self,
        from: usize,
    ) -> Option<&crate::models::PrintedPaths> {
        match self.stdout_paths.get(from..)? {
            [(_, paths)] => Some(paths),
            _ => None,
        }
    }

    /// Forward one observed PATH candidate's output under its launch
    /// condition. A different executable can still write an unknown stream.
    pub(crate) fn forward_possible_stdout_paths(&mut self, from: usize) {
        if let [(_, paths)] = &self.stdout_paths[from..] {
            let mut paths = paths.clone();
            paths.condition = self.current_condition();
            self.record_stdout_paths(paths);
        }
    }

    /// Record that the process the current code runs in writes exactly
    /// `text` to its stdout. The text belongs to the nearest launched
    /// process on the execution stack, whose stdout a pipe or a command
    /// substitution reads, not to the source node the frontend walks.
    pub(crate) fn record_printed_text(&mut self, text: String) {
        let Some(process) = self.execution_stack.iter().rev().copied().find(|node| {
            matches!(
                self.execution_nodes[node.0 as usize].subject,
                Subject::Exec { .. }
            )
        }) else {
            return;
        };
        self.printed_texts.push((process, text, None));
    }

    /// Record a cache directory only on the invocation whose program
    /// selection and effective settings established it.
    pub(crate) fn record_cache_directory(&mut self, program: &str, text: String) {
        let execution = self.current_execution();
        if self.execution_is_exact(execution)
            && matches!(
                self.execution_nodes[execution.0 as usize].subject,
                Subject::Exec { .. }
            )
        {
            self.printed_texts
                .push((execution, text, Some(program.to_owned())));
        }
    }

    /// The exact text the process `execution` writes to its stdout.
    pub(crate) fn printed_text(
        &self,
        execution: ExecutionNodeRef,
        cache_program: Option<&str>,
    ) -> Option<&str> {
        let mut texts = self
            .printed_texts
            .iter()
            .filter(|(owner, _, _)| *owner == execution);
        let (_, text, cache) = texts.next()?;
        let Some(program) = cache else {
            return Some(text.as_str());
        };
        let streams = &self.execution_at(execution)?.streams;
        if cache_program != Some(program.as_str())
            || (streams.stdout.is_some() && streams.stdout == streams.stderr)
        {
            return None;
        }
        texts.next().is_none().then_some(text.as_str())
    }

    /// The exact text the one process within `root` records. For a cache
    /// query, the original substitution must name that direct launch and
    /// its stdout must still reach the capture.
    pub(crate) fn printed_text_within(
        &self,
        root: ExecutionNodeRef,
        cache_program: Option<&str>,
    ) -> Option<&str> {
        let mut within = self
            .printed_texts
            .iter()
            .filter(|(owner, _, _)| self.execution_is_within(root, *owner));
        let (owner, text, cache) = within.next()?;
        if within.next().is_some() {
            return None;
        }
        if let Some(program) = cache {
            let streams = &self.execution_at(*owner)?.streams;
            if cache_program != Some(program.as_str())
                || self
                    .execution_launchers
                    .get(owner)
                    .is_none_or(|launchers| launchers.as_slice() != [root])
                || streams.stdout == streams.stderr
                || !streams.stdout.as_ref().is_some_and(|stream| {
                    stream.node == root && stream.stream == effinterp_proto::ExecutionStream::Stdout
                })
            {
                return None;
            }
        }
        Some(text.as_str())
    }

    pub(crate) fn stdout_paths(
        &self,
        execution: ExecutionNodeRef,
    ) -> Option<&crate::models::PrintedPaths> {
        self.stdout_paths
            .iter()
            .find_map(|(owner, paths)| (*owner == execution).then_some(paths))
    }

    /// Record that the effects in `effects` belong to a command whose argv
    /// index `argument` xargs fills from its stdin.
    pub(crate) fn record_stdin_argument(&mut self, effects: std::ops::Range<u32>, argument: u32) {
        self.stdin_arguments.push((effects, argument, false));
    }

    /// Settle the xargs operands within `effects`, whose stage reads its own
    /// stdin rather than the enclosing shell's: when `source` is the exact
    /// selection that stdin carries, it becomes their resource. Either way an
    /// enclosing pipeline's stdin no longer reaches them.
    pub(crate) fn settle_stdin_arguments(
        &mut self,
        source: Option<u32>,
        effects: std::ops::Range<u32>,
    ) {
        let mut arguments = Vec::new();
        for (range, argument, settled) in &mut self.stdin_arguments {
            if !*settled && effects.start <= range.start && range.end <= effects.end {
                *settled = true;
                arguments.push((range.clone(), *argument));
            }
        }
        if let Some(source) = source {
            for (range, argument) in arguments {
                self.apply_argument_selection(source, range, argument);
            }
        }
    }

    /// Hold the xargs operands within `effects`, whose stage reads `channel`,
    /// until the deferred process writing that channel has been analyzed.
    pub(crate) fn defer_channel_arguments(&mut self, channel: u32, effects: std::ops::Range<u32>) {
        for (range, argument, settled) in &mut self.stdin_arguments {
            if !*settled && effects.start <= range.start && range.end <= effects.end {
                *settled = true;
                self.channel_arguments
                    .push((channel, range.clone(), *argument));
            }
        }
    }

    /// Settle the operands that read `channel` once its writer is analyzed:
    /// `source` is the exact selection it printed there, if any.
    pub(crate) fn settle_channel_arguments(&mut self, channel: u32, source: Option<u32>) {
        let mut arguments = Vec::new();
        self.channel_arguments.retain(|(read, range, argument)| {
            if *read == channel {
                arguments.push((range.clone(), *argument));
            }
            *read != channel
        });
        if let Some(source) = source {
            for (range, argument) in arguments {
                self.apply_argument_selection(source, range, argument);
            }
        }
    }

    fn apply_argument_selection(
        &mut self,
        source: u32,
        effects: std::ops::Range<u32>,
        argument: u32,
    ) {
        let Some(Effect {
            resource: ResourceExpr::Pattern { pattern },
            attributes,
            ..
        }) = self.effects.get(source as usize)
        else {
            return;
        };
        let resource = ResourceExpr::Pattern {
            pattern: pattern.clone(),
        };
        let family = pattern.family();
        let selection = ["all", "selection"]
            .into_iter()
            .filter_map(|name| {
                attributes
                    .get(name)
                    .cloned()
                    .map(|value| (name.to_string(), value))
            })
            .collect::<Vec<_>>();
        let targets = effects
            .filter(|effect| {
                self.effect_has_argument(*effect as usize, argument)
                    && matches!(
                        self.effect_resource(*effect as usize),
                        Some(ResourceExpr::Unresolved { family: unresolved })
                            if unresolved == &family
                    )
            })
            .collect::<Vec<_>>();
        for target in targets {
            self.effects[target as usize].resource = resource.clone();
            self.effects[target as usize]
                .attributes
                .extend(selection.iter().cloned());
        }
    }

    /// Associate an environment value's provenance with its deferred data producers.
    pub(crate) fn register_environment_value_producers(
        &mut self,
        node: ProvenanceRef,
        producers: &[crate::flow::FlowRef],
    ) {
        // The overflow sentinel is shared by unrelated values.
        if !producers.is_empty() && (node.0 as u64) < self.limits.max_provenance_nodes {
            self.environment_value_producers
                .insert(node, producers.to_vec());
        }
    }

    /// Only explicit value links count; provenance ancestry also contains control evidence.
    pub(crate) fn environment_value_producers(
        &self,
        provenance: &[ProvenanceRef],
    ) -> Vec<crate::flow::FlowRef> {
        provenance
            .iter()
            .filter_map(|node| self.environment_value_producers.get(node))
            .flatten()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Associate exact byte ranges of an argv word with the values that
    /// supplied them before a wrapper or child environment can change them.
    pub(crate) fn register_argument_source_values(
        &mut self,
        node: ProvenanceRef,
        values: &[crate::nest::SourceValueProducer],
    ) {
        if !values.is_empty() && (node.0 as u64) < self.limits.max_provenance_nodes {
            self.argument_source_values.insert(node, values.to_vec());
        }
    }

    /// Record where in each argv word of `execution`'s launch the shell
    /// expanded a value: one entry per argv position.
    pub(crate) fn register_launch_argument_source_values(
        &mut self,
        execution: ExecutionNodeRef,
        values: Vec<Vec<crate::nest::SourceValueProducer>>,
    ) {
        if values.iter().any(|values| !values.is_empty()) {
            self.launch_argument_source_values.insert(execution, values);
        }
    }

    /// The value ranges a shell recorded for one argv word of `execution`'s
    /// launch, relative to the word's text. Empty where none was recorded.
    pub(crate) fn launch_argument_source_values(
        &self,
        execution: ExecutionNodeRef,
        argument: u32,
    ) -> &[crate::nest::SourceValueProducer] {
        self.launch_argument_source_values
            .get(&execution)
            .and_then(|values| values.get(argument as usize))
            .map_or(&[], Vec::as_slice)
    }

    /// Feed a disclosed value into its read effect, whose owning stage routes stdout.
    pub(crate) fn bind_environment_value_producers(
        &mut self,
        effect: u32,
        provenance: &[ProvenanceRef],
    ) {
        use crate::flow::{BindEnd, FlowReason, FlowRef, PortBinding};
        use effinterp_proto::Port;
        let producers = self.environment_value_producers(provenance);
        if producers.is_empty() {
            return;
        }
        let consumer = self.pending_flow_stage(FlowStage {
            execution: None,
            effects: vec![effect],
            bindings: vec![PortBinding {
                assurance: effinterp_proto::CausalAssurance::Conservative,
                from: BindEnd::Port(Port::Arg(0)),
                to: BindEnd::Effect(effect),
            }],
            provenance: provenance.to_vec(),
        }) as u32;
        for from in producers {
            self.pending_flow_edge(Flow {
                assurance: effinterp_proto::CausalAssurance::Conservative,
                from,
                to: FlowRef {
                    stage: consumer,
                    port: Port::Arg(0),
                },
                reason: FlowReason::new("environment value"),
                provenance: provenance.to_vec(),
            });
        }
    }

    /// Pin a pending stage so `finish` materializes it even when no pending
    /// edge names it. Pipeline stages use this so a sibling with no pipe edge
    /// still keeps its effect↔port bindings.
    pub(crate) fn keep_pending_flow_stage(&mut self, id: u32) {
        self.pending_flow_keep.insert(id);
    }

    /// Buffer a deferred def-use edge between two pending stage ids.
    pub(crate) fn pending_flow_edge(&mut self, edge: Flow) {
        self.pending_flow_edges.push(edge);
    }

    /// Materialize the deferred def-use wiring: register each pending stage an
    /// edge references or that was kept (respecting the stage cap) and remap
    /// the edges onto the registered ids. Unreferenced, unkept pending stages
    /// are dropped.
    pub(super) fn commit_pending_flows(&mut self) {
        let keep = std::mem::take(&mut self.pending_flow_keep);
        if self.pending_flow_edges.is_empty() && keep.is_empty() {
            self.pending_flow_stages.clear();
            return;
        }
        let stages = std::mem::take(&mut self.pending_flow_stages);
        let edges = std::mem::take(&mut self.pending_flow_edges);
        let used: BTreeSet<u32> = edges
            .iter()
            .flat_map(|e| [e.from.stage, e.to.stage])
            .chain(keep)
            .collect();
        let mut remap: Vec<Option<u32>> = Vec::with_capacity(stages.len());
        for (i, stage) in stages.into_iter().enumerate() {
            remap.push(if used.contains(&(i as u32)) {
                self.flow_stage(stage)
            } else {
                None
            });
        }
        for mut edge in edges {
            let (Some(from), Some(to)) = (
                remap[edge.from.stage as usize],
                remap[edge.to.stage as usize],
            ) else {
                continue;
            };
            edge.from.stage = from;
            edge.to.stage = to;
            self.flow_edge(edge);
        }
    }
}
