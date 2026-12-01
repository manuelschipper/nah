use effinterp_proto::{CausalAssurance, ExecutionNodeRef, Port, ProvenanceRef};

use crate::builder::PlanBuilder;

use super::{BindEnd, Flow, FlowReason, FlowRef, FlowStage, PortBinding};

/// Keep an observable use of a produced shell value even when the shell
/// models no effect for its trace or for passing it in a child's environment.
pub(crate) fn observe_shell_values<'a>(
    builder: &mut PlanBuilder,
    port: Port,
    producers: impl Iterator<Item = &'a FlowRef>,
) {
    let mut producers = producers.peekable();
    if producers.peek().is_none() {
        return;
    }
    let stage = builder.pending_flow_stage(FlowStage {
        execution: Some(builder.current_execution()),
        effects: Vec::new(),
        bindings: Vec::new(),
        provenance: Vec::new(),
    });
    for producer in producers {
        builder.pending_flow_edge(Flow {
            assurance: CausalAssurance::Conservative,
            from: producer.clone(),
            to: FlowRef {
                stage: stage as u32,
                port: port.clone(),
            },
            reason: FlowReason::new("data_flow"),
            provenance: Vec::new(),
        });
    }
}

/// Buffered source-expression stages; provenance is allocated by the walker so
/// Python summary capture keeps its own source-span reference space.
#[derive(Default)]
pub(crate) struct ValueFlowStageWriter {
    stages: Vec<FlowStage>,
    edges: Vec<Flow>,
}

impl ValueFlowStageWriter {
    pub(crate) fn new_stage(
        &mut self,
        node: ProvenanceRef,
        before: usize,
        after: usize,
    ) -> Option<usize> {
        if after <= before {
            return None;
        }
        Some(self.value_stage(node, (before as u32..after as u32).collect()))
    }
    /// A stage whose value carries the bytes of `effects`.
    pub(crate) fn value_stage(&mut self, node: ProvenanceRef, effects: Vec<u32>) -> usize {
        let bindings = effects
            .iter()
            .map(|&e| PortBinding {
                assurance: effinterp_proto::CausalAssurance::Conservative,
                from: BindEnd::Effect(e),
                to: BindEnd::Port(Port::Value),
            })
            .collect();
        let id = self.stages.len();
        self.stages.push(FlowStage {
            execution: None,
            effects,
            bindings,
            provenance: vec![node],
        });
        id
    }
    /// Carry all constructor inputs through its returned value without adding an effect.
    pub(crate) fn join_values(&mut self, node: ProvenanceRef, producers: &[usize]) -> usize {
        let stage = self.stages.len();
        self.stages.push(FlowStage {
            execution: None,
            effects: Vec::new(),
            bindings: (0..producers.len())
                .map(|index| PortBinding {
                    assurance: effinterp_proto::CausalAssurance::Conservative,
                    from: BindEnd::Port(Port::Arg(index as u32)),
                    to: BindEnd::Port(Port::Value),
                })
                .collect(),
            provenance: vec![node],
        });
        for (index, &producer) in producers.iter().enumerate() {
            self.add_edge(producer, stage, index as u32);
        }
        stage
    }
    /// An output call writes these producers' values to `execution`'s stdout.
    pub(crate) fn print_to_stdout(
        &mut self,
        node: ProvenanceRef,
        execution: ExecutionNodeRef,
        producers: &[usize],
    ) {
        let stage = self.stages.len();
        self.stages.push(FlowStage {
            execution: Some(execution),
            effects: Vec::new(),
            bindings: Vec::new(),
            provenance: vec![node],
        });
        for &producer in producers {
            self.edges.push(Flow {
                assurance: effinterp_proto::CausalAssurance::Conservative,
                from: FlowRef {
                    stage: producer as u32,
                    port: Port::Value,
                },
                to: FlowRef {
                    stage: stage as u32,
                    port: Port::Stdout,
                },
                reason: FlowReason::new("data_flow"),
                provenance: Vec::new(),
            });
        }
    }
    pub(crate) fn add_edge(&mut self, producer: usize, consumer: usize, arg: u32) {
        if producer == consumer {
            return;
        }
        self.edges.push(Flow {
            assurance: effinterp_proto::CausalAssurance::Conservative,
            from: FlowRef {
                stage: producer as u32,
                port: Port::Value,
            },
            to: FlowRef {
                stage: consumer as u32,
                port: Port::Arg(arg),
            },
            reason: FlowReason::new("data_flow"),
            provenance: Vec::new(),
        });
        let effects = self.stages[consumer].effects.clone();
        for e in effects {
            let binding = PortBinding {
                assurance: effinterp_proto::CausalAssurance::Conservative,
                from: BindEnd::Port(Port::Arg(arg)),
                to: BindEnd::Effect(e),
            };
            if !self.stages[consumer].bindings.contains(&binding) {
                self.stages[consumer].bindings.push(binding);
            }
        }
    }
    /// Stages without any def-use edges stay omitted from the plan.
    pub(crate) fn commit(&mut self, builder: &mut PlanBuilder) {
        if self.edges.is_empty() {
            return;
        }
        let stages = std::mem::take(&mut self.stages);
        let mut remap: Vec<Option<u32>> = Vec::with_capacity(stages.len());
        for stage in stages {
            remap.push(builder.flow_stage(stage));
        }
        for mut edge in std::mem::take(&mut self.edges) {
            let (Some(from), Some(to)) = (
                remap[edge.from.stage as usize],
                remap[edge.to.stage as usize],
            ) else {
                continue;
            };
            edge.from.stage = from;
            edge.to.stage = to;
            builder.flow_edge(edge);
        }
    }
}

/// These effects send their bytes to the current execution's stdout.
pub(crate) fn effects_to_stdout(
    builder: &mut PlanBuilder,
    effects: Vec<u32>,
    assurance: CausalAssurance,
    provenance: Vec<ProvenanceRef>,
) {
    if effects.is_empty() {
        return;
    }
    let execution = builder.current_execution();
    builder.flow_stage(FlowStage {
        execution: Some(execution),
        bindings: effects
            .iter()
            .map(|&effect| PortBinding {
                assurance,
                from: BindEnd::Effect(effect),
                to: BindEnd::Port(Port::Stdout),
            })
            .collect(),
        effects,
        provenance,
    });
}
