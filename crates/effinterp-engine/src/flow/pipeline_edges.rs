use std::collections::HashMap;

use effinterp_proto::{CausalAssurance, Port};

use crate::builder::PlanBuilder;

use super::command_bindings::{
    echo_printf_has_producers, echo_printf_writes_stdout, environment_stdout_stage,
};
use super::descriptor_redirections::{Descriptor, DescriptorDestination};
use super::{BindEnd, Flow, FlowReason, FlowRef, FlowStage, StageSpec, port_binding};

/// Wire pipeline edges after stage registration, using only destinations that survived redirection.
pub(super) fn wire_pipeline_edges(
    builder: &mut PlanBuilder,
    stages: &[StageSpec],
    fd_tables: &[HashMap<Descriptor, DescriptorDestination>],
    stage_ids: &[Option<u32>],
    has_pending_flows: bool,
) {
    let n = stages.len();
    for (index, table) in fd_tables.iter().enumerate() {
        let spec = &stages[index];
        for (resource, descriptor) in &spec.descriptor_operands {
            let Some(DescriptorDestination::Channel {
                stage: channel,
                read,
                write,
            }) = table.get(descriptor)
            else {
                continue;
            };
            for effect in spec.effect_start..spec.effect_end {
                if builder.effect_execution(effect as usize) != spec.execution
                    || builder.effect_resource(effect as usize) != Some(resource)
                {
                    continue;
                }
                let input = match builder.effect_operation(effect as usize) {
                    Some("filesystem.read") if *read => true,
                    Some("filesystem.write") if *write => false,
                    _ => continue,
                };
                let value = BindEnd::Port(Port::Value);
                let effect_end = BindEnd::Effect(effect);
                let (from, to) = if input {
                    (value, effect_end)
                } else {
                    (effect_end, value)
                };
                let operand = builder.pending_flow_stage(FlowStage {
                    execution: spec.execution,
                    effects: vec![effect],
                    bindings: vec![port_binding(from, to, CausalAssurance::Exact)],
                    provenance: spec.span_node.into_iter().collect(),
                }) as u32;
                let value = FlowRef {
                    stage: operand,
                    port: Port::Value,
                };
                let channel = FlowRef {
                    stage: *channel,
                    port: if input { Port::Stdout } else { Port::Stdin },
                };
                let (from, to) = if input {
                    (channel, value)
                } else {
                    (value, channel)
                };
                builder.pending_flow_edge(Flow {
                    assurance: CausalAssurance::Exact,
                    from,
                    to,
                    reason: FlowReason::new("descriptor operand"),
                    provenance: spec.span_node.into_iter().collect(),
                });
            }
        }
        let Some(stage) = stage_ids[index] else {
            continue;
        };
        for (number, port) in [(0, Port::Stdin), (1, Port::Stdout), (2, Port::Stderr)] {
            let Some(DescriptorDestination::Channel {
                stage: channel,
                read,
                write,
            }) = table.get(&Descriptor::Number(number))
            else {
                continue;
            };
            if number == 0 && !read || number != 0 && !write {
                continue;
            }
            let local = FlowRef { stage, port };
            let remote = FlowRef {
                stage: *channel,
                port: if number == 0 {
                    Port::Stdout
                } else {
                    Port::Stdin
                },
            };
            let (from, to) = if number == 0 {
                (remote, local)
            } else {
                (local, remote)
            };
            builder.pending_flow_edge(Flow {
                assurance: CausalAssurance::Exact,
                from,
                to,
                reason: FlowReason::new("descriptor channel"),
                provenance: stages[index].span_node.into_iter().collect(),
            });
        }
    }

    if has_pending_flows {
        for (spec, stage) in stages.iter().zip(stage_ids) {
            let Some(stage) = stage else {
                continue;
            };
            for (argument, (producers, unquoted)) in spec
                .argument_producers
                .iter()
                .zip(&spec.unquoted_substitutions)
                .enumerate()
            {
                if !*unquoted {
                    continue;
                }
                for producer in producers {
                    builder.pending_flow_edge(Flow {
                        assurance: CausalAssurance::Conservative,
                        from: producer.clone(),
                        to: FlowRef {
                            stage: *stage,
                            port: Port::Arg(argument as u32),
                        },
                        reason: FlowReason::new("command substitution fields"),
                        provenance: Vec::new(),
                    });
                }
            }
        }
        for (spec, stage) in stages.iter().zip(stage_ids) {
            if !echo_printf_writes_stdout(builder, spec) {
                continue;
            }
            let Some(stage) = stage else {
                continue;
            };
            for producer in spec.argument_producers.iter().skip(1).flatten() {
                let execution = spec
                    .execution
                    .unwrap_or_else(|| builder.current_execution());
                let assurance =
                    if builder.environment_value_producer_crosses_execution(producer, execution) {
                        CausalAssurance::Exact
                    } else {
                        CausalAssurance::Conservative
                    };
                builder.pending_flow_edge(Flow {
                    assurance,
                    from: producer.clone(),
                    to: FlowRef {
                        stage: *stage,
                        port: Port::Stdout,
                    },
                    reason: FlowReason::new("data_flow"),
                    provenance: Vec::new(),
                });
            }
        }
    }

    // Builtin listings have private stage ports for redirection, but their
    // unredirected output still belongs to the enclosing shell execution.
    for (index, spec) in stages.iter().enumerate() {
        if spec.execution.is_some()
            || fd_tables[index].get(&Descriptor::Number(1))
                != Some(&DescriptorDestination::External(Descriptor::Number(1)))
            || !(environment_stdout_stage(builder, spec)
                || echo_printf_has_producers(builder, spec))
        {
            continue;
        }
        let Some(from) = stage_ids[index] else {
            continue;
        };
        let owner = FlowStage {
            execution: Some(builder.current_execution()),
            effects: Vec::new(),
            bindings: Vec::new(),
            provenance: spec.span_node.into_iter().collect(),
        };
        let owner = if has_pending_flows {
            Some(builder.pending_flow_stage(owner) as u32)
        } else {
            builder.flow_stage(owner)
        };
        let Some(to) = owner else { continue };
        let edge = Flow {
            assurance: if echo_printf_has_producers(builder, spec) {
                CausalAssurance::Exact
            } else {
                CausalAssurance::Conservative
            },
            from: FlowRef {
                stage: from,
                port: Port::Stdout,
            },
            to: FlowRef {
                stage: to,
                port: Port::Stdout,
            },
            reason: FlowReason::new("shell stdout"),
            provenance: spec.span_node.into_iter().collect(),
        };
        if has_pending_flows {
            builder.pending_flow_edge(edge);
        } else {
            builder.flow_edge(edge);
        }
    }

    // Pipe edges: for each adjacent pair, whichever of the writer's fds still
    // point at the pipe reach the reader's stdin — unless the reader redirected
    // its stdin away.
    for i in 0..n.saturating_sub(1) {
        let (Some(from_stage), Some(to_stage)) = (stage_ids[i], stage_ids[i + 1]) else {
            continue;
        };
        let reader_reads_pipe =
            fd_tables[i + 1].get(&Descriptor::Number(0)) == Some(&DescriptorDestination::PipePrev);
        if !reader_reads_pipe {
            continue;
        }
        for (fd, port) in [(1u32, Port::Stdout), (2u32, Port::Stderr)] {
            if fd_tables[i].get(&Descriptor::Number(fd)) == Some(&DescriptorDestination::PipeNext) {
                if let (Some(from), Some(to)) = (stages[i].execution, stages[i + 1].execution) {
                    let stream = if fd == 1 {
                        effinterp_proto::ExecutionStream::Stdout
                    } else {
                        effinterp_proto::ExecutionStream::Stderr
                    };
                    builder.execution_pipe(from, stream, to);
                }
                let edge = Flow {
                    assurance: CausalAssurance::Exact,
                    from: FlowRef {
                        stage: from_stage,
                        port,
                    },
                    to: FlowRef {
                        stage: to_stage,
                        port: Port::Stdin,
                    },
                    reason: FlowReason::new("pipe"),
                    provenance: Vec::new(),
                };
                if has_pending_flows {
                    builder.pending_flow_edge(edge);
                } else {
                    builder.flow_edge(edge);
                }
            }
        }
    }
}
