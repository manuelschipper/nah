use std::collections::HashMap;

use effinterp_proto::{CausalAssurance, Port};

use crate::builder::PlanBuilder;

use super::command_bindings::{command_bindings, echo_printf_writes_stdout};
use super::descriptor_redirections::{
    Descriptor, DescriptorDestination, RedirRole, alternative_redirection_reads,
    alternative_redirection_writes, descriptor_redirection_bindings,
};
use super::program_input::{
    classify_script_program_input, classify_stdin_code_source, classify_stdin_program_input,
};
use super::{BindEnd, FlowStage, PortBinding, StageSpec, port_binding, stage_executions};

/// One pending producer or channel makes all pipeline stages share pending IDs.
pub(super) fn pipeline_has_pending_flows(stages: &[StageSpec]) -> bool {
    // Argument producers use pending stage ids. Defer the pipeline stages too
    // so producer and pipe edges share that id space and materialize together.
    // Keep every deferred pipeline stage: commit_pending_flows would otherwise
    // drop a sibling that no pipe edge names, taking its effect↔port bindings.
    let has_pending_flows = stages.iter().any(|spec| {
        echo_printf_writes_stdout(spec)
            && spec
                .argument_producers
                .iter()
                .skip(1)
                .any(|producers| !producers.is_empty())
            || spec
                .argument_producers
                .iter()
                .zip(&spec.unquoted_substitutions)
                .any(|(producers, unquoted)| *unquoted && !producers.is_empty())
    });
    has_pending_flows
        || stages.iter().any(|spec| {
            spec.redirs
                .iter()
                .chain(&spec.inherited_redirs)
                .any(|redir| matches!(redir.role, RedirRole::Channel { .. }))
        })
}

/// Register pipeline stages in position order, retaining even unconnected pending stages.
pub(super) fn register_pipeline_stages(
    builder: &mut PlanBuilder,
    stages: &[StageSpec],
    fd_tables: &[HashMap<Descriptor, DescriptorDestination>],
    has_pending_flows: bool,
) -> Vec<Option<u32>> {
    let n = stages.len();
    for spec in stages {
        for (argument, (producers, unquoted)) in spec
            .argument_producers
            .iter()
            .zip(&spec.unquoted_substitutions)
            .enumerate()
        {
            if *unquoted {
                builder.apply_exact_argument_selection(
                    producers,
                    spec.effect_start..spec.effect_end,
                    argument as u32,
                );
            }
        }
    }

    // Register each stage occurrence, with its effect↔port bindings.
    let mut stage_ids: Vec<Option<u32>> = Vec::with_capacity(n);
    for (index, spec) in stages.iter().enumerate() {
        if let Some(execution) = spec.execution {
            // Which inherited output stream each of fd 1 and fd 2 still
            // reaches after this stage's redirections: `>&2` sends stdout
            // where stderr went, and a file or a closed descriptor cuts it.
            // A pipe is wired onto the stream below.
            let output = |number: u32| match fd_tables[index].get(&Descriptor::Number(number)) {
                Some(DescriptorDestination::PipeNext) => Some(number),
                Some(DescriptorDestination::External(Descriptor::Number(source @ (1 | 2)))) => {
                    Some(*source)
                }
                _ => None,
            };
            builder.route_execution_outputs(execution, output(1), output(2));
        }
        classify_stdin_code_source(
            builder,
            spec,
            matches!(
                fd_tables[index].get(&Descriptor::Number(0)),
                Some(DescriptorDestination::External(_))
            ),
        );
        let effects: Vec<u32> = (spec.effect_start..spec.effect_end).collect();
        let mut bindings = command_bindings(builder, spec);
        classify_stdin_program_input(builder, spec, &fd_tables[index]);
        classify_script_program_input(builder, spec);
        bindings.extend(descriptor_redirection_bindings(
            builder,
            &fd_tables[index],
            spec.words.is_empty(),
        ));
        for (argument, (producers, unquoted)) in spec
            .argument_producers
            .iter()
            .zip(&spec.unquoted_substitutions)
            .enumerate()
        {
            if !*unquoted || producers.is_empty() {
                continue;
            }
            // A substitution supplies this invocation's argument, not an
            // identically numbered argument of the command producing it.
            let owner = spec
                .execution
                .unwrap_or_else(|| builder.current_execution());
            bindings.extend(
                (spec.effect_start..spec.effect_end)
                    .filter(|effect| {
                        let effect = *effect as usize;
                        builder.effect_execution(effect) == Some(owner)
                            && builder.effect_has_argument(effect, argument as u32)
                            || builder.effect_has_forwarded_argument(effect, argument as u32, owner)
                    })
                    .map(|effect| {
                        port_binding(
                            BindEnd::Port(Port::Arg(argument as u32)),
                            BindEnd::Effect(effect),
                            CausalAssurance::Conservative,
                        )
                    }),
            );
        }
        for (resource, descriptor) in &spec.descriptor_operands {
            let Some(DescriptorDestination::File {
                read_effect,
                write_effect,
                alternative_reads,
                alternative_writes,
            }) = fd_tables[index].get(descriptor)
            else {
                continue;
            };
            for effect in spec.effect_start..spec.effect_end {
                if builder.effect_execution(effect as usize) != spec.execution
                    || builder.effect_resource(effect as usize) != Some(resource)
                {
                    continue;
                }
                match builder.effect_operation(effect as usize) {
                    Some("filesystem.read") => bindings.extend(
                        alternative_redirection_reads(builder, *alternative_reads)
                            .chain(*read_effect)
                            .map(|source| {
                                port_binding(
                                    BindEnd::Effect(source),
                                    BindEnd::Effect(effect),
                                    CausalAssurance::Exact,
                                )
                            }),
                    ),
                    Some("filesystem.write") => bindings.extend(
                        alternative_redirection_writes(builder, *alternative_writes)
                            .chain(*write_effect)
                            .map(|sink| {
                                port_binding(
                                    BindEnd::Effect(effect),
                                    BindEnd::Effect(sink),
                                    CausalAssurance::Exact,
                                )
                            }),
                    ),
                    _ => {}
                }
            }
        }
        bindings.extend(spawn_stdout_bindings(builder, spec, &fd_tables[index]));
        let stage = FlowStage {
            execution: spec.execution,
            effects,
            bindings,
            provenance: spec.span_node.into_iter().collect(),
        };
        stage_ids.push(if has_pending_flows {
            let pending = builder.pending_flow_stage(stage) as u32;
            builder.keep_pending_flow_stage(pending);
            Some(pending)
        } else {
            builder.flow_stage(stage)
        });
    }
    stage_ids
}

/// A spawned command owns its own stdout: whatever the program writes there
/// is produced by that execution. The binding is added only where the stage's
/// stdout still reaches a consumer, so a command whose output nothing reads
/// gains no port, and a stage with no stdout-producing model still keeps a
/// pipeline connected through it.
///
/// A recovered value that reaches the command's argv already ends at its
/// spawn. Naming that same occurrence as the origin of stdout would turn the
/// argv edge into a path from the command's inputs to its output, which a
/// wrapper such as `env A=$(cat secret) printenv B` does not have, so a stage
/// carrying a recovered argument claims no origin.
fn spawn_stdout_bindings(
    builder: &PlanBuilder,
    spec: &StageSpec,
    fd: &HashMap<Descriptor, DescriptorDestination>,
) -> Vec<PortBinding> {
    if !matches!(
        fd.get(&Descriptor::Number(1)),
        Some(
            DescriptorDestination::PipeNext
                | DescriptorDestination::File {
                    write_effect: Some(_),
                    ..
                }
        )
    ) || spec
        .argument_producers
        .iter()
        .any(|producers| !producers.is_empty())
    {
        return Vec::new();
    }
    let executions = stage_executions(builder, spec);
    (spec.effect_start..spec.effect_end)
        .filter(|index| {
            builder
                .effect_execution(*index as usize)
                .is_some_and(|execution| executions.contains(&execution))
                && builder.effect_operation(*index as usize) == Some("process.exec")
        })
        .map(|spawn| {
            port_binding(
                BindEnd::Effect(spawn),
                BindEnd::Port(Port::Stdout),
                CausalAssurance::Conservative,
            )
        })
        .collect()
}
