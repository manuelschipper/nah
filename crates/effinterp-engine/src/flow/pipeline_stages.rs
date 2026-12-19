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
use super::{
    BindEnd, Flow, FlowReason, FlowRef, FlowStage, PortBinding, StageSpec, port_binding,
    stage_executions,
};

/// One pending producer or channel makes all pipeline stages share pending IDs.
pub(super) fn pipeline_has_pending_flows(builder: &PlanBuilder, stages: &[StageSpec]) -> bool {
    // Argument producers use pending stage ids. Defer the pipeline stages too
    // so producer and pipe edges share that id space and materialize together.
    // Keep every deferred pipeline stage: commit_pending_flows would otherwise
    // drop a sibling that no pipe edge names, taking its effect↔port bindings.
    let has_pending_flows = stages.iter().any(|spec| {
        echo_printf_writes_stdout(builder, spec)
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

    // Register each stage occurrence, with its effect↔port bindings. A stage
    // that launched several programs binds each from its own launch view.
    let mut stage_ids: Vec<Option<u32>> = Vec::with_capacity(n);
    for (index, spec) in stages.iter().enumerate() {
        let views = spec.launch_views(builder);
        for view in &views {
            if let Some(execution) = view.execution {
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
                view,
                matches!(
                    fd_tables[index].get(&Descriptor::Number(0)),
                    Some(DescriptorDestination::External(_))
                ),
            );
        }
        let effects: Vec<u32> = (spec.effect_start..spec.effect_end).collect();
        let mut bindings = command_bindings(builder, spec);
        for view in &views {
            classify_stdin_program_input(builder, view, &fd_tables[index]);
            classify_script_program_input(builder, view);
        }
        bindings.extend(descriptor_redirection_bindings(
            builder,
            &fd_tables[index],
            spec.words.is_empty(),
        ));
        for view in &views {
            bindings.extend(launch_operand_bindings(builder, view, &fd_tables[index]));
            bindings.extend(spawn_stdout_bindings(builder, view, &fd_tables[index]));
        }
        let stage = FlowStage {
            execution: spec.execution,
            effects,
            bindings,
            provenance: spec.span_node.into_iter().collect(),
        };
        let stage_id = register_stage(builder, stage, has_pending_flows);
        if views.len() > 1 {
            register_launch_stream_stages(
                builder,
                spec,
                &views,
                &fd_tables[index],
                stage_id,
                has_pending_flows,
            );
        }
        stage_ids.push(stage_id);
    }
    stage_ids
}

/// Register a pipeline stage, deferred when the pipeline's argument
/// producers use pending ids, and kept so it materializes with them.
fn register_stage(builder: &mut PlanBuilder, stage: FlowStage, pending: bool) -> Option<u32> {
    if pending {
        let id = builder.pending_flow_stage(stage) as u32;
        builder.keep_pending_flow_stage(id);
        Some(id)
    } else {
        builder.flow_stage(stage)
    }
}

/// A stage that launched several programs has no execution of its own, so
/// its stdin and stdout ports are private to the stage: pipe edges reach
/// them, but the stream the stage inherited does not. Where that stream is
/// a command substitution's capture or a process substitution's channel,
/// each launch binds the bytes it reads and prints through a stage of its
/// own execution, whose ports are that execution's streams, as a stage with
/// one program does. A launch that passes its input on (`cat`, `tee`) does so
/// between the streams it inherited; where only one side is inherited, the
/// stage's private port on the other side (`stage`) joins that launch's
/// stream, so `"$d/curl" URL | "$d/cat"` inside `$(...)` still prints what
/// curl downloaded.
fn register_launch_stream_stages(
    builder: &mut PlanBuilder,
    spec: &StageSpec,
    views: &[std::borrow::Cow<'_, StageSpec>],
    fd: &HashMap<Descriptor, DescriptorDestination>,
    stage: Option<u32>,
    pending: bool,
) {
    let inherits = |number: u32| {
        matches!(
            fd.get(&Descriptor::Number(number)),
            Some(DescriptorDestination::External(Descriptor::Number(inherited))) if *inherited == number
        )
    };
    let (stdin, stdout) = (inherits(0), inherits(1));
    if !stdin && !stdout {
        return;
    }
    for view in views {
        let all = command_bindings(builder, view);
        let passes_input_on = all.iter().any(|binding| {
            (binding.from.clone(), binding.to.clone())
                == (BindEnd::Port(Port::Stdin), BindEnd::Port(Port::Stdout))
        });
        let bindings = all
            .into_iter()
            .filter(|binding| match (&binding.from, &binding.to) {
                (BindEnd::Effect(_), BindEnd::Port(Port::Stdout)) => stdout,
                (BindEnd::Port(Port::Stdin), BindEnd::Effect(_)) => stdin,
                (BindEnd::Port(Port::Stdin), BindEnd::Port(Port::Stdout)) => stdin && stdout,
                _ => false,
            })
            .collect::<Vec<_>>();
        // The private side of a pass-through joins this launch's inherited
        // stream: piped input leaves on the launch's stdout, inherited
        // input reaches the stage's private stdin.
        let joins = match (passes_input_on && stdin != stdout, view.execution, stage) {
            (true, Some(_), Some(stage)) => {
                Some((stage, if stdout { Port::Stdout } else { Port::Stdin }))
            }
            _ => None,
        };
        if bindings.is_empty() && joins.is_none() {
            continue;
        }
        let Some(launch) = register_stage(
            builder,
            FlowStage {
                execution: view.execution,
                effects: (view.effect_start..view.effect_end).collect(),
                bindings,
                provenance: spec.span_node.into_iter().collect(),
            },
            pending,
        ) else {
            continue;
        };
        let Some((stage, port)) = joins else {
            continue;
        };
        let (private, inherited) = (
            FlowRef {
                stage,
                port: port.clone(),
            },
            FlowRef {
                stage: launch,
                port: port.clone(),
            },
        );
        let (from, to) = if port == Port::Stdout {
            (private, inherited)
        } else {
            (inherited, private)
        };
        let edge = Flow {
            assurance: CausalAssurance::Conservative,
            from,
            to,
            reason: FlowReason::new("launch stream"),
            provenance: spec.span_node.into_iter().collect(),
        };
        if pending {
            builder.pending_flow_edge(edge);
        } else {
            builder.flow_edge(edge);
        }
    }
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

/// What one launched program's operands bind: a recovered argument value to
/// the effects that take it, and a descriptor operand (`/dev/fd/N`) to the
/// file its redirection opened.
fn launch_operand_bindings(
    builder: &PlanBuilder,
    spec: &StageSpec,
    fd: &HashMap<Descriptor, DescriptorDestination>,
) -> Vec<PortBinding> {
    let mut bindings = Vec::new();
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
        // An operand naming a pipe end (`python3 /dev/stdin` after `|`)
        // reads what the previous stage writes, or writes what the next one
        // reads, as the stage's own stdin and stdout do.
        let pipe_end = match fd.get(descriptor) {
            Some(DescriptorDestination::PipePrev) => Some(("filesystem.read", Port::Stdin)),
            Some(DescriptorDestination::PipeNext) => Some(("filesystem.write", Port::Stdout)),
            _ => None,
        };
        if let Some((operation, port)) = pipe_end {
            bindings.extend(
                (spec.effect_start..spec.effect_end)
                    .filter(|effect| {
                        let effect = *effect as usize;
                        builder.effect_execution(effect) == spec.execution
                            && builder.effect_resource(effect) == Some(resource)
                            && builder.effect_operation(effect) == Some(operation)
                    })
                    .map(|effect| {
                        let (from, to) = if port == Port::Stdin {
                            (BindEnd::Port(port.clone()), BindEnd::Effect(effect))
                        } else {
                            (BindEnd::Effect(effect), BindEnd::Port(port.clone()))
                        };
                        port_binding(from, to, CausalAssurance::Exact)
                    }),
            );
            continue;
        }
        let Some(DescriptorDestination::File {
            read_effect,
            write_effect,
            alternative_reads,
            alternative_writes,
        }) = fd.get(descriptor)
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
    bindings
}
