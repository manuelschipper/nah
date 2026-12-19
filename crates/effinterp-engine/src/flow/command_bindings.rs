use effinterp_model_schema::EffectSelection;
use effinterp_proto::{CausalAssurance, ExecutionNodeRef, Port};

use crate::builder::PlanBuilder;
use crate::models::{ModelBindingEnd, ModelCausalBinding};
use crate::word::Word;

use super::http_request_bindings::{
    curl_bindings, established_network_endpoint, execution_http_request_client,
    http_request_client, wget_bindings,
};
use super::program_input::code_execution_bindings;
use super::{
    BindEnd, PortBinding, StageSpec, effect_is_owned_by_execution,
    effect_is_within_stage_execution, port_binding, port_to_port_binding, stage_executions,
    stage_runs_program,
};

/// Command bindings are exact only for effects owned by the stage's exact
/// execution. A stage that launched several programs binds each as its own
/// (`StageSpec::launch_views`).
pub(super) fn command_bindings(builder: &PlanBuilder, spec: &StageSpec) -> Vec<PortBinding> {
    spec.launch_views(builder)
        .iter()
        .flat_map(|view| launch_command_bindings(builder, view))
        .collect()
}

fn launch_command_bindings(builder: &PlanBuilder, spec: &StageSpec) -> Vec<PortBinding> {
    let executions = stage_executions(builder, spec);
    let mut b = command_bindings_for_stage(builder, spec, &executions);
    for binding in &mut b {
        let mut owner = spec.execution;
        let foreign_effect = [&binding.from, &binding.to].iter().any(|end| match end {
            BindEnd::Effect(index) => match builder.effect_execution(*index as usize) {
                Some(execution)
                    if executions.contains(&execution)
                        && owner.is_none_or(|owner| owner == execution) =>
                {
                    owner = Some(execution);
                    false
                }
                _ => true,
            },
            _ => false,
        });
        // The model certifies how its selected inputs reach its outputs. A
        // symbolic resource or argument does not invalidate that certificate;
        // selection uncertainty remains on the resource and execution reach
        // remains in modality and conditions. The certificate applies only to
        // this exact execution, never to nested effects in its range.
        if foreign_effect || !owner.is_some_and(|execution| builder.execution_is_exact(execution)) {
            binding.assurance = CausalAssurance::Conservative;
        }
    }
    b
}

fn command_bindings_for_stage(
    builder: &PlanBuilder,
    spec: &StageSpec,
    executions: &[ExecutionNodeRef],
) -> Vec<PortBinding> {
    // Executable-file selection replaces a basename model. Do not replay that
    // model's byte bindings over the executable read or its nested effects.
    if let Some(execution) = spec.execution
        && (spec.effect_start..spec.effect_end).any(|index| {
            effect_is_owned_by_execution(builder, spec.execution, index)
                && builder.effect_operation(index as usize) == Some("process.code_execution")
                && builder.effect_string_attribute(index as usize, "source") == Some("file")
                && builder.effect_has_argument(index as usize, 0)
        })
    {
        let mut bindings = Vec::new();
        code_execution_bindings(builder, spec, execution, &mut bindings);
        return bindings;
    }
    let mut b = declarative_model_bindings(
        builder,
        spec.effect_start,
        spec.effect_end,
        &spec.model_bindings,
    );
    // A sourced file's program is the file, not stdin: only a stdin or
    // descriptor operand makes the piped bytes the sourced code.
    if matches!(spec.name.as_deref(), Some("source" | ".")) {
        b.retain(|binding| {
            !matches!(
                (&binding.from, &binding.to),
                (BindEnd::Port(Port::Stdin), BindEnd::Effect(effect))
                    if builder.effect_string_attribute(*effect as usize, "source") == Some("file")
            )
        });
    }
    // The ssh model's bindings hold only between established endpoints,
    // however the stage named the program that ran that model.
    if stage_runs_program(builder, spec, "ssh") {
        b.retain(|binding| {
            [&binding.from, &binding.to]
                .into_iter()
                .all(|end| binding_end_has_established_network_endpoint(builder, end))
        });
    }
    // The reading without rejected words binds what it sends as well.
    let readings = || {
        std::iter::once((spec.words.as_slice(), None)).chain(
            spec.reading
                .as_ref()
                .map(|(words, positions)| (words.as_slice(), Some(positions.as_slice()))),
        )
    };
    // A client named by a path outside the system directories still raises
    // its request flows (`execution_http_request_client`). What they certify
    // is the execution's: `launch_command_bindings` makes every binding of
    // an execution that is not exact conservative.
    for &execution in executions {
        match execution_http_request_client(builder, spec, Some(execution)) {
            Some("curl") => {
                for (words, positions) in readings() {
                    curl_bindings(
                        builder,
                        words,
                        positions,
                        Some(execution),
                        spec.effect_start,
                        spec.effect_end,
                        &spec.redirs,
                        &mut b,
                    );
                }
            }
            Some("wget") => {
                for (words, positions) in readings() {
                    wget_bindings(
                        builder,
                        words,
                        positions,
                        Some(execution),
                        spec.effect_start,
                        spec.effect_end,
                        &mut b,
                    );
                }
            }
            _ => {}
        }
    }
    // tee copies stdin to its files and stdout. Its pass-through keeps
    // the pipeline connected even without a model for the file writes.
    if stage_runs_program(builder, spec, "tee") {
        b.push(port_to_port_binding(
            Port::Stdin,
            Port::Stdout,
            CausalAssurance::Conservative,
        ));
    }
    for write in spec.effect_start..spec.effect_end {
        if effect_is_within_stage_execution(builder, spec, write)
            && builder.effect_operation(write as usize) == Some("filesystem.write")
            && builder.effect_execution_command(write as usize) == Some("tee")
        {
            b.push(port_binding(
                BindEnd::Port(Port::Stdin),
                BindEnd::Effect(write),
                CausalAssurance::Conservative,
            ));
        }
    }
    for index in spec.effect_start..spec.effect_end {
        if environment_stdout_effect(builder, index)
            && (spec.execution == builder.effect_execution(index as usize)
                || spec.execution.is_none()
                    // Builtin listings belong to the shell, not to substitutions
                    // evaluated in their operands within the same effect range.
                    && builder.effect_execution(index as usize)
                        == Some(builder.current_execution())
                    && matches!(
                        spec.name.as_deref(),
                        Some("set" | "export" | "declare" | "typeset")
                    ))
        {
            b.push(port_binding(
                BindEnd::Effect(index),
                BindEnd::Port(Port::Stdout),
                CausalAssurance::Conservative,
            ));
        }
    }
    for &execution in executions {
        code_execution_bindings(builder, spec, execution, &mut b);
    }
    b
}

/// Whether the stage is an `echo` or a `printf` that prints its arguments,
/// by any path that names it (`stage_runs_program`), or, in a stage that
/// launched several programs (`"$d/printf"`), whether one of them is: a
/// danger reading, the arguments' producers reaching the stage's stdout.
pub(super) fn echo_printf_writes_stdout(builder: &PlanBuilder, spec: &StageSpec) -> bool {
    let runs = |program: &str| {
        super::stage_runs_program(builder, spec, program)
            || spec.launches.iter().any(|launch| {
                launch.name.as_deref() == Some(program)
                    || builder.launch_name(launch.execution) == Some(program)
            })
    };
    if runs("echo") {
        true
    } else if runs("printf") {
        spec.words.get(1).and_then(Word::as_literal) != Some("-v") || spec.words.get(2).is_none()
    } else {
        false
    }
}

pub(super) fn echo_printf_has_producers(builder: &PlanBuilder, spec: &StageSpec) -> bool {
    echo_printf_writes_stdout(builder, spec)
        && spec
            .argument_producers
            .iter()
            .skip(1)
            .any(|values| !values.is_empty())
}

/// Expand model selectors over one effect range, in declaration order.
pub(super) fn declarative_model_bindings(
    builder: &PlanBuilder,
    start: u32,
    end: u32,
    declarations: &[ModelCausalBinding],
) -> Vec<PortBinding> {
    let mut bindings = Vec::new();
    for declaration in declarations {
        let from = binding_ends(builder, start, end, &declaration.from);
        let to = binding_ends(builder, start, end, &declaration.to);
        for from in &from {
            for to in &to {
                if matches!((from, to), (BindEnd::Effect(source), BindEnd::Port(Port::Stdout))
                    if builder.effect_string_attribute(*source as usize, "response_output") == Some("file"))
                {
                    continue;
                }
                bindings.push(port_binding(
                    from.clone(),
                    to.clone(),
                    declaration.assurance,
                ));
            }
        }
    }
    bindings
}

fn binding_ends(
    builder: &PlanBuilder,
    start: u32,
    end: u32,
    declaration: &ModelBindingEnd,
) -> Vec<BindEnd> {
    match declaration {
        ModelBindingEnd::Port(port) => vec![BindEnd::Port(port.clone())],
        ModelBindingEnd::Effect {
            operation,
            selection,
        } => {
            let mut effects = (start..end)
                .filter(|index| {
                    builder.effect_operation(*index as usize) == Some(operation.as_str())
                })
                .collect::<Vec<_>>();
            match selection {
                EffectSelection::First => effects.truncate(1),
                EffectSelection::Last => {
                    effects = effects.last().copied().into_iter().collect();
                }
                EffectSelection::All => {}
            }
            effects.into_iter().map(BindEnd::Effect).collect()
        }
    }
}

fn binding_end_has_established_network_endpoint(builder: &PlanBuilder, end: &BindEnd) -> bool {
    let BindEnd::Effect(effect) = end else {
        return true;
    };
    if !builder
        .effect_operation(*effect as usize)
        .is_some_and(|operation| operation.starts_with("network."))
    {
        return true;
    }
    builder
        .effect_resource(*effect as usize)
        .is_some_and(established_network_endpoint)
}

pub(super) fn environment_stdout_stage(builder: &PlanBuilder, spec: &StageSpec) -> bool {
    (spec.effect_start..spec.effect_end).any(|effect| environment_stdout_effect(builder, effect))
        || echo_printf_writes_stdout(builder, spec)
            && spec
                .argument_producers
                .iter()
                .any(|producers| !producers.is_empty())
            && (0..builder.effects_len() as u32)
                .any(|effect| environment_stdout_effect(builder, effect))
}

/// A modeled environment read contributes to stdout only when its output attribute says so.
pub(crate) fn environment_stdout_effect(builder: &PlanBuilder, index: u32) -> bool {
    builder.effect_operation(index as usize) == Some("environment.read")
        && builder.effect_string_attribute(index as usize, "output") == Some("stdout")
}

/// The stdout-producing effect bindings of a lone command substitution body:
/// for the modeled stdout producers (`cat file...`, `curl url` without an
/// output destination), the effect → stdout bindings over the substitution's
/// effect range. Empty when the command has no unambiguous stdout-producing
/// effect — pass-throughs (tee, base64) need a stdin the substitution lacks.
pub(crate) fn stdout_producer_bindings(
    builder: &PlanBuilder,
    name: &str,
    words: &[Word],
    start: u32,
    end: u32,
    model_bindings: &[ModelCausalBinding],
) -> Vec<PortBinding> {
    let mut b = declarative_model_bindings(builder, start, end, model_bindings);
    if http_request_client(name) == Some("curl") {
        // The command's execution begins after its argv substitutions, so
        // its process effect is the last one in this substitution range.
        let execution = (start..end).rev().find_map(|index| {
            (builder.effect_operation(index as usize) == Some("process.exec"))
                .then(|| builder.effect_execution(index as usize))
                .flatten()
        });
        curl_bindings(builder, words, None, execution, start, end, &[], &mut b)
    }
    b.extend(
        (start..end)
            .filter(|index| environment_stdout_effect(builder, *index))
            .map(|index| {
                port_binding(
                    BindEnd::Effect(index),
                    BindEnd::Port(Port::Stdout),
                    CausalAssurance::Conservative,
                )
            }),
    );
    b.retain(|pb| matches!(pb.from, BindEnd::Effect(_)) && pb.to == BindEnd::Port(Port::Stdout));
    // Declarative stdout bindings retain their assurance. The synthetic curl
    // and environment bindings above are conservative because they establish
    // only that those effects may contribute bytes.
    b
}
