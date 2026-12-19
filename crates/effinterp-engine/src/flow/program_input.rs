use std::collections::HashMap;

use effinterp_proto::{Boundary, BoundaryReason, CausalAssurance, Port};

use crate::builder::PlanBuilder;

use super::descriptor_redirections::{
    Descriptor, DescriptorDestination, alternative_redirection_reads,
};
use super::{
    BindEnd, PortBinding, StageSpec, effect_is_within_stage_execution, port_binding,
    port_to_port_binding,
};

/// A file redirected onto the standard input of a command that consumes it
/// as program input is marked so, the way an operand of `cat` is. `read`,
/// `mapfile` and `readarray` are the builtins that read descriptor 0. A
/// command model says so for a program: `xargs`, whose standard input is its
/// command's arguments, and a model that reads a file operand as program
/// input and takes standard input in its place (`cat`, `head`). A binding
/// from standard input alone does not: `sha256sum < file` prints a digest,
/// and its operand read states no purpose either. Every other command leaves
/// the redirection unmarked (`chmod < file` never reads it).
pub(super) fn classify_stdin_program_input(
    builder: &mut PlanBuilder,
    spec: &StageSpec,
    fds: &HashMap<Descriptor, DescriptorDestination>,
) {
    let builtin = matches!(spec.name.as_deref(), Some("read" | "mapfile" | "readarray"))
        // `-u FD` moves the input off descriptor 0.
        && !spec.words.iter().skip(1).any(|word| {
            word.as_literal().is_some_and(|text| {
                text.starts_with('-') && !text.starts_with("--") && text.contains('u')
            })
        });
    if !builtin && !builder.stdin_consumed_within(spec.effect_start, spec.effect_end) {
        return;
    }
    if let Some(DescriptorDestination::File {
        read_effect: Some(read),
        alternative_reads,
        ..
    }) = fds.get(&Descriptor::Number(0))
    {
        let reads: Vec<u32> = alternative_redirection_reads(builder, *alternative_reads)
            .chain([*read])
            .collect();
        for read in reads {
            builder.set_effect_string_attribute(read as usize, "access_purpose", "program_input");
        }
    }
}

/// The file a launcher reads and runs as its program is program input,
/// whatever options precede it: the interpreter reports the lines it cannot
/// parse and a traced shell prints every one (`bash -x .env`, `sh -e .env`).
/// The model certifies the selector by stating one read and one file
/// execution from the same argument; how sure the request is plays no part,
/// since the bytes are read as the program either way.
pub(super) fn classify_script_program_input(builder: &mut PlanBuilder, spec: &StageSpec) {
    // The operation first: whether the effect is the stage's climbs the
    // execution graph, and every effect of the stage is asked.
    let stated = |operation: &str, index: &u32| {
        builder.effect_operation(*index as usize) == Some(operation)
            && effect_is_within_stage_execution(builder, spec, *index)
    };
    let scripts = (spec.effect_start..spec.effect_end)
        .filter(|index| {
            stated("process.code_execution", index)
                && builder.effect_string_attribute(*index as usize, "source") == Some("file")
        })
        .filter_map(|execution| {
            let same_argument = |operation: &str| {
                let mut selected = (spec.effect_start..spec.effect_end).filter(|index| {
                    stated(operation, index)
                        && builder.effects_share_argument(*index as usize, execution as usize)
                });
                selected.next().filter(|_| selected.next().is_none())
            };
            same_argument("process.code_execution")?;
            same_argument("filesystem.read")
        })
        .collect::<Vec<_>>();
    for read in scripts {
        builder.set_effect_string_attribute(read as usize, "access_purpose", "program_input");
    }
}

/// Classify stdin code from the resolved descriptor without overriding an existing flow input.
pub(super) fn classify_stdin_code_source(
    builder: &mut PlanBuilder,
    spec: &StageSpec,
    interactive: bool,
) {
    for index in spec.effect_start..spec.effect_end {
        if builder.effect_operation(index as usize) != Some("process.code_execution")
            || !matches!(
                builder.effect_string_attribute(index as usize, "source"),
                Some("stdin" | "interactive")
            )
        {
            continue;
        }
        // `ssh host` with no command states only that its login shell runs
        // stdin. Fed by a pipe or a file, that is a program nobody read,
        // which the ssh model cannot tell from the session's own stdin. The
        // ssh may sit under a wrapper (`sudo ssh host`), whose effect is no
        // stage effect and is already bound to the wrapper's stdin.
        if !interactive && builder.effect_execution_command(index as usize) == Some("ssh") {
            let provenance = builder
                .effect_provenance(index as usize)
                .unwrap_or_default()
                .to_vec();
            builder.boundary(Boundary {
                reason: BoundaryReason::REMOTE_COMMAND,
                class: effinterp_proto::BoundaryClass::Unmodeled,
                scope: effinterp_proto::BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: ["filesystem", "process", "environment"]
                    .map(effinterp_proto::Domain::new)
                    .to_vec(),
                provenance,
                limit: None,
                detail: Some(
                    "remote shell reads stdin that is not statically recoverable".to_string(),
                ),
            });
        }
        if effect_is_within_stage_execution(builder, spec, index)
            && !builder.effect_has_flow_input(index)
        {
            builder.set_effect_string_attribute(
                index as usize,
                "source",
                if interactive { "interactive" } else { "stdin" },
            );
        }
    }
}

/// Bind file code exactly only when a unique selector reaches the direct main input.
pub(super) fn code_execution_bindings(
    builder: &PlanBuilder,
    spec: &StageSpec,
    requester: effinterp_proto::ExecutionNodeRef,
    bindings: &mut Vec<PortBinding>,
) {
    let within_requester = |index| {
        builder
            .effect_execution(index as usize)
            .is_some_and(|execution| builder.execution_is_within(requester, execution))
    };
    let reads = (spec.effect_start..spec.effect_end)
        .filter(|index| {
            within_requester(*index)
                && builder.effect_operation(*index as usize) == Some("filesystem.read")
        })
        .collect::<Vec<_>>();
    for execution in (spec.effect_start..spec.effect_end).filter(|index| {
        within_requester(*index)
            && !builder.effect_has_flow_input(*index)
            && builder.effect_operation(*index as usize) == Some("process.code_execution")
    }) {
        // A source attribute alone does not prove which input supplies code.
        // File bindings additionally need a model-certified, unique selector.
        let assurance = CausalAssurance::Conservative;
        match builder.effect_string_attribute(execution as usize, "source") {
            Some("stdin") => {
                bindings.push(port_to_port_binding(Port::Stdin, Port::Code, assurance));
                bindings.push(port_binding(
                    BindEnd::Port(Port::Code),
                    BindEnd::Effect(execution),
                    assurance,
                ));
            }
            Some("file") => {
                let provenance = builder.effect_provenance(execution as usize);
                let mut selected_reads = reads.iter().copied().filter(|read| {
                    builder.effects_share_argument(*read as usize, execution as usize)
                });
                let first_read = selected_reads.next();
                let unique_read = first_read.is_some() && selected_reads.next().is_none();
                let unique_sink = !(spec.effect_start..spec.effect_end).any(|other| {
                    other != execution
                        && within_requester(other)
                        && builder.effect_operation(other as usize)
                            == Some("process.code_execution")
                        && builder.effect_string_attribute(other as usize, "source") == Some("file")
                        && builder.effects_share_argument(other as usize, execution as usize)
                });
                for read in reads.iter().copied().filter(|read| {
                    builder.effects_share_argument(*read as usize, execution as usize)
                }) {
                    let selected = builder.effect_resource(read as usize);
                    let exact = unique_read
                        && unique_sink
                        && builder.effect_request_is_exact(execution as usize)
                        && match (selected, provenance) {
                            (Some(resource), Some(provenance)) => builder
                                .has_unique_direct_main_input(requester, resource, provenance),
                            _ => false,
                        };
                    bindings.push(port_binding(
                        BindEnd::Effect(read),
                        BindEnd::Effect(execution),
                        if exact {
                            CausalAssurance::Exact
                        } else {
                            assurance
                        },
                    ));
                }
            }
            _ => {}
        }
    }
}
