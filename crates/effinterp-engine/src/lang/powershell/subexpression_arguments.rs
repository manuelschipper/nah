//! A native program argument that is the output of another native program,
//! `docker stop (docker ps -q)`: PowerShell runs the inner command first and
//! passes each line it prints as an argument of its own, as a shell passes
//! an unquoted `$(...)`. The inner launch is the producer of that argument,
//! and the selection its model prints carries to the command that takes it.
//! An argument that expands an environment variable (`"token=$env:TOKEN"`)
//! keeps its expanded text, and the variable's read is its producer, as a
//! shell's parameter expansion is. A launch whose stdout a redirection sends
//! to a file (`git show REV:F > F`) is the same kind of producer, feeding
//! the write instead of an argument.

use effinterp_proto::{CausalAssurance, Port, ProvenanceKind, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::flow::{
    ARGUMENT_OBSERVATION, BindEnd, Flow, FlowReason, FlowRef, FlowStage, PortBinding,
    stdout_producer_bindings,
};
use crate::models::{platform_program_name, windows_binary_stem};
use crate::nest::Nest;
use crate::word::{Word, WordPart};

use super::cmdlet_parameters::FILE_CMDLETS;
use super::ps_words::{PsExpansion, PsWord, ps_statement_words, ps_statements};
use super::script_blocks::called_function;
use super::{Session, cmdlet, content_read, native_words, powershell_boundary, resolved_command};

/// Whether a subexpression is one modeled file-content reader. Consumers
/// that bind those bytes walk it themselves; every other `$()` is walked as
/// a nested statement list by the enclosing command.
pub(super) fn is_content_subexpression(session: &Session, word: &PsWord) -> bool {
    if word.expansion != PsExpansion::Subexpression {
        return false;
    }
    let Ok(statements) = ps_statements(&word.text) else {
        return false;
    };
    let [(statement, false)] = &statements[..] else {
        return false;
    };
    let Ok(parsed) = ps_statement_words(statement) else {
        return false;
    };
    let Some(head) = parsed.words.first() else {
        return false;
    };
    let cmdlet = resolved_command(&head.text);
    !head.quoted
        && parsed.redirections.is_empty()
        && !session.shadows(&head.text)
        && !session.shadows(cmdlet)
        && FILE_CMDLETS.iter().any(|file| {
            file.cmdlet.name.eq_ignore_ascii_case(cmdlet) && file.operation == "filesystem.read"
        })
}

/// The Get-Content reads supplying an argument, when the subexpression
/// contains exactly one such command. Its consumer decides disclosure.
pub(super) fn content_subexpression(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    word: &PsWord,
    cwd: Option<&str>,
    node: ProvenanceRef,
    disclosed: bool,
) -> Option<(bool, Vec<u32>)> {
    if word.expansion != PsExpansion::Subexpression {
        return None;
    }
    let [(statement, false)] = &ps_statements(&word.text).ok()?[..] else {
        return None;
    };
    if !is_content_subexpression(session, word) {
        return None;
    }
    let _execution_level = if word.runs_nested_statements {
        let Some(execution_level) = crate::lang::frontend::enter_execution_level(
            builder,
            nest,
            &crate::builder::KNOWN_DOMAINS,
            Some(node),
        ) else {
            return Some((false, Vec::new()));
        };
        Some(execution_level)
    } else {
        None
    };
    content_read(builder, nest, session, statement, cwd, node, disclosed)
}

/// The words of a subexpression's command, where it is one native program
/// with literal words: no pipeline, redirection or variable, and a name no
/// alias, function or cmdlet takes. A comma list is the one argument its
/// text holds.
fn native_command(session: &Session, command: &str) -> Option<Vec<String>> {
    let [(statement, false)] = &ps_statements(command).ok()?[..] else {
        return None;
    };
    let parsed = ps_statement_words(statement).ok()?;
    let (head, _) = parsed.words.split_first()?;
    let literal = parsed.words.iter().all(|word| !word.expandable);
    let program = !head.quoted
        && super::resolved_command(&head.text) == head.text
        && !head.text.contains('-')
        && cmdlet(&head.text).is_none()
        && !session.shadows(&head.text)
        && called_function(session, &head.text).is_none()
        && !windows_binary_stem(&head.text)
            .unwrap_or(&head.text)
            .eq_ignore_ascii_case("cmd");
    (parsed.redirections.is_empty() && literal && program)
        .then(|| parsed.words.into_iter().map(|word| word.text).collect())
}

/// Start a native program whose arguments include subexpressions or
/// environment values. Each subexpression's program starts first, as a
/// producer stage whose stdout carries what its model says it prints; the
/// outer program then starts with that argument unknown, and an exact
/// selection the producer prints, such as every running container, becomes
/// the selection of the effect the argument names. An argument holding
/// environment values keeps its text, and the reads are its producer.
/// Returns whether every subexpression was read.
pub(super) fn captured_program(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    words: &[PsWord],
    cwd: Option<&str>,
    node: ProvenanceRef,
    depth: u32,
) -> bool {
    if words[0].expansion != PsExpansion::Text {
        powershell_boundary(
            builder,
            node,
            "PowerShell subexpression argument to this program is not modeled",
        );
        return false;
    }
    let mut producers = Vec::new();
    let mut argument_values = Vec::new();
    let mut argv = Vec::new();
    let mut complete = true;
    for (index, word) in words.iter().enumerate() {
        match word.expansion {
            PsExpansion::Text => {
                if !word.environment_reads.is_empty() {
                    argument_values.push((
                        index as u32,
                        environment_value_producers(builder, &word.environment_reads, node),
                    ));
                }
                argv.push(Word::literal(word.text.clone()));
            }
            PsExpansion::Subexpression => {
                argv.push(Word::new(vec![WordPart::Unknown]));
                if let Some((read, reads)) =
                    content_subexpression(builder, nest, session, word, cwd, node, true)
                {
                    complete &= read;
                    if !reads.is_empty() {
                        argument_values.push((
                            index as u32,
                            argument_value_stage(builder, &reads, node)
                                .map(|stage| FlowRef {
                                    stage: stage as u32,
                                    port: Port::Stdout,
                                })
                                .into_iter()
                                .collect(),
                        ));
                    }
                    continue;
                }
                let _execution_level = if word.runs_nested_statements {
                    let Some(execution_level) = crate::lang::frontend::enter_execution_level(
                        builder,
                        nest,
                        &crate::builder::KNOWN_DOMAINS,
                        Some(node),
                    ) else {
                        complete = false;
                        continue;
                    };
                    Some(execution_level)
                } else {
                    None
                };
                if let Some(command) = native_command(session, &word.text) {
                    let start = builder.effects_len() as u32;
                    let command = command.into_iter().map(Word::literal).collect::<Vec<_>>();
                    native_words(builder, nest, command.clone(), cwd, node);
                    let end = builder.effects_len() as u32;
                    producers.push((
                        index as u32,
                        producer_stage(builder, nest, &command, start, end, node),
                    ));
                    builder.route_program_environment_output(start as usize, false);
                } else {
                    complete &=
                        super::script(builder, nest, session, &word.text, cwd, node, depth + 1);
                }
            }
            PsExpansion::Unestablished => {
                argv.push(Word::new(vec![WordPart::Unknown]));
                if !word.environment_reads.is_empty() {
                    argument_values.push((
                        index as u32,
                        environment_value_producers(builder, &word.environment_reads, node),
                    ));
                }
            }
            _ => {
                super::path_resolution::refused_expansion(builder, node, &word.expansion);
                return false;
            }
        }
    }
    let start = builder.effects_len() as u32;
    let mut argv_provenance = vec![Vec::new(); argv.len()];
    for (argument, word) in words.iter().enumerate() {
        let argument = argument as u32;
        let value_producers = argument_values
            .iter()
            .find(|(candidate, _)| *candidate == argument)
            .map_or(&[][..], |(_, producers)| producers.as_slice());
        if value_producers.is_empty()
            && word.environment_value_ranges.is_empty()
            && word.source_value_producers.is_empty()
        {
            continue;
        }
        let value_node = builder.node(ProvenanceKind::Argument { index: argument }, &[node]);
        if !value_producers.is_empty() {
            builder.register_environment_value_producers(value_node, value_producers);
        }
        let mut source_values = word
            .environment_value_ranges
            .iter()
            .map(|(bytes, read)| crate::nest::SourceValueProducer {
                bytes: bytes.clone(),
                producer: builder.environment_read_value_producer(*read, value_node),
            })
            .collect::<Vec<_>>();
        source_values.extend(word.source_value_producers.iter().cloned().map(|producer| {
            crate::nest::SourceValueProducer {
                bytes: 0..word.text.len(),
                producer,
            }
        }));
        builder.register_argument_source_values(value_node, &source_values);
        argv_provenance[argument as usize].push(value_node);
    }
    super::mark_native_request_environment_reads(builder, words, &argv);
    super::native_words_with_provenance(builder, nest, argv, cwd, node, Some(&argv_provenance));
    let end = builder.effects_len() as u32;
    let execution = launched_execution(builder, start, end);
    let mut bindings = Vec::new();
    for (argument, producer) in &producers {
        let Some(producer) = producer else {
            continue;
        };
        let producer = FlowRef {
            stage: *producer as u32,
            port: Port::Stdout,
        };
        builder.apply_exact_argument_selection(
            std::slice::from_ref(&producer),
            start..end,
            *argument,
        );
        bindings.extend(
            (start..end)
                .filter(|effect| builder.effect_has_argument(*effect as usize, *argument))
                .map(|effect| PortBinding {
                    assurance: CausalAssurance::Conservative,
                    from: BindEnd::Port(Port::Arg(*argument)),
                    to: BindEnd::Effect(effect),
                }),
        );
    }
    // A file's contents or an environment value flow into the launch that
    // takes the argument and into effects sourced from that argument.
    for (argument, _) in &argument_values {
        bindings.extend(
            (start..end)
                .filter(|effect| {
                    builder.effect_has_argument(*effect as usize, *argument)
                        || builder.effect_operation(*effect as usize) == Some("process.exec")
                            && builder.effect_execution(*effect as usize) == execution
                })
                .map(|effect| PortBinding {
                    assurance: CausalAssurance::Conservative,
                    from: BindEnd::Port(Port::Arg(*argument)),
                    to: BindEnd::Effect(effect),
                }),
        );
    }
    let consumer = builder.pending_flow_stage(FlowStage {
        execution,
        effects: (start..end).collect(),
        bindings,
        provenance: vec![node],
    });
    let producers = producers
        .into_iter()
        .filter_map(|(argument, producer)| {
            Some((
                argument,
                vec![FlowRef {
                    stage: producer? as u32,
                    port: Port::Stdout,
                }],
            ))
        })
        .chain(argument_values)
        .flat_map(|(argument, producers)| producers.into_iter().map(move |from| (argument, from)))
        .collect::<Vec<_>>();
    for (argument, from) in producers {
        let consumed =
            (start..end).any(|effect| builder.effect_has_argument(effect as usize, argument));
        builder.pending_flow_edge(Flow {
            assurance: CausalAssurance::Exact,
            from,
            to: FlowRef {
                stage: consumer as u32,
                port: Port::Arg(argument),
            },
            reason: FlowReason::new(if consumed {
                "data_flow"
            } else {
                ARGUMENT_OBSERVATION
            }),
            provenance: Vec::new(),
        });
    }
    complete
}

/// Bind what the program launched in `start..end` prints to the files the
/// statement's redirections write, `writes`, as a shell binds a redirected
/// stdout to the write it names. Nothing is bound where the statement
/// launched no program (a cmdlet's output reaches the file through the
/// pipeline, which is not modeled).
pub(super) fn redirected_launch_output(
    builder: &mut PlanBuilder,
    nest: &Nest,
    command: &[Word],
    start: u32,
    end: u32,
    writes: &[u32],
    node: ProvenanceRef,
) {
    let Some(stage) = producer_stage(builder, nest, command, start, end, node) else {
        return;
    };
    let writer = builder.pending_flow_stage(FlowStage {
        execution: launched_execution(builder, start, end),
        effects: writes.to_vec(),
        bindings: writes
            .iter()
            .map(|write| PortBinding {
                assurance: CausalAssurance::Exact,
                from: BindEnd::Port(Port::Stdin),
                to: BindEnd::Effect(*write),
            })
            .collect(),
        provenance: vec![node],
    });
    builder.pending_flow_edge(Flow {
        assurance: CausalAssurance::Exact,
        from: FlowRef {
            stage: stage as u32,
            port: Port::Stdout,
        },
        to: FlowRef {
            stage: writer as u32,
            port: Port::Stdin,
        },
        reason: FlowReason::new("data_flow"),
        provenance: Vec::new(),
    });
}

/// The pending producer stage of an argument's values: each read binds its
/// value to the stage's stdout, which the argument takes.
/// The values of the environment reads a word expanded, each on its read's
/// value port, as the shell carries an expanded variable into an argument.
fn environment_value_producers(
    builder: &mut PlanBuilder,
    reads: &[u32],
    node: ProvenanceRef,
) -> Vec<FlowRef> {
    reads
        .iter()
        .map(|read| builder.environment_read_value_producer(*read, node))
        .collect()
}

fn argument_value_stage(
    builder: &mut PlanBuilder,
    reads: &[u32],
    node: ProvenanceRef,
) -> Option<usize> {
    let execution = reads
        .first()
        .and_then(|read| builder.effect_execution(*read as usize));
    Some(
        builder.pending_flow_stage(FlowStage {
            execution,
            effects: reads.to_vec(),
            bindings: reads
                .iter()
                .map(|read| PortBinding {
                    assurance: CausalAssurance::Exact,
                    from: BindEnd::Effect(*read),
                    to: BindEnd::Port(Port::Stdout),
                })
                .collect(),
            provenance: vec![node],
        }),
    )
}

/// The execution the first launch in `start..end` started.
fn launched_execution(
    builder: &PlanBuilder,
    start: u32,
    end: u32,
) -> Option<effinterp_proto::ExecutionNodeRef> {
    (start..end)
        .find(|effect| builder.effect_operation(*effect as usize) == Some("process.exec"))
        .and_then(|effect| builder.effect_execution(effect as usize))
}

/// The pending producer stage of a subexpression's launch: what its model
/// binds to stdout, and the launch itself, whose stdout the argument takes.
/// `None` where the launch left no execution to own it.
fn producer_stage(
    builder: &mut PlanBuilder,
    nest: &Nest,
    command: &[Word],
    start: u32,
    end: u32,
    node: ProvenanceRef,
) -> Option<usize> {
    let execution = launched_execution(builder, start, end)?;
    let name = command.first().and_then(Word::as_literal).unwrap_or("");
    let name = platform_program_name(name, nest.os_dialect(builder));
    let model_bindings = nest
        .catalog
        .find(&name)
        .map(|model| model.stdout_value_bindings(command))
        .unwrap_or_default();
    let mut bindings =
        stdout_producer_bindings(builder, &name, command, start, end, &model_bindings);
    bindings.extend(
        (start..end)
            .filter(|effect| builder.effect_operation(*effect as usize) == Some("process.exec"))
            .map(|spawn| PortBinding {
                assurance: CausalAssurance::Conservative,
                from: BindEnd::Effect(spawn),
                to: BindEnd::Port(Port::Stdout),
            }),
    );
    Some(builder.pending_flow_stage(FlowStage {
        execution: Some(execution),
        effects: (start..end).collect(),
        bindings,
        provenance: vec![node],
    }))
}
