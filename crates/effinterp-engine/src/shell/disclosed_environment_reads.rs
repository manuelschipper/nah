//! Mark environment reads whose values reach the transcript or a trace file.
//! Ordinary output follows the stage's stream through redirections, local
//! files, and captures. Tracing also has an explicit file destination.

use std::collections::HashMap;

use effinterp_proto::{
    BoundaryReason, CausalAssurance, ExecutionNodeRef, ExecutionStream, Port, ResourceExpr,
    ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::flow::{BindEnd, Descriptor, DupTarget, FlowRef, FlowStage, PortBinding, RedirRole};
use crate::models::{CurlTraceOutput, ModelBindingEnd};
use crate::word::Word;

use super::eval::producer_wiring::{RequestInvocation, SentUrlPrefix, request_invocations};
use super::shell_env::{FiledValue, ShellEnv};

/// Where the operands begin that a builtin copies to standard output, as
/// its own grammar proves it. `echo` writes every operand. `printf` writes
/// its format and, through the format's conversions, the operands after it:
/// a format that expands a value may hold conversions and is itself written,
/// so it and everything after it count; a fixed format counts its operands
/// only when it converts any. `printf -v NAME` writes to a variable
/// and never reaches stdout. `builtin` and `command` in front, and the `--`
/// that ends `printf`'s options, are stepped over.
fn stdout_operand_start(words: &[Word], producers: &[Vec<FlowRef>]) -> Option<usize> {
    let name = words
        .iter()
        .position(|word| !matches!(word.as_literal(), Some("builtin" | "command")))?;
    match words[name].as_literal()? {
        "echo" => Some(name + 1),
        "printf" => {
            let mut format = name + 1;
            if words.get(format)?.as_literal() == Some("--") {
                format += 1;
            }
            let expands = producers.get(format).is_some_and(|from| !from.is_empty());
            match words.get(format)?.as_literal() {
                Some(option) if option.starts_with('-') => None,
                Some(fixed) if !expands => (words.len() > format + 1
                    && printf_format_has_conversion(fixed))
                .then_some(format + 1),
                _ => Some(format),
            }
        }
        _ => None,
    }
}

/// Whether a `printf` format substitutes its operands at all. `%%` is an
/// escaped percent sign, not a conversion.
fn printf_format_has_conversion(format: &str) -> bool {
    let mut rest = format;
    while let Some(percent) = rest.find('%') {
        rest = &rest[percent + 1..];
        match rest.strip_prefix('%') {
            Some(tail) => rest = tail,
            None if rest.is_empty() => return false,
            None => return true,
        }
    }
    false
}

/// Where a stage's standard output goes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StdoutSink {
    /// The invocation's own stdout: what it prints lands in the transcript.
    Terminal,
    /// The command substitution capturing this shell's output.
    Capture,
    /// The pipe to the next stage of its pipeline.
    Pipe,
    /// A file a redirection names, with the effect that writes it.
    File(u32),
    /// A device that discards the bytes.
    Discard,
    /// A channel, or a descriptor or path this walk does not follow.
    Other,
}

/// A path that names the terminal or one of the invocation's own streams.
fn is_terminal_device(path: &str) -> bool {
    matches!(
        path,
        "/dev/tty" | "/dev/console" | "/dev/stdout" | "/dev/stderr"
    ) || ["/dev/fd/", "/proc/self/fd/"]
        .iter()
        .any(|prefix| matches!(path.strip_prefix(prefix), Some("1" | "2")))
}

/// Output destinations after inherited redirections, the next stage's pipe,
/// and the command's own redirections, applied in shell order.
fn output_sinks(
    builder: &PlanBuilder,
    env: &ShellEnv,
    inherited: &[crate::flow::Redirection],
    piped: bool,
    local: &[crate::flow::Redirection],
) -> HashMap<Descriptor, StdoutSink> {
    let own = if env.stdout_channel.is_some() {
        StdoutSink::Other
    } else {
        StdoutSink::Terminal
    };
    let mut sinks = HashMap::from([
        (Descriptor::Number(1), own),
        (Descriptor::Number(2), StdoutSink::Terminal),
    ]);
    let pipe = piped.then_some(None);
    let redirs = inherited
        .iter()
        .map(Some)
        .chain(pipe)
        .chain(local.iter().map(Some));
    for redir in redirs {
        let Some(redir) = redir else {
            sinks.insert(Descriptor::Number(1), StdoutSink::Pipe);
            continue;
        };
        let sink = match (&redir.role, &redir.dup) {
            // A capture replaces stdout and leaves the other streams alone.
            (RedirRole::Inherited(Descriptor::Number(1)), _) => StdoutSink::Capture,
            (RedirRole::Inherited(_), _) => continue,
            (RedirRole::Dup, Some(DupTarget::Fd(fd))) => {
                sinks.get(fd).copied().unwrap_or(StdoutSink::Other)
            }
            (RedirRole::Dup, Some(DupTarget::Move(fd))) => sinks
                .insert(*fd, StdoutSink::Other)
                .unwrap_or(StdoutSink::Other),
            // A path that is one of the shell's own streams, or the terminal.
            (RedirRole::Out | RedirRole::Append | RedirRole::ReadWrite, _) => {
                let written = redir
                    .write_effect
                    .and_then(|effect| Some((effect, builder.effect_resource(effect as usize)?)));
                match written {
                    Some((
                        effect,
                        ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { path },
                        },
                    )) => output_device(path, &sinks).unwrap_or(StdoutSink::File(effect)),
                    _ => StdoutSink::Other,
                }
            }
            _ => StdoutSink::Other,
        };
        sinks.insert(redir.fd, sink);
        if redir.both {
            sinks.insert(Descriptor::Number(1), sink);
            sinks.insert(Descriptor::Number(2), sink);
        }
    }
    sinks
}

fn output_device(path: &str, sinks: &HashMap<Descriptor, StdoutSink>) -> Option<StdoutSink> {
    match path {
        "/dev/stdout" => Some(sinks[&Descriptor::Number(1)]),
        "/dev/stderr" => Some(sinks[&Descriptor::Number(2)]),
        "/dev/tty" | "/dev/console" => Some(StdoutSink::Terminal),
        "/dev/null" => Some(StdoutSink::Discard),
        _ => {
            let fd = path
                .strip_prefix("/dev/fd/")
                .or_else(|| path.strip_prefix("/proc/self/fd/"))?;
            let fd = fd.parse().ok()?;
            Some(
                sinks
                    .get(&Descriptor::Number(fd))
                    .copied()
                    .unwrap_or(StdoutSink::Other),
            )
        }
    }
}

pub(super) fn observe_xtrace_values<'a>(
    builder: &mut PlanBuilder,
    env: &ShellEnv,
    values: impl Iterator<Item = &'a FlowRef>,
) {
    let values: Vec<_> = values.cloned().collect();
    crate::flow::observe_shell_values(builder, Port::Stderr, values.iter());
    if values.is_empty() || env.vars.contains_key("BASH_XTRACEFD") {
        return;
    }
    // Bash traces expanded words before applying the simple command's own redirects.
    let sinks = output_sinks(builder, env, &env.redirections, false, &[]);
    route_trace(
        builder,
        sinks[&Descriptor::Number(2)],
        &values,
        "stderr",
        |values| {
            if let Some(captured) = &env.captured_values {
                captured.borrow_mut().extend_from_slice(values);
            }
        },
    );
}

#[derive(Default)]
pub(super) struct PipedValues {
    operands: Vec<FlowRef>,
    modeled: Vec<FlowRef>,
}

/// A builtin that copies its operands to standard output discloses whatever
/// those operands expanded from, where that output is the invocation's own.
/// Record that on the expansion's own effect, so the plan states that the
/// environment value reached stdout instead of only that the variable was
/// read. Only a parameter expansion supplies the variable's value itself; a
/// captured program's output is not the variables that program read on the
/// way, such as the token `gh` authenticates with.
///
/// Into a file nothing is printed (`echo "token: $TOKEN" > config.yml`),
/// unless a later command reads that file: the read is not followed, so it
/// is taken to print what the file was given. Inside a command substitution
/// the value passes into the capture instead, so the captured word carries
/// it to whatever prints that word later. Into a pipe the operands travel
/// with the pipeline, and they are returned for the next stage as
/// `piped_values`: unless a model states it consumes a credential without
/// printing it, what consumers do with their input is not followed, so the
/// values are taken to reach the last stage's stdout, and the
/// terminal where a consumer writes it by name (`tee /dev/tty`). A channel
/// or an unresolved path is not followed either, and the value is taken to
/// be printed.
///
/// Values from inline stdin and language output follow modeled destinations.
/// A program such as `cat` or `tee` prints its stdin; a digest does not.
/// A later stage must likewise preserve the bytes for a pipe to disclose them.
pub(super) fn mark_disclosed_environment_reads(
    builder: &mut PlanBuilder,
    env: &ShellEnv,
    spec: &crate::flow::StageSpec,
    stdin_producers: &[FlowRef],
    command_boundaries: std::ops::Range<usize>,
    piped: bool,
    pipeline_input: PipedValues,
) -> PipedValues {
    // A credential login consumes the pipe without returning its bytes.
    // Keep the model's network bindings: a sensitive file handed to the
    // login may still be an upload, even though it is never printed. An
    // environment-selected helper stays a gap without changing the login's
    // stdout contract; an unrecognized invocation never gets this exemption.
    let unestablished = !command_boundaries.is_empty();
    let unknown_options = command_boundaries.clone().any(|index| {
        builder
            .boundary_at(index)
            .is_some_and(|boundary| boundary.reason == BoundaryReason::UNRECOGNIZED_ARGUMENTS)
    });
    let credential_input = command_boundaries.clone().all(|index| {
        builder
            .boundary_at(index)
            .is_some_and(|boundary| boundary.scope == effinterp_proto::BoundaryScope::Environment)
    }) && (spec.effect_start..spec.effect_end).any(|effect| {
        builder.effect_operation(effect as usize) == Some("credential.write")
            && builder.effect_execution(effect as usize) == spec.execution
            && builder.effect_string_attribute(effect as usize, "input") == Some("stdin")
            && builder.effect_string_attribute(effect as usize, "output") == Some("none")
    });
    let PipedValues {
        operands: mut piped_values,
        modeled,
    } = pipeline_input;
    if credential_input {
        piped_values.clear();
    }
    piped_values.extend(
        stdout_operand_start(&spec.words, &spec.argument_producers)
            .and_then(|start| spec.argument_producers.get(start..))
            .unwrap_or_default()
            .iter()
            .flatten()
            .cloned(),
    );
    let sinks = output_sinks(builder, env, &spec.inherited_redirs, piped, &spec.redirs);
    let sink = sinks[&Descriptor::Number(1)];
    let mut printed = Vec::new();
    let mut captured = Vec::new();
    let mut output = program_environment_output(builder, spec);
    let prints_stdin = spec.name.as_deref() != Some("xargs")
        && builder.stdin_consumed_within(spec.effect_start, spec.effect_end);
    let stdout_binding = !unknown_options
        && spec.model_bindings.iter().any(|binding| {
            binding.from == ModelBindingEnd::Port(Port::Stdin)
                && binding.to == ModelBindingEnd::Port(Port::Stdout)
                && binding.assurance == CausalAssurance::Exact
        });
    // A stage that does more than run a program over files, or whose effects
    // are `unestablished` because it stated a boundary, may send what it is
    // given somewhere this walk does not follow (`… | curl -d @- URL`),
    // wherever its own output goes. The values the pipe handed it, and the
    // captured operand values among its arguments and here-string, are taken
    // to leave with it: the mark is what makes the read a source for the
    // guards that follow a credential to a request.
    let sends = unestablished
        || (spec.effect_start..spec.effect_end).any(|effect| {
            builder
                .effect_operation(effect as usize)
                .is_some_and(|operation| {
                    !operation.starts_with("filesystem.")
                        && !matches!(operation, "process.exec" | "environment.read")
                })
        });
    if sends {
        printed.extend(piped_values.iter().cloned());
        let captured_operands = env.captured_operands.borrow();
        printed.extend(
            spec.argument_producers
                .iter()
                .flatten()
                .chain(stdin_producers.iter().filter(|_| !credential_input))
                .filter(|producer| captured_operands.contains(producer))
                .cloned(),
        );
    }
    forget_replaced_files(builder, env, spec, piped);
    let filed = env.filed_values.borrow();
    let file_bindings = if !unknown_options && filed.iter().any(|entry| entry.modeled) {
        crate::flow::stdout_producer_bindings(
            builder,
            spec.name.as_deref().unwrap_or_default(),
            &spec.words,
            spec.effect_start,
            spec.effect_end,
            &spec.model_bindings,
        )
    } else {
        Vec::new()
    };
    let redirected_input = (!unknown_options && (prints_stdin || stdout_binding))
        .then(|| {
            spec.redirs
                .iter()
                .rfind(|redir| redir.fd == Descriptor::Number(0))
                .and_then(|redir| redir.read_effect)
        })
        .flatten();
    for effect in spec.effect_start..spec.effect_end {
        let path = match builder.effect_resource(effect as usize) {
            Some(ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            }) => Some(path.as_str()),
            _ => None,
        };
        // A listing prints what the listed variables hold, and so the
        // values they were assigned from: `t=$TOKEN; declare -p t`,
        // `export t; printenv t`, and a named array's elements with it
        // (`a=("$TOKEN"); declare -a`). A listing of every variable names
        // none; the arrays it prints are stated by name beside it.
        if crate::flow::environment_stdout_effect(builder, effect) {
            let name = match builder.effect_resource(effect as usize) {
                Some(ResourceExpr::Concrete {
                    identity: ResourceIdentity::EnvironmentVariable { name },
                }) => Some(name.as_str()),
                _ => None,
            };
            let listed = |listed: &&String| name.is_none_or(|name| name == listed.as_str());
            printed.extend(
                env.vars
                    .iter()
                    .filter(|(variable, _)| listed(variable))
                    .flat_map(|(_, entry)| entry.producers.iter().cloned()),
            );
            printed.extend(
                name.and_then(|name| env.arrays.get(name))
                    .into_iter()
                    .flat_map(|array| array.producers()),
            );
        }
        match (builder.effect_operation(effect as usize), path) {
            // The file itself, a directory above it, or a selection that
            // names no single path and may hold it.
            (Some("filesystem.read"), read) => {
                for entry in filed.iter() {
                    // A replacement that surely ran before this read.
                    if entry
                        .replaced_when
                        .iter()
                        .any(|conditions| builder.conditions_held(conditions))
                    {
                        continue;
                    }
                    let Some(ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path: written },
                    }) = builder.effect_resource(entry.write as usize)
                    else {
                        continue;
                    };
                    if read.is_none_or(|read| {
                        written
                            .strip_prefix(read)
                            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
                    }) {
                        if !entry.modeled {
                            printed.extend_from_slice(&entry.values);
                        } else if read == Some(written.as_str())
                            && (redirected_input == Some(effect)
                                || file_bindings.iter().any(|binding| {
                                    binding.from == BindEnd::Effect(effect)
                                        && binding.assurance == CausalAssurance::Exact
                                }))
                        {
                            output.extend_from_slice(&entry.values);
                        }
                    }
                }
            }
            (Some("filesystem.write"), Some(path)) if is_terminal_device(path) => {
                printed.extend(piped_values.iter().cloned());
            }
            _ => {}
        }
    }
    drop(filed);
    // A consumer handed a descriptor (`tee >(cat)`) may pass its input on
    // through it.
    if !spec.descriptor_operands.is_empty() {
        printed.extend(piped_values.iter().cloned());
    }
    match (sink, &env.captured_values) {
        (StdoutSink::Pipe, _) => {}
        (StdoutSink::Discard, _) => piped_values.clear(),
        (StdoutSink::File(written), _) => {
            if !piped_values.is_empty() {
                env.filed_values.borrow_mut().push(FiledValue {
                    write: written,
                    values: std::mem::take(&mut piped_values),
                    replaced_when: Vec::new(),
                    modeled: false,
                });
            }
        }
        (StdoutSink::Capture, Some(_)) => {
            env.captured_operands
                .borrow_mut()
                .extend(piped_values.iter().cloned());
            captured.append(&mut piped_values)
        }
        (StdoutSink::Terminal | StdoutSink::Capture | StdoutSink::Other, _) => {
            printed.append(&mut piped_values)
        }
    }
    let mut stdin = stdin_producers.to_vec();
    if !spec
        .redirs
        .iter()
        .any(|redir| redir.fd == Descriptor::Number(0))
    {
        stdin.extend(modeled);
    }
    if !credential_input && (stdout_binding || prints_stdin) {
        output.extend_from_slice(&stdin);
    }
    let mut next = Vec::new();
    if !stdin.is_empty() && stdout_binding && spec.name.as_deref() == Some("tee") {
        for write in spec.effect_start..spec.effect_end {
            if builder.effect_execution(write as usize) != spec.execution
                || builder.effect_operation(write as usize) != Some("filesystem.write")
                || builder.effect_string_attribute(write as usize, "disclosure") != Some("contents")
            {
                continue;
            }
            if let Some(path) = written_path(builder, write) {
                route_output(
                    env,
                    output_device(path, &sinks).unwrap_or(StdoutSink::File(write)),
                    &stdin,
                    &mut next,
                    &mut printed,
                    &mut captured,
                );
            }
        }
    }
    route_output(env, sink, &output, &mut next, &mut printed, &mut captured);
    if !stdin.is_empty()
        || spec
            .argument_producers
            .iter()
            .any(|values| !values.is_empty())
    {
        for request in request_invocations(
            builder,
            &spec.words,
            spec.execution,
            spec.effect_start as usize,
            spec.effect_end as usize,
        ) {
            mark_sent_environment_reads(
                builder,
                &request_sent_values(builder, spec, &request, &stdin),
            );
            if let Some((sink, terminal, values)) =
                curl_trace(builder, spec, request, &sinks, &stdin)
            {
                route_trace(builder, sink, &values, terminal, |values| match sink {
                    StdoutSink::Capture => captured.extend_from_slice(values),
                    StdoutSink::Pipe => next.extend_from_slice(values),
                    _ => {}
                });
            }
        }
    }
    if let Some(values) = &env.captured_values {
        values.borrow_mut().extend(captured);
    }
    mark_printed_environment_reads(builder, &printed);
    PipedValues {
        operands: piped_values,
        modeled: next,
    }
}

fn written_path(builder: &PlanBuilder, effect: u32) -> Option<&str> {
    match builder.effect_resource(effect as usize)? {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => Some(path),
        _ => None,
    }
}

fn route_output(
    env: &ShellEnv,
    sink: StdoutSink,
    values: &[FlowRef],
    piped: &mut Vec<FlowRef>,
    printed: &mut Vec<FlowRef>,
    captured: &mut Vec<FlowRef>,
) {
    if values.is_empty() {
        return;
    }
    match sink {
        StdoutSink::Terminal => printed.extend_from_slice(values),
        StdoutSink::File(write) => {
            env.filed_values.borrow_mut().push(FiledValue {
                write,
                values: values.to_vec(),
                replaced_when: Vec::new(),
                modeled: true,
            });
        }
        StdoutSink::Capture => captured.extend_from_slice(values),
        StdoutSink::Pipe => piped.extend_from_slice(values),
        StdoutSink::Discard | StdoutSink::Other => {}
    }
}

fn program_environment_output(
    builder: &mut PlanBuilder,
    spec: &crate::flow::StageSpec,
) -> Vec<FlowRef> {
    let Some(execution) = spec.execution else {
        return Vec::new();
    };
    let reads: Vec<_> = builder
        .inherited_program_environment_output(
            execution,
            spec.effect_start as usize..spec.effect_end as usize,
        )
        .collect();
    reads
        .into_iter()
        .map(|read| {
            let stage = builder.pending_flow_stage(FlowStage {
                execution: builder.effect_execution(read),
                effects: vec![read as u32],
                bindings: vec![PortBinding {
                    assurance: CausalAssurance::Exact,
                    from: BindEnd::Effect(read as u32),
                    to: BindEnd::Port(Port::Value),
                }],
                provenance: builder.effect_provenance(read).unwrap_or_default().to_vec(),
            });
            FlowRef {
                stage: stage as u32,
                port: Port::Value,
            }
        })
        .collect()
}

fn route_trace(
    builder: &mut PlanBuilder,
    sink: StdoutSink,
    values: &[FlowRef],
    terminal: &str,
    relay: impl FnOnce(&[FlowRef]),
) {
    match sink {
        StdoutSink::Terminal => mark_environment_output(builder, values, terminal),
        StdoutSink::File(_) => mark_environment_output(builder, values, "trace_file"),
        StdoutSink::Capture | StdoutSink::Pipe => relay(values),
        _ => {}
    }
}

/// The values a request this stage runs sends over the network: those its
/// sent arguments carry, and its standard input when it sends that.
fn request_sent_values(
    builder: &PlanBuilder,
    spec: &crate::flow::StageSpec,
    request: &RequestInvocation,
    stdin: &[FlowRef],
) -> Vec<FlowRef> {
    let (Some(root), Some(execution)) = (spec.execution, request.execution) else {
        return Vec::new();
    };
    if !(spec.effect_start..spec.effect_end).any(|effect| {
        builder.effect_execution(effect as usize) == Some(execution)
            && matches!(
                builder.effect_operation(effect as usize),
                Some("network.request" | "network.upload" | "network.download")
            )
    }) {
        return Vec::new();
    }
    let sends_stdin = request.sends_stdin && builder.reads_launch_stdin(root, execution);
    let mut sent = request
        .sent
        .iter()
        .filter_map(|argument| spec.argument_producers.get(*argument as usize))
        .flatten()
        .chain(stdin.iter().filter(|_| sends_stdin))
        .cloned()
        .collect::<Vec<_>>();
    for prefix in &request.sent_before {
        sent.extend(url_prefix_sent_values(builder, spec, execution, prefix));
    }
    sent
}

/// The values a URL argument sends before its fragment. The launch's
/// recorded value ranges place each read in the word; a read it holds at no
/// recorded offset (an outer argument a wrapper forwarded, a value the
/// shell could not place) counts as sent.
fn url_prefix_sent_values(
    builder: &PlanBuilder,
    spec: &crate::flow::StageSpec,
    execution: ExecutionNodeRef,
    prefix: &SentUrlPrefix,
) -> Vec<FlowRef> {
    let ranges = builder.launch_argument_source_values(execution, prefix.argument);
    let ranged_reads = |producer: &FlowRef| {
        builder
            .pending_flow_stage_effects(producer.stage)
            .iter()
            .copied()
            .filter(|effect| builder.effect_operation(*effect as usize) == Some("environment.read"))
            .collect::<Vec<_>>()
    };
    let placed = ranges
        .iter()
        .flat_map(|value| ranged_reads(&value.producer))
        .collect::<std::collections::BTreeSet<_>>();
    let mut sent = ranges
        .iter()
        .filter(|value| value.bytes.start < prefix.before)
        .map(|value| value.producer.clone())
        .collect::<Vec<_>>();
    sent.extend(
        prefix
            .outer
            .and_then(|argument| spec.argument_producers.get(argument as usize))
            .into_iter()
            .flatten()
            .filter(|producer| {
                let reads = ranged_reads(producer);
                reads.is_empty() || reads.iter().any(|read| !placed.contains(read))
            })
            .cloned(),
    );
    sent
}

fn curl_trace(
    builder: &PlanBuilder,
    spec: &crate::flow::StageSpec,
    request: RequestInvocation,
    sinks: &HashMap<Descriptor, StdoutSink>,
    stdin: &[FlowRef],
) -> Option<(StdoutSink, &'static str, Vec<FlowRef>)> {
    let trace = request.trace?;
    let root = spec.execution?;
    let execution = request.execution?;
    if !(spec.effect_start..spec.effect_end).any(|effect| {
        builder.effect_execution(effect as usize) == Some(execution)
            && matches!(
                builder.effect_operation(effect as usize),
                Some("network.request" | "network.upload" | "network.download")
            )
    }) {
        return None;
    }
    let (sink, terminal) = match trace.output {
        CurlTraceOutput::Stdout
            if builder.execution_inherits_output(root, execution, ExecutionStream::Stdout) =>
        {
            (sinks[&Descriptor::Number(1)], "trace_stdout")
        }
        CurlTraceOutput::Stderr
            if builder.execution_inherits_output(root, execution, ExecutionStream::Stderr) =>
        {
            (sinks[&Descriptor::Number(2)], "stderr")
        }
        CurlTraceOutput::File(path) => {
            let write = (spec.effect_start..spec.effect_end).find(|effect| {
                builder.effect_execution(*effect as usize) == Some(execution)
                    && builder.effect_at(*effect as usize).is_some_and(|effect| {
                        effect.attributes.get("trace")
                            == Some(&effinterp_proto::AttrValue::Bool(true))
                    })
            })?;
            (
                match output_device(&path, sinks) {
                    Some(sink) if root == execution => sink,
                    Some(_) => return None,
                    None => StdoutSink::File(write),
                },
                "trace_stdout",
            )
        }
        _ => return None,
    };
    let stdin_upload = trace.stdin_upload && builder.reads_launch_stdin(root, execution);
    let values = trace
        .arguments
        .into_iter()
        .filter_map(|argument| spec.argument_producers.get(argument as usize))
        .flatten()
        .chain(stdin.iter().filter(|_| stdin_upload))
        .cloned()
        .collect();
    Some((sink, terminal, values))
}

/// Forget the values filed into a file the stage surely replaces or removes,
/// which no later read of it finds: `printf 'x\n' > f.txt`, `rm f.txt`,
/// `rm -r dir` for the files below `dir`. A write that appends, or that
/// comes from the stage reading the file itself (`sed -i`), keeps them; so
/// does a move, whose bytes go on to its destination. A stage that runs
/// beside a later one (a pipeline stage before the last, a background job)
/// may not have replaced the file when it is read, and keeps them too. One
/// that runs only on a condition records it: the values stay for a read
/// that may run where the replacement did not.
fn forget_replaced_files(
    builder: &PlanBuilder,
    env: &ShellEnv,
    spec: &crate::flow::StageSpec,
    piped: bool,
) {
    let stage = spec.effect_start..spec.effect_end;
    let concrete = |effect: u32| match builder.effect_resource(effect as usize) {
        Some(ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        }) => Some(path.as_str()),
        _ => None,
    };
    let operation = |effect: u32| builder.effect_operation(effect as usize);
    if piped
        || env.background_depth > 0
        || stage
            .clone()
            .any(|effect| operation(effect) == Some("filesystem.move"))
    {
        return;
    }
    for effect in stage.clone() {
        let (Some(path), Some(effect_at)) = (concrete(effect), builder.effect_at(effect as usize))
        else {
            continue;
        };
        let flag =
            |name| effect_at.attributes.get(name) == Some(&effinterp_proto::AttrValue::Bool(true));
        let recursive = match operation(effect) {
            Some("filesystem.write")
                if !flag("append")
                    && !stage.clone().any(|other| {
                        operation(other) == Some("filesystem.read") && concrete(other) == Some(path)
                    }) =>
            {
                false
            }
            Some("filesystem.delete") => flag("recursive"),
            _ => continue,
        };
        let Some(conditions) = builder.held_conditions() else {
            continue;
        };
        let replaced = |entry: &FiledValue| {
            concrete(entry.write).is_some_and(|written| {
                written == path
                    || recursive
                        && written
                            .strip_prefix(path)
                            .is_some_and(|rest| rest.starts_with('/'))
            })
        };
        let mut filed = env.filed_values.borrow_mut();
        if conditions.is_empty() {
            filed.retain(|entry| !replaced(entry));
        } else {
            for entry in filed.iter_mut().filter(|entry| replaced(entry)) {
                entry.replaced_when.push(conditions.clone());
            }
        }
    }
}

/// State that the environment values `printed` expanded from reached stdout.
pub(super) fn mark_printed_environment_reads(builder: &mut PlanBuilder, printed: &[FlowRef]) {
    mark_environment_output(builder, printed, "stdout");
}

/// State that the environment values `sent` expanded from leave in a
/// request (`sent_in_request`), which a guard following a credential to a
/// request reads as its source.
fn mark_sent_environment_reads(builder: &mut PlanBuilder, sent: &[FlowRef]) {
    for producer in sent.iter().filter(|producer| producer.port == Port::Value) {
        for effect in builder.pending_flow_stage_effects(producer.stage).to_vec() {
            if builder.effect_operation(effect as usize) == Some("environment.read")
                && !crate::flow::environment_stdout_effect(builder, effect)
            {
                builder.set_effect_attribute(
                    effect as usize,
                    "sent_in_request",
                    effinterp_proto::AttrValue::Bool(true),
                );
            }
        }
    }
}

fn mark_environment_output(builder: &mut PlanBuilder, printed: &[FlowRef], output: &str) {
    for producer in printed
        .iter()
        .filter(|producer| producer.port == Port::Value)
    {
        for effect in builder.pending_flow_stage_effects(producer.stage).to_vec() {
            if builder.effect_operation(effect as usize) == Some("environment.read")
                && (output == "stdout" || !crate::flow::environment_stdout_effect(builder, effect))
            {
                builder.set_effect_string_attribute(effect as usize, "output", output);
            }
        }
    }
}
