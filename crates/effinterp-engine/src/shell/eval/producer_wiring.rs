//! Producer wiring: def-use edges from the pending flow values a command's
//! argv words and standard input carry to the effects that consume them,
//! including the request body, header and URL arguments of `curl` and `wget`.

use effinterp_proto::{ExecutionNodeRef, Port};

use crate::builder::PlanBuilder;
use crate::flow::{
    ARGUMENT_OBSERVATION, BindEnd, Flow, FlowReason, FlowRef, FlowStage, PortBinding,
};
use crate::models::{
    CurlTrace, SentArguments, curl_flow_info, http_client_sent_arguments, wget_flow_info,
};
use crate::nest::argument_word;
use crate::shell::lex::ShellSpan;
use crate::shell::{Converted, Shell};
use crate::word::Word;

impl Shell<'_> {
    /// Wire def-use edges for argv words carrying a produced value. Effects
    /// attributed to an argument consume it directly; other same-execution
    /// effects consume it too, except process identities, code execution and
    /// reads of the program selected by a different argument.
    /// Curl and wget also bind request-body and header arguments onto their
    /// network effects (those are attributed to the URL) and keep TLS and
    /// cookie-file config arguments off that same-execution fallback.
    pub(super) fn wire_arg_producers(
        &self,
        builder: &mut PlanBuilder,
        span: ShellSpan,
        execution: Option<ExecutionNodeRef>,
        converted: &[Converted],
        eff_start: usize,
        eff_end: usize,
    ) {
        if eff_end <= eff_start && execution.is_none() {
            return;
        }
        let carrying: Vec<(u32, &Vec<FlowRef>)> = converted
            .iter()
            .enumerate()
            .skip(1)
            .filter(|(_, c)| !c.producers.is_empty())
            .map(|(n, c)| (n as u32, &c.producers))
            .collect();
        if carrying.is_empty() {
            return;
        }
        // The request flow of each curl/wget this command runs, keyed to its
        // own execution. The direct case is the command itself; the nested
        // cases are the invocations wrappers launch, read from the modeled
        // argv and mapped back to the outer words through the forwarding the
        // wrapper recorded, so no wrapper needs its own peeling rule.
        let words: Vec<_> = converted
            .iter()
            .map(|argument| argument.word.clone())
            .collect();
        let requests = request_invocations(builder, &words, execution, eff_start, eff_end);
        let code_selectors = (eff_start..eff_end)
            .filter(|&effect| {
                execution
                    .is_some_and(|execution| builder.effect_execution(effect) == Some(execution))
                    && builder.effect_operation(effect) == Some("process.code_execution")
                    && builder.effect_string_attribute(effect, "source") == Some("file")
                    && (0..converted.len() as u32)
                        .filter(|&argument| builder.effect_has_argument(effect, argument))
                        .take(2)
                        .count()
                        == 1
            })
            .collect::<Vec<_>>();
        let consumes_argument = |effect: u32, argument: u32| {
            // Listings consume the selected environment values, not every wrapper argument.
            if crate::flow::environment_stdout_effect(builder, effect) {
                return false;
            }
            let effect_execution = builder.effect_execution(effect as usize);
            let operation = builder.effect_operation(effect as usize);
            let network = operation.is_some_and(|operation| operation.starts_with("network."));
            // Output paths and local configuration filenames are inputs to the
            // transfer, not bytes it sends. Never bind them onto their
            // request's network effect, even though the transfer depends on
            // the file they name and the request reaches this argument through
            // its own forwarding.
            if network
                && requests.iter().any(|request| {
                    request.execution == effect_execution
                        && (request.config.contains(&argument)
                            || request.output.contains(&argument))
                })
            {
                return false;
            }
            // A direct index match only holds within the invocation whose
            // arguments these are; a descendant reuses the same indices for
            // its own words, so it is reached only through the forwarded
            // provenance that traces back to this argument.
            let direct = builder.effect_has_argument(effect as usize, argument)
                && execution.is_none_or(|execution| effect_execution == Some(execution));
            if direct
                || execution.is_some_and(|execution| {
                    builder.effect_has_forwarded_argument(effect as usize, argument, execution)
                })
            {
                return true;
            }
            // A request's body or header substitution binds to that request's
            // own network effect alone; a second, independent invocation's
            // effect must not consume the first's header or body.
            for request in &requests {
                if request.execution != effect_execution {
                    continue;
                }
                if operation == Some("network.upload") && request.body.contains(&argument)
                    || network && request.headers.contains(&argument)
                {
                    return true;
                }
            }
            // The program file has its own selector. Other argv values reach
            // the running program without contributing bytes to that read.
            if operation == Some("filesystem.read")
                && code_selectors
                    .iter()
                    .any(|&code| builder.effects_share_argument(effect as usize, code))
            {
                return false;
            }
            // Anything else a substitution reaches is bound only within this
            // command's own execution, never a nested invocation whose own
            // words this argument never became. Request config values
            // (certificates, cookie files) configure the transfer and are
            // never carried by any of its effects; output values still reach
            // the local write they name, excluded above only from the network
            // effect.
            let outer_same_execution =
                !matches!(operation, Some("process.exec" | "process.code_execution"))
                    && execution.is_some_and(|execution| effect_execution == Some(execution));
            let outer_config = requests
                .iter()
                .filter(|request| request.execution == execution)
                .any(|request| request.config.contains(&argument));
            outer_same_execution && !outer_config
        };
        let effects: Vec<u32> = (eff_start as u32..eff_end as u32)
            .filter(|effect| {
                carrying
                    .iter()
                    .any(|(arg, _)| consumes_argument(*effect, *arg))
            })
            .collect();
        if effects.is_empty() && execution.is_none() {
            return;
        }
        // A launched program receives its argv even when its model states no
        // effect that consumes the argument.
        let carrying = carrying
            .into_iter()
            .filter_map(|(arg, producers)| {
                let consumed = effects.iter().any(|effect| consumes_argument(*effect, arg));
                (execution.is_some() || consumed).then_some((arg, producers, consumed))
            })
            .collect::<Vec<_>>();
        let mut bindings = Vec::new();
        for (arg, _, _) in &carrying {
            for &e in &effects {
                if consumes_argument(e, *arg) {
                    bindings.push(PortBinding {
                        assurance: effinterp_proto::CausalAssurance::Conservative,
                        from: BindEnd::Port(Port::Arg(*arg)),
                        to: BindEnd::Effect(e),
                    });
                }
            }
        }
        let node = self.span_node(builder, span);
        let consumer = builder.pending_flow_stage(FlowStage {
            execution,
            effects,
            bindings,
            provenance: vec![node],
        });
        for (arg, producers, consumed) in carrying {
            let reason = if consumed {
                "data_flow"
            } else {
                ARGUMENT_OBSERVATION
            };
            for producer in producers {
                builder.pending_flow_edge(Flow {
                    assurance: effinterp_proto::CausalAssurance::Exact,
                    from: producer.clone(),
                    to: FlowRef {
                        stage: consumer as u32,
                        port: Port::Arg(arg),
                    },
                    reason: FlowReason::new(reason),
                    provenance: Vec::new(),
                });
            }
        }
    }

    /// Wire the pending flow values in `producers` to the `process.code_execution`
    /// effects in `eff_start..eff_end`: the values are the code those effects run.
    /// `stdin_code_only` keeps only the effects whose code arrives on standard
    /// input or interactively.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::shell) fn wire_code_producers(
        &self,
        builder: &mut PlanBuilder,
        span: ShellSpan,
        execution: Option<ExecutionNodeRef>,
        producers: &[FlowRef],
        eff_start: usize,
        eff_end: usize,
        stdin_code_only: bool,
    ) {
        if producers.is_empty() {
            return;
        }
        let effects = (eff_start as u32..eff_end as u32)
            .filter(|effect| {
                builder.effect_operation(*effect as usize) == Some("process.code_execution")
                    && (!stdin_code_only
                        || matches!(
                            builder.effect_string_attribute(*effect as usize, "source"),
                            Some("stdin" | "interactive")
                        ))
            })
            .collect::<Vec<_>>();
        if effects.is_empty() {
            return;
        }
        let node = self.span_node(builder, span);
        let mut consumers = Vec::new();
        // Code a launcher's command runs from the stream it was handed
        // (`ssh host bash <<< …` runs the text in the remote shell) arrives
        // through the launcher's standard input, which the launch routes to
        // that command, so the values feed that stream too.
        if execution.is_some()
            && effects
                .iter()
                .any(|effect| builder.effect_execution(*effect as usize) != execution)
        {
            consumers.push((
                builder.pending_flow_stage(FlowStage {
                    execution,
                    effects: Vec::new(),
                    bindings: Vec::new(),
                    provenance: vec![node],
                }),
                Port::Stdin,
            ));
        }
        let bindings = effects
            .iter()
            .map(|effect| PortBinding {
                assurance: effinterp_proto::CausalAssurance::Exact,
                from: BindEnd::Port(Port::Code),
                to: BindEnd::Effect(*effect),
            })
            .collect();
        consumers.push((
            builder.pending_flow_stage(FlowStage {
                execution,
                effects,
                bindings,
                provenance: vec![node],
            }),
            Port::Code,
        ));
        for (consumer, port) in consumers {
            for producer in producers {
                builder.pending_flow_edge(Flow {
                    assurance: effinterp_proto::CausalAssurance::Exact,
                    from: producer.clone(),
                    to: FlowRef {
                        stage: consumer as u32,
                        port: port.clone(),
                    },
                    reason: FlowReason::new("code input"),
                    provenance: Vec::new(),
                });
            }
        }
    }
}

/// One curl/wget invocation's request-flow argument indices, in the outer
/// command's argv, keyed to the execution whose network effects they bind.
pub(in crate::shell) struct RequestInvocation {
    pub(in crate::shell) execution: Option<ExecutionNodeRef>,
    pub(in crate::shell) trace: Option<CurlTrace>,
    /// The arguments whose own text the request sends whole.
    pub(in crate::shell) sent: Vec<u32>,
    /// The URL arguments whose fragment stays on this machine.
    pub(in crate::shell) sent_before: Vec<SentUrlPrefix>,
    /// Whether the request sends its standard input.
    pub(in crate::shell) sends_stdin: bool,
    body: Vec<u32>,
    headers: Vec<u32>,
    config: Vec<u32>,
    output: Vec<u32>,
}

/// A URL argument a request sends only up to its fragment.
pub(in crate::shell) struct SentUrlPrefix {
    /// The argument's position in the request execution's own argv, whose
    /// value ranges the launch recorded.
    pub(in crate::shell) argument: u32,
    /// The byte offset of the fragment's `#`: bytes before it are sent.
    pub(in crate::shell) before: usize,
    /// The outer command's argument that carries it, when there is one.
    pub(in crate::shell) outer: Option<u32>,
}

/// The whole arguments and the URL prefixes of a request's sent words, for
/// an invocation whose argv is the outer command's own.
fn sent_in_outer_argv(sent: SentArguments) -> (Vec<u32>, Vec<SentUrlPrefix>) {
    let prefixes = sent
        .before
        .into_iter()
        .map(|(argument, before)| SentUrlPrefix {
            argument,
            before,
            outer: Some(argument),
        })
        .collect();
    (sent.whole, prefixes)
}

fn request_flow_name(literal: &str) -> Option<&'static str> {
    literal
        .rsplit('/')
        .next()
        .and_then(crate::flow::http_request_client)
}

fn request_invocation(
    builder: &PlanBuilder,
    name: &str,
    words: &[Word],
    execution: Option<ExecutionNodeRef>,
) -> Option<RequestInvocation> {
    Some(match name {
        // HTTPie's request items are not the curl and wget body and header
        // operands the producer wiring binds; only what it sends is read.
        "httpie" => {
            let (sent, sent_before) = sent_in_outer_argv(
                http_client_sent_arguments(words, builder.os_dialect()).unwrap_or_default(),
            );
            RequestInvocation {
                execution,
                sent,
                sent_before,
                sends_stdin: false,
                body: Vec::new(),
                headers: Vec::new(),
                config: Vec::new(),
                output: Vec::new(),
                trace: None,
            }
        }
        "wget" => {
            let info = wget_flow_info(
                words,
                builder.wget_option_order(execution),
                builder.os_dialect(),
            )?;
            let (sent, sent_before) = sent_in_outer_argv(info.sent_arguments);
            RequestInvocation {
                execution,
                sent,
                sent_before,
                sends_stdin: info.stdin_upload,
                body: info.body_value_arguments,
                headers: info.header_arguments,
                config: info.config_arguments,
                output: info.output_value_arguments,
                trace: None,
            }
        }
        _ => {
            let info = curl_flow_info(words);
            let (sent, sent_before) = sent_in_outer_argv(info.sent_arguments);
            RequestInvocation {
                execution,
                sent,
                sent_before,
                sends_stdin: info.stdin_upload
                    || info.transfers.iter().any(|transfer| transfer.upload_stdin),
                body: info.body_value_arguments,
                headers: info.header_arguments,
                config: info.config_arguments,
                output: info.output_value_arguments,
                trace: info.trace,
            }
        }
    })
}

/// The curl/wget invocations this command runs: the command itself when it is
/// one, plus every nested invocation a wrapper launched. A nested invocation's
/// indices are read from its own modeled argv and mapped back to the outer
/// words through the forwarding the wrapper recorded, so a body substitution
/// that reaches any of them is bound to that invocation's upload alone.
pub(in crate::shell) fn request_invocations(
    builder: &PlanBuilder,
    words: &[Word],
    execution: Option<ExecutionNodeRef>,
    eff_start: usize,
    eff_end: usize,
) -> Vec<RequestInvocation> {
    let mut requests = Vec::new();
    if let Some(name) = words
        .first()
        .and_then(Word::as_literal)
        .and_then(request_flow_name)
        && let Some(request) = request_invocation(builder, name, words, execution)
    {
        requests.push(request);
    }
    // A nested request's indices only map back to the outer words when the
    // outer command has an execution to attribute the forwarding to.
    let Some(outer) = execution else {
        return requests;
    };
    let mut seen = std::collections::BTreeSet::new();
    for effect in eff_start..eff_end {
        if builder.effect_operation(effect) != Some("process.exec") {
            continue;
        }
        let Some(child) = builder.effect_execution(effect) else {
            continue;
        };
        if Some(child) == execution || !seen.insert(child) {
            continue;
        }
        let Some(name) = builder
            .effect_execution_command(effect)
            .and_then(request_flow_name)
        else {
            continue;
        };
        let Some(argv) = builder.execution_argv(child) else {
            continue;
        };
        let words = argv
            .iter()
            .map(|word| Word::literal(word.clone()))
            .collect::<Vec<_>>();
        let Some(mut request) = request_invocation(builder, name, &words, Some(child)) else {
            continue;
        };
        if name == "curl"
            && let Some(node) = builder.execution_at(child)
        {
            // Trace and sent text depend on the actual value shape. The
            // displayed argv can spell a symbolic file selector as text.
            let words: Vec<_> = node.argv.iter().map(argument_word).collect();
            let info = curl_flow_info(&words);
            (request.sent, request.sent_before) = sent_in_outer_argv(info.sent_arguments);
            if request.trace.is_some() {
                request.trace = info.trace;
            }
        }
        let map = |indices: Vec<u32>| {
            indices
                .into_iter()
                .filter_map(|index| builder.forwarded_argument_root(effect, index, outer))
                .collect::<Vec<_>>()
        };
        if let Some(trace) = &mut request.trace {
            trace.arguments = map(std::mem::take(&mut trace.arguments));
        }
        // A prefix keeps its position in the child's argv, whose launch
        // recorded the value ranges; the outer argument is its fallback.
        for prefix in &mut request.sent_before {
            prefix.outer = builder.forwarded_argument_root(effect, prefix.argument, outer);
        }
        requests.push(RequestInvocation {
            sent: map(std::mem::take(&mut request.sent)),
            body: map(request.body),
            headers: map(request.headers),
            config: map(request.config),
            output: map(request.output),
            ..request
        });
    }
    requests
}
