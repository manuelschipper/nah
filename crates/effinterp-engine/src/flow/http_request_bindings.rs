use effinterp_proto::{
    CausalAssurance, ExecutionNodeRef, Port, ResourceExpr, ResourceIdentity, ResourcePattern,
};

use crate::builder::PlanBuilder;
use crate::models::{CurlFlowOutput, curl_flow_info, wget_flow_info};
use crate::word::Word;

use super::descriptor_redirections::Redirection;
use super::{BindEnd, PortBinding, StageSpec, effect_is_owned_by_execution, port_binding};

/// The HTTP client model whose request flow a command follows: curlie passes
/// curl's options to curl, Wget shares bindings across both implementations,
/// and HTTPie and xh share one request-item grammar (`models/net/httpie.rs`),
/// which binds no curl or wget operands.
pub(crate) fn http_request_client(name: &str) -> Option<&'static str> {
    match name {
        "curl" | "curlie" => Some("curl"),
        "wget" | "wget2" => Some("wget"),
        "http" | "https" | "xh" | "xhs" => Some("httpie"),
        _ => None,
    }
}

/// The HTTP client one execution of a stage runs, for the request flow it
/// raises. The stage's name selects one only for an established program
/// (`stage_program_name`); a program named by any other path
/// (`/opt/homebrew/bin/curl`, `"$d/curl"`) is the client whose model the
/// engine launched for it, since downloaded bytes are a danger wherever the
/// name points. Nothing here excuses a flow.
pub(super) fn execution_http_request_client(
    builder: &PlanBuilder,
    spec: &StageSpec,
    execution: Option<ExecutionNodeRef>,
) -> Option<&'static str> {
    if builder.wget_option_order(execution).is_some() {
        return Some("wget");
    }
    spec.name
        .as_deref()
        .and_then(http_request_client)
        .or_else(|| {
            execution
                .and_then(|execution| builder.launch_name(execution))
                .and_then(http_request_client)
        })
}

/// A request needs a stage for body-file or header operands even with no pipeline.
pub(super) fn http_request_needs_stage(builder: &PlanBuilder, spec: &StageSpec) -> bool {
    match execution_http_request_client(builder, spec, spec.execution) {
        Some("curl") => {
            let info = curl_flow_info(&spec.words);
            !info.body_read_arguments.is_empty()
                || !info.header_arguments.is_empty()
                || info
                    .transfers
                    .iter()
                    .any(|transfer| transfer.upload_arguments.is_some())
        }
        Some("wget") => wget_flow_info(
            &spec.words,
            builder.wget_option_order(spec.execution),
            builder.os_dialect(),
        )
        .is_some_and(|info| {
            !info.body_read_arguments.is_empty() || !info.header_arguments.is_empty()
        }),
        _ => false,
    }
}

/// Every alternative must name an endpoint for the binding to use it.
pub(super) fn established_network_endpoint(resource: &ResourceExpr) -> bool {
    match resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::NetworkEndpoint { .. },
        }
        | ResourceExpr::Pattern {
            pattern: ResourcePattern::NetworkEndpoint { .. },
        } => true,
        ResourceExpr::Union { alternatives } => {
            !alternatives.is_empty() && alternatives.iter().all(established_network_endpoint)
        }
        _ => false,
    }
}

/// Curl sends selected body, header and configuration inputs. Each response
/// reaches its paired output destination or stdout.
#[allow(clippy::too_many_arguments)]
pub(super) fn curl_bindings(
    builder: &PlanBuilder,
    words: &[Word],
    positions: Option<&[u32]>,
    execution: Option<ExecutionNodeRef>,
    start: u32,
    end: u32,
    redirs: &[Redirection],
    b: &mut Vec<PortBinding>,
) {
    let mut info = curl_flow_info(words);
    if let Some(positions) = positions {
        curl_info_at(&mut info, positions);
    }
    let responses = find_execution_ops_prefix(builder, execution, start, end, "network.");
    let responses = responses.iter().copied().filter(|effect| {
        builder
            .effect_resource(*effect as usize)
            .is_some_and(established_network_endpoint)
    });
    // A proxy connection and the separate credential or configuration
    // uploads have no response body of their own.
    let routed_responses = responses
        .clone()
        .filter(|effect| {
            builder.effect_operation(*effect as usize) != Some("network.connect")
                && !matches!(
                    builder.effect_string_attribute(*effect as usize, "purpose"),
                    Some("authentication" | "configuration" | "cookie")
                )
        })
        .collect::<Vec<_>>();
    // curl's FILE protocol answers from the local filesystem, so that read
    // delivers the bytes a network response otherwise would. It is not a
    // request, so request bodies and headers below stay off it.
    let mut deliveries = routed_responses.clone();
    deliveries.extend((start..end).filter(|index| {
        effect_is_owned_by_execution(builder, execution, *index)
            && builder.effect_operation(*index as usize) == Some("filesystem.read")
            && info
                .local_file_arguments
                .iter()
                .any(|argument| builder.effect_has_argument(*index as usize, *argument))
    }));
    deliveries.sort_unstable();
    let assurance = if deliveries.len() == 1 {
        info.assurance
    } else {
        CausalAssurance::Conservative
    };
    bind_network_request_sources(
        builder,
        execution,
        start,
        end,
        &info.body_read_arguments,
        &info.header_arguments,
        &routed_responses,
        assurance,
        b,
    );
    for argument in &info.header_read_arguments {
        for read in (start..end).filter(|effect| {
            effect_is_owned_by_execution(builder, execution, *effect)
                && builder.effect_operation(*effect as usize) == Some("filesystem.read")
                && builder.effect_has_argument(*effect as usize, *argument)
        }) {
            for upload in routed_responses.iter().copied().filter(|effect| {
                builder.effect_operation(*effect as usize) == Some("network.upload")
            }) {
                b.push(port_binding(
                    BindEnd::Effect(read),
                    BindEnd::Effect(upload),
                    assurance,
                ));
            }
        }
    }
    if info.stdin_upload {
        for upload in routed_responses
            .iter()
            .copied()
            .filter(|effect| builder.effect_operation(*effect as usize) == Some("network.upload"))
        {
            b.push(port_binding(
                BindEnd::Port(Port::Stdin),
                BindEnd::Effect(upload),
                assurance,
            ));
        }
    }
    if let Some(assurance) = info.stdin_printed {
        b.push(port_binding(
            BindEnd::Port(Port::Stdin),
            BindEnd::Port(Port::Stdout),
            assurance,
        ));
    }
    for upload in responses.filter(|effect| {
        builder.effect_operation(*effect as usize) == Some("network.upload")
            && matches!(
                builder.effect_string_attribute(*effect as usize, "purpose"),
                Some("configuration" | "cookie")
            )
            && builder.effect_string_attribute(*effect as usize, "input") == Some("stdin")
    }) {
        b.push(port_binding(
            BindEnd::Port(Port::Stdin),
            BindEnd::Effect(upload),
            CausalAssurance::Conservative,
        ));
    }
    let writes = (start..end)
        .filter(|index| {
            effect_is_owned_by_execution(builder, execution, *index)
                && builder.effect_operation(*index as usize) == Some("filesystem.write")
        })
        .filter(|index| {
            !redirs
                .iter()
                .any(|redirection| redirection.writes(builder).any(|write| write == *index))
        })
        .collect::<Vec<_>>();
    for response in deliveries {
        let Some(transfer) = info.transfers.iter().find(|transfer| {
            transfer
                .url_arguments
                .iter()
                .any(|arg| builder.effect_has_argument(response as usize, *arg))
        }) else {
            continue;
        };
        let upload = builder.effect_operation(response as usize) == Some("network.upload");
        if upload {
            if let Some(arguments) = transfer.upload_arguments {
                bind_network_request_sources(
                    builder,
                    execution,
                    start,
                    end,
                    &arguments,
                    &[],
                    &[response],
                    assurance,
                    b,
                );
            }
            if transfer.upload_stdin && !info.stdin_upload {
                b.push(port_binding(
                    BindEnd::Port(Port::Stdin),
                    BindEnd::Effect(response),
                    assurance,
                ));
            }
        }
        // An upload occurrence describes outgoing bytes. Its response body
        // needs a separate occurrence before a byte-preserving edge is exact.
        let assurance = if upload {
            CausalAssurance::Conservative
        } else {
            assurance
        };
        match transfer.output {
            CurlFlowOutput::Argument(argument) => {
                if let Some(write) = writes
                    .iter()
                    .find(|write| builder.effect_has_argument(**write as usize, argument))
                {
                    b.push(port_binding(
                        BindEnd::Effect(response),
                        BindEnd::Effect(*write),
                        assurance,
                    ));
                }
            }
            CurlFlowOutput::RemoteName => {
                if let Some(write) = writes.iter().find(|write| {
                    builder.effect_provenance(**write as usize)
                        == builder.effect_provenance(response as usize)
                }) {
                    b.push(port_binding(
                        BindEnd::Effect(response),
                        BindEnd::Effect(*write),
                        assurance,
                    ));
                }
            }
            CurlFlowOutput::Discard => {}
            CurlFlowOutput::Stdout => {
                b.push(port_binding(
                    BindEnd::Effect(response),
                    BindEnd::Port(Port::Stdout),
                    assurance,
                ));
            }
        }
    }
}

/// wget request bodies reach one audited request, and a single audited download
/// reaches stdout. Headers and ambiguous command shapes remain conservative.
pub(super) fn wget_bindings(
    builder: &PlanBuilder,
    words: &[Word],
    positions: Option<&[u32]>,
    execution: Option<ExecutionNodeRef>,
    start: u32,
    end: u32,
    b: &mut Vec<PortBinding>,
) {
    let Some(mut info) = wget_flow_info(
        words,
        builder.wget_option_order(execution),
        builder.os_dialect(),
    ) else {
        return;
    };
    if let Some(positions) = positions {
        for arguments in [
            &mut info.body_read_arguments,
            &mut info.body_value_arguments,
            &mut info.header_arguments,
            &mut info.config_arguments,
            &mut info.output_value_arguments,
        ] {
            at_positions(arguments, positions);
        }
    }
    let requests = find_execution_ops_prefix(builder, execution, start, end, "network.");
    let assurance = if requests.len() == 1 {
        info.assurance
    } else {
        CausalAssurance::Conservative
    };
    bind_network_request_sources(
        builder,
        execution,
        start,
        end,
        &info.body_read_arguments,
        &[],
        &requests,
        assurance,
        b,
    );
    for argument in info.body_value_arguments {
        for upload in requests
            .iter()
            .copied()
            .filter(|effect| builder.effect_operation(*effect as usize) == Some("network.upload"))
        {
            b.push(port_binding(
                BindEnd::Port(Port::Arg(argument)),
                BindEnd::Effect(upload),
                assurance,
            ));
        }
    }
    bind_network_request_sources(
        builder,
        execution,
        start,
        end,
        &[],
        &info.header_arguments,
        &requests,
        CausalAssurance::Conservative,
        b,
    );
    for download in requests.iter().copied().filter(|effect| {
        builder.effect_operation(*effect as usize) == Some("network.download")
            && builder.effect_string_attribute(*effect as usize, "output") == Some("stdout")
    }) {
        b.push(port_binding(
            BindEnd::Effect(download),
            BindEnd::Port(Port::Stdout),
            assurance,
        ));
    }
    if info.stdin_upload {
        for upload in requests
            .iter()
            .copied()
            .filter(|effect| builder.effect_operation(*effect as usize) == Some("network.upload"))
        {
            b.push(port_binding(
                BindEnd::Port(Port::Stdin),
                BindEnd::Effect(upload),
                assurance,
            ));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn bind_network_request_sources(
    builder: &PlanBuilder,
    execution: Option<ExecutionNodeRef>,
    start: u32,
    end: u32,
    body_arguments: &[u32],
    header_arguments: &[u32],
    requests: &[u32],
    assurance: CausalAssurance,
    bindings: &mut Vec<PortBinding>,
) {
    for argument in body_arguments {
        for read in (start..end).filter(|effect| {
            effect_is_owned_by_execution(builder, execution, *effect)
                && builder.effect_operation(*effect as usize) == Some("filesystem.read")
                && builder.effect_has_argument(*effect as usize, *argument)
        }) {
            for upload in requests.iter().copied().filter(|effect| {
                builder.effect_operation(*effect as usize) == Some("network.upload")
            }) {
                bindings.push(port_binding(
                    BindEnd::Effect(read),
                    BindEnd::Effect(upload),
                    assurance,
                ));
            }
        }
    }
    for argument in header_arguments {
        for request in requests {
            bindings.push(port_binding(
                BindEnd::Port(Port::Arg(*argument)),
                BindEnd::Effect(*request),
                assurance,
            ));
        }
    }
}

fn find_execution_ops_prefix(
    builder: &PlanBuilder,
    execution: Option<ExecutionNodeRef>,
    start: u32,
    end: u32,
    prefix: &str,
) -> Vec<u32> {
    (start..end)
        .filter(|i| {
            effect_is_owned_by_execution(builder, execution, *i)
                && builder
                    .effect_operation(*i as usize)
                    .is_some_and(|o| o.starts_with(prefix))
        })
        .collect()
}

/// An argv reading's argument positions, as positions of the argv as
/// written: `positions` holds the written position of each word the reading
/// kept (`exec::rejected_words`).
fn at_positions(arguments: &mut [u32], positions: &[u32]) {
    for argument in arguments {
        *argument = positions[*argument as usize];
    }
}

fn curl_info_at(info: &mut crate::models::CurlFlowInfo, positions: &[u32]) {
    for arguments in [
        &mut info.body_read_arguments,
        &mut info.body_value_arguments,
        &mut info.header_arguments,
        &mut info.header_read_arguments,
        &mut info.config_arguments,
        &mut info.output_value_arguments,
        &mut info.local_file_arguments,
        &mut info.sent_arguments.whole,
    ] {
        at_positions(arguments, positions);
    }
    for (argument, _) in &mut info.sent_arguments.before {
        *argument = positions[*argument as usize];
    }
    for transfer in &mut info.transfers {
        at_positions(&mut transfer.url_arguments, positions);
        if let Some(upload) = &mut transfer.upload_arguments {
            at_positions(upload, positions);
        }
        if let CurlFlowOutput::Argument(argument) = &mut transfer.output {
            *argument = positions[*argument as usize];
        }
    }
    if let Some(trace) = &mut info.trace {
        at_positions(&mut trace.arguments, positions);
    }
}
