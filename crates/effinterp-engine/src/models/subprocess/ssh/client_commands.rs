use super::option_walk::{SshOptionOperand, ssh_config_option, ssh_option_walk};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{arg_node, has_unknown};
use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain, ProvenanceRef, Subject,
};

/// Config options whose value OpenSSH runs as a client-side command.
pub(super) fn ssh_client_command_option(key: &str) -> Option<&'static str> {
    match key {
        "proxycommand" => Some("ProxyCommand is not statically recoverable"),
        "localcommand" => Some("LocalCommand is not statically recoverable"),
        "knownhostscommand" => Some("KnownHostsCommand is not statically recoverable"),
        _ => None,
    }
}

/// Client-side commands configured with `-o` on a transfer tool that shares
/// OpenSSH's option syntax.
pub(in crate::models) fn nest_ssh_client_commands(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
) {
    let (_, options, _) = ssh_option_walk(ctx.argv);
    for option in options.config {
        let Some((key, value)) = ssh_config_option(&option.value) else {
            continue;
        };
        let Some(detail) = ssh_client_command_option(&key) else {
            continue;
        };
        nest_ssh_client_command(
            builder,
            ctx,
            model_node,
            detail,
            SshOptionOperand {
                index: option.index,
                value,
            },
            None,
            22,
            None,
        );
    }
}

/// Nest an SSH client command in the caller's realm after substituting known connection tokens.
#[allow(clippy::too_many_arguments)]
pub(super) fn nest_ssh_client_command(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    unrecoverable_detail: &str,
    command: SshOptionOperand,
    host: Option<&str>,
    port: u16,
    user: Option<&str>,
) {
    let arg = arg_node(builder, ctx, command.index);
    if has_unknown(&command.value) {
        builder.boundary(Boundary {
            reason: BoundaryReason::UNRECOVERABLE_SOURCE,
            class: BoundaryClass::Unresolved,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: vec![
                Domain::new("environment"),
                Domain::new("filesystem"),
                Domain::new("network"),
                Domain::new("process"),
            ],
            provenance: vec![model_node, arg],
            limit: None,
            detail: Some(unrecoverable_detail.to_string()),
        });
        return;
    }
    let source = substitute_ssh_tokens(&command.value.render_raw(), host, port, user);
    if source.eq_ignore_ascii_case("none") || source == "-" {
        return;
    }
    ctx.nest_subject(
        builder,
        Subject::Shell {
            source,
            cwd: ctx.cwd.map(str::to_string),
            context: Default::default(),
        },
        &[model_node, arg],
    );
}

fn substitute_ssh_tokens(
    source: &str,
    host: Option<&str>,
    port: u16,
    user: Option<&str>,
) -> String {
    let mut chars = source.chars();
    let mut out = String::new();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('%') => out.push('%'),
            Some('h') if host.is_some() => out.push_str(host.unwrap()),
            Some('p') => out.push_str(&port.to_string()),
            Some('r') if user.is_some() => out.push_str(user.unwrap()),
            Some(token) => {
                out.push('%');
                out.push(token);
            }
            None => out.push('%'),
        }
    }
    out
}
