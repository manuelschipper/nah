//! zsh's `ztcp HOST [PORT]` (module `zsh/net/tcp`): opens a TCP connection on
//! a new descriptor and sets `REPLY` to its number, so a later `>&$REPLY`
//! reaches the connection as a `/dev/tcp` descriptor `exec` opened would.

use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, CoverageLevel, Domain, Effect,
    ExecutionNodeRef, Modality, Operation, ResourceExpr, ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::flow::{RedirRole, Redirection};
use crate::shell::parse::ShellSimpleCommand;
use crate::shell::shell_env::ShellEnv;
use crate::shell::{Converted, Shell};
use crate::value::unresolved_resource;

impl Shell<'_> {
    /// Open the connection `ztcp HOST [PORT]` makes (port 23 by default) and
    /// bind `REPLY` to its descriptor. Its listen, accept, close and `-d`
    /// forms stay unmodeled.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn zsh_tcp_open(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        cmd: &ShellSimpleCommand,
        converted: &[Converted],
        persist: bool,
        conditional: bool,
        guarded: bool,
    ) {
        // The host and port, each `None` when the shell computes it.
        let endpoint = match &converted[1..] {
            [host] => Some((host.word.as_literal(), Some("23"))),
            [host, port] => Some((host.word.as_literal(), port.word.as_literal())),
            _ => None,
        }
        .filter(|(host, port)| {
            host.is_none_or(|host| !host.is_empty() && !host.starts_with('-'))
                && port.is_none_or(|port| port.parse::<u16>().is_ok_and(|port| port != 0))
        });
        let Some((host, port)) = endpoint else {
            self.opaque_boundary(
                builder,
                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                BoundaryClass::Unmodeled,
                "ztcp options are unmodeled",
                cmd.span,
            );
            return;
        };
        let node = self.span_node(builder, cmd.span);
        let resource = match (host, port) {
            (Some(host), Some(port)) => ResourceExpr::Concrete {
                identity: ResourceIdentity::NetworkEndpoint {
                    host: host.into(),
                    scheme: None,
                    port: port.parse().ok(),
                    path: None,
                },
            },
            _ => {
                builder.boundary(Boundary {
                    reason: BoundaryReason::DYNAMIC_SOURCE,
                    class: BoundaryClass::Unresolved,
                    scope: effinterp_proto::BoundaryScope::Invocation,
                    affected_resource: None,
                    callee: None,
                    domains: vec![Domain::new("network")],
                    provenance: vec![node],
                    limit: None,
                    detail: Some("ztcp endpoint contains a dynamic host or service".into()),
                });
                unresolved_resource("network")
            }
        };
        let attributes = [("protocol".to_string(), AttrValue::String("tcp".into()))]
            .into_iter()
            .collect::<std::collections::BTreeMap<_, _>>();
        builder.declare_coverage(Domain::new("network"), CoverageLevel::Full);
        let (mut read, mut write) = (None, None);
        for operation in ["network.connect", "network.download", "network.upload"] {
            let before = builder.effects_len();
            builder.effect(Effect {
                request_assurance: effinterp_proto::RequestAssurance::Conservative,
                id: Default::default(),
                operation: Operation::new(operation),
                resource: resource.clone(),
                attributes: attributes.clone(),
                modality: Modality::May,
                realm: effinterp_proto::ExecutionRealm::Host,
                condition: None,
                execution: ExecutionNodeRef(0),
                provenance: vec![node],
            });
            if builder.effects_len() > before {
                match operation {
                    "network.download" => read = Some(before as u32),
                    "network.upload" => write = Some(before as u32),
                    _ => {}
                }
            }
        }
        // In a subshell (a pipeline stage) the descriptor closes with it.
        if !persist {
            return;
        }
        // A `ztcp` that fails leaves an unset REPLY unset, so a later
        // `>&$REPLY` names no descriptor and fails before its command runs:
        // the binding is the only one under which that command runs.
        let prior = env.vars.contains_key("REPLY");
        let descriptor = self.allocate_descriptor(
            builder,
            env,
            "REPLY",
            cmd.span,
            true,
            conditional && prior,
            guarded && prior,
            &mut Vec::new(),
        );
        // As the test of an `if`, it names the descriptor only in the arm
        // its success selects.
        let then_arm = env
            .if_condition
            .map(|(group, end)| self.arm_condition(builder, group, end, 0, 2));
        if let Some(entry) = env.vars.get_mut("REPLY")
            && (then_arm.is_some() || !prior)
        {
            entry.word_condition = then_arm;
        }
        env.socket_fds
            .insert(descriptor, (resource, attributes, vec![node]));
        env.redirections.push(Redirection {
            role: RedirRole::ReadWrite,
            fd: descriptor,
            dup: None,
            both: false,
            read_effect: read,
            write_effect: write,
            alternative_reads: (0, 0),
            alternative_writes: (0, 0),
        });
    }
}
