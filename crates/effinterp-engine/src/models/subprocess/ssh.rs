mod client_commands;
mod destination;
mod option_walk;

pub(in crate::models) use client_commands::nest_ssh_client_commands;

use std::collections::BTreeMap;

use self::client_commands::{nest_ssh_client_command, ssh_client_command_option};
use self::destination::{
    ssh_destination, ssh_destination_parts, ssh_forward_destination, ssh_host_parts, ssh_loopback,
};
use self::option_walk::{SshOptionOperand, ssh_config_option, ssh_option_walk};
use crate::builder::PlanBuilder;
use crate::models::common::{
    arg_effect, arg_node, code_execution, has_unknown, remote_endpoint,
    unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx};
use crate::nest::Transition;
use crate::value::unresolved_resource;
use crate::word::Word;
use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    ExecutionEdgeKind, ExecutionRealm, ProvenanceKind, ProvenanceRef, ResourceExpr,
    ResourceIdentity, Subject,
};

/// `ssh [options] [user@]host command...` runs client commands in the caller's
/// realm. The login command starts with its own cwd and environment, including
/// when a loopback destination uses the host filesystem.
pub(super) struct Ssh;

impl CommandModel for Ssh {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "openssh/ssh@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["ssh"]
    }

    fn causal_bindings(&self, argv: &[Word]) -> Vec<crate::models::ModelCausalBinding> {
        use crate::models::{ModelBindingEnd, ModelCausalBinding};
        use effinterp_model_schema::EffectSelection;
        use effinterp_proto::Port;
        let (start, options, _) = ssh_option_walk(argv);
        if options.unresolved_options
            || start >= argv.len()
            || options.no_connect
            || options.no_command && options.stdio_forward.is_none()
        {
            return Vec::new();
        }
        let mut bindings = vec![ModelCausalBinding {
            assurance: effinterp_proto::CausalAssurance::Exact,
            from: ModelBindingEnd::Effect {
                operation: "network.download".into(),
                selection: EffectSelection::First,
            },
            to: ModelBindingEnd::Port(Port::Stdout),
        }];
        if !options.no_stdin {
            bindings.push(ModelCausalBinding {
                assurance: effinterp_proto::CausalAssurance::Exact,
                from: ModelBindingEnd::Port(Port::Stdin),
                to: ModelBindingEnd::Effect {
                    operation: "network.upload".into(),
                    selection: EffectSelection::First,
                },
            });
        }
        bindings
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let (start, options, unknown) = ssh_option_walk(ctx.argv);
        unrecognized_arguments_boundary(builder, model_node, &["network", "process"], &unknown);
        if options.unresolved_options {
            return;
        }
        if options.no_connect {
            builder.boundary(Boundary {
                reason: BoundaryReason::MODEL_COVERAGE,
                class: BoundaryClass::Unmodeled,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: vec![Domain::new("filesystem"), Domain::new("process")],
                provenance: vec![model_node],
                limit: None,
                detail: Some(
                    "ssh local query/configuration or multiplex control is unmodeled".into(),
                ),
            });
            return;
        }
        let Some(host_word) = ctx.argv.get(start) else {
            return;
        };
        let literal_destination = host_word
            .as_literal()
            .map(|text| ssh_destination_parts(text, options.port));
        let host_parts = ssh_host_parts(host_word);
        let resource = match &literal_destination {
            Some(_) => ResourceExpr::Concrete {
                identity: ssh_destination(host_word.as_literal().unwrap(), options.port),
            },
            None => remote_endpoint(host_parts.clone(), "ssh"),
        };
        arg_effect(
            builder,
            ctx,
            model_node,
            start as u32,
            "network.connect",
            resource,
            Default::default(),
        );
        builder.declare_coverage(Domain::new("network"), CoverageLevel::Full);

        if !options.no_command || options.stdio_forward.is_some() {
            let (index, stream_resource) = if let Some(forward) = &options.stdio_forward {
                (
                    forward.index,
                    forward
                        .value
                        .as_literal()
                        .map(ssh_forward_destination)
                        .unwrap_or_else(|| unresolved_resource("network")),
                )
            } else {
                (
                    start as u32,
                    match &literal_destination {
                        Some(_) => ResourceExpr::Concrete {
                            identity: ssh_destination(
                                host_word.as_literal().unwrap(),
                                options.port,
                            ),
                        },
                        None => remote_endpoint(host_parts.clone(), "ssh"),
                    },
                )
            };
            arg_effect(
                builder,
                ctx,
                model_node,
                index,
                "network.download",
                stream_resource.clone(),
                BTreeMap::new(),
            );
            if !options.no_stdin {
                arg_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    "network.upload",
                    stream_resource,
                    BTreeMap::new(),
                );
            }
        }
        let no_stdin = options.no_stdin;
        let loopback = literal_destination
            .as_ref()
            .is_some_and(|destination| ssh_loopback(destination, &options));
        let invoking_login = loopback
            && options.user.is_none()
            && literal_destination
                .as_ref()
                .is_some_and(|destination| destination.user.is_none())
            && builder.preserves_invoking_identity(Some(builder.current_execution()));
        let login_home = invoking_login
            .then(|| ctx.nest.account_home())
            .flatten()
            .filter(|home| crate::paths::is_absolute(home))
            .map(|home| {
                let node = builder.node(
                    ProvenanceKind::HostContext {
                        name: "HOME".into(),
                    },
                    &[],
                );
                (home, node)
            });
        // The command is read as this host's, but the default configuration
        // files were not: a `Host` entry for the name may send it elsewhere.
        if loopback {
            builder.boundary(Boundary {
                reason: BoundaryReason::ENVIRONMENT_CONFIGURATION,
                class: BoundaryClass::Unresolved,
                scope: BoundaryScope::Environment,
                // A relative operand can need the account home without reading $HOME.
                affected_resource: (invoking_login && login_home.is_none()).then(|| {
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::EnvironmentVariable { name: "HOME".into() },
                    }
                }),
                callee: None,
                domains: vec![
                    Domain::new("filesystem"),
                    Domain::new("process"),
                    Domain::new("environment"),
                ],
                provenance: vec![model_node],
                limit: None,
                detail: Some(
                    "ssh configuration files, which may redirect a loopback destination, are not read"
                        .to_string(),
                ),
            });
        }
        let mut jumps = options.jumps;
        let mut option_commands = Vec::new();
        for option in options.config {
            let Some((key, value)) = ssh_config_option(&option.value) else {
                continue;
            };
            match key.as_str() {
                "proxyjump" => jumps.push(SshOptionOperand {
                    index: option.index,
                    value,
                }),
                _ => {
                    if let Some(detail) = ssh_client_command_option(&key) {
                        option_commands.push((
                            detail,
                            SshOptionOperand {
                                index: option.index,
                                value,
                            },
                        ));
                    }
                }
            }
        }
        for jump in jumps {
            ssh_jump_effect(builder, ctx, model_node, &jump);
        }
        if let Some(forward) = &options.stdio_forward {
            let resource = match forward.value.as_literal() {
                Some(text) => ssh_forward_destination(text),
                None => unresolved_resource("network"),
            };
            arg_effect(
                builder,
                ctx,
                model_node,
                forward.index,
                "network.connect",
                resource,
                Default::default(),
            );
        }

        let parsed_host = literal_destination
            .as_ref()
            .map(|destination| destination.host.as_str());
        let parsed_port = literal_destination
            .as_ref()
            .and_then(|destination| destination.port)
            .or(options.port)
            .unwrap_or(22);
        let parsed_user = options
            .user
            .as_ref()
            .and_then(|user| user.value.as_literal())
            .or_else(|| {
                literal_destination
                    .as_ref()
                    .and_then(|destination| destination.user.as_deref())
            });
        for (unrecoverable_detail, command) in option_commands {
            nest_ssh_client_command(
                builder,
                ctx,
                model_node,
                unrecoverable_detail,
                command,
                parsed_host,
                parsed_port,
                parsed_user,
            );
        }

        if options.no_command || options.stdio_forward.is_some() {
            return;
        }

        let remote = &ctx.argv[(start + 1).min(ctx.argv.len())..];
        if remote.is_empty() {
            if no_stdin {
                return;
            }
            if let Some(source) = ctx.stdin_literal() {
                let endpoint = host_word.render_raw();
                let mut provenance = vec![model_node];
                provenance.extend(ctx.stdin.unwrap().provenance.iter().copied());
                ctx.nest.nest(
                    builder,
                    ssh_login(
                        Transition::file(Subject::Shell {
                            source: source.to_string(),
                            cwd: None,
                            context: Default::default(),
                        })
                        .kind(ExecutionEdgeKind::Launch),
                        (!loopback).then_some(endpoint),
                        login_home,
                    ),
                    &provenance,
                    ctx.depth,
                );
            } else if ctx.stdin.is_none() {
                // With no command the account's login shell runs what ssh
                // is given on stdin. Whether that is another stage's output
                // or the session's own stdin is settled for the stage after
                // this model, which restates the source as `interactive`
                // for the latter; no remote shell is nested, so a plain
                // `ssh host` states no code Nah did not read.
                code_execution(
                    effinterp_proto::RequestAssurance::Conservative,
                    builder,
                    ctx,
                    model_node,
                    None,
                    "stdin",
                    BTreeMap::new(),
                );
            } else if ctx.stdin.is_some() {
                builder.boundary(Boundary {
                    reason: BoundaryReason::REMOTE_COMMAND,
                    class: BoundaryClass::Unmodeled,
                    scope: BoundaryScope::Invocation,
                    affected_resource: None,
                    callee: None,
                    domains: vec![
                        Domain::new("filesystem"),
                        Domain::new("process"),
                        Domain::new("environment"),
                    ],
                    provenance: vec![model_node],
                    limit: None,
                    detail: Some(
                        "remote shell reads stdin that is not statically recoverable".to_string(),
                    ),
                });
            }
            return;
        }
        let (remote_start, remote) =
            if remote.len() > 1 && remote.first().and_then(Word::as_literal) == Some("--") {
                (start + 2, &remote[1..])
            } else {
                (start + 1, remote)
            };
        if options.subsystem || remote.first().and_then(Word::as_literal) == Some("-s") {
            unresolved_remote_command(
                builder,
                ctx,
                model_node,
                remote,
                host_word,
                "command names an ssh subsystem",
            );
            return;
        }
        if remote.iter().all(|word| !has_unknown(word)) {
            let source = remote
                .iter()
                .map(Word::render_raw)
                .collect::<Vec<_>>()
                .join(" ");
            let endpoint = literal_destination.map_or_else(
                || Word::new(host_parts).render_raw(),
                |destination| destination.realm_endpoint(),
            );
            let arg = arg_node(builder, ctx, remote_start as u32);
            let mut streams = builder.inherited_execution_streams();
            if no_stdin {
                streams.stdin = None;
                streams.stdin_value = Some(effinterp_proto::ExecutionStreamValue {
                    value: ResourceExpr::Literal {
                        value: String::new(),
                    },
                    provenance: vec![model_node],
                });
            } else {
                // The remote command reads what ssh itself is given on stdin,
                // so bytes piped to ssh reach a remote shell that runs them.
                streams.stdin = Some(effinterp_proto::ExecutionStreamRef {
                    node: builder.current_execution(),
                    stream: effinterp_proto::ExecutionStream::Stdin,
                });
            }
            ctx.nest.nest(
                builder,
                ssh_login(
                    Transition::file(Subject::Shell {
                        source,
                        cwd: None,
                        context: Default::default(),
                    })
                    .kind(ExecutionEdgeKind::Launch),
                    (!loopback).then_some(endpoint),
                    login_home,
                )
                .streams(streams),
                &[model_node, arg],
                ctx.depth,
            );

            return;
        }
        // sshd hands the remote words, joined by spaces, to the login shell
        // as the script of its `-c`. Words this analysis cannot read are still
        // the code that shell runs, so the launched command states them as
        // executed code: a decoded script sent as the remote command is then
        // code the remote host runs, as it is for `docker exec box sh -c`.
        // The login shell itself is not named.
        let launched = builder.next_execution();
        unresolved_remote_command(
            builder,
            ctx,
            model_node,
            remote,
            host_word,
            "remote command contains an expansion that is not statically recoverable",
        );
        if builder.next_execution() == launched {
            return;
        }
        // Each remote word is the launched command's own argument, forwarded
        // from the ssh argument that supplied it.
        let mut provenance: Vec<_> = (remote_start..ctx.argv.len())
            .map(|index| {
                let supplied = arg_node(builder, ctx, index as u32);
                builder.node(
                    effinterp_proto::ProvenanceKind::Argument {
                        index: (index - remote_start) as u32,
                    },
                    &[supplied],
                )
            })
            .collect();
        provenance.push(model_node);
        builder.push_realm(ExecutionRealm::Remote {
            endpoint: host_word.render_raw(),
        });
        builder.push_execution(launched);
        builder.effect(effinterp_proto::Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: effinterp_proto::Operation::new("process.code_execution"),
            resource: unresolved_resource("process"),
            attributes: [(
                "source".to_string(),
                effinterp_proto::AttrValue::String("argument".into()),
            )]
            .into(),
            modality: effinterp_proto::Modality::May,
            realm: ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance,
        });
        builder.pop_execution();
        builder.pop_realm();
    }
}

fn ssh_jump_effect(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    jump: &SshOptionOperand,
) {
    if let Some(value) = jump.value.as_literal() {
        for destination in value.split(',') {
            arg_effect(
                builder,
                ctx,
                model_node,
                jump.index,
                "network.connect",
                ResourceExpr::Concrete {
                    identity: ssh_destination(destination, None),
                },
                Default::default(),
            );
        }
        return;
    }
    arg_effect(
        builder,
        ctx,
        model_node,
        jump.index,
        "network.connect",
        remote_endpoint(ssh_host_parts(&jump.value), "ssh"),
        Default::default(),
    );
}

fn unresolved_remote_command(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    remote: &[Word],
    host_word: &Word,
    detail: &str,
) {
    let boundary = builder.boundary_with_coverage(
        Boundary {
            reason: BoundaryReason::REMOTE_COMMAND,
            class: BoundaryClass::Unmodeled,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: vec![
                Domain::new("filesystem"),
                Domain::new("process"),
                Domain::new("environment"),
            ],
            provenance: vec![model_node],
            limit: None,
            detail: Some(detail.to_string()),
        },
        CoverageLevel::None,
    );
    let endpoint = host_word.render_raw();
    ctx.nest.unresolved_exec(
        builder,
        remote,
        &[model_node],
        boundary,
        ExecutionRealm::Remote { endpoint },
        ExecutionEdgeKind::Launch,
    );
}

/// The command an ssh login runs. A known login home supplies both HOME and
/// its initial directory. `endpoint` is the remote machine, or `None` for loopback.
fn ssh_login(
    transition: Transition,
    endpoint: Option<String>,
    home: Option<(&str, ProvenanceRef)>,
) -> Transition {
    let transition = match endpoint {
        Some(endpoint) => transition.realm(ExecutionRealm::Remote { endpoint }),
        None => transition.inherit_environment(false),
    };
    if let Some((home, proof)) = home {
        transition
            .environment(
                BTreeMap::from([(
                    "HOME".into(),
                    Some(ResourceExpr::Literal { value: home.into() }),
                )]),
                BTreeMap::from([("HOME".into(), proof)]),
                Default::default(),
            )
            .source_cwd(Some(home))
            .runtime_cwd(Some(home))
            .cwd(crate::value::fs_path_resource(home), Some(proof))
    } else {
        transition
            .source_cwd(None)
            .runtime_cwd(None)
            .cwd(Some(ResourceExpr::Parameter { name: "cwd".into() }), None)
    }
}
