use std::collections::BTreeMap;

use effinterp_proto::{
    AttrValue, ContainerStorage, CoverageLevel, Domain, Effect, ExecutionEdgeKind, Modality,
    Operation, ProvenanceRef, ResourceExpr, ResourceIdentity,
};

use super::container_options::scan_container_operand_options;
use super::container_storage::{parse_container_storage, project_bind_mount_effects};
use super::daemon_transport::DaemonTransport;
use super::{DOMAINS, container_runtime, emit_container_effect};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::{
    DOCKER_COMPOSE_EXEC, DOCKER_COMPOSE_RUN, DOCKER_EXEC, DOCKER_RUN, Scanned,
};
use crate::models::common::{
    Attrs, arg_effect, arg_node, fs_arg_effect, fs_arg_node, unrecognized_arguments_boundary,
};
use crate::nest::{Transition, word_resource};
use crate::value::unresolved_resource;
use crate::word::Word;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ContainerRunMode {
    Run,
    /// Records the new container without launching its command.
    Create,
    Compose,
}

/// Container exec uses the container operand to locate the nested command unless `--latest` omits it.
pub(super) fn model_container_exec(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    start: usize,
    compose: bool,
    transport: DaemonTransport,
) {
    let ContainerExecContext {
        operand_index: i,
        workdir,
        environment,
        environment_sources,
        attributes,
        unknown_flags,
        operand_ambiguous,
        latest,
        stdin_attached,
    } = match container_exec_context(ctx.argv, start, compose) {
        Ok(context) => context,
        Err((index, flag)) => {
            unrecognized_arguments_boundary(builder, model_node, &DOMAINS, &[(index as u32, flag)]);
            return;
        }
    };
    unrecognized_arguments_boundary(builder, model_node, &DOMAINS, &unknown_flags);
    if operand_ambiguous {
        emit_container_effect(
            builder,
            ctx,
            model_node,
            i as u32,
            "container.exec",
            None,
            attributes,
        );
        return;
    }
    let container = (!latest).then(|| ctx.argv.get(i)).flatten();
    if !latest && container.is_none() {
        return;
    }
    emit_container_effect(
        builder,
        ctx,
        model_node,
        i as u32,
        "container.exec",
        container,
        attributes,
    );
    exec_in_container(
        builder,
        ctx,
        model_node,
        i,
        container,
        workdir,
        environment,
        environment_sources,
        latest,
        stdin_attached,
        transport,
    );
}

/// A supplied command runs inside the new container, with bind mount effects projected to the caller.
pub(super) fn model_container_run(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    start: usize,
    mode: ContainerRunMode,
    transport: DaemonTransport,
) {
    // Volume mounts expose host paths into the container.
    let spec = if mode == ContainerRunMode::Compose {
        &DOCKER_COMPOSE_RUN
    } else {
        &DOCKER_RUN
    };
    let (scanned, i, operand_ambiguous) =
        scan_container_operand_options(ctx.argv, start, spec, false);
    let stdin_attached =
        stdin_attachment(ctx.argv, &scanned, mode == ContainerRunMode::Compose) != Some(false);
    let unknown_flags = unread_flags(ctx.argv, scanned.unknown_flags);
    let mut storage = Vec::new();
    let mut storage_provenance = Vec::new();
    let mut name = None;
    let mut workdir = None;
    let mut environment = BTreeMap::new();
    let mut environment_sources = BTreeMap::new();
    let mut entrypoint = None;
    let mut attributes = Attrs::new();
    // Only a positive `--pids-limit` bounds the container's processes: -1
    // and 0 mean no limit. Without one the daemon's default applies, which
    // the analysis does not read (Docker's is none; Podman's
    // `containers.conf` may set one), so the container counts as unbounded.
    let mut pids_limited = false;
    for flag in scanned.flags {
        if flag.name == "--privileged" {
            attributes.insert("privileged".to_string(), AttrValue::Bool(true));
        }
        let Some(value) = flag.value else {
            if spec.value_flags.contains(&flag.name)
                && (![
                    "-v",
                    "--volume",
                    "--mount",
                    "--name",
                    "-w",
                    "--workdir",
                    "-e",
                    "--env",
                ]
                .contains(&flag.name)
                    || ctx.argv[flag.index as usize].as_literal() != Some(flag.name))
            {
                unrecognized_arguments_boundary(
                    builder,
                    model_node,
                    &DOMAINS,
                    &[(flag.index, ctx.argv[flag.index as usize].render_raw())],
                );
                return;
            }
            match flag.name {
                "--name" => name = None,
                "-w" | "--workdir" => workdir = None,
                _ => {}
            }
            continue;
        };
        let index = flag.value_index.unwrap();
        match flag.name {
            "-v" | "--volume" | "--mount" => {
                if let Some(mount) = parse_container_storage(
                    &value,
                    ctx.cwd.or(ctx.runtime_cwd),
                    flag.name == "--mount",
                ) {
                    let node = if matches!(mount, ContainerStorage::BindMount { .. }) {
                        fs_arg_node(builder, ctx, index, &value)
                    } else {
                        arg_node(builder, ctx, index)
                    };
                    storage_provenance.push(node);
                    if let ContainerStorage::BindMount {
                        host_path,
                        read_only,
                        ..
                    } = &mount
                    {
                        builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
                        fs_arg_effect(
                            builder,
                            ctx,
                            model_node,
                            index,
                            &value,
                            if *read_only {
                                "filesystem.read"
                            } else {
                                "filesystem.write"
                            },
                            host_path.clone(),
                            Default::default(),
                        );
                    }
                    storage.push(mount);
                } else if value.as_literal().is_none()
                    && ctx.argv[flag.index as usize]
                        .literal_prefix()
                        .split('=')
                        .next()
                        == Some(flag.name)
                {
                    unrecognized_arguments_boundary(
                        builder,
                        model_node,
                        &DOMAINS,
                        &[(index, value.render_raw())],
                    );
                }
            }
            "--name" => name = value.as_literal().map(|value| (index, value.to_string())),
            "-w" | "--workdir" => workdir = Some((index, value)),
            "-e" | "--env" => {
                record_environment(&mut environment, &mut environment_sources, &value, index)
            }
            "--entrypoint" => {
                entrypoint = (value.as_literal() != Some("")).then_some((index as usize, value))
            }
            "--pids-limit" => {
                pids_limited = value
                    .as_literal()
                    .and_then(|limit| limit.parse::<i64>().ok())
                    .is_some_and(|limit| limit > 0);
            }
            option => record_container_value_attribute(&mut attributes, option, &value),
        }
    }
    unrecognized_arguments_boundary(builder, model_node, &DOMAINS, &unknown_flags);
    let op = match mode {
        ContainerRunMode::Run | ContainerRunMode::Compose => "container.run",
        ContainerRunMode::Create => "container.create",
    };
    let operand = (!operand_ambiguous).then(|| ctx.argv.get(i)).flatten();
    if operand.is_some() || operand_ambiguous {
        let mut identity_provenance = storage_provenance.clone();
        if mode != ContainerRunMode::Compose
            && ctx.tracks_host_context_environment()
            && let Some((index, _)) = &name
        {
            identity_provenance.push(arg_node(builder, ctx, *index));
        }
        run_effect(
            builder,
            ctx,
            model_node,
            i as u32,
            op,
            operand,
            name.as_ref().map(|(_, name)| name.clone()),
            storage.clone(),
            &identity_provenance,
            attributes,
            mode,
        );
    }
    // For `run`, a trailing command overrides the image or service entrypoint and
    // executes inside the container: its effects belong to the container's
    // realm, not the host. The operand identifies that realm.
    if mode != ContainerRunMode::Create && operand.is_some() {
        let trailing = &ctx.argv[(i + 1).min(ctx.argv.len())..];
        let command = entrypoint.as_ref().map(|(_, entrypoint)| {
            std::iter::once(entrypoint.clone())
                .chain(trailing.iter().cloned())
                .collect::<Vec<_>>()
        });
        let inner = command.as_deref().unwrap_or(trailing);
        if !inner.is_empty() {
            let arg = arg_node(
                builder,
                ctx,
                entrypoint.as_ref().map_or(i + 1, |(index, _)| *index) as u32,
            );
            let runtime = container_runtime(ctx);
            let realm = effinterp_proto::ExecutionRealm::Container {
                runtime,
                name: operand.map(Word::render_raw).unwrap_or_default(),
            };
            let mut argv_provenance = match &entrypoint {
                Some((index, _)) => ctx.argv_provenance_range(builder, *index..*index + 1),
                None => Vec::new(),
            };
            argv_provenance.extend(ctx.argv_provenance_range(builder, i + 1..ctx.argv.len()));
            let mut transition_provenance = vec![model_node, arg];
            if ctx.tracks_host_context_environment() {
                transition_provenance.push(arg_node(builder, ctx, i as u32));
            }
            let environment_nodes = if ctx.tracks_host_context_environment() {
                {
                    environment_sources
                        .into_iter()
                        .map(|(name, index)| (name, arg_node(builder, ctx, index)))
                        .collect()
                }
            } else {
                Default::default()
            };
            let cwd_node = workdir.as_ref().and_then(|(index, _)| {
                ctx.tracks_host_context_environment()
                    .then(|| arg_node(builder, ctx, *index))
            });
            {
                let cwd: Option<&Word> = workdir.as_ref().map(|(_, word)| word);
                {
                    let words: &[Word] = inner;
                    let effect_start = builder.effects_len();
                    ctx.nest.nest(
                        builder,
                        container_stdin(
                            Transition::exec(
                                words.iter().map(word_resource).collect(),
                                words.to_vec(),
                            )
                            .exec_cwd(cwd.and_then(Word::as_literal))
                            .cwd(
                                cwd.map(|cwd| crate::paths::resolve_fs_word(cwd, None)),
                                cwd_node,
                            ),
                            builder,
                            ctx,
                            model_node,
                            stdin_attached,
                        )
                        .runtime_cwd(ctx.nest.current_runtime_cwd().as_deref())
                        .argv_provenance(Some(argv_provenance.as_slice()))
                        .kind(ExecutionEdgeKind::ContainerRealm)
                        .realm(realm.clone())
                        .process_table(
                            transport.process_table(builder.current_process_table(), pids_limited),
                        )
                        .mounts(storage.clone())
                        .environment(
                            environment,
                            environment_nodes,
                            Default::default(),
                        ),
                        &transition_provenance,
                        ctx.depth,
                    );
                    project_bind_mount_effects(
                        builder,
                        effect_start,
                        &realm,
                        &storage,
                        &storage_provenance,
                    );
                };
            };
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn exec_in_container(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    container_index: usize,
    container: Option<&Word>,
    workdir: Option<(u32, Word)>,
    environment: BTreeMap<String, Option<ResourceExpr>>,
    environment_sources: BTreeMap<String, u32>,
    latest: bool,
    stdin_attached: bool,
    transport: DaemonTransport,
) {
    // The command after the container runs inside it: its effects belong
    // to the container's realm, not the host.
    let inner_start = if latest {
        container_index
    } else {
        container_index + 1
    };
    let inner = &ctx.argv[inner_start.min(ctx.argv.len())..];
    if inner.is_empty() {
        return;
    }
    let arg = arg_node(builder, ctx, inner_start as u32);
    let realm = effinterp_proto::ExecutionRealm::Container {
        runtime: container_runtime(ctx),
        name: container.map_or_else(|| "?".to_string(), Word::render_raw),
    };
    let argv_provenance = ctx.argv_provenance_range(builder, inner_start..ctx.argv.len());
    let mut transition_provenance = vec![model_node, arg];
    if ctx.tracks_host_context_environment() && !latest {
        transition_provenance.push(arg_node(builder, ctx, container_index as u32));
    }
    let environment_nodes = if ctx.tracks_host_context_environment() {
        {
            environment_sources
                .into_iter()
                .map(|(name, index)| (name, arg_node(builder, ctx, index)))
                .collect()
        }
    } else {
        Default::default()
    };
    let cwd_node = workdir.as_ref().and_then(|(index, _)| {
        ctx.tracks_host_context_environment()
            .then(|| arg_node(builder, ctx, *index))
    });
    {
        let cwd: Option<&Word> = workdir.as_ref().map(|(_, word)| word);
        {
            let words: &[Word] = inner;
            ctx.nest.nest(
                builder,
                container_stdin(
                    Transition::exec(words.iter().map(word_resource).collect(), words.to_vec())
                        .exec_cwd(cwd.and_then(Word::as_literal))
                        .cwd(
                            cwd.map(|cwd| crate::paths::resolve_fs_word(cwd, None)),
                            cwd_node,
                        ),
                    builder,
                    ctx,
                    model_node,
                    stdin_attached,
                )
                .runtime_cwd(ctx.nest.current_runtime_cwd().as_deref())
                .argv_provenance(Some(argv_provenance.as_slice()))
                .kind(ExecutionEdgeKind::ContainerRealm)
                .realm(realm)
                // The container's limits were set when it was created,
                // which this invocation does not show.
                .process_table(transport.process_table(builder.current_process_table(), false))
                .mounts(Vec::new())
                .environment(environment, environment_nodes, Default::default()),
                &transition_provenance,
                ctx.depth,
            )
        };
    };
}

/// Whether the options attach the launcher's stdin to the command:
/// `-i`/`--interactive`, alone or with an explicit boolean (`-i=false`,
/// `--interactive=true`), the last one given deciding. `default` is what the
/// runtime does with none of them. None where that is not established: a
/// boolean this model cannot read, or another option it does not know, which
/// may be one that attaches stdin or takes the next word as its value.
fn stdin_attachment(argv: &[Word], scanned: &Scanned, default: bool) -> Option<bool> {
    let mut given = scanned
        .flags
        .iter()
        .filter(|flag| matches!(flag.name, "-i" | "--interactive") && flag.value.is_none())
        .map(|flag| (flag.index, Some(true)))
        .collect::<Vec<_>>();
    for (index, _) in &scanned.unknown_flags {
        match argv[*index as usize].split_assignment() {
            Some(("-i" | "--interactive", value)) => given.push((*index, parse_bool(&value))),
            _ => return None,
        }
    }
    given
        .into_iter()
        .max_by_key(|(index, _)| *index)
        .map_or(Some(default), |(_, attached)| attached)
}

/// Go's `strconv.ParseBool` spellings.
fn parse_bool(value: &Word) -> Option<bool> {
    match value.as_literal() {
        Some("1" | "t" | "T" | "true" | "TRUE" | "True") => Some(true),
        Some("0" | "f" | "F" | "false" | "FALSE" | "False") => Some(false),
        _ => None,
    }
}

/// The unknown options other than an `-i=BOOL` or `--interactive=BOOL`
/// whose boolean `stdin_attachment` reads.
fn unread_flags(argv: &[Word], unknown_flags: Vec<(u32, String)>) -> Vec<(u32, String)> {
    unknown_flags
        .into_iter()
        .filter(|(index, _)| {
            !matches!(argv[*index as usize].split_assignment(),
                Some(("-i" | "--interactive", value)) if parse_bool(&value).is_some())
        })
        .collect()
}

/// Gives a command launched inside a container its stdin. `docker`,
/// `podman` and `kubectl` attach their own stdin to it only under
/// `-i` (Compose attaches it by default); otherwise the command reads an
/// empty stdin, so bytes piped to the launcher do not reach it. `attached`
/// is false only where the options establish that stdin is not attached.
pub(in crate::models) fn container_stdin(
    transition: Transition,
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    attached: bool,
) -> Transition {
    if attached {
        return transition.stdin(ctx.stdin);
    }
    let node = builder.current_execution();
    transition.streams(effinterp_proto::ExecutionStreams {
        stdin: None,
        stdin_value: Some(effinterp_proto::ExecutionStreamValue {
            value: ResourceExpr::Literal {
                value: String::new(),
            },
            provenance: vec![model_node],
        }),
        stdout: Some(effinterp_proto::ExecutionStreamRef {
            node,
            stream: effinterp_proto::ExecutionStream::Stdout,
        }),
        stderr: Some(effinterp_proto::ExecutionStreamRef {
            node,
            stream: effinterp_proto::ExecutionStream::Stderr,
        }),
    })
}

/// The operand of `docker run` or `docker compose run`. A compose service
/// names the container because its image is only known from the compose file.
#[allow(clippy::too_many_arguments)]
fn run_effect(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    operation: &str,
    word: Option<&Word>,
    name: Option<String>,
    storage: Vec<ContainerStorage>,
    identity_provenance: &[ProvenanceRef],
    attributes: Attrs,
    mode: ContainerRunMode,
) {
    let resource = match word.and_then(Word::as_literal) {
        Some(operand) => ResourceExpr::Concrete {
            identity: ResourceIdentity::Container {
                runtime: container_runtime(ctx),
                name: if mode == ContainerRunMode::Compose {
                    Some(operand.to_string())
                } else {
                    name
                },
                image: (mode != ContainerRunMode::Compose).then(|| operand.to_string()),
                storage,
            },
        },
        None => unresolved_resource("container"),
    };
    if identity_provenance.is_empty() {
        arg_effect(
            builder, ctx, model_node, index, operation, resource, attributes,
        );
    } else {
        let mut provenance = vec![arg_node(builder, ctx, index)];
        provenance.extend_from_slice(identity_provenance);
        provenance.push(model_node);
        builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new(operation),
            resource,
            attributes,
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance,
        });
    }
}

struct ContainerExecContext {
    operand_index: usize,
    workdir: Option<(u32, Word)>,
    environment: BTreeMap<String, Option<ResourceExpr>>,
    environment_sources: BTreeMap<String, u32>,
    attributes: Attrs,
    unknown_flags: Vec<(u32, String)>,
    operand_ambiguous: bool,
    latest: bool,
    stdin_attached: bool,
}

fn container_exec_context(
    argv: &[Word],
    start: usize,
    compose: bool,
) -> Result<ContainerExecContext, (usize, String)> {
    let spec = if compose {
        &DOCKER_COMPOSE_EXEC
    } else {
        &DOCKER_EXEC
    };
    let (scanned, operand_index, operand_ambiguous) =
        scan_container_operand_options(argv, start, spec, true);
    let stdin_attached = stdin_attachment(argv, &scanned, compose) != Some(false);
    let mut context = ContainerExecContext {
        operand_index,
        workdir: None,
        environment: BTreeMap::new(),
        environment_sources: BTreeMap::new(),
        attributes: Attrs::new(),
        unknown_flags: unread_flags(argv, scanned.unknown_flags),
        operand_ambiguous,
        latest: false,
        stdin_attached,
    };
    for flag in scanned.flags {
        match flag.name {
            "--privileged" => {
                context
                    .attributes
                    .insert("privileged".into(), AttrValue::Bool(true));
            }
            "-l" | "--latest" if !compose => context.latest = true,
            _ => {}
        }
        let Some(value) = flag.value else {
            if spec.value_flags.contains(&flag.name) {
                return Err((flag.index as usize, argv[flag.index as usize].render_raw()));
            }
            continue;
        };
        let index = flag.value_index.unwrap();
        match flag.name {
            "-w" | "--workdir" => context.workdir = Some((index, value)),
            "-e" | "--env" => record_environment(
                &mut context.environment,
                &mut context.environment_sources,
                &value,
                index,
            ),
            _ => {}
        }
    }
    Ok(context)
}

fn record_environment(
    environment: &mut BTreeMap<String, Option<ResourceExpr>>,
    environment_sources: &mut BTreeMap<String, u32>,
    word: &Word,
    index: u32,
) {
    match word.split_assignment() {
        Some((name, value)) if !name.is_empty() => {
            environment.insert(name.to_string(), Some(word_resource(&value)));
            environment_sources.insert(name.to_string(), index);
        }
        None if word.as_literal().is_some_and(|value| !value.is_empty()) => {
            let value = word.as_literal().unwrap();
            environment.insert(
                value.to_string(),
                Some(ResourceExpr::Environment {
                    name: value.to_string(),
                }),
            );
            environment_sources.insert(value.to_string(), index);
        }
        _ => {}
    }
}

fn record_container_value_attribute(attributes: &mut Attrs, option: &str, value: &Word) {
    let Some(value) = value.as_literal() else {
        return;
    };
    let key = match option {
        "--pid" if value == "host" => "pid",
        "--network" | "--net" if value == "host" => "network",
        "--ipc" if value == "host" => "ipc",
        "--userns" if value == "host" => "userns",
        "--uts" if value == "host" => "uts",
        "--cap-add" => "cap_add",
        "--device" => "device",
        "--security-opt" => "security_opt",
        _ => return,
    };
    let mut values: Vec<String> = attributes
        .get(key)
        .and_then(|value| match value {
            AttrValue::String(value) => Some(value.split(',').map(str::to_string).collect()),
            _ => None,
        })
        .unwrap_or_default();
    values.extend(value.split(',').map(str::to_string));
    values.sort();
    values.dedup();
    attributes.insert(key.to_string(), AttrValue::String(values.join(",")));
}
