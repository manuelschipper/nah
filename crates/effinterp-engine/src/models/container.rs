//! Container runtimes: `docker`/`podman`. `docker exec` runs a
//! command inside a container — that command is nested and its effects
//! compose into the plan (the design's `docker exec postgres -> psql -> SQL`
//! chain). Container operations use a small `container.*` taxonomy targeting
//! a typed `Container` identity; unknown subcommands stay opaque.

mod compose;
mod container_build;
mod container_cleanup;
mod container_copy;
mod container_execution;
mod container_inspection;
mod container_lifecycle;
mod container_options;
mod container_storage;
mod daemon_transport;
mod docker_login;
mod image_registry;
mod nerdctl;

pub(crate) use container_storage::project_bind_mount_effects;

use effinterp_model_schema::EffectSelection;
use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CausalAssurance, CoverageLevel, Domain,
    Port, ProvenanceRef, ResourceExpr, ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, inner_start, scan_pflag};
use crate::models::common::{Attrs, arg_effect, unrecognized_arguments_boundary};
use crate::models::{CommandModel, InvocationCtx, ModelBindingEnd, ModelCausalBinding};
use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};

use compose::model_compose;
use container_build::model_container_build;
use container_cleanup::{emit_container_cleanup, emit_docker_volume_remove};
use container_copy::model_container_copy;
use container_execution::{ContainerRunMode, model_container_exec, model_container_run};
use container_inspection::{
    emit_running_container_selection, model_container_inspection, ps_outputs_all_running_containers,
};
use container_lifecycle::model_container_lifecycle;
use daemon_transport::model_daemon_transport;
use docker_login::{model_docker_login, stdin_credential_login};
use image_registry::model_image_registry_operation;

pub(super) use container_execution::container_stdin;
pub(super) use nerdctl::with_nerdctl_runtime_effects;

pub(super) fn container_models() -> Vec<Box<dyn CommandModel>> {
    vec![Box::new(Docker)]
}

const DOMAINS: [&str; 4] = ["container", "filesystem", "network", "process"];
const ROOT_VALUE_FLAGS: [&str; 12] = [
    "-H",
    "--host",
    "-c",
    "--context",
    "--connection",
    "--url",
    "--config",
    "-l",
    "--log-level",
    "--tlscacert",
    "--tlscert",
    "--tlskey",
];

/// docker / podman: a compatible CLI surface.
struct Docker;

impl CommandModel for Docker {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "docker/cli@v6"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["docker", "podman", "docker-compose", "podman-compose"]
    }

    fn stdout_value_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        if !ps_outputs_all_running_containers(argv) {
            return Vec::new();
        }
        vec![ModelCausalBinding {
            assurance: CausalAssurance::Exact,
            from: ModelBindingEnd::Effect {
                operation: "container.resource.read".into(),
                selection: EffectSelection::All,
            },
            to: ModelBindingEnd::Port(Port::Stdout),
        }]
    }

    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        if stdin_credential_login(argv).is_none() {
            return Vec::new();
        }
        ["credential.write", "network.upload"]
            .into_iter()
            .map(|operation| ModelCausalBinding {
                assurance: CausalAssurance::Exact,
                from: ModelBindingEnd::Port(Port::Stdin),
                to: ModelBindingEnd::Effect {
                    operation: operation.into(),
                    selection: EffectSelection::All,
                },
            })
            .collect()
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        builder.declare_coverage(Domain::new("container"), CoverageLevel::Full);
        builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);

        if ctx
            .argv
            .first()
            .and_then(|word| crate::exec::dispatch_program_name(word, ctx.os_dialect(builder)))
            .is_some_and(|command| matches!(command, "docker-compose" | "podman-compose"))
        {
            model_compose(builder, ctx, model_node, 1);
            return;
        }

        // Skip global options preceding the subcommand.
        let (i, _) = inner_start(ctx.argv, 1, &ROOT_VALUE_FLAGS, false);
        // `--` ends option parsing for the root command, which takes no
        // operands of its own: the words after it are not a subcommand, so
        // the invocation names no operation this model can decide.
        if ctx.argv[1..i]
            .iter()
            .any(|word| word.as_literal() == Some("--"))
        {
            builder.boundary(Boundary {
                reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                class: BoundaryClass::Unmodeled,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: DOMAINS.iter().map(|d| Domain::new(*d)).collect(),
                provenance: vec![model_node],
                limit: None,
                detail: Some("option terminator before a subcommand".into()),
            });
            return;
        }
        let Some((sub_index, sub)) = ctx
            .argv
            .get(i)
            .and_then(Word::as_literal)
            .map(|s| (i, s.to_string()))
        else {
            return;
        };
        let docker_pull = sub == "pull" && container_runtime(ctx) == "docker";
        let value_flags: &[_] = if docker_pull {
            &ROOT_VALUE_FLAGS
                .into_iter()
                .filter(|name| !matches!(*name, "--connection" | "--url"))
                .collect::<Vec<_>>()
        } else {
            &ROOT_VALUE_FLAGS
        };
        let switches = &[
            "--help",
            "-h",
            "--version",
            "-v",
            "--tls",
            "--tlsverify",
            "-D",
            "--debug",
        ];
        let global = scan_pflag(
            &ctx.argv[..sub_index],
            &FlagSpec {
                allow_abbreviation: false,
                value_flags,
                known_flags: switches,
            },
        );
        let audit_globals = docker_pull
            || matches!(
                sub.as_str(),
                "system"
                    | "volume"
                    | "machine"
                    | "info"
                    | "compose"
                    | "ps"
                    | "stop"
                    | "kill"
                    | "restart"
                    | "pause"
            );
        let mut rejected = global.pflag_rejections(switches);
        if audit_globals {
            rejected.extend_from_slice(&global.unknown_flags);
            rejected.extend(
                global
                    .flags
                    .iter()
                    .filter(|flag| value_flags.contains(&flag.name) && flag.value.is_none())
                    .map(|flag| (flag.index, flag.name.to_string())),
            );
        }
        if !rejected.is_empty() {
            unrecognized_arguments_boundary(builder, model_node, &DOMAINS, &rejected);
            builder.argument_rejection(
                model_node,
                "the container CLI may reject these global options",
            );
        }
        if global.pflag_informational() {
            return;
        }
        // Podman's remote selectors do not belong to Docker and the remote
        // Podman client refuses the local-only `system reset`.
        if audit_globals
            && (!global.operands.is_empty()
                || global.has(&["--connection", "--url"])
                    && (container_runtime(ctx) != "podman"
                        || sub == "system"
                            && ctx.argv.get(sub_index + 1).and_then(Word::as_literal)
                                == Some("reset")))
        {
            return;
        }
        // `exec`, `run` and `create` read it where they start the command,
        // whose process table depends on which daemon runs it.
        if matches!(
            sub.as_str(),
            "push"
                | "pull"
                | "buildx"
                | "cp"
                | "build"
                | "rm"
                | "kill"
                | "stop"
                | "start"
                | "restart"
                | "pause"
                | "unpause"
                | "ps"
        ) || (sub == "image"
            && ctx.argv.get(sub_index + 1).and_then(Word::as_literal) == Some("push"))
        {
            model_daemon_transport(builder, ctx, model_node, i);
        }
        // Docker registers `--help` on every command, so a disabled help
        // option may sit between a command group and its verb.
        let mut verb_index = sub_index + 1;
        if container_runtime(ctx) == "docker" && matches!(sub.as_str(), "system" | "volume") {
            while let Some(text) = ctx.argv.get(verb_index).and_then(Word::as_literal) {
                match text.strip_prefix("--help") {
                    Some("" | "=1" | "=t" | "=T" | "=TRUE" | "=true" | "=True") => return,
                    Some("=0" | "=f" | "=F" | "=FALSE" | "=false" | "=False") => verb_index += 1,
                    _ => break,
                }
            }
        }
        let verb = ctx.argv.get(verb_index).and_then(Word::as_literal);
        match sub.as_str() {
            "login" if container_runtime(ctx) == "docker" => {
                model_docker_login(builder, ctx, model_node);
            }
            "machine" if container_runtime(ctx) == "podman" && verb == Some("reset") => {
                emit_container_cleanup(builder, ctx, model_node, sub_index, verb_index, &sub);
            }
            "volume"
                if container_runtime(ctx) == "docker" && matches!(verb, Some("rm" | "remove")) =>
            {
                emit_docker_volume_remove(builder, ctx, model_node, verb_index);
            }
            "system" | "volume"
                if verb == Some("prune")
                    || sub == "system"
                        && container_runtime(ctx) == "podman"
                        && verb == Some("reset") =>
            {
                emit_container_cleanup(builder, ctx, model_node, sub_index, verb_index, &sub);
            }
            "system" | "machine" | "info"
                if model_container_inspection(builder, ctx, model_node, i, &sub, verb_index) => {}
            "push" => super::artifact::docker_push(builder, ctx, model_node, sub_index + 1),
            "image" if ctx.argv.get(sub_index + 1).and_then(Word::as_literal) == Some("push") => {
                super::artifact::docker_push(builder, ctx, model_node, sub_index + 2)
            }
            "ps" if ps_outputs_all_running_containers(ctx.argv) => {
                emit_running_container_selection(builder, ctx, model_node, sub_index)
            }
            "pull" => model_image_registry_operation(
                builder,
                ctx,
                model_node,
                sub_index,
                "network.download",
            ),
            "image"
                if matches!(
                    ctx.argv.get(sub_index + 1).and_then(Word::as_literal),
                    Some("inspect" | "ls")
                ) => {}
            "buildx" if ctx.argv.get(sub_index + 1).and_then(Word::as_literal) == Some("build") => {
                model_container_build(builder, ctx, model_node, sub_index + 2, false);
            }
            "buildx"
                if ctx.argv.get(sub_index + 1).and_then(Word::as_literal) == Some("imagetools")
                    && matches!(
                        ctx.argv.get(sub_index + 2).and_then(Word::as_literal),
                        Some("create" | "inspect")
                    ) =>
            {
                let operation = if ctx.argv[sub_index + 2].as_literal() == Some("create") {
                    "network.upload"
                } else {
                    "network.request"
                };
                model_image_registry_operation(builder, ctx, model_node, sub_index + 2, operation);
            }
            "compose" => model_compose(builder, ctx, model_node, sub_index + 1),
            "container" if verb == Some("run") => {
                let transport = model_daemon_transport(builder, ctx, model_node, sub_index);
                model_container_run(
                    builder,
                    ctx,
                    model_node,
                    sub_index + 2,
                    ContainerRunMode::Run,
                    transport,
                );
            }
            "exec" => {
                let transport = model_daemon_transport(builder, ctx, model_node, i);
                model_container_exec(builder, ctx, model_node, sub_index + 1, false, transport)
            }
            "run" | "create" => {
                let transport = model_daemon_transport(builder, ctx, model_node, i);
                let mode = if sub == "run" {
                    ContainerRunMode::Run
                } else {
                    ContainerRunMode::Create
                };
                model_container_run(builder, ctx, model_node, sub_index + 1, mode, transport)
            }
            "cp" => model_container_copy(builder, ctx, model_node, sub_index + 1),
            "build" => model_container_build(builder, ctx, model_node, sub_index + 1, false),
            "rm" | "kill" | "stop" | "start" | "restart" | "pause" | "unpause" => {
                model_container_lifecycle(builder, ctx, model_node, sub_index + 1, &sub)
            }
            other => {
                builder.boundary(Boundary {
                    reason: BoundaryReason::UNMODELED_SUBCOMMAND,
                    class: BoundaryClass::Unmodeled,
                    scope: BoundaryScope::Invocation,
                    affected_resource: None,
                    callee: None,
                    domains: DOMAINS.iter().map(|d| Domain::new(*d)).collect(),
                    provenance: vec![model_node],
                    limit: None,
                    detail: Some(format!("docker {other}")),
                });
            }
        }
    }
}

fn emit_container_effect(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    operation: &str,
    word: Option<&Word>,
    attributes: Attrs,
) {
    let resource = match word.and_then(Word::as_literal) {
        Some(name) => ResourceExpr::Concrete {
            identity: ResourceIdentity::Container {
                runtime: container_runtime(ctx),
                name: Some(name.to_string()),
                image: None,
                storage: Vec::new(),
            },
        },
        None => unresolved_resource("container"),
    };
    arg_effect(
        builder, ctx, model_node, index, operation, resource, attributes,
    );
}

fn container_runtime(ctx: &InvocationCtx<'_>) -> String {
    let runtime =
        effinterp_proto::normalize_container_runtime(ctx.argv[0].as_literal().unwrap_or("docker"));
    runtime
        .strip_suffix("-compose")
        .unwrap_or(&runtime)
        .to_string()
}

/// Split at the first literal separator without flattening symbolic word parts.
pub(super) fn split_word_once(word: &Word, separator: char) -> Option<(Word, Word)> {
    let mut before = Vec::new();
    let mut after = Vec::new();
    let mut found = false;
    for part in &word.parts {
        if !found
            && let WordPart::Literal(text) = part
            && let Some((left, right)) = text.split_once(separator)
        {
            if !left.is_empty() {
                before.push(WordPart::Literal(left.to_string()));
            }
            if !right.is_empty() {
                after.push(WordPart::Literal(right.to_string()));
            }
            found = true;
        } else if found {
            after.push(part.clone());
        } else {
            before.push(part.clone());
        }
    }
    found.then(|| (Word::new(before), Word::new(after)))
}
