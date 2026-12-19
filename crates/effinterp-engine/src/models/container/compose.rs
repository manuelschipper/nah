use std::collections::BTreeMap;

use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    ProvenanceRef, ResourceExpr,
};

use super::container_build::model_container_build;
use super::container_execution::{ContainerRunMode, model_container_exec, model_container_run};
use super::container_options::{report_container_options, scan_container_options};
use super::daemon_transport::model_daemon_transport;
use super::{DOMAINS, container_runtime, emit_container_effect};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::{FlagSpec, Scanned, inner_start, parse_go_cli_bool, scan_pflag};
use crate::models::common::{
    Attrs, arg_effect, complete_list, fs_arg_effect, unrecognized_arguments_boundary,
};
use crate::value::unresolved_resource;
use crate::word::Word;

/// Compose configuration selectors determine which files up and build read without interpreting their contents.
pub(super) fn model_compose(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    start: usize,
) {
    let global_value = [
        "-f",
        "--file",
        "-p",
        "--project-name",
        "--project-directory",
        "--env-file",
        "--profile",
        "--parallel",
        "--progress",
        "--ansi",
    ];
    let (sub_index, _) = inner_start(ctx.argv, start, &global_value, false);
    let verb = ctx.argv.get(sub_index).and_then(Word::as_literal);
    let removal = matches!(verb, Some("down" | "rm"));
    let switches: &[&str] = if removal {
        &[
            "--compatibility",
            "--dry-run",
            "--help",
            "-h",
            "--version",
            "-v",
            "--all-resources",
        ]
    } else {
        &[
            "--compatibility",
            "--dry-run",
            "--help",
            "-h",
            "--version",
            "-v",
        ]
    };
    let root_spec = FlagSpec {
        allow_abbreviation: false,
        value_flags: &global_value,
        known_flags: switches,
    };
    let root = scan_pflag(&ctx.argv[start - 1..sub_index], &root_spec);
    let rejected = root
        .pflag_rejections(switches)
        .into_iter()
        .map(|(index, flag)| (index + start as u32 - 1, flag))
        .collect::<Vec<_>>();
    if !rejected.is_empty() {
        unrecognized_arguments_boundary(builder, model_node, &DOMAINS, &rejected);
        builder.argument_rejection(model_node, "Compose may reject this global boolean value");
    }
    // Compose v2 traverses its root options and runs the named command
    // whatever --version says. Standalone podman-compose selects version.
    if root.pflag_enabled(&["--help", "-h"])
        || removal
            && crate::exec::dispatch_program_name(&ctx.argv[0], ctx.os_dialect(builder))
                == Some("podman-compose")
            && root.pflag_enabled(&["--version", "-v"])
    {
        return;
    }
    // `exec` and `run` read it where they start the command.
    if matches!(verb, Some("down" | "rm" | "up" | "build")) {
        model_daemon_transport(builder, ctx, model_node, start.saturating_sub(1).max(1));
    }
    match verb {
        Some("up" | "build") => {
            let global = report_container_options(builder, model_node, root, start - 1, &root_spec);
            if !global.unknown_flags.is_empty() {
                return;
            }
            let mut files: Vec<(u32, Word)> = global
                .values_of(&["-f", "--file"])
                .into_iter()
                .map(|(index, file)| (index, file.clone()))
                .collect();
            builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
            let mut unresolved_selector = None;
            for (index, file) in global.values_of(&["--env-file"]) {
                fs_arg_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    file,
                    "filesystem.read",
                    ctx.resolve_fs_word(file),
                    Attrs::new(),
                );
                if file.as_literal().is_none() {
                    unresolved_selector = Some("--env-file");
                }
            }
            if files.is_empty() {
                match ctx.environment_value("COMPOSE_FILE") {
                    Some(ResourceExpr::Literal { value }) if !value.is_empty() => {
                        let separator = ctx.environment_value("COMPOSE_PATH_SEPARATOR");
                        let separator = match &separator {
                            None => Some(":"),
                            Some(ResourceExpr::Literal { value }) if !value.is_empty() => {
                                Some(value.as_str())
                            }
                            _ => None,
                        };
                        if let Some(separator) = separator {
                            files.extend(
                                value
                                    .split(separator)
                                    .filter(|p| !p.is_empty())
                                    .map(|path| (sub_index as u32, Word::literal(path))),
                            );
                        } else {
                            unresolved_selector = Some("COMPOSE_PATH_SEPARATOR");
                        }
                    }
                    None | Some(ResourceExpr::Literal { .. }) => {
                        // Env-file contents can select COMPOSE_FILE; do not invent a default.
                        if global.has(&["--env-file"]) {
                            unresolved_selector = Some("--env-file COMPOSE_FILE");
                        }
                    }
                    _ => unresolved_selector = Some("COMPOSE_FILE"),
                }
            }
            let project_directory = global.value_of(&["--project-directory"]);
            if files.is_empty()
                && project_directory.is_some_and(|directory| directory.as_literal().is_none())
            {
                unresolved_selector = Some("--project-directory");
            }
            if files.is_empty() && unresolved_selector.is_none() {
                let base = project_directory
                    .map(|directory| ctx.resolve_fs_word(directory))
                    .or_else(|| ctx.cwd_resource());
                fs_arg_effect(
                    builder,
                    ctx,
                    model_node,
                    sub_index as u32,
                    &Word::literal("compose.yaml"),
                    "filesystem.read",
                    ResourceExpr::Union {
                        alternatives: ["compose.yaml", "docker-compose.yml"]
                            .iter()
                            .map(|path| {
                                crate::paths::resolve_fs_word_with_cwd(
                                    &Word::literal(*path),
                                    base.clone(),
                                )
                            })
                            .collect(),
                    },
                    Attrs::new(),
                );
            }
            for (index, file) in files {
                if file.as_literal().is_none() || file.as_literal() == Some("-") {
                    unresolved_selector = Some("compose file");
                    continue;
                }
                fs_arg_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    &file,
                    "filesystem.read",
                    ctx.resolve_fs_word(&file),
                    Attrs::new(),
                );
            }
            if let Some(selector) = unresolved_selector {
                builder.boundary(Boundary {
                    reason: BoundaryReason::UNRESOLVED_SOURCE,
                    class: BoundaryClass::Unmodeled,
                    scope: BoundaryScope::Invocation,
                    affected_resource: None,
                    callee: None,
                    domains: vec![Domain::new("filesystem")],
                    provenance: vec![model_node],
                    limit: None,
                    detail: Some(format!("docker compose configuration selector: {selector}")),
                });
            }
            if global.has(&["--dry-run"]) {
                return;
            }
            if ctx.argv[sub_index].as_literal() == Some("build") {
                model_container_build(builder, ctx, model_node, sub_index + 1, true);
            } else {
                let parsed = scan_container_options(
                    builder,
                    model_node,
                    &ctx.argv[sub_index..],
                    sub_index,
                    &FlagSpec {
                        allow_abbreviation: false,
                        value_flags: &[
                            "--pull",
                            "--scale",
                            "--timeout",
                            "-t",
                            "--exit-code-from",
                            "--wait-timeout",
                            "--attach",
                            "--no-attach",
                        ],
                        known_flags: &[
                            "-d",
                            "--detach",
                            "--build",
                            "--no-build",
                            "--no-deps",
                            "--force-recreate",
                            "--no-recreate",
                            "--remove-orphans",
                            "--wait",
                            "--quiet-pull",
                            "--renew-anon-volumes",
                            "-V",
                            "--abort-on-container-exit",
                        ],
                    },
                );
                let download =
                    parsed.value_of(&["--pull"]).and_then(Word::as_literal) != Some("never");
                let services = if parsed.unknown_flags.is_empty() {
                    parsed.operands
                } else {
                    Vec::new()
                };
                let indices: Vec<u32> = if services.is_empty() {
                    vec![sub_index as u32]
                } else {
                    services.iter().map(|(index, _)| *index).collect()
                };
                for index in indices {
                    emit_container_effect(
                        builder,
                        ctx,
                        model_node,
                        index,
                        "container.start",
                        None,
                        Attrs::new(),
                    );
                }
                builder.declare_coverage(Domain::new("network"), CoverageLevel::Full);
                if download {
                    arg_effect(
                        builder,
                        ctx,
                        model_node,
                        sub_index as u32,
                        "network.download",
                        unresolved_resource("network"),
                        Attrs::new(),
                    );
                }
            }
        }
        Some("exec") => {
            let transport =
                model_daemon_transport(builder, ctx, model_node, start.saturating_sub(1).max(1));
            model_container_exec(builder, ctx, model_node, sub_index + 1, true, transport);
        }
        Some("run") => {
            let transport =
                model_daemon_transport(builder, ctx, model_node, start.saturating_sub(1).max(1));
            model_container_run(
                builder,
                ctx,
                model_node,
                sub_index + 1,
                ContainerRunMode::Compose,
                transport,
            );
        }
        Some("down" | "rm") => {
            let global = report_container_options(builder, model_node, root, start - 1, &root_spec);
            compose_remove(builder, ctx, model_node, sub_index, &global);
        }
        verb => {
            builder.boundary(Boundary {
                reason: BoundaryReason::UNMODELED_SUBCOMMAND,
                class: BoundaryClass::Unmodeled,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: DOMAINS.iter().map(|d| Domain::new(*d)).collect(),
                provenance: vec![model_node],
                limit: None,
                detail: Some(verb.map_or_else(
                    || "docker compose".to_string(),
                    |verb| format!("docker compose {verb}"),
                )),
            });
        }
    }
}

fn compose_remove(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    verb_index: usize,
    global: &Scanned<'_>,
) {
    let down = ctx.argv[verb_index].as_literal() == Some("down");
    let parsed = scan_container_options(
        builder,
        model_node,
        &ctx.argv[verb_index..],
        verb_index,
        &FlagSpec {
            allow_abbreviation: false,
            value_flags: if down {
                &["--rmi", "-t", "--timeout"]
            } else {
                &[]
            },
            known_flags: if down {
                &[
                    "-v",
                    "--volumes",
                    "--remove-orphans",
                    "--dry-run",
                    "--help",
                    "-h",
                ]
            } else {
                &[
                    "-v",
                    "--volumes",
                    "-f",
                    "--force",
                    "-s",
                    "--stop",
                    "--dry-run",
                    "--help",
                    "-h",
                ]
            },
        },
    );
    if !global.unknown_flags.is_empty() || !parsed.unknown_flags.is_empty() {
        builder.argument_rejection(model_node, "Compose may reject these options");
    }
    let mut selected = BTreeMap::new();
    if global.pflag_enabled(&["--dry-run"]) {
        selected.insert("--dry-run", true);
    }
    for flag in parsed.flags.iter().filter(|flag| flag.value.is_none()) {
        let name = match flag.name {
            "-v" => "--volumes",
            "-f" => "--force",
            "-s" => "--stop",
            "-h" => "--help",
            name => name,
        };
        let enabled = ctx.argv[flag.index as usize]
            .as_literal()
            .and_then(|text| text.split_once('='))
            .map_or(Some(true), |(_, value)| parse_go_cli_bool(value));
        let Some(enabled) = enabled else {
            unrecognized_arguments_boundary(
                builder,
                model_node,
                &DOMAINS,
                &[(flag.index, ctx.argv[flag.index as usize].render_raw())],
            );
            builder.argument_rejection(model_node, "Compose may reject this option value");
            continue;
        };
        selected.insert(name, enabled);
    }
    if selected.get("--help") == Some(&true) || selected.get("--dry-run") == Some(&true) {
        return;
    }
    let mut attributes = Attrs::from([
        ("runtime".into(), AttrValue::String(container_runtime(ctx))),
        ("scope".into(), AttrValue::String("compose".into())),
        (
            "mode".into(),
            AttrValue::String(if down { "down" } else { "rm" }.into()),
        ),
        ("active".into(), AttrValue::Bool(true)),
        ("dry_run".into(), AttrValue::Bool(false)),
    ]);
    if let Some(project) = global
        .value_of(&["--project-name", "-p"])
        .and_then(Word::as_literal)
    {
        attributes.insert("project".into(), AttrValue::String(project.into()));
    }
    // No operand means every service, which an empty list would deny.
    if !parsed.operands.is_empty()
        && let Some(services) = complete_list(
            parsed
                .operands
                .iter()
                .map(|(_, service)| service.as_literal().map(|s| AttrValue::String(s.into()))),
        )
    {
        attributes.insert("services".into(), services);
    }
    // Compose service names do not establish runtime container identities.
    if down || selected.get("--stop") == Some(&true) {
        emit_container_effect(
            builder,
            ctx,
            model_node,
            verb_index as u32,
            "container.stop",
            None,
            attributes.clone(),
        );
    }
    if let Some(volumes) = selected.get("--volumes") {
        attributes.insert("volumes".into(), AttrValue::Bool(*volumes));
        attributes.insert("named_volumes".into(), AttrValue::Bool(*volumes && down));
        attributes.insert("anonymous_volumes".into(), AttrValue::Bool(*volumes));
    }
    emit_container_effect(
        builder,
        ctx,
        model_node,
        verb_index as u32,
        "container.remove",
        None,
        attributes,
    );
}
