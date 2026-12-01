use std::collections::BTreeMap;

use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain, ProvenanceRef,
    ResourceExpr,
};

use super::container_options::scan_container_options;
use super::daemon_transport::model_daemon_transport;
use super::{DOMAINS, container_runtime};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::FlagSpec;
use crate::models::common::{arg_effect, unrecognized_arguments_boundary};
use crate::value::unresolved_resource;
use crate::word::Word;

/// Volume removal records a volume selector without assigning it a container or host path identity.
pub(super) fn emit_docker_volume_remove(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    start: usize,
) {
    let parsed = scan_container_options(
        builder,
        model_node,
        &ctx.argv[start..],
        start,
        &FlagSpec {
            allow_abbreviation: false,
            value_flags: &[],
            known_flags: &["--force", "-f", "--help", "-h"],
        },
    );
    if !parsed.unknown_flags.is_empty() {
        builder.argument_rejection(model_node, "Docker may reject these volume options");
    }
    if parsed.operands.is_empty() {
        return;
    }
    let mut help = false;
    for flag in &parsed.flags {
        let enabled = match ctx.argv[flag.index as usize]
            .as_literal()
            .and_then(|text| text.split_once('='))
        {
            None | Some((_, "1" | "t" | "T" | "TRUE" | "true" | "True")) => true,
            Some((_, "0" | "f" | "F" | "FALSE" | "false" | "False")) => false,
            _ => {
                unrecognized_arguments_boundary(
                    builder,
                    model_node,
                    &DOMAINS,
                    &[(flag.index, ctx.argv[flag.index as usize].render_raw())],
                );
                builder.argument_rejection(model_node, "Docker may reject this option value");
                continue;
            }
        };
        if matches!(flag.name, "--help" | "-h") {
            help = enabled;
        }
    }
    if help {
        return;
    }
    model_daemon_transport(builder, ctx, model_node, start - 1);
    for (index, word) in parsed.operands {
        let mut attributes = BTreeMap::from([
            ("runtime".into(), AttrValue::String("docker".into())),
            ("scope".into(), AttrValue::String("volume".into())),
            ("action".into(), AttrValue::String("rm".into())),
            ("all".into(), AttrValue::Bool(false)),
        ]);
        if let Some(name) = word.as_literal() {
            attributes.insert("volume".into(), AttrValue::String(name.into()));
        }
        // A volume name is not a container name or a host filesystem path.
        arg_effect(
            builder,
            ctx,
            model_node,
            index,
            "container.remove",
            unresolved_resource("container"),
            attributes,
        );
    }
}

/// Prune and reset describe the runtime inventory selected by the flags without reading that inventory.
pub(super) fn emit_container_cleanup(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    sub_index: usize,
    verb_index: usize,
    scope: &str,
) {
    let action = ctx.argv[verb_index].as_literal().unwrap();
    // Each runtime documents its own cleanup option surface; a preview and a
    // filter narrow the selection instead of leaving the command unmodeled.
    let podman = container_runtime(ctx) == "podman";
    let nerdctl = container_runtime(ctx) == "nerdctl";
    let flags: &[&str] = match (scope, action, podman) {
        (_, "reset", _) => &["--force", "-f", "--help", "-h"],
        // Podman v4.3 prunes every unused volume without `--all`, and later
        // releases prune every unused volume with it. The installed release
        // is not established, so either form sweeps the whole inventory.
        ("volume", _, true) => &["--all", "-a", "--dry-run", "--force", "-f", "--help", "-h"],
        ("volume", _, false) => &["--all", "-a", "--force", "-f", "--help", "-h"],
        (_, _, true) => &[
            "--all",
            "-a",
            "--build",
            "--external",
            "--force",
            "-f",
            "--volumes",
            "--help",
            "-h",
        ],
        (_, _, false) => &["--all", "-a", "--force", "-f", "--volumes", "--help", "-h"],
    };
    let value_flags: &[&str] = if action == "reset" || nerdctl {
        &[]
    } else {
        &["--filter"]
    };
    let argv: Vec<Word> = ctx.argv[verb_index..]
        .iter()
        .enumerate()
        .map(|(offset, word)| {
            if let Some((name, value)) = word.as_literal().and_then(|value| value.split_once('=')) {
                let long = match name {
                    "-f" => Some("--force"),
                    "-a" if action == "prune" => Some("--all"),
                    "-h" => Some("--help"),
                    _ => None,
                };
                if let Some(long) = long {
                    return Word::literal(format!("{long}={value}"));
                }
                // In a cluster of boolean shorthands only the last takes the
                // value; every option here defaults off, so a false one is
                // the same as an absent one.
                if name.len() > 2
                    && !name.starts_with("--")
                    && name[1..]
                        .chars()
                        .all(|short| flags.contains(&format!("-{short}").as_str()))
                {
                    match value {
                        "1" | "t" | "T" | "TRUE" | "true" | "True" => {
                            return Word::literal(name);
                        }
                        "0" | "f" | "F" | "FALSE" | "false" | "False" => {
                            return Word::literal(&name[..name.len() - 1]);
                        }
                        _ => {
                            unrecognized_arguments_boundary(
                                builder,
                                model_node,
                                &DOMAINS,
                                &[((verb_index + offset) as u32, name.to_string())],
                            );
                            builder.argument_rejection(
                                model_node,
                                "the container CLI may reject this shorthand option value",
                            );
                            return Word::literal(&name[..name.len() - 1]);
                        }
                    }
                }
            }
            word.clone()
        })
        .collect();
    let parsed = scan_container_options(
        builder,
        model_node,
        &argv,
        verb_index,
        &FlagSpec {
            allow_abbreviation: false,
            value_flags,
            known_flags: flags,
        },
    );
    if !parsed.unknown_flags.is_empty() {
        builder.argument_rejection(
            model_node,
            "the container CLI may reject these cleanup options",
        );
    }
    if !parsed.operands.is_empty() {
        builder.boundary(Boundary {
            reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
            class: BoundaryClass::Unmodeled,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: DOMAINS.iter().map(|d| Domain::new(*d)).collect(),
            provenance: vec![model_node],
            limit: None,
            detail: Some(format!(
                "{} {scope} {action}: operands and selection/global options are unmodeled",
                container_runtime(ctx)
            )),
        });
        return;
    }
    // `--filter` restricts the sweep to the objects matching a predicate the
    // runtime evaluates against live labels and ages. The cleanup then takes
    // a subset the invocation does not name, not the scope's inventory.
    let filtered = parsed.has(&["--filter"]);
    let mut selected = BTreeMap::new();
    for flag in &parsed.flags {
        if value_flags.contains(&flag.name) {
            continue;
        }
        let name = match flag.name {
            "-a" => "--all",
            "-f" => "--force",
            "-h" => "--help",
            name => name,
        };
        let enabled = match argv[flag.index as usize - verb_index]
            .as_literal()
            .and_then(|text| text.split_once('='))
        {
            None | Some((_, "1" | "t" | "T" | "TRUE" | "true" | "True")) => true,
            Some((_, "0" | "f" | "F" | "FALSE" | "false" | "False")) => false,
            _ => {
                unrecognized_arguments_boundary(
                    builder,
                    model_node,
                    &DOMAINS,
                    &[(flag.index, ctx.argv[flag.index as usize].render_raw())],
                );
                builder.argument_rejection(
                    model_node,
                    "the container CLI may reject this option value",
                );
                continue;
            }
        };
        selected.insert(name, enabled);
    }
    if selected.get("--help") == Some(&true) {
        return;
    }
    let mut attributes = BTreeMap::from([
        ("runtime".into(), AttrValue::String(container_runtime(ctx))),
        ("active".into(), AttrValue::Bool(true)),
        ("dry_run".into(), AttrValue::Bool(false)),
        ("mode".into(), AttrValue::String(action.into())),
        ("scope".into(), AttrValue::String(scope.into())),
        ("action".into(), AttrValue::String(action.into())),
        ("reset".into(), AttrValue::Bool(action == "reset")),
        ("help".into(), AttrValue::Bool(false)),
        (
            "all".into(),
            AttrValue::Bool(
                !filtered
                    && (action == "reset"
                        || podman && scope == "volume"
                        || selected.get("--all") == Some(&true)),
            ),
        ),
    ]);
    // Both reset entrypoints remove the runtime's complete managed state.
    // A machine reset includes every VM, disk and configuration rather than
    // selecting one machine or one volume.
    if scope == "machine" && action == "reset" {
        attributes.insert("scope".into(), AttrValue::String("system".into()));
    }
    if !filtered {
        attributes.insert(
            "volumes".into(),
            AttrValue::Bool(
                scope == "volume" || action == "reset" || selected.get("--volumes") == Some(&true),
            ),
        );
    }
    if filtered {
        attributes.insert("selection".into(), AttrValue::String("filtered".into()));
    }
    if scope != "machine" && !nerdctl {
        model_daemon_transport(builder, ctx, model_node, sub_index);
    }
    // A preview reports the selection the runtime would prune; it removes nothing.
    if selected.get("--dry-run") != Some(&true) {
        arg_effect(
            builder,
            ctx,
            model_node,
            verb_index as u32,
            "container.remove",
            if filtered {
                // A filtered sweep names no member of the runtime inventory.
                unresolved_resource("container")
            } else {
                ResourceExpr::Pattern {
                    pattern: effinterp_proto::ResourcePattern::Container {
                        runtime: effinterp_proto::Field::Exact {
                            value: container_runtime(ctx),
                        },
                        name_glob: None,
                        image_glob: None,
                    },
                }
            },
            attributes,
        );
    }
    builder.boundary(Boundary {
        reason: BoundaryReason::LIVE_INVENTORY,
        class: BoundaryClass::Unmodeled,
        scope: BoundaryScope::Environment,
        affected_resource: None,
        callee: None,
        domains: vec![Domain::new("container"), Domain::new("filesystem")],
        provenance: vec![model_node],
        limit: None,
        detail: Some("container cleanup selects runtime-managed objects and storage paths".into()),
    });
}
