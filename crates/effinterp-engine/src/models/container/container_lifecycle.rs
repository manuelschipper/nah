use std::collections::BTreeMap;

use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    ProvenanceRef, ResourceExpr,
};

use super::container_options::scan_container_options;
use super::{DOMAINS, container_runtime, emit_container_effect};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::{FlagSpec, inner_start};
use crate::models::common::{Attrs, arg_effect, fs_arg_effect, unrecognized_arguments_boundary};
use crate::value::unresolved_resource;
use crate::word::Word;

/// Lifecycle effects distinguish selectors whose container identities are known only to the runtime.
pub(super) fn model_container_lifecycle(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    start: usize,
    sub: &str,
) {
    let op = match sub {
        "rm" => "container.remove",
        "kill" => "container.kill",
        "stop" => "container.stop",
        "start" => "container.start",
        "restart" => "container.restart",
        "pause" => "container.pause",
        "unpause" => "container.unpause",
        // Callers dispatch only the subcommands above; another one stays
        // unmodeled rather than crashing the analysis.
        other => {
            crate::exec::unmodeled(
                builder,
                model_node,
                &format!("no container lifecycle model for subcommand {other:?}"),
            );
            return;
        }
    };
    if matches!(sub, "stop" | "kill" | "restart" | "pause") {
        let manager = container_runtime(ctx);
        let podman = manager == "podman";
        let mut value_flags = Vec::new();
        let mut known_flags = vec!["--help", "-h"];
        if matches!(sub, "stop" | "restart") {
            value_flags.extend(["--time", "-t"]);
            if manager == "docker" {
                value_flags.push("--timeout");
            }
        }
        if sub == "kill" || !podman && matches!(sub, "stop" | "restart") {
            value_flags.extend(["--signal", "-s"]);
        }
        if podman {
            known_flags.extend(["--all", "-a", "--latest", "-l"]);
            value_flags.push("--cidfile");
            if sub != "kill" {
                value_flags.extend(["--filter", "-f"]);
            }
            if sub == "stop" {
                known_flags.extend(["--ignore", "-i"]);
            }
            if sub == "restart" {
                known_flags.push("--running");
            }
        }
        let parsed = scan_container_options(
            builder,
            model_node,
            &ctx.argv[start - 1..],
            start - 1,
            &FlagSpec {
                allow_abbreviation: false,
                value_flags: &value_flags,
                known_flags: &known_flags,
            },
        );
        if !parsed.unknown_flags.is_empty() {
            builder.argument_rejection(
                model_node,
                "the container CLI may reject these lifecycle options",
            );
        }
        let mut selected = BTreeMap::new();
        for flag in &parsed.flags {
            if value_flags.contains(&flag.name) {
                if let Some(value) = flag.value.as_ref().and_then(Word::as_literal)
                    && (matches!(flag.name, "--time" | "--timeout" | "-t")
                        && value.parse::<i64>().is_err()
                        || matches!(flag.name, "--filter" | "-f") && !value.contains('='))
                {
                    unrecognized_arguments_boundary(
                        builder,
                        model_node,
                        &DOMAINS,
                        &[(flag.index, ctx.argv[flag.index as usize].render_raw())],
                    );
                    return;
                }
                continue;
            }
            let enabled = match ctx.argv[flag.index as usize]
                .as_literal()
                .map(|text| text.split_once('='))
            {
                Some(None | Some((_, "1" | "t" | "T" | "TRUE" | "true" | "True"))) => true,
                Some(Some((_, "0" | "f" | "F" | "FALSE" | "false" | "False"))) => false,
                _ => {
                    unrecognized_arguments_boundary(
                        builder,
                        model_node,
                        &DOMAINS,
                        &[(flag.index, ctx.argv[flag.index as usize].render_raw())],
                    );
                    return;
                }
            };
            let name = match flag.name {
                "-a" => "--all",
                "-l" => "--latest",
                "-h" => "--help",
                "-i" => "--ignore",
                name => name,
            };
            selected.insert(name, enabled);
        }
        let help = selected.get("--help") == Some(&true);
        let all = selected.get("--all") == Some(&true);
        let latest = selected.get("--latest") == Some(&true);
        let running = selected.get("--running") == Some(&true);
        let filtered = parsed.has(&["--filter", "-f"]);
        let cidfiles = parsed.values_of(&["--cidfile"]);
        let mut attributes = Attrs::from([
            ("all".into(), AttrValue::Bool(all && !filtered)),
            ("active".into(), AttrValue::Bool(!help)),
            ("dry_run".into(), AttrValue::Bool(false)),
        ]);
        let signal = parsed.value_of(&["--signal", "-s"]);
        if let Some(signal) = signal.and_then(Word::as_literal) {
            attributes.insert("signal".into(), AttrValue::String(signal.into()));
        }
        // A kill with its default SIGKILL, or another signal that ends the
        // main process, stops the containers it selects.
        let ops: &[&str] = if sub == "kill"
            && signal.is_none_or(|signal| {
                signal.as_literal().is_some_and(|signal| {
                    let name = signal.to_ascii_uppercase();
                    matches!(
                        name.strip_prefix("SIG").unwrap_or(&name),
                        "KILL" | "TERM" | "INT" | "QUIT" | "9" | "15" | "2" | "3"
                    )
                })
            }) {
            &["container.kill", "container.stop"]
        } else {
            &[op]
        };
        // These selectors are exclusive in Podman's CLI. Do not turn an
        // invalid invocation into an operation over the entire manager.
        if !help
            && ((all || filtered) && !parsed.operands.is_empty()
                || latest && (all || running || filtered || !parsed.operands.is_empty())
                || !cidfiles.is_empty()
                    && (all || latest || running || filtered || !parsed.operands.is_empty()))
        {
            unrecognized_arguments_boundary(
                builder,
                model_node,
                &DOMAINS,
                &[(start as u32, "conflicting container selectors".into())],
            );
            return;
        }
        if latest || filtered || !cidfiles.is_empty() {
            let selection = if latest {
                "latest"
            } else if filtered {
                "filtered"
            } else {
                "cidfile"
            };
            attributes.insert("selection".into(), AttrValue::String(selection.into()));
            if !help {
                for (index, file) in cidfiles {
                    builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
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
                }
                builder.boundary(Boundary {
                    reason: BoundaryReason::UNRESOLVED_SOURCE,
                    class: BoundaryClass::Unresolved,
                    scope: BoundaryScope::Invocation,
                    affected_resource: Some(unresolved_resource("container")),
                    callee: None,
                    domains: vec![Domain::new("container")],
                    provenance: vec![model_node],
                    limit: None,
                    detail: Some(format!(
                        "{manager} {sub}: {selection} selects runtime container identities"
                    )),
                });
            }
            for op in ops {
                emit_container_effect(
                    builder,
                    ctx,
                    model_node,
                    (start - 1) as u32,
                    op,
                    None,
                    attributes.clone(),
                );
            }
        } else if all || running {
            if running {
                attributes.insert("selection".into(), AttrValue::String("running".into()));
            }
            for op in ops {
                arg_effect(
                    builder,
                    ctx,
                    model_node,
                    (start - 1) as u32,
                    op,
                    ResourceExpr::Pattern {
                        pattern: effinterp_proto::ResourcePattern::Container {
                            runtime: effinterp_proto::Field::Exact {
                                value: manager.clone(),
                            },
                            name_glob: Some("*".into()),
                            image_glob: None,
                        },
                    },
                    attributes.clone(),
                );
            }
        } else if help && parsed.operands.is_empty() {
            for op in ops {
                emit_container_effect(
                    builder,
                    ctx,
                    model_node,
                    (start - 1) as u32,
                    op,
                    None,
                    attributes.clone(),
                );
            }
        } else {
            for (index, word) in parsed.operands {
                let mut attributes = attributes.clone();
                // An opaque operand could select the entire inventory, but
                // its argument provenance does not establish that selection.
                if word.as_literal().is_none() {
                    attributes.remove("all");
                }
                for op in ops {
                    emit_container_effect(
                        builder,
                        ctx,
                        model_node,
                        index,
                        op,
                        Some(word),
                        attributes.clone(),
                    );
                }
            }
        }
        return;
    }
    let (i, _) = inner_start(ctx.argv, start, &[], false);
    // `rm --force` kills a running container before removing it, so it
    // stops whatever it removes; a plain `rm` refuses running containers.
    let forced = sub == "rm" && rm_forced(&ctx.argv[start.min(ctx.argv.len())..]);
    for (off, word) in ctx.argv[i..].iter().enumerate() {
        if word.as_literal().is_some_and(|t| t.starts_with('-')) {
            continue;
        }
        if forced {
            emit_container_effect(
                builder,
                ctx,
                model_node,
                (i + off) as u32,
                "container.stop",
                Some(word),
                Attrs::from([
                    ("active".into(), AttrValue::Bool(true)),
                    ("dry_run".into(), AttrValue::Bool(false)),
                ]),
            );
        }
        emit_container_effect(
            builder,
            ctx,
            model_node,
            (i + off) as u32,
            op,
            Some(word),
            Default::default(),
        );
    }
}

// Whether `rm`'s options leave force on. Its boolean options are `-f`/`--force`,
// `-l`/`--link` and `-v`/`--volumes`; each takes an optional `=value`, a short
// cluster gives it to its last letter, and the last occurrence wins. Help or
// any other option means rm removes nothing, so it stops nothing either.
fn rm_forced(words: &[Word]) -> bool {
    let mut forced = false;
    for text in words.iter().filter_map(Word::as_literal) {
        if text == "--" {
            break;
        }
        let Some(option) = text.strip_prefix('-') else {
            continue;
        };
        let (names, value) = option
            .split_once('=')
            .map_or((option, None), |(names, value)| (names, Some(value)));
        let value = match value {
            None | Some("1" | "t" | "T" | "TRUE" | "true" | "True") => true,
            Some("0" | "f" | "F" | "FALSE" | "false" | "False") => false,
            Some(_) => return false,
        };
        if let Some(name) = names.strip_prefix('-') {
            match name {
                "force" => forced = value,
                "link" | "volumes" => {}
                _ => return false,
            }
        } else if names.is_empty() || !names.bytes().all(|b| matches!(b, b'f' | b'l' | b'v')) {
            return false;
        } else if let Some(index) = names.rfind('f') {
            forced = value || index + 1 < names.len();
        }
    }
    forced
}
