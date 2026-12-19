use effinterp_proto::ProvenanceRef;

use super::PkgMgr;
use crate::builder::PlanBuilder;
use crate::models::args::FlagSpec;
use crate::models::common::unrecognized_arguments_boundary;
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

#[derive(PartialEq, Eq)]
enum PackageManagerPrefixAction {
    Display,
    Keep,
    Drop,
    Value,
    Runtime,
}

// Generated from package_manager_option_catalogue.jsonl, with separate scopes
// for manager prefixes and removal so each reading accepts the right flags.
include!(concat!(env!("OUT_DIR"), "/package_manager_options.rs"));

/// Read manager options before the subcommand. Preserve known options for
/// the selected mode and the original positions of the words it receives.
pub(super) fn package_manager_prefix(
    model: &PkgMgr,
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    node: ProvenanceRef,
    manager: &str,
) -> bool {
    if !matches!(manager, "bun" | "pnpm" | "yarn") {
        return false;
    }
    let mut index = 1;
    let mut kept = vec![0];
    let mut unknown = Vec::new();
    let mut publish_options = Vec::new();
    while let Some(word) = ctx.argv.get(index).and_then(Word::as_literal) {
        if !word.starts_with('-') || word == "-" || word == "--" {
            break;
        }
        let (flag, attached) = word
            .split_once('=')
            .map_or((word, false), |(flag, _)| (flag, true));
        let prefix_action = package_manager_prefix_action(manager, flag);
        if !attached && prefix_action == Some(PackageManagerPrefixAction::Display) {
            return true;
        }
        if manager == "pnpm"
            && let Some((width, _)) = pnpm_boolean_option(ctx.argv, index, "global")
        {
            // Keep explicit global settings in every reading. Dropping a
            // negation could activate an inherited global setting.
            kept.extend(index..index + width);
            index += width;
            continue;
        }
        if manager == "pnpm"
            && let Some((width, _)) = pnpm_boolean_option(ctx.argv, index, "dry-run")
        {
            publish_options.push((index, width));
            index += width;
            continue;
        }
        match prefix_action {
            Some(PackageManagerPrefixAction::Value) => {
                kept.push(index);
                index += 1;
                if !attached && index < ctx.argv.len() {
                    kept.push(index);
                    index += 1;
                }
                continue;
            }
            Some(PackageManagerPrefixAction::Runtime) => return false,
            Some(PackageManagerPrefixAction::Keep) => kept.push(index),
            Some(PackageManagerPrefixAction::Drop) => {}
            _ => unknown.push((index as u32, word.to_string())),
        }
        index += 1;
    }
    // A symbolic head can still choose options or a subcommand.
    let Some(subcommand) = ctx
        .argv
        .get(index)
        .and_then(Word::as_literal)
        .filter(|word| !word.starts_with('-'))
    else {
        return false;
    };
    if manager == "pnpm" && subcommand == "publish" {
        // pnpm parses publish's options on both sides of the command.
        kept.extend(
            publish_options
                .into_iter()
                .flat_map(|(index, width)| index..index + width),
        );
        kept.sort_unstable();
    } else {
        for (index, width) in publish_options {
            if width != 1 {
                return false;
            }
            unknown.push((index as u32, ctx.argv[index].render_raw()));
        }
    }

    if kept.len() == index {
        return false;
    }
    if !unknown.is_empty() {
        unrecognized_arguments_boundary(
            builder,
            node,
            &["artifact", "filesystem", "network", "process"],
            &unknown,
        );
        builder.argument_rejection(
            node,
            "an unknown manager option may take the following word",
        );
    }
    kept.extend(index..ctx.argv.len());
    let argv = kept
        .iter()
        .map(|&index| ctx.argv[index].clone())
        .collect::<Vec<_>>();
    let provenance = kept
        .into_iter()
        .map(|index| ctx.argv_provenance_at(builder, index))
        .collect::<Vec<_>>();
    let normalized = InvocationCtx {
        argv: &argv,
        argv_provenance: Some(&provenance),
        stdin: ctx.stdin,
        cwd: ctx.cwd,
        cwd_resource: ctx.cwd_resource.clone(),
        runtime_cwd: ctx.runtime_cwd,
        scope: ctx.scope,
        cwd_node: ctx.cwd_node,
        nest: ctx.nest,
        depth: ctx.depth,
        model_stack: ctx.model_stack.clone(),
    };
    model.apply(builder, &normalized, node);
    true
}

/// An exact boolean option in pnpm's nopt configuration.
pub(in crate::models) fn pnpm_boolean_option(
    argv: &[Word],
    index: usize,
    key: &str,
) -> Option<(usize, bool)> {
    let word = argv.get(index)?.as_literal()?;
    let (flag, attached) = word
        .split_once('=')
        .map_or((word, None), |(name, value)| (name, Some(value)));
    let mut name = if let Some(long) = flag.strip_prefix("--") {
        long
    } else {
        pnpm_boolean_key(flag)?
    };
    let mut negated = false;
    while let Some(prefix) = name.get(..3)
        && prefix.eq_ignore_ascii_case("no-")
    {
        name = &name[3..];
        negated = !negated;
    }
    if name != key {
        return None;
    }
    let (width, value) = match attached {
        Some("true") => (1, true),
        Some("false") => (1, false),
        Some(_) => return None,
        None => match argv.get(index + 1).and_then(Word::as_literal) {
            Some("true") => (2, true),
            Some("false") => (2, false),
            _ => (1, true),
        },
    };
    Some((width, value != negated))
}
