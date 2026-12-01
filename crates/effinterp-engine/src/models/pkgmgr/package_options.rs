use effinterp_proto::ProvenanceRef;

use super::PkgMgr;
use crate::builder::PlanBuilder;
use crate::models::common::unrecognized_arguments_boundary;
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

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
        if matches!(word, "-h" | "--help" | "-v" | "--version")
            || (manager == "bun" && word == "--revision")
        {
            return true;
        }
        if manager == "pnpm"
            && let Some((width, _)) = pnpm_boolean_option(ctx.argv, index, "dry-run")
        {
            publish_options.push((index, width));
            index += width;
            continue;
        }
        let takes_value = match manager {
            "bun" => matches!(
                flag,
                "--cwd" | "-c" | "--config" | "-F" | "--filter" | "--preload" | "-r"
            ),
            "pnpm" => matches!(
                flag,
                "-C" | "--dir" | "-F" | "--filter" | "--package" | "--registry"
            ),
            "yarn" => matches!(
                flag,
                "--cwd" | "--use-yarnrc" | "--registry" | "--cache-folder" | "--modules-folder"
            ),
            _ => false,
        };
        if takes_value {
            kept.push(index);
            index += 1;
            if !attached && index < ctx.argv.len() {
                kept.push(index);
                index += 1;
            }
            continue;
        }
        match (manager, flag) {
            ("bun", "-e" | "--eval" | "-p" | "--print") => return false,
            ("bun", "--bun" | "--silent" | "--workspaces")
            | (
                "pnpm",
                "-c" | "--shell-mode" | "-r" | "--recursive" | "-w" | "--workspace-root" | "-s"
                | "--silent",
            )
            | ("yarn", "-s" | "--silent" | "--verbose" | "--no-progress" | "--non-interactive") => {
                if manager != "yarn" {
                    kept.push(index);
                }
            }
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
    let mut name = match (key, flag) {
        ("help", "-h") | ("version", "-v") => key,
        _ => flag.strip_prefix("--")?,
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
