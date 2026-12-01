//! Path selection for gh options whose destination or input depends on disk.

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain, OsDialect, PathKind,
    ProvenanceRef,
};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{Attrs, arg_node, fs_arg_effect};
use crate::word::Word;

use super::github_release_options::{GhArguments, GhFlag, observe_path, option_boundary};

/// gh tries the whole argument, then the prefixes before each hash, longest first.
pub(super) fn attachment_path(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    word: &Word,
) -> Option<Word> {
    let text = word.as_literal()?;
    if !text.contains('#') {
        return Some(word.clone());
    }
    let lengths = std::iter::once(text.len()).chain(
        text.rmatch_indices('#')
            .filter_map(|(index, _)| (index > 0).then_some(index)),
    );
    for len in lengths {
        let candidate = Word::literal(&text[..len]);
        let fact = observe_path(builder, &ctx.resolve_fs_word(&candidate))?;
        let kind = if fact.kind == PathKind::Symlink {
            *fact.followed.known()?.kind.known()?
        } else {
            fact.kind
        };
        if kind != PathKind::Missing {
            return (kind == PathKind::File).then_some(candidate);
        }
    }
    None
}

pub(super) fn repo_read_file_output(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    args: &GhArguments<'_>,
    flag: &GhFlag<'_>,
) {
    let Some(path) = flag
        .value
        .as_ref()
        .filter(|word| word.as_literal() != Some(""))
    else {
        return;
    };
    // The API supplies the name appended to a directory destination.
    let trailing_separator = ends_with_separator(builder, ctx, path);
    let destination = ctx.resolve_fs_word(path);
    match observe_path(builder, &destination).map(|fact| fact.kind) {
        Some(kind @ (PathKind::Missing | PathKind::File))
            if !trailing_separator && args.operands.len() == 1 && args.last("--json").is_none() =>
        {
            if args.enabled("--clobber") || kind == PathKind::Missing {
                fs_arg_effect(
                    builder,
                    ctx,
                    node,
                    flag.value_index as u32,
                    path,
                    "filesystem.write",
                    destination,
                    Attrs::new(),
                );
            }
        }
        Some(PathKind::Symlink) => {}
        _ => option_boundary(
            builder,
            node,
            flag.name,
            &["filesystem"],
            "destination depends on the local file type and the remote basename",
        ),
    }
}

fn ends_with_separator(builder: &PlanBuilder, ctx: &InvocationCtx, path: &Word) -> bool {
    path.as_literal().is_some_and(|text| {
        text.ends_with('/') || text.ends_with('\\') && ctx.os_dialect(builder) == OsDialect::Windows
    })
}

pub(super) fn issue_artifact_destination(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    args: &GhArguments<'_>,
) {
    let directory = args.last("--dir");
    let clobber = args.enabled("--clobber");
    let skip = args.enabled("--skip-existing");
    if clobber && skip {
        option_boundary(
            builder,
            node,
            "--clobber",
            &["filesystem"],
            "cannot be combined with --skip-existing",
        );
        return;
    }
    let collision = |builder: &mut PlanBuilder| {
        if let Some(mode) = clobber
            .then_some("--clobber")
            .or(skip.then_some("--skip-existing"))
        {
            option_boundary(
                builder,
                node,
                mode,
                &["filesystem"],
                "depends on whether the artifact destination already exists",
            );
        }
    };
    let Some(output) = args.last("--output") else {
        option_boundary(
            builder,
            node,
            directory.map_or("issue artifact download", |flag| flag.name),
            &["filesystem"],
            "destination names depend on the remote artifact listing",
        );
        collision(builder);
        return;
    };
    let Some(path) = output.value.as_ref() else {
        return;
    };
    if path.as_literal() == Some("") || directory.is_some() {
        option_boundary(
            builder,
            node,
            output.name,
            &["filesystem"],
            "requires a nonempty path and cannot be combined with --dir",
        );
        return;
    }
    let positive_number = |text: &str| text.parse::<i64>().is_ok_and(|number| number > 0);
    let single_artifact = match args.operands.as_slice() {
        [_, number] => ctx.argv[*number].as_literal().is_some_and(positive_number),
        [url] => ctx.argv[*url].as_literal().is_some_and(|url| {
            (url.starts_with("https://") || url.starts_with("http://"))
                && url.contains("/issues/")
                && url.split_once("/artifacts/").is_some_and(|(_, number)| {
                    number
                        .split(['?', '#'])
                        .next()
                        .is_some_and(|number| positive_number(number.trim_end_matches('/')))
                })
        }),
        _ => false,
    };
    if !single_artifact {
        option_boundary(
            builder,
            node,
            output.name,
            &["filesystem"],
            "requires exactly one selected artifact",
        );
        return;
    }
    if path.as_literal() == Some("-") {
        option_boundary(
            builder,
            node,
            output.name,
            &["dataflow"],
            "output goes to stdout",
        );
        return;
    }

    let destination = ctx.resolve_fs_word(path);
    let trailing_separator = ends_with_separator(builder, ctx, path);
    match observe_path(builder, &destination).map(|fact| fact.kind) {
        Some(PathKind::Symlink) => {}
        kind if kind == Some(PathKind::Directory) || trailing_separator => {
            option_boundary(
                builder,
                node,
                output.name,
                &["filesystem"],
                "the remote artifact name selects a child of the output directory",
            );
            collision(builder);
        }
        Some(kind) if kind == PathKind::Missing || kind == PathKind::File && clobber => {
            fs_arg_effect(
                builder,
                ctx,
                node,
                output.value_index as u32,
                path,
                "filesystem.write",
                destination,
                Attrs::new(),
            );
        }
        Some(_) => {}
        None => {
            option_boundary(
                builder,
                node,
                output.name,
                &["filesystem"],
                "destination type and collision are unobserved",
            );
            collision(builder);
        }
    }
}

pub(super) fn recovery_file_boundary(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    flag: &GhFlag<'_>,
) {
    let Some(path) = flag
        .value
        .as_ref()
        .filter(|path| path.as_literal() != Some(""))
    else {
        return;
    };
    if path.as_literal() == Some("-") {
        option_boundary(
            builder,
            node,
            flag.name,
            &["dataflow"],
            "reads stdin only when prompting is available",
        );
        return;
    }
    let argument = arg_node(builder, ctx, flag.value_index as u32);
    builder.boundary(Boundary {
        reason: BoundaryReason::MODEL_COVERAGE,
        class: BoundaryClass::Unresolved,
        scope: BoundaryScope::Invocation,
        affected_resource: Some(ctx.resolve_fs_word(path)),
        callee: None,
        domains: vec![Domain::new("filesystem")],
        provenance: vec![argument, node],
        limit: None,
        detail: Some("gh --recover reads this file when prompting is available; terminal eligibility is unobserved".into()),
    });
}
