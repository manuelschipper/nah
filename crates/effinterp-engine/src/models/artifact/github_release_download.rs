use effinterp_proto::{
    AttrValue, Operation, PathKind, ProvenanceRef, ResourceExpr, UNNAMED_DOWNLOAD_NAME_GLOBS,
};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{
    Attrs, emit_unnamed_download_write, fs_arg_effect, unnamed_download_attrs,
};
use crate::resource_transfer::TransferBinding;
use crate::word::Word;

use super::github_release_options::{GhArguments, observe_path, option_boundary};

/// These checks run before even looking up the release. They reject option
/// values or combinations, so there is no single unrecognised word to drop.
pub(super) fn release_download_refusal(args: &GhArguments<'_>) -> Option<&'static str> {
    let archive = args.last("--archive").and_then(|flag| flag.value.as_ref());
    let output = args.last("--output").and_then(|flag| flag.value.as_ref());
    let dir = args.last("--dir").and_then(|flag| flag.value.as_ref());
    let has_pattern = args.last("--pattern").is_some();
    if args.operands.len() > 1 {
        Some("gh release download takes at most one tag")
    } else if let Some(format) = archive.and_then(Word::as_literal)
        && !matches!(format, "" | "zip" | "tar.gz")
    {
        Some("gh --archive: expected zip or tar.gz")
    } else if has_pattern
        && archive
            .and_then(Word::as_literal)
            .is_some_and(|value| !value.is_empty())
    {
        Some("gh --archive and --pattern cannot be combined")
    } else if output
        .and_then(Word::as_literal)
        .is_some_and(|value| !value.is_empty())
        && dir
            .and_then(Word::as_literal)
            .is_some_and(|value| value != ".")
    {
        Some("gh --dir and --output cannot be combined")
    } else if args.enabled("--clobber") && args.enabled("--skip-existing") {
        Some("gh --clobber and --skip-existing cannot be combined")
    } else {
        None
    }
}

/// The declaration locates the release metadata request. Individual asset
/// downloads and their file writes are conditional on destination checks.
pub(super) fn github_release_download_assets(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    start: usize,
    args: &GhArguments<'_>,
) {
    let Some(mut request) = builder
        .effects_since(start)
        .iter()
        .find(|effect| effect.operation.as_str() == "network.request")
        .cloned()
    else {
        return;
    };

    let archive = args.last("--archive").and_then(|flag| flag.value.as_ref());
    let is_archive = archive.is_some_and(|value| value.as_literal() != Some(""));
    let output = args
        .last("--output")
        .and_then(|flag| flag.value.as_ref().map(|word| (flag.value_index, word)))
        .filter(|(_, path)| path.as_literal() != Some(""));
    let directory = args
        .last("--dir")
        .and_then(|flag| flag.value.as_ref())
        .filter(|word| word.as_literal() != Some(""));
    let mut downloads_content = false;
    let mut unnamed_destinations = None::<Option<Vec<String>>>;
    let mut destinations = Vec::new();

    if let Some((index, output)) = output {
        if output.as_literal() == Some("-") {
            downloads_content = true;
        } else {
            let (download, write) = check_destination(builder, ctx, node, args, output, is_archive);
            downloads_content = download;
            if let Some(resource) = write {
                destinations.push((index, output.clone(), resource));
            }
        }
    } else {
        let mut patterns = args
            .flags
            .iter()
            .filter(|flag| flag.name == "--pattern")
            .peekable();
        if patterns.peek().is_none() {
            downloads_content = true;
            // A no-tag all-assets form retains possible download effects
            // even though current gh versions require a selector for it.
            unnamed_destinations = Some(
                archive
                    .and_then(Word::as_literal)
                    .filter(|format| matches!(*format, "zip" | "tar.gz"))
                    .map(|format| vec![format!("*.{format}")]),
            );
            option_boundary(
                builder,
                node,
                if is_archive {
                    "--archive"
                } else if directory.is_some() {
                    "--dir"
                } else {
                    "release download"
                },
                &["filesystem"],
                "destination names depend on the remote asset listing",
            );
        }
        for pattern in patterns {
            let name = pattern
                .value
                .as_ref()
                .and_then(Word::as_literal)
                .filter(|name| {
                    !name.is_empty()
                        && !name.contains(['*', '?', '[', '\\', '/'])
                        && !matches!(*name, "." | ".." | "-")
                });
            let Some(name) = name else {
                downloads_content = true;
                // An unread pattern may also be the asset's plain name, the
                // file the call's later uses of the same expansion read.
                if let Some(selector) = pattern
                    .value
                    .as_ref()
                    .filter(|word| word.as_literal().is_none())
                {
                    let path = match directory {
                        Some(directory) => crate::paths::joined_path_word(directory, selector),
                        None => selector.clone(),
                    };
                    if crate::paths::bound_shell_path(&path, ctx.cwd_resource.as_ref()).is_some()
                        && let (_, Some(resource)) =
                            check_destination(builder, ctx, node, args, &path, false)
                    {
                        destinations.push((pattern.value_index, path, resource));
                    }
                }
                let selector = pattern.value.as_ref().and_then(Word::as_literal);
                let names = unnamed_destinations.get_or_insert_with(|| Some(Vec::new()));
                match (names.as_mut(), selector) {
                    (Some(names), Some(selector)) => names.push(selector.to_owned()),
                    (_, None) => *names = None,
                    _ => {}
                }
                option_boundary(
                    builder,
                    node,
                    "--pattern",
                    &["filesystem"],
                    "destination names depend on the remote asset listing",
                );
                continue;
            };
            // A directory named by an unread expansion still holds the
            // asset under its name, at the path the same spelling names.
            let bound_directory_path = directory
                .filter(|directory| directory.as_literal().is_none())
                .map(|directory| crate::paths::joined_path_word(directory, &Word::literal(name)))
                .filter(|path| {
                    crate::paths::bound_shell_path(path, ctx.cwd_resource.as_ref()).is_some()
                });
            let path = match (directory.map(Word::as_literal), bound_directory_path) {
                (_, Some(path)) => path,
                (Some(None), None) => {
                    downloads_content = true;
                    option_boundary(
                        builder,
                        node,
                        "--dir",
                        &["filesystem"],
                        "destination is unresolved",
                    );
                    break;
                }
                (Some(Some(dir)), None) if !dir.is_empty() => {
                    Word::literal(format!("{dir}/{name}"))
                }
                _ => Word::literal(name),
            };
            let (download, write) = check_destination(builder, ctx, node, args, &path, false);
            downloads_content |= download;
            if let Some(resource) = write {
                destinations.push((pattern.value_index, path, resource));
            }
        }
    }

    if !downloads_content {
        return;
    }
    request.operation = Operation::new("network.download");
    let Some(download) = builder.effect(request) else {
        return;
    };
    if let Some(name_globs) = unnamed_destinations {
        let here = Word::literal(".");
        let directory_word = directory.unwrap_or(&here);
        let mut attributes = unnamed_download_attrs(builder, ctx, directory, false);
        if let Some(patterns) = name_globs {
            attributes.insert(
                UNNAMED_DOWNLOAD_NAME_GLOBS.into(),
                AttrValue::List(patterns.into_iter().map(AttrValue::String).collect()),
            );
        }
        emit_unnamed_download_write(
            builder,
            ctx,
            node,
            args.last("--dir").map_or(0, |flag| flag.value_index as u32),
            directory_word,
            attributes,
            download,
        );
    }
    for (index, path, resource) in destinations {
        if let Some(write) = fs_arg_effect(
            builder,
            ctx,
            node,
            index as u32,
            &path,
            "filesystem.write",
            resource,
            Attrs::new(),
        ) {
            builder.transfer_binding(TransferBinding::new(download, write));
        }
    }
}

fn check_destination(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    args: &GhArguments<'_>,
    path: &Word,
    is_archive: bool,
) -> (bool, Option<ResourceExpr>) {
    let destination = ctx.resolve_fs_content_word(path);
    let clobber = args.enabled("--clobber");
    let skip_existing = args.enabled("--skip-existing");
    match observe_path(builder, &destination).map(|fact| fact.kind) {
        Some(kind) if kind != PathKind::Missing && !clobber => {
            // Archives learn the asset name after the GET, so Check cannot
            // skip that GET even when --output already exists.
            (is_archive, None)
        }
        Some(kind) if !matches!(kind, PathKind::File | PathKind::Missing) => (true, None),
        None if skip_existing => {
            option_boundary(
                builder,
                node,
                "--skip-existing",
                &["filesystem"],
                "destination existence is unobserved",
            );
            (true, None)
        }
        _ => (true, Some(destination)),
    }
}
