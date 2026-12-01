use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    ProvenanceRef, ResourceExpr, ResourceIdentity,
};

use super::npm_project::{NpmDirectory, npm_projects};
use super::npm_subcommand;
use super::package_lifecycle::{bun_relocates, project_package_lifecycle_inputs};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::artifact::{NpmOptions, NpmSetting};
use crate::models::common::{Attrs, arg_effect, program_input_attrs, program_output_attrs};
use crate::value::unresolved_resource;
use crate::word::Word;

fn npm_configuration_read(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    index: usize,
) {
    arg_effect(
        builder,
        ctx,
        model_node,
        index as u32,
        "filesystem.read",
        ctx.resolve_fs_word(&Word::literal(".npmrc")),
        program_input_attrs(),
    );
}

/// Handles npm publication commands that need a special reading before the
/// artifact model, including print-only forms and packing the project root.
pub(super) fn npm_publication_dispatch(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    parsed: &NpmOptions,
) -> bool {
    let Some((sub_index, subcommand)) = npm_subcommand(ctx, parsed) else {
        return false;
    };
    if matches!(subcommand, "publish" | "unpublish" | "pack") && parsed.prints_only() {
        builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
        return true;
    }
    if matches!(subcommand, "owner" | "author") {
        let Some(action) = ctx.argv.get(sub_index + 1).and_then(Word::as_literal) else {
            return false;
        };
        if action != "ls" {
            return false;
        }
        let mut package = None;
        let mut words = ctx.argv.iter().enumerate().skip(sub_index + 2);
        while let Some((_, word)) = words.next() {
            let Some(word) = word.as_literal() else {
                return false;
            };
            if matches!(word, "--registry" | "--otp") {
                if words
                    .next()
                    .and_then(|(_, word)| word.as_literal())
                    .is_none()
                {
                    return false;
                }
            } else if word.starts_with("--registry=") || word.starts_with("--otp=") {
            } else if word.starts_with('-') || package.replace(word).is_some() {
                return false;
            }
        }
        npm_configuration_read(builder, ctx, model_node, sub_index);
        let mut attributes = Attrs::from([
            ("action".into(), AttrValue::String("list".into())),
            ("package_manager".into(), AttrValue::String("npm".into())),
        ]);
        if let Some(package) = package {
            attributes.insert("package".into(), AttrValue::String(package.into()));
        }
        arg_effect(
            builder,
            ctx,
            model_node,
            sub_index as u32,
            "network.request",
            unresolved_resource("network"),
            attributes,
        );
        for domain in ["filesystem", "network", "process"] {
            builder.declare_coverage(Domain::new(domain), CoverageLevel::Full);
        }
        return true;
    }
    if subcommand == "deprecate" {
        let mut operands = Vec::new();
        let mut words = ctx.argv.iter().skip(sub_index + 1);
        while let Some(word) = words.next() {
            let Some(word) = word.as_literal() else {
                return false;
            };
            if matches!(word, "--registry" | "--otp") {
                if words.next().and_then(Word::as_literal).is_none() {
                    return false;
                }
            } else if word.starts_with("--registry=") || word.starts_with("--otp=") {
            } else if word.starts_with('-') {
                return false;
            } else {
                operands.push(word);
            }
        }
        if operands.len() != 2 {
            return false;
        }
        npm_configuration_read(builder, ctx, model_node, sub_index);
        let attributes = Attrs::from([
            ("action".into(), AttrValue::String("deprecate".into())),
            ("package".into(), AttrValue::String(operands[0].into())),
            ("package_manager".into(), AttrValue::String("npm".into())),
        ]);
        arg_effect(
            builder,
            ctx,
            model_node,
            sub_index as u32,
            "network.upload",
            unresolved_resource("network"),
            attributes,
        );
        for domain in ["filesystem", "network", "process"] {
            builder.declare_coverage(Domain::new(domain), CoverageLevel::Full);
        }
        return true;
    }
    if subcommand != "pack" {
        return false;
    }
    // `npm pack <spec>` packs that package, and a workspace selection packs
    // the workspaces, instead of the project.
    if parsed.operands.iter().any(|index| {
        *index > sub_index
            && !parsed.maybe_value(*index)
            && ctx.argv[*index].as_literal() != Some(".")
    }) {
        return false;
    }
    let dry_run = parsed.setting("dry-run") == NpmSetting::Proven;
    let directories = if parsed.selects_workspaces() {
        npm_projects(builder, ctx, model_node, sub_index, parsed)
    } else {
        // npm pack defaults to `.` in the invocation directory.
        vec![NpmDirectory::Invocation]
    };
    if directories.is_empty() {
        return true;
    }
    npm_configuration_read(builder, ctx, model_node, sub_index);
    project_package_lifecycle_inputs(
        builder,
        ctx,
        model_node,
        "npm",
        &["prepack", "prepare", "postpack"],
        ("pack", "npm-pack-lifecycle@1", &[]),
        true,
        Some(&directories),
    );
    for directory in directories {
        let project = directory.context(ctx);
        for path in ["package.json", "."] {
            arg_effect(
                builder,
                &project,
                model_node,
                sub_index as u32,
                "filesystem.read",
                project.resolve_fs_word(&Word::literal(path)),
                program_input_attrs(),
            );
        }
    }
    if !dry_run {
        arg_effect(
            builder,
            ctx,
            model_node,
            sub_index as u32,
            "filesystem.write",
            unresolved_resource("filesystem"),
            program_output_attrs(),
        );
    }
    if parsed.setting("ignore-scripts") != NpmSetting::Proven {
        builder.boundary(Boundary {
            reason: BoundaryReason::PACKAGE_SCRIPTS,
            class: BoundaryClass::Unmodeled,
            scope: BoundaryScope::Environment,
            affected_resource: None,
            callee: None,
            domains: ["filesystem", "network", "process"]
                .into_iter()
                .map(Domain::new)
                .collect(),
            provenance: vec![model_node],
            limit: None,
            detail: Some("npm pack lifecycle hooks may execute arbitrary code".into()),
        });
    }
    builder.boundary(Boundary {
        reason: BoundaryReason::MODEL_COVERAGE,
        class: BoundaryClass::Unmodeled,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: vec![Domain::new("filesystem")],
        provenance: vec![model_node],
        limit: None,
        detail: Some("npm pack file inventory and archive name are unmodeled".into()),
    });
    true
}

/// `bun pm pack` packs the project and runs its `prepack`, `prepare` and
/// `postpack` scripts, during `--dry-run` too, unless `--ignore-scripts`.
/// Its output options (`--destination`, `--filename`, `--gzip-level`) choose
/// where the tarball goes, not which package is packed.
pub(super) fn bun_pack(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
) {
    let words = &ctx.argv[3..];
    let project = !words.iter().filter_map(Word::as_literal).any(bun_relocates);
    project_package_lifecycle_inputs(
        builder,
        ctx,
        model_node,
        "bun",
        &["prepack", "prepare", "postpack"],
        ("pack", "bun-pack-lifecycle@1", &["package.json"]),
        project,
        None,
    );
    arg_effect(
        builder,
        ctx,
        model_node,
        2,
        "filesystem.read",
        ctx.resolve_fs_word(&Word::literal("package.json")),
        program_input_attrs(),
    );
    if !words
        .iter()
        .any(|word| word.as_literal() == Some("--dry-run"))
    {
        arg_effect(
            builder,
            ctx,
            model_node,
            2,
            "filesystem.write",
            unresolved_resource("filesystem"),
            program_output_attrs(),
        );
    }
    builder.boundary(Boundary {
        reason: BoundaryReason::MODEL_COVERAGE,
        class: BoundaryClass::Unmodeled,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: vec![Domain::new("filesystem")],
        provenance: vec![model_node],
        limit: None,
        detail: Some("bun pm pack file inventory and archive name are unmodeled".into()),
    });
}

/// Marks publication inputs after artifact dispatch. Tarball reads and uploads
/// attached to an artifact publish disclose contents.
pub(super) fn mark_package_publication_access(builder: &mut PlanBuilder, first_effect: usize) {
    let publishes = (first_effect..builder.effects_len())
        .any(|index| builder.effect_operation(index) == Some("artifact.publish"));
    for index in first_effect..builder.effects_len() {
        let operation = builder.effect_operation(index);
        let input_read = operation == Some("filesystem.read");
        let upload = operation == Some("network.upload");
        let tarball_read = input_read
            && matches!(builder.effect_resource(index), Some(ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path }
            }) if path.ends_with(".tgz") || path.ends_with(".tar.gz"));
        if input_read {
            builder.set_effect_string_attribute(index, "access_purpose", "program_input");
        }
        if tarball_read || (publishes && upload) {
            builder.set_effect_string_attribute(index, "disclosure", "contents");
        }
    }
}
