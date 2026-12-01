use effinterp_proto::ProvenanceRef;

use crate::SourcePurpose;
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::build::target_execution::{BuildTargetContext, nest_build_program};
use crate::models::build::target_source::{
    require_build_source, resolve_build_source, unresolved_build_target,
};
use crate::models::build::unquote_build_literal;
use crate::models::common::arg_node;

/// Cargo run resolves the selected binary source relative to the manifest's directory.
pub(super) fn cargo_run(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    run_index: usize,
) {
    let Ok((manifest_path, bin)) = cargo_run_args(ctx, run_index + 1) else {
        unresolved_build_target(
            builder,
            model_node,
            "cargo run options are not statically supported",
        );
        return;
    };
    let build = BuildTargetContext::new(ctx);
    let manifest_path = manifest_path.as_deref().unwrap_or("Cargo.toml");
    let resolved = resolve_build_source(ctx, builder, build.runtime_cwd.as_deref(), manifest_path);
    let Some((manifest_origin, manifest)) = require_build_source(
        builder,
        model_node,
        resolved,
        "Cargo.toml is not recoverable",
    ) else {
        return;
    };
    let manifest_dir = crate::paths::parent_dir(&manifest_origin);
    let source_path =
        cargo_binary_source_path(&manifest, bin.as_ref().map(|(_, name)| name.as_str()));
    let Some(source_path) =
        source_path.and_then(|path| crate::paths::join_relative_file(Some(&manifest_dir), &path))
    else {
        unresolved_build_target(builder, model_node, "cargo binary source is ambiguous");
        return;
    };
    let resolved = ctx.resolve_source_file(builder, &source_path, SourcePurpose::InvocationInput);
    let Some((origin, source)) = require_build_source(
        builder,
        model_node,
        resolved,
        "cargo binary source is not recoverable",
    ) else {
        return;
    };
    let mut provenance = vec![model_node, arg_node(builder, ctx, run_index as u32)];
    if let Some((index, _)) = bin {
        provenance.push(arg_node(builder, ctx, index as u32));
    }
    nest_build_program(builder, ctx, &provenance, origin, source, "rust", &build);
}

/// Manifest path and the selected binary's index and name.
type CargoRunArgs = (Option<String>, Option<(usize, String)>);

fn cargo_run_args(ctx: &InvocationCtx<'_>, mut index: usize) -> Result<CargoRunArgs, ()> {
    let mut manifest = None;
    let mut bin = None;
    while index < ctx.argv.len() {
        let value = ctx.argv[index].as_literal().ok_or(())?;
        if value == "--" {
            break;
        }
        if matches!(value, "--manifest-path" | "--bin") {
            let operand_index = index + 1;
            let operand = ctx
                .argv
                .get(operand_index)
                .and_then(|word| word.as_literal())
                .ok_or(())?;
            if value == "--manifest-path" {
                manifest = Some(operand.to_string());
            } else {
                bin = Some((operand_index, operand.to_string()));
            }
            index += 2;
        } else if let Some(operand) = value.strip_prefix("--manifest-path=") {
            manifest = Some(operand.to_string());
            index += 1;
        } else if let Some(operand) = value.strip_prefix("--bin=") {
            bin = Some((index, operand.to_string()));
            index += 1;
        } else if matches!(
            value,
            "--release" | "--quiet" | "-q" | "--locked" | "--offline" | "--frozen"
        ) {
            index += 1;
        } else {
            return Err(());
        }
    }
    Ok((manifest, bin))
}

fn cargo_binary_source_path(manifest: &str, requested: Option<&str>) -> Option<String> {
    let mut bins = Vec::new();
    let mut current_name = None;
    let mut current_path = None;
    let mut in_bin = false;
    for raw in manifest.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line == "[[bin]]" {
            if in_bin {
                bins.push((current_name.take(), current_path.take()));
            }
            in_bin = true;
            continue;
        }
        if line.starts_with('[') {
            if in_bin {
                bins.push((current_name.take(), current_path.take()));
            }
            in_bin = false;
            continue;
        }
        if in_bin {
            if let Some(value) = toml_string(line, "name") {
                current_name = Some(value);
            } else if let Some(value) = toml_string(line, "path") {
                current_path = Some(value);
            }
        }
    }
    if in_bin {
        bins.push((current_name, current_path));
    }
    if let Some(requested) = requested {
        if let Some((_, path)) = bins
            .iter()
            .find(|(name, _)| name.as_deref() == Some(requested))
        {
            return path
                .clone()
                .or_else(|| Some(format!("src/bin/{requested}.rs")));
        }
        return Some(format!("src/bin/{requested}.rs"));
    }
    if !bins.is_empty() {
        return None;
    }
    Some("src/main.rs".to_string())
}

fn toml_string(line: &str, key: &str) -> Option<String> {
    let value = line
        .strip_prefix(key)?
        .trim_start()
        .strip_prefix('=')?
        .trim();
    unquote_build_literal(value)
}
