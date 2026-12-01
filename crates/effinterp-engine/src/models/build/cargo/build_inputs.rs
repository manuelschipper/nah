use effinterp_proto::{
    ExecutionInputReason, ExecutionInputRole, ExecutionPhase, ExecutionSelector, ProvenanceRef,
    ResourceExpr,
};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::build::target_source::{resolve_build_source, unresolved_build_target};
use crate::models::common::{
    RuntimeSourceLanguage, runtime_searched_source, runtime_selected_source,
    runtime_unobserved_input,
};
use crate::nest::SourceResolution;

/// A compile, run or test can run code selected by the extracted manifest.
pub(super) fn cargo_project_input(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    subcommand: usize,
) {
    let manifest_path = cargo_option(ctx, subcommand, "--manifest-path").unwrap_or("Cargo.toml");
    crate::models::build::unread_project_input(
        builder,
        ctx,
        model_node,
        subcommand as u32,
        ctx.resolve_fs_word(&crate::word::Word::literal(manifest_path)),
    );
}

/// Cargo build inputs include wrapper selections and the build script of the explicitly selected package.
pub(super) fn cargo_build_inputs(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    subcommand: usize,
) {
    for variable in ["RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"] {
        match ctx.environment_value(variable) {
            Some(ResourceExpr::Literal { value }) if !value.is_empty() => {
                runtime_selected_source(
                    builder,
                    ctx,
                    model_node,
                    &value,
                    ExecutionInputRole::UnexpectedSelected,
                    ExecutionPhase::BuildHook,
                    ExecutionSelector::Environment {
                        variable: variable.to_string(),
                    },
                    RuntimeSourceLanguage::Executable,
                );
            }
            Some(ResourceExpr::Literal { .. }) | None => {}
            Some(_) => runtime_unobserved_input(
                builder,
                ctx,
                &format!("${variable}"),
                ExecutionInputRole::UnexpectedSelected,
                ExecutionPhase::BuildHook,
                ExecutionSelector::Environment {
                    variable: variable.to_string(),
                },
                ExecutionInputReason::Ambiguous,
            ),
        }
    }
    let manifest_path = cargo_option(ctx, subcommand, "--manifest-path").unwrap_or("Cargo.toml");
    let SourceResolution::Source {
        origin: manifest_origin,
        source: manifest,
    } = resolve_build_source(ctx, builder, ctx.runtime_cwd, manifest_path)
    else {
        unresolved_build_target(builder, model_node, "Cargo.toml is not recoverable");
        return;
    };
    let Some(package_name) = cargo_package_value(&manifest, "name") else {
        unresolved_build_target(
            builder,
            model_node,
            "Cargo workspace package selection is not explicit",
        );
        return;
    };
    if let Some(requested) =
        cargo_option(ctx, subcommand, "--package").or_else(|| cargo_option(ctx, subcommand, "-p"))
        && package_name != requested
    {
        return;
    }
    if cargo_package_value(&manifest, "build").as_deref() == Some("false") {
        return;
    }
    let build_script = cargo_package_value(&manifest, "build")
        .filter(|value| value != "true")
        .unwrap_or_else(|| "build.rs".to_string());
    let manifest_dir = crate::paths::parent_dir(&manifest_origin);
    let Some(path) = crate::paths::join_file(Some(&manifest_dir), &build_script) else {
        return;
    };
    runtime_searched_source(
        builder,
        ctx,
        model_node,
        &build_script,
        vec![path],
        ExecutionInputRole::UnexpectedSelected,
        ExecutionPhase::BuildHook,
        ExecutionSelector::Convention {
            name: "cargo-package-build-script@1".to_string(),
        },
        RuntimeSourceLanguage::Source("rust"),
        false,
    );
}

fn cargo_option<'a>(ctx: &'a InvocationCtx<'_>, subcommand: usize, name: &str) -> Option<&'a str> {
    for (index, word) in ctx.argv.iter().enumerate().skip(subcommand + 1) {
        let argument = word.as_literal()?;
        if argument == "--" {
            break;
        }
        if argument == name {
            return ctx.argv.get(index + 1).and_then(|word| word.as_literal());
        }
        if let Some(value) = argument.strip_prefix(&format!("{name}=")) {
            return Some(value);
        }
    }
    None
}

fn cargo_package_value(manifest: &str, key: &str) -> Option<String> {
    let mut package = false;
    for raw in manifest.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            package = line == "[package]";
            continue;
        }
        if package
            && let Some(value) = line.strip_prefix(key)
            && let Some(value) = value.trim_start().strip_prefix('=')
        {
            let value = value.trim();
            return Some(
                value
                    .strip_prefix('"')
                    .and_then(|value| value.strip_suffix('"'))
                    .unwrap_or(value)
                    .to_string(),
            );
        }
    }
    None
}
