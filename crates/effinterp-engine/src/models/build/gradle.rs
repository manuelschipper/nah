use effinterp_proto::ProvenanceRef;

use crate::builder::PlanBuilder;
use crate::models::common::arg_node;
use crate::models::{CommandModel, InvocationCtx};

use super::target_execution::{BuildTargetContext, nest_build_program};
use super::target_source::{
    require_build_source, resolve_build_source, resolve_first_build_source, unresolved_build_target,
};
use super::{build_option_operand, unquote_build_literal};

/// Gradle run needs an explicit application plugin and a literal main class.
pub(super) struct Gradle;

impl CommandModel for Gradle {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "build/gradle@v1"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["gradle", "gradlew"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let run_index = match gradle_run_task(ctx) {
            Ok(Some(index)) => index,
            Ok(None) => {
                unresolved_build_target(
                    builder,
                    model_node,
                    "Gradle task is not an executable entrypoint",
                );
                return;
            }
            Err(()) => {
                unresolved_build_target(
                    builder,
                    model_node,
                    "Gradle options are not statically supported",
                );
                return;
            }
        };
        let mut build = BuildTargetContext::new(ctx);
        if let Some(directory) = build_option_operand(ctx, &["-p", "--project-dir"])
            && !build.descend(directory)
        {
            unresolved_build_target(
                builder,
                model_node,
                "Gradle project directory is not repository-relative",
            );
            return;
        }
        let files = build_option_operand(ctx, &["-b", "--build-file"])
            .map(|file| vec![file])
            .unwrap_or_else(|| vec!["build.gradle", "build.gradle.kts"]);
        let resolved =
            resolve_first_build_source(ctx, builder, build.runtime_cwd.as_deref(), files);
        let Some((manifest_origin, manifest)) = require_build_source(
            builder,
            model_node,
            resolved,
            "Gradle build file is not recoverable",
        ) else {
            return;
        };
        if !gradle_application_plugin(&manifest) {
            unresolved_build_target(
                builder,
                model_node,
                "Gradle application plugin is not explicit",
            );
            return;
        }
        let Some(main) = gradle_main_class(&manifest) else {
            unresolved_build_target(builder, model_node, "Gradle main class is not explicit");
            return;
        };
        let manifest_dir = crate::paths::parent_dir(&manifest_origin);
        let path = format!("src/main/java/{}.java", main.replace('.', "/"));
        let resolved = resolve_build_source(ctx, builder, Some(&manifest_dir), &path);
        let Some((origin, source)) = require_build_source(
            builder,
            model_node,
            resolved,
            "Gradle main source is not recoverable",
        ) else {
            return;
        };
        let provenance = [model_node, arg_node(builder, ctx, run_index as u32)];
        nest_build_program(builder, ctx, &provenance, origin, source, "java", &build);
    }
}

fn gradle_run_task(ctx: &InvocationCtx<'_>) -> Result<Option<usize>, ()> {
    let mut run = None;
    let mut excluded = false;
    let mut index = 1;
    while index < ctx.argv.len() {
        let value = ctx.argv[index].as_literal().ok_or(())?;
        if matches!(
            value,
            "-p" | "--project-dir" | "-b" | "--build-file" | "-x" | "--exclude-task"
        ) {
            let operand = ctx
                .argv
                .get(index + 1)
                .and_then(|word| word.as_literal())
                .ok_or(())?;
            if matches!(value, "-x" | "--exclude-task") && operand == "run" {
                excluded = true;
            }
            index += 2;
            continue;
        }
        if let Some(task) = value.strip_prefix("--exclude-task=") {
            excluded |= task == "run";
            index += 1;
            continue;
        }
        if value.starts_with('-') {
            return Err(());
        }
        if value == "run" {
            run = Some(index);
        }
        index += 1;
    }
    Ok((!excluded).then_some(run).flatten())
}

fn gradle_main_class(source: &str) -> Option<String> {
    for raw in source.lines() {
        let line = raw.split("//").next().unwrap_or("").trim();
        for key in ["mainClass", "mainClassName"] {
            if let Some(value) = line.strip_prefix(key).and_then(|rest| {
                let rest = rest.trim_start();
                if let Some(value) = rest.strip_prefix('=') {
                    unquote_build_literal(value.trim())
                } else if let Some(value) = rest.strip_prefix(".set(") {
                    unquote_build_literal(value.strip_suffix(')')?.trim())
                } else {
                    None
                }
            }) {
                return Some(value);
            }
        }
    }
    None
}

fn gradle_application_plugin(source: &str) -> bool {
    source.lines().any(|raw| {
        let line = raw.split("//").next().unwrap_or("").trim();
        line == "application {"
            || line.contains("id 'application'")
            || line.contains("id(\"application\")")
            || line.contains("plugin: 'application'")
            || line.contains("plugin: \"application\"")
    })
}
