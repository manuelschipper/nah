use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain, ProvenanceRef,
};

use crate::builder::PlanBuilder;
use crate::models::{CommandModel, InvocationCtx};

use super::build_option_operand;
use super::target_execution::{BuildTargetContext, nest_build_program};
use super::target_source::{require_build_source, resolve_build_source, unresolved_build_target};

/// Maven main class selection takes the command-line override before looking inside the exec plugin.
pub(super) struct Maven;

impl CommandModel for Maven {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "build/maven@v1"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["mvn", "mvnw"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        if ctx.argv.iter().any(|word| word.as_literal().is_none()) {
            builder.boundary(Boundary {
                reason: BoundaryReason::UNRESOLVED_BUILD_TARGET,
                class: BoundaryClass::Unresolved,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: crate::builder::KNOWN_DOMAINS
                    .iter()
                    .map(|domain| Domain::new(*domain))
                    .collect(),
                provenance: vec![model_node],
                limit: None,
                detail: Some(
                    "symbolic Maven options may select another build file or main class".into(),
                ),
            });
        }
        if !ctx.argv.iter().any(|word| {
            word.as_literal().is_some_and(|arg| {
                arg == "exec:java" || (arg.contains("exec-maven-plugin") && arg.ends_with(":java"))
            })
        }) {
            unresolved_build_target(
                builder,
                model_node,
                "Maven goal is not an executable entrypoint",
            );
            return;
        }
        let build = BuildTargetContext::new(ctx);
        let file = build_option_operand(ctx, &["-f", "--file", "--pom-file"]).unwrap_or("pom.xml");
        let resolved = resolve_build_source(ctx, builder, build.runtime_cwd.as_deref(), file);
        let Some((manifest_origin, manifest)) =
            require_build_source(builder, model_node, resolved, "pom.xml is not recoverable")
        else {
            return;
        };
        let cli_main = ctx
            .argv
            .iter()
            .filter_map(|word| word.as_literal())
            .find_map(|arg| arg.strip_prefix("-Dexec.mainClass="))
            .map(str::to_string);
        let main = cli_main.or_else(|| maven_exec_main_class(&manifest));
        let Some(main) = main else {
            unresolved_build_target(builder, model_node, "Maven main class is not explicit");
            return;
        };
        let manifest_dir = crate::paths::parent_dir(&manifest_origin);
        let path = format!("src/main/java/{}.java", main.replace('.', "/"));
        let resolved = resolve_build_source(ctx, builder, Some(&manifest_dir), &path);
        let Some((origin, source)) = require_build_source(
            builder,
            model_node,
            resolved,
            "Maven main source is not recoverable",
        ) else {
            return;
        };
        nest_build_program(builder, ctx, &[model_node], origin, source, "java", &build);
    }
}

fn xml_text(source: &str, tag: &str) -> Option<String> {
    let start = format!("<{tag}>");
    let end = format!("</{tag}>");
    let value = source.split_once(&start)?.1.split_once(&end)?.0.trim();
    (!value.is_empty() && !value.contains('<') && !value.contains("${")).then(|| value.to_string())
}

fn maven_exec_main_class(source: &str) -> Option<String> {
    let mut rest = source;
    while let Some((_, after_start)) = rest.split_once("<plugin>") {
        let (plugin, after_end) = after_start.split_once("</plugin>")?;
        if xml_text(plugin, "artifactId").as_deref() == Some("exec-maven-plugin") {
            return xml_text(plugin, "mainClass");
        }
        rest = after_end;
    }
    None
}
