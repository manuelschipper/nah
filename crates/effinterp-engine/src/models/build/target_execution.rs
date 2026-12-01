use effinterp_proto::{
    ExecutionEdgeKind, PathPlatform, ProvenanceKind, ProvenanceRef, ResourceExpr, Subject,
};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::nest::Transition;

use super::target_source::unresolved_build_target;

/// Track the build target directory for source lookup, execution, and path effects.
pub(super) struct BuildTargetContext {
    pub(super) runtime_cwd: Option<String>,
    cwd: Option<String>,
    pub(super) cwd_resource: Option<ResourceExpr>,
}

impl BuildTargetContext {
    pub(super) fn new(ctx: &InvocationCtx<'_>) -> Self {
        Self {
            runtime_cwd: ctx.runtime_cwd.map(str::to_string),
            cwd: ctx.cwd.map(str::to_string),
            cwd_resource: ctx.cwd_resource(),
        }
    }

    /// Change directories only when the runtime path can be expressed relative to the repository.
    pub(super) fn descend(&mut self, directory: &str) -> bool {
        let Some(runtime_cwd) =
            crate::paths::join_relative_file(self.runtime_cwd.as_deref(), directory)
        else {
            return false;
        };
        self.runtime_cwd = Some(runtime_cwd);
        self.cwd = self
            .cwd
            .as_deref()
            .map(|cwd| crate::paths::join_cwd(cwd, directory));
        self.cwd_resource = Some(effinterp_proto::filesystem_path(
            directory,
            self.cwd_resource.take(),
            PathPlatform::Posix,
        ));
        true
    }
}

/// Nest recovered build recipe lines in separate shells, preserving any source spans.
#[allow(clippy::too_many_arguments)]
pub(super) fn nest_build_recipe(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    provenance: &[ProvenanceRef],
    origin: &str,
    build: &BuildTargetContext,
    lines: Vec<BuildRecipeLine>,
    detail: &str,
) {
    let mut widened = false;
    for line in lines {
        let Some(source) = line.source else {
            if let Some(refusal) = line.refusal {
                unresolved_build_target(builder, model_node, refusal);
                continue;
            }
            widened = true;
            continue;
        };
        let mut provenance = provenance.to_vec();
        let source_span_offset = line.source_span.map_or(0, |(start, end)| {
            let source_node = builder.node(ProvenanceKind::SourceSpan { start, end }, &provenance);
            provenance.push(source_node);
            start
        });
        {
            let cwd_resource = build.cwd_resource.clone();
            let cwd_node = (cwd_resource.as_ref() == ctx.cwd_resource.as_ref())
                .then_some(ctx.cwd_node)
                .flatten();
            ctx.nest.nest(
                builder,
                Transition::file(Subject::Shell {
                    source,
                    cwd: build.cwd.clone(),
                    context: Default::default(),
                })
                .origin(origin.to_string())
                .kind(ExecutionEdgeKind::BuildTarget)
                .source_cwd(build.runtime_cwd.as_deref())
                .runtime_cwd(build.runtime_cwd.as_deref())
                .cwd(cwd_resource, cwd_node)
                .source_span_offset((source_span_offset) as usize),
                &provenance,
                ctx.depth,
            );
        };
    }
    if widened {
        unresolved_build_target(builder, model_node, detail);
    }
}

/// A recipe line's source span uses byte offsets in the original build file.
pub(super) struct BuildRecipeLine {
    pub(super) refusal: Option<String>,
    pub(super) source: Option<String>,
    pub(super) source_span: Option<(u32, u32)>,
}

/// Justfile and Taskfile command recovery supplies no source spans.
pub(super) fn unlocated_build_recipe_lines(lines: Vec<Option<String>>) -> Vec<BuildRecipeLine> {
    lines
        .into_iter()
        .map(|source| BuildRecipeLine {
            refusal: None,
            source,
            source_span: None,
        })
        .collect()
}

/// Each `None` command leaves part of the selected build recipe unresolved.
pub(super) struct BuildRecipe {
    pub(super) commands: Vec<Option<String>>,
    pub(super) working_directories: Vec<String>,
    pub(super) no_cd: bool,
}

/// Nest a build program with the target's effective working directory and source origin.
pub(super) fn nest_build_program(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    provenance: &[ProvenanceRef],
    origin: String,
    source: String,
    language: &str,
    build: &BuildTargetContext,
) {
    {
        let cwd_resource = build.cwd_resource.clone();
        let cwd_node = (cwd_resource.as_ref() == ctx.cwd_resource.as_ref())
            .then_some(ctx.cwd_node)
            .flatten();
        ctx.nest.nest(
            builder,
            Transition::file(Subject::Source {
                dialect: None,
                language: language.to_string(),
                source,
                cwd: build.cwd.clone(),
                context: Default::default(),
            })
            .origin(origin)
            .kind(ExecutionEdgeKind::BuildTarget)
            .source_cwd(build.runtime_cwd.as_deref())
            .runtime_cwd(build.runtime_cwd.as_deref())
            .cwd(cwd_resource, cwd_node),
            provenance,
            ctx.depth,
        );
    };
}
