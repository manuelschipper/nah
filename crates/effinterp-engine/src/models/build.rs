use effinterp_proto::{ProvenanceRef, ResourceExpr};

use crate::builder::PlanBuilder;
use crate::models::common::{CodeInput, arg_effect, concrete_fs_path, declare_code_input};
use crate::models::{CommandModel, InvocationCtx};

mod cargo;
pub(super) use cargo::cargo_subcommand;
mod gradle;
mod javac;
mod just;
mod make;
mod maven;
mod target_execution;
mod target_source;
mod task;

use cargo::Cargo;
use gradle::Gradle;
use javac::Javac;
use just::Just;
use make::Make;
use maven::Maven;
use task::Task;

pub(super) fn build_models() -> Vec<Box<dyn CommandModel>> {
    vec![
        Box::new(Make),
        Box::new(Just),
        Box::new(Task),
        Box::new(Cargo),
        Box::new(Javac),
        Box::new(Maven),
        Box::new(Gradle),
    ]
}

/// A build control file (a Makefile, `package.json`, a lockfile) can supply
/// code even when an earlier step of this call put bytes there the planner
/// cannot read: an extraction, or a write that does not state its bytes,
/// such as a download. Its read supplies the project code the command runs.
pub(super) fn unread_project_input(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    index: u32,
    resource: ResourceExpr,
) {
    let unread = concrete_fs_path(&resource).is_some_and(|path| {
        builder.budget().may_be_extracted(&path)
            || builder.unstated_bytes_written_before_invocation(&path, |resource, path| {
                ctx.nest.source_mutation_may_alias(resource, path)
            })
    });
    if !unread {
        return;
    }
    let read = arg_effect(
        builder,
        ctx,
        model_node,
        index,
        "filesystem.read",
        resource,
        Default::default(),
    );
    declare_code_input(
        builder,
        ctx,
        model_node,
        CodeInput::Project {
            argument: index,
            read,
        },
    );
}

fn unread_build_files(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    directory: &Option<ResourceExpr>,
    files: &[&str],
) {
    for &file in files {
        let resource =
            effinterp_proto::filesystem_path(file, directory.clone(), ctx.nest.path_platform);
        unread_project_input(builder, ctx, model_node, 0, resource);
    }
}

fn build_option_operand<'a>(ctx: &'a InvocationCtx<'_>, names: &[&str]) -> Option<&'a str> {
    ctx.argv.windows(2).find_map(|pair| {
        names
            .contains(&pair[0].as_literal()?)
            .then(|| pair[1].as_literal())
            .flatten()
    })
}

fn unquote_build_literal(value: &str) -> Option<String> {
    (value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\''))))
    .then(|| value[1..value.len() - 1].to_string())
}
