use effinterp_proto::{
    ExecutionInputReason, ExecutionInputRole, ExecutionPhase, ExecutionSelector, ProvenanceRef,
    ResourceExpr,
};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{
    RuntimeSourceLanguage, runtime_selected_source, runtime_unobserved_input,
};

/// Native loader inputs from LD_PRELOAD resolve only for literal paths without loader tokens
/// and outside known secure execution.
pub(super) fn native_loader_inputs(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    provenance: ProvenanceRef,
) {
    let Some(value) = ctx.environment_value("LD_PRELOAD") else {
        return;
    };
    let ResourceExpr::Literal { value } = value else {
        runtime_unobserved_input(
            builder,
            ctx,
            "$LD_PRELOAD",
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::NativeLoader,
            ExecutionSelector::Environment {
                variable: "LD_PRELOAD".to_string(),
            },
            ExecutionInputReason::Ambiguous,
        );
        return;
    };
    if builder.is_host_realm()
        && ctx.argv[0]
            .as_literal()
            .filter(|command| command.contains('/'))
            .map(|command| crate::paths::resolve_fs_path(command, ctx.runtime_cwd))
            .is_some_and(|resource| {
                let ResourceExpr::Concrete {
                    identity: effinterp_proto::ResourceIdentity::FsPath { path },
                } = resource
                else {
                    return false;
                };
                path.starts_with('/')
                    && ctx
                        .nest
                        .context
                        .is_some_and(|context| context.secure_execution.get(&path) == Some(&true))
            })
    {
        runtime_unobserved_input(
            builder,
            ctx,
            &value,
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::NativeLoader,
            ExecutionSelector::Environment {
                variable: "LD_PRELOAD".to_string(),
            },
            ExecutionInputReason::Ambiguous,
        );
        return;
    }
    for preload in value
        .split(|character: char| character == ':' || character.is_ascii_whitespace())
        .filter(|preload| !preload.is_empty())
    {
        if !preload.contains('/') || preload.contains(['$', '`']) {
            runtime_unobserved_input(
                builder,
                ctx,
                preload,
                ExecutionInputRole::UnexpectedSelected,
                ExecutionPhase::NativeLoader,
                ExecutionSelector::Environment {
                    variable: "LD_PRELOAD".to_string(),
                },
                ExecutionInputReason::Ambiguous,
            );
            continue;
        }
        runtime_selected_source(
            builder,
            ctx,
            provenance,
            preload,
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::NativeLoader,
            ExecutionSelector::Environment {
                variable: "LD_PRELOAD".to_string(),
            },
            RuntimeSourceLanguage::Opaque,
        );
    }
}
