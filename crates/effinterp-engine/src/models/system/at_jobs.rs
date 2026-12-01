use effinterp_proto::{ProvenanceRef, ResourceExpr, ResourceIdentity, Subject};

use crate::builder::PlanBuilder;
use crate::models::common::{Attrs, arg_effect, code_execution, opaque_source_with_provenance};
use crate::models::{InvocationCtx, sourceexec};

use super::{SCHEDULED_JOB_DELETE, SCHEDULED_JOB_WRITE, has_system_flag};

/// Model at jobs. A new job launches its shell source later in the submitting directory.
pub(super) fn model_at_job(
    command: &str,
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
) {
    let attributes = Attrs::new();
    if command == "at" && (has_system_flag(ctx, "-l") || has_system_flag(ctx, "-c")) {
        return;
    }
    let removes_job = command == "atrm" || has_system_flag(ctx, "-r") || has_system_flag(ctx, "-d");
    let resource = ResourceExpr::Concrete {
        identity: ResourceIdentity::ScheduledJob {
            scheduler: "at".into(),
            owner: None,
        },
    };
    arg_effect(
        builder,
        ctx,
        node,
        0,
        if removes_job {
            SCHEDULED_JOB_DELETE
        } else {
            SCHEDULED_JOB_WRITE
        },
        resource,
        attributes,
    );
    if !removes_job {
        let node = crate::deferred_launch(builder, node);
        let file = ctx
            .argv
            .iter()
            .position(|word| word.as_literal() == Some("-f"))
            .and_then(|index| ctx.argv.get(index + 1).map(|word| (index + 1, word)));
        if let Some((index, script)) = file {
            code_execution(
                effinterp_proto::RequestAssurance::Conservative,
                builder,
                ctx,
                node,
                Some(index as u32),
                "file",
                Attrs::new(),
            );
            sourceexec::nest(builder, ctx, node, index, script, |source| Subject::Shell {
                source,
                cwd: ctx.cwd.map(str::to_string),
                context: Default::default(),
            });
            return;
        }
        code_execution(
            effinterp_proto::RequestAssurance::Conservative,
            builder,
            ctx,
            node,
            None,
            "stdin",
            Attrs::new(),
        );
        if let Some(source) = ctx.stdin_literal() {
            let mut provenance = vec![node];
            provenance.extend(ctx.stdin.unwrap().provenance.iter().copied());
            ctx.nest_subject(
                builder,
                Subject::Shell {
                    source: source.to_string(),
                    cwd: ctx.cwd.map(str::to_string),
                    context: Default::default(),
                },
                &provenance,
            );
        } else {
            let mut provenance = vec![node];
            provenance.extend(
                ctx.stdin
                    .into_iter()
                    .flat_map(|stdin| stdin.provenance.iter().copied()),
            );
            opaque_source_with_provenance(
                builder,
                &provenance,
                &["environment", "filesystem", "network", "process", "system"],
                if ctx.stdin.is_some() {
                    "scheduled shell source is not statically recoverable"
                } else {
                    "at reads scheduled shell source from stdin"
                },
            );
        }
    }
}
