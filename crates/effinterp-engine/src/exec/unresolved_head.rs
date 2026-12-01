use effinterp_proto::{
    BoundaryClass, BoundaryReason, Condition, Effect, Modality, Operation, ProvenanceRef,
};

use crate::builder::{KNOWN_DOMAINS, PlanBuilder};
use crate::models::InvocationCtx;
use crate::nest::{Transition, word_resource};
use crate::value::unresolved_resource;
use crate::word::Word;

use super::command_boundaries::command_boundary;

pub(crate) enum UnresolvedHead {
    /// Nothing after an unresolved command head is analyzed.
    Opaque,
    /// The words after an unresolved shell head are a likely command.
    LikelyWrapper { condition: Condition },
}

/// An unresolved command head only lends its tail to analysis when the caller supplies a
/// wrapper condition and the tail names a modeled command.
pub(super) fn analyze_unresolved_head(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    arg0: ProvenanceRef,
    unresolved_head: UnresolvedHead,
) {
    let InvocationCtx {
        argv,
        cwd,
        nest,
        depth,
        ..
    } = *ctx;
    builder.effect(Effect {
        request_assurance: effinterp_proto::RequestAssurance::Conservative,
        id: Default::default(),
        operation: Operation::new("process.exec"),
        resource: unresolved_resource("process"),
        attributes: Default::default(),
        modality: Modality::May,
        realm: effinterp_proto::ExecutionRealm::Host,
        condition: None,
        execution: effinterp_proto::ExecutionNodeRef(0),
        provenance: vec![arg0],
    });
    if let UnresolvedHead::LikelyWrapper { condition } = unresolved_head
        && let Some(tail) = argv.get(1).and_then(Word::as_literal)
        && !tail.is_empty()
        && !tail.starts_with('-')
        // These verbs commonly select a subcommand of the unknown head.
        && !matches!(tail, "init" | "install" | "update" | "build" | "run"
            | "start" | "stop" | "restart" | "status" | "help" | "test")
        && let Some(name) = tail.rsplit('/').next().filter(|name| !name.is_empty())
        && nest.catalog.find(name).is_some()
    {
        command_boundary(
            builder,
            arg0,
            BoundaryReason::UNRESOLVED_COMMAND,
            BoundaryClass::Unresolved,
            &["process"],
            "executable name is not statically resolvable; the words after it were analyzed as the likely command",
        );
        builder.push_condition(condition);
        {
            let words: &[Word] = &argv[1..];
            nest.nest(
                builder,
                Transition::exec(words.iter().map(word_resource).collect(), words.to_vec())
                    .exec_cwd(cwd)
                    .cwd(
                        builder.current_execution_cwd(),
                        (nest.current_runtime_cwd().as_deref() == cwd)
                            .then(|| nest.current_cwd_node())
                            .flatten(),
                    )
                    .stdin(ctx.stdin)
                    .runtime_cwd(nest.current_runtime_cwd().as_deref()),
                &[arg0],
                depth,
            )
        };
        builder.pop_condition();
        return;
    }
    unresolved_command(
        builder,
        arg0,
        "executable name is not statically resolvable",
    );
}

fn unresolved_command(builder: &mut PlanBuilder, arg0: ProvenanceRef, detail: &str) {
    command_boundary(
        builder,
        arg0,
        BoundaryReason::UNRESOLVED_COMMAND,
        BoundaryClass::Unresolved,
        &KNOWN_DOMAINS,
        detail,
    );
}
