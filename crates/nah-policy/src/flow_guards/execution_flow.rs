//! Code execution selectors and the byte flow into their input.

use effinterp_matcher::{
    Assertion, ByteFlowEdgeKind, ConditionPredicate, EffectRelationship, Endpoint, Query, Selector,
    Traversal,
};
use nah_proto::effects::Domain;

use crate::registry::{GuardDefinition, engine_only};
use crate::shared_queries::{present_attr, string_attr, string_one_of};

use super::{
    SINK, bind_flow_effect, byte_flow_assertion, flow_effect_selector, on_complete_condition,
};

pub(super) const SOURCE: &str = "source";

/// Code a shell or interpreter runs from its input, a file, an argument or an
/// interactive session, on the invocation's success path.
pub(crate) fn execution_input() -> Selector {
    flow_effect_selector(
        "process.code_execution",
        vec![
            present_attr("source"),
            string_one_of("source", &["stdin", "file", "argument", "interactive"]),
        ],
    )
}

/// An execution whose code the invocation spells in base64.
pub(crate) fn encoded_execution() -> Selector {
    let mut selector = execution_input();
    selector
        .attributes
        .extend([present_attr("encoding"), string_attr("encoding", "base64")]);
    selector
}

/// Groups alternative assertions for a single process guard part.
pub(super) fn execution_flow_guard(
    rule: &'static str,
    replaces: &'static str,
    reason: &'static str,
    assertions: Vec<Assertion>,
) -> GuardDefinition {
    GuardDefinition {
        rule,
        guard: crate::registry::rule_guard(rule),
        replaces: Some(replaces),
        reason,
        domain: Domain::Process,
        gap_code: None,
        clauses: engine_only(Query::new(Assertion::Any { assertions })),
    }
}

/// Relates an effect in the same execution and realm as the binding.
pub(super) fn same_call_effect(binding: &str, selector: Selector) -> Assertion {
    Assertion::RelatedEffect {
        binding: binding.into(),
        relationship: EffectRelationship {
            same_execution: true,
            same_realm: true,
            same_resource: false,
            after: false,
        },
        closure: None,
        selector,
    }
}

/// The bound source's bytes reach code an execution runs. Encoded code is
/// `exec-obfuscated`'s, so its execution is not a sink here; the engine states
/// one code execution per encoded invocation, which is what `sink` binds.
pub(super) fn reaches_execution(condition: ConditionPredicate) -> Assertion {
    reaches_execution_avoiding(condition, None)
}

/// [`reaches_execution`] along routes that never pass through an effect
/// `avoiding` selects.
pub(super) fn reaches_execution_avoiding(
    condition: ConditionPredicate,
    avoiding: Option<Selector>,
) -> Assertion {
    let mut sink = execution_input();
    sink.condition = Some(condition);
    bind_flow_effect(
        SINK,
        sink,
        Assertion::All {
            assertions: vec![
                Assertion::Not {
                    assertion: Box::new(same_call_effect(SINK, encoded_execution())),
                },
                execution_byte_flow(avoiding),
            ],
        },
    )
}

/// The bound source supplies project code through a build driver's control file.
pub(super) fn reaches_project_execution() -> Assertion {
    bind_flow_effect(
        SINK,
        on_complete_condition(flow_effect_selector(
            "process.code_execution",
            vec![string_attr("source", "project")],
        )),
        execution_byte_flow(None),
    )
}

fn execution_byte_flow(avoiding: Option<Selector>) -> Assertion {
    let mut flow = byte_flow_assertion(
        Endpoint::EffectBinding {
            name: SOURCE.into(),
        },
        Endpoint::EffectBinding { name: SINK.into() },
        false,
        vec![
            ByteFlowEdgeKind::ValueDependency,
            ByteFlowEdgeKind::ContentPreservingTransfer,
            ByteFlowEdgeKind::Alias,
            ByteFlowEdgeKind::StateTransition,
        ],
    );
    if let Assertion::Flow {
        traversal: Traversal::ByteFlow {
            avoiding: avoided, ..
        },
        ..
    } = &mut flow
    {
        *avoided = avoiding.map(Box::new);
    }
    flow
}
