//! Environment disclosure is an exact read printed to output or saved in a trace.

use effinterp_matcher::{
    Assertion, AttributePredicate, ByteFlowAssurance, ByteFlowEdgeKind, Endpoint, FlowAbsence,
    ResourcePredicate, ResourceVariant, RouteProvenance, Selector, TextPredicate, Traversal,
};
use nah_proto::effinterp_proto::{ExecutionAssurance, RequestAssurance};

use crate::shared_queries::{present_attr, string_attr, string_one_of};

use super::{SECRET, SINK, bind_flow_effect, flow_effect_selector};

/// One of Nah's catalogued credential variables.
pub(crate) fn credential_variables() -> ResourcePredicate {
    ResourcePredicate::AnyOf {
        predicates: nah_proto::labels::credential_name::CREDENTIAL_NAMES
            .iter()
            .map(|name| ResourcePredicate::Variant {
                variant: ResourceVariant::EnvironmentVariable {
                    name: (*name).into(),
                },
            })
            .collect(),
    }
}

/// Every variable of the environment: the `*` pattern.
pub(super) fn whole_environment_predicate() -> ResourcePredicate {
    ResourcePredicate::Rendered {
        projection: effinterp_matcher::Projection::Resource,
        text: TextPredicate::Equals("environment:*".into()),
    }
}

/// An exact environment read the invocation prints or saves in a trace.
pub(crate) fn printed_environment(resource: ResourcePredicate) -> Selector {
    environment_output(
        resource,
        string_one_of(
            "output",
            &["stdout", "stderr", "trace_stdout", "trace_file"],
        ),
    )
}

/// Requires an exact environment read with the requested output mode.
pub(super) fn environment_output(
    resource: ResourcePredicate,
    output: AttributePredicate,
) -> Selector {
    let mut read = flow_effect_selector("environment.read", vec![present_attr("output"), output]);
    read.resource = resource;
    read.execution_assurance = Some(ExecutionAssurance::Exact);
    read
}

/// A secret-store value a wrapper such as `doppler run` injected into its
/// child's environment, printed from that environment. The store, not the
/// invocation, names the injected variables, so the value's flow into the
/// printed read proves the disclosure where no catalogued name could.
pub(crate) fn printed_injected_secret() -> Assertion {
    let mut injected = flow_effect_selector(
        "credential.read_request",
        vec![
            present_attr("mode"),
            string_attr("mode", "value"),
            present_attr("workflow"),
            string_attr("workflow", "run"),
        ],
    );
    injected.request_assurance = Some(RequestAssurance::Exact);
    bind_flow_effect(
        SECRET,
        injected,
        bind_flow_effect(
            SINK,
            printed_environment(ResourcePredicate::Any),
            Assertion::Flow {
                source: Endpoint::EffectBinding {
                    name: SECRET.into(),
                },
                destination: Endpoint::EffectBinding { name: SINK.into() },
                traversal: Traversal::ByteFlow {
                    assurance: ByteFlowAssurance::Conservative,
                    edges: vec![ByteFlowEdgeKind::ValueDependency],
                },
                provenance: RouteProvenance::Any,
                absence: FlowAbsence::CausalCoverage,
            },
        ),
    )
}
