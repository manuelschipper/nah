//! Flow guard queries for code execution, secret disclosure, and exfiltration.
//! The registry's `shipped_guard_definitions` composes the parts in attribution order.
//! Written startup code and secret guards reuse the exported assertions and selectors.

use std::sync::Arc;

use effinterp_matcher::{
    Assertion, ByteFlowAssurance, ByteFlowEdgeKind, ConditionPredicate, Endpoint, FlowAbsence,
    LabelId, ObservationBinding, OperationMatch, ResourcePredicate, RouteProvenance, Selector,
    Traversal,
};
use nah_proto::labels::{LABEL_OBSERVATION, NahLabel, Sensitivity};

use crate::registry::GuardDefinition;

mod environment_disclosure;
mod execution_flow;
mod filesystem_access;
mod filesystem_disclosure;
mod git_disclosure;
mod hidden_payload;
mod kept_copy;
mod linked_tree_export;
mod nah_key_read;
mod network_execution;
mod secret_upload;

pub(crate) use environment_disclosure::{
    credential_variables, printed_environment, printed_injected_secret,
};
pub(crate) use execution_flow::{encoded_execution, execution_input};
pub(crate) use filesystem_access::{eligible_filesystem, removed_filesystem};
pub(crate) use filesystem_disclosure::disclosed_filesystem;
pub(crate) use git_disclosure::{git_contents, git_staged};
pub(crate) use hidden_payload::{
    decoded_execution_assertions, hidden_payload_run_clipboard, hidden_payload_run_decoded,
    hidden_payload_run_embedded_archive,
};
pub(crate) use kept_copy::kept_copy;
pub(crate) use linked_tree_export::linked_tree_export;
pub(crate) use nah_key_read::{NAH_KEY_READ_REASON, nah_key_read};
pub(crate) use network_execution::{
    remote_execution_assertions, remote_script_run, reverse_shell_open,
};
pub(crate) use secret_upload::{secret_upload_bytes, secret_upload_unknown_archive};

const SINK: &str = "sink";

/// The access whose contents a disclosure clause decides on.
const SECRET: &str = "secret";

/// Every operation domain besides the filesystem.
const NON_FILESYSTEM_DOMAINS: [&str; 11] = [
    "process",
    "network",
    "environment",
    "git",
    "credential",
    "container",
    "cloud",
    "system",
    "artifact",
    "database",
    "messaging",
];

/// Selects an exact operation on the invocation's success path.
fn flow_effect_selector(
    operation: &str,
    attributes: Vec<effinterp_matcher::AttributePredicate>,
) -> Selector {
    Selector {
        operation: OperationMatch::Exact(operation.into()),
        resource: ResourcePredicate::Any,
        attributes,
        request_assurance: None,
        condition: Some(ConditionPredicate::SuccessPath),
        modality: None,
        execution_assurance: None,
        realm: None,
    }
}

/// Allows any arm whose condition is complete.
fn on_complete_condition(mut selector: Selector) -> Selector {
    selector.condition = Some(ConditionPredicate::Complete);
    selector
}

/// Adds a host check that rejects arms unreachable under every assignment of
/// the invocation's conditions.
fn on_feasible_arms(mut guard: GuardDefinition) -> GuardDefinition {
    for clause in &mut guard.clauses {
        clause.host = Some(crate::filesystem_guards::HostRule {
            feasible_condition: true,
            reach: None,
        });
    }
    guard
}

fn bind_flow_effect(
    name: &str,
    selector: Selector,
    assertion: impl Into<Arc<Assertion>>,
) -> Assertion {
    Assertion::BindEffect {
        name: name.into(),
        related: None,
        closure: None,
        selector,
        assertion: assertion.into(),
    }
}

fn any_condition_operation_selector(operation: OperationMatch) -> Selector {
    Selector {
        operation,
        resource: ResourcePredicate::Any,
        attributes: vec![],
        request_assurance: None,
        condition: None,
        modality: None,
        execution_assurance: None,
        realm: None,
    }
}

fn nah_label(label: NahLabel) -> ResourcePredicate {
    ResourcePredicate::Label {
        label: LabelId(label.label_id()),
        observation: ObservationBinding(LABEL_OBSERVATION.into()),
    }
}

/// Reads the resource's sensitivity from Nah's label observation.
pub(crate) fn sensitivity_label(sensitivity: Sensitivity) -> ResourcePredicate {
    nah_label(NahLabel::Sensitivity(sensitivity))
}

fn byte_flow_assertion(
    source: Endpoint,
    destination: Endpoint,
    exact: bool,
    edges: Vec<ByteFlowEdgeKind>,
) -> Assertion {
    Assertion::Flow {
        source,
        destination,
        traversal: Traversal::ByteFlow {
            assurance: if exact {
                ByteFlowAssurance::Exact
            } else {
                ByteFlowAssurance::Conservative
            },
            edges,
            avoiding: None,
        },
        provenance: RouteProvenance::Any,
        absence: FlowAbsence::CausalCoverage,
    }
}

fn bound_secret_endpoint() -> Endpoint {
    Endpoint::EffectBinding {
        name: SECRET.into(),
    }
}
