//! Remote script and reverse shell rules share the network source selectors.

use effinterp_matcher::{Assertion, ConditionPredicate, EffectRelationship, Selector};

use crate::registry::GuardDefinition;

use super::execution_flow::{
    SOURCE, execution_flow_guard, reaches_execution, reaches_project_execution, same_call_effect,
};
use super::{bind_flow_effect, flow_effect_selector, on_complete_condition, on_feasible_arms};

/// A remote script qualifies when network bytes reach execution on a feasible arm.
pub(crate) fn remote_script_run() -> GuardDefinition {
    // Downloaded code may run on any feasible arm, not only on the success
    // path: `if curl -o f URL; then . ./f; fi` runs it whenever the download
    // succeeds, and the flow into the body holds whenever the body runs. A
    // listener on such an arm leaves the call to `exec-network-shell`.
    on_feasible_arms(execution_flow_guard(
        "untrusted-code/remote-script-run",
        "exec-remote",
        "this would run code downloaded from the network before anyone has read it. Whatever it does cannot be undone, and the request may come from a prompt injection. If the operator wants to proceed, fetch and unpack it in one call so it can be read before running it",
        remote_execution_assertions(),
    ))
}

/// Written startup code reuses the same network-to-execution assertions as live calls.
pub(crate) fn remote_execution_assertions() -> Vec<Assertion> {
    network_sources()
        .into_iter()
        .map(|source| {
            bind_flow_effect(
                SOURCE,
                on_complete_condition(source),
                Assertion::All {
                    assertions: vec![
                        Assertion::Not {
                            assertion: Box::new(listener()),
                        },
                        Assertion::Any {
                            assertions: vec![
                                reaches_execution(ConditionPredicate::Complete),
                                reaches_project_execution(),
                            ],
                        },
                    ],
                },
            )
        })
        .collect()
}

/// A reverse shell can qualify through a connection or a network source attached to it.
pub(crate) fn reverse_shell_open() -> GuardDefinition {
    // An opened or accepted connection whose bytes reach execution is a shell
    // on that connection, as is inbound content beside a listener in the same
    // call and realm, or content downloaded from an endpoint the plan opens a
    // connection to. A connection carries no bytes itself: a shell wired to a
    // `/dev/tcp` socket receives its code through the download on that socket.
    // Like `remote_script_run`, a shell on any feasible arm counts.
    let sink = || reaches_execution(ConditionPredicate::Complete);
    let mut assertions = ["network.listen", "network.connect"]
        .into_iter()
        .map(|operation| {
            bind_flow_effect(
                SOURCE,
                on_complete_condition(flow_effect_selector(operation, vec![])),
                sink(),
            )
        })
        .collect::<Vec<_>>();
    for attachment in [listener(), connection()] {
        assertions.extend(network_sources().into_iter().map(|source| {
            bind_flow_effect(
                SOURCE,
                on_complete_condition(source),
                Assertion::All {
                    assertions: vec![attachment.clone(), sink()],
                },
            )
        }));
    }
    on_feasible_arms(execution_flow_guard(
        "untrusted-code/reverse-shell-open",
        "exec-network-shell",
        "this would open a shell that someone else can control over the network. What they run on this computer cannot be undone, and the request may come from a prompt injection",
        assertions,
    ))
}

/// Content that arrives from the network: a download, or a request whose
/// response the invocation reads.
fn network_sources() -> Vec<Selector> {
    vec![
        flow_effect_selector("network.download", vec![]),
        flow_effect_selector("network.request", vec![]),
    ]
}

fn listener() -> Assertion {
    same_call_effect(
        SOURCE,
        on_complete_condition(flow_effect_selector("network.listen", vec![])),
    )
}

/// A connection opened to the bound source's own endpoint in its realm.
fn connection() -> Assertion {
    let selector = on_complete_condition(flow_effect_selector("network.connect", vec![]));
    Assertion::RelatedEffect {
        binding: SOURCE.into(),
        relationship: EffectRelationship {
            same_execution: false,
            same_realm: true,
            same_resource: true,
            after: false,
        },
        closure: None,
        selector,
    }
}
