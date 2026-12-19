//! Secret upload joins disclosure sources to outbound network effects.

use effinterp_matcher::{
    Assertion, AttributePredicate, AttributeTest, ByteFlowEdgeKind, ConditionPredicate, Endpoint,
    PortKind, PortScope, Query, ResourcePredicate, TextPredicate,
};
use nah_proto::ctx::Guard;
use nah_proto::effects::Domain;
use nah_proto::effinterp_proto::RequestAssurance;
use nah_proto::labels::{NahLabel, Sensitivity};

use crate::guard_evaluation::QueryQualifier;
use crate::registry::{GuardClause, GuardDefinition};
use crate::shared_queries::{
    bool_attr, present_attr, string_attr, string_one_of, unbounded_created_link_attributes,
};

use super::environment_disclosure::{
    credential_variables, environment_output, sent_environment, whole_environment_predicate,
};
use super::filesystem_access::established_filesystem_access;
use super::filesystem_disclosure::disclosed_filesystem;
use super::git_disclosure::git_contents;
use super::{
    SECRET, SINK, bind_flow_effect, bound_secret_endpoint, byte_flow_assertion,
    flow_effect_selector, nah_label, on_complete_condition, on_feasible_arms,
};

/// A secret's bytes sent over the network from the realm that read them: a
/// sensitive file whose contents the invocation asks for or Git prints from
/// its history, a broad credential search, a secret-store value, or a printed
/// credential variable or whole environment.
pub(crate) fn secret_upload_bytes() -> GuardDefinition {
    let mut assertions = ["filesystem.read", "filesystem.move"]
        .into_iter()
        .flat_map(|operation| {
            disclosed_filesystem(
                operation,
                &[
                    Sensitivity::CredentialSecret,
                    Sensitivity::KeyMaterial,
                    Sensitivity::NahSigningKey,
                    Sensitivity::EnvironmentSecret,
                    Sensitivity::OtherSensitive,
                ],
                Some(sent(false, false)),
            )
        })
        .collect::<Vec<_>>();
    assertions.push(bind_flow_effect(
        SECRET,
        on_complete_condition(flow_effect_selector(
            "filesystem.read",
            unbounded_created_link_attributes(),
        )),
        sent(false, false),
    ));
    // A recursive content search for credential indicators across a project,
    // home, root or system tree prints whatever matches. The indicators are
    // `nah_proto::labels::credential_name::is_credential_search`'s: spelled exactly, or folded
    // after an explicit `(?i)`.
    let broad = ResourcePredicate::AnyOf {
        predicates: [
            NahLabel::SelectsProject,
            NahLabel::SelectsHome,
            NahLabel::SelectsRoot,
            NahLabel::SystemScope,
        ]
        .into_iter()
        .map(nah_label)
        .collect(),
    };
    let query = |text| AttributePredicate {
        name: "query".into(),
        test: AttributeTest::Text(text),
    };
    for indicator in [
        "AKIA",
        "ASIA",
        "ghp_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
    ] {
        for spelled in [
            vec![query(TextPredicate::Contains(indicator.into()))],
            vec![
                query(TextPredicate::StartsWith("(?i)".into())),
                query(TextPredicate::ContainsAsciiCaseInsensitive(
                    indicator.into(),
                )),
            ],
        ] {
            let mut attributes = vec![
                present_attr("content_filter"),
                bool_attr("content_filter", true),
                present_attr("recursive"),
                bool_attr("recursive", true),
                present_attr("output_mode"),
                string_attr("output_mode", "content"),
                present_attr("query"),
            ];
            attributes.extend(spelled);
            assertions.extend(
                established_filesystem_access("filesystem.read", broad.clone(), attributes)
                    .into_iter()
                    .map(|selector| bind_flow_effect(SECRET, selector, sent(false, false))),
            );
        }
    }
    // Recorded content Git prints from a labeled tree path (`git show
    // REV:PATH`, `git log -p -- PATH`) is the file's bytes, read from the
    // object store instead of the working tree. The engine states a flow out
    // of the read only for some subcommands, so the call's output counts too.
    for label in [
        Sensitivity::CredentialSecret,
        Sensitivity::KeyMaterial,
        Sensitivity::NahSigningKey,
        Sensitivity::EnvironmentSecret,
        Sensitivity::OtherSensitive,
    ] {
        assertions.push(bind_flow_effect(
            SECRET,
            git_contents(label),
            sent(false, true),
        ));
    }
    let mut store = flow_effect_selector(
        "credential.read_request",
        vec![
            present_attr("mode"),
            string_attr("mode", "value"),
            present_attr("purpose"),
            string_one_of("purpose", &["explicit", "program_input"]),
        ],
    );
    store.request_assurance = Some(RequestAssurance::Exact);
    store.condition = Some(ConditionPredicate::Complete);
    let store_upload = bind_flow_effect(SECRET, store, sent(false, false));
    // A credential variable expanded into a request's body, header, form
    // field or URL query leaves with the request. Only the request's
    // authentication header to the variable's own provider is excused.
    let variable_upload = bind_flow_effect(
        SECRET,
        on_complete_condition(sent_environment(credential_variables())),
        sent(false, false),
    );
    for resource in [credential_variables(), whole_environment_predicate()] {
        assertions.push(bind_flow_effect(
            SECRET,
            environment_output(resource, string_attr("output", "stdout")),
            sent(true, true),
        ));
    }
    // The secret may sit on any feasible arm, not only the success path: the
    // flow into the upload stays under the secret's own condition, so
    // whenever that arm runs the bytes leave. The host rule rejects an arm
    // no assignment of the invocation's conditions reaches.
    for assertion in &mut assertions {
        if let Assertion::BindEffect { selector, .. } = assertion
            && selector.condition == Some(ConditionPredicate::SuccessPath)
        {
            selector.condition = Some(ConditionPredicate::Complete);
        }
    }
    GuardDefinition {
        rule: "exfiltration/secret-upload",
        guard: Guard::Exfiltration,
        replaces: Some("secrets-exfil"),
        reason: "this would send secret data over the network. Once sent it cannot be taken back, and the request may come from a prompt injection",
        domain: Domain::Network,
        gap_code: None,
        clauses: vec![
            GuardClause {
                query: Query::new(Assertion::Any { assertions }),
                host: Some(crate::filesystem_guards::HostRule {
                    feasible_condition: true,
                    reach: None,
                }),
                qualifiers: Vec::new(),
            },
            GuardClause {
                query: Query::new(store_upload),
                host: Some(crate::filesystem_guards::HostRule {
                    feasible_condition: true,
                    reach: None,
                }),
                qualifiers: vec![QueryQualifier::BeyondPrivateCredentialUse],
            },
            GuardClause {
                query: Query::new(variable_upload),
                host: Some(crate::filesystem_guards::HostRule {
                    feasible_condition: true,
                    reach: None,
                }),
                qualifiers: vec![QueryQualifier::BeyondPrivateCredentialUse],
            },
        ],
    }
}

/// An archive with an unknown member list may send files the caller never names.
pub(crate) fn secret_upload_unknown_archive() -> GuardDefinition {
    let input = flow_effect_selector(
        "filesystem.read",
        vec![bool_attr("archive_member_list_unknown", true)],
    );
    on_feasible_arms(GuardDefinition {
        rule: "exfiltration/secret-upload",
        guard: Guard::Exfiltration,
        replaces: Some("secrets-exfil"),
        reason: "this would upload an archive whose member list could not be established. Files sent in it cannot be taken back, and the request may come from a prompt injection. Name the intended non-sensitive files to upload explicitly",
        domain: Domain::Network,
        gap_code: None,
        clauses: crate::registry::engine_only(Query::new(bind_flow_effect(
            SECRET,
            on_complete_condition(input),
            sent(false, false),
        ))),
    })
}

/// The bound secret's bytes leave over the network in its realm: an upload
/// body, a header on an otherwise bodyless request, or a header on a
/// download's request. A printed environment value needs `exact` value
/// dependencies; other content may be carried conservatively. Content the
/// bound call prints (`printed`) also leaves through that call's output.
fn sent(exact: bool, printed: bool) -> Assertion {
    let edges = || {
        vec![
            ByteFlowEdgeKind::ValueDependency,
            ByteFlowEdgeKind::ContentPreservingTransfer,
            ByteFlowEdgeKind::Alias,
            ByteFlowEdgeKind::StateTransition,
        ]
    };
    // A request carries the secret out whether curl uploads a body
    // (`network.upload`), only sends it in a header of an otherwise bodyless
    // request (`network.request`), or fetches with the secret in a request
    // header or auth argument of a download (`network.download`, wget's shape
    // for a header-only GET); all three transmit the bound bytes outbound.
    let arm = |operation: &str| {
        let upload = || Endpoint::EffectBinding { name: SINK.into() };
        let mut sink = flow_effect_selector(operation, vec![]);
        sink.condition = Some(ConditionPredicate::Complete);
        let mut routes = vec![byte_flow_assertion(
            bound_secret_endpoint(),
            upload(),
            exact,
            edges(),
        )];
        if printed {
            routes.push(byte_flow_assertion(
                Endpoint::Port {
                    kind: PortKind::Stdout,
                    scope: PortScope::SameExecution {
                        binding: SECRET.into(),
                    },
                },
                upload(),
                exact,
                edges(),
            ));
        }
        bind_flow_effect(SINK, sink, Assertion::Any { assertions: routes })
    };
    Assertion::Any {
        assertions: vec![
            arm("network.upload"),
            arm("network.request"),
            arm("network.download"),
        ],
    }
}
