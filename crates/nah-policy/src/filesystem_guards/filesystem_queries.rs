//! Shared query construction and eligibility for filesystem guard clauses.

use effinterp_matcher::{
    Assertion, AttributePredicate, ConditionPredicate, OperationMatch, Query, RealmPredicate,
    ResourcePredicate, ResourceVariant, SelectionShape, Selector,
};
use nah_proto::effinterp_proto::{AttrValue, ExecutionAssurance, RequestAssurance};

use super::host_path_reach::{HostRule, PathRule, ReachEndpoint, ReachRule};
use crate::registry::GuardClause;
use crate::shared_queries::{
    bool_attr, present_attr, resource_family, resource_selection, resource_variant,
    unbounded_created_link_attributes,
};

/// Couples a query to host path reach for effects whose condition may hold.
pub(super) fn filesystem_guard_clause(
    assertion: Assertion,
    endpoint: ReachEndpoint,
    recursive: bool,
    path: PathRule,
) -> GuardClause {
    GuardClause {
        query: Query::new(assertion),
        host: Some(HostRule {
            feasible_condition: true,
            reach: Some(ReachRule {
                endpoint,
                recursive,
                path,
            }),
        }),
        qualifiers: Vec::new(),
    }
}

/// Requires filesystem eligibility and a feasible condition without requiring host path reach.
pub(super) fn eligible_filesystem_clause(assertion: Assertion) -> GuardClause {
    GuardClause {
        query: Query::new(assertion),
        host: Some(HostRule {
            feasible_condition: true,
            reach: None,
        }),
        qualifiers: Vec::new(),
    }
}

/// Matches an operation that may reach any host path through a created link
/// after its target enumeration exceeds the bound.
pub(crate) fn unbounded_created_link_clause(operations: &[&str]) -> GuardClause {
    eligible_filesystem_clause(Assertion::Any {
        assertions: operations
            .iter()
            .map(|operation| Assertion::Effect {
                closure: None,
                selector: Selector {
                    operation: OperationMatch::Exact((*operation).into()),
                    resource: ResourcePredicate::Any,
                    attributes: unbounded_created_link_attributes(),
                    request_assurance: None,
                    condition: Some(ConditionPredicate::Complete),
                    modality: None,
                    execution_assurance: None,
                    realm: Some(RealmPredicate::Host),
                },
            })
            .collect(),
    })
}

/// A host filesystem request the guards may act on: an exact request, an
/// execution that names its program (exact or named) of a concrete path, or
/// such an execution of a pattern write whose archive members the host
/// observes or the engine states is a raw-device write. An ordinary pattern write or deletion is not established
/// that way, because there the identity decides what is lost.
pub(super) fn host_filesystem_effect(
    operation: &str,
    attributes: Vec<AttributePredicate>,
) -> Assertion {
    filesystem_effect_in_realm(RealmPredicate::Host, operation, attributes)
}

/// Applies filesystem effect assurance rules in the caller's realm.
pub(super) fn filesystem_effect_in_realm(
    realm: RealmPredicate,
    operation: &str,
    attributes: Vec<AttributePredicate>,
) -> Assertion {
    let mut assertions = established_request_or_execution(|request, execution| {
        effect_assertion_in_realm(
            realm,
            operation,
            if execution.is_some() {
                resource_variant(ResourceVariant::FsPath)
            } else {
                ResourcePredicate::Any
            },
            attributes.clone(),
            request,
            execution,
        )
    });
    if operation == "filesystem.write" {
        let mut unbounded = attributes.clone();
        unbounded.push(present_attr("archive_path_mode"));
        assertions.push(effect_assertion_in_realm(
            realm,
            operation,
            resource_family("filesystem"),
            unbounded,
            None,
            Some(ExecutionAssurance::Named),
        ));
        let mut archive = attributes.clone();
        archive.push(present_attr("extracts_archive"));
        assertions.push(effect_assertion_in_realm(
            realm,
            operation,
            ResourcePredicate::All {
                predicates: vec![
                    resource_family("filesystem"),
                    resource_selection(SelectionShape::Pattern),
                ],
            },
            archive,
            None,
            Some(ExecutionAssurance::Named),
        ));
        let mut raw = attributes;
        raw.push(bool_attr("raw_device", true));
        assertions.push(Assertion::All {
            assertions: vec![
                effect_assertion_in_realm(
                    realm,
                    operation,
                    ResourcePredicate::All {
                        predicates: vec![
                            resource_family("filesystem"),
                            resource_selection(SelectionShape::Pattern),
                        ],
                    },
                    raw,
                    None,
                    Some(ExecutionAssurance::Named),
                ),
                // A metadata write is a metadata mutation, not a device write.
                attribute_absent_or_not_equal(operation, "metadata", AttrValue::Bool(true)),
            ],
        });
    }
    Assertion::Any { assertions }
}

/// The two ways the engine establishes a request: exactly as asked, or by an
/// execution that names its program. Danger checks: a named launch
/// (`"$d/rm"`) counts, since its model holds for every program it may run.
pub(super) fn established_request_or_execution(
    assertion: impl Fn(Option<RequestAssurance>, Option<ExecutionAssurance>) -> Assertion,
) -> Vec<Assertion> {
    vec![
        assertion(Some(RequestAssurance::Exact), None),
        assertion(None, Some(ExecutionAssurance::Named)),
    ]
}

/// Asserts a host effect with only the request or execution assurance the caller specifies.
pub(super) fn host_effect_assertion(
    operation: &str,
    resource: ResourcePredicate,
    attributes: Vec<AttributePredicate>,
    request_assurance: Option<RequestAssurance>,
    execution_assurance: Option<ExecutionAssurance>,
) -> Assertion {
    effect_assertion_in_realm(
        RealmPredicate::Host,
        operation,
        resource,
        attributes,
        request_assurance,
        execution_assurance,
    )
}

/// Asserts one operation in the specified realm, without widening to an unclassified realm.
pub(super) fn effect_assertion_in_realm(
    realm: RealmPredicate,
    operation: &str,
    resource: ResourcePredicate,
    attributes: Vec<AttributePredicate>,
    request_assurance: Option<RequestAssurance>,
    execution_assurance: Option<ExecutionAssurance>,
) -> Assertion {
    Assertion::Effect {
        selector: Selector {
            operation: OperationMatch::Exact(operation.into()),
            resource,
            attributes,
            request_assurance,
            condition: None,
            modality: None,
            execution_assurance,
            realm: Some(realm),
        },
        closure: None,
    }
}

/// The attribute is absent or holds anything but `value`. Typed equality alone
/// leaves an absent attribute unknown, so absence is tested separately.
pub(super) fn attribute_absent_or_not_equal(
    operation: &str,
    name: &str,
    value: AttrValue,
) -> Assertion {
    let absent_or = |attribute| Assertion::Not {
        assertion: Box::new(Assertion::Effect {
            selector: Selector {
                operation: OperationMatch::Exact(operation.into()),
                resource: ResourcePredicate::Any,
                attributes: vec![attribute],
                request_assurance: None,
                condition: None,
                modality: None,
                execution_assurance: None,
                realm: None,
            },
            closure: None,
        }),
    };
    Assertion::Any {
        assertions: vec![
            absent_or(present_attr(name)),
            absent_or(AttributePredicate {
                name: name.into(),
                test: effinterp_matcher::AttributeTest::Equals(value),
            }),
        ],
    }
}
