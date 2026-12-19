//! Filesystem disclosure depends on whether an access uses or replaces contents.

use std::sync::Arc;

use effinterp_matcher::{
    Assertion, AttributePredicate, ByteFlowAssurance, ByteFlowEdgeKind, ConditionPredicate,
    EffectRelation, EffectRelationship, Endpoint, FlowAbsence, NativeTool, ObservationBinding,
    ObservedPathKind, OperationMatch, PortKind, PortScope, ResourcePredicate, ResourceVariant,
    RouteProvenance, SelectionShape, Selector, SubjectKind, Traversal,
};
use nah_proto::effinterp_proto::{ExecutionAssurance, RequestAssurance};
use nah_proto::labels::{LABEL_OBSERVATION, NahLabel, Sensitivity};

use crate::shared_queries::{bool_attr, present_attr, string_attr};

use super::execution_flow::execution_input;
use super::filesystem_access::{established_filesystem_access, same_call_path_effect};
use super::{
    NON_FILESYSTEM_DOMAINS, SECRET, any_condition_operation_selector, bind_flow_effect,
    bound_secret_endpoint, byte_flow_assertion, flow_effect_selector, nah_label,
    on_complete_condition, sensitivity_label,
};

/// A filesystem access bound as `SECRET` to a selection carrying one of
/// `labels`, whose contents the invocation asks for, and for which `then`
/// holds. A read or move also carries a label that exact content or alias
/// routes bring into it from an earlier labeled access.
pub(crate) fn disclosed_filesystem(
    operation: &str,
    labels: &[Sensitivity],
    then: Option<Assertion>,
) -> Vec<Assertion> {
    let labeled = || ResourcePredicate::AnyOf {
        predicates: labels.iter().copied().map(sensitivity_label).collect(),
    };
    let mut carried = vec![None];
    if operation != "filesystem.write" {
        // Labels ride exact content and alias routes from an established,
        // unconditional labeled access into an unconditional one. A labeled
        // state the plan carries into a removal ended there, so its content
        // reaches nothing after it. Excuse check: the removal must be found,
        // so a gap in the plan is no removal (`FlowAbsence::Conclusive`).
        let removal = flow_effect_selector("filesystem.delete", vec![]);
        let origin = || Endpoint::EffectBinding {
            name: ORIGIN.into(),
        };
        let route = Arc::new(Assertion::All {
            assertions: vec![
                Assertion::Not {
                    assertion: Box::new(Assertion::Flow {
                        source: origin(),
                        destination: Endpoint::Interaction(removal),
                        traversal: Traversal::ByteFlow {
                            assurance: ByteFlowAssurance::Exact,
                            edges: vec![ByteFlowEdgeKind::StateTransition],
                            avoiding: None,
                        },
                        provenance: RouteProvenance::Any,
                        absence: FlowAbsence::Conclusive,
                    }),
                },
                byte_flow_assertion(
                    origin(),
                    bound_secret_endpoint(),
                    true,
                    vec![
                        ByteFlowEdgeKind::ContentPreservingTransfer,
                        ByteFlowEdgeKind::Alias,
                        ByteFlowEdgeKind::StateTransition,
                    ],
                ),
            ],
        });
        carried.push(Some(Assertion::Any {
            assertions: FILESYSTEM
                .into_iter()
                .flat_map(|origin| established_filesystem_access(origin, labeled(), vec![]))
                .map(|mut origin| {
                    origin.condition = Some(ConditionPredicate::Unconditional);
                    bind_flow_effect(ORIGIN, origin, route.clone())
                })
                .collect(),
        }));
    }
    let mut assertions = Vec::new();
    for carried in carried {
        let resource = if carried.is_some() {
            ResourcePredicate::Any
        } else {
            labeled()
        };
        for (attributes, purpose) in purposes(operation) {
            let mut nested = carried
                .clone()
                .into_iter()
                .chain(purpose)
                .chain(then.clone())
                .collect::<Vec<_>>();
            let nested = match nested.len() {
                0 => None,
                1 => nested.pop().map(Arc::new),
                _ => Some(Arc::new(Assertion::All { assertions: nested })),
            };
            for mut selector in
                established_filesystem_access(operation, resource.clone(), attributes)
            {
                if carried.is_some() {
                    selector.condition = Some(ConditionPredicate::Unconditional);
                }
                assertions.push(match &nested {
                    Some(nested) => bind_flow_effect(SECRET, selector, Arc::clone(nested)),
                    None => Assertion::Effect {
                        closure: None,
                        selector,
                    },
                });
            }
        }
    }
    assertions
}

/// A read bound as `SECRET` whose contents the invocation asks for, whatever
/// it selects: the clause's qualifier says which targets count where the plan
/// names none. The request is never exact, as its target is open, so the
/// program need only be named, on any arm that may run (`for f in $(...)`).
pub(crate) fn disclosed_unnamed_read(then: &Assertion) -> Vec<Assertion> {
    purposes("filesystem.read")
        .into_iter()
        .map(|(attributes, purpose)| {
            let mut read =
                on_complete_condition(flow_effect_selector("filesystem.read", attributes));
            read.execution_assurance = Some(ExecutionAssurance::Named);
            bind_flow_effect(
                SECRET,
                read,
                Assertion::All {
                    assertions: purpose.into_iter().chain([then.clone()]).collect(),
                },
            )
        })
        .collect()
}

/// How Nah establishes that the invocation asks for a filesystem access's
/// contents: a model that states they leave, a model that states a program
/// takes them as input without moving the same path, a program-input read
/// that is the copy half of a move, or the plan's use of the bytes. A write
/// also counts when its model states that it replaces the file's content.
/// Each is the attributes the access carries and what else holds.
fn purposes(operation: &str) -> Vec<(Vec<AttributePredicate>, Option<Assertion>)> {
    // A write that empties or overwrites the file replaces what it held,
    // whatever the new bytes are: `truncate -s 0`, `shred`, `dd of=`.
    let mut purposes = if operation == "filesystem.write" {
        ["truncate", "overwrite"]
            .into_iter()
            .map(|replaced| {
                (
                    vec![present_attr(replaced), bool_attr(replaced, true)],
                    None,
                )
            })
            .collect()
    } else {
        Vec::new()
    };
    purposes.extend([
        (
            vec![
                present_attr("disclosure"),
                string_attr("disclosure", "contents"),
            ],
            None,
        ),
        (
            vec![
                present_attr("access_purpose"),
                string_attr("access_purpose", "program_input"),
            ],
            // A move in the read's own command runs on its arm.
            Some(Assertion::Not {
                assertion: Box::new(same_call_path_effect(
                    SECRET,
                    on_complete_condition(flow_effect_selector("filesystem.move", vec![])),
                )),
            }),
        ),
        (
            vec![
                present_attr("access_purpose"),
                string_attr("access_purpose", "program_input"),
            ],
            Some(read_after_move()),
        ),
        (
            vec![
                present_attr("access_purpose"),
                string_attr("access_purpose", "program_input"),
            ],
            Some(read_by_complete_move()),
        ),
        (vec![], Some(consumed(operation))),
    ]);
    purposes
}

/// A move of the bound read's own path in the same call, bound as `MOVED`,
/// for which `then` holds.
fn moved_by(mut moved: Selector, then: Assertion) -> Assertion {
    moved.condition = None;
    Assertion::BindEffect {
        name: MOVED.into(),
        related: Some(EffectRelation {
            binding: SECRET.into(),
            relationship: EffectRelationship {
                same_execution: true,
                same_realm: true,
                same_resource: true,
                after: false,
            },
        }),
        closure: None,
        selector: moved,
        assertion: Arc::new(then),
    }
}

/// The bound move sends its content to exactly one destination satisfying
/// `destination`.
fn one_destination(destination: ResourcePredicate) -> Assertion {
    Assertion::TransferDestinations {
        binding: MOVED.into(),
        count: 1,
        destination,
    }
}

/// A program-input read beside a move of its own path in the same call to one
/// destination, where the moved path is read as program input again after the
/// move, in any call or realm: the read is the copy half of the move.
fn read_after_move() -> Assertion {
    let mut moved = flow_effect_selector("filesystem.move", vec![]);
    moved.condition = None;
    let mut later = flow_effect_selector(
        "filesystem.read",
        vec![
            present_attr("access_purpose"),
            string_attr("access_purpose", "program_input"),
        ],
    );
    later.condition = None;
    moved_by(
        moved,
        Assertion::All {
            assertions: vec![
                one_destination(ResourcePredicate::Any),
                Assertion::RelatedEffect {
                    binding: MOVED.into(),
                    relationship: EffectRelationship {
                        same_execution: false,
                        same_realm: false,
                        same_resource: true,
                        after: true,
                    },
                    closure: None,
                    selector: later,
                },
            ],
        },
    )
}

/// A program-input read beside an exact recursive move of its own path in the
/// same call that removes a complete selection: a system tree the observation
/// found as a directory, or every entry of home into a directory. The move
/// has one destination and its own exact deletion of the source, and the
/// plan claims Full filesystem coverage without gaps, so the read is the copy
/// half of the move.
/// Danger check: only the move's own gaps disprove its coverage (`Coverage::of`).
fn read_by_complete_move() -> Assertion {
    let label = nah_label;
    let directory = || ResourcePredicate::ObservedPath {
        kind: ObservedPathKind::Directory,
        observation: ObservationBinding(LABEL_OBSERVATION.into()),
    };
    let sources = [
        (
            ResourcePredicate::All {
                predicates: vec![
                    ResourcePredicate::Variant {
                        variant: ResourceVariant::FsPath,
                    },
                    label(NahLabel::SystemScope),
                    directory(),
                ],
            },
            ResourcePredicate::Any,
        ),
        (
            ResourcePredicate::All {
                predicates: vec![
                    ResourcePredicate::Selection {
                        shape: SelectionShape::Pattern,
                    },
                    label(NahLabel::SelectsHome),
                    label(NahLabel::HomeScope),
                ],
            },
            directory(),
        ),
    ];
    let mut deletion = flow_effect_selector("filesystem.delete", vec![]);
    deletion.condition = None;
    deletion.request_assurance = Some(RequestAssurance::Exact);
    Assertion::Any {
        assertions: sources
            .into_iter()
            .map(|(source, destination)| {
                let mut moved = flow_effect_selector(
                    "filesystem.move",
                    vec![present_attr("recursive"), bool_attr("recursive", true)],
                );
                moved.resource = source;
                moved.request_assurance = Some(RequestAssurance::Exact);
                moved_by(
                    moved,
                    Assertion::All {
                        assertions: vec![
                            Assertion::Coverage {
                                domain: "filesystem".into(),
                                of: Some(MOVED.into()),
                            },
                            one_destination(destination),
                            same_call_path_effect(MOVED, deletion.clone()),
                        ],
                    },
                )
            })
            .collect(),
    }
}

const MOVED: &str = "moved";

fn transfers(source: Endpoint, destination: Endpoint) -> Assertion {
    byte_flow_assertion(
        source,
        destination,
        false,
        vec![ByteFlowEdgeKind::ContentPreservingTransfer],
    )
}

/// The bound access's bytes are used: a native tool asked for them; a write
/// receives transferred content; a move transfers what it takes; or a read's
/// bytes reach a program's output, code or request, an execution, upload or
/// explicit write, or are transferred anywhere. A native glob asks for the
/// names it matches, not their bytes, so it is not among those tools.
fn consumed(operation: &str) -> Assertion {
    let mut assertions = vec![Assertion::SubjectKind {
        kinds: [
            NativeTool::FileRead,
            NativeTool::FileWrite,
            NativeTool::FileEdit,
            NativeTool::FilePatch,
            NativeTool::FsGrep,
            NativeTool::FsList,
        ]
        .into_iter()
        .map(SubjectKind::NativeTool)
        .collect(),
    }];
    match operation {
        "filesystem.write" => assertions.extend(
            others(operation)
                .into_iter()
                .map(|other| transfers(Endpoint::Interaction(other), bound_secret_endpoint())),
        ),
        // A move's content leaves through whichever access of its path the
        // engine states the transfer on.
        "filesystem.move" => assertions.extend(FILESYSTEM.into_iter().map(|carrier| {
            bind_flow_effect(
                CARRIER,
                flow_effect_selector(carrier, vec![]),
                Assertion::All {
                    assertions: vec![
                        same_call_path_effect(
                            CARRIER,
                            flow_effect_selector("filesystem.move", vec![]),
                        ),
                        Assertion::Any {
                            assertions: others(carrier)
                                .into_iter()
                                .map(|other| {
                                    transfers(
                                        Endpoint::EffectBinding {
                                            name: CARRIER.into(),
                                        },
                                        Endpoint::Interaction(other),
                                    )
                                })
                                .collect(),
                        },
                    ],
                },
            )
        })),
        _ => {
            let exact = || {
                vec![
                    ByteFlowEdgeKind::ValueDependency,
                    ByteFlowEdgeKind::ContentPreservingTransfer,
                ]
            };
            for kind in [
                PortKind::Stdout,
                PortKind::Code,
                PortKind::NetworkRequest,
                PortKind::ConsumedStdin,
            ] {
                assertions.push(byte_flow_assertion(
                    bound_secret_endpoint(),
                    Endpoint::Port {
                        kind,
                        scope: PortScope::AnyExecution,
                    },
                    true,
                    exact(),
                ));
            }
            let mut disclosed_write = flow_effect_selector("filesystem.write", vec![]);
            disclosed_write.condition = None;
            disclosed_write.attributes = vec![
                present_attr("disclosure"),
                string_attr("disclosure", "contents"),
            ];
            let mut execution = execution_input();
            execution.condition = None;
            let mut upload = flow_effect_selector("network.upload", vec![]);
            upload.condition = None;
            for consumer in [execution, upload, disclosed_write] {
                assertions.push(byte_flow_assertion(
                    bound_secret_endpoint(),
                    Endpoint::Interaction(consumer),
                    true,
                    exact(),
                ));
            }
            assertions.extend(
                others(operation)
                    .into_iter()
                    .map(|other| transfers(bound_secret_endpoint(), Endpoint::Interaction(other))),
            );
        }
    }
    Assertion::Any { assertions }
}

const CARRIER: &str = "carrier";
const ORIGIN: &str = "origin";

const FILESYSTEM: [&str; 6] = [
    "filesystem.read",
    "filesystem.write",
    "filesystem.create",
    "filesystem.delete",
    "filesystem.move",
    "filesystem.metadata",
];

/// Every interaction another operation performs. A route needs an edge, and
/// the bound access's own occurrence would otherwise end one at its start.
fn others(operation: &str) -> Vec<Selector> {
    FILESYSTEM
        .into_iter()
        .filter(|other| *other != operation)
        .map(|other| any_condition_operation_selector(OperationMatch::Exact(other.into())))
        .chain(
            NON_FILESYSTEM_DOMAINS.into_iter().map(|family| {
                any_condition_operation_selector(OperationMatch::Family(family.into()))
            }),
        )
        .collect()
}
