//! A copy that keeps a secret's label qualifies for the kept-copy exemption.

use effinterp_matcher::{
    Assertion, ByteFlowEdgeKind, Endpoint, ObservationBinding, ObservedPathKind, OperationMatch,
    PortKind, PortScope, Query, ResourcePredicate, ResourceVariant,
};
use nah_proto::labels::{LABEL_OBSERVATION, Sensitivity};

use crate::shared_queries::{bool_attr, present_attr};

use super::filesystem_access::same_call_path_effect;
use super::{
    NON_FILESYSTEM_DOMAINS, SECRET, any_condition_operation_selector, bind_flow_effect,
    bound_secret_endpoint, byte_flow_assertion, flow_effect_selector, sensitivity_label,
};

/// A filesystem read that only copies its selection onto the host under a
/// name that still carries one of `labels`, so a later call that reads the
/// copy is decided as a read of the secret. A guard that leaves such copies
/// alone never binds a read this matches, and only a match counts: where a
/// destination's label or a route is unknown, the read stays a disclosure.
/// Its content has exactly one
/// transfer destination, a file or directory, and no route, however
/// conservative, into an output, code, a request body or an effect outside
/// the filesystem. The name is kept where the destination
/// itself is labeled (`cp .env .env.backup`) or where the read takes a whole
/// observed directory without following links, whose entries keep their
/// names below the destination (`cp -r . ../copy`, `rsync -a . /backup/`).
/// `cp .env /tmp/x` renames the content out of its label, `cp -rL` lands a
/// linked file's content under the link's name, `tee` also prints it, and an
/// archive is no content-preserving transfer, so none of those is such a
/// copy.
/// Excuse check: built on no route elsewhere, so its flows keep `FlowAbsence::CausalCoverage`.
pub(crate) fn kept_copy(labels: &[Sensitivity]) -> Query {
    let labeled = ResourcePredicate::AnyOf {
        predicates: labels.iter().copied().map(sensitivity_label).collect(),
    };
    let mut copied = flow_effect_selector("filesystem.read", vec![]);
    copied.condition = None;
    let one_file = |named: Option<ResourcePredicate>| Assertion::TransferDestinations {
        binding: SECRET.into(),
        count: 1,
        destination: ResourcePredicate::All {
            predicates: std::iter::once(ResourcePredicate::Variant {
                variant: ResourceVariant::FsPath,
            })
            .chain(named)
            .collect(),
        },
    };
    let mut tree = flow_effect_selector(
        "filesystem.read",
        vec![
            present_attr("recursive"),
            bool_attr("recursive", true),
            present_attr("follow_links"),
            bool_attr("follow_links", false),
        ],
    );
    tree.condition = None;
    tree.resource = ResourcePredicate::ObservedPath {
        kind: ObservedPathKind::Directory,
        observation: ObservationBinding(LABEL_OBSERVATION.into()),
    };
    let leaves = |destination| {
        byte_flow_assertion(
            bound_secret_endpoint(),
            destination,
            false,
            vec![
                ByteFlowEdgeKind::ValueDependency,
                ByteFlowEdgeKind::ContentPreservingTransfer,
            ],
        )
    };
    let mut elsewhere = [
        PortKind::Stdout,
        PortKind::Code,
        PortKind::NetworkRequest,
        PortKind::ConsumedStdin,
    ]
    .into_iter()
    .map(|kind| {
        leaves(Endpoint::Port {
            kind,
            scope: PortScope::AnyExecution,
        })
    })
    .collect::<Vec<_>>();
    elsewhere.extend(NON_FILESYSTEM_DOMAINS.into_iter().map(|family| {
        leaves(Endpoint::Interaction(any_condition_operation_selector(
            OperationMatch::Family(family.into()),
        )))
    }));
    Query::new(bind_flow_effect(
        SECRET,
        copied,
        Assertion::All {
            assertions: vec![
                Assertion::Any {
                    assertions: vec![
                        one_file(Some(labeled)),
                        Assertion::All {
                            assertions: vec![one_file(None), same_call_path_effect(SECRET, tree)],
                        },
                    ],
                },
                Assertion::Not {
                    assertion: Box::new(Assertion::Any {
                        assertions: elsewhere,
                    }),
                },
            ],
        },
    ))
}
