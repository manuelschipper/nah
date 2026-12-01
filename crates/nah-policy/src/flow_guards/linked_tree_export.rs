//! Linked tree export follows up on a recursive read that leaves its named tree.

use std::sync::Arc;

use effinterp_matcher::{
    Assertion, ByteFlowEdgeKind, EffectRelation, EffectRelationship, Endpoint, PortKind, PortScope,
    Query,
};
use nah_proto::ctx::Guard;
use nah_proto::effects::Domain;
use nah_proto::labels::NahLabel;

use crate::registry::{GuardDefinition, engine_only};

use super::filesystem_access::established_filesystem_access;
use super::{
    SECRET, SINK, bind_flow_effect, bound_secret_endpoint, byte_flow_assertion,
    flow_effect_selector, nah_label, on_complete_condition, on_feasible_arms,
};

/// A recursive read that follows a link out of the tree it names and every
/// project (`NahLabel::LinkedOutsideTree`), whose bytes an archive file or an
/// upload keeps. The reading call packs the tree: it writes or sends what it
/// read itself (`zip -r`, `tar -f`, `scp -r`), or streams it to its stdout,
/// from which only exact edges carry it on (a redirect, `cat`, `tee`,
/// `gzip`, `curl -T -`). A checksum or `head -c 0` depends on the stream
/// without keeping it, and a copy that keeps the tree as a tree (`cp -rL`)
/// transfers it into a recursive write, where nothing leaves.
pub(crate) fn linked_tree_export() -> GuardDefinition {
    let packer = || EffectRelation {
        binding: SECRET.into(),
        relationship: EffectRelationship {
            same_execution: true,
            same_realm: true,
            same_resource: false,
            after: false,
        },
    };
    let sink = || Endpoint::EffectBinding { name: SINK.into() };
    let stream = || Endpoint::Port {
        kind: PortKind::Stdout,
        scope: PortScope::SameExecution {
            binding: SECRET.into(),
        },
    };
    let mut sinks = Vec::new();
    for (operation, own_edges) in [
        ("filesystem.write", vec![ByteFlowEdgeKind::ValueDependency]),
        (
            "network.upload",
            vec![
                ByteFlowEdgeKind::ValueDependency,
                ByteFlowEdgeKind::ContentPreservingTransfer,
            ],
        ),
    ] {
        sinks.push(Assertion::BindEffect {
            name: SINK.into(),
            related: Some(packer()),
            closure: None,
            selector: on_complete_condition(flow_effect_selector(operation, vec![])),
            assertion: Arc::new(byte_flow_assertion(
                bound_secret_endpoint(),
                sink(),
                false,
                own_edges,
            )),
        });
        sinks.push(bind_flow_effect(
            SINK,
            on_complete_condition(flow_effect_selector(operation, vec![])),
            Assertion::All {
                assertions: vec![
                    byte_flow_assertion(
                        bound_secret_endpoint(),
                        stream(),
                        false,
                        vec![ByteFlowEdgeKind::ValueDependency],
                    ),
                    byte_flow_assertion(
                        stream(),
                        sink(),
                        true,
                        vec![ByteFlowEdgeKind::ValueDependency],
                    ),
                ],
            },
        ));
    }
    let assertions = established_filesystem_access(
        "filesystem.read",
        nah_label(NahLabel::LinkedOutsideTree),
        vec![],
    )
    .into_iter()
    .map(|read| {
        bind_flow_effect(
            SECRET,
            on_complete_condition(read),
            Assertion::Any {
                assertions: sinks.clone(),
            },
        )
    })
    .collect();
    on_feasible_arms(GuardDefinition {
        rule: "exfiltration/linked-tree-export",
        guard: Guard::Exfiltration,
        replaces: None,
        reason: "this would archive or upload a folder outside the project that a link inside the named folder leads to. The command never names that folder, and once sent it cannot be taken back",
        domain: Domain::Network,
        gap_code: None,
        clauses: engine_only(Query::new(Assertion::Any { assertions })),
    })
}
