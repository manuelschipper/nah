//! Evidence that establishes a filesystem access and a sensitive removal.

use effinterp_matcher::{
    Assertion, AttributePredicate, EffectRelationship, ResourcePredicate, ResourceVariant,
    SelectionShape, Selector,
};
use nah_proto::effinterp_proto::{ExecutionAssurance, RequestAssurance};
use nah_proto::labels::Sensitivity;

use super::{bind_flow_effect, flow_effect_selector, on_complete_condition, sensitivity_label};

/// The ways Nah establishes a filesystem access on the invocation's success
/// path: an exact request, or an execution that names its program (exact or
/// named, [`ExecutionAssurance::Named`]) of one concrete path or of a
/// read pattern. A read of a pattern discloses whatever its labels cover.
pub(super) fn established_filesystem_access(
    operation: &str,
    resource: ResourcePredicate,
    attributes: Vec<AttributePredicate>,
) -> Vec<Selector> {
    let mut request = flow_effect_selector(operation, attributes.clone());
    request.resource = resource.clone();
    request.request_assurance = Some(RequestAssurance::Exact);
    let mut concrete = flow_effect_selector(operation, attributes.clone());
    concrete.resource = ResourcePredicate::All {
        predicates: vec![
            ResourcePredicate::Variant {
                variant: ResourceVariant::FsPath,
            },
            resource.clone(),
        ],
    };
    concrete.execution_assurance = Some(ExecutionAssurance::Named);
    let mut selectors = vec![request, concrete];
    if operation == "filesystem.read" {
        let mut pattern = flow_effect_selector(operation, attributes);
        pattern.resource = ResourcePredicate::All {
            predicates: vec![
                ResourcePredicate::Selection {
                    shape: SelectionShape::Pattern,
                },
                resource,
            ],
        };
        pattern.execution_assurance = Some(ExecutionAssurance::Named);
        selectors.push(pattern);
    }
    selectors
}

/// An established removal of a file carrying `label`. A move removes its
/// source too, unless the same call writes the move's destination under the
/// same label: moving a key to another key's name loses nothing.
pub(crate) fn removed_filesystem(label: Sensitivity) -> Vec<Assertion> {
    let same_call = |selector: Selector, same_resource| Assertion::RelatedEffect {
        binding: REMOVED.into(),
        relationship: EffectRelationship {
            same_execution: true,
            same_realm: true,
            same_resource,
            after: false,
        },
        closure: None,
        selector,
    };
    // The move and its destination are the removal's own command, so they
    // run on whatever arm the removal does.
    let mut labeled_destination =
        on_complete_condition(flow_effect_selector("filesystem.write", vec![]));
    labeled_destination.resource = sensitivity_label(label);
    let kept = Assertion::All {
        assertions: vec![
            same_call(
                on_complete_condition(flow_effect_selector("filesystem.move", vec![])),
                true,
            ),
            same_call(labeled_destination, false),
        ],
    };
    established_filesystem_access("filesystem.delete", sensitivity_label(label), vec![])
        .into_iter()
        .map(|removal| {
            bind_flow_effect(
                REMOVED,
                removal,
                Assertion::Not {
                    assertion: Box::new(kept.clone()),
                },
            )
        })
        .collect()
}

const REMOVED: &str = "removed";

/// An effect of the same call on the bound effect's own path.
pub(super) fn same_call_path_effect(binding: &str, selector: Selector) -> Assertion {
    Assertion::RelatedEffect {
        binding: binding.into(),
        relationship: EffectRelationship {
            same_execution: true,
            same_realm: true,
            same_resource: true,
            after: false,
        },
        closure: None,
        selector,
    }
}

/// The filesystem family's eligibility alone: a filesystem access whose model
/// Nah does not trust is never established. With no reach rule, an
/// unidentified target does not by itself reject the access.
pub(crate) fn eligible_filesystem() -> crate::filesystem_guards::HostRule {
    crate::filesystem_guards::HostRule {
        feasible_condition: false,
        reach: None,
    }
}
