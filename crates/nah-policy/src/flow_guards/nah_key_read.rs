//! The `self` rule that keeps the key Nah signs its naps with from the agent.

use effinterp_matcher::{
    Assertion, EffectRelationship, OperationMatch, Query, ResourcePredicate, Selector,
};
use nah_proto::ctx::Guard;
use nah_proto::effects::Domain;
use nah_proto::labels::{SelfRule, Sensitivity};

use super::filesystem_disclosure::{disclosed_filesystem, disclosed_unnamed_read};
use super::git_disclosure::{git_contents, git_staged};
use super::{SECRET, eligible_filesystem};
use crate::filesystem_guards::HostRule;
use crate::guard_evaluation::QueryQualifier;
use crate::registry::{GuardClause, GuardDefinition};
use crate::shared_queries::present_attr;

/// What a `self/nah-key-read` block says.
pub(crate) const NAH_KEY_READ_REASON: &str = "this would read the key nah signs its naps with (`~/.nah/nap.key`), and whoever holds it can forge a nap that switches nah's protection off. No rule switch or nap allows it, so do not retry it another way. Nah's other files can be read by name, and an archive or search of a wider folder can exclude this one";

/// A read of Nah's signing key (`~/.nah/nap.key`) whose contents the
/// invocation asks for, however it selects the file: by name, through a link,
/// a glob, a folder it copies, archives or searches, a listing whose names it
/// opens, or Git. Whoever holds
/// the key can forge a nap that pauses every rule, so no switch or nap
/// releases it. Listing the folder, its metadata or its size, and reading
/// Nah's other files match nothing.
pub(crate) fn nah_key_read() -> GuardDefinition {
    let mut definition = GuardDefinition {
        rule: SelfRule::NahKeyRead.id(),
        guard: Guard::SelfProtection,
        replaces: None,
        reason: NAH_KEY_READ_REASON,
        domain: Domain::Filesystem,
        gap_code: None,
        clauses: std::iter::once(GuardClause {
            query: Query::new(Assertion::Any {
                assertions: disclosed_filesystem(
                    "filesystem.read",
                    &[Sensitivity::NahSigningKey],
                    Some(beyond_nah_control_command()),
                ),
            }),
            host: Some(eligible_filesystem()),
            // A count answers no chosen question about the key's bytes:
            // `wc -l ~/.nah/*`.
            qualifiers: vec![QueryQualifier::BeyondCount],
        })
        // A read of a name some listing printed has no target a label or a
        // host rule could hold: `find ~/.nah -type f | xargs cat`.
        .chain(std::iter::once(GuardClause {
            query: Query::new(Assertion::Any {
                assertions: disclosed_unnamed_read(&beyond_nah_control_command()),
            }),
            host: Some(HostRule {
                feasible_condition: true,
                reach: None,
            }),
            qualifiers: vec![
                QueryQualifier::ReadsListedSigningKey,
                QueryQualifier::BeyondCount,
            ],
        }))
        .chain(
            [
                git_contents(Sensitivity::NahSigningKey),
                git_staged(Sensitivity::NahSigningKey),
            ]
            .map(|selector| GuardClause {
                query: Query::new(Assertion::Effect {
                    closure: None,
                    selector,
                }),
                host: None,
                qualifiers: Vec::new(),
            }),
        )
        .collect(),
    };
    crate::secret_guards::on_any_feasible_arm(&mut definition);
    definition
}

/// The bound read is not one a `nah` control command makes for itself:
/// `nah nap` reads the key to sign the nap it starts, and blocks as the
/// control command it is (`self/nah-config-change`).
fn beyond_nah_control_command() -> Assertion {
    Assertion::Not {
        assertion: Box::new(Assertion::RelatedEffect {
            binding: SECRET.into(),
            relationship: EffectRelationship {
                same_execution: true,
                same_realm: true,
                same_resource: false,
                after: false,
            },
            closure: None,
            selector: Selector {
                operation: OperationMatch::Family("filesystem".into()),
                resource: ResourcePredicate::Any,
                attributes: vec![present_attr("nah_control")],
                request_assurance: None,
                condition: None,
                modality: None,
                execution_assurance: None,
                realm: None,
            },
        }),
    }
}
