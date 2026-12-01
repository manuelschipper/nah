use nah_proto::effinterp_proto::{ArtifactEcosystem, Effect, ResourceExpr, ResourceIdentity};

use super::Qualification;

/// An `artifact.delete` of a GitHub release. Queries cannot state it with the
/// same outcome: a resource predicate on the artifact's ecosystem is unknown
/// for an unresolved resource, which would make the clause indeterminate and
/// name a gap, while this qualifier treats any resource that is not a
/// concrete GitHub release as no match.
pub(super) fn github_release_qualifies(effect: &Effect) -> Qualification {
    if matches!(
        effect.resource,
        ResourceExpr::Concrete {
            identity: ResourceIdentity::Artifact {
                ecosystem: ArtifactEcosystem::GithubRelease,
                ..
            }
        }
    ) {
        Qualification::Match
    } else {
        Qualification::NoMatch
    }
}
