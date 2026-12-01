use effinterp_proto::{
    ObservationOutcome, ObservationQuery, PathFact, PathKind, ProvenanceKind, ProvenanceRef,
};

use crate::builder::{PlanBuilder, WrittenSource};

/// The host's answer for `path` as the command starts, recorded in the
/// plan's provenance. `None` without a host to ask, when the host does not
/// answer, or when the command may already have changed the path.
pub(in crate::models) fn find_observe(
    builder: &mut PlanBuilder,
    path: &str,
    use_site: ProvenanceRef,
) -> Option<PathFact> {
    let budget = builder.budget();
    if budget.observations.is_none()
        || !builder.is_host_realm()
        || !path.starts_with('/')
        || !matches!(
            builder.written_source(path, |_, _| false),
            WrittenSource::Host
        )
    {
        return None;
    }
    let outcome = budget.observe_path(path);
    builder.node(
        ProvenanceKind::HostObservation {
            query: ObservationQuery::Path {
                path: path.to_owned(),
            },
            outcome: outcome.clone(),
        },
        &[use_site],
    );
    match outcome {
        ObservationOutcome::Path(fact) => Some(fact),
        ObservationOutcome::Listing(_) | ObservationOutcome::Refused(_) => None,
    }
}

/// The `-type` letter of an observed entry, of its link's target when
/// `follow`.
pub(super) fn find_type_letter(fact: &PathFact, follow: bool) -> Option<char> {
    let kind = if follow && fact.kind == PathKind::Symlink {
        *fact.followed.known()?.kind.known()?
    } else {
        fact.kind
    };
    match kind {
        PathKind::Directory => Some('d'),
        PathKind::File => Some('f'),
        PathKind::Symlink => Some('l'),
        PathKind::Fifo => Some('p'),
        PathKind::Missing | PathKind::Other => None,
    }
}
