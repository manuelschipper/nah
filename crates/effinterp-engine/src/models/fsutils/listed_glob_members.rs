use effinterp_proto::{ProvenanceRef, ResourceExpr};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::word::{Word, WordPart};

/// The files an unquoted glob operand expands to, spelled as the operand
/// spells its directory (absolute, once the shell resolved the pattern),
/// from the host's listing of the one directory it searches. `None` when
/// the glob has wildcards above its last component, the listing is
/// unavailable or may no longer hold, or nothing matches (bash then passes
/// the pattern itself).
pub(in crate::models) fn listed_glob_members(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    file: &Word,
) -> Option<Vec<Word>> {
    let pattern = match file.parts.as_slice() {
        [WordPart::Glob(pattern)] => pattern,
        [
            WordPart::Value(ResourceExpr::Pattern {
                pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
            }),
        ] => glob,
        _ => return None,
    };
    let pattern = crate::paths::shell_glob_path(pattern, ctx.nest.path_platform);
    let (spelled, name) = match pattern.rsplit_once('/') {
        Some((directory, name)) => (Some(directory), name),
        None => (None, pattern.as_ref()),
    };
    if spelled.is_some_and(|directory| directory.contains(['*', '?', '['])) || name.is_empty() {
        return None;
    }
    let query_directory = match spelled {
        Some("") => "/".to_owned(),
        Some(directory)
            if ctx.nest.path_platform == effinterp_proto::PathPlatform::Windows
                && directory.len() == 2
                && directory.as_bytes()[0].is_ascii_alphabetic()
                && directory.as_bytes()[1] == b':' =>
        {
            format!("{directory}/")
        }
        Some(directory) => directory.to_owned(),
        None => ".".to_owned(),
    };
    let ResourceExpr::Concrete {
        identity: effinterp_proto::ResourceIdentity::FsPath { path },
    } = ctx.resolve_fs_word(&Word::literal(query_directory))
    else {
        return None;
    };
    let budget = builder.budget();
    let outcome = budget.observe_listing(&path, Some(1), budget.unmodeled_steps());
    builder.node(
        effinterp_proto::ProvenanceKind::HostObservation {
            query: effinterp_proto::ObservationQuery::Listing {
                path: path.clone(),
                depth: Some(1),
            },
            outcome: outcome.clone(),
        },
        &[model_node],
    );
    let effinterp_proto::ObservationOutcome::Listing(listing) = outcome else {
        return None;
    };
    let mut members = Vec::new();
    for entry in &listing.entries {
        if effinterp_proto::glob_match(name, &entry.path).ok()? {
            members.push(Word::literal(match spelled {
                Some(directory) => format!("{directory}/{}", entry.path),
                None => entry.path.clone(),
            }));
        }
    }
    (!members.is_empty()).then_some(members)
}
