use effinterp_proto::{
    ObservationOutcome, ObservationQuery, ObservationRefusal, PathFact, PathKind, ProvenanceKind,
    ProvenanceRef, ResourceExpr,
};

use super::find_expression::{FindPrimaryReach, find_expression, find_narrowing};
use super::find_path_observation::find_type_letter;
use super::{
    FIND_MAX_LISTED_MATCHES, FindAction, FindDepths, FindTraversal, find_local_start,
    find_start_follows_final_link,
};
use crate::builder::{PlanBuilder, WrittenSource};
use crate::models::InvocationCtx;
use crate::word::{Word, WordPart};

/// What [`find_listed_matches`] read from a start path's listing.
pub(super) struct FindListedMatches {
    /// The entries the action receives.
    pub(super) matches: Vec<Word>,
    /// A test the model cannot apply may narrow them.
    pub(super) narrower: bool,
    /// The listing predates an earlier step Nah could not model, which may
    /// have removed entries it names or added ones it does not: each entry
    /// named is one find may meet, and the rest are unknown.
    pub(super) before_unread_step: bool,
}

/// The entries an action guarded by `tests` receives from the start path
/// `root`, read from the host's listing of it, and whether a test the model
/// cannot apply may narrow them. The listing holds each entry's type, so
/// `-type`, `-path`, negation, alternatives and `-prune` are applied to the
/// entries themselves, which a glob cannot do.
///
/// Where a command that `removes` is passed every entry directly below the
/// start path and not the start path itself (`find . ! -name . -exec rm`),
/// the selection is the start path's children, `ROOT/*` and `ROOT/.*`, rather
/// than a list of them: the directory is emptied, however few entries it
/// holds now, which is what a reader of the removal asks about. The children
/// carry the entry kinds and names the tests leave out (`find_narrowing`),
/// and tests that narrowing cannot state keep the list. Every deeper entry
/// selected too, with no depth bound, is everything below the start path.
///
/// A partial local cleanup of listed leaves keeps each selected entry, in
/// finite sets once the per-entry allowance is reached. A surviving entry
/// keeps the start directory in place. Whole-tree, unlisted and
/// link-following selections leave the caller its conservative bounds.
#[allow(clippy::too_many_arguments)]
pub(super) fn find_listed_matches(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    tests: &[Word],
    root: &Word,
    spelled: &str,
    path: &str,
    root_fact: Option<&PathFact>,
    depths: FindDepths,
    traversal: FindTraversal,
    action: FindAction,
) -> Option<FindListedMatches> {
    let expression = find_expression(tests)?;
    let root_fact = root_fact?;
    let mut before_unread_step = false;
    let listed = |matches, narrower, before_unread_step| {
        Some(FindListedMatches {
            matches,
            narrower,
            before_unread_step,
        })
    };
    if depths.max.is_some_and(|max| max < depths.min) {
        return listed(Vec::new(), false, false);
    }
    // -P tests a linked start path as the link itself and does not descend
    // through it; -H and -L follow it.
    let unfollowed_link =
        traversal == FindTraversal::Physical && root_fact.kind == PathKind::Symlink;
    let root_kind = find_type_letter(root_fact, traversal != FindTraversal::Physical)?;
    let descends = depths.max != Some(0) && !unfollowed_link && root_kind == 'd';
    let mut entry_cleanup = action.removes_entries_only()
        && !find_start_follows_final_link(root)
        && find_local_start(ctx.cwd, root, Some(root_fact), traversal).is_some()
        && !git_tree_path(&root_fact.entry)
        && !git_tree_path(path);
    let entries = if !descends {
        Vec::new()
    } else {
        if !builder.is_host_realm()
            || !matches!(
                builder.written_source(path, |_, _| false),
                WrittenSource::Host
            )
        {
            return None;
        }
        let depth = depths
            .max
            .and_then(|max| u32::try_from(max).ok())
            .filter(|max| *max <= effinterp_proto::MAX_LISTING_DEPTH as u32);
        let budget = builder.budget();
        let unmodeled_before = budget.unmodeled_steps();
        let fresh = entry_cleanup.then(|| budget.observe_listing(path, depth, unmodeled_before));
        // A listing taken before a removal still bounds possible operands.
        // A retained file requires the stronger, current listing.
        entry_cleanup &= matches!(fresh, Some(ObservationOutcome::Listing(_)));
        let outcome = match fresh {
            _ if action == FindAction::Print => {
                budget.observe_listing(path, depth, unmodeled_before)
            }
            None | Some(ObservationOutcome::Refused(ObservationRefusal::Stale)) => {
                budget.observe_listing_through_removals(path, depth, unmodeled_before)
            }
            Some(outcome) => outcome,
        };
        // A step Nah could not model leaves the listing stale, yet the
        // entries it names are still ones find may meet.
        let outcome = match outcome {
            ObservationOutcome::Refused(ObservationRefusal::Stale) if unmodeled_before > 0 => {
                let outcome = budget.observe_listing_through_removals(path, depth, 0);
                before_unread_step = matches!(outcome, ObservationOutcome::Listing(_));
                outcome
            }
            outcome => outcome,
        };
        builder.node(
            ProvenanceKind::HostObservation {
                query: ObservationQuery::Listing {
                    path: path.to_owned(),
                    depth,
                },
                outcome: outcome.clone(),
            },
            &[model_node],
        );
        let ObservationOutcome::Listing(listing) = outcome else {
            return None;
        };
        // -L descends through each link, into what the listing does not hold.
        if traversal == FindTraversal::Logical
            && listing
                .entries
                .iter()
                .any(|entry| entry.kind == PathKind::Symlink)
        {
            return None;
        }
        if !budget.try_charge_steps(listing.entries.len() as u64) {
            builder.note_saturated("max_analysis_steps");
            return None;
        }
        listing.entries
    };
    // -depth and -delete visit a directory after what it holds, so -prune
    // skips nothing.
    let prunes = !ctx
        .argv
        .iter()
        .any(|word| matches!(word.as_literal(), Some("-depth" | "-d" | "-delete")));
    let mut matches = Vec::new();
    // The selected entries below the start path, each with its depth.
    let mut below: Vec<(usize, Word)> = Vec::new();
    // How many entries the start path holds directly, and whether an entry at
    // any depth is left out.
    let (mut children, mut left_out) = (0, false);
    let mut selected_tree = false;
    let mut retained_file = false;
    // -xdev and -mount stay on the start path's filesystem, and the listing
    // does not say where another one is mounted, so entries below a mount
    // point are listed although find skips them.
    let mut unmodeled = descends
        && ctx
            .argv
            .iter()
            .any(|word| matches!(word.as_literal(), Some("-xdev" | "-mount")));
    let mut pruned: Vec<String> = Vec::new();
    let mut visit = |spelled: &str, kind: Option<char>| {
        let (mut action, mut prune) = (FindPrimaryReach::No, FindPrimaryReach::No);
        expression.evaluate_find_expression(spelled, kind, true, &mut action, &mut prune);
        unmodeled |=
            action == FindPrimaryReach::Maybe || prunes && prune == FindPrimaryReach::Maybe;
        (
            action != FindPrimaryReach::No,
            prunes && prune == FindPrimaryReach::Yes && kind == Some('d'),
        )
    };
    let mut selected_start = false;
    if depths.min == 0 {
        let kind = if unfollowed_link { 'l' } else { root_kind };
        let (selected, prune) = visit(spelled, Some(kind));
        if selected {
            if descends && !prune && action != FindAction::Print {
                if !entry_cleanup {
                    return None;
                }
                selected_start = true;
            } else {
                matches.push(root.clone());
            }
        }
        if prune {
            return listed(matches, unmodeled, before_unread_step);
        }
    }
    for entry in &entries {
        let depth = entry.path.split('/').count();
        children += usize::from(depth == 1);
        if depth < depths.min
            || pruned.iter().any(|directory| {
                entry
                    .path
                    .strip_prefix(directory.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
            })
        {
            left_out = true;
            retained_file |= entry.kind == PathKind::File;
            continue;
        }
        let kind = match entry.kind {
            PathKind::Directory => Some('d'),
            PathKind::File => Some('f'),
            PathKind::Symlink => Some('l'),
            PathKind::Fifo => Some('p'),
            PathKind::Missing | PathKind::Other => None,
        };
        let entry_spelling = if spelled.ends_with('/') {
            format!("{spelled}{}", entry.path)
        } else {
            format!("{spelled}/{}", entry.path)
        };
        let (selected, prune) = visit(&entry_spelling, kind);
        if selected {
            selected_tree |= entry.kind == PathKind::Directory || git_tree_path(&entry.path);
            below.push((
                depth,
                Word::literal(format!("{}/{}", path.trim_end_matches('/'), entry.path)),
            ));
        } else {
            left_out = true;
            retained_file |= entry.kind == PathKind::File;
        }
        if prune {
            pruned.push(entry.path.clone());
        }
    }
    let partial_leaf_cleanup = entry_cleanup && retained_file && !selected_tree;
    if selected_start {
        if !partial_leaf_cleanup {
            return None;
        }
        // A surviving child keeps the start directory nonempty throughout
        // a direct delete. rm still receives the root as an operand.
        if action == FindAction::RmEntries {
            matches.push(root.clone());
        }
    }
    if action.discards()
        && matches.is_empty()
        && children > 0
        && below.iter().filter(|(depth, _)| *depth == 1).count() == children
        // Every entry directly below the start path was visited and
        // selected, so a `-prune` among the tests held nothing of them back.
        && let Some((narrowing, true)) =
            find_narrowing(&expression.find_expression_without_prune(), traversal, Some(spelled))
    {
        let base = crate::paths::escape_fs_glob_path(path.trim_end_matches('/'));
        // A glob word carries only its text, so a narrowed selection is
        // passed as the resource it resolves to.
        let glob = |glob: String| {
            Word::new(vec![if narrowing.is_none() {
                WordPart::Glob(glob)
            } else {
                WordPart::Value(ResourceExpr::Pattern {
                    pattern: effinterp_proto::ResourcePattern::FsPath {
                        glob,
                        narrowing: narrowing.clone(),
                    },
                })
            }])
        };
        matches.extend([glob(format!("{base}/*")), glob(format!("{base}/.*"))]);
        if !left_out && depths.max.is_none() {
            matches.extend([glob(format!("{base}/*/**")), glob(format!("{base}/.*/**"))]);
            return listed(matches, unmodeled, before_unread_step);
        }
        below.retain(|(depth, _)| *depth > 1);
    }
    let count = matches.len() + below.len();
    if count > FIND_MAX_LISTED_MATCHES {
        let effects_remaining = ctx
            .nest
            .limits
            .max_effects
            .saturating_sub(builder.effects_len() as u64);
        if !partial_leaf_cleanup || count as u64 > effects_remaining {
            return None;
        }
        matches.extend(below.chunks(FIND_MAX_LISTED_MATCHES).map(|chunk| {
            if let [(_, entry)] = chunk {
                return entry.clone();
            }
            // The operand union is split into individual filesystem effects
            // so each member remains visible to path guards.
            Word::new(vec![WordPart::Union(
                chunk.iter().map(|(_, entry)| entry.clone()).collect(),
            )])
        }));
        return listed(matches, unmodeled, before_unread_step);
    }
    matches.extend(below.into_iter().map(|(_, entry)| entry));
    listed(matches, unmodeled, before_unread_step)
}

/// Keep the tree reach of Git metadata, including entries whose individual
/// effects the history guard does not classify.
fn git_tree_path(path: &str) -> bool {
    path.split('/').any(|component| component.ends_with(".git"))
}
