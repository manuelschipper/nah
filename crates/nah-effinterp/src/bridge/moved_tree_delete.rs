//! The work a delete of a moved entry removes.
//!
//! A move takes its source's entry, and everything below it, to where it
//! lands. A later delete that reaches that landing path removes what the
//! source held, wherever the destination lies: `mv ~/proj /tmp/p && rm -rf
//! /tmp/p` deletes the project's tree, although `/tmp/p` sits below a
//! temporary root and the move's own delete of `~/proj` only relocates it.
//! [`reach_moved_sources`] adds the source to such a delete's reach, so the
//! path rules judge the work it removes as they judge a delete of it.
//!
//! The pairing is the engine's: a modeled move whose exact source delete
//! carries a content-preserving transfer to exactly one write. A delete is
//! taken to run after the move unless the shell runs it to completion
//! first. Where the move may have failed (`;`), the delete still may remove
//! the moved tree, and its own target keeps its own labels beside it.
//!
//! A move of what an earlier move landed carries the first source on, and a
//! move of a glob whose wildcards lie in its last component (`mv ~/p/*
//! /tmp/x/`) lands each match under its own name.
//!
//! Unsupported: a glob that selects entries below the landing path
//! (`rm -rf /tmp/p/*`) reaches no path below the source; only a glob that
//! selects the landing path or a folder holding it reaches the source.

use effinterp_proto::{ResourceExpr, ResourceIdentity, ResourcePattern};
use nah_proto::effects::{self, FilesystemOperation, RelationKind};
use nah_proto::labels::lexical_path::{join_lexical_path, lexically_contains, same_path};
use nah_proto::observation::PathKind;

use super::fact_projection::EffectProjection;
use super::guard_host_facts::ReachedResource;
use super::resource_projection::add_structural_path_resource;
use super::shell_order::runs_after_command;

/// One move the plan states: the source's delete and where its entry lands.
struct LandedMove<'a> {
    /// The plan index of the delete of the source whose work the move
    /// carries: this move's own, or for a move of what an earlier move
    /// landed (`mv ~/p /tmp/a && mv /tmp/a /tmp/b`), the first move's.
    source_delete: usize,
    /// The plan index of this move's own delete, which a later delete must
    /// follow.
    last_delete: usize,
    /// The source's path, or a glob whose wildcards lie in its last
    /// component (`~/p/*`), whose matches land under their own names.
    source: &'a str,
    /// The written path, or the entry of the source's name inside it when the
    /// host showed it a directory. For a glob source it ends in the glob's
    /// last component.
    landing: String,
}

impl LandedMove<'_> {
    /// The path below the source that `path`, at or below the landing,
    /// names: for a glob source, the match `path` lies in, under the
    /// source's directory.
    fn source_below(&self, path: &str, platform: nah_proto::ctx::Platform) -> Option<String> {
        let (directory, last) = self.source.rsplit_once('/')?;
        if !has_wildcard(last) {
            if !lexically_contains(&self.landing, path, platform) {
                return None;
            }
            let below = path.get(self.landing.len()..)?;
            let below = below.trim_start_matches(['/', '\\']);
            return Some(join_lexical_path(self.source, below, platform));
        }
        // The match that holds `path` sits beside the landing glob.
        let (landed_in, _) = self.landing.rsplit_once('/')?;
        let below = path.strip_prefix(landed_in)?.strip_prefix('/')?;
        let (name, rest) = below.split_once('/').unwrap_or((below, ""));
        let matched = join_lexical_path(directory, name, platform);
        (effinterp_proto::glob_match(last, name) == Ok(true)).then(|| match rest {
            "" => matched,
            rest => join_lexical_path(&matched, rest, platform),
        })
    }
}

/// Whether the host's listing for the glob `resource`, which the plan asks
/// for at the glob's literal prefix, shows an entry the glob matches.
/// Unsupported: a match the listing leaves out (a directory with nothing in
/// it, or one past the listing's bound) holds no work here.
fn glob_matches_listed(view: &crate::plan_view::PlanView<'_>, resource: &ResourceExpr) -> bool {
    let ResourceExpr::Pattern {
        pattern: ResourcePattern::FsPath { glob, .. },
    } = resource
    else {
        return false;
    };
    crate::observation_request::observation_bound(resource)
        .and_then(|(bound, _)| view.observed_path(&bound))
        .and_then(|observed| observed.descendants())
        .is_some_and(|listing| {
            // The listing names files; a directory the glob matches shows
            // as the leading components of what it holds.
            let depth = glob.matches('/').count();
            listing.paths().iter().any(|path| {
                let path = path.as_str();
                let end = path
                    .match_indices('/')
                    .nth(depth)
                    .map_or(path.len(), |(index, _)| index);
                effinterp_proto::glob_match(glob, &path[..end]) == Ok(true)
            })
        })
}

/// Whether the host's complete listing of the moved `source` shows no entry
/// at or below `path`: a delete there removes nothing the move carried.
fn listing_shows_nothing_at(
    view: &crate::plan_view::PlanView<'_>,
    source: &ResourceExpr,
    path: &str,
    platform: nah_proto::ctx::Platform,
) -> bool {
    crate::observation_request::observation_bound(source)
        .and_then(|(bound, _)| view.observed_path(&bound))
        .and_then(|observed| observed.descendants())
        .is_some_and(|listing| {
            listing.complete()
                && !listing
                    .paths()
                    .iter()
                    .any(|listed| lexically_contains(path, listed.as_str(), platform))
        })
}

/// Whether a path component holds a glob wildcard.
fn has_wildcard(component: &str) -> bool {
    component.contains(['*', '?', '['])
}

/// Add to each later delete's reach the source of every move whose landing
/// path the delete reaches: the whole source for a delete of the landing
/// path or a folder holding it, the matching path below the source for a
/// delete below it.
pub(super) fn reach_moved_sources(
    view: &crate::plan_view::PlanView<'_>,
    graph: &mut effects::EffectGraph,
    effects: &mut EffectProjection,
) {
    let plan = view.plan();
    let platform = view.authority().platform();
    let moves = landed_moves(view, graph, effects);
    for (index, delete) in plan.effects.iter().enumerate() {
        if delete.operation.as_str() != "filesystem.delete"
            || !delete.realm.is_host()
            || crate::observation_request::stated_by_move(plan, delete)
        {
            continue;
        }
        let Some(recursive) = effects.reach[index].own.as_ref().map(|own| own.recursive) else {
            continue;
        };
        for moved in &moves {
            let move_delete = &plan.effects[moved.last_delete];
            if move_delete.execution == delete.execution
                || runs_after_command(view, delete, move_delete)
            {
                continue;
            }
            let whole_source = ReachedResource {
                resource: effects.effect_resources[moved.source_delete],
                recursive,
                device: None,
                pattern: None,
            };
            let landing = &moved.landing;
            let reached = match &delete.resource {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } => {
                    if lexically_contains(path, landing, platform) {
                        // A folder above the landing path goes only with
                        // everything in it.
                        (recursive || same_path(path, landing, platform)).then_some(whole_source)
                    } else {
                        moved
                            .source_below(path, platform)
                            .filter(|source| {
                                !listing_shows_nothing_at(
                                    view,
                                    &plan.effects[moved.source_delete].resource,
                                    source,
                                    platform,
                                )
                            })
                            .and_then(|source| {
                                nah_proto::ctx::AbsolutePath::new(platform, source).ok()
                            })
                            .map(|source| ReachedResource {
                                resource: add_structural_path_resource(
                                    graph,
                                    source,
                                    FilesystemOperation::Delete,
                                    view.authority(),
                                ),
                                recursive,
                                device: None,
                                pattern: None,
                            })
                    }
                }
                ResourceExpr::Pattern {
                    pattern: ResourcePattern::FsPath { glob, .. },
                } if recursive => {
                    let mut holder = Some(landing.as_str());
                    let mut selects = false;
                    while let Some(path) = holder {
                        selects |= effinterp_proto::glob_match(glob, path) == Ok(true);
                        holder = crate::observation_request::parent_directory(path)
                            .filter(|parent| *parent != path);
                    }
                    selects.then_some(whole_source)
                }
                _ => None,
            };
            effects.reach[index].selected.extend(reached);
        }
    }
}

/// Every exact host move whose source delete transfers its content to one
/// written path, with the path the source's entry lands at.
fn landed_moves<'a>(
    view: &crate::plan_view::PlanView<'a>,
    graph: &effects::EffectGraph,
    effects: &EffectProjection,
) -> Vec<LandedMove<'a>> {
    let plan = view.plan();
    let platform = view.authority().platform();
    let concrete_path = |effect: &'a effinterp_proto::Effect| match &effect.resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => Some(path.as_str()),
        _ => None,
    };
    // A glob counts where only its last component holds wildcards, so each
    // match lands under its own name.
    let path_or_glob = |effect: &'a effinterp_proto::Effect| match &effect.resource {
        ResourceExpr::Pattern {
            pattern: ResourcePattern::FsPath { glob, .. },
        } => glob
            .rsplit_once('/')
            .filter(|(directory, _)| !has_wildcard(directory))
            .map(|_| glob.as_str()),
        _ => concrete_path(effect),
    };
    let mut moves: Vec<LandedMove<'a>> = Vec::new();
    for (source_delete, delete) in plan.effects.iter().enumerate() {
        if delete.operation.as_str() != "filesystem.delete"
            || delete.request_assurance != effinterp_proto::RequestAssurance::Exact
            || !delete.realm.is_host()
            || !plan.effects.iter().any(|moved| {
                moved.operation.as_str() == "filesystem.move"
                    && moved.request_assurance == effinterp_proto::RequestAssurance::Exact
                    && moved.resource == delete.resource
                    && moved.execution == delete.execution
                    && moved.condition == delete.condition
            })
        {
            continue;
        }
        let Some(source) = path_or_glob(delete) else {
            continue;
        };
        // What an earlier move landed at the source is that move's work,
        // which this one carries on.
        let carried = moves
            .iter()
            .rev()
            .find(|earlier| !has_wildcard(source) && same_path(&earlier.landing, source, platform))
            .map(|earlier| (earlier.source_delete, earlier.source));
        // Otherwise a source the host shows missing holds no work: the move
        // fails, or moves what an earlier step of the call made there. A
        // glob holds work only where the host's listing shows a match.
        let (first_delete, source) = match carried {
            Some(carried) => carried,
            None if has_wildcard(source) && !glob_matches_listed(view, &delete.resource) => {
                continue;
            }
            None if view
                .observed_path(source)
                .is_some_and(|observed| observed.kind() == PathKind::Missing) =>
            {
                continue;
            }
            None => (source_delete, source),
        };
        let fact = effects.effect_facts[source_delete];
        let written = graph
            .relations
            .iter()
            .filter(|relation| {
                relation.kind == RelationKind::ContentPreservingTransfer
                    && graph.occurrences[relation.from.0 as usize].fact == Some(fact)
            })
            .filter_map(|relation| {
                let to = graph.occurrences[relation.to.0 as usize].fact?;
                effects.effect_facts[..plan.effects.len()]
                    .iter()
                    .position(|id| *id == to)
            })
            .collect::<std::collections::BTreeSet<_>>();
        let [written] = written.into_iter().collect::<Vec<_>>()[..] else {
            continue;
        };
        let write = &plan.effects[written];
        let Some(destination) = path_or_glob(write).filter(|_| {
            matches!(
                write.operation.as_str(),
                "filesystem.write" | "filesystem.create"
            ) && write.realm == delete.realm
        }) else {
            continue;
        };
        let landing = if view.observed_directory(destination) {
            let name = path_or_glob(delete).unwrap_or(source);
            let name = name.trim_end_matches(['/', '\\']);
            let name = name.rsplit(['/', '\\']).next().unwrap_or(name);
            join_lexical_path(destination, name, platform)
        } else {
            destination.to_owned()
        };
        moves.push(LandedMove {
            source_delete: first_delete,
            last_delete: source_delete,
            source,
            landing,
        });
    }
    moves
}
