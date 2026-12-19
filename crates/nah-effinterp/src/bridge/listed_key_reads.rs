//! Which reads open files a listing named, where the names may include Nah's
//! signing key: `find ~/.nah -type f | xargs cat`, `cat $(find ~/.nah)`,
//! `ls ~/.nah | while read f; do cat ~/.nah/$f; done`. The engine leaves the
//! target of such a read unresolved, so no path carries the key's label. The
//! plan still shows where the target came from.

use effinterp_proto::{
    CausalReason, Effect, ExecutionEdgeKind, ExecutionNodeRef, OccurrenceId, OccurrenceKind,
    OccurrenceNode, Port, ProvenanceKind, ResourceExpr, ResourceIdentity, ResourcePattern,
};
use nah_proto::ctx::{AbsolutePath, Ctx};
use nah_proto::labels::lexical_path::{PathIdentity, fold_path_spelling};
use nah_proto::labels::sensitivity::{NAH_SIGNING_KEY_NAME, nah_signing_key_path};
use nah_proto::observation::{ObservationQuery, PathKind, PathObservation};
use std::collections::BTreeSet;

use super::guard_host_facts::{identity_path_query, requests_path};
use super::recursive_read_filters::read_filters_leave_out;
use crate::annotate::listed_selection::literal_glob;
use crate::plan_view::PlanView;

const SIGNING_KEY_QUERY: &str = "effinterp-nah-signing-key";

/// Asks whether the signing key exists when the plan reads a path Nah cannot
/// name while some listing's names may include the key, unless `existing`
/// already asks.
pub(super) fn signing_key_query(
    plan: &effinterp_proto::Plan,
    ctx: &Ctx,
    existing: &[ObservationQuery],
) -> Option<ObservationQuery> {
    let path = nah_signing_key_path(ctx.home(), ctx.platform())?;
    let key = KeySpelling::new(&path, PathIdentity::new(ctx.platform(), None));
    let reads = || plan.effects.iter().filter(|effect| host_read(effect));
    (reads().any(|read| key.may_be(&read.resource))
        && reads().any(|read| key.printed_from(read, &read.resource))
        && !requests_path(existing, path.as_str()))
    .then(|| identity_path_query(SIGNING_KEY_QUERY.into(), path.as_str().to_owned()))
}

/// The plan's reads whose target a listing supplied and may be the signing
/// key. Danger check: only the listing's own tests and filters, a `grep` of
/// its names, or an observation that the key is missing leave the key out.
pub(super) fn listed_key_reads(view: &PlanView<'_>) -> BTreeSet<usize> {
    let Some(path) = nah_signing_key_path(view.authority().home(), view.authority().platform())
    else {
        return BTreeSet::new();
    };
    let observed = view.observed_path(path.as_str());
    let identity = view.path_identity(path.as_str());
    let mut key = SigningKey {
        view,
        spellings: std::iter::once(&path)
            .chain(observed.and_then(PathObservation::realpath))
            .map(|path| KeySpelling::new(path, identity))
            .collect(),
        observed,
        path: &path,
        listings: Vec::new(),
    };
    let reads = || view.effects().filter(|(_, effect)| host_read(effect));
    // Most plans hold no such listing, and need no walk.
    key.listings = reads()
        .map(|(_, effect)| effect)
        .filter(|effect| key.listed_by(effect))
        .collect();
    if key.listings.is_empty() {
        return BTreeSet::new();
    }
    reads()
        .filter(|(index, effect)| {
            key.spellings.iter().any(|key| key.may_be(&effect.resource))
                && key.named_to(*index, effect)
        })
        .map(|(index, _)| index)
        .collect()
}

/// One path of the signing key, as its volume compares names.
struct KeySpelling {
    path: AbsolutePath,
    compared: String,
    identity: PathIdentity,
}

impl KeySpelling {
    fn new(path: &AbsolutePath, identity: PathIdentity) -> Self {
        Self {
            path: path.clone(),
            compared: fold_path_spelling(path.as_str(), identity),
            identity,
        }
    }

    /// `glob` as this key's volume compares names.
    fn compared_glob(&self, glob: &str) -> String {
        if self.identity.folds_case() {
            glob.to_ascii_lowercase()
        } else {
            glob.to_owned()
        }
    }

    /// Whether the program that reads `selection` may print the key's path:
    /// by its own tests where it states them, or else the selection itself
    /// and its entries, at every depth where the read is recursive.
    fn printed_from(&self, listing: &Effect, selection: &ResourceExpr) -> bool {
        match selection {
            ResourceExpr::Union { alternatives } => alternatives
                .iter()
                .any(|alternative| self.printed_from(listing, alternative)),
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } => self.printed_below(listing, path),
            ResourceExpr::Pattern {
                pattern: ResourcePattern::FsPath { glob, .. },
            } => {
                let glob = self.compared_glob(glob.trim_end_matches('/'));
                let below = if recursive(listing) { "**" } else { "*" };
                [format!("{glob}/{below}"), glob]
                    .iter()
                    .any(|glob| effinterp_proto::glob_match(glob, &self.compared) != Ok(false))
            }
            _ => false,
        }
    }

    /// [`Self::printed_from`] for a listing of the one path `start`.
    fn printed_below(&self, listing: &Effect, start: &str) -> bool {
        let Some(relative) = path_below(self.path.as_str(), start, self.identity) else {
            return false;
        };
        match effinterp_engine::FindPrintedPaths::from_effect(listing) {
            Some(find) => find.may_print_file(relative),
            None => recursive(listing) || !relative.contains('/'),
        }
    }

    /// Whether a target the engine did not resolve may be the key, given the
    /// parts of it that are known (`~/.nah/$f`, `$dir/notes.md`). A resolved
    /// target carries its own label instead.
    fn may_be(&self, target: &ResourceExpr) -> bool {
        /// Adds the target to `glob`, and says whether a part is unknown.
        fn spell(target: &ResourceExpr, glob: &mut String) -> bool {
            match target {
                ResourceExpr::Literal { value: text }
                | ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path: text },
                } => {
                    glob.push_str(&literal_glob(text));
                    false
                }
                ResourceExpr::Pattern {
                    pattern: ResourcePattern::FsPath { glob: pattern, .. },
                } => {
                    glob.push_str(pattern);
                    false
                }
                ResourceExpr::Join { parts } => parts
                    .iter()
                    .fold(false, |unknown, part| spell(part, glob) || unknown),
                _ => {
                    glob.push('*');
                    true
                }
            }
        }
        if let ResourceExpr::Union { alternatives } = target {
            return alternatives
                .iter()
                .any(|alternative| self.may_be(alternative));
        }
        let mut glob = String::new();
        if !spell(target, &mut glob) {
            return false;
        }
        // A relative spelling stands below a directory the plan leaves open.
        if !glob.starts_with(['/', '*']) {
            glob.insert(0, '*');
        }
        effinterp_proto::globs_may_overlap(
            &self.compared_glob(&glob),
            &literal_glob(&self.compared),
        )
    }
}

/// Where the plan shows a value comes from.
#[derive(Clone, Copy, PartialEq)]
enum Origin {
    /// The output of a listing whose names may include the key.
    Listing,
    /// Anything else the plan records.
    Other,
    Unrecorded,
}

struct SigningKey<'a, 'v> {
    view: &'a PlanView<'v>,
    /// The key's path below the home folder.
    path: &'a AbsolutePath,
    /// That path, and where the host shows it really lies.
    spellings: Vec<KeySpelling>,
    observed: Option<&'v PathObservation>,
    /// The plan's listings whose names may include the key.
    listings: Vec<&'v Effect>,
}

impl<'v> SigningKey<'_, 'v> {
    /// Whether the key may be among the names `listing` prints.
    fn listed_by(&self, listing: &Effect) -> bool {
        // A start path that is a link prints the names of what it leads to.
        let linked = match &listing.resource {
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } => self
                .view
                .observed_path_for(listing, path)
                .and_then(PathObservation::realpath),
            _ => None,
        };
        self.spellings.iter().any(|key| {
            key.printed_from(listing, &listing.resource)
                || linked.is_some_and(|start| key.printed_below(listing, start.as_str()))
        }) && !self.filtered_out(listing)
            && self.may_exist(listing)
    }

    /// Whether the key `listing` reaches may exist. Where no observation
    /// tells, only a listing of Nah's own folder, or one that asks for the
    /// key's name, is read as printing it.
    fn may_exist(&self, listing: &Effect) -> bool {
        if let Some(observed) = self.observed {
            return observed.kind() != PathKind::Missing;
        }
        let Some(folder) = crate::observation_request::parent_directory(self.path.as_str()) else {
            return false;
        };
        if let Some(listed) = self
            .view
            .observed_path(folder)
            .and_then(PathObservation::descendants)
            .filter(|listed| listed.complete())
        {
            return listed.paths().contains(self.path);
        }
        effinterp_engine::FindPrintedPaths::from_effect(listing)
            .is_some_and(|find| find.tests_spell(NAH_SIGNING_KEY_NAME))
            || crate::observation_request::observation_bound(&listing.resource).is_some_and(
                |(bound, _)| path_below(&bound, folder, self.view.path_identity(folder)).is_some(),
            )
    }

    /// Whether the listing's own options leave the key out
    /// (`rg --files -g '*.jsonl'`, `du --exclude=nap.key`).
    fn filtered_out(&self, listing: &Effect) -> bool {
        let Some((folder, _)) = crate::observation_request::observation_bound(&listing.resource)
        else {
            return false;
        };
        let Ok(folder) = AbsolutePath::new(self.view.authority().platform(), folder.as_ref())
        else {
            return false;
        };
        let root = PathObservation::new(folder, None, PathKind::Directory);
        self.spellings
            .iter()
            .all(|key| read_filters_leave_out(listing, &root, &key.path))
    }

    /// Whether the target of the read at `index` may be a name such a listing
    /// printed: the plan's value edges lead back from the target to the
    /// output of a program that made one. A target whose origin the plan does
    /// not record comes from what its process was given.
    fn named_to(&self, index: usize, effect: &Effect) -> bool {
        let arguments = effect
            .provenance
            .iter()
            .filter_map(|reference| {
                match self.view.plan().provenance.get(reference.0 as usize)?.kind {
                    ProvenanceKind::Argument { index } => Some(index),
                    _ => None,
                }
            })
            .collect::<BTreeSet<_>>();
        let target = self
            .view
            .effect_interaction(index)
            .into_iter()
            .flat_map(|interaction| self.value_sources(&interaction.id))
            .chain(
                self.view
                    .occurrences_for_execution(effect.execution)
                    .filter(|node| {
                        matches!(node.occurrence, OccurrenceKind::Port { port: Port::Arg(index) }
                            if arguments.contains(&index))
                    }),
            )
            .collect();
        match self.trace(target, effect.execution) {
            Origin::Listing => true,
            Origin::Other => false,
            Origin::Unrecorded => {
                self.listed_in_own_script(effect)
                    || self.trace(self.given_to_process(effect.execution), effect.execution)
                        == Origin::Listing
            }
        }
    }

    /// Whether the interpreted script `read` runs in made such a listing
    /// itself: `os.listdir`, `glob.glob`.
    fn listed_in_own_script(&self, read: &Effect) -> bool {
        self.view
            .parent_edge(read.execution)
            .is_some_and(|edge| edge.kind == ExecutionEdgeKind::Interpreter)
            && self
                .listings
                .iter()
                .any(|listing| listing.execution == read.execution && listing.id != read.id)
    }

    /// Where an unrecorded name may come from: the standard input and
    /// arguments of the process and of each script and shell that started it
    /// (`xargs sh -c 'cat "$1"' _`), and each capture whose use the plan does
    /// not show (`for f in $(find DIR); do base64 < "$f"; done`).
    fn given_to_process(&self, mut process: ExecutionNodeRef) -> Vec<&'v OccurrenceNode> {
        let view = self.view;
        let mut given = view
            .plan()
            .causality
            .graph
            .iter()
            .flat_map(|graph| &graph.nodes)
            .filter(|node| {
                matches!(node.occurrence, OccurrenceKind::Port { port: Port::Stdout })
                    && view.outgoing_edges(&node.id).next().is_none()
            })
            .collect::<Vec<_>>();
        let mut seen = BTreeSet::new();
        while seen.insert(process) {
            given.extend(view.occurrences_for_execution(process).filter(|node| {
                matches!(
                    node.occurrence,
                    OccurrenceKind::Port {
                        port: Port::Stdin | Port::Arg(_)
                    }
                )
            }));
            let Some(parent) = view.parent_edge(process).filter(|edge| {
                matches!(
                    edge.kind,
                    ExecutionEdgeKind::Interpreter
                        | ExecutionEdgeKind::Script
                        | ExecutionEdgeKind::Launch
                )
            }) else {
                break;
            };
            process = parent.from;
        }
        given
    }

    /// Follows the bytes that make up the values in `pending` back to where
    /// they come from. An argument of `reader` itself is no origin.
    fn trace(&self, mut pending: Vec<&'v OccurrenceNode>, reader: ExecutionNodeRef) -> Origin {
        let mut origin = Origin::Unrecorded;
        let mut seen = BTreeSet::new();
        while let Some(node) = pending.pop() {
            if !seen.insert(&node.id) {
                continue;
            }
            match &node.occurrence {
                OccurrenceKind::Port { port } => {
                    if node.execution != Some(reader) || !matches!(port, Port::Arg(_)) {
                        origin = Origin::Other;
                    }
                    if *port == Port::Stdout
                        && let Some(execution) = node.execution
                    {
                        if super::grep_non_matching::stdin_grep_drops(
                            self.view.plan(),
                            execution,
                            &self.printed_spellings(),
                        ) {
                            continue;
                        }
                        if self
                            .listings
                            .iter()
                            .any(|listing| listing.execution == execution)
                        {
                            return Origin::Listing;
                        }
                    }
                    pending.extend(self.value_sources(&node.id));
                }
                // The names are what a file holds, not what it is called:
                // `find ~/.nah > list; xargs cat < list`.
                OccurrenceKind::ResourceInteraction { operation, .. } => {
                    origin = Origin::Other;
                    let read = operation.as_str() == "filesystem.read";
                    pending.extend(self.sources(&node.id, |reason| match reason {
                        CausalReason::ResourceTransfer => true,
                        CausalReason::ResourceTransition => read,
                        CausalReason::ValueDependency => !read,
                        _ => false,
                    }));
                }
                _ => pending.extend(self.value_sources(&node.id)),
            }
        }
        origin
    }

    /// The lines a listing may print for the key: its whole path, or any end
    /// of it below the folder the listing started in.
    fn printed_spellings(&self) -> Vec<String> {
        self.spellings
            .iter()
            .flat_map(|path| {
                let path = path.path.as_str();
                path.match_indices('/')
                    .map(|(at, _)| &path[at + 1..])
                    .flat_map(|below| {
                        [
                            below.to_owned(),
                            format!("./{below}"),
                            format!("../{below}"),
                        ]
                    })
                    .chain([path.to_owned()])
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    fn value_sources(&self, id: &OccurrenceId) -> Vec<&'v OccurrenceNode> {
        self.sources(id, |reason| {
            matches!(
                reason,
                CausalReason::ValueDependency | CausalReason::Containment | CausalReason::Alias
            )
        })
    }

    fn sources(
        &self,
        id: &OccurrenceId,
        follows: impl Fn(CausalReason) -> bool,
    ) -> Vec<&'v OccurrenceNode> {
        self.view
            .incoming_edges(id)
            .filter(|edge| follows(edge.reason))
            .filter_map(|edge| self.view.causal_node(&edge.from))
            .collect()
    }
}

fn host_read(effect: &Effect) -> bool {
    effect.realm.is_host() && effect.operation.as_str() == "filesystem.read"
}

fn recursive(effect: &Effect) -> bool {
    effect.attributes.get("recursive") == Some(&effinterp_proto::AttrValue::Bool(true))
}

/// What follows the folder `start` in `path`: empty for `start` itself, and
/// `None` for a path outside it.
fn path_below<'a>(path: &'a str, start: &str, identity: PathIdentity) -> Option<&'a str> {
    let below = identity.strip_prefix(path, start.trim_end_matches(['/', '\\']))?;
    let relative = below.trim_start_matches(['/', '\\']);
    (below.is_empty() || relative.len() < below.len()).then_some(relative)
}
