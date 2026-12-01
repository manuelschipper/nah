use std::borrow::Cow;

use effinterp_proto::{
    AttrValue, CausalEdge, CausalReason, OccurrenceId, OccurrenceKind, OccurrenceNode,
    ResourceExpr, ResourceIdentity,
};

use crate::evaluate::{Evaluator, success_path};
use crate::query::{Refusal, Truth};

use super::{occurrence_attribute, occurrence_operation};

impl Evaluator<'_> {
    /// A resource state transition can carry bytes only where the earlier
    /// state still reaches the later occurrence in the same realm.
    pub(super) fn resource_transition_carries_state(&self, edge: &CausalEdge) -> bool {
        let key = std::ptr::from_ref(edge);
        if let Some(known) = self.state_transitions.borrow().get(&key) {
            return *known;
        }
        let carries = self.carries_state(edge);
        self.state_transitions.borrow_mut().insert(key, carries);
        carries
    }

    fn carries_state(&self, edge: &CausalEdge) -> bool {
        let Some(from) = self.nodes.get(&edge.from) else {
            return false;
        };
        let Some(to) = self.nodes.get(&edge.to) else {
            return false;
        };
        if from.realm != to.realm
            || occurrence_operation(from) == Some("filesystem.delete")
            || occurrence_operation(to) == Some("filesystem.write")
        {
            return false;
        }
        // A read that follows links takes what they lead to, not the state
        // of the path it names; a later read that does not read through them
        // finds only the links.
        if occurrence_operation(from) == Some("filesystem.read")
            && occurrence_operation(to) == Some("filesystem.read")
            && occurrence_attribute(from, "follow_links") == Some(&AttrValue::Bool(true))
            && !reads_through_links(to)
        {
            return false;
        }
        let edges_from = |id| self.edges_from.get(id).into_iter().flatten();
        let unnamed_download =
            occurrence_attribute(from, effinterp_proto::UNNAMED_DOWNLOAD_DIRECTORY).is_some();
        let superseded = edges_from(&edge.from).any(|intermediate| {
            intermediate.to != edge.to
                && intermediate.reason == CausalReason::ResourceTransition
                && matches!(self.byte_edge_condition(intermediate), Ok(Truth::True))
                && self
                    .nodes
                    .get(&intermediate.to)
                    .is_some_and(|node| occurrence_operation(node) == Some("filesystem.write"))
                && self.replacement_reaches_read(&intermediate.to, &edge.to, unnamed_download)
        });
        if superseded {
            return false;
        }
        // The engine establishes possible identity for an unnamed download
        // using the selected file's initial absence, output directory and
        // filename constraints, or an input name it cannot read in that
        // directory. Do not require a concrete writer pathname.
        if occurrence_operation(from) == Some("filesystem.write")
            && occurrence_operation(to) == Some("filesystem.read")
            && unnamed_download
            && (occurrence_fs_path(to).is_some()
                || occurrence_resource(to)
                    .and_then(ResourceExpr::unread_entry_directory)
                    .is_some())
        {
            return true;
        }
        // A bound shell path compares like a pathname, by its text, and only
        // with another bound shell path.
        match (occurrence_path_text(from), occurrence_path_text(to)) {
            (Some(written), Some(read)) => {
                written == read
                    || path_is_descendant(&written, &read)
                    || occurrence_attribute(from, "archive_members") == Some(&AttrValue::Bool(true))
                        && occurrence_attribute(from, "recursive") == Some(&AttrValue::Bool(true))
                        && path_is_descendant(&read, &written)
            }
            // A write to a path pattern, such as an extraction's target tree,
            // may have written any path it matches.
            (None, Some(to)) => match occurrence_resource(from) {
                Some(ResourceExpr::Pattern {
                    pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
                }) => effinterp_proto::glob_match(glob, &to).unwrap_or(true),
                Some(resource) => resource
                    .bound_shell_path_glob()
                    .is_some_and(|glob| effinterp_proto::glob_match(&glob, &to).unwrap_or(true)),
                None => false,
            },
            // Two readings of one entry whose name Nah cannot read.
            (None, None) => occurrence_resource(from)
                .filter(|resource| resource.unread_entry_directory().is_some())
                .is_some_and(|resource| Some(resource) == occurrence_resource(to)),
            (Some(_), None) => false,
        }
    }

    fn byte_edge_condition(&self, edge: &CausalEdge) -> Result<Truth, Refusal> {
        success_path(edge.condition.as_ref(), self.limits)
    }

    /// An unnamed write can enter the concrete frontier before several
    /// modeled occurrences of a single replacement (for example alternative
    /// readings of the same archive writer). Follow those duplicate writes
    /// for the existing supersession check, not unrelated executions.
    fn replacement_reaches_read(
        &self,
        replacement: &OccurrenceId,
        read: &OccurrenceId,
        unnamed_download: bool,
    ) -> bool {
        let success_transition = |edge: &CausalEdge| {
            edge.reason == CausalReason::ResourceTransition
                && matches!(self.byte_edge_condition(edge), Ok(Truth::True))
        };
        if !unnamed_download {
            return self
                .edges_from
                .get(replacement)
                .into_iter()
                .flatten()
                .any(|edge| &edge.to == read && success_transition(edge));
        }
        let Some(first) = self.nodes.get(replacement) else {
            return false;
        };
        let mut pending = vec![replacement];
        let mut seen = std::collections::BTreeSet::new();
        while let Some(id) = pending.pop() {
            if !seen.insert(id) {
                continue;
            }
            for edge in self.edges_from.get(id).into_iter().flatten() {
                if !success_transition(edge) {
                    continue;
                }
                if &edge.to == read {
                    return true;
                }
                if self.nodes.get(&edge.to).is_some_and(|node| {
                    occurrence_operation(node) == Some("filesystem.write")
                        && node.execution == first.execution
                        && node.realm == first.realm
                        && occurrence_fs_path(node) == occurrence_fs_path(first)
                }) {
                    pending.push(&edge.to);
                }
            }
        }
        false
    }
}

/// Whether a read opens what the links it meets lead to: its model says it
/// follows links, or, when the model says nothing, it is a content read that
/// does not recurse, which opens each entry it names. Keep this identical to
/// `reads_through_links` in nah-effinterp's `observation_request.rs`.
fn reads_through_links(node: &OccurrenceNode) -> bool {
    match occurrence_attribute(node, "follow_links") {
        Some(AttrValue::Bool(follows)) => *follows,
        _ => {
            occurrence_attribute(node, "access_purpose")
                == Some(&AttrValue::String("program_input".into()))
                && occurrence_attribute(node, "recursive") != Some(&AttrValue::Bool(true))
        }
    }
}

fn occurrence_path_text(node: &OccurrenceNode) -> Option<Cow<'_, str>> {
    occurrence_fs_path(node).map(Cow::Borrowed).or_else(|| {
        occurrence_resource(node)?
            .bound_shell_path_text()
            .map(Cow::Owned)
    })
}

fn occurrence_resource(node: &OccurrenceNode) -> Option<&ResourceExpr> {
    match &node.occurrence {
        OccurrenceKind::ResourceInteraction { resource, .. } => Some(resource),
        _ => None,
    }
}

fn occurrence_fs_path(node: &OccurrenceNode) -> Option<&str> {
    match &node.occurrence {
        OccurrenceKind::ResourceInteraction {
            resource:
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                },
            ..
        } => Some(path),
        _ => None,
    }
}

fn path_is_descendant(inner: &str, outer: &str) -> bool {
    let inner = inner.replace('\\', "/");
    let outer = outer.replace('\\', "/");
    inner
        .strip_prefix(outer.trim_end_matches('/'))
        .is_some_and(|rest| rest.starts_with('/'))
}
