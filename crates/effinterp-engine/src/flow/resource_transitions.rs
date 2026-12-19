use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use effinterp_proto::{
    AttrValue, CausalAssurance, CausalReason, Effect, ExecutionGraph, Modality, ObservationOutcome,
    OccurrenceId, PathKind, ProvenanceNode, ResourceExpr, UNNAMED_DOWNLOAD_DIRECTORY,
    UNNAMED_DOWNLOAD_NAME_GLOBS, UNNAMED_DOWNLOAD_RECURSIVE, UNNAMED_DOWNLOAD_REJECT_GLOBS,
};

use crate::resource_transfer::{TransferBinding, condition_requires_short_circuit_success};

use super::causal_graph::{CausalGraphBuilder, causal_edge_condition, causal_edge_modality};
use super::{BindEnd, FlowStage, effect_fs_path, fs_path_contains};

/// Resource transitions preserve the possible latest state on each branch, plus overlapping writes for filesystem reads.
#[allow(clippy::too_many_arguments)]
pub(super) fn add_resource_transitions(
    graph: &mut CausalGraphBuilder<'_>,
    effects: &[Effect],
    provenance: &[ProvenanceNode],
    execution_graph: &ExecutionGraph,
    effect_nodes: &[Option<OccurrenceId>],
    transfer_bindings: &[TransferBinding],
    stages: &[FlowStage],
    budget: &crate::nest::Budget,
    path_platform: effinterp_proto::PathPlatform,
) {
    // The extraction or file execution's own bindings identify its input,
    // including reads made by frontends as well as by command models. Earlier
    // reads of the same file participate in the same initial-absence rule.
    let unestablished_identity = crate::exec::unestablished_identity_effects(provenance, effects);
    let mut selected_paths = BTreeMap::new();
    let mut direct_execution_paths = BTreeSet::new();
    // Inputs named by one path segment Nah cannot read, keyed by their
    // directory: no name or presence check can exclude them.
    let mut unread_entries = Vec::new();
    if effects
        .iter()
        .any(|effect| unnamed_download_directory(effect).is_some())
    {
        for (from, to) in stages
            .iter()
            .flat_map(|stage| stage.bindings.iter())
            .filter_map(|binding| match (&binding.from, &binding.to) {
                (BindEnd::Effect(from), BindEnd::Effect(to)) => Some((*from, *to)),
                _ => None,
            })
            .chain(
                transfer_bindings
                    .iter()
                    .map(|binding| (binding.source, binding.destination)),
            )
        {
            let (Some(input), Some(output)) =
                (effects.get(from as usize), effects.get(to as usize))
            else {
                continue;
            };
            let file_execution = output.operation.as_str() == "process.code_execution"
                && output.attributes.get("source") == Some(&AttrValue::String("file".into()));
            if input.operation.as_str() == "filesystem.read"
                && input.realm.is_host()
                && (file_execution
                    || output
                        .attributes
                        .get(crate::models::common::ARCHIVE_MEMBERS)
                        == Some(&AttrValue::Bool(true)))
                && let Some((path, key)) =
                    effect_fs_path(input).zip(resource_transition_key(input, path_platform))
            {
                selected_paths.insert(path, key);
                if file_execution {
                    direct_execution_paths.insert(path);
                }
            } else if input.operation.as_str() == "filesystem.read"
                && input.realm.is_host()
                && (file_execution
                    || output
                        .attributes
                        .get(crate::models::common::ARCHIVE_MEMBERS)
                        == Some(&AttrValue::Bool(true)))
                && let Some((directory, key)) = input
                    .resource
                    .unread_entry_directory()
                    .zip(resource_transition_key(input, path_platform))
            {
                unread_entries.push((directory, key));
            }
        }
    }
    let reads_selected_path = |effect: &Effect| {
        effect.operation.as_str() == "filesystem.read"
            && effect.realm.is_host()
            && effect_fs_path(effect).is_some_and(|path| selected_paths.contains_key(path))
    };
    // Ordered state transitions per resource. The frontier holds the
    // occurrences that can still be the most recent state of the resource;
    // branch arms are walked as a structured stack so an arm's occurrences
    // never chain into a sibling arm, and a construct whose arms cover every
    // path retires the state that preceded it.
    let mut frontiers: BTreeMap<String, ResourceFrontier> = BTreeMap::new();
    for (index, effect) in effects.iter().enumerate() {
        let unnamed = unnamed_download_directory(effect)
            .filter(|_| effect.operation.as_str() == "filesystem.write" && effect.realm.is_host());
        if let Some(directory) = unnamed {
            let recursive =
                effect.attributes.get(UNNAMED_DOWNLOAD_RECURSIVE) == Some(&AttrValue::Bool(true));
            let branch = causal_branch_path(effect.condition.as_ref());
            for (&path, key) in &selected_paths {
                let in_directory = if recursive {
                    fs_path_contains(directory, path)
                } else {
                    path.rsplit_once('/')
                        .is_some_and(|(parent, _)| parent == directory.trim_end_matches('/'))
                };
                // Initial absence, directory and filename constraints make
                // this file a possible name of the unnamed download. Add the
                // writer to the same resource frontier as named writes: reads,
                // replacements and branch arms then use the existing state
                // transition logic. A refusal is not absence.
                if in_directory
                    && unnamed_download_matches_name(
                        effect,
                        path.rsplit('/').next().unwrap_or(path),
                    )
                    && matches!(budget.observe_initial_path(path), ObservationOutcome::Path(fact) if fact.kind == PathKind::Missing)
                {
                    let frontier = frontiers.entry(key.clone()).or_default();
                    frontier.enter(&branch);
                    frontier.current.push(index);
                }
            }
            // A name Nah cannot read may be the one the download chose.
            for (entry_directory, key) in &unread_entries {
                let in_directory = *entry_directory == directory.trim_end_matches('/')
                    || recursive && fs_path_contains(directory, entry_directory);
                if in_directory {
                    let frontier = frontiers.entry(key.clone()).or_default();
                    frontier.enter(&branch);
                    frontier.current.push(index);
                }
            }
            // A guessed URL basename is not an established filename.
            // Do not insert it again as a concrete replacement, including
            // when the observation said the file already exists.
            if effect_fs_path(effect).is_some_and(|path| selected_paths.contains_key(path)) {
                continue;
            }
        }
        let key = resource_transition_key(effect, path_platform);
        let mut selected_keys = Vec::new();
        // A later extraction already has a modeled source for the files it
        // supplies. Put that replacement into the same selected-file frontier
        // rather than independently crediting an earlier unnamed download
        // for a script the extraction may have left there.
        if effect.realm.is_host()
            && effect.operation.as_str() == "filesystem.write"
            && effect
                .attributes
                .get(crate::models::common::ARCHIVE_MEMBERS)
                == Some(&AttrValue::Bool(true))
        {
            for &path in &direct_execution_paths {
                let selected_key = &selected_paths[path];
                if frontiers.contains_key(selected_key)
                    && key.as_ref() != Some(selected_key)
                    && archive_write_reaches_selected_path(effect, path)
                {
                    selected_keys.push(selected_key.clone());
                }
            }
        }
        for key in key.into_iter().chain(selected_keys) {
            let frontier = frontiers.entry(key).or_default();
            frontier.enter(&causal_branch_path(effect.condition.as_ref()));
            // A change by a program whose launch did not establish it says
            // nothing of what the program did to the resource: it joins the
            // states that may hold, and no earlier one ends there.
            if unestablished_identity[index] && effect.operation.as_str() != "filesystem.read" {
                frontier.current.push(index);
                continue;
            }
            for previous in std::mem::replace(&mut frontier.current, vec![index]) {
                let previous_effect = &effects[previous];
                let exact_stored_read = unnamed_download_directory(previous_effect).is_none()
                    && previous_effect.operation.as_str() == "filesystem.write"
                    && effect.operation.as_str() == "filesystem.read"
                    && previous_effect.realm == effect.realm
                    && effect_comparison_path(previous_effect, path_platform)
                        .zip(effect_comparison_path(effect, path_platform))
                        .is_some_and(|(written, read)| written == read)
                    && transfer_bindings.iter().any(|binding| {
                        binding.destination as usize == previous
                            && binding.assurance == CausalAssurance::Exact
                    })
                    && execution_graph
                        .nodes
                        .get(previous_effect.execution.0 as usize)
                        .and_then(|execution| execution.source_span)
                        .is_some_and(|span| {
                            condition_requires_short_circuit_success(
                                effect.condition.as_ref(),
                                span,
                            )
                        })
                    && !effects[previous + 1..index].iter().any(|candidate| {
                        if candidate.realm != effect.realm
                            || !matches!(
                                candidate.operation.as_str(),
                                "filesystem.create"
                                    | "filesystem.delete"
                                    | "filesystem.move"
                                    | "filesystem.write"
                            )
                        {
                            return false;
                        }
                        let Some(written) = effect_comparison_path(previous_effect, path_platform)
                        else {
                            return true;
                        };
                        effect_comparison_path(candidate, path_platform).is_none_or(|path| {
                            path == written
                                || fs_path_contains(&path, &written)
                                || fs_path_contains(&written, &path)
                        })
                    });
                graph.add_causal_edge(
                    effect_nodes.get(previous).and_then(Option::as_ref),
                    effect_nodes.get(index).and_then(Option::as_ref),
                    CausalReason::ResourceTransition,
                    if exact_stored_read {
                        CausalAssurance::Exact
                    } else {
                        CausalAssurance::Conservative
                    },
                    match (&effects[previous].resource, &effect.resource) {
                        (
                            ResourceExpr::Concrete { identity: previous },
                            ResourceExpr::Concrete { identity: current },
                        ) if effinterp_proto::compare_scoped_identity(previous, current)
                            == Some(effinterp_proto::ScopeMatch::Possible) =>
                        {
                            Modality::May
                        }
                        _ => causal_edge_modality(effects[previous].modality, effect.modality),
                    },
                    causal_edge_condition(
                        effects[previous].condition.as_ref(),
                        effect.condition.as_ref(),
                    ),
                    effect.provenance.clone(),
                );
            }
        }
    }

    // A directory read sees what an earlier write put inside it, so a write
    // under a directory transitions that directory's state too. Paths are
    // compared lexically and only a concrete descendant counts; of a
    // symbolic resource only a bound shell path is compared, by its text and
    // only with other bound shell paths. A read of a path an earlier pattern
    // write may have written, such as a member an extraction put under its
    // target, sees that write too.
    let mut written_paths: BTreeMap<Cow<'_, str>, Vec<usize>> = BTreeMap::new();
    let mut written_patterns: Vec<(usize, Cow<'_, str>)> = Vec::new();
    let mut archive_subtrees: BTreeMap<Cow<'_, str>, Vec<usize>> = BTreeMap::new();
    let mut unnamed_writes: Vec<usize> = Vec::new();
    for (index, effect) in effects.iter().enumerate() {
        let pattern = match &effect.resource {
            ResourceExpr::Pattern {
                pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
            } => Some(effinterp_proto::path_comparison_text(glob, path_platform)),
            resource => resource
                .bound_shell_path_glob(path_platform)
                .map(Cow::Owned),
        };
        // A glob read, such as `dpkg-deb -x curl_*.deb`, reads whatever an
        // earlier write may have put at a path it matches: a named file, a
        // pattern write's entries, or the file an unnamed download names.
        if effect.operation.0 == "filesystem.read"
            && let Some(glob) = &pattern
        {
            let writers = written_patterns
                .iter()
                .filter(|(_, written)| effinterp_proto::globs_may_overlap(written, glob))
                .map(|(writer, _)| *writer)
                .chain(
                    written_paths
                        .iter()
                        .filter(|(path, _)| effinterp_proto::glob_match(glob, path).unwrap_or(true))
                        .flat_map(|(_, writers)| writers.iter().copied()),
                )
                .chain(
                    unnamed_writes
                        .iter()
                        .copied()
                        .filter(|writer| unnamed_download_may_supply(&effects[*writer], glob)),
                )
                .collect::<BTreeSet<_>>();
            for writer in writers {
                if effects[writer].realm != effect.realm {
                    continue;
                }
                graph.add_causal_edge(
                    effect_nodes.get(writer).and_then(Option::as_ref),
                    effect_nodes.get(index).and_then(Option::as_ref),
                    CausalReason::ResourceTransition,
                    CausalAssurance::Conservative,
                    Modality::May,
                    causal_edge_condition(
                        effects[writer].condition.as_ref(),
                        effect.condition.as_ref(),
                    ),
                    effect.provenance.clone(),
                );
            }
            continue;
        }
        if effect.operation.0 == "filesystem.write" && unnamed_download_directory(effect).is_some()
        {
            unnamed_writes.push(index);
        }
        if effect.operation.0 == "filesystem.write"
            && let Some(glob) = pattern
        {
            // A named-member extraction states the writes within its output
            // directory individually. The aggregate write supplies no bytes.
            if effect.attributes.get(crate::models::common::MEMBERS_STATED)
                != Some(&AttrValue::Bool(true))
            {
                written_patterns.push((index, glob));
            }
            continue;
        }
        let Some(path) = effect_comparison_path(effect, path_platform) else {
            continue;
        };
        let path_text = path.as_ref();
        let selected_path = reads_selected_path(effect);
        if effect.operation.0 == "filesystem.read" {
            let matching_patterns = written_patterns.iter().filter_map(|(writer, glob)| {
                effinterp_proto::glob_match(glob, path_text)
                    .unwrap_or(true)
                    .then_some(writer)
            });
            let matching_subtrees = path_text
                .match_indices('/')
                .filter_map(|(end, _)| archive_subtrees.get(&path_text[..end]))
                .flatten();
            for writer in matching_patterns.chain(matching_subtrees) {
                if effects[*writer].realm != effect.realm {
                    continue;
                }
                if selected_path && unnamed_download_directory(&effects[*writer]).is_some() {
                    continue;
                }
                graph.add_causal_edge(
                    effect_nodes.get(*writer).and_then(Option::as_ref),
                    effect_nodes.get(index).and_then(Option::as_ref),
                    CausalReason::ResourceTransition,
                    CausalAssurance::Conservative,
                    Modality::May,
                    causal_edge_condition(
                        effects[*writer].condition.as_ref(),
                        effect.condition.as_ref(),
                    ),
                    effect.provenance.clone(),
                );
            }
            let prefix = path_text.strip_suffix('/').unwrap_or(path_text);
            for (member, writers) in written_paths.range::<str, _>((
                std::ops::Bound::Included(path_text),
                std::ops::Bound::Unbounded,
            )) {
                if !member.starts_with(prefix) {
                    break;
                }
                if !fs_path_contains(path_text, member) {
                    continue;
                }
                for writer in writers {
                    if effects[*writer].realm != effect.realm {
                        continue;
                    }
                    if selected_path && unnamed_download_directory(&effects[*writer]).is_some() {
                        continue;
                    }
                    graph.add_causal_edge(
                        effect_nodes.get(*writer).and_then(Option::as_ref),
                        effect_nodes.get(index).and_then(Option::as_ref),
                        CausalReason::ResourceTransition,
                        CausalAssurance::Conservative,
                        Modality::May,
                        causal_edge_condition(
                            effects[*writer].condition.as_ref(),
                            effect.condition.as_ref(),
                        ),
                        effect.provenance.clone(),
                    );
                }
            }
        }
        if matches!(
            effect.operation.0.as_str(),
            "filesystem.write" | "filesystem.create"
        ) {
            written_paths.entry(path.clone()).or_default().push(index);
        }
        if effect.operation.0 == "filesystem.write"
            && effect
                .attributes
                .get(crate::models::common::ARCHIVE_MEMBERS)
                == Some(&AttrValue::Bool(true))
            && effect.attributes.get("recursive") == Some(&AttrValue::Bool(true))
        {
            archive_subtrees.entry(path).or_default().push(index);
        }
    }
    add_unwalked_spelling_transitions(graph, effects, effect_nodes);
}

/// A read of an unwalked spelling ([`effinterp_proto::UNWALKED_SPELLING`])
/// sees every earlier write of that spelling, or of a pattern beneath it,
/// made from the same working directory with no link change between: the
/// path is unresolved, but both name one file wherever it is. These writes
/// only add edges and never supersede one another, so the spelling can make
/// a route that serves a danger and never removes one an excuse rests on.
fn add_unwalked_spelling_transitions(
    graph: &mut CausalGraphBuilder<'_>,
    effects: &[Effect],
    effect_nodes: &[Option<OccurrenceId>],
) {
    let mut writes: Vec<usize> = Vec::new();
    for (index, effect) in effects.iter().enumerate() {
        match effect.operation.as_str() {
            "filesystem.write"
                if effect
                    .attributes
                    .contains_key(effinterp_proto::UNWALKED_SPELLING) =>
            {
                writes.push(index);
            }
            "filesystem.read" => {
                let Some(read) = effect.resource.unwalked_path_text(&effect.attributes) else {
                    continue;
                };
                for writer in &writes {
                    let written = &effects[*writer];
                    let reaches = written
                        .resource
                        .unwalked_write_reaches(&written.attributes, read);
                    if !reaches || effects[*writer].realm != effect.realm {
                        continue;
                    }
                    graph.add_causal_edge(
                        effect_nodes.get(*writer).and_then(Option::as_ref),
                        effect_nodes.get(index).and_then(Option::as_ref),
                        CausalReason::ResourceTransition,
                        CausalAssurance::Conservative,
                        Modality::May,
                        causal_edge_condition(
                            effects[*writer].condition.as_ref(),
                            effect.condition.as_ref(),
                        ),
                        effect.provenance.clone(),
                    );
                }
            }
            _ => {}
        }
    }
}

// Match the same archive-member outputs that emit overlapping read
// transitions below. Named members have their own concrete writes.
fn archive_write_reaches_selected_path(effect: &Effect, path: &str) -> bool {
    match &effect.resource {
        ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
        } => {
            effect.attributes.get(crate::models::common::MEMBERS_STATED)
                != Some(&AttrValue::Bool(true))
                && effinterp_proto::glob_match(glob, path).unwrap_or(true)
        }
        _ => {
            effect.attributes.get("recursive") == Some(&AttrValue::Bool(true))
                && effect_fs_path(effect).is_some_and(|directory| fs_path_contains(directory, path))
        }
    }
}

/// Whether the unnamed download `effect` may store the file a read of
/// `glob` reads: a name it may choose in its directory (or below it, when
/// recursive) that the glob may match.
fn unnamed_download_may_supply(effect: &Effect, glob: &str) -> bool {
    let Some(directory) = unnamed_download_directory(effect) else {
        return false;
    };
    let directory = directory.trim_end_matches('/');
    if effect.attributes.get(UNNAMED_DOWNLOAD_RECURSIVE) == Some(&AttrValue::Bool(true)) {
        return effinterp_proto::globs_may_overlap(glob, &format!("{directory}/**"));
    }
    let Some((parent, name)) = glob.rsplit_once('/') else {
        return false;
    };
    let names_overlap = |value: &AttrValue| match value {
        AttrValue::String(allowed) => effinterp_proto::globs_may_overlap(name, allowed),
        _ => true,
    };
    effinterp_proto::globs_may_overlap(parent, directory)
        && match effect.attributes.get(UNNAMED_DOWNLOAD_NAME_GLOBS) {
            Some(AttrValue::List(allowed)) => allowed.iter().any(names_overlap),
            Some(allowed) => names_overlap(allowed),
            None => true,
        }
}

fn unnamed_download_directory(effect: &Effect) -> Option<&str> {
    match effect.attributes.get(UNNAMED_DOWNLOAD_DIRECTORY) {
        Some(AttrValue::String(directory)) => Some(directory),
        _ => None,
    }
}

/// A constrained downloader cannot supply a name its selection excludes.
/// Unresolved patterns do not establish exclusion.
fn unnamed_download_matches_name(effect: &Effect, name: &str) -> bool {
    let matches = |value: &AttrValue| match value {
        AttrValue::String(pattern) => effinterp_proto::glob_match(pattern, name),
        _ => Err(effinterp_proto::MatchReason::InvalidInput),
    };
    let allowed = match effect.attributes.get(UNNAMED_DOWNLOAD_NAME_GLOBS) {
        Some(AttrValue::List(patterns)) => patterns
            .iter()
            .any(|pattern| matches(pattern).unwrap_or(true)),
        Some(pattern) => matches(pattern).unwrap_or(true),
        None => true,
    };
    let rejected = match effect.attributes.get(UNNAMED_DOWNLOAD_REJECT_GLOBS) {
        Some(AttrValue::List(patterns)) => {
            patterns.iter().any(|pattern| matches(pattern) == Ok(true))
        }
        Some(pattern) => matches(pattern) == Ok(true),
        None => false,
    };
    allowed && !rejected
}

/// One branch arm an effect sits in: how deeply the construct nests, which
/// construct it is, which arm, and how many arms the construct has.
pub(super) struct CausalBranch {
    pub(super) group: String,
    pub(super) arm: usize,
    arms: usize,
}

/// Only conjunctively selected arms constrain the resource frontier.
pub(super) fn causal_branch_path(
    condition: Option<&effinterp_proto::Condition>,
) -> Vec<CausalBranch> {
    fn collect<'a>(
        condition: &'a effinterp_proto::Condition,
        atoms: &mut Vec<&'a effinterp_proto::ConditionAtom>,
    ) {
        match condition {
            effinterp_proto::Condition::Atom { atom } => atoms.push(atom),
            effinterp_proto::Condition::All { conditions } => {
                for condition in conditions {
                    collect(condition, atoms);
                }
            }
            _ => (),
        }
    }
    let mut atoms = Vec::new();
    if let Some(condition) = condition {
        collect(condition, &mut atoms);
    }
    atoms.sort_by_key(|atom| {
        (
            atom.origin.span.start,
            std::cmp::Reverse(atom.origin.span.end),
        )
    });

    atoms
        .into_iter()
        .map(|atom| CausalBranch {
            group: effinterp_proto::stable_hash("effinterp/condition-branch/v1", &atom.origin),
            arm: atom.arm as usize,
            arms: if atom.exhaustive {
                atom.arms as usize
            } else {
                atom.arms as usize + 1
            },
        })
        .collect()
}

/// The occurrences that may hold the current state of one resource, tracked
/// across the branch constructs the effects sit in.
#[derive(Default)]
struct ResourceFrontier {
    current: Vec<usize>,
    open: Vec<OpenBranch>,
}

/// A branch construct the walk is inside: the state it was entered with, the
/// arm being walked, and the states the arms walked so far ended in.
struct OpenBranch {
    group: String,
    arm: usize,
    arms: usize,
    walked: usize,
    entry: Vec<usize>,
    exits: Vec<usize>,
}

impl ResourceFrontier {
    /// Move to `path`, leaving the constructs the next occurrence is no
    /// longer inside and entering the ones it is.
    fn enter(&mut self, path: &[CausalBranch]) {
        let mut depth = 0;
        while depth < self.open.len()
            && depth < path.len()
            && self.open[depth].group == path[depth].group
        {
            depth += 1;
        }
        while self.open.len() > depth {
            self.leave();
        }
        // A sibling arm of the innermost construct still open: the arm just
        // walked ends here, and the next one starts from the entry state.
        if let Some(frame) = self.open.last_mut()
            && frame.arm != path[depth - 1].arm
        {
            frame.exits.append(&mut self.current);
            frame.arm = path[depth - 1].arm;
            frame.walked += 1;
            self.current = frame.entry.clone();
        }
        for branch in &path[depth..] {
            self.open.push(OpenBranch {
                group: branch.group.clone(),
                arm: branch.arm,
                arms: branch.arms,
                walked: 1,
                entry: self.current.clone(),
                exits: Vec::new(),
            });
        }
    }

    /// Leave the innermost construct: afterwards the state is whatever any of
    /// its arms left behind. Arms that touched the resource nowhere leave the
    /// entry state in place, so it survives too.
    fn leave(&mut self) {
        let Some(mut frame) = self.open.pop() else {
            return;
        };
        frame.exits.append(&mut self.current);
        if frame.walked < frame.arms {
            frame.exits.extend(frame.entry);
        }
        frame.exits.sort_unstable();
        frame.exits.dedup();
        self.current = frame.exits;
    }
}

/// Symbolic resource transitions stay within their execution; concrete identity uses realm and domain.
pub(super) fn resource_transition_key(
    effect: &Effect,
    path_platform: effinterp_proto::PathPlatform,
) -> Option<String> {
    fn has_single_resource_expression(resource: &ResourceExpr) -> bool {
        match resource {
            ResourceExpr::Concrete { .. } => true,
            ResourceExpr::Literal { .. }
            | ResourceExpr::Parameter { .. }
            | ResourceExpr::Environment { .. } => true,
            ResourceExpr::Property { base, .. } => has_single_resource_expression(base),
            ResourceExpr::Join { parts } => {
                !parts.is_empty() && parts.iter().all(has_single_resource_expression)
            }
            ResourceExpr::Union { .. }
            | ResourceExpr::Pattern { .. }
            | ResourceExpr::Unresolved { .. } => false,
        }
    }

    has_single_resource_expression(&effect.resource).then(|| {
        let execution = (!matches!(effect.resource, ResourceExpr::Concrete { .. })
            && !effect.resource.is_bound_shell_path())
        .then_some(effect.execution.0);
        let resource = effect_comparison_path(effect, path_platform).map_or_else(
            || {
                effinterp_proto::canonical_json(&effinterp_proto::namespace_resource(
                    &effect.resource,
                ))
            },
            |path| effinterp_proto::canonical_json(&path),
        );
        format!(
            "{}\u{1}{}\u{1}{}\u{1}{}",
            effinterp_proto::canonical_json(&effect.realm),
            effect.operation.domain(),
            effinterp_proto::canonical_json(&execution),
            resource,
        )
    })
}

fn effect_comparison_path<'a>(
    effect: &'a Effect,
    path_platform: effinterp_proto::PathPlatform,
) -> Option<Cow<'a, str>> {
    effect_fs_path(effect)
        .map(|path| effinterp_proto::path_comparison_text(path, path_platform))
        .or_else(|| {
            effect
                .resource
                .bound_shell_path_text(path_platform)
                .map(Cow::Owned)
        })
}
