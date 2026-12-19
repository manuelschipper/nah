//! Which sensitivity labels a selection's content carries, and how they
//! propagate along exact content and alias relations to later reads.

use nah_proto::effects;
use nah_proto::effects::Knowledge::{Known, Unknown};
use nah_proto::observation::Observation;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::content_flow::clone_fact_occurrences;
use super::fact_projection::EffectProjection;
use super::invocation_calls::add_gap;
use super::observed_labels::{ObservedLabels, file_content_labels};
use super::recursive_read_filters::{
    excluded_name_list, excludes_component, file_skipped_by_name_globs, honoured_ignores,
    ignore_rules_stand, ignored_directories_skipped, observed_ignored_entries, observed_unset,
    path_below_observed_root, read_filters_leave_out, skipped_by_archive_filters,
    skipped_by_excluded_names, skipped_by_ignore_files, skipped_by_path_filters,
    skipped_by_search_filters,
};
use super::resource_projection::unconditionally_selects_path;
use nah_proto::labels::sensitivity::NAH_SIGNING_KEY_NAME;
use nah_proto::labels::{Sensitivity, credential_file::CredentialFile};

/// Label each selection's content, propagate the labels along the relations
/// that preserve content, and return the labels the shipped guards read.
pub(super) fn propagate_sensitivity<'a>(
    view: &'a crate::plan_view::PlanView<'a>,
    observation: &'a Observation,
    invocation_cwd: &'a str,
    git_config_credentials: &BTreeMap<String, Option<bool>>,
    native_search_reads_ignore_files: bool,
    graph: &mut effects::EffectGraph,
    effects: &EffectProjection,
) -> ObservedLabels<'a> {
    use effects::{
        CallId, Certainty, Domain, FactId, FactPayload, FilesystemOperation, GapPhase, Reach,
        RelationKind, ResourceId, ResourceKind,
    };
    let plan = view.plan();
    let EffectProjection {
        member_effects,
        effect_resources,
        effect_facts,
        ..
    } = effects;
    // Sensitivity belongs to the selected content. Observed descendants can
    // supply it without claiming that an incomplete scan found a secret file.
    let mut sensitivities = vec![Vec::new(); graph.occurrences.len()];
    let mut selected_sensitivities = Vec::new();
    let mut observed_labels = ObservedLabels {
        view,
        observation,
        invocation_cwd,
        paths: BTreeMap::new(),
        directories: BTreeMap::new(),
        selections: Vec::new(),
        written: BTreeMap::new(),
    };
    let platform = view.authority().platform();
    let content = file_content_labels(observation).filter(|labels| !labels.is_empty());
    let written_content = plan
        .effects
        .iter()
        .filter_map(|effect| {
            let path = file_path(effect)?;
            let format = CredentialFile::at(path, view.path_identity(path))?;
            written_file_label(effect, format).map(|label| (effect.id.clone(), label))
        })
        .collect::<BTreeMap<_, _>>();
    // The runtime's search tool leaves out what ignore files name unless a
    // ripgrep configuration file may turn that off.
    let native_search_ignores = native_search_reads_ignore_files
        && observed_unset(
            observation,
            super::input_selection::RIPGREP_CONFIGURATION_VARIABLE,
        );
    // What each earlier effect copied, for the later reads of the copy.
    let mut copies = Vec::<CopiedContent>::new();
    // The labels each write took as a copy's or a move's destination, by
    // the write's index, for what later staging takes from that file.
    let mut copied_into = BTreeMap::<usize, Vec<nah_proto::labels::Sensitivity>>::new();
    for (index, effect) in plan
        .effects
        .iter()
        .chain(member_effects.iter().map(|(_, effect)| effect))
        .enumerate()
    {
        // The plan lists effects in the order the invocation reaches them; a
        // union's member stands where its owner does.
        let order = if index < plan.effects.len() {
            index
        } else {
            member_effects[index - plan.effects.len()].0
        };
        // An overwrite or delete ends the bytes an earlier copy left at that
        // path, so a later read of it takes none of them; a conditional one
        // ends them only for a read that runs where it ran. A write that
        // keeps the bytes already there (an append, an edit in place) ends
        // nothing. The engine names a copy into a directory as a write of
        // that directory: a write that is itself a copy's destination adds an
        // entry beside the copied ones, which stand. Any other write to the
        // destination replaces a copied file.
        if let effinterp_proto::ResourceExpr::Concrete {
            identity: effinterp_proto::ResourceIdentity::FsPath { path },
        } = &effect.resource
            && matches!(
                effect.operation.as_str(),
                "filesystem.write" | "filesystem.delete"
            )
        {
            let deletes = effect.operation.as_str() == "filesystem.delete";
            let keeps_bytes = !deletes && partial_file_write(effect);
            let copies_into = graph.relations.iter().any(|relation| {
                relation.kind == RelationKind::ContentPreservingTransfer
                    && graph.occurrences[relation.to.0 as usize].fact == Some(effect_facts[index])
            });
            copies.retain_mut(|copy| {
                if copy.written >= order || *copy.realm != effect.realm || keeps_bytes {
                    return true;
                }
                // After a move's success the engine names its destination by
                // the moved entry's identity, the source's path, and carries
                // the move's write in that effect's provenance.
                let through_move = copy.moved
                    && plan.effects[copy.written]
                        .provenance
                        .iter()
                        .all(|reference| effect.provenance.contains(reference));
                if through_move
                    || deletes
                        && nah_proto::labels::lexically_contains(path, copy.destination, platform)
                    || !deletes
                        && !copies_into
                        && nah_proto::labels::lexical_path::same_path(
                            path,
                            copy.destination,
                            platform,
                        )
                {
                    let Some(condition) = &effect.condition else {
                        return false;
                    };
                    if runs_wherever_copied(view, &plan.effects[copy.written], None, condition) {
                        return false;
                    }
                    copy.overwritten.push(condition);
                    return true;
                }
                if effect.condition.is_some() {
                    return true;
                }
                let named = copy.entries.len();
                let destination = copy.destination;
                copy.entries.retain(|entry| {
                    !nah_proto::labels::lexical_path::same_path(
                        &copied_entry_path(destination, entry),
                        path,
                        platform,
                    )
                });
                named == 0 || !copy.entries.is_empty()
            });
        }
        let target = effect_resources[index];
        let Some(labels) = &graph.resources[target.0 as usize].labels else {
            continue;
        };
        let reads = matches!(
            effect.operation.as_str(),
            "filesystem.read" | "filesystem.move"
        );
        let mut labels = labels.clone();
        // Selection applies to the operand's member too. A directory may
        // contain included members even if its own archive entry is omitted.
        let excluded_file = reads
            && file_path(effect).is_some_and(|path| {
                view.observed_path_for(effect, path)
                    .is_some_and(|path| path.kind() == nah_proto::observation::PathKind::File)
            })
            && effinterp_engine::ArchiveReadSelection::from_effect(effect)
                .is_some_and(|selection| selection.skips(""));
        // A link made by the plan names its target even when the initial
        // snapshot cannot establish that target's physical identity.
        if effect.operation.as_str() == "filesystem.read"
            && !excluded_file
            && effect.realm.is_host()
            && labels.sensitivity == Unknown
            && effect.provenance.iter().any(|reference| {
                matches!(
                    plan.provenance.get(reference.0 as usize).map(|node| &node.kind),
                    Some(effinterp_proto::ProvenanceKind::ModelApplication { model })
                        if model == effinterp_engine::FOLLOWED_CREATED_LINK_MODEL
                )
            })
            && let Some(path) = file_path(effect)
            && let Ok(target) = nah_proto::ctx::AbsolutePath::new(platform, path)
        {
            labels.sensitivity = Known(nah_proto::labels::sensitivity::sensitivity(
                path,
                &target,
                view.authority().home(),
                view.path_identity(path),
                false,
            ));
        }
        let mut file_label = None;
        if (content.is_some() || !written_content.is_empty())
            && reads
            && !excluded_file
            && effect.realm.is_host()
            && let Some(path) = file_path(effect)
        {
            let observed = view.observed_path_for(effect, path);
            let follows =
                crate::observation_request::opens_through_links(plan, effect, &effect.resource);
            let recorded = crate::observation_request::effect_path_observation(plan, effect)
                .and_then(|(requested, outcome)| match outcome {
                    effinterp_proto::ObservationOutcome::Path(fact) => Some((requested, fact)),
                    _ => None,
                });
            let is_link = observed
                .is_some_and(|path| path.kind() == nah_proto::observation::PathKind::Symlink)
                || recorded
                    .is_some_and(|(_, fact)| fact.kind == effinterp_proto::PathKind::Symlink);
            if follows || !is_link {
                let lookup = |path: &nah_proto::ctx::AbsolutePath| {
                    content.and_then(|labels| labels.get(path).copied())
                };
                let lookup_spelling = |path: &str| {
                    nah_proto::ctx::AbsolutePath::new(platform, path)
                        .ok()
                        .as_ref()
                        .and_then(lookup)
                };
                let absolute = nah_proto::ctx::AbsolutePath::new(platform, path).ok();
                let identity =
                    |label: &effects::Knowledge<nah_proto::ctx::AbsolutePath>| match label {
                        Known(path) => lookup(path),
                        Unknown => None,
                    };
                let initial = [
                    absolute.as_ref().and_then(lookup),
                    // The engine can put the followed identity in the effect
                    // while the credential format is named by the link.
                    recorded.and_then(|(requested, _)| lookup_spelling(requested)),
                    recorded.and_then(|(_, fact)| lookup_spelling(&fact.entry)),
                    identity(&labels.lexical),
                    follows.then(|| identity(&labels.canonical)).flatten(),
                    observed.and_then(|path| lookup(path.resolved())),
                    observed
                        .filter(|_| follows)
                        .and_then(|path| path.realpath())
                        .and_then(lookup),
                ]
                .into_iter()
                .flatten()
                .max_by_key(|label| *label != Sensitivity::None);
                file_label = selected_file_label(
                    plan,
                    effect,
                    path,
                    initial,
                    &written_content,
                    view.path_identity(path),
                );
                let spelling = crate::annotate::spelled_path(effect)
                    .or(recorded.map(|(requested, _)| requested))
                    .unwrap_or(path);
                // Evidence from one format can establish a secret through a
                // link. It cannot clear the name label of a different format.
                let format_mismatch = CredentialFile::at(spelling, view.path_identity(spelling))
                    .zip(CredentialFile::at(path, view.path_identity(path)))
                    .is_some_and(|(spelled, resolved)| spelled != resolved);
                if file_label.is_some()
                    && !(file_label == Some(Sensitivity::None) && format_mismatch)
                    && matches!(
                        labels.sensitivity,
                        Known(
                            Sensitivity::OtherSensitive
                                | Sensitivity::CredentialSecret
                                | Sensitivity::EnvironmentSecret
                        )
                    )
                    && let Some(absolute) = absolute.as_ref()
                {
                    labels.sensitivity = Known(
                        nah_proto::labels::sensitivity::sensitivity_with_observed_content(
                            spelling,
                            absolute,
                            view.authority().home(),
                            view.path_identity(path),
                        ),
                    );
                }
            }
        }
        if excluded_file {
            labels.sensitivity = Known(Sensitivity::None);
        }
        let mut selected = match labels.sensitivity {
            Known(value) if value != Sensitivity::None => vec![value],
            _ => vec![],
        };
        if let Some(value) = file_label
            && value != Sensitivity::None
            && !selected.contains(&value)
        {
            selected.push(value);
        }
        // What this effect alone reads: through links, or as the copy an
        // earlier effect wrote. Other effects on the same directory do not
        // inherit it.
        let mut through_links = Vec::new();
        // The names of the entries a glob selects that carry a label.
        let mut labeled_entries = BTreeSet::new();
        // The paths, below the tree a recursive read takes, of the entries
        // that carry a label or are links leading to one that does, each
        // with that label. A copy of the tree keeps each under the same
        // relative path, and a copied link still leads to its target.
        let mut tree_entries = Vec::new();
        // The observed root of that tree.
        let mut tree_root = None;
        // This read leaves its tree and every project through a link
        // (`NahLabel::LinkedOutsideTree`).
        let mut linked_outside = false;
        // One listing answers every effect on its path, following links when
        // any of them does. Only an effect that itself reads through a link
        // takes what the link leads to.
        let reads_through_links = crate::observation_request::reads_through_links(effect);
        // A move takes everything under what it names, so its content is the
        // observed entries exactly as a recursive read's is.
        let takes_entries = matches!(
            effect.operation.as_str(),
            "filesystem.read" | "filesystem.move"
        ) && (effect.attributes.get("recursive") == Some(&effinterp_proto::AttrValue::Bool(true))
                || crate::observation_request::subtree_root(&effect.resource).is_some()
                || effect.operation.as_str() == "filesystem.move"
                // A glob's content is the entries it selects, not the
                // directory word that bounds it.
                || matches!(&effect.resource, effinterp_proto::ResourceExpr::Pattern { .. }));
        if takes_entries {
            let observed = crate::observation_request::observation_bound(&effect.resource)
                .and_then(|(path, _)| view.observed_path_for(effect, &path));
            tree_root = observed;
            // The listing leaves out only what this search leaves out too.
            let mut ignored_directories_skipped_too = false;
            let mut unknown_selection = false;
            if let Some(descendants) = observed.and_then(|path| path.descendants()) {
                // The listed entries this read selects, after its filters. A
                // recursive glob takes everything below each entry it matches.
                let mut selected_paths = Vec::new();
                // Parsed once: it is matched against every listed path.
                let recursive_glob = match &effect.resource {
                    effinterp_proto::ResourceExpr::Pattern {
                        pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
                    } if effect.attributes.get("recursive")
                        == Some(&effinterp_proto::AttrValue::Bool(true)) =>
                    {
                        Some(effinterp_proto::FsGlob::new(glob))
                    }
                    _ => None,
                };
                let glob_reaches = |path: &nah_proto::ctx::AbsolutePath| {
                    let Some(glob) = &recursive_glob else {
                        return false;
                    };
                    let bound = observed.map_or(0, |root| {
                        root.resolved().as_str().trim_end_matches('/').len()
                    });
                    let mut entry = path.as_str();
                    loop {
                        if glob.matches(entry) == Ok(true) {
                            break true;
                        }
                        match entry.rfind('/') {
                            Some(end) if end > bound => entry = &entry[..end],
                            _ => break false,
                        }
                    }
                };
                // Each listed path reads its reach once, for both its content
                // label and the gap an unknown selection leaves.
                let reach: HashMap<_, _> = labels
                    .reach
                    .iter()
                    .map(|entry| (entry.identity.as_str(), entry.reach))
                    .collect();
                let mut unselected = observed
                    .map(|root| skipped_by_path_filters(effect, root, descendants.paths()))
                    .unwrap_or_default();
                if let Some(root) = observed {
                    unselected.extend(skipped_by_archive_filters(
                        effect,
                        root,
                        descendants.paths(),
                    ));
                    unselected.extend(skipped_by_search_filters(effect, root, descendants.paths()));
                    // The ignored entries were observed before the invocation
                    // runs, so they stand only while nothing else it does
                    // changes them.
                    if effect.realm.is_host()
                        && let Some(honoured) = honoured_ignores(effect, native_search_ignores)
                        && let effinterp_proto::ResourceExpr::Concrete {
                            identity: effinterp_proto::ResourceIdentity::FsPath { path },
                        } = &effect.resource
                        && let Some(ignored) = observed_ignored_entries(observation, path)
                        && ignore_rules_stand(view, reads_through_links, ignored.rule_files())
                    {
                        unselected.extend(skipped_by_ignore_files(
                            effect,
                            honoured,
                            root,
                            descendants.paths(),
                            ignored,
                        ));
                        ignored_directories_skipped_too = ignored_directories_skipped(
                            effect,
                            honoured,
                            root,
                            descendants.ignored_directories(),
                            ignored,
                        );
                    }
                }
                for path in descendants.paths() {
                    let reached = reach.get(path.as_str()).copied();
                    unknown_selection |= reached == Some(Reach::Unknown);
                    if observed.is_some_and(|root| skipped_by_excluded_names(effect, root, path))
                        || unselected.contains(path)
                        || removed_before(plan, effect, path.as_str(), platform)
                    {
                        continue;
                    }
                    let selects =
                        unconditionally_selects_path(effect, path, view.authority().platform())
                            || reached == Some(Reach::Yes);
                    if selects || glob_reaches(path) {
                        selected_paths.push(path.clone());
                    }
                    if selects {
                        // An entry a link-following listing reached through a
                        // link holds the bytes of the path that link leads
                        // to, whatever the entry's own name says.
                        let followed = reads_through_links
                            .then(|| {
                                crate::annotate::listed_selection::followed_through_links(
                                    descendants.links(),
                                    path.as_str(),
                                )
                            })
                            .flatten()
                            .and_then(|followed| {
                                nah_proto::ctx::AbsolutePath::new(
                                    view.authority().platform(),
                                    followed,
                                )
                                .ok()
                            });
                        let path_labels = |path: &nah_proto::ctx::AbsolutePath| {
                            let identity = view.path_identity(path.as_str());
                            let observed = content.and_then(|labels| labels.get(path).copied());
                            let observed = selected_file_label(
                                plan,
                                effect,
                                path.as_str(),
                                observed,
                                &written_content,
                                identity,
                            );
                            let home = view.authority().home();
                            let named = if observed.is_some() {
                                nah_proto::labels::sensitivity::sensitivity_with_observed_content(
                                    path.as_str(),
                                    path,
                                    home,
                                    identity,
                                )
                            } else {
                                nah_proto::labels::sensitivity::sensitivity(
                                    path.as_str(),
                                    path,
                                    home,
                                    identity,
                                    false,
                                )
                            };
                            [Some(named), observed]
                                .into_iter()
                                .flatten()
                                .filter(|label| *label != Sensitivity::None)
                        };
                        // A search's file name globs decide files alone. The
                        // signing key's label always marks a file; the others
                        // also mark folders, which the search still enters.
                        let opened = !file_skipped_by_name_globs(effect, path);
                        let path_labels = |path: &nah_proto::ctx::AbsolutePath| {
                            path_labels(path)
                                .filter(move |label| opened || *label != Sensitivity::NahSigningKey)
                        };
                        let linked_labels = followed.iter().flat_map(path_labels);
                        let direct_labels = path_labels(path);
                        for (values, found) in [
                            (direct_labels.clone().collect::<Vec<_>>(), &mut selected),
                            (
                                linked_labels.clone().collect::<Vec<_>>(),
                                &mut through_links,
                            ),
                        ] {
                            for value in values {
                                labeled_entries.insert(entry_name(path.as_str()).to_owned());
                                if !found.contains(&value) {
                                    found.push(value);
                                }
                            }
                        }
                        if let Some(below) =
                            observed.and_then(|root| path_below_observed_root(root, path))
                        {
                            tree_entries.extend(
                                direct_labels
                                    .chain(linked_labels)
                                    .map(|value| (value, below.clone().into_owned())),
                            );
                        }
                    }
                }
                // A read that follows links takes in what they lead to, as far
                // as its filters select it. A content search prints the lines
                // its query matches, not the tree.
                if reads_through_links
                    && effect.operation.as_str() == "filesystem.read"
                    && effect.attributes.get("content_filter")
                        != Some(&effinterp_proto::AttrValue::Bool(true))
                    && let Some(root) = observed
                {
                    let roots = view.authority().observed_roots();
                    let trees = std::iter::once(root.resolved())
                        .chain(root.realpath())
                        .chain(roots.iter().map(nah_proto::observation::Root::path))
                        .chain(roots.iter().filter_map(|tree| {
                            view.observed_path(tree.path().as_str())
                                .and_then(|path| path.realpath())
                        }))
                        .map(nah_proto::ctx::AbsolutePath::as_str)
                        .collect::<Vec<_>>();
                    linked_outside = crate::annotate::listed_selection::leaves_tree_through_link(
                        descendants.links(),
                        &selected_paths,
                        root.resolved().as_str(),
                        &trees,
                        platform,
                    );
                }
            }
            // A listed entry the pattern may or may not select, such as one
            // under an extglob group that cannot be enumerated, is unknown
            // content: neither labeled nor shown to be left out.
            if unknown_selection {
                add_gap(
                    graph,
                    CallId(effect.execution.0),
                    Some(Domain::Filesystem),
                    GapPhase::Translation,
                    "pattern-selection-unavailable",
                );
            }
            if observed
                .and_then(|path| path.descendants())
                .is_none_or(|descendants| {
                    !(descendants.complete()
                        || ignored_directories_skipped_too && descendants.complete_beside_ignored())
                })
            {
                // An incomplete scan proves neither secret content nor hard
                // links; it leaves the gap, not a sensitivity label.
                graph.resources[target.0 as usize]
                    .labels
                    .as_mut()
                    .unwrap()
                    .descendants_complete = Known(false);
                labels.descendants_complete = Known(false);
                add_gap(
                    graph,
                    CallId(effect.execution.0),
                    Some(Domain::Filesystem),
                    GapPhase::Observation,
                    "descendant-scan-incomplete",
                );
            }
            // A path a move names is listed without following links, and a
            // reader of the same path reads a second listing that follows
            // them (`plan_observation_request`). A reader the move's listing
            // answers instead, because it comes after the move or the second
            // listing failed, saw none of what an unfollowed link there leads
            // to. A move's own read, its copy half, takes the link as the
            // move does.
            let moves_listing = crate::observation_request::observation_bound(&effect.resource)
                .and_then(|(path, _)| view.observed_path(&path));
            if reads_through_links
                && effect.operation.as_str() == "filesystem.read"
                && observed
                    .zip(moves_listing)
                    .is_some_and(|(read, moved)| std::ptr::eq(read, moved))
                && observed
                    .and_then(|path| path.descendants())
                    .is_some_and(|descendants| descendants.unlisted_entries())
                && !crate::observation_request::stated_by_move(plan, effect)
                && plan.effects.iter().any(|moved| {
                    moved.operation.as_str() == "filesystem.move"
                        && crate::observation_request::observation_bound(&moved.resource)
                            .map(|(path, _)| path)
                            == crate::observation_request::observation_bound(&effect.resource)
                                .map(|(path, _)| path)
                })
            {
                add_gap(
                    graph,
                    CallId(effect.execution.0),
                    Some(Domain::Filesystem),
                    GapPhase::Observation,
                    "descendant-scan-incomplete",
                );
            }
        }
        // A read whose bytes the plan transfers copies what it names, so one
        // of a folder takes the folder's entries although its model states no
        // recursion (`shutil.copytree`, `fs.cpSync`).
        let transfers = || {
            graph.relations.iter().any(|relation| {
                relation.kind == RelationKind::ContentPreservingTransfer
                    && graph.occurrences[relation.from.0 as usize].fact == Some(effect_facts[index])
            })
        };
        let unlisted_signing_key = effect.realm.is_host()
            && takes_unlisted_nah_signing_key(view, effect)
            && (takes_entries || transfers());
        if unlisted_signing_key && !selected.contains(&Sensitivity::NahSigningKey) {
            through_links.push(Sensitivity::NahSigningKey);
        }
        // A repository's configuration carries no label by its path
        // (`labels::sensitivity`): it is a secret source only when the bytes
        // served for it hold a credential. Bytes that were not served prove
        // neither, so that read is a gap rather than a clean one.
        if reads
            && effect.realm.is_host()
            && let effinterp_proto::ResourceExpr::Concrete {
                identity: effinterp_proto::ResourceIdentity::FsPath { path },
            } = &effect.resource
            && (nah_proto::labels::git_config::is_git_config_path(path, platform)
                || git_config_credentials.contains_key(path))
        {
            match git_config_credentials.get(path) {
                Some(Some(true)) => {
                    if !selected.contains(&nah_proto::labels::Sensitivity::OtherSensitive) {
                        selected.push(nah_proto::labels::Sensitivity::OtherSensitive);
                    }
                }
                Some(Some(false)) => {}
                _ => add_gap(
                    graph,
                    CallId(effect.execution.0),
                    Some(Domain::Filesystem),
                    GapPhase::Observation,
                    "observation-unavailable",
                ),
            }
        }
        // A label follows the content: a read that selects the copy an
        // earlier effect wrote reads what that effect read, whatever the
        // copy is named and whether or not this read follows links.
        let mut copied = false;
        if reads && !excluded_file {
            for copy in &copies {
                if copy.written < order
                    && *copy.realm == effect.realm
                    && !copy.overwritten.iter().any(|overwrite| {
                        runs_wherever_copied(
                            view,
                            &plan.effects[copy.written],
                            effect.condition.as_ref(),
                            overwrite,
                        )
                    })
                    && copy.selected_by(view, effect, platform)
                {
                    copied = true;
                    // A glob that selects copied entries copies them on
                    // under the same names.
                    if let effinterp_proto::ResourceExpr::Pattern {
                        pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
                    } = &effect.resource
                    {
                        labeled_entries.extend(
                            copy.entries
                                .iter()
                                .filter(|entry| {
                                    effinterp_proto::glob_match(
                                        glob,
                                        &copied_entry_path(copy.destination, entry),
                                    ) == Ok(true)
                                })
                                .cloned(),
                        );
                    }
                    for value in &copy.labels {
                        if !through_links.contains(value) {
                            through_links.push(*value);
                        }
                    }
                }
            }
        }
        // Where this read's own content transfer wrote what it read. The
        // engine names a copy's destination without the entry it creates
        // there, so the entry names are the ones the content was read under.
        let carried = selected
            .iter()
            .chain(&through_links)
            .copied()
            .collect::<Vec<_>>();
        if reads && !carried.is_empty() && index < plan.effects.len() {
            let entries =
                match &effect.resource {
                    effinterp_proto::ResourceExpr::Concrete {
                        identity: effinterp_proto::ResourceIdentity::FsPath { path },
                    } if effect.attributes.get("recursive")
                        != Some(&effinterp_proto::AttrValue::Bool(true)) =>
                    {
                        // The path a link was followed from names the copy, not
                        // the path the engine resolved it to.
                        let spelled = plan
                        .provenance
                        .iter()
                        .filter_map(|node| match &node.kind {
                            effinterp_proto::ProvenanceKind::HostObservation {
                                query: effinterp_proto::ObservationQuery::Path { path: spelled },
                                outcome: effinterp_proto::ObservationOutcome::Path(fact),
                            } if fact.followed.known().is_some_and(|target| target.path == *path)
                                && node
                                    .antecedents
                                    .iter()
                                    .any(|reference| effect.provenance.contains(reference)) =>
                            {
                                Some(entry_name(spelled).to_owned())
                            }
                            _ => None,
                        })
                        .collect::<BTreeSet<_>>();
                        if spelled.is_empty() {
                            BTreeSet::from([entry_name(path).to_owned()])
                        } else {
                            spelled
                        }
                    }
                    effinterp_proto::ResourceExpr::Pattern { .. } => labeled_entries,
                    _ => BTreeSet::new(),
                };
            let tree = matches!(
                &effect.resource,
                effinterp_proto::ResourceExpr::Concrete { .. }
            ) && effect.attributes.get("recursive")
                == Some(&effinterp_proto::AttrValue::Bool(true));
            // A move states its transfer on the delete it pairs with, which
            // names the same source in the same execution.
            let sources = plan
                .effects
                .iter()
                .enumerate()
                .filter(|(_, source)| {
                    source.execution == effect.execution && source.resource == effect.resource
                })
                .map(|(source, _)| effect_facts[source])
                .collect::<Vec<_>>();
            for relation in &graph.relations {
                if relation.kind != RelationKind::ContentPreservingTransfer
                    || !graph.occurrences[relation.from.0 as usize]
                        .fact
                        .is_some_and(|fact| sources.contains(&fact))
                {
                    continue;
                }
                let Some(written) = graph.occurrences[relation.to.0 as usize]
                    .fact
                    .and_then(|fact| effect_facts.iter().position(|id| *id == fact))
                    .filter(|written| *written < plan.effects.len())
                else {
                    continue;
                };
                let destination = &plan.effects[written];
                // A move's transfer starts at the delete of its source, which
                // carries no bytes, so the engine's flow does not tie a read
                // of the destination to what the move took.
                let moved = graph.occurrences[relation.from.0 as usize]
                    .fact
                    .and_then(|fact| effect_facts.iter().position(|id| *id == fact))
                    .is_some_and(|source| {
                        source < plan.effects.len()
                            && plan.effects[source].operation.as_str() == "filesystem.delete"
                    });
                if let effinterp_proto::ResourceExpr::Concrete {
                    identity: effinterp_proto::ResourceIdentity::FsPath { path },
                } = &destination.resource
                    && matches!(
                        destination.operation.as_str(),
                        "filesystem.write" | "filesystem.create"
                    )
                    && destination.realm == effect.realm
                {
                    if tree {
                        // Each label rides the tree's own entries, so a later
                        // read that skips `.env` takes nothing from it.
                        copies.extend(carried.iter().map(|label| {
                            CopiedContent {
                                written,
                                realm: &effect.realm,
                                destination: path,
                                entries: tree_entries
                                    .iter()
                                    .filter(|(value, _)| value == label)
                                    .map(|(_, entry)| entry.clone())
                                    .collect(),
                                tree,
                                moved,
                                overwritten: Vec::new(),
                                source: tree_root,
                                labels: vec![*label],
                            }
                        }));
                    } else {
                        // A copy into a directory is written as that
                        // directory, which does not hold the content itself.
                        if !view.observed_directory(path) {
                            let into = copied_into.entry(written).or_default();
                            for label in &carried {
                                if !into.contains(label) {
                                    into.push(*label);
                                }
                            }
                        }
                        copies.push(CopiedContent {
                            written,
                            realm: &effect.realm,
                            destination: path,
                            entries: entries.clone(),
                            tree,
                            moved,
                            overwritten: Vec::new(),
                            source: None,
                            labels: carried.clone(),
                        });
                    }
                }
            }
        }
        let shared = selected.clone();
        through_links.retain(|value| !shared.contains(value));
        selected.extend(through_links.iter().copied());
        // A path with neither an observation nor a positive lexical label
        // keeps its own labels unknown. What a read takes from an earlier copy
        // is known whatever the path holds, as it is for a directory
        // created in the same call, and so is the signing key in Nah's folder.
        if effect.realm.is_host()
            && (labels.sensitivity != Unknown || copied || unlisted_signing_key)
        {
            // A finite union's member labels its owner's selection.
            let owner = &plan.effects[order].id;
            match &effect.resource {
                effinterp_proto::ResourceExpr::Concrete {
                    identity: effinterp_proto::ResourceIdentity::FsPath { path },
                } => {
                    if labels.sensitivity != Unknown {
                        observed_labels.record_path_labels(owner, path, &labels, &shared);
                    }
                    observed_labels.record_labels_through_links(owner, path, &through_links);
                }
                selection @ effinterp_proto::ResourceExpr::Pattern {
                    pattern: effinterp_proto::ResourcePattern::FsPath { .. },
                } => observed_labels.record_selection_labels(owner, selection, &labels, &selected),
                selection if crate::observation_request::subtree_root(selection).is_some() => {
                    observed_labels.record_selection_labels(owner, selection, &labels, &selected)
                }
                _ => {}
            }
            if linked_outside {
                observed_labels.record_linked_outside_tree(owner, &effect.resource);
            }
        }
        // An unresolved read retains the environment basename label even if
        // a different lexical sensitivity class wins the path classifier.
        // This is the read's own positive label, not an observed directory.
        if effect.realm.is_host()
            && effect.operation.as_str() == "filesystem.read"
            && labels.scope == Unknown
            && !excluded_file
            && let Some(path) = file_path(effect)
            && nah_proto::labels::sensitivity::environment_file(path, platform)
        {
            observed_labels.record_labels_through_links(
                &plan.effects[order].id,
                path,
                &[Sensitivity::EnvironmentSecret],
            );
        }
        let fact = effect_facts[index];
        for occurrence in &graph.occurrences {
            if occurrence.fact == Some(fact)
                && occurrence.condition.is_none()
                && graph.facts[fact.0 as usize].certainty == Certainty::Exact
                && graph.facts[fact.0 as usize].condition.is_none()
            {
                // Relations carry only what the path itself holds: what
                // this effect read through links stays with its own fact.
                sensitivities[occurrence.id.0 as usize] = shared.clone();
            }
        }
        selected_sensitivities.push((fact, selected));
    }
    // Content and alias certificates can carry labels to a later selected read.
    // Ordinary conservative byte edges and conditional edges prove no such route.
    loop {
        let mut changed = false;
        for relation in &graph.relations {
            let from = &graph.occurrences[relation.from.0 as usize];
            let to = &graph.occurrences[relation.to.0 as usize];
            if relation.certainty != Certainty::Exact
                || relation.condition.is_some()
                || from.condition.is_some()
                || to.condition.is_some()
            {
                continue;
            }
            let eligible = match relation.kind {
                // A state that the plan separately carries into a delete or
                // overwrite cannot label a later read through a parallel
                // content edge: that mutation ended the selected bytes.
                RelationKind::ContentPreservingTransfer => !graph.relations.iter().any(|edge| {
                    edge.from == from.id
                        && edge.kind == RelationKind::StateTransition
                        && edge.condition.is_none()
                        && graph.occurrences[edge.to.0 as usize]
                            .fact
                            .is_some_and(|id| {
                                matches!(
                                    graph.facts[id.0 as usize].payload,
                                    FactPayload::FilesystemAccess {
                                        operation: FilesystemOperation::Delete
                                            | FilesystemOperation::Write,
                                        ..
                                    }
                                )
                            })
                }),
                RelationKind::Alias => true,
                RelationKind::StateTransition => {
                    from.resource.zip(to.resource).is_some_and(|(a, b)| {
                        let a = &graph.resources[a.0 as usize];
                        let b = &graph.resources[b.0 as usize];
                        a.realm == b.realm
                            && a.identity.kind == ResourceKind::HostPath
                            && a.identity.name != Unknown
                            && a.identity == b.identity
                    })
                }
                _ => false,
            };
            if !eligible {
                continue;
            }
            for value in sensitivities[from.id.0 as usize].clone() {
                let destination = &mut sensitivities[to.id.0 as usize];
                if !destination.contains(&value) {
                    destination.push(value);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    // The occurrences a catalogued credential variable's value reaches
    // through the values and bytes that carry it, as a file written from
    // it holds the credential: `printf '%s\n' "$TOKEN" > f.txt`.
    let mut credential_flow = vec![false; graph.occurrences.len()];
    let mut pending = plan
        .effects
        .iter()
        .enumerate()
        .filter(|(_, effect)| {
            effect.operation.as_str() == "environment.read"
                && matches!(
                    &effect.resource,
                    effinterp_proto::ResourceExpr::Concrete {
                        identity: effinterp_proto::ResourceIdentity::EnvironmentVariable { name },
                    } if nah_proto::labels::credential_name::CREDENTIAL_NAMES.contains(&name.as_str())
                )
        })
        .flat_map(|(index, _)| {
            graph
                .occurrences
                .iter()
                .filter(move |occurrence| occurrence.fact == Some(effect_facts[index]))
                .map(|occurrence| occurrence.id)
        })
        .collect::<Vec<_>>();
    while let Some(occurrence) = pending.pop() {
        if std::mem::replace(&mut credential_flow[occurrence.0 as usize], true) {
            continue;
        }
        pending.extend(
            graph
                .relations
                .iter()
                .filter(|relation| {
                    relation.from == occurrence
                        && matches!(
                            relation.kind,
                            RelationKind::ValueDependence
                                | RelationKind::ByteTransfer
                                | RelationKind::ContentPreservingTransfer
                                | RelationKind::ConservativeDataflow { .. }
                        )
                })
                .map(|relation| relation.to),
        );
    }
    for (index, effect) in plan.effects.iter().enumerate() {
        if effect.operation.as_str() != "filesystem.write" {
            continue;
        }
        let mut labels = copied_into.remove(&index).unwrap_or_default();
        if let Some(&label) = written_content.get(&effect.id)
            && label != Sensitivity::None
            && !labels.contains(&label)
        {
            labels.push(label);
        }
        if graph.occurrences.iter().any(|occurrence| {
            occurrence.fact == Some(effect_facts[index])
                && credential_flow[occurrence.id.0 as usize]
        }) {
            labels.push(nah_proto::labels::Sensitivity::EnvironmentSecret);
        }
        for occurrence in &graph.occurrences {
            if occurrence.fact == Some(effect_facts[index]) {
                for value in &sensitivities[occurrence.id.0 as usize] {
                    if !labels.contains(value) {
                        labels.push(*value);
                    }
                }
            }
        }
        observed_labels.written.insert(effect.id.clone(), labels);
    }
    for (id, mut selected) in selected_sensitivities {
        let original = graph.facts[id.0 as usize].clone();
        let FactPayload::FilesystemAccess {
            operation: FilesystemOperation::Read | FilesystemOperation::Move,
            target,
            ..
        } = original.payload
        else {
            continue;
        };
        for occurrence in &graph.occurrences {
            if occurrence.fact == Some(id) {
                for value in &sensitivities[occurrence.id.0 as usize] {
                    if !selected.contains(value) {
                        selected.push(*value);
                    }
                }
            }
        }
        for value in selected {
            let mut resource = graph.resources[target.0 as usize].clone();
            if resource
                .labels
                .as_ref()
                .is_some_and(|labels| labels.sensitivity == Known(value))
            {
                continue;
            }
            resource.id = ResourceId(graph.resources.len() as u32);
            resource.labels.as_mut().unwrap().sensitivity = Known(value);
            let mut fact = original.clone();
            fact.id = FactId(graph.facts.len() as u32);
            if let FactPayload::FilesystemAccess { target, .. } = &mut fact.payload {
                *target = resource.id;
            }
            clone_fact_occurrences(graph, id, fact.id, Some(resource.id));
            graph.resources.push(resource);
            graph.facts.push(fact);
        }
    }
    observed_labels
}

/// Whether `effect` reads the contents of Nah's own folder (`~/.nah`), whole
/// or through a glob, in a way that takes its signing key, where no complete
/// listing of the folder says whether the key is there. The key is then read
/// as present: the folder is where Nah writes it, and a missed key cannot be
/// taken back. The read's own filters still leave it out
/// (`tar --exclude=nap.key`, `find ! -name 'nap.*'`). A read of a folder
/// above, such as all of home, takes the key only where a listing shows it.
fn takes_unlisted_nah_signing_key(
    view: &crate::plan_view::PlanView<'_>,
    effect: &effinterp_proto::Effect,
) -> bool {
    use nah_proto::observation::{DescendantObservation, PathKind, PathObservation};
    if effect.operation.as_str() != "filesystem.read" {
        return false;
    }
    let Some((folder, _)) = crate::observation_request::observation_bound(&effect.resource) else {
        return false;
    };
    let observed = view.observed_path_for(effect, &folder);
    if observed.is_some_and(|path| {
        path.kind() == PathKind::Missing
            || path
                .descendants()
                .is_some_and(DescendantObservation::complete)
    }) {
        return false;
    }
    let platform = view.authority().platform();
    let key = format!(
        "{}/{NAH_SIGNING_KEY_NAME}",
        folder.trim_end_matches(['/', '\\'])
    );
    let (Ok(folder), Ok(key)) = (
        nah_proto::ctx::AbsolutePath::new(platform, folder.as_ref()),
        nah_proto::ctx::AbsolutePath::new(platform, key),
    ) else {
        return false;
    };
    if nah_proto::labels::sensitivity::sensitivity(
        key.as_str(),
        &key,
        view.authority().home(),
        view.path_identity(key.as_str()),
        false,
    ) != Sensitivity::NahSigningKey
    {
        return false;
    }
    // A subset chosen by a test that names nothing, such as a file's age,
    // shows no particular entry among what it takes.
    if let Some(narrowing) = crate::observation_request::selection_narrowing(&effect.resource)
        && (narrowing.subset == effinterp_proto::FsSubset::Unnamed
            || !narrowing.admits(effinterp_proto::FsEntryKind::File, NAH_SIGNING_KEY_NAME))
    {
        return false;
    }
    if let effinterp_proto::ResourceExpr::Pattern {
        pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
    } = &effect.resource
        && effinterp_proto::glob_match(glob, key.as_str()) != Ok(true)
    {
        return false;
    }
    let root = observed
        .cloned()
        .unwrap_or_else(|| PathObservation::new(folder, None, PathKind::Directory));
    !read_filters_leave_out(effect, &root, &key)
        && !removed_before(view.plan(), effect, key.as_str(), platform)
}

fn file_path(effect: &effinterp_proto::Effect) -> Option<&str> {
    match &effect.resource {
        effinterp_proto::ResourceExpr::Concrete {
            identity: effinterp_proto::ResourceIdentity::FsPath { path },
        } => Some(path),
        _ => None,
    }
}

/// Whether a file write leaves some of its initial bytes in place without
/// specifying the whole result.
pub(super) fn partial_file_write(effect: &effinterp_proto::Effect) -> bool {
    use effinterp_proto::AttrValue;
    let flag = |name, value| effect.attributes.get(name) == Some(&AttrValue::Bool(value));
    !effect.attributes.contains_key("resulting_content")
        && (flag("append", true) || flag("in_place", true) || flag("truncate", false))
}

/// A whole-file literal the engine knows the write leaves.
fn written_file_label(
    effect: &effinterp_proto::Effect,
    format: CredentialFile,
) -> Option<Sensitivity> {
    use effinterp_proto::AttrValue;
    if !effect.realm.is_host()
        || effect.operation.as_str() != "filesystem.write"
        || partial_file_write(effect)
    {
        return None;
    }
    let content = effect
        .attributes
        .get("resulting_content")
        .or_else(|| effect.attributes.get("written_content"));
    match content {
        Some(AttrValue::String(text)) => format.sensitivity(text.as_bytes()),
        _ => None,
    }
}

fn selected_file_label(
    plan: &effinterp_proto::Plan,
    read: &effinterp_proto::Effect,
    path: &str,
    mut label: Option<Sensitivity>,
    written: &BTreeMap<effinterp_proto::EffectId, Sensitivity>,
    identity: nah_proto::labels::lexical_path::PathIdentity,
) -> Option<Sensitivity> {
    use super::git_content_selection::{earlier_changes, finishes_before};
    use nah_proto::labels::lexical_path::same_path;
    if label.is_none() && (written.is_empty() || CredentialFile::at(path, identity).is_none()) {
        return None;
    }
    for change in earlier_changes(plan, read) {
        if !change.realm.is_host() || change.id == read.id {
            continue;
        }
        let Some(changed) = file_path(change) else {
            continue;
        };
        if !same_path(changed, path, identity) {
            continue;
        }
        let next = written.get(&change.id).copied();
        // Only an identified program's overwrite clears the label; any
        // writer's label raises it.
        if next.is_some_and(|next| next != Sensitivity::None)
            || !partial_file_write(change)
                && finishes_before(plan, change, read)
                && !super::model_identity::model_identity_unestablished(
                    plan,
                    change,
                    identity.platform(),
                )
        {
            label = next;
        }
    }
    label
}

/// The content one effect's read transferred into a path it wrote, with the
/// labels that content carries.
struct CopiedContent<'a> {
    /// The plan index of the effect that wrote the copy.
    written: usize,
    realm: &'a effinterp_proto::ExecutionRealm,
    /// The path the write names: the copy itself, or the directory it was
    /// copied into.
    destination: &'a str,
    /// The names the content keeps when `destination` is a directory: a
    /// copied file's name, or the paths below a copied tree of its labeled
    /// entries and of its links to one. Empty when the read names none.
    entries: BTreeSet<String>,
    /// The copy is of a whole tree, so `destination` is a directory and its
    /// content is `entries`, never the directory itself.
    tree: bool,
    /// The content came by a move, whose transfer the engine pairs with the
    /// source's delete rather than its read, so a read of `destination`
    /// itself is not tied to the content by the engine's flow.
    moved: bool,
    /// The conditions of later overwrites or deletes of the destination
    /// that may not run: each ends the copy for a read that runs only where
    /// it ran.
    overwritten: Vec<&'a effinterp_proto::Condition>,
    /// The observed root of a copied tree, whose listing shows which of the
    /// copy's entries are files.
    source: Option<&'a nah_proto::observation::PathObservation>,
    labels: Vec<nah_proto::labels::Sensitivity>,
}

impl CopiedContent<'_> {
    /// Whether `effect` selects the copy: one of its entries by path or by
    /// glob, or a tree that holds the destination. A read of a copy's
    /// destination path itself is already tied to the write by the engine's
    /// own flow; a read of a move's is not, so it is selected here. Its own
    /// labels stand beside these: where the move may have failed, the path
    /// holds either what was moved there or what it held before.
    fn selected_by(
        &self,
        view: &crate::plan_view::PlanView<'_>,
        effect: &effinterp_proto::Effect,
        platform: nah_proto::ctx::Platform,
    ) -> bool {
        // The copy is named as its writer spelled it, and a reader by the
        // path its observation resolved, so a destination below a linked
        // directory (`/tmp` on macOS) is compared as resolved too.
        let resolved = view
            .observed_entry(self.destination)
            .map(|observed| observed.resolved().as_str())
            .filter(|resolved| *resolved != self.destination);
        let destinations = || std::iter::once(self.destination).chain(resolved);
        // A listing leaves links it did not follow unnamed, and a copied
        // link still leads to its target. So a read that follows links takes
        // the tree's labels from a path below the copy that the source's
        // listing does not show as a file; `path` is that path, or the
        // directory a glob or a recursive read starts from, with `whole`.
        let through_unlisted_link = |path: &str, whole: bool| {
            crate::observation_request::reads_through_links(effect)
                && self.source.is_some_and(|root| {
                    root.descendants().is_some_and(|listing| {
                        (listing.unlisted_entries() || !listing.complete())
                            && destinations().any(|destination| {
                                path.strip_prefix(destination.trim_end_matches('/'))
                                    .and_then(|rest| rest.strip_prefix('/'))
                                    .is_some_and(|inside| {
                                        whole
                                            || !listing.paths().iter().any(|listed| {
                                                path_below_observed_root(root, listed).as_deref()
                                                    == Some(inside)
                                            })
                                    })
                            })
                    })
                })
        };
        match &effect.resource {
            effinterp_proto::ResourceExpr::Concrete {
                identity: effinterp_proto::ResourceIdentity::FsPath { path },
            } => {
                let recursive = effect.attributes.get("recursive")
                    == Some(&effinterp_proto::AttrValue::Bool(true))
                    || effect.operation.as_str() == "filesystem.move";
                let excluded = excluded_name_list(effect).unwrap_or_default();
                let archive_selection = effinterp_engine::ArchiveReadSelection::from_effect(effect);
                through_unlisted_link(path, recursive)
                    || destinations().any(|destination| {
                        // The engine ties a read of a copied file to its write
                        // only where both name it alike, so a respelled one is
                        // tied here, as is any read of a moved file. A
                        // directory is not its content.
                        let respelled = !self.tree
                            && (destination != self.destination || self.moved)
                            && !view.observed_directory(destination)
                            && nah_proto::labels::lexical_path::same_path(
                                path,
                                destination,
                                platform,
                            );
                        // A recursive read takes a copied tree's entry when the
                        // entry lies below it and none of the names it skips is
                        // on the way down to it.
                        let reaches = |entry: &String| {
                            let entry_path = copied_entry_path(destination, entry);
                            if !nah_proto::labels::lexically_contains(path, &entry_path, platform) {
                                return false;
                            }
                            let relative = entry_path
                                .strip_prefix(path.trim_end_matches('/'))
                                .unwrap_or(entry)
                                .trim_start_matches('/');
                            !(self.tree
                                && relative
                                    .split('/')
                                    .any(|component| excludes_component(&excluded, component))
                                || archive_selection
                                    .as_ref()
                                    .is_some_and(|selection| selection.skips(relative)))
                        };
                        respelled
                            || self.entries.iter().any(|entry| {
                                nah_proto::labels::lexical_path::same_path(
                                    &copied_entry_path(destination, entry),
                                    path,
                                    platform,
                                )
                            })
                            || recursive
                                && if self.entries.is_empty() {
                                    nah_proto::labels::lexically_contains(
                                        path,
                                        destination,
                                        platform,
                                    )
                                } else {
                                    self.entries.iter().any(reaches)
                                }
                    })
            }
            effinterp_proto::ResourceExpr::Pattern {
                pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
            } => {
                through_unlisted_link(glob, true)
                    || destinations().any(|destination| {
                        // A glob that matches a moved file's own path reads
                        // it, as a respelled path does above.
                        self.moved
                            && !self.tree
                            && !view.observed_directory(destination)
                            && effinterp_proto::glob_match(glob, destination) == Ok(true)
                            || self.entries.iter().any(|entry| {
                                effinterp_proto::glob_match(
                                    glob,
                                    &copied_entry_path(destination, entry),
                                ) == Ok(true)
                            })
                    })
            }
            selection => crate::observation_request::subtree_root(selection).is_some_and(|root| {
                destinations().any(|destination| {
                    nah_proto::labels::lexically_contains(root, destination, platform)
                })
            }),
        }
    }
}

/// Whether a later overwrite under `condition` ran wherever the copy that
/// `copy` wrote stands and a read under `reader` runs. Each conjunct of
/// `condition` must be one of the read's or the copy's own, or the success
/// of the very command that made the copy, as `mv .env e.txt && echo > e.txt`
/// overwrites wherever the move put anything there.
fn runs_wherever_copied(
    view: &crate::plan_view::PlanView<'_>,
    copy: &effinterp_proto::Effect,
    reader: Option<&effinterp_proto::Condition>,
    condition: &effinterp_proto::Condition,
) -> bool {
    fn conjuncts(condition: &effinterp_proto::Condition) -> Vec<&effinterp_proto::Condition> {
        match condition {
            effinterp_proto::Condition::All { conditions } => {
                conditions.iter().flat_map(conjuncts).collect()
            }
            condition => vec![condition],
        }
    }
    let held: Vec<_> = reader
        .into_iter()
        .chain(copy.condition.as_ref())
        .flat_map(conjuncts)
        .collect();
    // The copying command's span in the request's own script, which the
    // atom of its success names by that script's digest.
    let plan = view.plan();
    let copying = super::shell_order::entry_launch_span(view, copy.execution).zip(
        super::shell_order::shell_source(plan, plan.execution_graph.entry).map(|source| {
            effinterp_proto::ConditionSource::new(source)
                .digest()
                .to_owned()
        }),
    );
    conjuncts(condition).iter().all(|conjunct| {
        // A widened condition stands for any condition at all.
        !matches!(conjunct, effinterp_proto::Condition::Widened)
            && (held.contains(conjunct)
                || matches!(conjunct, effinterp_proto::Condition::Atom { atom }
                if atom.origin.kind == effinterp_proto::ConditionKind::ShortCircuit
                    && atom.polarity == Some(true)
                    && atom.origin.call_instance.is_none()
                    && copying.as_ref().is_some_and(|(span, digest)| {
                        *span == atom.origin.span && *digest == atom.origin.source_digest
                    })))
    })
}

/// The path of `entry` inside the directory `destination`.
fn copied_entry_path(destination: &str, entry: &str) -> String {
    format!("{}/{entry}", destination.trim_end_matches('/'))
}

/// The final component of a path.
fn entry_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Whether an earlier command in the call surely removed the listed entry
/// `path` before `read` takes it, and nothing put it back: the last change
/// at it is a delete, of it or of a directory above it, that
/// `finishes_before` the read, by a program Nah identified. A move's delete
/// is not one, since what it moves may land back in the tree.
fn removed_before(
    plan: &effinterp_proto::Plan,
    read: &effinterp_proto::Effect,
    path: &str,
    platform: nah_proto::ctx::Platform,
) -> bool {
    use nah_proto::labels::lexical_path::{lexically_contains, same_path};
    let mut removed = false;
    for change in plan
        .effects
        .iter()
        .take_while(|change| change.id != read.id)
    {
        let effinterp_proto::ResourceExpr::Concrete {
            identity: effinterp_proto::ResourceIdentity::FsPath { path: changed },
        } = &change.resource
        else {
            continue;
        };
        let recursive =
            change.attributes.get("recursive") == Some(&effinterp_proto::AttrValue::Bool(true));
        let reaches = same_path(changed, path, platform)
            || recursive && lexically_contains(changed, path, platform);
        if !change.realm.is_host() || !reaches {
            continue;
        }
        match change.operation.as_str() {
            "filesystem.delete" => {
                removed = !plan.effects.iter().any(|other| {
                    other.execution == change.execution
                        && other.operation.as_str() == "filesystem.move"
                        && other.resource == change.resource
                }) && super::git_content_selection::finishes_before(plan, change, read)
                    && !super::model_identity::model_identity_unestablished(plan, change, platform)
            }
            "filesystem.write" | "filesystem.move" | "filesystem.create" => removed = false,
            _ => {}
        }
    }
    removed
}
