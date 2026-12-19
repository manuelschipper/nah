//! What a write of a whole folder, or of a glob of its direct children, puts
//! there: the question self-protection asks of a write into the folder that
//! holds Nah's installed program
//! (`nah_proto::labels::nah_protection_tier::installed_nah_in_written_folder`).

use std::collections::{HashMap, HashSet};

use effinterp_proto::{
    AttrValue, CausalReason, Effect, OccurrenceKind, Plan, ResourceExpr, ResourceIdentity,
    ResourcePattern,
};
use nah_proto::ctx::{AbsolutePath, Platform};
use nah_proto::labels::lexical_path::{
    fold_path_spelling, join_lexical_path, lexically_contains, same_path,
};
use nah_proto::observation::{ArchiveMember, PathKind, PathObservation};

use crate::observation_request::observation_bound;
use crate::plan_view::PlanView;

/// What a write of a whole folder, or of a glob of its direct children,
/// leaves directly in it, as far as the plan and observation show.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FolderEntries {
    /// An entry of the name asked about may be among them.
    Named,
    /// They are known, and none has that name.
    Others,
    /// Nothing shows what they are named: an archive's members, or a source
    /// Nah could not list.
    Unknown,
}

/// What `effect`, a write of a folder, leaves directly in it, asked of the
/// name `name`.
///
/// A copy or move into the folder (the engine's resource transfers into the
/// write) carries the names of its sources: a source's own name, and the
/// entries directly below a source directory, which `rsync -a SRC/` and BSD
/// `cp -R SRC/` copy in place of the directory. A source is known when its
/// observation shows a file, or its directory entries are accounted for by
/// a complete listing and the call's writes. A move into a directory always
/// lands at the source's own name, even for a source the call writes first.
///
/// A write with no source names a set of entries no listing shows: an
/// archive extracted into the folder (`DIR/**`, or the folder written whole)
/// carries the observed names the extraction selects and rewrites, or the
/// member writes the engine states directly (`members_stated`). A package
/// manager's install names its packages, which `process_protection` judges.
/// A glob of the folder's direct children
/// (`DIR/*`) is matched against the entries already there, so it reaches
/// every name.
pub(super) fn written_entries(
    view: &PlanView<'_>,
    effect: &Effect,
    folder: &str,
    program: &str,
    identity: nah_proto::labels::lexical_path::PathIdentity,
) -> FolderEntries {
    if effect.attributes.contains_key("package_manager")
        || keeps_installed_program(view, effect, program)
    {
        return FolderEntries::Others;
    }
    let name = program.rsplit(['/', '\\']).next().unwrap_or(program);
    let named = |entry: &str| identity.same_name(entry, name);
    let selects_program = |landing: &str| lexically_contains(program, landing, identity);
    if effect.attributes.get("members_stated") == Some(&AttrValue::Bool(true)) {
        return stated_member_entries(view, effect, &selects_program);
    }
    if effect.attributes.contains_key("extracts_archive")
        || effect.attributes.contains_key("extracts_from_archive")
    {
        return archive_entries(view, effect, folder, program, identity);
    }
    if super::archive_member_write(effect) {
        return FolderEntries::Unknown;
    }
    let sources = transfer_sources(view, effect);
    if sources.is_empty() {
        let children = matches!(&effect.resource, ResourceExpr::Pattern { .. })
            && observation_bound(&effect.resource)
                .is_some_and(|(_, suffix)| !suffix.contains("**"));
        return if children {
            FolderEntries::Named
        } else {
            FolderEntries::Unknown
        };
    }
    let entries = sources
        .iter()
        .map(|(source, placement)| source_entries(view, effect, source, *placement, &named))
        .collect::<Vec<_>>();
    [FolderEntries::Named, FolderEntries::Unknown]
        .into_iter()
        .find(|kind| entries.contains(kind))
        .unwrap_or(FolderEntries::Others)
}

/// Where the member writes of an extraction land below its folder. An extractor
/// replaces a file that stands where a member needs a folder, so a member
/// below an entry of the name asked about (`nah/tool`) replaces that entry.
fn stated_member_entries(
    view: &PlanView<'_>,
    write: &Effect,
    selects_program: &impl Fn(&str) -> bool,
) -> FolderEntries {
    let platform = view.authority().platform();
    let Some((folder, _)) = observation_bound(&write.resource) else {
        return FolderEntries::Unknown;
    };
    let holds = view
        .plan()
        .effects
        .iter()
        .filter(|other| {
            !std::ptr::eq(*other, write)
                && other.operation == write.operation
                && other.realm == write.realm
                && other.execution == write.execution
                && other.condition == write.condition
        })
        .filter_map(|other| observation_bound(&other.resource))
        .any(|(path, _)| {
            !same_path(&folder, &path, platform)
                && lexically_contains(&folder, &path, platform)
                && selects_program(&path)
        });
    if holds {
        FolderEntries::Named
    } else {
        FolderEntries::Others
    }
}

/// The host filesystem reads and move deletes whose content the engine
/// transfers into `effect`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SourcePlacement {
    Entry,
    Contents,
    Either,
}

fn transfer_sources<'a>(
    view: &PlanView<'a>,
    effect: &Effect,
) -> Vec<(&'a ResourceExpr, SourcePlacement)> {
    // The read and delete of a named path that a move of it in the same
    // execution states.
    let moved = |resource: &ResourceExpr| {
        matches!(resource, ResourceExpr::Concrete { .. })
            && view.plan().effects.iter().any(|other| {
                other.operation.as_str() == "filesystem.move"
                    && other.realm.is_host()
                    && other.execution == effect.execution
                    && &other.resource == resource
            })
    };
    view.interaction_of_effect(effect)
        .into_iter()
        .flat_map(|node| view.incoming_edges(&node.id))
        .filter(|edge| edge.reason == CausalReason::ResourceTransfer)
        .filter_map(|edge| view.causal_node(&edge.from))
        .filter_map(|source| match &source.occurrence {
            OccurrenceKind::ResourceInteraction {
                operation,
                resource,
                attributes,
                ..
            } if source.realm.is_host()
                && matches!(operation.as_str(), "filesystem.read" | "filesystem.delete") =>
            {
                let placement = if attributes.get("copies_source_entry")
                    == Some(&AttrValue::Bool(true))
                    || moved(resource)
                {
                    SourcePlacement::Entry
                } else if attributes.get("copies_source_contents") == Some(&AttrValue::Bool(true)) {
                    SourcePlacement::Contents
                } else {
                    SourcePlacement::Either
                };
                Some((resource, placement))
            }
            _ => None,
        })
        .collect()
}

/// What copying or moving `source` into a folder leaves directly in it,
/// asked of the name `name`.
fn source_entries(
    view: &PlanView<'_>,
    write: &Effect,
    source: &ResourceExpr,
    placement: SourcePlacement,
    named: &impl Fn(&str) -> bool,
) -> FolderEntries {
    let platform = view.authority().platform();
    let Some((bound, suffix)) = observation_bound(source) else {
        return FolderEntries::Unknown;
    };
    let found = |holds: bool| {
        if holds {
            FolderEntries::Named
        } else {
            FolderEntries::Others
        }
    };
    let own_name = bound
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("");
    // A source kept under its own name lands at that name in a directory the
    // write names, whatever the source is when the call reaches it. Through a
    // link a move may replace the link itself (`mv -T`).
    if placement == SourcePlacement::Entry
        && suffix.is_empty()
        && observation_bound(&write.resource)
            .and_then(|(folder, _)| view.observed_path(&folder))
            .is_some_and(|folder| folder.kind() == PathKind::Directory)
    {
        return found(named(own_name));
    }
    let Some(observed) = view.observed_path(&bound) else {
        return FolderEntries::Unknown;
    };
    let staged = observed.kind() == PathKind::Missing || written_in_call(view, write, &bound);
    let directory = observed.kind() == PathKind::Directory
        || observed.kind() == PathKind::Symlink
            && observed.target_kind() == Some(PathKind::Directory);
    if staged && placement == SourcePlacement::Entry {
        return FolderEntries::Unknown;
    }
    if !staged && !directory || placement == SourcePlacement::Entry {
        return found(named(own_name));
    }
    if placement == SourcePlacement::Contents && !suffix.is_empty() {
        return FolderEntries::Unknown;
    }
    let listing = observed
        .descendants()
        .filter(|listing| listing.complete() && !listing.unlisted_entries());
    if observed.kind() != PathKind::Missing && listing.is_none() {
        return FolderEntries::Unknown;
    }
    let staged_paths = if staged {
        let Some(paths) = staged_paths(view, write, &bound, observed) else {
            // The staging folder's other names are unknown, but an entry of
            // the name the plan itself writes into it may be there when the
            // whole folder is copied.
            return if suffix.is_empty() && writes_named_entry(view, write, observed, named) {
                FolderEntries::Named
            } else {
                FolderEntries::Unknown
            };
        };
        paths
    } else {
        Vec::new()
    };
    // A gap may add names the plan does not show, never take away one it
    // writes: the entries stay known to hold the name asked about, and are
    // unknown otherwise.
    let gap = staged && staging_gap(view, &bound);
    let found = |holds: bool| {
        if holds {
            FolderEntries::Named
        } else if gap {
            FolderEntries::Unknown
        } else {
            FolderEntries::Others
        }
    };
    let roots = [Some(observed.resolved()), observed.realpath()];
    // A listed entry's components below the source folder.
    let below = |path: &str| {
        roots.iter().flatten().find_map(|root| {
            path.strip_prefix(root.as_str().trim_end_matches(['/', '\\']))
                .and_then(|rest| rest.strip_prefix(['/', '\\']))
                .map(|rest| {
                    rest.split(['/', '\\'])
                        .filter(|component| !component.is_empty())
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
        })
    };
    let mut entries = listing
        .into_iter()
        .flat_map(|listing| {
            listing
                .paths()
                .iter()
                .map(|path| path.as_str())
                .chain(listing.links().iter().map(|(link, _)| link.as_str()))
        })
        .chain(staged_paths.iter().map(String::as_str));
    let glob = match source {
        ResourceExpr::Pattern {
            pattern: ResourcePattern::FsPath { glob, .. },
        } if !suffix.is_empty() => glob,
        // The folder itself is copied, or its direct children in its place.
        _ => {
            return found(
                placement == SourcePlacement::Either && named(own_name)
                    || entries.any(|path| {
                        below(path).is_none_or(|components| {
                            components.first().is_none_or(|child| named(child))
                        })
                    }),
            );
        }
    };
    // A glob copies each entry it matches under that entry's own name, so a
    // listed path, or a folder above it, reaches the folder only where the
    // glob matches it. A glob the matcher cannot read matches every entry.
    let source_identity =
        nah_proto::labels::lexical_path::PathIdentity::new(platform, observed.folds_case());
    let bound = bound.trim_end_matches(['/', '\\']);
    found(entries.any(|path| {
        let Some(components) = below(path) else {
            return true;
        };
        (1..=components.len()).any(|depth| {
            let candidate = format!("{bound}/{}", components[..depth].join("/"));
            match nah_proto::labels::pattern::protected_glob_match(
                glob,
                &candidate,
                source_identity,
                false,
            ) {
                Ok(true) => named(&components[depth - 1]),
                Ok(false) => false,
                Err(_) => true,
            }
        })
    }))
}

/// Excuse check: whether a gap in the plan may add names to the staging
/// folder `source` that `staged_paths` does not show. Such names are
/// unknown, and unknown names reach the installed program; the names the
/// plan writes still stand.
fn staging_gap(view: &PlanView<'_>, source: &str) -> bool {
    let platform = view.authority().platform();
    view.plan().boundaries.iter().any(|boundary| {
        boundary
            .domains
            .iter()
            .any(|domain| matches!(domain.0.as_str(), "filesystem" | "process"))
            && !(boundary.reason == effinterp_proto::BoundaryReason::OBSERVATION_UNAVAILABLE
                && matches!(&boundary.affected_resource, Some(ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                }) if same_path(path, source, platform)))
    })
}

/// Whether the plan writes or creates an entry directly in the staging
/// folder `observed` under a name `named` asks about, unless the request
/// spells that write after the copy. The spelled order is the one the copy
/// has typed alone, so a step Nah cannot order or read neither takes that
/// name out of what is copied nor adds one written after.
fn writes_named_entry(
    view: &PlanView<'_>,
    write: &Effect,
    observed: &PathObservation,
    named: &impl Fn(&str) -> bool,
) -> bool {
    let platform = view.authority().platform();
    let root = observed.resolved().as_str().trim_end_matches(['/', '\\']);
    archive_mutations(view.plan(), write).any(|change| {
        if !matches!(
            change.operation.as_str(),
            "filesystem.write" | "filesystem.create"
        ) || !mutation_reaches(view, change, root)
            || crate::bridge::shell_effect_spelled_after(view.plan(), write, change)
        {
            return false;
        }
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = &change.resource
        else {
            return false;
        };
        let resolved = view
            .observed_entry(path)
            .map_or(path.as_str(), |entry| entry.resolved().as_str());
        !same_path(root, resolved, platform)
            && lexically_contains(root, resolved, platform)
            && resolved
                .get(root.len()..)
                .and_then(|rest| {
                    rest.trim_start_matches(['/', '\\'])
                        .split(['/', '\\'])
                        .next()
                })
                .is_some_and(named)
    })
}

/// Overapproximate the names a call itself can add before the transfer. A
/// complete pre-call listing still contributes all its names, even when an
/// intervening operation might remove them. Names a gap may add are
/// `staging_gap`'s.
fn staged_paths(
    view: &PlanView<'_>,
    write: &Effect,
    source: &str,
    observed: &PathObservation,
) -> Option<Vec<String>> {
    let platform = view.authority().platform();
    if !matches!(observed.kind(), PathKind::Missing | PathKind::Directory)
        || observed
            .descendants()
            .is_some_and(|listing| !listing.links().is_empty())
    {
        return None;
    }
    let root = observed.resolved().as_str();
    let mut paths = Vec::new();
    let mut file_writes = HashSet::new();
    let mut creates_source = observed.kind() == PathKind::Directory;
    if view.plan().effects.iter().any(|other| {
        other.realm.is_host()
            && matches!(
                other.operation.as_str(),
                "filesystem.mount" | "filesystem.unmount"
            )
            && !crate::bridge::shell_effects_spelled_in_order(view.plan(), write, other)
    }) {
        return None;
    }
    for change in archive_mutations(view.plan(), write) {
        if change.operation.as_str() == "filesystem.move" {
            if !regular_file_move(view, change) {
                return None;
            }
            // Keep names from the original inventory. The separate write
            // effect accounts for the name the move adds.
            continue;
        }
        if change.operation.as_str() == "filesystem.delete"
            && crate::observation_request::stated_by_move(view.plan(), change)
        {
            continue;
        }
        let directory = change.operation.as_str() == "filesystem.create"
            && change.attributes.get("directory") == Some(&AttrValue::Bool(true));
        // A call can establish a new route into the staging folder through
        // an entry outside it, even if that entry did not point there initially.
        if change.operation.as_str() == "filesystem.create" && !directory
            || change.attributes.get("recursive") == Some(&AttrValue::Bool(true))
            || archive_input(change).is_some()
        {
            return None;
        }
        if !mutation_reaches(view, change, source) {
            continue;
        }
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = &change.resource
        else {
            return None;
        };
        let resolved = view
            .observed_entry(path)
            .map_or(path.as_str(), |entry| entry.resolved().as_str());
        let at_root = same_path(root, resolved, platform);
        let below_root = !at_root && lexically_contains(root, resolved, platform);
        if directory
            && (at_root
                || below_root && change.attributes.get("parents") == Some(&AttrValue::Bool(true)))
        {
            creates_source |=
                crate::bridge::shell_effects_spelled_in_order(view.plan(), change, write);
        }
        if below_root && (directory || change.operation.as_str() == "filesystem.write") {
            paths.push(resolved);
            if !directory {
                file_writes.insert(fold_path_spelling(resolved, platform).to_lowercase());
            }
        } else if !(directory && lexically_contains(resolved, root, platform)) {
            return None;
        }
    }
    // A file write can place a symlink. Its descendants then need a
    // different inventory because they may resolve through the new link.
    let root_len = root.to_lowercase().len();
    (creates_source
        && !paths.iter().any(|path| {
            use crate::observation_request::parent_directory;
            let path = fold_path_spelling(path, platform).to_lowercase();
            std::iter::successors(parent_directory(&path), |parent| parent_directory(parent))
                .take_while(|parent| parent.len() > root_len)
                .any(|parent| file_writes.contains(parent))
        }))
    .then(|| paths.into_iter().map(str::to_owned).collect())
}

/// A move of an observed regular file to one named entry cannot introduce
/// a directory or link into the route into a staging tree.
fn regular_file_move(view: &PlanView<'_>, moved: &Effect) -> bool {
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path: source },
    } = &moved.resource
    else {
        return false;
    };
    if view
        .observed_entry(source)
        .is_none_or(|entry| entry.kind() != PathKind::File)
    {
        return false;
    }
    let mut writes = view.plan().effects.iter().filter(|effect| {
        effect.execution == moved.execution
            && effect.realm == moved.realm
            && effect.operation.as_str() == "filesystem.write"
    });
    let Some(
        write @ Effect {
            resource:
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path: destination },
                },
            ..
        },
    ) = writes.next()
    else {
        return false;
    };
    if writes.next().is_some()
        || write.condition != moved.condition
        || !view
            .observed_entry(destination)
            .is_some_and(|entry| matches!(entry.kind(), PathKind::Missing | PathKind::File))
    {
        return false;
    }
    let sources = transfer_sources(view, write);
    if sources.is_empty() || sources.iter().any(|(source, _)| *source != &moved.resource) {
        return false;
    }
    let platform = view.authority().platform();
    archive_mutations(view.plan(), moved)
        .filter(|other| other.execution != moved.execution)
        .all(|other| {
            !mutation_reaches(view, other, source)
                && (!mutation_reaches(view, other, destination)
                    || other.operation.as_str() == "filesystem.create"
                        && other.attributes.get("directory") == Some(&AttrValue::Bool(true))
                        && observation_bound(&other.resource).is_some_and(|(path, suffix)| {
                            suffix.is_empty()
                                && !same_path(&path, destination, platform)
                                && lexically_contains(&path, destination, platform)
                        }))
        })
}

/// Whether an archive member lands at the protected path. A member that
/// climbs out of the folder can land anywhere. A link makes placements
/// uncertain when it can redirect a later member or the protected path.
fn archive_entries(
    view: &PlanView<'_>,
    write: &Effect,
    folder: &str,
    program: &str,
    identity: nah_proto::labels::lexical_path::PathIdentity,
) -> FolderEntries {
    let Some(members) = listed_archive_members(view, write, false) else {
        return FolderEntries::Unknown;
    };
    let platform = view.authority().platform();
    let fold = |path: &str| fold_path_spelling(path, identity);
    let program = fold(program);
    let mut entries = FolderEntries::Others;
    let mut links = HashSet::new();
    for member in members {
        let Some(landing) = archive_member_landing(write, member, folder, platform) else {
            return FolderEntries::Named;
        };
        if landing.is_empty() {
            continue;
        }
        let landing = fold(&landing);
        if lexically_contains(&program, &landing, identity) {
            return FolderEntries::Named;
        }
        // The same name can also be overwritten through an earlier hard link.
        if !links.is_empty()
            && std::iter::successors(Some(landing.as_str()), |path| {
                path.rsplit_once('/').map(|(parent, _)| parent)
            })
            .any(|path| links.contains(path))
        {
            entries = FolderEntries::Unknown;
        }
        if member.link {
            if lexically_contains(&landing, &program, platform) {
                entries = FolderEntries::Unknown;
            }
            links.insert(landing);
        }
    }
    entries
}

/// The local input of a host extraction and whether it must be a ZIP.
pub(crate) fn archive_input(write: &Effect) -> Option<(&str, bool)> {
    if !write.realm.is_host() || write.operation.as_str() != "filesystem.write" {
        return None;
    }
    let AttrValue::String(archive) = write
        .attributes
        .get("extracts_archive")
        .or_else(|| write.attributes.get("extracts_from_archive"))
        .or_else(|| write.attributes.get("tar_permissions_archive"))?
    else {
        return None;
    };
    Some((
        archive,
        write.attributes.get("lists_zip_only") == Some(&AttrValue::Bool(true)),
    ))
}

pub(super) fn archive_extraction(effect: &Effect) -> bool {
    effect.attributes.contains_key("extracts_archive")
        || effect.attributes.contains_key("extracts_from_archive")
        || effect.attributes.get("archive_extraction") == Some(&AttrValue::Bool(true))
}

pub(crate) fn archive_paths_can_escape(effect: &Effect) -> bool {
    effect.attributes.contains_key("archive_path_mode")
}

/// Landing spellings outside the base modeled by the extraction's output
/// effect. An unreadable listing, an unreadable rewrite, or a link in an
/// archive allowed to follow it leaves those paths open.
pub(crate) fn external_archive_landings(
    view: &PlanView<'_>,
    write: &Effect,
) -> Result<Vec<AbsolutePath>, ()> {
    let members = listed_archive_members(view, write, false).ok_or(())?;
    let platform = view.authority().platform();
    let mut paths = Vec::new();
    let selections = crate::observation_request::finite_members(&write.resource)
        .unwrap_or_else(|| std::slice::from_ref(&write.resource));
    for selection in selections {
        let (folder, _) = observation_bound(selection).ok_or(())?;
        for &member in &members {
            if member.link {
                return Err(());
            }
            if archive_member_components(write, member).is_none() {
                let landing = archive_member_landing(write, member, &folder, platform).ok_or(())?;
                if !landing.is_empty() {
                    // Traversal can cross an existing link before climbing.
                    view.observed_path(&landing).ok_or(())?;
                    paths.push(AbsolutePath::new(platform, landing).map_err(|_| ())?);
                }
            }
            if paths.len() > nah_proto::observation::MAX_DESCENDANT_PATHS {
                return Err(());
            }
        }
    }
    paths.sort_unstable();
    paths.dedup();
    Ok(paths)
}

/// The members of the archive an extraction reads, if the call could not
/// change the archive before it is read. User-file guards can treat an
/// observed missing archive as empty; self-protection needs actual members.
pub(crate) fn listed_archive_members<'a>(
    view: &PlanView<'a>,
    write: &Effect,
    missing_is_empty: bool,
) -> Option<Vec<&'a ArchiveMember>> {
    let (archive, _) = archive_input(write)?;
    if archive_mutations(view.plan(), write).any(|other| {
        mutation_reaches(view, other, archive)
            && disjoint_extraction(view, other, archive).is_none()
    }) {
        return None;
    }
    if missing_is_empty && crate::bridge::extraction_archive_missing(view, write) {
        return Some(Vec::new());
    }
    observed_archive_members(view, write)
}

fn observed_archive_members<'a>(
    view: &PlanView<'a>,
    write: &Effect,
) -> Option<Vec<&'a ArchiveMember>> {
    let (archive, zip_only) = archive_input(write)?;
    let excluded = match write.attributes.get("excluded_members") {
        Some(AttrValue::List(names)) => names.as_slice(),
        _ => &[],
    };
    let members = view.archive_members(archive, zip_only)?;
    let select = archive_selectors_fit(write, members);
    Some(
        members
            .iter()
            .filter(|member| {
                (!select || archive_member_selected(write, &member.name) != Some(false))
                    && !excluded
                        .iter()
                        .any(|name| matches!(name, AttrValue::String(name) if *name == member.name))
            })
            .collect(),
    )
}

fn archive_selectors_fit(write: &Effect, members: &[ArchiveMember]) -> bool {
    let selector_bytes = ["archive_member_includes", "archive_member_excludes"]
        .iter()
        .flat_map(|key| match write.attributes.get(*key) {
            Some(AttrValue::List(patterns)) => patterns.as_slice(),
            _ => &[],
        })
        .filter_map(|pattern| match pattern {
            AttrValue::String(pattern) => Some(pattern.len() + 1),
            _ => None,
        })
        .sum::<usize>();
    // Keep the full listing when applying selectors would require too many
    // comparisons on the decision path.
    selector_bytes != 0
        && members
            .iter()
            .try_fold(1_048_576usize / selector_bytes, |remaining, member| {
                remaining.checked_sub(member.name.len() + 1)
            })
            .is_some()
}

/// Keep a member if a selector can match its stored name, including the
/// whole subtree of an included directory for recursive tar selection.
fn archive_member_selected(write: &Effect, name: &str) -> Option<bool> {
    let Some(AttrValue::String(mode)) = write.attributes.get("archive_member_match") else {
        return None;
    };
    if !name.is_ascii()
        || name.contains(['\\', '\0'])
        || name.starts_with('/')
        || name.split('/').any(|part| part == "..")
    {
        return None;
    }
    let patterns = |key| match write.attributes.get(key) {
        Some(AttrValue::List(patterns)) => patterns.as_slice(),
        _ => &[],
    };
    if mode == "path_glob" {
        let matches = |pattern: &AttrValue| {
            let AttrValue::String(pattern) = pattern else {
                return None;
            };
            effinterp_proto::archive_glob_match(pattern, name).ok()
        };
        let includes = patterns("archive_member_includes");
        return Some(
            (includes.is_empty()
                || includes
                    .iter()
                    .any(|pattern| matches(pattern) != Some(false)))
                && !patterns("archive_member_excludes")
                    .iter()
                    .any(|pattern| matches(pattern) == Some(true)),
        );
    }
    let normalize = |path: &str| {
        path.split('/')
            .filter(|part| !matches!(*part, "" | "."))
            .collect::<Vec<_>>()
            .join("/")
    };
    let normalized = normalize(name);
    let includes = patterns("archive_member_includes");
    let mut uncertain = false;
    for pattern in includes {
        let AttrValue::String(pattern) = pattern else {
            return None;
        };
        if !pattern.is_ascii()
            || pattern.contains(['\\', '^', '$'])
            || pattern.starts_with('/')
            || pattern.split('/').any(|part| part == "..")
        {
            uncertain = true;
            continue;
        }
        let pattern = normalize(pattern);
        let recursive = mode != "tar_path_glob";
        if recursive && pattern.is_empty() {
            return Some(true);
        }
        for candidate in std::iter::successors(Some(normalized.as_str()), |candidate| {
            recursive
                .then(|| candidate.rsplit_once('/').map(|(parent, _)| parent))
                .flatten()
        }) {
            let matched = match mode.as_str() {
                "tar_path_glob" | "recursive_path_glob" => {
                    effinterp_proto::archive_glob_match(&pattern, candidate).ok()
                }
                "recursive_component_glob" => (candidate == pattern)
                    .then_some(true)
                    .or_else(|| effinterp_proto::glob_match_hidden(&pattern, candidate).ok()),
                "recursive_literal" => Some(candidate == pattern),
                _ => None,
            };
            match matched {
                Some(true) => return Some(true),
                Some(false) => {}
                None => uncertain = true,
            }
        }
    }
    (!uncertain).then_some(false)
}

/// The last selected entry at a landing path supplies its mode, or the first
/// when extraction keeps existing files. Selection, stripping, collisions
/// with files already on disk, and links can prevent a mode from landing.
pub(crate) fn archive_grants_executable_privilege(
    view: &PlanView<'_>,
    write: &Effect,
    selection: &ResourceExpr,
    may_precede: impl Fn(&Effect) -> bool,
) -> Option<bool> {
    let AttrValue::String(archive) = write.attributes.get("tar_permissions_archive")? else {
        return None;
    };
    let platform = view.authority().platform();
    if platform == nah_proto::ctx::Platform::Windows
        || changed_in_call(view, write, archive, |other| {
            matches!(
                other.operation.as_str(),
                "filesystem.write" | "filesystem.create" | "filesystem.delete" | "filesystem.move"
            ) && may_precede(other)
        })
    {
        return None;
    }
    let members = view.archive_members(archive, false)?;
    let literal_selection = match write.attributes.get("tar_selected_members") {
        Some(AttrValue::List(selected)) => {
            let AttrValue::List(recursive) = write.attributes.get("tar_recursive_members")? else {
                return None;
            };
            Some((selected, recursive))
        }
        None if archive_selectors_fit(write, members) => None,
        _ => return None,
    };
    let AttrValue::List(excluded) = write.attributes.get("tar_excluded_members")? else {
        return None;
    };
    let (folder, _) = observation_bound(selection)?;
    let identity = view.path_identity(&folder);
    let keeps_existing =
        write.attributes.get("keeps_existing_files") == Some(&AttrValue::Bool(true));
    let mut landings = HashMap::new();
    let mut links = HashSet::new();
    for member in members {
        let name = &member.name;
        let excluded_by_name = std::iter::successors(Some(name.as_str()), |suffix| {
            suffix.split_once('/').map(|(_, rest)| rest)
        })
        .any(|suffix| {
            excluded.iter().any(|pattern| {
                matches!(pattern, AttrValue::String(path)
                if suffix == path || below_archive_name(suffix, path))
            })
        });
        if excluded_by_name {
            continue;
        }
        let selected_by_name = if let Some((selected, recursive)) = literal_selection {
            selected.is_empty()
                || selected.iter().any(|selector| matches!(selector, AttrValue::String(path) if name == path))
                || recursive.iter().any(|selector| matches!(selector, AttrValue::String(path) if below_archive_name(name, path)))
        } else {
            archive_member_selected(write, name)?
        };
        if !selected_by_name {
            continue;
        }
        if name.contains(['\\', '\u{fffd}']) {
            return None;
        }
        let components = archive_member_components(write, member)?;
        if components.is_empty() {
            continue;
        }
        let relative = components.join("/");
        let landing = fold_path_spelling(&relative, identity);
        if keeps_existing && landings.contains_key(&landing) {
            continue;
        }
        if member.link {
            links.insert(landing.clone());
        }
        landings.insert(landing, (relative, member.tar_file_mode));
    }
    Some(landings.into_iter().any(|(landing, (relative, mode))| {
        mode.is_some_and(nah_proto::labels::permission_mode::grants_executable_privilege)
            && !std::iter::successors(Some(landing.as_str()), |path| {
                path.rsplit_once('/').map(|(parent, _)| parent)
            })
            .any(|path| links.contains(path))
            && !(keeps_existing && {
                let path = join_lexical_path(&folder, &relative, platform);
                view.observed_path(&path)
                    .is_some_and(|path| path.kind() == PathKind::File)
                    && !archive_mutations(view.plan(), write).any(|other| {
                        // The extraction's own member writes belong to
                        // the collision being judged.
                        other.execution != write.execution
                            && may_precede(other)
                            && !preserves_existing_file(view, other, &path)
                            && mutation_reaches(view, other, &path)
                    })
            })
    }))
}

/// Directory preparation and a direct append leave an observed file in place.
fn preserves_existing_file(view: &PlanView<'_>, effect: &Effect, file: &str) -> bool {
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = &effect.resource
    else {
        return false;
    };
    let flag = |name| effect.attributes.get(name) == Some(&AttrValue::Bool(true));
    match effect.operation.as_str() {
        "filesystem.create" if flag("directory") && flag("parents") => view
            .observed_path(path)
            .is_some_and(|entry| entry.kind() == PathKind::Directory),
        "filesystem.write" if flag("append") => same_path(path, file, view.authority().platform()),
        _ => false,
    }
}

fn below_archive_name(name: &str, parent: &str) -> bool {
    name.strip_prefix(parent)
        .is_some_and(|suffix| suffix.starts_with('/'))
}

/// The extraction's subtree effect stands for its member writes. Use those
/// writes only if both the input and the destination still match what was
/// observed and no member can redirect extraction through a link.
/// Excuse check: any filesystem or process gap keeps the whole subtree write.
fn disjoint_extraction(view: &PlanView<'_>, write: &Effect, archive: &str) -> Option<()> {
    let (input, _) = archive_input(write)?;
    let (folder, _) = observation_bound(&write.resource)?;
    let archive_real = view.observed_entry(archive)?.realpath()?.as_str();
    let input_real = view.observed_entry(input)?.realpath()?.as_str();
    if view.plan().boundaries.iter().any(|boundary| {
        boundary
            .domains
            .iter()
            .any(|domain| matches!(domain.0.as_str(), "filesystem" | "process"))
    }) {
        return None;
    }
    let prior = archive_mutations(view.plan(), write).collect::<Vec<_>>();
    if prior
        .iter()
        .any(|other| mutation_reaches(view, other, input))
    {
        return None;
    }
    let platform = view.authority().platform();
    let overlaps = |a: &str, b: &str| archive_paths_overlap(a, b, platform);
    for member in observed_archive_members(view, write)? {
        if member.link {
            return None;
        }
        let components = archive_member_components(write, member)?;
        if components.is_empty() {
            continue;
        }
        let relative = components.join("/");
        let spelled = join_lexical_path(&folder, &relative, platform);
        let observed = view.observed_path(&spelled)?;
        let landings = [
            spelled.as_str(),
            observed.resolved().as_str(),
            observed.realpath()?.as_str(),
        ];
        if landings.into_iter().any(|landing| {
            [archive, archive_real, input, input_real]
                .into_iter()
                .any(|source| overlaps(landing, source))
        }) || prior.iter().any(|other| {
            landings
                .into_iter()
                .any(|landing| mutation_reaches(view, other, landing))
        }) {
            return None;
        }
    }
    Some(())
}

fn archive_mutations<'a>(plan: &'a Plan, read: &'a Effect) -> impl Iterator<Item = &'a Effect> {
    plan.effects.iter().filter(move |other| {
        !std::ptr::eq(*other, read)
            && other.realm.is_host()
            && !alternative_tar_extraction(read, other)
            && matches!(
                other.operation.as_str(),
                "filesystem.write"
                    | "filesystem.create"
                    | "filesystem.delete"
                    | "filesystem.move"
                    | "filesystem.remove"
            )
            && !crate::bridge::shell_effects_spelled_in_order(plan, read, other)
    })
}

/// A single invocation does not extract once with each implementation.
fn alternative_tar_extraction(left: &Effect, right: &Effect) -> bool {
    left.execution == right.execution
        && left
            .attributes
            .get("tar_dialect")
            .zip(right.attributes.get("tar_dialect"))
            .is_some_and(|(left, right)| left != right)
}

fn mutation_reaches(view: &PlanView<'_>, write: &Effect, path: &str) -> bool {
    if archive_paths_can_escape(write) {
        return true;
    }
    let platform = view.authority().platform();
    let selections = crate::observation_request::finite_members(&write.resource)
        .unwrap_or_else(|| std::slice::from_ref(&write.resource));
    selections.iter().any(|selection| {
        observation_bound(selection).is_none_or(|(bound, _)| {
            let target = view
                .observed_entry(path)
                .and_then(PathObservation::realpath);
            let destination = view.observed_path_for(write, &bound);
            std::iter::once(bound.as_ref())
                .chain(destination.map(|path| path.resolved().as_str()))
                .chain(
                    destination
                        .and_then(PathObservation::realpath)
                        .map(|p| p.as_str()),
                )
                .any(|written| {
                    archive_paths_overlap(written, path, platform)
                        || target.is_some_and(|target| {
                            archive_paths_overlap(written, target.as_str(), platform)
                        })
                })
        })
    })
}

/// The landing's spelling before following existing links. The empty string
/// means stripping leaves no member to extract.
pub(crate) fn archive_member_landing(
    write: &Effect,
    member: &ArchiveMember,
    folder: &str,
    platform: Platform,
) -> Option<String> {
    if let Some(components) = archive_member_components(write, member) {
        return Some(if components.is_empty() {
            String::new()
        } else {
            join_lexical_path(folder, &components.join("/"), platform)
        });
    }
    let AttrValue::String(mode) = write.attributes.get("archive_path_mode")? else {
        return None;
    };
    let (name, strip) = archive_member_name(write, member)?;
    if strip != 0
        || name.is_empty()
        || name.contains(['\0', '\u{fffd}'])
        || platform != Platform::Windows && name.contains('\\')
    {
        return None;
    }
    let landing = if mode == "absolute" && AbsolutePath::new(platform, name.as_str()).is_ok() {
        name
    } else {
        let relative = if mode == "parent" {
            name.trim_start_matches('/')
        } else {
            name.as_str()
        };
        if relative.is_empty() || relative.starts_with(['/', '\\']) || relative.contains(':') {
            return None;
        }
        join_lexical_path(folder, relative, platform)
    };
    Some(landing)
}

fn archive_member_name(write: &Effect, member: &ArchiveMember) -> Option<(String, usize)> {
    let name = match write.attributes.get("member_substitutions") {
        Some(AttrValue::List(rules)) => substituted(&member.name, rules)?,
        Some(_) => return None,
        None => member.name.clone(),
    };
    let strip = match write.attributes.get("strip_components") {
        Some(AttrValue::Int(count)) => usize::try_from(*count).ok()?,
        Some(_) => return None,
        None => 0,
    };
    Some((name, strip))
}

pub(crate) fn archive_paths_overlap(a: &str, b: &str, platform: Platform) -> bool {
    let a = a.to_lowercase();
    let b = b.to_lowercase();
    lexically_contains(&a, &b, platform) || lexically_contains(&b, &a, platform)
}

/// A member's relative landing path: its name rewritten by the write's
/// `member_substitutions` (bsdtar `-s`), with its first `strip_components`
/// components dropped, and empty when that leaves nothing, since tar then
/// extracts no entry for it. Absolute or climbing paths do not identify a
/// write bounded by the extraction folder, nor does a name whose components
/// GNU tar and bsdtar count differently when stripping (a backslash, an empty
/// component), nor a rule this does not read.
pub(crate) fn archive_member_components(
    write: &Effect,
    member: &ArchiveMember,
) -> Option<Vec<String>> {
    let (name, strip) = archive_member_name(write, member)?;
    if name.starts_with(['/', '\\']) {
        return None;
    }
    let components = if strip == 0 {
        name.split(['/', '\\']).collect::<Vec<_>>()
    } else {
        let spelled = name.strip_suffix('/').unwrap_or(&name);
        if spelled.contains('\\') || spelled.split('/').any(str::is_empty) {
            return None;
        }
        spelled.split('/').skip(strip).collect()
    };
    let mut components = components
        .into_iter()
        .filter(|component| !component.is_empty() && *component != ".")
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if components.iter().any(|component| component == "..") {
        return None;
    }
    if write.attributes.get("junk_paths") == Some(&AttrValue::Bool(true))
        && let Some(last) = components.pop()
    {
        components.clear();
        components.push(last);
    }
    if components.first().is_some_and(|name| name.contains(':')) {
        return None;
    }
    Some(components)
}

/// `name` as bsdtar's `-s /old/new/flags` `rules` rewrite it. Each rule in
/// turn rewrites its first match in what earlier matches left unconsumed,
/// which is then all a later rule sees; text before a match and its
/// replacement are final. `None` where a rule may do what this does not
/// read: a pattern with any regular-expression syntax but `.` (one
/// character) and an anchoring leading `^` or trailing `$`, an empty
/// pattern (libarchive versions differ in what follows an empty match), a
/// replacement with `~` (the match) or `\\` (a group), or a flag that
/// rewrites more than once (`g`), restarts from the name's beginning (`b`)
/// or leaves names alone (`R`). Without repetition every match of a pattern
/// is as long as the pattern, so the leftmost is the one bsdtar takes.
fn substituted(name: &str, rules: &[AttrValue]) -> Option<String> {
    let mut rewritten = String::new();
    let mut rest = name;
    for rule in rules {
        let AttrValue::String(rule) = rule else {
            return None;
        };
        let delimiter = rule.chars().next()?;
        let mut parts = rule[delimiter.len_utf8()..].splitn(3, delimiter);
        let (pattern, replacement, flags) = (parts.next()?, parts.next()?, parts.next()?);
        if replacement.contains(['~', '\\']) || !flags.chars().all(|flag| "hHpPrsS".contains(flag))
        {
            return None;
        }
        let start = pattern.starts_with('^');
        let text = pattern.strip_prefix('^').unwrap_or(pattern);
        let end = text.ends_with('$');
        let text = text.strip_suffix('$').unwrap_or(text);
        if text.contains(['[', '\\', '*', '^', '$', '+', '?', '{', '}', '(', ')', '|'])
            || text.is_empty()
            // `.` matches a byte or a character depending on the locale.
            || text.contains('.') && !rest.is_ascii()
        {
            return None;
        }
        let matches_at = |at: usize| {
            rest.get(at..at + text.len()).is_some_and(|candidate| {
                candidate
                    .bytes()
                    .zip(text.bytes())
                    .all(|(byte, wanted)| wanted == b'.' || byte == wanted)
            })
        };
        let last = rest.len().checked_sub(text.len());
        let at = match (start, end) {
            (true, true) => (last == Some(0) && matches_at(0)).then_some(0),
            (true, false) => matches_at(0).then_some(0),
            (false, true) => last.filter(|at| matches_at(*at)),
            (false, false) => last.and_then(|last| (0..=last).find(|at| matches_at(*at))),
        };
        if let Some(at) = at {
            rewritten.push_str(&rest[..at]);
            rewritten.push_str(replacement);
            rest = &rest[at + text.len()..];
        }
    }
    rewritten.push_str(rest);
    Some(rewritten)
}

/// A non-overwriting extraction skips a regular file it finds at this path.
/// Another mutation in the call can invalidate that observation.
fn keeps_installed_program(view: &PlanView<'_>, write: &Effect, program: &str) -> bool {
    write.attributes.get("keeps_existing_files") == Some(&AttrValue::Bool(true))
        && view
            .observed_path(program)
            .is_some_and(|path| path.kind() == PathKind::File)
        && !view.plan().effects.iter().any(|other| {
            !std::ptr::eq(other, write)
                && other.realm.is_host()
                && matches!(
                    other.operation.as_str(),
                    "filesystem.write"
                        | "filesystem.create"
                        | "filesystem.delete"
                        | "filesystem.move"
                )
                && observation_bound(&other.resource).is_none_or(|(path, _)| {
                    lexically_contains(&path, program, view.authority().platform())
                })
        })
}

fn written_in_call(view: &PlanView<'_>, write: &Effect, path: &str) -> bool {
    changed_in_call(view, write, path, |other| {
        matches!(
            other.operation.as_str(),
            "filesystem.write" | "filesystem.create"
        )
    })
}

/// Whether a relevant effect can change this observed path, a directory that
/// contains it, or an entry below it.
fn changed_in_call(
    view: &PlanView<'_>,
    write: &Effect,
    path: &str,
    relevant: impl Fn(&Effect) -> bool,
) -> bool {
    let platform = view.authority().platform();
    view.plan().effects.iter().any(|other| {
        !std::ptr::eq(other, write)
            && other.realm.is_host()
            && relevant(other)
            && !alternative_tar_extraction(write, other)
            && observation_bound(&other.resource).is_none_or(|(written, _)| {
                lexically_contains(path, &written, platform)
                    || lexically_contains(&written, path, platform)
            })
    })
}
