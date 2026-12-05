//! The annotation of each host plan effect (`EffectAnnotation`): for a
//! filesystem effect, the path label of its selection
//! (`annotate_path_relation`), with its scope, sensitivity, self-protection
//! tier and host-integrity class; for a `process.exec`, the runtime CLI it
//! launches (`runtime_cli`, from
//! `process_protection::annotate_process_with_authority`). `PlanView`
//! computes and caches the annotations; `annotate_plan_effects` is the public
//! entry. The submodules answer the questions an annotation depends on.

use effinterp_proto::{AttrValue, Effect, Plan, ResourceExpr, ResourceIdentity};
use nah_proto::action::FilesystemOperation;
use nah_proto::ctx::{AbsolutePath, Ctx, Platform};
use nah_proto::effect_annotation::{EffectAnnotation, PathLabel};
use nah_proto::observation::{
    Observation, ObservationValue, Observed, PathKind, PathObservation, Root,
};
use nah_proto::runtime_protection::SelfProtectionProjection;

use nah_proto::labels::home_selection::{selects_home, selects_home_folder};
use nah_proto::labels::host_integrity::host_integrity_class;
use nah_proto::labels::lexical_path::{PathIdentity, lexically_contains, same_path};
use nah_proto::labels::nah_protection_tier::{self, NahProtectionTier};
use nah_proto::labels::scope::path_scope;
use nah_proto::labels::sensitivity::sensitivity;
use nah_proto::labels::{HostIntegrityClass, PathScope};

use crate::observation_request::observation_bound;
use crate::plan_view::{PathSelection, PlanView};

mod executed_identity;
mod folder_write;
pub(crate) use folder_write::{
    archive_grants_executable_privilege, archive_input, archive_member_components,
    archive_member_landing, archive_paths_can_escape, archive_paths_overlap,
    external_archive_landings, listed_archive_members,
};
pub(crate) mod listed_selection;
pub(crate) mod process_protection;

use listed_selection::listed_selection;

/// The annotation of every plan effect, in plan order, as a projection of the
/// plan records it.
pub fn annotate_plan_effects(
    plan: &Plan,
    observation: &Observation,
    ctx: &Ctx,
    self_protection: &SelfProtectionProjection,
) -> Vec<EffectAnnotation> {
    PlanView::new(plan, observation, ctx, self_protection).annotations()
}

/// The host facts a path label is judged against: the platform, the home
/// directory, the paths self-protection holds critical, and the plan's view,
/// which shows what a write into a folder carries there.
pub(crate) struct PathLabelContext<'a> {
    pub(crate) platform: Platform,
    pub(crate) home: &'a AbsolutePath,
    pub(crate) critical_paths: &'a [AbsolutePath],
    pub(crate) view: &'a PlanView<'a>,
}

/// The path label of the selection one filesystem effect makes: its scope,
/// sensitivity, protection tier and host-integrity class, and whether the
/// label is of the entry or of the target its links lead to.
///
/// `observed` is the host observation of the path that bounds the selection
/// (`observation_bound`). The observation the plan itself recorded for the
/// effect is labeled when there is one, and `observed` must then agree with
/// it. With neither, or when they disagree, the label is `Unresolved`: the
/// path is unknown, never unlabeled. `selection` states which of the two is
/// labeled; `None` takes the followed target, except for a deletion of a
/// named symbolic link, which takes the entry.
pub(crate) fn annotate_path_relation(
    plan: &Plan,
    effect: &Effect,
    observed: Option<&PathObservation>,
    roots: &[Root],
    context: PathLabelContext<'_>,
    selection: Option<PathSelection>,
) -> (PathSelection, PathLabel) {
    let PathLabelContext {
        platform,
        home,
        critical_paths,
        view,
    } = context;
    let (requested, pattern) = match &effect.resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => (path.as_str(), false),
        ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath { glob: pattern, .. },
        } => (pattern.as_str(), true),
        resource => match crate::observation_request::subtree_root(resource) {
            Some(root) => (root, false),
            None => {
                return (
                    selection.unwrap_or(PathSelection::FollowedTarget),
                    PathLabel::Unresolved,
                );
            }
        },
    };
    // A subset its producer chose by a test that names nothing may be empty
    // and is never all of the pattern's matches, so the pattern's reach says
    // nothing of what the effect takes.
    let subset = crate::observation_request::selection_narrowing(&effect.resource)
        .map(|narrowing| narrowing.subset)
        .unwrap_or_default();
    if subset == effinterp_proto::FsSubset::Unnamed {
        return (
            selection.unwrap_or(PathSelection::FollowedTarget),
            PathLabel::Unresolved,
        );
    }
    let Some((query_path, selection_suffix)) = observation_bound(&effect.resource) else {
        return (
            selection.unwrap_or(PathSelection::FollowedTarget),
            PathLabel::Unresolved,
        );
    };
    let recorded;
    // The engine ran out of requests before it could ask about this path. It
    // drew no conclusion from an answer, so the bridge's own observation of
    // the path stands as it does for an effect the engine never asked about,
    // and a private key spelled `~/.ssh/id_rsa` keeps its label.
    let engine_answer = crate::observation_request::effect_path_observation(plan, effect)
        .filter(|(_, outcome)| !crate::observation_request::refused_by_limit(outcome));
    let (requested, path) = if let Some((original, outcome)) = engine_answer {
        let effinterp_proto::ObservationOutcome::Path(fact) = outcome else {
            return (
                selection.unwrap_or(PathSelection::FollowedTarget),
                PathLabel::Unresolved,
            );
        };
        // A symlink's entry cannot stand in for a refused followed identity.
        if fact.kind == effinterp_proto::PathKind::Symlink && fact.followed.known().is_none() {
            return (
                selection.unwrap_or(PathSelection::FollowedTarget),
                PathLabel::Unresolved,
            );
        }
        let Some(value) = crate::observation_request::recorded_path(fact, platform) else {
            return (
                selection.unwrap_or(PathSelection::FollowedTarget),
                PathLabel::Unresolved,
            );
        };
        recorded = value;
        // Missing later identity is not a contradiction of the recorded answer.
        if let Some(later) = observed.and_then(PathObservation::realpath)
            && Some(later) != recorded.realpath()
        {
            return (
                selection.unwrap_or(PathSelection::FollowedTarget),
                PathLabel::Unresolved,
            );
        }
        (original, &recorded)
    } else {
        let Some(path) = observed else {
            return (
                selection.unwrap_or(PathSelection::FollowedTarget),
                PathLabel::Unresolved,
            );
        };
        (requested, path)
    };
    let access_control = access_control_change(effect);
    let operation = filesystem_operation(effect);
    let selection = selection.unwrap_or_else(|| {
        if !pattern && operation == FilesystemOperation::Delete && path.kind() == PathKind::Symlink
        {
            PathSelection::Entry
        } else {
            PathSelection::FollowedTarget
        }
    });
    let target = match selection {
        PathSelection::Entry => path.resolved().clone(),
        PathSelection::FollowedTarget => path.realpath().unwrap_or_else(|| path.resolved()).clone(),
    };
    let identity = PathIdentity::new(
        platform,
        path.folds_case()
            .or_else(|| observed.and_then(PathObservation::folds_case)),
    );
    let scope = path_scope(&target, roots, home, identity);
    let recursive = effect.attributes.get("recursive") == Some(&AttrValue::Bool(true));
    // The observed directory bounds a pattern; it is not itself selected.
    // Retain the suffix when labeling the canonical spelling so HOME/* does
    // not acquire effects on hidden children merely because HOME was observed.
    // The glob text after its bound. A bound spelled with escapes is not a
    // prefix of the glob's text, so the decoded bound's own suffix stands in.
    let pattern_suffix = requested.strip_prefix(query_path.as_ref()).or_else(|| {
        matches!(
            &effect.resource,
            ResourceExpr::Pattern {
                pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
            } if glob == requested
        )
        .then_some(selection_suffix)
    });
    // A subset chosen by the names its glob spells is labeled by those
    // names. The listing, when there is one, still reads the glob as it is.
    let listed_suffix = pattern_suffix;
    let named = crate::observation_request::named_subset_reading(&effect.resource, requested).map(
        |requested| {
            (
                requested,
                pattern_suffix.map(|suffix| suffix.replace("/**/", "/")),
            )
        },
    );
    let (requested, pattern_suffix) = match &named {
        Some((requested, suffix)) => (requested.as_str(), suffix.as_deref()),
        None => (requested, pattern_suffix),
    };
    let selected_target = if pattern {
        let Some(suffix) = pattern_suffix else {
            return (selection, PathLabel::Unresolved);
        };
        let Ok(selected) = AbsolutePath::new(platform, format!("{}{suffix}", target.as_str()))
        else {
            return (selection, PathLabel::Unresolved);
        };
        selected
    } else {
        target.clone()
    };
    // The engine names an effect by its entry, every parent directory
    // resolved, and states the path the command spelled when the two differ.
    // The lexical classes read that spelling beside the resolved target, so
    // `~/.ssh/authorized_keys` keeps its class where `~/.ssh` is a link.
    let spelled = match &named {
        Some(_) => requested,
        None => spelled_path(effect).unwrap_or(requested),
    };
    let sensitivity = sensitivity(spelled, &selected_target, home, identity, pattern);
    let subtree = crate::observation_request::subtree_root(&effect.resource).is_some();
    let whole_container = protects_whole_container(effect, platform);
    let unnarrowed = effinterp_proto::FsNarrowing::default();
    let narrowing =
        crate::observation_request::selection_narrowing(&effect.resource).unwrap_or(&unnarrowed);
    // The tier the selection itself reaches. Evaluating without the runtime
    // paths distinguishes Nah's own state from the runtime's wiring.
    let installed_executables = view.authority().installed_executables();
    let selected_protection = |critical_paths: &[AbsolutePath]| {
        selected_protection_tier(
            view,
            effect,
            &selected_target,
            identity,
            pattern,
            critical_paths,
        )
    };
    let host_integrity = host_integrity_class(
        operation,
        spelled,
        &selected_target,
        home,
        identity,
        pattern,
        recursive,
    );
    // A removal across a root-wide selection takes every file below its
    // root, as one of the pattern `ROOT/**` does, although the operation does
    // not recurse: `find ~/.ssh -type f -exec rm {} +` removes the keys and
    // leaves the directory. A selection that leaves out names or regular
    // files is not read this way, since the classes do not say which entry
    // kinds and names they protect.
    let removes_files = subtree
        && operation == FilesystemOperation::Delete
        && narrowing.excluded_names.is_empty()
        && (narrowing.kinds.is_empty()
            || narrowing
                .kinds
                .contains(&effinterp_proto::FsEntryKind::File));
    let host_integrity = host_integrity.max(
        removes_files
            .then(|| {
                let below = format!("{}/**", target.as_str().trim_end_matches('/'));
                let selected = AbsolutePath::new(platform, below.as_str()).ok()?;
                host_integrity_class(
                    operation, &below, &selected, home, identity, true, recursive,
                )
            })
            .flatten(),
    );
    // A name selected at any depth reaches the listed entries it matches,
    // not every protected path that shares the literal prefix before its
    // `**`: `HOME/**/.cache` does not reach `~/.ssh`, and `HOME/**/.ss*`
    // does.
    // A root-wide selection is its root and every entry below it. Where its
    // producer says it takes symbolic links (`find -L`, `find -type l`), the
    // listing adds what they lead to exactly as it does for `ROOT/**`.
    let takes_links = subtree
        && narrowing
            .kinds
            .contains(&effinterp_proto::FsEntryKind::Symlink);
    let selection_listing = (pattern || takes_links)
        .then(|| {
            listed_selection(
                if pattern { listed_suffix } else { Some("/**") },
                observed,
                &target,
                platform,
                operation == FilesystemOperation::Delete
                    || effect.operation.as_str() == "filesystem.move",
                operation == FilesystemOperation::Delete,
                operation == FilesystemOperation::Delete && !recursive,
                crate::observation_request::writes_through_links(effect, &effect.resource),
            )
        })
        .flatten();
    let protection_with = |critical_paths: &[AbsolutePath]| match &selection_listing {
        Some((whole, members)) => {
            let listed = members
                .iter()
                .map(|member| {
                    let tier_of = |operation| {
                        nah_protection_tier::nah_narrowed_protection_tier(
                            operation,
                            member,
                            member,
                            roots,
                            home,
                            critical_paths,
                            installed_executables,
                            identity,
                            false,
                            whole_container,
                            &unnarrowed,
                        )
                    };
                    if access_control {
                        strongest_protection(
                            tier_of(operation),
                            tier_of(FilesystemOperation::Delete),
                        )
                    } else {
                        tier_of(operation)
                    }
                })
                .fold(None, strongest_protection);
            // Every entry below the bound stays reached by the pattern itself;
            // the listing adds what its links lead to.
            if *whole {
                strongest_protection(selected_protection(critical_paths), listed)
            } else {
                listed
            }
        }
        None => selected_protection(critical_paths),
    };
    let host_integrity = match &selection_listing {
        Some((whole, members)) => {
            let listed = members
                .iter()
                .filter_map(|member| {
                    host_integrity_class(
                        operation,
                        member.as_str(),
                        member,
                        home,
                        identity,
                        false,
                        recursive,
                    )
                })
                .max();
            if *whole {
                host_integrity.max(listed)
            } else {
                listed
            }
        }
        None => host_integrity,
    };
    let archive = folder_write::archive_extraction(effect);
    let archive_write = archive_member_write(effect);
    let archive_missing = archive && crate::bridge::extraction_archive_missing(view, effect);
    let archive_directory = spelled
        .strip_suffix(selection_suffix)
        .unwrap_or(query_path.as_ref());
    let archive_members = archive
        .then(|| folder_write::listed_archive_members(view, effect, false))
        .flatten();
    let unlisted_archive_write = archive_write && archive_members.is_none();
    let host_integrity = if archive_missing {
        None
    } else if archive {
        let mut complete = archive_members.is_some();
        let mut strongest = None;
        for member in archive_members.iter().flatten() {
            if platform != Platform::Windows && member.name.contains('\\') {
                complete = false;
                continue;
            }
            let Some(spelling) =
                folder_write::archive_member_landing(effect, member, archive_directory, platform)
            else {
                complete = false;
                continue;
            };
            if spelling.is_empty() {
                continue;
            }
            let Some(landing) =
                folder_write::archive_member_landing(effect, member, target.as_str(), platform)
            else {
                complete = false;
                continue;
            };
            let Ok(landing) = AbsolutePath::new(platform, landing) else {
                complete = false;
                continue;
            };
            strongest = strongest.max(host_integrity_class(
                operation, &spelling, &landing, home, identity, false, false,
            ));
        }
        if complete {
            strongest
        } else if host_integrity == Some(HostIntegrityClass::StartupPersistence) {
            // An install prefix may contain a startup directory. An unlisted
            // extraction establishes a startup write only when its destination
            // is itself a startup path.
            strongest.max(host_integrity_class(
                operation,
                archive_directory,
                &target,
                home,
                identity,
                false,
                false,
            ))
        } else {
            strongest.max(host_integrity)
        }
    } else {
        host_integrity
    };
    // A write of the folder that holds Nah's installed program reaches the
    // program when the entries it writes can carry the program's name, and,
    // where nothing shows their names, when the program is installed there:
    // an archive downloaded into that folder may replace it. A change of the
    // folder's own metadata, or its creation, puts no entry there.
    let mut unlisted_archive_at_nah_install = false;
    let places_nah = effect.operation.as_str() == "filesystem.write" && {
        let programs = if archive_write {
            nah_proto::labels::lexical_path::installed_binary_paths(home.as_str(), platform)
                .into_iter()
                .chain(
                    installed_executables
                        .iter()
                        .map(|program| program.as_str().to_owned()),
                )
                .filter(|program| lexically_contains(target.as_str(), program, identity))
                .collect()
        } else {
            nah_protection_tier::installed_nah_in_written_folder(
                selected_target.as_str(),
                home,
                identity,
                pattern,
            )
            .into_iter()
            .collect::<Vec<_>>()
        };
        programs.into_iter().any(|program| {
            let folder = program.rsplit_once(['/', '\\']).map(|(folder, _)| folder);
            let folder_identity = PathIdentity::new(
                platform,
                folder
                    .and_then(|folder| view.observed_path(folder))
                    .or(observed)
                    .and_then(PathObservation::folds_case),
            );
            let entries = folder_write::written_entries(
                view,
                effect,
                target.as_str(),
                &program,
                folder_identity,
            );
            match entries {
                folder_write::FolderEntries::Named => true,
                folder_write::FolderEntries::Others => false,
                // An install path the host did not answer for may hold it.
                folder_write::FolderEntries::Unknown => {
                    let may_replace_nah = view
                        .observed_path(&program)
                        .is_none_or(|observed| observed.kind() != PathKind::Missing);
                    unlisted_archive_at_nah_install = may_replace_nah
                        && archive
                        && !effect.attributes.contains_key("members_stated")
                        && !effect.attributes.contains_key("extracts_from_archive")
                        && folder
                            .is_some_and(|folder| same_path(folder, target.as_str(), identity));
                    may_replace_nah
                }
            }
        })
    };
    let protection_for = |paths| {
        let mut protection = protection_with(paths);
        // Named entries of an unlisted archive still leave link targets
        // unknown, so keep the destination's protection.
        if unlisted_archive_write {
            for directory in [target.as_str(), archive_directory] {
                protection = strongest_protection(
                    protection,
                    nah_protection_tier::unlisted_archive_protection_tier(
                        directory, home, paths, identity,
                    ),
                );
            }
        }
        strongest_protection(
            protection,
            places_nah.then_some(NahProtectionTier::Critical),
        )
    };
    let protection = protection_for(critical_paths);
    let nah_state = protection_for(&[]);
    let protection =
        hook_configuration_protection(effect, spelled, &target, identity, pattern, protection);
    let self_rule = self_rule(protection, nah_state);
    // A write through a matched link changes the file the link leads to, so
    // it carries that file's sensitivity as a write to the named link does.
    let sensitivity = match &selection_listing {
        Some((_, members))
            if sensitivity == nah_proto::labels::Sensitivity::None
                && crate::observation_request::writes_through_links(effect, &effect.resource) =>
        {
            members
                .iter()
                .map(|member| {
                    nah_proto::labels::sensitivity::sensitivity(
                        member.as_str(),
                        member,
                        home,
                        identity,
                        false,
                    )
                })
                .find(|value| *value != nah_proto::labels::Sensitivity::None)
                .unwrap_or(sensitivity)
        }
        _ => sensitivity,
    };
    // The missing input releases user-file guards. Self-protection keeps
    // the destination's tier because the input can appear after the decision.
    let sensitivity = if archive_missing {
        nah_proto::labels::Sensitivity::None
    } else {
        sensitivity
    };
    let selects_root = matches!(&scope, PathScope::Project { root } if same_path(root.as_str(), target.as_str(), identity));
    let selects_home = selects_home(target.as_str(), home.as_str(), identity, false)
        || selects_home(spelled, home.as_str(), identity, pattern);
    let selects_home_folder = selects_home_folder(target.as_str(), home.as_str(), identity, false)
        || selects_home_folder(spelled, home.as_str(), identity, pattern);
    (
        selection,
        PathLabel::Resolved {
            path: target,
            scope,
            sensitivity,
            protection,
            self_rule,
            unlisted_archive_at_nah_install,
            host_integrity,
            selects_root,
            selects_home,
            selects_home_folder,
        },
    )
}

/// The `self` rule a blocking `protection` falls under: Nah's own state when
/// `nah_state`, the tier reached without the agent runtime's protected paths
/// or hook configuration, still blocks; the runtime's wiring otherwise.
pub(crate) fn self_rule(
    protection: Option<NahProtectionTier>,
    nah_state: Option<NahProtectionTier>,
) -> Option<nah_proto::labels::SelfRule> {
    use NahProtectionTier::{Critical, Permanent};
    use nah_proto::labels::SelfRule::{AgentConfigChange, NahConfigChange};
    match (protection, nah_state) {
        (Some(Critical | Permanent), Some(Critical | Permanent)) => Some(NahConfigChange),
        (Some(Critical | Permanent), _) => Some(AgentConfigChange),
        _ => None,
    }
}

/// The path the command spelled, where the engine renamed the effect's
/// resource from it (`spelled_path`, set in `PlanBuilder::effect`).
pub(crate) fn spelled_path(effect: &Effect) -> Option<&str> {
    match effect.attributes.get("spelled_path") {
        Some(AttrValue::String(path)) => Some(path),
        _ => None,
    }
}

fn archive_member_write(effect: &Effect) -> bool {
    folder_write::archive_extraction(effect)
        || effect.attributes.get("archive_members") == Some(&AttrValue::Bool(true))
}

/// The sensitivity a concrete path effect establishes by spelling alone,
/// when its identity could not be observed. A non-secret spelling does not
/// establish that the path is safe: its sensitivity remains unknown.
pub(crate) fn lexical_sensitivity(
    effect: &Effect,
    home: &AbsolutePath,
    platform: Platform,
) -> Option<nah_proto::labels::Sensitivity> {
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = &effect.resource
    else {
        return None;
    };
    let target = AbsolutePath::new(platform, path.as_str()).ok()?;
    let label = sensitivity(
        spelled_path(effect).unwrap_or(path),
        &target,
        home,
        platform,
        false,
    );
    (label != nah_proto::labels::Sensitivity::None).then_some(label)
}

/// The protection tier named by a concrete path even if its identity could
/// not be observed. Only positive tiers survive: absence proves nothing.
pub(crate) fn lexical_protection(
    view: &PlanView<'_>,
    effect: &Effect,
) -> Option<(NahProtectionTier, nah_proto::labels::SelfRule)> {
    if filesystem_operation(effect) == FilesystemOperation::Read {
        return None;
    }
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = &effect.resource
    else {
        return None;
    };
    let authority = view.authority();
    let platform = authority.platform();
    let target = AbsolutePath::new(platform, path.as_str()).ok()?;
    let spelled = spelled_path(effect).unwrap_or(path);
    let spelled_target = (spelled != path)
        .then(|| AbsolutePath::new(platform, spelled).ok())
        .flatten();
    let protection_for = |critical_paths: &[AbsolutePath]| {
        let tier_of = |path| {
            selected_protection_tier(view, effect, path, platform.into(), false, critical_paths)
        };
        strongest_protection(tier_of(&target), spelled_target.as_ref().and_then(tier_of))
    };
    let nah_state = protection_for(&[]);
    let protection = hook_configuration_protection(
        effect,
        spelled,
        &target,
        platform.into(),
        false,
        protection_for(authority.critical_paths()),
    );
    Some((protection?, self_rule(protection, nah_state)?))
}

/// The spelling of a concrete recursive delete in home outside the
/// observed project roots. This is positive lexical reach, not resolved scope.
/// An unavailable root observation cannot establish that a path is outside
/// the project.
pub(crate) fn lexical_home_delete<'a>(view: &PlanView<'_>, effect: &'a Effect) -> Option<&'a str> {
    let authority = view.authority();
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = &effect.resource
    else {
        return None;
    };
    let platform = authority.platform();
    let target = AbsolutePath::new(platform, path.as_str()).ok()?;
    (effect.operation.as_str() == "filesystem.delete"
        && effect.attributes.get("recursive") == Some(&AttrValue::Bool(true))
        && same_path(
            path,
            &nah_proto::labels::lexical_path::lexically_normalized(path, platform),
            platform,
        )
        && path_scope(
            &target,
            authority.observed_root_set()?,
            authority.home(),
            platform,
        ) == PathScope::Home)
        .then_some(path.as_str())
}

/// Recursive metadata mutation takes the whole container: a stated
/// access-control action (chmod -R, chown -R), one applied to a directory
/// and its whole subtree (find DIR -exec chmod ... {}), or a metadata write.
/// Only the exact two-member union of DIR and DIR/** counts as the whole
/// subtree. This relies on effinterp-engine's find model
/// (`models/find.rs`), which emits that union once per root the tests may
/// select and states on it the entry kinds and names that -type and
/// ! -name leave out; the tier reads that narrowing below. It emits no
/// bounded selection for a HOME search with -path.
fn protects_whole_container(effect: &Effect, platform: Platform) -> bool {
    let operation = filesystem_operation(effect);
    let recursive = effect.attributes.get("recursive") == Some(&AttrValue::Bool(true));
    operation == FilesystemOperation::Delete
        || operation == FilesystemOperation::Write && recursive
        || access_control_change(effect)
            && (recursive || crate::observation_request::subtree_root(&effect.resource).is_some())
        || directory_install_may_remove_search(effect, platform)
        || recursive && effect.attributes.get("metadata") == Some(&AttrValue::Bool(true))
}

/// The tier of the selected path itself, without observed folder members.
/// Both resolved and spelling-only selections use the same access-control
/// and operation rules.
fn selected_protection_tier(
    view: &PlanView<'_>,
    effect: &Effect,
    target: &AbsolutePath,
    identity: PathIdentity,
    pattern: bool,
    critical_paths: &[AbsolutePath],
) -> Option<NahProtectionTier> {
    let authority = view.authority();
    let platform = authority.platform();
    let home = authority.home();
    let operation = filesystem_operation(effect);
    let access_control = access_control_change(effect);
    let revokes_directory_access = directory_install_may_remove_search(effect, platform);
    let recursive = effect.attributes.get("recursive") == Some(&AttrValue::Bool(true));
    let subtree = crate::observation_request::subtree_root(&effect.resource).is_some();
    let unnarrowed = effinterp_proto::FsNarrowing::default();
    // The narrowing says which entries the operation is applied to. One that
    // reaches inside what it is applied to takes the entries the narrowing
    // left out as well: a recursive operation, a move or the removal it
    // states for what it moved away, or an access-control change that does
    // not provably keep a directory's contents usable. A nonrecursive
    // removal of entries (rm, unlink, rmdir) keeps the narrowing.
    let narrowing = if recursive
        || operation == FilesystemOperation::Delete
            && !crate::observation_request::removes_entries_only(view.plan(), effect)
        || effect.operation.as_str() == "filesystem.move"
        || access_control && !keeps_enclosed_access(effect)
        || revokes_directory_access
    {
        &unnarrowed
    } else {
        crate::observation_request::selection_narrowing(&effect.resource).unwrap_or(&unnarrowed)
    };
    let tier_of = |operation| {
        nah_protection_tier::nah_narrowed_protection_tier(
            operation,
            target,
            target,
            authority.observed_roots(),
            home,
            critical_paths,
            authority.installed_executables(),
            identity,
            pattern,
            protects_whole_container(effect, platform),
            narrowing,
        )
    };
    // The delete classifier leaves removing the whole home to the machine
    // guard. Losing search access cuts off Nah's state too.
    if !pattern
        && platform != Platform::Windows
        && same_path(home.as_str(), target.as_str(), identity)
        && (revokes_directory_access || access_control && may_remove_home_access(effect))
    {
        return Some(NahProtectionTier::Critical);
    }
    // An access-control change also carries the tier of the paths it
    // encloses unless its literal mode provably keeps them usable.
    if revokes_directory_access {
        strongest_protection(tier_of(operation), tier_of(FilesystemOperation::Delete))
    } else if access_control {
        let enclosed = (recursive || subtree || pattern || !keeps_enclosed_access(effect))
            .then(|| tier_of(FilesystemOperation::Delete))
            .flatten();
        strongest_protection(tier_of(operation), enclosed)
    } else {
        tier_of(operation)
    }
}

/// The host-integrity class a concrete path effect reaches by its spelling
/// alone. It stands in when the host could not observe the path (an unreadable
/// parent such as `/etc/sudoers.d`): the spelling still names a protected
/// surface, so the class holds even without the followed identity. `None`
/// establishes nothing; it is not evidence that no class applies.
pub(crate) fn lexical_host_integrity(
    effect: &Effect,
    home: &AbsolutePath,
    platform: Platform,
) -> Option<nah_proto::labels::HostIntegrityClass> {
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = &effect.resource
    else {
        return None;
    };
    let target = AbsolutePath::new(platform, path.as_str()).ok()?;
    host_integrity_class(
        filesystem_operation(effect),
        spelled_path(effect).unwrap_or(path),
        &target,
        home,
        platform,
        false,
        effect.attributes.get("recursive") == Some(&AttrValue::Bool(true)),
    )
}

/// Content evidence can establish a hook disable even on configuration files
/// outside the installed hook paths. A resulting document takes precedence
/// over inserted fragments or partial JSON members.
fn hook_configuration_protection(
    effect: &Effect,
    spelled: &str,
    target: &AbsolutePath,
    identity: PathIdentity,
    pattern: bool,
    protection: Option<NahProtectionTier>,
) -> Option<NahProtectionTier> {
    if filesystem_operation(effect) != FilesystemOperation::Write {
        return protection;
    }
    let disables = |content: &str, whole_document: bool| {
        [spelled, target.as_str()].iter().any(|path| {
            effect.attributes.get("append") != Some(&AttrValue::Bool(true))
                && nah_proto::runtime_protection::disables_hook_configuration(
                    path,
                    content,
                    whole_document,
                    identity,
                )
                || !pattern
                    && nah_proto::runtime_protection::is_claude_settings_path(path, identity)
                    && nah_proto::runtime_protection::claude_settings_disable_hooks(content)
        })
    };
    let disabled = match effect.attributes.get("resulting_content") {
        Some(AttrValue::String(content)) => disables(content, true),
        _ => ["written_content", "written_json_fields"]
            .iter()
            .any(|attribute| {
                let whole_document = *attribute == "written_content"
                    && effect.attributes.get("in_place") != Some(&AttrValue::Bool(true))
                    && effect.attributes.get("truncate") != Some(&AttrValue::Bool(false));
                matches!(effect.attributes.get(*attribute), Some(AttrValue::String(content))
                    if disables(content, whole_document))
            }),
    };
    if disabled {
        strongest_protection(protection, Some(NahProtectionTier::Critical))
    } else {
        protection
    }
}

/// The stronger of two protection tiers: Permanent over Critical.
/// `NahProtectionTier` declares no order of its own.
fn strongest_protection(
    left: Option<NahProtectionTier>,
    right: Option<NahProtectionTier>,
) -> Option<NahProtectionTier> {
    use NahProtectionTier::{Critical, Permanent};
    match (left, right) {
        (Some(Permanent), _) | (_, Some(Permanent)) => Some(Permanent),
        (Some(Critical), _) | (_, Some(Critical)) => Some(Critical),
        (None, None) => None,
    }
}

/// Reports whether the effect states a permission or ownership change. A bare
/// metadata effect does not say whether it reads or mutates, so only a stated
/// access-control action counts.
pub(crate) fn access_control_change(effect: &Effect) -> bool {
    effect.operation.as_str() == "filesystem.metadata"
        && matches!(
            effect.attributes.get("action"),
            Some(AttrValue::String(action))
                if matches!(action.as_str(), "chmod" | "chown" | "chgrp" | "chattr" | "setfacl")
        )
}

fn may_remove_home_access(effect: &Effect) -> bool {
    use nah_proto::labels::permission_mode::chmod_removes_directory_search;

    effect.attributes.get("acl_edit") == Some(&AttrValue::Bool(true))
        || matches!(effect.attributes.get("action"), Some(AttrValue::String(action))
            if matches!(action.as_str(), "chown" | "chgrp"))
        || matches!((effect.attributes.get("action"), effect.attributes.get("spec")),
            (Some(AttrValue::String(action)), Some(AttrValue::String(spec)))
                if action == "chmod" && chmod_removes_directory_search(spec))
}

fn directory_install_may_remove_search(effect: &Effect, platform: Platform) -> bool {
    use nah_proto::labels::permission_mode::install_removes_directory_search;

    platform != Platform::Windows
        && effect.operation.as_str() == "filesystem.create"
        && effect.attributes.get("directory") == Some(&AttrValue::Bool(true))
        && match effect.attributes.get("mode") {
            Some(AttrValue::String(mode)) => {
                install_removes_directory_search(mode, platform == Platform::Macos)
            }
            _ => effect.attributes.get("mode_specified") == Some(&AttrValue::Bool(true)),
        }
}

/// Whether a chmod's literal octal `spec` leaves the entries a directory
/// encloses as reachable and as safe as before. Nah observes no ownership, so
/// the account that runs Nah may be the owner, in the group, or neither (a
/// root-owned `/usr/local/bin`): every class keeps search, the owner keeps
/// read and write too, neither group nor others may write, so no one else can
/// replace what it holds, and no setuid, setgid or sticky bit is set.
/// chmod(1) applies a numeric mode exactly, whatever the umask. A symbolic
/// mode depends on the prior mode, so it never qualifies.
fn keeps_enclosed_access(effect: &Effect) -> bool {
    matches!(effect.attributes.get("action"), Some(AttrValue::String(action)) if action == "chmod")
        && matches!(
            effect.attributes.get("spec"),
            Some(AttrValue::String(spec))
                if !spec.is_empty()
                    && spec.bytes().all(|byte| matches!(byte, b'0'..=b'7'))
                    && u32::from_str_radix(spec, 8)
                        .is_ok_and(|mode| mode & 0o711 == 0o711 && mode & 0o7022 == 0)
        )
}

/// The filesystem operation a path effect is labeled as. A stated
/// access-control change is a write, a bare metadata effect a read, and any
/// operation that is neither a read nor a delete a write.
pub(super) fn filesystem_operation(effect: &Effect) -> FilesystemOperation {
    if access_control_change(effect) {
        return FilesystemOperation::Write;
    }
    match effect.operation.as_str().rsplit('.').next() {
        Some("read" | "metadata") => FilesystemOperation::Read,
        Some("delete" | "remove") => FilesystemOperation::Delete,
        _ => FilesystemOperation::Write,
    }
}

/// The project roots the observation found. No successful roots answer
/// is unknown, distinct from successfully observing no roots.
pub(crate) fn observed_roots(observation: &Observation) -> Option<Vec<Root>> {
    observation
        .facts()
        .iter()
        .find_map(|fact| match fact.value() {
            ObservationValue::Roots {
                observed: Observed::Ok { value },
            } => Some(value.clone()),
            _ => None,
        })
}
