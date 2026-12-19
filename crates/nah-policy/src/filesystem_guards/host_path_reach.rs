//! Host path reach for matched filesystem guard clauses.

use nah_proto::action::pattern_bound;
use nah_proto::effects::{
    EffectResource, Knowledge, Reach, ResourceDetails, ResourceIdentity, ResourceKind, Selection,
};
use nah_proto::guard_host::{GuardHostFacts, LinkedReading};
use nah_proto::labels::build_output::bytecode_cache_directory;
use nah_proto::labels::machine_wide_folder::selects_machine_wide_folder;
use nah_proto::labels::pattern::pattern_reaches;
use nah_proto::labels::raw_storage::{is_raw_storage_or_sysrq, pattern_selects_raw_storage};
use nah_proto::labels::system_tree::{pattern_selects_system_tree, selects_root_or_system_tree};
use nah_proto::labels::temporary_root::{
    lies_under_temporary_root, pattern_reaches_temporary_root,
};
use nah_proto::labels::{HostIntegrityClass, PathScope};

/// Nah's half of a filesystem guard clause, checked after its query matches.
///
/// It always carries the filesystem family's eligibility for an effect in the
/// filesystem domain: the owning execution's filesystem model is trusted (a
/// named interim until the engine certifies model identity: a model selected
/// by basename is trusted only for an executable in a system bin directory).
/// A clause with a `reach` rule also requires the effect to name an
/// identified host target rather than an unresolved or unbound expression; a
/// clause without one is decided by its query whatever the target.
pub struct HostRule {
    /// The effect's condition must not be proven impossible within the
    /// invocation. The rule is broader than the success path: a fallback
    /// after `||`, a branch body, or a condition too large to decide still
    /// reaches the path.
    /// The physical reach Nah summarizes for a Git discard carries no
    /// condition, so its clauses leave this off.
    pub feasible_condition: bool,
    pub reach: Option<ReachRule>,
}

/// A catalog requirement on one path the matched effect reaches.
pub struct ReachRule {
    pub endpoint: ReachEndpoint,
    /// The effect must select its path recursively: a subtree selection or an
    /// explicit recursive request.
    pub recursive: bool,
    pub path: PathRule,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReachEndpoint {
    /// What the effect selects, each member of a finite selection, or a path a
    /// Git discard selection physically replaces or removes.
    Selected,
    /// Where a move's content-preserving transfer lands, when the engine
    /// certifies exactly one destination.
    MoveDestination,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathRule {
    /// The filesystem root or a Linux, macOS or Windows system tree, including
    /// a pattern whose literal bound still reaches one.
    SystemTree,
    /// A whole machine-wide folder or the ordinary entries it holds.
    MachineWideFolder,
    /// The `/*` pattern: every entry of the root.
    EveryRootEntry,
    /// The home root, or a standard personal folder directly under it.
    Home {
        matched_entries_taken_whole: bool,
    },
    /// An observed project root, or a pattern that selects every entry of one.
    ProjectRoot,
    /// Home, system or outside any project, except below a temporary or cache
    /// root or, for a named path, inside the project of a call no Git
    /// repository contains. A pattern below a temporary root is exempt only
    /// when it cannot select a root or a folder above one, by its spelling
    /// or as the observed links on its way read it, and a pattern in a
    /// non-Git project may select a repository, so it stays outside. A
    /// selection whose last component is Python's `__pycache__` takes only
    /// bytecode the interpreter writes again, wherever it lies.
    OutsideWorkspace {
        under_home: bool,
    },
    /// Named interim: raw storage and the kernel crash trigger recognized by
    /// device spelling. The engine types a whole-device destruction as a block
    /// device, but states no raw-storage fact for an ordinary write to a device
    /// path, so the path spelling still decides.
    RawStorageSpelling,
    /// A persistent systemd system or global user unit directory, by path
    /// spelling: a unit write there changes what starts at boot or login
    /// whether or not the path was observed.
    SystemdUnitDirectory,
    HostIntegrity(HostIntegrityClass),
}

/// One path an effect reaches, as the bridge labeled it.
pub struct ReachedPath<'a> {
    pub resource: &'a EffectResource,
    /// The effect removes or relocates the entry itself, so a symlink is
    /// selected as the link rather than its target.
    pub entry: bool,
    pub recursive: bool,
    /// The path of a typed block device, which carries no path labels.
    pub device: Option<&'a str>,
    /// A recursive delete's pattern as the observed links on its way read it
    /// (`ReachedHostPath::linked_readings`).
    pub linked_readings: Option<&'a [LinkedReading]>,
    pub matched_entries_taken_whole: bool,
}

impl ReachRule {
    /// When matching a symlink entry by spelling, host path reach uses the link's lexical path.
    pub fn matches_reached_path(
        &self,
        reached: &ReachedPath<'_>,
        host: &dyn GuardHostFacts,
    ) -> bool {
        (!self.recursive || reached.recursive) && self.path.holds(reached, host)
    }
}

impl PathRule {
    fn holds(self, reached: &ReachedPath<'_>, host: &dyn GuardHostFacts) -> bool {
        let labels = reached.resource.labels.as_ref();
        if labels.is_some_and(|labels| labels.unbounded_archive) {
            return true;
        }
        let target = reached.device.or_else(|| {
            let labels = labels?;
            let endpoint = if reached.entry && labels.is_symlink == Knowledge::Known(true) {
                &labels.lexical
            } else {
                &labels.canonical
            };
            match endpoint {
                Knowledge::Known(path) => Some(path.as_str()),
                Knowledge::Unknown => match &labels.lexical {
                    Knowledge::Known(path) => Some(path.as_str()),
                    Knowledge::Unknown => None,
                },
            }
        });
        let pattern_spelling = match &reached.resource.selection {
            Selection::Pattern { pattern, .. } => Some(pattern.as_str()),
            _ => None,
        };
        let pattern = pattern_spelling.is_some();
        let unresolved =
            matches!(reached.resource.selection, Selection::Unknown) && target.is_none();
        // An unobserved path carries no labels, but the effect's own spelling
        // still names it.
        let spelling = match &reached.resource.identity.details {
            Knowledge::Known(ResourceDetails::Path {
                lexical: Knowledge::Known(path),
            }) => Some(path.as_str()),
            _ => None,
        };
        match self {
            Self::SystemTree => {
                unresolved
                    || labels.is_some_and(|labels| labels.selects_root == Reach::Yes)
                    || target.or(spelling).or(pattern_spelling).is_some_and(|target| {
                        selects_root_or_system_tree(target, host.path_identity(target))
                            || pattern && pattern_selects_system_tree(target, host.path_identity(target))
                    })
            }
            Self::MachineWideFolder => {
                let scope = labels.and_then(|labels| match &labels.scope {
                    Knowledge::Known(scope) => Some(scope),
                    Knowledge::Unknown => None,
                });
                target.or(spelling).or(pattern_spelling).is_some_and(|target| {
                    selects_machine_wide_folder(target, pattern, host.path_identity(target), host.home().as_str(), scope)
                }) || reached.linked_readings.is_some_and(|readings| {
                    readings.iter().any(|reading| {
                        selects_machine_wide_folder(&reading.pattern, true, host.path_identity(&reading.pattern), host.home().as_str(), Some(&reading.scope))
                    })
                })
            }
            Self::EveryRootEntry => pattern && target == Some("/*"),
            Self::Home { matched_entries_taken_whole } => {
                (!matched_entries_taken_whole || reached.matched_entries_taken_whole)
                    && (unresolved
                    || labels.is_some_and(|labels| {
                        labels.selects_home == Reach::Yes
                            || labels.selects_home_folder == Reach::Yes
                    }))
            }
            Self::ProjectRoot => labels.is_some_and(|labels| {
                labels.selects_project == Reach::Yes
                    || match &labels.scope {
                        Knowledge::Known(PathScope::Project { root }) => {
                            pattern
                                && target.is_some_and(|target| {
                                    pattern_selects_project_root(target, root.as_str())
                                })
                        }
                        _ => false,
                    }
            }),
            Self::OutsideWorkspace { under_home } => {
                // A spelling-only home delete is danger evidence for this
                // guard, not resolved scope or an outside-home classification.
                let Some(labels) = labels else {
                    return false;
                };
                let (scope, target) = match (&labels.scope, target) {
                    (Knowledge::Known(scope), Some(target)) => (scope, target),
                    (Knowledge::Unknown, _) if under_home && labels.spells_home_outside_observed_roots => {
                        let Some(spelling) = spelling else {
                            return false;
                        };
                        if host.spells_in_non_git_project_candidate(spelling) {
                            return false;
                        }
                        (&PathScope::Home, spelling)
                    }
                    _ => return false,
                };
                if matches!(scope, PathScope::Project { .. })
                    || !pattern && host.lies_in_non_git_project(target)
                    || bytecode_cache_directory(target)
                {
                    return false;
                }
                let (home, roots) = (host.home().as_str(), host.observed_temporary_roots());
                let platform = host.platform();
                let below_temporary_root =
                    |path| lies_under_temporary_root(path, home, &roots, platform);
                let reaches_temporary_root =
                    |path| pattern_reaches_temporary_root(path, home, &roots, platform);
                let bound_qualifies = !below_temporary_root(target)
                    || pattern
                        && (reached.linked_readings.is_none() || reaches_temporary_root(target));
                let bound_in_home = matches!(scope, PathScope::Home);
                // A glob rooted above home can reach inside it. When the
                // component matcher cannot read the glob, its literal prefix
                // can still rule home out, even within a component.
                let identity = host.path_identity(target);
                let glob_reaches_home = under_home
                    && !bound_in_home
                    && pattern
                    && pattern_reaches(target, home, true, identity).unwrap_or_else(|| {
                        identity.strip_prefix(home, pattern_bound(target)).is_some()
                    });
                // A glob through a directory link can reach the other side of
                // home. Judge that reading where the link leads, including
                // when the glob's own bound is below a temporary root.
                bound_qualifies && (bound_in_home == under_home || glob_reaches_home)
                    || pattern
                        && reached.linked_readings.is_some_and(|readings| {
                            readings.iter().any(|reading| {
                                matches!(reading.scope, PathScope::Home) == under_home
                                    && (reaches_temporary_root(&reading.pattern)
                                        || !matches!(reading.scope, PathScope::Project { .. })
                                            && !below_temporary_root(&reading.pattern))
                            })
                        })
            }
            Self::RawStorageSpelling => {
                // A Windows device-namespace path is never admitted as a
                // policy path, so it has no labels and no lexical spelling;
                // the name the engine gave the host path still spells it.
                let name = match &reached.resource.identity {
                    ResourceIdentity {
                        kind: ResourceKind::HostPath,
                        name: Knowledge::Known(name),
                        ..
                    } => Some(name.as_str()),
                    _ => None,
                };
                target.or(name).is_some_and(|target| {
                    is_raw_storage_or_sysrq(target)
                        || pattern && pattern_selects_raw_storage(pattern_bound(target))
                })
            }
            Self::SystemdUnitDirectory => {
                target.or(spelling).is_some_and(|target| {
                    SYSTEMD_UNIT_DIRECTORIES.iter().any(|directory| {
                        target
                            .strip_prefix(directory)
                            .is_some_and(|suffix| suffix.starts_with('/'))
                    })
                })
            }
            Self::HostIntegrity(class) => labels.is_some_and(|labels| {
                matches!(&labels.host_integrity, Knowledge::Known(classes) if classes.contains(&class))
            }),
        }
    }
}

fn pattern_selects_project_root(target: &str, root: &str) -> bool {
    let Some(suffix) = target.strip_prefix(root) else {
        return false;
    };
    let suffix = if root.ends_with(['/', '\\']) {
        suffix
    } else if let Some(suffix) = suffix.strip_prefix('/') {
        suffix
    } else if let Some(suffix) = suffix.strip_prefix('\\') {
        suffix
    } else {
        return false;
    };
    matches!(suffix, "*" | ".*" | "{*,.*}")
}

const SYSTEMD_UNIT_DIRECTORIES: [&str; 8] = [
    "/etc/systemd/system",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/etc/systemd/user",
    "/usr/local/lib/systemd/user",
    "/usr/lib/systemd/user",
    "/lib/systemd/user",
];
