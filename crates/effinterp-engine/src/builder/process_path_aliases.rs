use effinterp_proto::{
    ExecutionNodeRef, OsDialect, ResourceExpr, ResourceIdentity, ResourcePattern,
};

use super::PlanBuilder;
use crate::process_paths::{ProcessPathAlias, read_process_path_aliases};
use crate::value::unresolved_resource;

impl PlanBuilder {
    /// The resources a filesystem effect on `resource` is recorded on, one
    /// effect each, read through the per-process aliases of the process
    /// that opens it ([`crate::process_paths`]) on a host whose dialect has
    /// `/proc`: Linux, WSL included. `/proc/self/root/etc` is `/etc`, and
    /// `/proc/self/cwd/x` is `x` in the current execution's working
    /// directory. Another process's root (`/proc/1/root/etc`) keeps its
    /// spelling beside the path it possibly reaches, recorded last, so a
    /// danger check sees `/etc` while no excuse can rest on it. Elsewhere,
    /// and in a container or remote realm, the resource is returned as it
    /// came.
    pub(super) fn read_effect_process_aliases(&self, resource: ResourceExpr) -> Vec<ResourceExpr> {
        if !self.is_host_realm() {
            return vec![resource];
        }
        self.read_process_aliases_in(resource, self.current_execution())
    }

    /// `resource` as [`Self::read_effect_process_aliases`] reads it for an
    /// effect of `execution`, whose working directory `/proc/self/cwd`
    /// names: the names a recorded effect carries for a path its command
    /// spelled through an alias.
    pub(super) fn read_process_aliases_in(
        &self,
        resource: ResourceExpr,
        execution: ExecutionNodeRef,
    ) -> Vec<ResourceExpr> {
        if !self.host_has_proc_filesystem() {
            return vec![resource];
        }
        let cwd = self
            .execution_nodes
            .get(execution.0 as usize)
            .and_then(|node| node.cwd.as_ref());
        process_alias_readings(resource, cwd, self.path_platform)
    }

    /// The path a process whose working directory is `cwd` reaches when it
    /// names `resource`, read through per-process aliases as
    /// [`Self::read_effect_process_aliases`] reads an effect's: for a step
    /// that uses a path without recording an effect on it, such as `cd`
    /// entering it or a shell finding the script it runs. Several possible
    /// paths, as through another process's root, are their union. On a
    /// host without `/proc`, or in another realm, it is `resource`.
    pub(crate) fn read_path_process_aliases(
        &self,
        resource: ResourceExpr,
        cwd: Option<&ResourceExpr>,
    ) -> ResourceExpr {
        if !self.proc_filesystem_here() {
            return resource;
        }
        let readings = process_alias_readings(resource.clone(), cwd, self.path_platform);
        // A path that crosses no alias keeps its spelling: a caller may
        // still walk its `..` through the links the host shows.
        if readings == [resource.clone()] {
            return resource;
        }
        let mut readings = readings
            .into_iter()
            .map(|reading| effinterp_proto::normalize_resource(reading, self.path_platform))
            .collect::<Vec<_>>();
        if readings.len() == 1 {
            readings.pop().expect("one reading")
        } else {
            ResourceExpr::Union {
                alternatives: readings,
            }
        }
    }

    /// Whether the paths the current realm opens have `/proc`: the host
    /// realm of a host that has it ([`Self::host_has_proc_filesystem`]).
    pub(crate) fn proc_filesystem_here(&self) -> bool {
        self.is_host_realm() && self.host_has_proc_filesystem()
    }

    /// Whether the analyzed host has `/proc`: Linux, WSL included. macOS
    /// and Windows have none, and an unknown dialect is not assumed to.
    pub(crate) fn host_has_proc_filesystem(&self) -> bool {
        crate::nest::subject_context(&self.subject)
            .is_some_and(|context| context.os_dialect == OsDialect::Linux)
    }
}

/// What one alias reading of a path gives: the spelling itself first where
/// the reading is only possible, so the labelable path comes last.
fn alias_readings(
    spelled: ResourceExpr,
    alias: Option<ProcessPathAlias>,
    reached: impl FnOnce(String) -> ResourceExpr,
    beneath_cwd: impl FnOnce(String) -> ResourceExpr,
) -> Vec<ResourceExpr> {
    match alias {
        None => vec![spelled],
        Some(ProcessPathAlias::Path(path)) => vec![reached(path)],
        Some(ProcessPathAlias::BeneathCwd(rest)) => vec![beneath_cwd(rest)],
        Some(ProcessPathAlias::OtherProcessRoot(path)) => vec![spelled, reached(path)],
        Some(ProcessPathAlias::Unnamed) => vec![spelled, unresolved_resource("filesystem")],
    }
}

fn process_alias_readings(
    resource: ResourceExpr,
    cwd: Option<&ResourceExpr>,
    platform: effinterp_proto::PathPlatform,
) -> Vec<ResourceExpr> {
    let cwd_text = match cwd {
        Some(ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        }) if path.starts_with('/') => Some(path.as_str()),
        _ => None,
    };
    match resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { ref path },
        } => {
            let alias = read_process_path_aliases(path, cwd_text);
            alias_readings(
                resource,
                alias,
                |path| crate::value::fs_path_resource(&path),
                |rest| crate::paths::resolve_fs_path_with_cwd(&rest, cwd.cloned()),
            )
        }
        ResourceExpr::Pattern {
            pattern:
                ResourcePattern::FsPath {
                    ref glob,
                    ref narrowing,
                },
        } => {
            // A glob's cwd is spelled into it escaped, as
            // `paths::filesystem_glob` joins it.
            let escaped_cwd = cwd_text.map(crate::paths::escape_fs_glob_path);
            let alias = read_process_path_aliases(glob, escaped_cwd.as_deref());
            let narrowing = narrowing.clone();
            alias_readings(
                resource,
                alias,
                |glob| ResourceExpr::Pattern {
                    pattern: ResourcePattern::FsPath { glob, narrowing },
                },
                |rest| crate::paths::filesystem_glob(&rest, cwd.cloned(), platform),
            )
        }
        // A union is one effect on one of its alternatives.
        ResourceExpr::Union { alternatives } => vec![ResourceExpr::Union {
            alternatives: alternatives
                .into_iter()
                .flat_map(|alternative| process_alias_readings(alternative, cwd, platform))
                .collect(),
        }],
        ResourceExpr::Join { ref parts } => {
            // `/proc/self/root/$X` with several values of X is a path for
            // each.
            if let Some((index, alternatives)) =
                parts
                    .iter()
                    .enumerate()
                    .find_map(|(index, part)| match part {
                        ResourceExpr::Union { alternatives } => Some((index, alternatives)),
                        _ => None,
                    })
            {
                let mut aliased = false;
                let readings = alternatives
                    .iter()
                    .flat_map(|alternative| {
                        let mut parts = parts.clone();
                        parts[index] = alternative.clone();
                        let one = effinterp_proto::normalize_resource(
                            ResourceExpr::Join { parts },
                            platform,
                        );
                        let readings = process_alias_readings(one.clone(), cwd, platform);
                        aliased |= readings != [one];
                        readings
                    })
                    .collect();
                return if aliased {
                    vec![ResourceExpr::Union {
                        alternatives: readings,
                    }]
                } else {
                    vec![resource]
                };
            }
            // `/proc/self/root$HOME` is a join until its parts fold.
            let folded = effinterp_proto::normalize_resource(resource.clone(), platform);
            let ResourceExpr::Join { parts } = &folded else {
                let readings = process_alias_readings(folded.clone(), cwd, platform);
                return if readings == [folded] {
                    vec![resource]
                } else {
                    readings
                };
            };
            let (alias, tail) = match unknown_process_entry(parts) {
                Some(entry) => entry,
                None => match known_join_head(parts, cwd_text) {
                    Some(entry) => entry,
                    None => return vec![resource],
                },
            };
            alias_readings(
                resource,
                Some(alias),
                |path| join_reached_path(&path, tail, platform),
                |_| unresolved_resource("filesystem"),
            )
        }
        resource => vec![resource],
    }
}

/// A join whose literal start crosses a per-process alias, as
/// `/proc/self/root/etc/$X`: what its directory part reaches, and the rest
/// of the join after it, starting with the text of the head past its last
/// `/`. A head that reaches no alias leaves the join as spelled.
fn known_join_head<'a>(
    parts: &'a [ResourceExpr],
    cwd: Option<&str>,
) -> Option<(ProcessPathAlias, JoinTail<'a>)> {
    let [
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path: head },
        },
        rest @ ..,
    ] = parts
    else {
        return None;
    };
    let (directory, name) = head.rsplit_once('/')?;
    let alias = read_process_path_aliases(if directory.is_empty() { "/" } else { directory }, cwd)?;
    Some((alias, JoinTail { name, rest }))
}

/// What follows the directory a join's alias reading replaces: `name`, the
/// text up to the join's next part, and the parts after it.
struct JoinTail<'a> {
    name: &'a str,
    rest: &'a [ResourceExpr],
}

/// The join a reached directory `path` makes with the tail spelled after
/// it, as one resource.
fn join_reached_path(
    path: &str,
    tail: JoinTail<'_>,
    platform: effinterp_proto::PathPlatform,
) -> ResourceExpr {
    let head = format!("{}/{}", path.trim_end_matches('/'), tail.name);
    if tail.rest.is_empty() {
        return crate::value::fs_path_resource(&head);
    }
    let parts = std::iter::once(ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path: head },
    })
    .chain(tail.rest.iter().cloned())
    .collect();
    effinterp_proto::normalize_resource(ResourceExpr::Join { parts }, platform)
}

/// `/proc/$pid/root/etc` with a pid the plan does not know: possibly
/// another process's root, so possibly `/etc`; `/proc/$pid/cwd/x` names a
/// path the plan cannot. The rest of the join after the entry, as in
/// `/proc/$pid/root/etc/$X`, follows the root it reaches.
fn unknown_process_entry(parts: &[ResourceExpr]) -> Option<(ProcessPathAlias, JoinTail<'_>)> {
    let [
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path: proc },
        },
        process,
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path: entry },
        },
        rest @ ..,
    ] = parts
    else {
        return None;
    };
    if proc.trim_end_matches('/') != "/proc"
        || matches!(
            process,
            ResourceExpr::Concrete { .. } | ResourceExpr::Literal { .. }
        )
    {
        return None;
    }
    let entry = entry.trim_start_matches('/');
    let (name, beneath) = entry.split_once('/').unwrap_or((entry, ""));
    match name {
        "root" => {
            let (directory, name) = beneath.rsplit_once('/').unwrap_or(("", beneath));
            let reached = effinterp_proto::normalize_path(
                &format!("/{directory}"),
                effinterp_proto::PathPlatform::Posix,
            );
            Some((
                ProcessPathAlias::OtherProcessRoot(reached),
                JoinTail { name, rest },
            ))
        }
        "cwd" => Some((ProcessPathAlias::Unnamed, JoinTail { name: "", rest })),
        _ => None,
    }
}
