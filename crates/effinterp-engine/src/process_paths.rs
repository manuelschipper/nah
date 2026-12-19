//! Per-process path aliases: names that resolve in the process that opens
//! them, the one home every filesystem effect's path is read through.
//!
//! On Linux (WSL included) `/proc/self/root` and `/proc/thread-self/root`
//! name the opening process's root directory, normally `/`;
//! `/proc/self/cwd` names its working directory; `/dev/fd` is a link to
//! `/proc/self/fd` and `/dev/stdin` to `/proc/self/fd/0`; and
//! `/proc/<pid>/root` and `/proc/<pid>/cwd` name another process's. A
//! lexical reading leaves all of them as unknown paths, so `rm -rf
//! /proc/self/root/etc` would look like nothing in particular. Walking them
//! as the kernel does gives the path the effect reaches.
//!
//! [`read_process_path_aliases`] is the walk. The builder applies it to
//! every filesystem effect it records on a host whose dialect has `/proc`
//! (`PlanBuilder::read_effect_process_aliases`), and the path resolver keeps
//! a spelling whose `..` climbs out of one of these links unnormalized until
//! then ([`climbs_process_link`]): the lexical collapse would turn
//! `/proc/self/cwd/..` into `/proc/self`, where the kernel goes to the
//! working directory's parent. macOS has no `/proc`, so there the paths stay
//! plain, and the effect's ordinary normalization collapses them.
//!
//! Unsupported: a process whose root a `chroot` changed. `/proc/self/root`
//! is read as `/`, the root every other path of the plan is read against.

/// Whether `path` lies in a namespace that resolves in the process that opens
/// it (`/dev/fd/3`, `/proc/self/environ`). The host's answer, made in Nah's
/// own process, does not describe it (on Linux `/dev/fd` is a link to
/// `/proc/self/fd`, which follows to Nah's pid), so such a path keeps its
/// spelling and the descriptor model reads it lexically.
pub(crate) fn is_per_process(path: &str) -> bool {
    ["/dev/fd/", "/proc/self/", "/proc/thread-self/"]
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

/// A path operand that opens the process's own standard input: Linux and
/// macOS expose descriptor 0 at `/dev/stdin` and `/dev/fd/0`, and Linux also
/// at `/proc/self/fd/0` and through every alias [`named_descriptor`] walks,
/// so a program reading it reads its standard input, as `-` would make it.
/// `proc_filesystem` says the host has `/proc`.
pub(crate) fn names_stdin_descriptor(operand: &str, proc_filesystem: bool) -> bool {
    named_descriptor(operand, None, proc_filesystem).as_deref() == Some("0")
}

/// The descriptor of the opening process a path's literal start names, as
/// the text of its number: `/dev/fd/3` is `3`, `/dev/stdin` is `0`, and
/// `/dev/fd/` is the empty text, for a number the rest of the word spells
/// (`/dev/fd/$fd`). `/dev/fd` and `/dev/std*` exist on Linux and macOS. On a
/// host with `/proc` (`proc_filesystem`) the path is first walked through
/// per-process aliases ([`read_process_path_aliases`], with the opener's
/// working directory `cwd`), so `/proc/self/fd/3`,
/// `/proc/self/root/dev/stdin` and `/dev/fd/../../self/fd/0` name
/// descriptors too.
pub(crate) fn named_descriptor(
    prefix: &str,
    cwd: Option<&str>,
    proc_filesystem: bool,
) -> Option<String> {
    let (directory, last) = prefix.rsplit_once('/')?;
    let directory = if directory.is_empty() { "/" } else { directory };
    let physical = if proc_filesystem {
        match read_process_path_aliases(directory, cwd) {
            None => lexical(directory),
            Some(ProcessPathAlias::Path(path)) => path,
            Some(_) => return None,
        }
    } else {
        directory.to_string()
    };
    let components: Vec<String> = physical
        .split('/')
        .filter(|component| !component.is_empty())
        .map(str::to_string)
        .collect();
    let names: Vec<&str> = components.iter().map(String::as_str).collect();
    let standard = match last {
        "stdin" => Some("0"),
        "stdout" => Some("1"),
        "stderr" => Some("2"),
        _ => None,
    };
    match names.as_slice() {
        ["dev"] => standard.map(str::to_string),
        ["dev", "fd"] => Some(last.to_string()),
        _ if proc_filesystem && descriptor_entry(&components) == Some(None) => {
            Some(last.to_string())
        }
        _ => None,
    }
}

/// What a path read through per-process aliases reaches, as
/// [`read_process_path_aliases`] walks it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProcessPathAlias {
    /// The absolute path the opening process reaches.
    Path(String),
    /// A path beneath the opening process's working directory, which the
    /// walk was given no concrete path for: the rest of the spelling,
    /// relative to it (`.` for the directory itself).
    BeneathCwd(String),
    /// Through another process's root, which is `/` unless that process
    /// changed it: possibly this absolute path. A danger check reads it;
    /// no excuse may rest on it.
    OtherProcessRoot(String),
    /// Through another process's working directory, or a working directory
    /// spelled through itself: a path the plan cannot name.
    Unnamed,
}

/// The process a `/proc` directory belongs to, as far as the opener knows.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ProcOwner {
    /// `self`, `thread-self`, or a thread of `self`.
    Opener,
    /// A pid, or a pattern that may match any pid.
    Other,
}

/// Walk an absolute path as Linux resolves it in the process that opens it,
/// physically through `/proc/self/root`, `/proc/self/cwd`, `/dev/fd`,
/// `/dev/std*` and `/proc/thread-self`, and through another process's
/// `/proc/<pid>/root` and `/proc/<pid>/cwd`. `cwd` is the opening process's
/// working directory when the caller knows it as a path; it is itself read
/// through the same aliases.
///
/// Returns `None` when the path crosses none of these links, or when the
/// walk ends at or beneath one of the opener's descriptors (`/dev/fd/3`),
/// which the descriptor model reads by its spelling. Components that are
/// not these links are walked lexically, as every other path of the plan
/// is: whether one is a host link is `follow_parent_links`'s question.
pub(crate) fn read_process_path_aliases(path: &str, cwd: Option<&str>) -> Option<ProcessPathAlias> {
    if !path.starts_with('/') {
        return None;
    }
    let mut physical: Vec<String> = Vec::new();
    let mut aliased = false;
    let mut other_root = false;
    let mut components = path.split('/').filter(|c| !c.is_empty() && *c != ".");
    while let Some(component) = components.next() {
        if component == ".." {
            // The parent of a link the opener follows is its target's.
            match physical_parent(&physical) {
                Some(parent) => {
                    physical = parent;
                    aliased = true;
                }
                None => {
                    physical.pop();
                }
            }
            continue;
        }
        if descriptor_entry(&physical).is_some_and(|number| number.is_some()) {
            // Beneath an open descriptor: what it names is the shell's or
            // the descriptor model's to say.
            return None;
        }
        let entry = process_entry(&physical, component);
        match entry {
            Some((ProcOwner::Opener, "root")) => {
                physical.clear();
                aliased = true;
            }
            Some((ProcOwner::Other, "root")) => {
                physical.clear();
                aliased = true;
                other_root = true;
            }
            Some((ProcOwner::Opener, "cwd")) => {
                let rest: Vec<&str> = components.collect();
                let Some(cwd) = cwd.and_then(opener_cwd_path) else {
                    let rest = if rest.is_empty() {
                        ".".to_string()
                    } else {
                        rest.join("/")
                    };
                    return Some(if other_root {
                        ProcessPathAlias::Unnamed
                    } else {
                        ProcessPathAlias::BeneathCwd(rest)
                    });
                };
                let joined = format!("{}/{}", cwd.trim_end_matches('/'), rest.join("/"));
                // A further `/proc/self/cwd` in the rest is the same cwd.
                let reached = match read_process_path_aliases(&joined, Some(&cwd)) {
                    None => lexical(&joined),
                    Some(ProcessPathAlias::Path(path)) => path,
                    Some(ProcessPathAlias::OtherProcessRoot(path)) => {
                        return Some(ProcessPathAlias::OtherProcessRoot(path));
                    }
                    Some(ProcessPathAlias::BeneathCwd(_) | ProcessPathAlias::Unnamed) => {
                        return Some(ProcessPathAlias::Unnamed);
                    }
                };
                if lies_in_descriptor(&reached) {
                    return None;
                }
                return Some(if other_root {
                    ProcessPathAlias::OtherProcessRoot(reached)
                } else {
                    ProcessPathAlias::Path(reached)
                });
            }
            Some((ProcOwner::Other, "cwd")) => return Some(ProcessPathAlias::Unnamed),
            _ => physical.push(component.to_string()),
        }
    }
    if !aliased || descriptor_entry(&physical).is_some_and(|number| number.is_some()) {
        return None;
    }
    let path = format!("/{}", physical.join("/"));
    Some(if other_root {
        ProcessPathAlias::OtherProcessRoot(path)
    } else {
        ProcessPathAlias::Path(path)
    })
}

/// Whether a path's `..` climbs out of a per-process link, so its lexical
/// collapse would name a different entry than the kernel reaches
/// (`/proc/self/cwd/..`, `/dev/fd/../../self/root/etc`). The path resolver
/// keeps such a spelling as written for the effect builder to walk.
pub(crate) fn climbs_process_link(path: &str) -> bool {
    path.split('/').any(|component| component == "..")
        && read_process_path_aliases(path, None).is_some()
}

/// Whether a walked path is one of the opener's descriptors or lies
/// beneath one (`/dev/fd/3`), which the descriptor model reads by its
/// spelling.
fn lies_in_descriptor(path: &str) -> bool {
    let components: Vec<String> = path
        .split('/')
        .filter(|component| !component.is_empty())
        .map(str::to_string)
        .collect();
    (1..=components.len())
        .any(|end| descriptor_entry(&components[..end]).is_some_and(|number| number.is_some()))
}

/// The opener's working directory as a path, read through the aliases it
/// may itself be spelled with (`cd /proc/self/root`).
fn opener_cwd_path(cwd: &str) -> Option<String> {
    if !cwd.starts_with('/') {
        return None;
    }
    match read_process_path_aliases(cwd, None) {
        None => Some(lexical(cwd)),
        Some(ProcessPathAlias::Path(path)) => Some(path),
        // A working directory spelled through itself or another process
        // names nothing the opener can be said to reach.
        Some(_) => None,
    }
}

/// A `/`-rooted path with `.` and `..` collapsed lexically.
fn lexical(path: &str) -> String {
    effinterp_proto::normalize_path(path, effinterp_proto::PathPlatform::Posix)
}

/// Where `..` from the walked entry leads when that entry is a link the
/// opener follows: `/dev/fd` is `/proc/self/fd`, `/dev/stdin` is
/// `/proc/self/fd/0`, and `/proc/thread-self` is `/proc/self/task/<tid>`.
/// `None` for an ordinary directory, whose parent is lexical.
fn physical_parent(physical: &[String]) -> Option<Vec<String>> {
    let names: Vec<&str> = physical.iter().map(String::as_str).collect();
    let parent: &[&str] = match names.as_slice() {
        ["dev", "fd"] => &["proc", "self"],
        ["dev", "stdin" | "stdout" | "stderr"] => &["proc", "self", "fd"],
        ["proc", "thread-self"] => &["proc", "self", "task"],
        _ => return None,
    };
    Some(parent.iter().map(|name| name.to_string()).collect())
}

/// The opener's descriptor directory or one descriptor in it: `Some(None)`
/// for the directory (`/dev/fd`, `/proc/self/fd`), `Some(Some(n))` for an
/// entry (`/dev/fd/3`, `/dev/stdin`).
fn descriptor_entry(physical: &[String]) -> Option<Option<&str>> {
    let names: Vec<&str> = physical.iter().map(String::as_str).collect();
    match names.as_slice() {
        ["dev", "fd"] => Some(None),
        ["dev", "stdin" | "stdout" | "stderr"] => Some(Some(physical[1].as_str())),
        ["dev", "fd", _] => Some(Some(physical[2].as_str())),
        _ => match process_directory(physical) {
            Some((ProcOwner::Opener, rest)) => match rest {
                [fd] if fd == "fd" => Some(None),
                [fd, number] if fd == "fd" => Some(Some(number.as_str())),
                _ => None,
            },
            _ => None,
        },
    }
}

/// The entry `component` names in a process's `/proc` directory, when the
/// walked path is one (`/proc/self`, `/proc/1`, `/proc/self/task/7`).
fn process_entry<'a>(physical: &[String], component: &'a str) -> Option<(ProcOwner, &'a str)> {
    match process_directory(physical)? {
        (owner, []) if matches!(component, "root" | "cwd") => Some((owner, component)),
        _ => None,
    }
}

/// The owner of the `/proc` process directory `physical` lies in, and the
/// components beneath that directory.
fn process_directory(physical: &[String]) -> Option<(ProcOwner, &[String])> {
    let [proc, process, rest @ ..] = physical else {
        return None;
    };
    if proc != "proc" {
        return None;
    }
    let owner = match process.as_str() {
        "self" | "thread-self" => ProcOwner::Opener,
        pid if pid.bytes().all(|byte| byte.is_ascii_digit()) => ProcOwner::Other,
        // A pattern in the pid's place may match any process.
        pid if pid.contains(['*', '?', '[']) => ProcOwner::Other,
        _ => return None,
    };
    // A thread's directory shares its process's root, working directory
    // and descriptors.
    match rest {
        // A pattern in the thread's place matches threads of that process.
        [task, thread, rest @ ..]
            if task == "task"
                && (thread.bytes().all(|byte| byte.is_ascii_digit())
                    || thread.contains(['*', '?', '['])) =>
        {
            Some((owner, rest))
        }
        rest => Some((owner, rest)),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ProcessPathAlias, climbs_process_link, named_descriptor, read_process_path_aliases,
    };

    fn path(text: &str) -> Option<ProcessPathAlias> {
        Some(ProcessPathAlias::Path(text.to_string()))
    }

    #[test]
    fn process_path_aliases_walk_links_physically() {
        let cwd = Some("/workspace/project");
        for (spelled, reached) in [
            ("/proc/self/root/etc", path("/etc")),
            ("/proc/thread-self/root/home/me", path("/home/me")),
            ("/proc/self/task/12/root/etc/", path("/etc")),
            ("/proc/self/task/*/root/etc", path("/etc")),
            ("/proc/self/root", path("/")),
            ("/proc/self/cwd/build", path("/workspace/project/build")),
            ("/proc/self/cwd/..", path("/workspace")),
            ("/proc/self/cwd/../..", path("/")),
            ("/dev/fd/../../self/root/etc", path("/etc")),
            ("/dev/stdin/../../cwd", path("/workspace/project")),
            ("/proc/thread-self/../../root/etc", path("/etc")),
            (
                "/proc/self/root/proc/self/cwd/x",
                path("/workspace/project/x"),
            ),
            (
                "/proc/self/cwd/../../proc/self/cwd/x",
                path("/workspace/project/x"),
            ),
            (
                "/proc/1/root/etc",
                Some(ProcessPathAlias::OtherProcessRoot("/etc".into())),
            ),
            (
                "/proc/*/root/etc",
                Some(ProcessPathAlias::OtherProcessRoot("/etc".into())),
            ),
            ("/proc/1/cwd/x", Some(ProcessPathAlias::Unnamed)),
            ("/proc/cpuinfo", None),
            ("/proc/self/fd", None),
            ("/proc/self/environ", None),
            ("/dev/fd/3", None),
            ("/proc/self/root/dev/fd/3", None),
            ("/proc/self/cwd/../../dev/fd/3", None),
            ("/tmp/../etc", None),
        ] {
            assert_eq!(
                read_process_path_aliases(spelled, cwd),
                reached,
                "{spelled}"
            );
        }
        assert_eq!(
            read_process_path_aliases("/proc/self/cwd/../x", None),
            Some(ProcessPathAlias::BeneathCwd("../x".into()))
        );
        assert_eq!(
            read_process_path_aliases("/proc/self/cwd/etc", Some("/proc/self/root")),
            path("/etc")
        );
        for (spelled, proc_filesystem, number) in [
            ("/dev/fd/3", false, Some("3")),
            ("/dev/fd/", false, Some("")),
            ("/dev/stdin", false, Some("0")),
            ("/proc/self/fd/0", false, None),
            ("/proc/self/fd/0", true, Some("0")),
            ("/proc/self/root/dev/stdin", true, Some("0")),
            ("/dev/fd/../../self/fd/0", true, Some("0")),
            ("/proc/thread-self/fd/4", true, Some("4")),
            ("/proc/1/fd/0", true, None),
            ("/dev/fdx/0", true, None),
        ] {
            assert_eq!(
                named_descriptor(spelled, None, proc_filesystem).as_deref(),
                number,
                "{spelled}"
            );
        }
        assert_eq!(
            named_descriptor("/proc/self/cwd/dev/fd/3", Some("/"), true).as_deref(),
            Some("3")
        );
        assert!(climbs_process_link("/proc/self/cwd/.."));
        assert!(!climbs_process_link("/proc/self/root/etc"));
        assert!(!climbs_process_link("/tmp/../etc"));
    }
}
