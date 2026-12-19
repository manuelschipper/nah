//! PATH shadowing uses the caller's observed search order and initial metadata.

use std::collections::BTreeSet;

use effinterp_proto::{
    AttrValue, Effect, ObservationOutcome, PathFact, PathKind, Plan, ResourceExpr, ResourceIdentity,
};
use nah_proto::ctx::Platform;
use nah_proto::labels::host_integrity::{
    PRIVILEGED_COMMANDS, WINDOWS_COMMAND_EXTENSIONS, privileged_command_path,
};
use nah_proto::labels::lexical_path::{PathIdentity, join_lexical_path, same_path};
use nah_proto::labels::spells_standard_program_directory;

pub(super) const PATH_KEY: &str = "effinterp-privileged-command-path";

pub(super) fn privileged_command_rebindings(
    sources: &[&str],
    all_profile_writes_scanned: bool,
) -> Vec<usize> {
    effinterp_engine::shell_command_rebindings(
        sources,
        PRIVILEGED_COMMANDS,
        all_profile_writes_scanned,
        forwarding_options,
    )
}

/// Whether code a PowerShell profile runs defines a privileged command's
/// name as a function, filter or alias. Every later PowerShell session then
/// runs the definition where the user types the name, so any such
/// definition counts, one that forwards to the program included.
pub(super) fn powershell_profile_defines_privileged_command(source: &str) -> bool {
    effinterp_engine::powershell_command_definitions(source).is_some_and(|names| {
        names.iter().any(|name| {
            PRIVILEGED_COMMANDS
                .iter()
                .any(|known| known.eq_ignore_ascii_case(name))
        })
    })
}

fn forwarding_options(command: &str, args: &[String], trailing_blank: bool) -> bool {
    if trailing_blank {
        // This exact sudo alias makes the user's next word eligible for alias
        // expansion. The replacement itself supplies no command or options.
        return command == "sudo" && args.is_empty();
    }
    match command {
        "ssh" => {
            let mut args = args.iter().map(String::as_str);
            while let Some(arg) = args.next() {
                if let Some(option) = arg.strip_prefix("-o") {
                    let option = if option.is_empty() {
                        args.next()
                    } else {
                        Some(option)
                    };
                    if !option.is_some_and(connection_option) {
                        return false;
                    }
                } else if !short_flags_only(arg, b"46Cqv") {
                    return false;
                }
            }
            true
        }
        "sudo" => args.iter().all(|arg| short_flags_only(arg, b"EHkn")),
        "su" => args.iter().all(|arg| short_flags_only(arg, b"lm")),
        "doas" => args.iter().enumerate().all(|(index, arg)| {
            short_flags_only(arg, b"n") || arg == "--" && index + 1 == args.len()
        }),
        _ => false,
    }
}

fn short_flags_only(arg: &str, allowed: &[u8]) -> bool {
    arg.strip_prefix('-')
        .is_some_and(|flags| !flags.is_empty() && flags.bytes().all(|flag| allowed.contains(&flag)))
}

fn connection_option(option: &str) -> bool {
    let Some(end) = option.find(['=', ' ', '\t']) else {
        return false;
    };
    let value = option[end..].trim_ascii_start();
    let value = value.strip_prefix('=').unwrap_or(value).trim_ascii();
    let yes_no = matches!(value, "yes" | "no");
    match option[..end].to_ascii_lowercase().as_str() {
        "serveraliveinterval" | "connecttimeout" => time_value(value),
        "serveralivecountmax" | "connectionattempts" => value.parse::<u32>().is_ok(),
        "tcpkeepalive" | "compression" | "identitiesonly" => yes_no,
        // Loading keys into a configured agent can hand them to a forwarded
        // socket, and asking for confirmation can start SSH_ASKPASS.
        "addkeystoagent" => value == "no",
        "controlmaster" => matches!(value, "yes" | "no" | "auto"),
        // Choosing a socket can reuse a master connected to another host.
        "controlpath" => value == "none",
        "controlpersist" => yes_no || time_value(value),
        "loglevel" => matches!(
            value.to_ascii_lowercase().as_str(),
            "quiet"
                | "fatal"
                | "error"
                | "info"
                | "verbose"
                | "debug"
                | "debug1"
                | "debug2"
                | "debug3"
        ),
        "addressfamily" => matches!(value, "any" | "inet" | "inet6"),
        _ => false,
    }
}

fn time_value(value: &str) -> bool {
    !value.is_empty()
        && value
            .split_inclusive(|c: char| c.is_ascii_alphabetic())
            .all(|part| {
                let digits =
                    part.trim_end_matches(['s', 'S', 'm', 'M', 'h', 'H', 'd', 'D', 'w', 'W']);
                digits.parse::<u32>().is_ok()
            })
}

pub(super) fn candidate(effect: &Effect, platform: Platform) -> Option<&str> {
    if !effect.realm.is_host()
        || !matches!(
            effect.operation.as_str(),
            "filesystem.write" | "filesystem.create" | "filesystem.metadata"
        )
    {
        return None;
    }
    [
        crate::annotate::spelled_path(effect),
        concrete_path(&effect.resource),
    ]
    .into_iter()
    .flatten()
    .find(|path| {
        [true, false].into_iter().any(|folds_case| {
            privileged_command_path(path, PathIdentity::new(platform, Some(folds_case))).is_some()
        })
    })
}

pub(super) fn shadowing_effects(
    plan: &Plan,
    platform: Platform,
    path: &str,
    mut observe: impl FnMut(&str) -> ObservationOutcome,
) -> BTreeSet<usize> {
    let separator = if platform == Platform::Windows {
        ';'
    } else {
        ':'
    };
    let directories = path.split(separator).take(64).collect::<Vec<_>>();
    plan.effects
        .iter()
        .enumerate()
        .filter_map(|(index, effect)| {
            let path = candidate(effect, platform)?;
            let ObservationOutcome::Path(target) = observe(path) else {
                return None;
            };
            let identity = PathIdentity::new(platform, target.folds_case);
            let (directory, name) = privileged_command_path(path, identity)?;
            if !directories
                .iter()
                .any(|entry| same_path(entry, directory, identity))
            {
                return None;
            }
            if target.kind == PathKind::Directory
                || target
                    .followed
                    .known()
                    .is_some_and(|target| target.kind.known() == Some(&PathKind::Directory))
            {
                return None;
            }
            let linked =
                executable_link_target(plan, effect, path, &target, platform, &mut observe);
            let executable = if platform == Platform::Windows {
                places_windows_file(effect)
            } else {
                linked.is_some()
                    || leaves_executable(plan, effect, path, &target, platform, &mut observe)
            };
            if !executable {
                return None;
            }
            shadows_system_command(
                &directories,
                directory,
                name,
                linked.as_ref().unwrap_or(&target),
                identity,
                &mut observe,
            )
            .then_some(index)
        })
        .collect()
}

/// The executable a new link names. The previous entry at the destination
/// says nothing about what the new link resolves to.
fn executable_link_target(
    plan: &Plan,
    effect: &Effect,
    path: &str,
    destination: &PathFact,
    platform: Platform,
    observe: &mut impl FnMut(&str) -> ObservationOutcome,
) -> Option<PathFact> {
    if effect.operation.as_str() != "filesystem.create"
        || destination.kind != PathKind::Missing
            && effect.attributes.get("force") != Some(&AttrValue::Bool(true))
    {
        return None;
    }
    let execution = &plan.execution_graph.nodes[effect.execution.0 as usize];
    let source = effinterp_engine::created_link_target(effect, execution, &|operand| {
        concrete_path(operand)
            .is_some_and(|operand| same_path(operand, path, platform))
            .then(|| effect.resource.clone())
    })?;
    let ObservationOutcome::Path(source) = observe(concrete_path(&source)?) else {
        return None;
    };
    // A hard link to a symlink need not follow it. Its relative target can
    // name another file when resolved from the destination directory.
    (source.executable == Some(true)
        && (effect.attributes.get("symlink") == Some(&AttrValue::Bool(true))
            || source.kind == PathKind::File))
        .then_some(source)
}

fn shadows_system_command(
    directories: &[&str],
    directory: &str,
    name: &str,
    target: &PathFact,
    identity: PathIdentity,
    observe: &mut impl FnMut(&str) -> ObservationOutcome,
) -> bool {
    let windows = identity.platform() == Platform::Windows;
    let mut reached = false;
    for entry in directories {
        // A relative PATH entry depends on where the later shell starts.
        let absolute = if windows {
            nah_proto::ctx::AbsolutePath::new(Platform::Windows, *entry).is_ok()
        } else {
            entry.starts_with('/')
        };
        if !absolute {
            if !reached {
                return false;
            }
            continue;
        }
        if same_path(entry, directory, identity) {
            reached = true;
            continue;
        }
        if reached && !spells_standard_program_directory(entry, identity) {
            continue;
        }
        let found = if windows {
            windows_command_in(entry, name, observe)
        } else {
            posix_command_in(entry, name, identity, observe)
        };
        match found {
            CommandInDirectory::Found(fact) if reached => {
                // An alias of the same filesystem entry is the same command.
                return fact
                    .followed
                    .known()
                    .zip(target.followed.known())
                    .is_none_or(|(system, written)| {
                        !same_path(&system.path, &written.path, identity)
                    });
            }
            CommandInDirectory::Absent => {}
            CommandInDirectory::Found(_) | CommandInDirectory::Unknown => return false,
        }
    }
    false
}

/// What a PATH directory holds under a command's name.
enum CommandInDirectory {
    /// A program a shell runs for the name.
    Found(PathFact),
    /// Nothing a shell would run for the name.
    Absent,
    /// The observation could not say.
    Unknown,
}

/// The executable file named `name` in a POSIX PATH directory.
fn posix_command_in(
    entry: &str,
    name: &str,
    identity: PathIdentity,
    observe: &mut impl FnMut(&str) -> ObservationOutcome,
) -> CommandInDirectory {
    match observe(&join_lexical_path(entry, name, identity.platform())) {
        ObservationOutcome::Path(fact) if fact.executable == Some(true) => {
            CommandInDirectory::Found(fact)
        }
        ObservationOutcome::Path(fact)
            if fact.executable == Some(false)
                || matches!(
                    fact.kind,
                    PathKind::Missing | PathKind::Directory | PathKind::Fifo | PathKind::Other
                ) =>
        {
            CommandInDirectory::Absent
        }
        _ => CommandInDirectory::Unknown,
    }
}

/// The file a Windows shell runs for `name` in a PATH directory: the name with
/// one of [`WINDOWS_COMMAND_EXTENSIONS`], where any file counts, since
/// Windows decides what runs by the extension. One found file settles it
/// whatever the observation says of the others.
fn windows_command_in(
    entry: &str,
    name: &str,
    observe: &mut impl FnMut(&str) -> ObservationOutcome,
) -> CommandInDirectory {
    let mut unknown = false;
    for extension in WINDOWS_COMMAND_EXTENSIONS {
        let candidate = join_lexical_path(entry, &format!("{name}{extension}"), Platform::Windows);
        match observe(&candidate) {
            ObservationOutcome::Path(fact)
                if fact.kind == PathKind::File
                    || fact
                        .followed
                        .known()
                        .is_some_and(|target| target.kind.known() == Some(&PathKind::File)) =>
            {
                return CommandInDirectory::Found(fact);
            }
            ObservationOutcome::Path(fact)
                if matches!(fact.kind, PathKind::Missing | PathKind::Directory) => {}
            _ => unknown = true,
        }
    }
    if unknown {
        CommandInDirectory::Unknown
    } else {
        CommandInDirectory::Absent
    }
}

/// Whether an effect places a file at its path on Windows. Windows runs a
/// file by its name's extension, which `privileged_command_path` already
/// required, and has no execution permission: a write, or a create of a file
/// or link, leaves a program there, while a metadata change (`icacls`) or a
/// new directory does not.
fn places_windows_file(effect: &Effect) -> bool {
    match effect.operation.as_str() {
        "filesystem.write" => true,
        "filesystem.create" => effect.attributes.get("directory") != Some(&AttrValue::Bool(true)),
        _ => false,
    }
}

fn leaves_executable(
    plan: &Plan,
    effect: &Effect,
    path: &str,
    target: &PathFact,
    platform: Platform,
    observe: &mut impl FnMut(&str) -> ObservationOutcome,
) -> bool {
    let text = |key| match effect.attributes.get(key) {
        Some(AttrValue::String(value)) => Some(value.as_str()),
        _ => None,
    };
    let is_file = target.kind == PathKind::File
        || target
            .followed
            .known()
            .is_some_and(|target| target.kind.known() == Some(&PathKind::File));
    if effect.operation.as_str() == "filesystem.metadata" {
        return text("action") == Some("chmod")
            && text("spec").is_some_and(|spec| {
                effinterp_engine::executable_permission_mode(
                    spec,
                    effect.attributes.contains_key("execute_umask"),
                ) == Some(true)
            })
            && (is_file
                || plan.effects.iter().any(|writer| {
                    writer.realm.is_host()
                        && writer.operation.as_str() == "filesystem.write"
                        && concrete_path(&writer.resource)
                            .is_some_and(|name| same_path(name, path, platform))
                        && super::git_content_selection::finishes_before(plan, writer, effect)
                }));
    }
    if let Some(mode) = text("mode") {
        return effinterp_engine::executable_permission_mode(mode, false) == Some(true);
    }
    if effect.attributes.get("default_mode") == Some(&AttrValue::Bool(true)) {
        // install uses 0755 when the invocation supplies no mode.
        return true;
    }
    if target.executable == Some(true) && effect.operation.as_str() == "filesystem.write" {
        // Ordinary writes preserve the file's mode while its identity remains.
        return !plan.effects.iter().any(|other| {
            other.realm.is_host()
                && matches!(
                    other.operation.as_str(),
                    "filesystem.delete" | "filesystem.move"
                )
                && crate::observation_request::observation_bound(&other.resource).is_none_or(
                    |(bound, _)| nah_proto::labels::lexically_contains(&bound, path, platform),
                )
        });
    }
    if target.kind != PathKind::Missing || effect.operation.as_str() != "filesystem.write" {
        return false;
    }
    // A copy or move into an empty slot preserves a named source's execution
    // permission as modeled for the account running the call.
    let argv = &plan.execution_graph.nodes[effect.execution.0 as usize].argv;
    if !matches!(
        argv.first()
            .and_then(literal)
            .and_then(|head| head.rsplit('/').next()),
        Some("cp" | "mv")
    ) {
        return false;
    }
    let mut reads = plan.effects.iter().filter(|read| {
        read.execution == effect.execution && read.operation.as_str() == "filesystem.read"
    });
    let Some(source) = reads.next().and_then(|read| concrete_path(&read.resource)) else {
        return false;
    };
    reads.next().is_none()
        && matches!(observe(source), ObservationOutcome::Path(fact) if fact.executable == Some(true))
}

fn literal(value: &ResourceExpr) -> Option<&str> {
    match value {
        ResourceExpr::Literal { value } => Some(value),
        _ => None,
    }
}

fn concrete_path(resource: &ResourceExpr) -> Option<&str> {
    match resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => Some(path),
        _ => None,
    }
}
