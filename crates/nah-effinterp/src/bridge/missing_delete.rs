//! Prove a recursive host delete takes no pre-existing tree: each target is
//! missing, a regular file (which `rm -r` removes as `rm` does), or a glob
//! that selects no file: nothing, or only empty directories and links.

use std::collections::BTreeSet;

use effinterp_proto::{AttrValue, Effect};
use nah_proto::ctx::Platform;
use nah_proto::labels::lexically_contains;
use nah_proto::observation::{PathKind, PathObservation};

use super::git_loss::discard_invocation_preserves;
use super::guard_host_facts::literal_path_option_gap;
use super::observed_labels::sudo_target_choice;
use super::shell_order::{
    AfterDelete, parsed_shell_order, shell_boundary_runs_after_delete,
    shell_boundary_spelled_after, shell_effects_spelled_in_order, shell_source,
};
use crate::annotate::{
    archive_member_components, archive_paths_overlap, listed_archive_members, spelled_path,
};
use crate::observation_request::{finite_members, follows_final_link, observation_bound};
use crate::plan_view::PlanView;

/// Excuse check: a gap is spared only where it is proven exclusive, own or after the delete.
pub(super) fn deletes_missing_tree(
    view: &PlanView<'_>,
    index: usize,
    model_identity_established: impl Fn(usize) -> bool,
) -> bool {
    let plan = view.plan();
    let delete = &plan.effects[index];
    let platform = view.authority().platform();
    if delete.operation.as_str() != "filesystem.delete"
        || !delete.realm.is_host()
        || !model_identity_established(index)
    {
        return false;
    }

    // Check this target first; most deletions name an existing entry. Sibling
    // effects may describe other operands of this same command.
    let siblings = plan.effects.iter().enumerate().filter_map(|(i, other)| {
        (i != index && other.execution == delete.execution && other.operation == delete.operation)
            .then_some(other)
    });
    let targets: Option<Vec<_>> = std::iter::once(delete)
        .chain(siblings)
        .flat_map(|other| {
            finite_members(&other.resource)
                .unwrap_or_else(|| std::slice::from_ref(&other.resource))
                .iter()
                .map(move |resource| (other, resource))
        })
        .map(|(other, resource)| {
            let (bound, suffix) = observation_bound(resource)?;
            let observed = view.observed_path(&bound)?;
            let absent = observed.kind() == PathKind::Missing;
            let file = suffix.is_empty() && observed.kind() == PathKind::File;
            if !absent
                && !file
                && (suffix.is_empty()
                    || !glob_selects_nothing(
                        observed,
                        suffix,
                        follows_final_link(resource),
                        platform,
                    ))
            {
                return None;
            }
            Some((bound, observed, absent, spelled_path(other)))
        })
        .collect();
    let Some(targets) = targets else {
        return false;
    };
    if startup_changes_command(plan, delete) {
        return false;
    }
    let after = AfterDelete::new(view, delete);
    // What runs only in an alternative of the call that excludes the
    // delete's cannot have made its target there.
    let owners = view.execution_owners();
    discard_invocation_preserves(
        view,
        &|other_index, other| {
            other_index == index
                || owners.effects_exclusive(plan, other_index, index)
                || after.as_ref().map_or_else(
                    || shell_effects_spelled_in_order(plan, delete, other),
                    |order| order.effect(other),
                )
        },
        |boundary_index, boundary| {
            owners.boundary_excludes_effect(plan, boundary_index, index)
                || targets.iter().all(|(_, _, absent, _)| *absent)
                    && literal_path_option_gap(view, delete, boundary)
                || after
                    .as_ref()
                    .is_some_and(|order| order.boundary(boundary_index, boundary))
                || shell_boundary_runs_after_delete(view, boundary, index)
                || after.is_none() && shell_boundary_spelled_after(plan, delete, boundary_index)
                || sudo_target_choice(plan, boundary_index).is_some_and(|sudo| {
                    plan.execution_graph.edges.iter().any(|edge| {
                        edge.from.0 == sudo
                            && edge.kind == effinterp_proto::ExecutionEdgeKind::ToolModel
                            && !edge.cycle
                    })
                })
        },
        |other_index, other| {
            if other.operation.domain() == "filesystem" && !model_identity_established(other_index)
            {
                return false;
            }
            if move_of_missing_sources(view, other) {
                return true;
            }
            match other.operation.as_str() {
                "process.exec"
                | "process.code_execution"
                | "environment.read"
                | "environment.write"
                | "filesystem.read"
                | "filesystem.delete"
                | "git.read" => {
                    return true;
                }
                operation if operation.starts_with("network.") => return true,
                // Mount changes the relation between paths, so pre-call
                // spellings cannot prove a later mutation disjoint.
                "filesystem.mount" | "filesystem.unmount" => return false,
                operation if operation.starts_with("filesystem.") && other.realm.is_host() => {}
                _ => return false,
            }
            let Some((bound, _)) = observation_bound(&other.resource) else {
                return false;
            };
            let Some(observed) = view.observed_path(&bound) else {
                return false;
            };
            // Directory creation can only add new entries. With parents
            // enabled it can also leave an existing directory as it was.
            if other.operation.as_str() == "filesystem.create"
                && flag(other, "directory")
                && (observed.kind() == PathKind::Missing
                    || observed.kind() == PathKind::Directory && flag(other, "parents"))
            {
                return true;
            }
            targets.iter().all(|(requested, target, absent, spelled)| {
                let disjoint = path_spellings(&bound, observed, spelled_path(other)).all(|other| {
                    path_spellings(requested, target, *spelled)
                        .all(|target| !archive_paths_overlap(other, target, platform))
                });
                disjoint || *absent && fresh_output(view, delete, other, target, observed)
            })
        },
    )
}

/// Whether the startup code of a shell that runs the tree change, or a file
/// that code sources, can change what the command does. The plan reads
/// the command from the launch's own state: what a startup file leaves in
/// its shell (a working directory, variables, options, functions) does not
/// reach it. So a startup file that changes the directory or an expansion
/// option, sets a variable the command names or the plan reads, or rebinds a
/// name the command uses leaves the plan's targets unproven.
pub(super) fn startup_changes_command(plan: &effinterp_proto::Plan, change: &Effect) -> bool {
    use effinterp_proto::ExecutionEdgeKind;
    let edges = &plan.execution_graph.edges;
    let lineage = std::iter::successors(Some(change.execution), |node| {
        edges
            .iter()
            .find(|edge| edge.to == *node && !edge.cycle)
            .map(|edge| edge.from)
    })
    .collect::<Vec<_>>();
    let mut pending = edges
        .iter()
        .filter(|edge| edge.kind == ExecutionEdgeKind::Startup && lineage.contains(&edge.from))
        .map(|edge| edge.to)
        .collect::<Vec<_>>();
    let mut startup = BTreeSet::new();
    while let Some(node) = pending.pop() {
        if startup.insert(node) {
            pending.extend(
                edges
                    .iter()
                    .filter(|edge| edge.from == node && !edge.cycle)
                    .map(|edge| edge.to),
            );
        }
    }
    let sources = startup
        .iter()
        .filter_map(|node| shell_source(plan, *node))
        .collect::<Vec<_>>();
    if sources.is_empty() {
        return false;
    }
    // A command spelled through a variable can name any function.
    if lineage.iter().any(|node| {
        parsed_shell_order(plan, *node).is_none_or(|order| !order.computed_commands.is_empty())
            && shell_source(plan, *node).is_some()
    }) && startup.iter().any(|node| {
        shell_source(plan, *node).is_some()
            && parsed_shell_order(plan, *node).is_none_or(|order| order.defines_functions)
    }) {
        return true;
    }
    let mut names = IMPLICIT_VARIABLES
        .iter()
        .map(|name| name.to_string())
        .collect::<BTreeSet<_>>();
    for source in lineage.iter().filter_map(|node| shell_source(plan, *node)) {
        spelled_names(source, &mut names);
    }
    // The startup files' own variable changes are what is being judged.
    for effect in plan
        .effects
        .iter()
        .filter(|effect| !startup.contains(&effect.execution))
    {
        if let Ok(resource) = serde_json::to_value(&effect.resource) {
            environment_names(&resource, &mut names);
        }
    }
    let used = names.iter().map(String::as_str).collect::<Vec<_>>();
    !effinterp_engine::shell_command_rebindings(&sources, &used, true, |_, _, _| false).is_empty()
        || sources.iter().any(|source| {
            effinterp_engine::shell_left_state(source).is_none_or(|state| {
                state.changes_directory
                    || state.changes_expansion
                    || state.variables.iter().any(|name| names.contains(name))
            })
        })
}

/// Variables that change what a command does without being spelled in it:
/// command search, word splitting, tilde and `cd` resolution, glob
/// filtering, the startup a nested shell reads, and the libraries a program
/// loads.
const IMPLICIT_VARIABLES: &[&str] = &[
    "PATH",
    "IFS",
    "HOME",
    "CDPATH",
    "GLOBIGNORE",
    "BASH_ENV",
    "ENV",
    "PWD",
    "OLDPWD",
    "SHELLOPTS",
    "BASHOPTS",
    "POSIXLY_CORRECT",
    "TMPDIR",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
];

/// Every word and identifier `source` spells, quoted or not: a superset of
/// the commands it can run and the variables it can read.
fn spelled_names(source: &str, names: &mut BTreeSet<String>) {
    for word in
        source.split(|c: char| c.is_whitespace() || ";|&()<>\"'`$={}[]*?!#,/\\~".contains(c))
    {
        if !word.is_empty() {
            names.insert(word.to_string());
            names.extend(
                word.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .filter(|name| !name.is_empty())
                    .map(str::to_string),
            );
        }
    }
}

/// The environment variables a resource reads, in any of its parts.
fn environment_names(value: &serde_json::Value, names: &mut BTreeSet<String>) {
    match value {
        serde_json::Value::Object(map) => {
            let environment = map.get("expr").and_then(|v| v.as_str()) == Some("environment")
                || map.get("family").and_then(|v| v.as_str()) == Some("environment_variable");
            if environment && let Some(name) = map.get("name").and_then(|v| v.as_str()) {
                names.insert(name.to_string());
            }
            for value in map.values() {
                environment_names(value, names);
            }
        }
        serde_json::Value::Array(values) => {
            for value in values {
                environment_names(value, names);
            }
        }
        _ => {}
    }
}

fn path_spellings<'a>(
    requested: &'a str,
    observed: &'a PathObservation,
    spelled: Option<&'a str>,
) -> impl Iterator<Item = &'a str> {
    [
        Some(requested),
        Some(observed.resolved().as_str()),
        observed.realpath().map(|p| p.as_str()),
        spelled,
    ]
    .into_iter()
    .flatten()
}

/// Excuse check: an unobserved move destination is not overwritten when
/// every source is observed missing and the complete invocation leaves it
/// missing. Do not excuse a move when another command could create a source
/// or an unknown effect could run before it.
pub(super) fn move_destination_has_no_source(view: &PlanView<'_>, write: &Effect) -> bool {
    let plan = view.plan();
    write.operation.as_str() == "filesystem.write"
        && write.realm.is_host()
        && view
            .effects_exact("filesystem.move")
            .any(|moved| moved.execution == write.execution)
        && view.boundaries().next().is_none()
        && !startup_changes_command(plan, write)
        && move_of_missing_sources(view, write)
        && plan.effects.iter().all(|effect| {
            // A proof about this execution cannot establish what another
            // program may do. The shell's environment reads change nothing.
            if effect.execution != write.execution {
                return effect.operation.as_str() == "environment.read";
            }
            effect.realm.is_host()
                && !nah_proto::labels::filesystem_model_untrusted(
                    plan, effect, view.authority().platform(),
                )
                && !crate::annotate::process_protection::model_identity_unresolved(plan, effect)
                // An engine observation that saw a source present
                // contradicts the bridge's later missing observation.
                && (!matches!(
                    effect.operation.as_str(),
                    "filesystem.move" | "filesystem.read" | "filesystem.delete"
                ) || !matches!(
                    crate::observation_request::effect_path_observation(plan, effect),
                    Some((_, effinterp_proto::ObservationOutcome::Path(fact)))
                        if fact.kind != effinterp_proto::PathKind::Missing
                ))
        })
}

/// Whether `other` is the move, or the destination write, of a move whose
/// every source the host shows missing and no step of the call that can
/// succeed can make: the move fails and writes nothing (`mv` reports
/// ENOENT). Moves that fail this way make nothing for each other.
fn move_of_missing_sources(view: &PlanView<'_>, other: &Effect) -> bool {
    if !matches!(
        other.operation.as_str(),
        "filesystem.move" | "filesystem.write"
    ) {
        return false;
    }
    let plan = view.plan();
    let platform = view.authority().platform();
    let sources = |execution| {
        plan.effects
            .iter()
            .filter(move |effect| {
                effect.execution == execution && effect.operation.as_str() == "filesystem.move"
            })
            .map(|effect| match observation_bound(&effect.resource) {
                Some((bound, "")) => Some(bound),
                _ => None,
            })
    };
    // A step shaped as `mv` is: it moves, reads and deletes only its
    // sources, and writes no more destinations than it has sources (one
    // per source into a directory). Another program may go on past a
    // failed move and write elsewhere.
    let failed_move = |execution| {
        let Some(sources) = sources(execution).collect::<Option<Vec<_>>>() else {
            return false;
        };
        let effects = || {
            plan.effects
                .iter()
                .filter(move |effect| effect.execution == execution)
        };
        !sources.is_empty()
            && sources.iter().all(|source| {
                view.observed_path(source)
                    .is_some_and(|path| path.kind() == PathKind::Missing)
            })
            && effects()
                .filter(|effect| effect.operation.as_str() == "filesystem.write")
                .count()
                <= sources.len()
            && effects().all(|effect| match effect.operation.as_str() {
                "process.exec" => true,
                "filesystem.move" | "filesystem.read" | "filesystem.delete" => {
                    observation_bound(&effect.resource)
                        .is_some_and(|(bound, rest)| rest.is_empty() && sources.contains(&bound))
                }
                "filesystem.write" => true,
                _ => false,
            })
    };
    let mut failing = plan
        .effects
        .iter()
        .map(|effect| effect.execution)
        .filter(|execution| failed_move(*execution))
        .collect::<BTreeSet<_>>();
    loop {
        let made = failing.iter().copied().find(|execution| {
            sources(*execution).flatten().any(|source| {
                plan.effects.iter().any(|effect| {
                    !failing.contains(&effect.execution)
                        && effect.operation.domain() == "filesystem"
                        && !matches!(
                            effect.operation.as_str(),
                            "filesystem.read" | "filesystem.delete"
                        )
                        && observation_bound(&effect.resource)
                            .is_none_or(|(made, _)| archive_paths_overlap(&made, &source, platform))
                })
            })
        });
        match made {
            Some(execution) => {
                failing.remove(&execution);
            }
            None => return failing.contains(&other.execution),
        }
    }
}

fn fresh_output(
    view: &PlanView<'_>,
    delete: &Effect,
    other: &Effect,
    target: &PathObservation,
    output: &PathObservation,
) -> bool {
    // A move's destination is also spelled as a write, but holds the
    // original work. Only known content writers may use this exemption.
    if other.operation.as_str() != "filesystem.write"
        || output.kind() != PathKind::Missing
        || !lexically_contains(
            target
                .realpath()
                .unwrap_or_else(|| target.resolved())
                .as_str(),
            output
                .realpath()
                .unwrap_or_else(|| output.resolved())
                .as_str(),
            view.authority().platform(),
        )
    {
        return false;
    }
    invocation_file_output(view, other)
        // A recursive copy (`cp -r`, `rsync -a`) into a folder that did not
        // exist holds copies of the tree it read, which stays at its source.
        // A copier that also deletes or moves, such as `rsync
        // --remove-source-files`, may leave there the only copy.
        || flag(other, "recursive")
            && view.plan().effects.iter().any(|effect| {
                effect.execution == other.execution
                    && effect.operation.as_str() == "filesystem.read"
                    && flag(effect, "recursive")
            })
            && !view.plan().effects.iter().any(|effect| {
                effect.execution == other.execution
                    && matches!(effect.operation.as_str(), "filesystem.move" | "filesystem.delete")
            })
        // rsync writes a copy while pruning its own destination.
        || other.execution == delete.execution && other.resource == delete.resource && flag(other, "delete")
        || flag(other, "archive_extraction")
            && listed_archive_members(view, other, true).is_some_and(|members| {
                members.into_iter().all(|member| {
                    !member.link && archive_member_components(other, member).is_some()
                })
            })
}

/// A content writer produces its own file. A move's destination, or a
/// copy that may delete its source, can hold the only copy of earlier work.
pub(super) fn invocation_file_output(view: &PlanView<'_>, effect: &Effect) -> bool {
    effect.realm.is_host()
        && effect.operation.as_str() == "filesystem.write"
        && !flag(effect, "recursive")
        && !flag(effect, "archive_extraction")
        && (flag(effect, "written_file_complete")
            || matches!(effect.attributes.get("disclosure"), Some(AttrValue::String(kind))
                if kind == "contents")
            || matches!(effect.attributes.get("copied_source"), Some(AttrValue::String(source))
                if view.observed_path(source).is_some_and(|path| path.kind() == PathKind::File)))
        && !view.plan().effects.iter().any(|other| {
            other.execution == effect.execution
                && matches!(
                    other.operation.as_str(),
                    "filesystem.move" | "filesystem.delete"
                )
        })
}

fn flag(effect: &Effect, name: &str) -> bool {
    effect.attributes.get(name) == Some(&AttrValue::Bool(true))
}

fn glob_selects_nothing(
    path: &PathObservation,
    suffix: &str,
    through_links: bool,
    platform: Platform,
) -> bool {
    let suffix = suffix.trim_start_matches('/');
    // The inventory lists files and their ancestors. An omitted entry or a
    // link can change what a glob selects, even when no listed file matches.
    // A walk that finished omits only empty directories and links it did not
    // follow. A glob of one component may match either, and then takes the
    // empty directory or the link itself, but no file. A glob that goes on
    // below such a match, or ends in a separator (`through_links`), can
    // follow the link to files the walk never listed.
    let Some(listing) = path.descendants().filter(|listing| {
        path.kind() == PathKind::Directory
            && listing.complete()
            && (!suffix.contains('/') && !through_links
                || !listing.unlisted_entries() && listing.links().is_empty())
            && listing.ignored_directories().is_empty()
    }) else {
        return false;
    };
    if platform == Platform::Windows
        || !suffix.is_ascii()
        || suffix.contains(['{', '(', '\\'])
        || suffix
            .split('/')
            .any(|part| matches!(part, "" | "." | ".."))
        // Some shells let an explicit dot pattern in a directory component
        // step out through `..`, past what the bound's listing covers.
        || suffix.rsplit_once('/').is_some_and(|(directories, _)| {
            directories.split('/').any(|part| {
                part.starts_with('.') && effinterp_proto::glob_match(part, "..") != Ok(false)
            })
        })
    {
        return false;
    }
    let roots =
        std::iter::once(path.resolved()).chain(path.realpath().filter(|p| *p != path.resolved()));
    let identity = nah_proto::labels::lexical_path::PathIdentity::new(platform, path.folds_case());
    listing.paths().iter().all(|entry| {
        let mut relative_paths = roots.clone().filter_map(|root| {
            entry
                .as_str()
                .strip_prefix(root.as_str().trim_end_matches('/'))?
                .strip_prefix('/')
        });
        let Some(first) = relative_paths.next() else {
            return false;
        };
        std::iter::once(first)
            .chain(relative_paths)
            .all(|relative| {
                std::iter::successors(Some(relative), |entry| {
                    entry.rsplit_once('/').map(|(parent, _)| parent)
                })
                .all(|entry| {
                    // An unmatched shell glob may be kept verbatim, in which
                    // case the delete can still take an entry of that name.
                    entry.is_ascii()
                        && !identity.same_name(entry, suffix)
                        && nah_proto::labels::pattern::protected_glob_match(
                            suffix, entry, identity, true,
                        ) == Ok(false)
                })
            })
    })
}
