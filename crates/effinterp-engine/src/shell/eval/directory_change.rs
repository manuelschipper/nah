//! Shell directory change: how `cd`, `pushd` and `popd` move the tracked
//! working directory, and what `pwd` then prints.

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, CoverageLevel, Domain, ResourceExpr, ResourceIdentity,
};

use crate::builder::{PlanBuilder, ScriptInterpreter};
use crate::shell::lex::{Seg, WordTok};
use crate::shell::shell_env::ShellEnv;
use crate::shell::{Converted, Shell, parse};
use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};

impl Shell<'_> {
    /// Where a `cd` or `pushd` to the literal `target` lands; `lexical` is the
    /// target resolved against the cwd. For a target that is not `.` or `..`
    /// and does not start with `/`, `./` or `../`, bash first tries each
    /// `CDPATH` entry and enters the first that is a directory. A path the host does not answer about
    /// is assumed entered, as the lexical target always was, except a
    /// `CDPATH` candidate: the cwd is then the union of the places the change
    /// may reach, and a boundary says why. `None` when the host shows every
    /// candidate is not a directory: the change fails and the cwd stays. That
    /// trusts the host's answer as the filesystem models do for an operand it
    /// shows missing. `searches` is false for `cd -`, which enters `$OLDPWD`
    /// without the search.
    pub(super) fn directory_destination(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        assignments: &[parse::ShellAssignment],
        target: &Converted,
        lexical: ResourceExpr,
        searches: bool,
    ) -> Option<(ResourceExpr, bool)> {
        let text = target.word.as_literal().unwrap();
        let node = self.span_node(builder, target.span);
        // `cd /proc/self/cwd/..` enters the working directory's parent and
        // `cd /proc/self/root` the root: the cwd keeps the path reached.
        let lexical = builder.read_path_process_aliases(lexical, env.cwd_resource.as_ref());
        let mut candidates = Vec::new();
        let mut search_unknown = false;
        if searches && searches_cdpath(text) {
            // A prefix assignment (`CDPATH=/srv cd x`) is in effect while cd runs.
            let mut scoped;
            let lookup = if assignments.iter().any(|assign| assign.name == "CDPATH") {
                scoped = env.clone();
                for assign in assignments {
                    self.bind_shell_assignment(builder, &mut scoped, assign, false, false, false);
                }
                &mut scoped
            } else {
                &mut *env
            };
            let cdpath = match self.parameter_is_set(lookup, "CDPATH", None, true) {
                Some(false) => Some(String::new()),
                // With no host channel there is nothing to observe the search
                // through, so the change keeps the lexical target as before.
                None if builder.budget().observations.is_none()
                    && !lookup.vars.contains_key("CDPATH") =>
                {
                    Some(String::new())
                }
                _ => self
                    .convert_word(
                        builder,
                        lookup,
                        &WordTok {
                            segs: vec![Seg::Env {
                                name: "CDPATH".into(),
                                quoted: true,
                            }],
                            span: target.span,
                        },
                        false,
                        true,
                    )
                    .word
                    .as_literal()
                    .map(str::to_string),
            };
            match cdpath.as_deref() {
                Some("") => {}
                Some(cdpath) => {
                    // An empty entry is the cwd. Bash expands a `~` after `:`
                    // in the assignment, which the value here keeps literal,
                    // so such an entry is an unknown directory.
                    for entry in cdpath.split(':') {
                        let entry = if entry.is_empty() { "." } else { entry };
                        candidates.push(if entry.starts_with('~') {
                            unresolved_resource("filesystem")
                        } else {
                            crate::paths::resolve_fs_word_with_cwd_on_platform(
                                &Word::literal(format!("{}/{text}", entry.trim_end_matches('/'))),
                                env.cwd_resource.clone(),
                                self.nest.path_platform,
                            )
                        });
                    }
                }
                None => search_unknown = true,
            }
        }
        // Bash tries the target itself after the CDPATH entries.
        candidates.push(lexical.clone());
        let last = candidates.len() - 1;
        let mut possible = Vec::new();
        let mut entered = false;
        let mut observed_directory = false;
        for (index, candidate) in candidates.into_iter().enumerate() {
            use crate::models::common::{DirectoryEntry, directory_entry};
            let alternatives = match candidate {
                ResourceExpr::Union { alternatives }
                    if crate::paths::directory_alternatives(&alternatives) =>
                {
                    alternatives
                }
                candidate => vec![candidate],
            };
            let start = possible.len();
            let mut all_directories = true;
            for alternative in alternatives {
                let entry = directory_entry(builder, &alternative, &[node]);
                all_directories &= entry == DirectoryEntry::Directory;
                if entry != DirectoryEntry::NotDirectory {
                    possible.push(alternative);
                }
            }
            if all_directories {
                entered = true;
                observed_directory = true;
                break;
            }
            entered = index == last && possible.len() > start;
        }
        if possible.is_empty() && !search_unknown {
            return None;
        }
        if !entered {
            possible.push(
                env.cwd_resource
                    .clone()
                    .unwrap_or(ResourceExpr::Parameter { name: "cwd".into() }),
            );
        }
        if search_unknown {
            possible.push(unresolved_resource("filesystem"));
        }
        possible.dedup();
        if let [destination] = possible.as_slice() {
            return Some((destination.clone(), observed_directory));
        }
        // A joined cwd alone can leave several exact destinations. The
        // boundary is for a search with unobserved CDPATH candidates.
        if last == 0 && !search_unknown {
            return Some((
                ResourceExpr::Union {
                    alternatives: possible,
                },
                false,
            ));
        }
        let (affected, detail, domain) = if search_unknown {
            // Naming the variable lets the host observe it on the next round.
            (
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::EnvironmentVariable {
                        name: "CDPATH".into(),
                    },
                },
                "the CDPATH search of a relative cd is unobserved",
                "environment",
            )
        } else {
            (
                lexical,
                "the CDPATH directory a relative cd enters is unobserved",
                "filesystem",
            )
        };
        builder.boundary_with_coverage(
            Boundary {
                reason: BoundaryReason::OBSERVATION_UNAVAILABLE,
                class: BoundaryClass::Unresolved,
                scope: effinterp_proto::BoundaryScope::Invocation,
                affected_resource: Some(affected),
                callee: None,
                domains: vec![Domain::new(domain)],
                provenance: vec![node],
                limit: None,
                detail: Some(detail.into()),
            },
            CoverageLevel::Partial,
        );
        Some((
            crate::value::SemanticValue::from(ResourceExpr::Union {
                alternatives: possible,
            })
            .canonicalize(self.nest.limits.value_limits())
            .lower_resource(),
            observed_directory,
        ))
    }
}

pub(super) enum DirectoryChange<'a> {
    Keep,
    /// The builtin rejects its arguments and leaves the directory unchanged.
    Failed,
    /// A literal target; `true` when the change resolves symlinks (`cd -P`).
    Target(&'a Converted, bool),
    /// A version-dependent extra-operand `cd`: enter the first target or stay put.
    TargetOrKeep(&'a Converted, bool),
    Captured(&'a Converted),
    /// `cd` with no operand, which changes to `$HOME`; `true` under `-P`.
    Home(bool),
    /// `cd -`, which changes to `$OLDPWD`; `true` under `-P`.
    Previous(bool),
    /// `popd` with no operand, which removes the top of the directory stack
    /// and changes to the entry below it; `true` under `set -P`.
    Pop(bool),
    Unknown,
}

/// `physical_mode` is the shell's `set -P`; `cd -L` overrides it for one change.
pub(super) fn directory_change<'a>(
    command: &str,
    arguments: &'a [Converted],
    physical_mode: bool,
) -> DirectoryChange<'a> {
    let mut index = 0;
    let mut no_chdir = false;
    let mut physical = physical_mode;
    while let Some(argument) = arguments.get(index).and_then(|arg| arg.word.as_literal()) {
        if argument == "--" {
            index += 1;
            break;
        }
        match command {
            "cd" if argument.len() > 1
                && argument.starts_with('-')
                && argument[1..]
                    .chars()
                    .all(|flag| matches!(flag, 'L' | 'P' | 'e')) =>
            {
                // The last of `-L` and `-P` wins.
                if let Some(flag) = argument
                    .chars()
                    .rev()
                    .find(|flag| matches!(flag, 'L' | 'P'))
                {
                    physical = flag == 'P';
                }
                index += 1;
            }
            "pushd" | "popd" if argument == "-n" => {
                no_chdir = true;
                index += 1;
            }
            _ => break,
        }
    }
    if no_chdir {
        return DirectoryChange::Keep;
    }
    if command == "popd" {
        return if arguments.len() == index {
            DirectoryChange::Pop(physical)
        } else {
            DirectoryChange::Unknown
        };
    }
    let Some(target) = arguments.get(index) else {
        // A bare `pushd` swaps the top two stack entries.
        return if command == "cd" {
            DirectoryChange::Home(physical)
        } else {
            DirectoryChange::Unknown
        };
    };
    if arguments.len() != index + 1 {
        // Bash 5 rejects extra operands, while bash 3 enters the first one.
        // Model the first target as a change that may fail: the directory
        // outcome machinery retains both entering it and staying put. A
        // non-literal first word may instead be an option, so its target is
        // still unknown. pushd does not share cd's version-dependent arity.
        return match (command, target.word.as_literal()) {
            ("cd", Some("-")) => DirectoryChange::Unknown,
            ("cd", Some(text)) if text.starts_with('-') => DirectoryChange::Unknown,
            ("cd", Some(_)) => match directory_target(target, physical) {
                DirectoryChange::Target(target, physical) => {
                    DirectoryChange::TargetOrKeep(target, physical)
                }
                change => change,
            },
            (_, None) => DirectoryChange::Unknown,
            _ => DirectoryChange::Failed,
        };
    }
    match target.word.as_literal() {
        Some("-") if command == "cd" => DirectoryChange::Previous(physical),
        Some("-") => DirectoryChange::Unknown,
        Some(text) if command == "pushd" && is_directory_stack_index(text) => {
            DirectoryChange::Unknown
        }
        Some(text) if text.starts_with('-') => DirectoryChange::Unknown,
        _ => directory_target(target, physical),
    }
}

/// How a change to `target` moves the cwd.
pub(super) fn directory_target(target: &Converted, physical: bool) -> DirectoryChange<'_> {
    // A physical change resolves symlinks, which the engine does not observe
    // here. A `..` in its target climbs from the resolved directory, so that
    // target is not the lexical path, and a captured target may hold one.
    if physical && target.word.as_literal().is_none_or(climbs) {
        return DirectoryChange::Unknown;
    }
    match target.word.as_literal() {
        Some(_) => DirectoryChange::Target(target, physical),
        None if target.word.parts.iter().any(|part| {
            matches!(
                part,
                WordPart::Value(_) | WordPart::Env(_) | WordPart::Union(_)
            )
        }) =>
        {
            DirectoryChange::Captured(target)
        }
        None => DirectoryChange::Unknown,
    }
}

/// A successful `cd` sets `PWD` to the directory it entered. The engine reads
/// the cwd as that directory, so an inherited `PWD` follows it. A failed `cd`
/// leaves `PWD` alone, so a value the script assigned stays one it may hold.
pub(super) fn pwd_follows_cwd(env: &mut ShellEnv) {
    if env
        .vars
        .get("PWD")
        .is_some_and(|entry| entry.script_set || entry.script_may_set)
    {
        return;
    }
    env.vars.remove("PWD");
    env.unset.remove("PWD");
    env.pwd_is_cwd = true;
}

/// The runtime cwd after an anchored directory change to `cwd`. A shell whose
/// runtime cwd is a host path stays in the host namespace, so the programs it
/// launches start in the new directory; a repository-relative runtime cwd has
/// no name for a host path.
pub(super) fn host_runtime_cwd(
    runtime_cwd: Option<&str>,
    cwd: Option<&str>,
    platform: effinterp_proto::PathPlatform,
) -> Option<String> {
    runtime_cwd
        .filter(|runtime_cwd| effinterp_proto::is_absolute_path(runtime_cwd, platform))
        .and(cwd)
        .map(str::to_string)
}

/// Whether bash searches `CDPATH` for a `cd` to `target`: a target that is
/// not `.` or `..` and does not start with `/`, `./` or `../`.
pub(super) fn searches_cdpath(target: &str) -> bool {
    !target.starts_with('/')
        && !matches!(target, "." | "..")
        && !target.starts_with("./")
        && !target.starts_with("../")
}

fn climbs(path: &str) -> bool {
    path.split(['/', '\\']).any(|part| part == "..")
}

/// Where a relative `cd` target leaves the cwd relative to the last point the
/// shell entered physically, `depth` components below it: the new depth, or
/// `None` when a `..` climbs above that point, where the lexical parent is not
/// the physical one.
pub(super) fn physical_depth_after(depth: usize, target: &str) -> Option<usize> {
    target
        .split(['/', '\\'])
        .try_fold(depth, |depth, part| match part {
            "" | "." => Some(depth),
            ".." => depth.checked_sub(1),
            _ => Some(depth + 1),
        })
}

/// Whether the walk's shell may be zsh, whose options change its directory
/// stack in ways bash's never does: `AUTO_PUSHD` makes every `cd` push, and
/// `PUSHD_MINUS` swaps what `~+N` and `~-N` count from. A shell Nah cannot
/// name may be zsh.
pub(super) fn may_be_zsh(builder: &PlanBuilder) -> bool {
    matches!(
        builder.script_interpreter(),
        ScriptInterpreter::Program("zsh") | ScriptInterpreter::Unresolved
    )
}

/// Whether the walk's shell reads a tilde prefix such as `~+`, `~-` or `~1`
/// from the directory stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DirectoryStackTildes {
    /// Bash and zsh do.
    Yes,
    /// Dash and ash read it as a user name.
    No,
    /// A shell that may be either: `sh`, which is dash on many Linux hosts
    /// and bash on macOS unless reconfigured, or one Nah cannot name.
    Maybe,
}

pub(super) fn directory_stack_tildes(builder: &PlanBuilder) -> DirectoryStackTildes {
    match builder.script_interpreter() {
        ScriptInterpreter::Root | ScriptInterpreter::Program("bash" | "zsh") => {
            DirectoryStackTildes::Yes
        }
        ScriptInterpreter::Program("dash" | "ash") => DirectoryStackTildes::No,
        _ => DirectoryStackTildes::Maybe,
    }
}

fn is_directory_stack_index(argument: &str) -> bool {
    argument
        .strip_prefix('+')
        .or_else(|| argument.strip_prefix('-'))
        .is_some_and(|index| !index.is_empty() && index.chars().all(|c| c.is_ascii_digit()))
}
