//! Launching shell options: what the shell that reads a script was started
//! with, read from the bash process that launched it or the script's `#!`
//! line. They decide whether aliases expand and whether `nocaseglob` is on
//! before the script's first `shopt`.

use crate::program_roles::{ProgramCapability, wrapper_has_capability};
use std::collections::{BTreeSet, HashMap};

use effinterp_proto::{OsDialect, ResourceExpr, ResourceIdentity};

use crate::builder::{PlanBuilder, ScriptInterpreter};
use crate::models::BashOptions;

use super::eval::source_search::{BashSourceSearch, BashSourceSetting};
use super::shell_env::VarEntry;

/// The program that launched this script and its arguments, or None when
/// there is none (the agent's own shell).
fn launching_program(builder: &PlanBuilder) -> Option<(&str, Option<&str>, &[ResourceExpr])> {
    (0..builder.effects_len()).rev().find_map(|index| {
        let execution = builder.effect_execution(index)?;
        if builder.effect_operation(index) != Some("process.exec")
            || !builder.execution_is_within(execution, builder.current_execution())
        {
            return None;
        }
        let ResourceExpr::Concrete {
            identity:
                ResourceIdentity::Process {
                    executable,
                    path,
                    argv,
                    ..
                },
        } = builder.effect_resource(index)?
        else {
            return None;
        };
        Some((executable.as_str(), path.as_deref(), argv.as_slice()))
    })
}

/// The options of the bash process that launched this script, or None when
/// the nearest launch is another program or there is none (the agent's own
/// shell).
pub(super) fn launching_bash_options(
    builder: &PlanBuilder,
    source: &str,
    os: OsDialect,
) -> Option<BashOptions> {
    launching_program(builder)
        .filter(|(executable, _, _)| *executable == "bash")
        .map(|(_, path, argv)| {
            let path = builder.certified_executable.as_deref().or(path);
            BashOptions::from_resource_arguments(argv, BashOptions::is_apple_system_bash(os, path))
        })
        .or_else(|| {
            if matches!(
                builder.script_interpreter(),
                ScriptInterpreter::Program("bash")
            ) {
                shebang_bash_options(source, os)
            } else {
                None
            }
        })
}

fn environment_lists(vars: &HashMap<String, VarEntry>, variable: &str, setting: &str) -> bool {
    vars.get(variable).is_some_and(|entry| {
        entry
            .value
            .as_deref()
            .is_none_or(|value| value.split(':').any(|name| name == setting))
    })
}

/// Whether the shell reading this script may start with the `set` option
/// `letter` (`name` after `-o`, or bash's long `--name`) on: the program that
/// launched it names the option before its script or `-c` string (`bash -x
/// script`, `sh -ac '…'`, `bash -o allexport`, `bash --posix`), or the
/// inherited `SHELLOPTS` lists it. An option word Nah cannot read may select
/// it. `posix` has no letter.
pub(super) fn inherited_set_option(
    builder: &PlanBuilder,
    bash: Option<&BashOptions>,
    vars: &HashMap<String, VarEntry>,
    letter: Option<char>,
    name: &str,
) -> bool {
    let listed = bash.is_none_or(BashOptions::imports_shellopts)
        && environment_lists(vars, "SHELLOPTS", name);
    if let Some(bash) = bash {
        return listed || bash.set_option(letter, name);
    }
    let launched = || {
        let (_, _, argv) = launching_program(builder)?;
        let mut enabled = false;
        let mut words = argv.iter();
        while let Some(word) = words.next() {
            let ResourceExpr::Literal { value: option } = word else {
                return Some(true);
            };
            match option.as_str() {
                "--" | "-" => break,
                "--rcfile" | "--init-file" => {
                    words.next();
                }
                long if long.strip_prefix("--") == Some(name) => enabled = true,
                long if long.starts_with("--") => {}
                cluster if cluster.starts_with(['-', '+']) => {
                    let on = cluster.starts_with('-');
                    for flag in cluster[1..].chars() {
                        match flag {
                            flag if Some(flag) == letter => enabled = on,
                            'o' | 'O' => match words.next() {
                                Some(ResourceExpr::Literal { value }) => {
                                    if flag == 'o' && value == name {
                                        enabled = on;
                                    }
                                }
                                _ => return Some(true),
                            },
                            _ => {}
                        }
                    }
                    // The command string follows; later words are its
                    // arguments.
                    if cluster[1..].contains('c') {
                        break;
                    }
                }
                _ => break,
            }
        }
        Some(enabled)
    };
    listed || launched().unwrap_or(false)
}

/// The states the `source NAME` search of the bash that launched this script
/// starts in: POSIX mode from `--posix`, `-o posix` or `posix` in the
/// inherited `SHELLOPTS`, and `sourcepath` from `-O`/`+O sourcepath`. An
/// option word or `SHELLOPTS` value Nah cannot read may select either.
pub(super) fn inherited_bash_source_search(
    bash: Option<&BashOptions>,
    vars: &HashMap<String, VarEntry>,
) -> BashSourceSearch {
    let mut search = BashSourceSearch::default();
    if bash.is_none_or(BashOptions::imports_shellopts)
        && let Some(entry) = vars.get("SHELLOPTS")
    {
        match entry.value.as_deref() {
            Some(value) if value.split(':').any(|name| name == "posix") => {
                search.assign(BashSourceSetting::Posix, Some(true), false);
            }
            Some(_) => {}
            None => search.assign(BashSourceSetting::Posix, Some(true), true),
        }
    }
    if let Some(options) = bash {
        if let Some(posix) = options.posix_option() {
            search.assign(BashSourceSetting::Posix, Some(posix), false);
        }
        if let Some(sourcepath) = options.shopt("sourcepath") {
            search.assign(BashSourceSetting::Sourcepath, Some(sourcepath), false);
        }
        if options.uncertain {
            search.assign(BashSourceSetting::Posix, None, true);
            search.assign(BashSourceSetting::Sourcepath, None, true);
        }
    }
    search
}

/// Whether the shell reading this script expands aliases before any `shopt`,
/// and whether it is established to be bash, whose `shopt` can turn that
/// off. Bash expands none in a script unless it starts interactive, in POSIX
/// mode, with `-O expand_aliases`, or with `expand_aliases` in `BASHOPTS`.
/// Every other shell expands them, including the agent's own shell, whose
/// kind the runtime does not establish, and any shell Nah cannot name: that
/// reading is the more protective one.
pub(super) fn inherited_alias_mode(
    builder: &PlanBuilder,
    bash: Option<&BashOptions>,
    source: &str,
    vars: &HashMap<String, VarEntry>,
    unset: &BTreeSet<String>,
    os: OsDialect,
) -> (bool, bool) {
    // Bash keys POSIX mode on the variable being present, even when empty.
    let environment_enables = |bash: Option<&BashOptions>| {
        vars.contains_key("POSIXLY_CORRECT") && !unset.contains("POSIXLY_CORRECT")
            || bash.is_none_or(BashOptions::imports_shellopts)
                && environment_lists(vars, "SHELLOPTS", "posix")
            || bash.is_none_or(BashOptions::imports_bashopts)
                && environment_lists(vars, "BASHOPTS", "expand_aliases")
    };
    match builder.script_interpreter() {
        ScriptInterpreter::Program("bash") => (
            environment_enables(bash) || bash.is_some_and(BashOptions::expands_aliases),
            true,
        ),
        // The interpreter of a script run directly by its path comes from its shebang.
        ScriptInterpreter::Program(_) | ScriptInterpreter::Unknown => {
            shebang_bash_options(source, os).map_or((true, false), |options| {
                (
                    environment_enables(Some(&options)) || options.expands_aliases(),
                    true,
                )
            })
        }
        ScriptInterpreter::Root | ScriptInterpreter::Unresolved => (true, false),
    }
}

/// The options of a `#!` line naming bash, directly or through `env`.
fn shebang_bash_options(source: &str, os: OsDialect) -> Option<BashOptions> {
    let line = source.strip_prefix("#!")?.lines().next()?;
    let mut words = line.split_whitespace();
    let mut program = words.next()?;
    if wrapper_has_capability(program.rsplit('/').next()?, ProgramCapability::Shebang) {
        program = words
            .by_ref()
            .find(|word| !word.starts_with('-') && !word.contains('='))?;
    }
    (program.rsplit('/').next() == Some("bash")).then(|| {
        let argv = words
            .map(|word| ResourceExpr::Literal {
                value: word.to_string(),
            })
            .collect::<Vec<_>>();
        BashOptions::from_resource_arguments(
            &argv,
            BashOptions::is_apple_system_bash(os, Some(program)),
        )
    })
}

/// Whether the `shopt` option `name` may be on before the script's first
/// line: the launching bash turned it on with `-O name` (a later `+O name`
/// turns it off again), or the inherited `BASHOPTS` lists it. An option word
/// Nah cannot read, or a `BASHOPTS` it cannot read, may turn it on.
pub(super) fn inherited_shopt(
    bash: Option<&BashOptions>,
    vars: &HashMap<String, VarEntry>,
    name: &str,
) -> bool {
    let listed =
        bash.is_none_or(BashOptions::imports_bashopts) && environment_lists(vars, "BASHOPTS", name);
    listed || bash.is_some_and(|options| options.uncertain || options.shopt(name) == Some(true))
}
