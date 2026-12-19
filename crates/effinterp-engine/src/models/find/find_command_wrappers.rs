use super::find_arguments::find_side_effecting_primary;
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::{FlagSpec, scan};
use crate::models::fsutils::tee_truncates;
use crate::models::rm_options;
use crate::models::subprocess::prefix_wrapper;
use crate::models::subprocess::prefix_wrapper::PrefixWrapperLeadingOperands;
use crate::program_roles::{ProgramCapability, wrapper_has_capability};
use crate::word::Word;

// Find can skip these env options when locating the nested argv.
// The Env model owns its full grammar and changes to the child environment.
const FIND_ENV_VALUES: &[&str] = &["-u", "--unset"];
const FIND_ENV_SWITCHES: &[&str] = &["-i", "--ignore-environment"];

/// The command left once the prefix wrappers around it are stripped
/// (`sudo tee`, `env LC_ALL=C rm`), or `None` where a wrapper option this
/// does not read may change what runs.
fn find_unwrapped_command(
    mut command: &[Word],
    dialect: effinterp_proto::OsDialect,
) -> Option<&[Word]> {
    loop {
        let name = crate::models::utility_name(command, dialect);
        let name = name.as_ref();
        if !wrapper_has_capability(name, ProgramCapability::CommandPrefix) {
            return Some(command);
        }
        let (value_flags, boolean_flags, assignments, leading) = if name == "env" {
            (FIND_ENV_VALUES, FIND_ENV_SWITCHES, true, 0)
        } else {
            let wrapper = prefix_wrapper(name)?;
            let PrefixWrapperLeadingOperands::Count(leading) = wrapper.leading_operands else {
                return None;
            };
            (
                wrapper.value_flags,
                wrapper.boolean_flags,
                wrapper.allow_assignments,
                leading,
            )
        };
        let (start, unknown) =
            crate::models::args::inner_start(command, 1, value_flags, assignments);
        if unknown
            .iter()
            .any(|(_, flag)| !boolean_flags.contains(&flag.as_str()))
        {
            return None;
        }
        command = &command[(start + leading).min(command.len())..];
    }
}

/// Whether the command an action runs removes or empties what it is passed.
/// `tee` empties each file it opens unless it appends, which depends on how
/// the host's tee reads its options.
pub(crate) fn find_command_discards(command: &[Word], dialect: effinterp_proto::OsDialect) -> bool {
    let Some(command) = find_unwrapped_command(command, dialect) else {
        return false;
    };
    match crate::models::utility_name(command, dialect).as_ref() {
        "rm" | "unlink" | "shred" | "truncate" => true,
        "tee" => tee_truncates(command, crate::models::utility_dialect(command, dialect)),
        _ => false,
    }
}

/// The tree reach of a direct rm invocation whose options allow only removal.
pub(super) fn find_rm_recurses(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    command: &[Word],
) -> Option<bool> {
    if find_standard_model_id(builder, ctx, command.first()?) != Some("coreutils/rm@v1") {
        return None;
    }
    if command.iter().any(|word| word.as_literal().is_none()) {
        return None;
    }
    let options = scan(
        command,
        &FlagSpec {
            allow_abbreviation: false,
            value_flags: &[],
            known_flags: rm_options::FIND_FLAGS,
        },
    );
    // Unknown options can include BSD rm's whiteout recovery mode.
    options
        .unknown_flags
        .is_empty()
        .then(|| options.has(rm_options::RECURSIVE_FLAGS))
}

/// These commands apply their filesystem changes to independent file
/// operands. When find selects no files, keep the fixed operands and flag
/// values. A match used as a flag value can affect the fixed operands too.
pub(super) fn find_omit_unmatched_operands(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    command: &[Word],
) -> bool {
    if command.iter().any(|word| word.as_literal().is_none()) {
        return false;
    }
    let Some(executable) = command.first() else {
        return false;
    };
    let (value_flags, known_flags): (&[&str], &[&str]) =
        match find_standard_model_id(builder, ctx, executable) {
            Some("coreutils/shred@v0") => (
                &["-n", "--iterations", "-s", "--size", "--random-source"],
                &[
                    "-f",
                    "--force",
                    "-u",
                    "--remove",
                    "-v",
                    "--verbose",
                    "-x",
                    "--exact",
                    "-z",
                    "--zero",
                ],
            ),
            Some("coreutils/truncate@v1") => (
                &["-s", "--size", "-r", "--reference"],
                &["-c", "--no-create", "-o"],
            ),
            _ => return false,
        };
    let options = scan(
        command,
        &FlagSpec {
            allow_abbreviation: true,
            value_flags,
            known_flags,
        },
    );
    options.unknown_flags.is_empty()
        && options
            .flags
            .iter()
            .all(|flag| flag.value.as_ref().and_then(Word::as_literal) != Some("{}"))
}

fn find_standard_model_id(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    executable: &Word,
) -> Option<&'static str> {
    let name = crate::exec::dispatch_program_name(executable, ctx.os_dialect(builder))?;
    if executable.as_literal() == Some(name) {
        if ctx
            .environment_value("PATH")
            .is_some_and(|path| path != crate::exec::host_configured_search_path())
        {
            return None;
        }
    } else if builder.executable_was_written(&ctx.resolve_fs_word(executable), false) {
        return None;
    }
    ctx.nest.catalog.find(name).map(|model| model.id())
}

/// Whether no word is an action that runs a command, deletes an entry or
/// writes a file. What is left only decides which names find prints.
pub(super) fn find_expression_only_lists(words: &[Word]) -> bool {
    words.iter().all(|word| {
        word.as_literal()
            .is_some_and(|word| !find_side_effecting_primary(word))
    })
}

/// The spelling of a `find` that only lists, run by name, by path
/// (`/usr/bin/find`, `C:\msys64\usr\bin\find.exe`) or behind prefix
/// wrappers (`sudo find`): its command word as written, the key a shell
/// function or alias of that name would have. `env` and a `NAME=VALUE` word
/// may change which program `find` names, so neither is seen through.
pub(crate) fn find_listing_program(
    argv: &[Word],
    dialect: effinterp_proto::OsDialect,
) -> Option<&str> {
    let command = find_unwrapped_command(argv, dialect)?;
    (crate::models::utility_name(command, dialect) == "find"
        && argv[..argv.len() - command.len()].iter().all(|word| {
            crate::models::assignment(word).is_none()
                && word.as_literal().is_some()
                && crate::models::utility_name(std::slice::from_ref(word), dialect) != "env"
        })
        && find_expression_only_lists(&argv[1..]))
    .then(|| command.first().and_then(Word::as_literal))
    .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_discards_require_a_supported_wrapper_form() {
        for (prefix, discards) in [
            (&["setsid", "--wait"][..], true),
            (&["timeout", "--signal", "TERM", "1"][..], true),
            (&["env", "-u", "COLOR"][..], true),
            (&["sudo", "--non-interactive"][..], true),
            (&["timeout", "--foreground", "1"][..], true),
            (&["env", "--chdir", "other"][..], false),
        ] {
            let argv: Vec<_> = prefix
                .iter()
                .copied()
                .chain(["truncate", "file"])
                .map(Word::literal)
                .collect();
            assert_eq!(
                find_command_discards(&argv, effinterp_proto::OsDialect::Linux),
                discards,
                "{prefix:?}"
            );
        }
    }
}
