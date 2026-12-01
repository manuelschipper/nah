//! How a git subcommand's options are scanned, and whether the scan knows
//! every option, option value and operand it read.

use crate::models::args::{FlagSpec, Scanned, scan};
use crate::word::Word;

use super::SubCtx;

/// The wrapper rewrites a leading `--help` before alias or action dispatch.
/// Git's own commands support a lone `-h`. With more arguments, require
/// an action parser known to reserve the leading flag for usage.
pub(super) fn immediate_help(
    sub: &str,
    rest: &[Word],
    known_subcommand: bool,
    at_wrapper: bool,
) -> bool {
    let help = rest.first().and_then(Word::as_literal);
    if help == Some("--help") && at_wrapper {
        return true;
    }
    if help == Some("-h") && known_subcommand && rest.len() == 1 {
        return true;
    }
    if !matches!(help, Some("-h" | "--help")) {
        return false;
    }
    // The submodule script reserves leading -h before it reads the action.
    // The builtins here use parse-options' internal help before dispatch.
    matches!(
        sub,
        "submodule"
            | "bisect"
            | "checkout"
            | "clean"
            | "config"
            | "maintenance"
            | "notes"
            | "push"
            | "reflog"
            | "remote"
            | "reset"
            | "restore"
            | "sparse-checkout"
            | "stash"
            | "switch"
            | "worktree"
    )
}

/// Scan supported options together, preserving clusters, order and `--`.
pub(super) fn git_options<'a>(s: &'a SubCtx, spec: &FlagSpec<'a>) -> Scanned<'a> {
    let argv = &s.ctx.argv[s.rest_offset as usize - 1..];
    s.parsed()
        .map_or_else(|| git_options_in(argv, spec, None), |parsed| parsed.args)
}

/// Keep the requested effects even when the table cannot account for an
/// option. The scanner already retains the next word as an operand. A
/// missing or dynamic value of a recognized selector remains unresolved.
pub(super) fn git_effect_options<'a>(s: &'a SubCtx, spec: &FlagSpec<'a>) -> Scanned<'a> {
    let argv = &s.ctx.argv[s.rest_offset as usize - 1..];
    s.parsed().map_or_else(
        || git_options_in(argv, spec, Some(s)),
        super::git_parser::GitScan::effect_arguments,
    )
}

pub(super) fn retain_known_effect_options(s: &SubCtx, argv: &[Word], parsed: &mut Scanned<'_>) {
    parsed.unknown_flags.retain(|(index, _)| {
        let literal = argv[*index as usize].as_literal();
        let recover = literal.is_some_and(recoverable_option)
            && !parsed.flags.iter().any(|flag| flag.index == *index);
        if recover {
            s.unmodeled_option.set(true);
        }
        !recover
    });
}

/// Keep help and the option separator in the parser that assigns their roles.
pub(super) fn recoverable_option(word: &str) -> bool {
    word.starts_with('-') && !matches!(word, "-" | "--" | "-h" | "--help" | "--help-all")
}

pub(super) fn git_options_in<'a>(
    argv: &'a [Word],
    spec: &FlagSpec<'a>,
    recover: Option<&SubCtx<'_>>,
) -> Scanned<'a> {
    let mut parsed = scan(argv, spec);
    if let Some(s) = recover {
        // At this point these are only table misses. In particular, a
        // recognized prefix of a short cluster is still in `flags`.
        parsed.unknown_flags.retain(|(index, _)| {
            if argv[*index as usize]
                .as_literal()
                .is_some_and(recoverable_option)
            {
                s.unmodeled_option.set(true);
                false
            } else {
                true
            }
        });
    }
    for (index, flag) in &mut parsed.unknown_flags {
        if flag == "--help" {
            *flag = argv[*index as usize].render_raw();
        }
    }
    for flag in &parsed.flags {
        let word = &argv[flag.index as usize];
        if word.as_literal().is_none()
            || (spec.value_flags.contains(&flag.name) && flag.value.is_none())
            || (spec.known_flags.contains(&flag.name)
                && word
                    .as_literal()
                    .is_some_and(|text| text.starts_with("--") && text.contains('='))
                // These take an optional value Git reads only attached.
                && !matches!(flag.name, "--force-with-lease" | "--signed"))
        {
            parsed.unknown_flags.push((flag.index, word.render_raw()));
        }
    }
    for (index, word) in &parsed.operands {
        if word.as_literal().is_none() && parsed.dashdash.is_none_or(|dd| *index < dd) {
            parsed.unknown_flags.push((*index, word.render_raw()));
        }
    }
    parsed
}

pub(super) fn git_controls_known(parsed: &Scanned<'_>) -> bool {
    git_options_known(parsed) && git_option_values_known(parsed)
}

/// The scan has no unresolved controls. A dynamic operand is still an operand.
pub(super) fn git_options_known(parsed: &Scanned<'_>) -> bool {
    !parsed.unknown_flags.iter().any(|(index, _)| {
        !parsed
            .operands
            .iter()
            .any(|(operand_index, _)| operand_index == index)
    })
}

pub(super) fn git_option_values_known(parsed: &Scanned<'_>) -> bool {
    parsed.flags.iter().all(|flag| {
        flag.value
            .as_ref()
            .is_none_or(|value| value.as_literal().is_some())
    })
}

pub(super) fn git_operands_known(parsed: &Scanned<'_>) -> bool {
    parsed
        .operands
        .iter()
        .all(|(_, word)| word.as_literal().is_some())
}

pub(super) fn git_operands_are_not_options(s: &SubCtx<'_>, operands: &[(u32, &Word)]) -> bool {
    let dashdash = s
        .rest
        .iter()
        .position(|word| word.as_literal() == Some("--"))
        .map(|index| s.rest_offset - 1 + index as u32);
    operands.iter().all(|(index, word)| {
        dashdash.is_some_and(|separator| *index > separator)
            || !word
                .as_literal()
                .is_some_and(|value| value.starts_with('-'))
    })
}

/// Last occurrence wins, over a scan that already separated options from
/// pathspecs, so a `--force` after `--` stays an operand.
pub(super) fn parsed_effective_flag(
    parsed: &Scanned<'_>,
    positive: &[&str],
    negative: &[&str],
) -> bool {
    parsed
        .flags
        .iter()
        .rev()
        .find_map(|flag| {
            if positive.contains(&flag.name) {
                Some(true)
            } else if negative.contains(&flag.name) {
                Some(false)
            } else {
                None
            }
        })
        .unwrap_or(false)
}

pub(super) fn git_effective_flag(s: &SubCtx<'_>, positive: &[&str], negative: &[&str]) -> bool {
    let parsed = s.parsed().expect("checkout has an option table").args;
    parsed_effective_flag(&parsed, positive, negative)
}

/// git's parse-options answers a help request with the usage message and
/// exits before the command runs. It reads `-h` and `--help` only where it is
/// still reading options, matches them exactly rather than by the abbreviation
/// it allows a command's own options, and never sees one it has already taken
/// as an option value.
pub(super) fn git_help_requested(parsed: &Scanned<'_>) -> bool {
    parsed
        .unknown_flags
        .iter()
        .any(|(_, flag)| flag == "-h" || flag == "--help")
}
