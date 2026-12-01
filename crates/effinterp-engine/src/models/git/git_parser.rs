//! Parser scopes and argument roles for Git's pinned option tables.

use crate::models::args::{Flag, FlagSpec, Scanned, scan, strip_literal_prefix};
use crate::word::Word;

use super::git_option_table::options;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Arity {
    Flag,
    Required,
    Optional,
    Integer,
    Unsigned,
    LastDefault,
    Many,
    Equals,
}

/// Whether a Git option preserves the lossless discard proof that a discard loses nothing.
#[derive(Clone, Copy)]
pub(super) enum DiscardReach {
    Unknown,
    /// The option leaves the selection and source unchanged, or the
    /// observation accounts for its effect on them.
    Preserved,
    /// The ordinary Git observation cannot account for the option's effect.
    Widened,
    WidenedWhenEnabled,
    WidenedUnlessFalse,
    WidenedWhenDisabled,
}

pub(super) struct OptionSpec {
    pub(super) short: &'static str,
    pub(super) long: &'static str,
    pub(super) arity: Arity,
    pub(super) negative: &'static str,
    pub(super) alias: &'static str,
    pub(super) boundary: bool,
    pub(super) attached: bool,
    pub(super) discard_reach: DiscardReach,
}

impl OptionSpec {
    pub(super) fn preserves_discard(&self, name: &str, value: Option<&str>) -> bool {
        match self.discard_reach {
            DiscardReach::Unknown | DiscardReach::Widened => false,
            DiscardReach::Preserved => true,
            DiscardReach::WidenedWhenEnabled => name == self.negative,
            DiscardReach::WidenedUnlessFalse => {
                name == self.negative || value.and_then(super::git_config::git_bool) == Some(false)
            }
            DiscardReach::WidenedWhenDisabled => name != self.negative,
        }
    }
}

pub(super) struct GitScan<'a> {
    pub(super) args: Scanned<'a>,
    pub(super) help: bool,
    pub(super) rejected: Vec<u32>,
    pub(super) invalid_values: Vec<u32>,
    pub(super) boundaries: Vec<(u32, &'static str)>,
    /// Selectors whose effects are modeled, but whose discard state the
    /// ordinary repository observation cannot supply.
    pub(super) discard_widening: Vec<u32>,
}

impl<'a> GitScan<'a> {
    /// An unrecognized option does not consume a selector. Keep uncertainty
    /// about a malformed option or a partly understood short cluster.
    pub(super) fn effect_arguments(mut self) -> Scanned<'a> {
        self.args.unknown_flags.retain(|(index, _)| {
            !self.rejected.contains(index)
                || self.args.flags.iter().any(|flag| flag.index == *index)
        });
        self.args
    }
}

/// Git's action dispatchers parse the prefix before handing the rest to the
/// action. Reflog and stash fall back to their default actions. A submodule
/// script's options stop at its first operand.
fn action_scope(
    command: &str,
    argv: &[Word],
    root: &'static [OptionSpec],
) -> (Option<(usize, String)>, &'static str) {
    if !matches!(
        command,
        "config" | "reflog" | "remote" | "stash" | "submodule" | "worktree"
    ) {
        return (None, "");
    }
    let mut action_index = 1;
    if matches!(command, "remote" | "submodule") {
        while argv.get(action_index).is_some_and(|word| {
            word.as_literal().is_some_and(|text| {
                if command == "remote" {
                    if text.starts_with("--") {
                        long_option(text, root, true, false).is_some()
                    } else {
                        text.strip_prefix('-').is_some_and(|cluster| {
                            !cluster.is_empty() && cluster.bytes().all(|byte| byte == b'v')
                        })
                    }
                } else {
                    !text.is_empty()
                        && root
                            .iter()
                            .any(|option| text == option.short || text == option.long)
                }
            })
        }) {
            action_index += 1;
        }
    }
    let action = argv.get(action_index).and_then(Word::as_literal);
    let name = match (command, action) {
        ("remote", Some("rm")) => Some("remove"),
        (_, action) => action,
    };
    let action = name.and_then(|action| {
        let scope = format!("{command} {action}");
        options(&scope).map(|_| (action_index, scope))
    });
    let default = match command {
        "stash" => "stash push",
        "reflog" => "reflog show",
        "submodule" => "submodule status",
        _ => "",
    };
    (action, default)
}

/// Resolve a long option with the same exact-match preference and alias
/// grouping as parse_long_opt. A literal no-* registration also matches the
/// inverse spelling. Argparse abbreviates aliases independently.
fn long_option(
    name: &str,
    table: &'static [OptionSpec],
    abbreviate: bool,
    argparse: bool,
) -> Option<(&'static OptionSpec, &'static str)> {
    let git_name = name.strip_prefix("--").unwrap_or(name);
    let (name_base, unset, double_no) = match git_name.strip_prefix("no-") {
        Some(rest) => match rest.strip_prefix("no-") {
            Some(rest) => (rest, false, true),
            None => (rest, true, false),
        },
        None => (git_name, false, false),
    };
    let mut candidates = table.iter().filter_map(|option| {
        let registered = option.long.strip_prefix("--")?;
        if !abbreviate || argparse {
            return if name == option.long || abbreviate && option.long.starts_with(name) {
                Some((option, option.long, name == option.long))
            } else if name == option.negative
                || double_no
                    && option.long.strip_prefix("--no-") == Some(name_base)
                    && !option.negative.is_empty()
            {
                Some((option, option.negative, true))
            } else {
                None
            };
        }
        let (registered, registered_no) = registered
            .strip_prefix("no-")
            .map_or((registered, false), |base| (base, true));
        if double_no && !registered_no {
            return None;
        }
        let inverted = unset != registered_no;
        let spelling = if inverted {
            option.negative
        } else {
            option.long
        };
        if spelling.is_empty() {
            return None;
        }
        if registered.starts_with(name_base) {
            return Some((option, spelling, registered == name_base));
        }
        // parse-options also treats -n and -no (as double-dash words)
        // as possible prefixes of a negated option.
        (!option.negative.is_empty() && "no-".starts_with(git_name)).then_some((
            option,
            if registered_no {
                option.long
            } else {
                option.negative
            },
            false,
        ))
    });
    let mut first = None;
    let mut ambiguous = false;
    for (option, spelling, exact) in &mut candidates {
        if exact {
            return Some((option, spelling));
        }
        if let Some((previous, previous_name)) = first {
            let previous: &OptionSpec = previous;
            if argparse
                || option.alias.is_empty()
                || option.alias != previous.alias
                || (spelling == option.long) != (previous_name == previous.long)
            {
                ambiguous = true;
            }
        }
        first = Some((option, spelling));
    }
    if ambiguous { None } else { first }
}

fn add_flag(
    result: &mut GitScan<'_>,
    option: &'static OptionSpec,
    name: &'static str,
    index: usize,
    value: Option<(usize, Word)>,
) {
    let index = index as u32;
    if option.boundary {
        if matches!(
            option.discard_reach,
            DiscardReach::WidenedWhenEnabled
                | DiscardReach::WidenedUnlessFalse
                | DiscardReach::WidenedWhenDisabled
        ) {
            // Git keeps the last setting. A malformed word has no parsed
            // flag and keeps its own boundary.
            result.boundaries.retain(|(at, spelling)| {
                ![option.short, option.long, option.negative].contains(spelling)
                    || !result
                        .args
                        .flags
                        .iter()
                        .any(|flag| flag.index == *at && flag.name == *spelling)
            });
        }
        if !option.preserves_discard(name, value.as_ref().and_then(|(_, word)| word.as_literal())) {
            result.boundaries.push((index, name));
        }
    } else if matches!(option.discard_reach, DiscardReach::Widened) {
        result.discard_widening.push(index);
    }
    let (value_index, value) = value
        .map(|(at, value)| (Some(at as u32), Some(value)))
        .unwrap_or_default();
    result.args.flags.push(Flag {
        name,
        index,
        value,
        value_index,
    });
}

fn operand<'a>(result: &mut GitScan<'a>, index: usize, word: &'a Word, options_open: bool) {
    result.args.operands.push((index as u32, word));
    if options_open && word.as_literal().is_none() && matches!(word.literal_prefix(), "" | "-") {
        result
            .args
            .unknown_flags
            .push((index as u32, word.render_raw()));
    }
}

fn reject(result: &mut GitScan<'_>, index: usize, word: &Word) {
    result
        .args
        .unknown_flags
        .push((index as u32, word.render_raw()));
    if word.as_literal().is_some() {
        result.rejected.push(index as u32);
    }
}

/// C parse-options takes a required detached value even if it begins with
/// a dash. Argparse does so only for operands, including negative numbers.
fn argparse_value(word: &Word) -> bool {
    let Some(text) = word.as_literal() else {
        return true;
    };
    let Some(rest) = text.strip_prefix('-') else {
        return true;
    };
    rest.is_empty()
        || rest.contains(' ')
        || rest.bytes().all(|byte| byte.is_ascii_digit())
        || rest.split_once('.').is_some_and(|(whole, decimal)| {
            !decimal.is_empty()
                && whole.bytes().all(|byte| byte.is_ascii_digit())
                && decimal.bytes().all(|byte| byte.is_ascii_digit())
        })
}

pub(super) fn parse<'a>(command: &str, argv: &'a [Word]) -> Option<GitScan<'a>> {
    let root = options(command)?;
    let (action, default) = action_scope(command, argv, root);
    let mut scope = command;
    let mut table = if action.is_none() && !default.is_empty() {
        scope = default;
        options(default).unwrap()
    } else {
        root
    };
    let script = matches!(command, "submodule" | "filter-branch" | "global");
    let forwarded = |scope| {
        matches!(
            scope,
            "cherry-pick" | "revert" | "stash show" | "stash list" | "reflog show"
        )
    };
    let argparse = command == "filter-repo";
    let mut result = GitScan {
        args: scan(
            &argv[..argv.len().min(1)],
            &FlagSpec {
                value_flags: &[],
                known_flags: &[],
                allow_abbreviation: false,
            },
        ),
        help: false,
        rejected: Vec::new(),
        invalid_values: Vec::new(),
        boundaries: Vec::new(),
        discard_widening: Vec::new(),
    };
    let mut index = 1;
    let mut options_open = true;
    let mut seen_operand = false;
    while let Some(word) = argv.get(index) {
        if let Some((at, action_scope)) = &action
            && index == *at
            && options_open
        {
            scope = action_scope;
            table = options(action_scope).unwrap();
            operand(&mut result, index, word, true);
            index += 1;
            continue;
        }
        let start = index;
        index += 1;
        let text = word.literal_prefix();
        let literal = word.as_literal().is_some();
        if !options_open || text == "-" && literal || !text.starts_with('-') {
            operand(&mut result, start, word, options_open);
            let stop_at_operand = script || command == "config" && scope != "config list";
            options_open &= !stop_at_operand;
            seen_operand = true;
            continue;
        }
        if literal && (text == "--" || !script && !argparse && text == "--end-of-options") {
            if command == "global" {
                reject(&mut result, start, word);
            }
            result.args.dashdash = Some(start as u32);
            options_open = false;
            continue;
        }
        // The reading without a rejected word can reach an exact help flag
        // after it. A partial cluster or unknown value still owns its place.
        let reached = result.args.unknown_flags.iter().all(|(index, _)| {
            result.rejected.contains(index)
                && !result.args.flags.iter().any(|flag| flag.index == *index)
        }) && result.invalid_values.is_empty();
        if !script && !argparse && literal && matches!(text, "--help" | "--help-all") {
            result.help = reached;
            if result.help {
                break;
            }
            continue;
        }
        if command != "global" && script && literal && text == "-h" && start == 1 {
            result.help = true;
            break;
        }
        if let Some(long) = text.strip_prefix("--") {
            let (name, attached) = long.split_once('=').map_or((text, None), |(name, _)| {
                (&text[..name.len() + 2], Some(name.len() + 3))
            });
            let Some((option, spelling)) =
                long_option(name, table, !script && !forwarded(scope), argparse)
            else {
                reject(&mut result, start, word);
                continue;
            };
            let inverse = spelling != option.long;
            if !literal && attached.is_none()
                || attached.is_some()
                    && (inverse || !option.attached || option.arity == Arity::Flag)
            {
                if command == "apply"
                    && matches!(
                        spelling,
                        "--stat" | "--numstat" | "--summary" | "--check" | "--apply"
                    )
                {
                    reject(&mut result, start, word);
                    continue;
                }
                // Keep the possible amend request for a malformed spelling;
                // it cannot serve as an exact mode or as a preview.
                if command == "commit" && spelling == "--amend" {
                    add_flag(&mut result, option, spelling, start, None);
                }
                unknown_value(&mut result, start, word, spelling);
                continue;
            }
            let value = if inverse {
                None
            } else if let Some(prefix) = attached {
                Some((
                    start,
                    if literal && prefix == text.len() {
                        Word::literal("")
                    } else {
                        strip_literal_prefix(word, prefix)
                    },
                ))
            } else if scope == "stash show"
                && spelling == "--output"
                && argv.get(index).is_none_or(|next| {
                    !next.literal_prefix().starts_with('-')
                        || matches!(
                            next.as_literal(),
                            Some(
                                "-u" | "--include-untracked"
                                    | "--no-include-untracked"
                                    | "--only-untracked"
                            )
                        )
                })
            {
                // stash sends bare operands to its stash lookup, not to diff.
                None
            } else {
                detached_value(argv, &mut index, option.arity, argparse)
            };
            if !inverse && !valid_value(command, spelling, option.arity, value.as_ref()) {
                unknown_value(&mut result, start, word, spelling);
                continue;
            }
            let additional_values =
                option.arity == Arity::Many && value.as_ref().is_some_and(|(at, _)| *at != start);
            add_flag(&mut result, option, spelling, start, value);
            if additional_values {
                while argv.get(index).is_some_and(argparse_value) {
                    index += 1;
                }
            }
            continue;
        }
        let cluster = &text[1..];
        if cluster.is_empty() {
            reject(&mut result, start, word);
            continue;
        }
        // revision.c accepts a whole -<number> word as a commit count.
        if matches!(
            scope,
            "stash list" | "reflog show" | "cherry-pick" | "revert"
        ) && cluster.starts_with(|ch: char| ch.is_ascii_digit())
        {
            if !literal || cluster.parse::<i32>().is_err() {
                unknown_value(&mut result, start, word, "-<number>");
            } else if matches!(scope, "cherry-pick" | "revert") {
                result.boundaries.push((start as u32, "-<number>"));
            }
            continue;
        }
        // parse-options.c:621 diagnoses a one-dash long option before
        // consuming the rest as a cluster, unless the first short option
        // already consumed the tail as its value.
        let first_short_takes_value = table.iter().any(|option| {
            option.short.strip_prefix('-').is_some_and(|name| {
                !name.is_empty() && cluster.starts_with(name) && option.arity != Arity::Flag
            })
        });
        if literal
            && !script
            && !argparse
            && !first_short_takes_value
            && cluster.len() >= 3
            && (cluster.starts_with("no-")
                || table.iter().any(|option| {
                    option
                        .long
                        .strip_prefix("--")
                        .is_some_and(|name| name.starts_with(cluster))
                }))
        {
            reject(&mut result, start, word);
            continue;
        }
        for (offset, short) in cluster.char_indices() {
            let end = offset + 1 + short.len_utf8();
            let option = table.iter().find(|option| {
                option
                    .short
                    .strip_prefix('-')
                    .is_some_and(|s| s.len() == short.len_utf8() && s.starts_with(short))
            });
            if !script
                && !argparse
                && literal
                && short == 'h'
                && (option.is_none() || argv.len() == 2)
            {
                result.help = reached;
                break;
            }
            let Some(option) = option else {
                reject(&mut result, start, word);
                break;
            };
            let attached = end < text.len() || !literal;
            if !literal
                && end == text.len()
                && matches!(
                    option.arity,
                    Arity::Required | Arity::Integer | Arity::Unsigned
                )
            {
                // An empty expansion leaves a bare short option, in which
                // case it consumes the next word instead.
                reject(&mut result, start, word);
            }
            if script && attached && (option.arity == Arity::Flag || !option.attached) {
                reject(&mut result, start, word);
                break;
            }
            if option.arity == Arity::Flag {
                add_flag(&mut result, option, option.short, start, None);
                continue;
            }
            let value = if attached {
                Some((start, strip_literal_prefix(word, end)))
            } else {
                detached_value(argv, &mut index, option.arity, argparse)
            };
            if valid_value(command, option.short, option.arity, value.as_ref()) {
                add_flag(&mut result, option, option.short, start, value);
            } else {
                unknown_value(&mut result, start, word, option.short);
            }
            break;
        }
        if result.help {
            break;
        }
    }
    // A forwarded command receives help only where its own parser can
    // actually read it. An option-shaped default operand is not an action.
    if argparse && result.args.unknown_flags.is_empty() && !seen_operand {
        result.help = result.args.has(&["-h", "--help", "--version"]);
    }
    Some(result)
}

fn unknown_value(result: &mut GitScan<'_>, index: usize, word: &Word, name: &'static str) {
    result
        .args
        .unknown_flags
        .push((index as u32, word.render_raw()));
    if word.as_literal().is_some() {
        result.invalid_values.push(index as u32);
    }
    result.boundaries.push((index as u32, name));
}

fn detached_value(
    argv: &[Word],
    next: &mut usize,
    arity: Arity,
    argparse: bool,
) -> Option<(usize, Word)> {
    if !matches!(
        arity,
        Arity::Required | Arity::Integer | Arity::Unsigned | Arity::LastDefault | Arity::Many
    ) {
        return None;
    }
    let index = *next;
    let value = argv.get(index)?;
    if argparse && !argparse_value(value) {
        return None;
    }
    *next += 1;
    Some((index, value.clone()))
}

// Validate mode values before they can select a preview or remove an effect.
fn valid_value(command: &str, name: &str, arity: Arity, value: Option<&(usize, Word)>) -> bool {
    let Some((_, word)) = value else {
        return matches!(arity, Arity::Flag | Arity::Optional | Arity::LastDefault);
    };
    let Some(text) = word.as_literal() else {
        return true;
    };
    match (command, name, arity) {
        ("push", "--signed", _) => {
            super::git_config::git_bool(text).is_some() || text.eq_ignore_ascii_case("if-asked")
        }
        ("pull", "-r" | "--rebase", _) => {
            super::git_config::git_bool(text).is_some()
                || matches!(text, "m" | "merges" | "i" | "interactive")
        }
        ("rebase", "-r" | "--rebase-merges", _) => {
            matches!(text, "rebase-cousins" | "no-rebase-cousins")
        }
        ("am", "--show-current-patch", _) => matches!(text, "diff" | "raw"),
        ("checkout" | "switch", "-t" | "--track", _) => matches!(text, "direct" | "inherit"),
        (_, _, Arity::Integer) => text.parse::<i64>().is_ok(),
        (_, _, Arity::Unsigned) => text
            .trim_end_matches(['k', 'K', 'm', 'M', 'g', 'G'])
            .parse::<u64>()
            .is_ok(),
        _ => true,
    }
}
