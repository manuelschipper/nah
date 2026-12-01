//! GitHub CLI command routing and pflag option scopes from the pinned Cobra
//! registrations. The catalogue doubles as the parser table so a shorthand
//! has only one meaning at a time.

use effinterp_proto::{
    BoundaryClass, BoundaryReason, ObservationOutcome, PathFact, ProvenanceRef, ResourceExpr,
    ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::{FlagSpec, pflag_bool, scan_pflag};
use crate::models::common::{Attrs, boundary, fs_arg_effect};
use crate::word::{Word, WordPart};

use super::github_release_paths::{attachment_path, recovery_file_boundary, repo_read_file_output};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Attachment,
    Cascade,
    Field,
    GistAdd,
    Help,
    Launch,
    LocalGit,
    Modeled,
    OutputPath,
    Preview,
    Read,
    Recover,
    Request,
    Selection,
    Silent,
    Stdin,
    Version,
    Write,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GhOptionKind {
    Bool,
    NilBool,
    ShortHelp,
    Repeated,
    Duration,
    Int,
    Uint16,
    Uint,
    Scalar,
}

struct GhOption {
    canonical: &'static str,
    kind: GhOptionKind,
    action: Action,
    values: &'static [&'static str],
}

impl GhOption {
    fn switch(&self) -> bool {
        matches!(
            self.kind,
            GhOptionKind::Bool | GhOptionKind::NilBool | GhOptionKind::ShortHelp
        )
    }
}

struct GhCommand {
    path: &'static str,
    aliases: &'static [&'static str],
    project_repo: bool,
    declared: bool,
    options: &'static [(&'static str, usize)],
    spec: FlagSpec<'static>,
}

include!(concat!(env!("OUT_DIR"), "/gh_options.rs"));

impl GhCommand {
    fn option(&self, spelling: &str) -> Option<&'static GhOption> {
        let index = self
            .options
            .binary_search_by(|&(name, _)| name.cmp(spelling))
            .ok()?;
        Some(&OPTIONS[self.options[index].1])
    }

    fn child(&self, name: &str) -> Option<&'static Self> {
        let prefix = if self.path.is_empty() {
            String::new()
        } else {
            format!("{} ", self.path)
        };
        let start = COMMANDS.partition_point(|command| command.path < prefix.as_str());
        COMMANDS[start..]
            .iter()
            .take_while(|command| command.path.starts_with(&prefix))
            .find(|command| {
                let leaf = &command.path[prefix.len()..];
                !leaf.is_empty()
                    && !leaf.contains(' ')
                    && (leaf == name || command.aliases.contains(&name))
            })
    }

    /// Cobra finds each successive command with the flags visible at that
    /// level. An unregistered bare long option or standalone shorthand is
    /// skipped together with the next word during command discovery.
    fn discover(argv: &[Word], remaining: &mut Vec<usize>) -> Option<&'static Self> {
        let mut command = &COMMANDS[0];
        loop {
            let mut next = remaining.iter().enumerate();
            let mut recovery = None;
            let mut selected = None;
            while let Some((at, &index)) = next.next() {
                let word = &argv[index];
                let prefix = word.literal_prefix();
                if prefix == "--" && word.as_literal().is_some() {
                    break;
                }
                if prefix.starts_with('-') {
                    let single_short = prefix.len() == 2 && !prefix.starts_with("--");
                    let bare_long = prefix.starts_with("--") && !prefix.contains('=');
                    let no_value = command
                        .option(prefix)
                        .is_some_and(|row| row.switch() && row.kind != GhOptionKind::ShortHelp);
                    if (single_short || bare_long)
                        && !no_value
                        && let Some((at, &value)) = next.next()
                        && recovery.is_none()
                        && let Some(child) = argv[value]
                            .as_literal()
                            .and_then(|name| command.child(name))
                        && KNOWN_OPTIONS.binary_search(&prefix).is_err()
                    {
                        // The written reading lost the child to an unknown
                        // option. Find the child the remaining words name.
                        recovery = Some((at, child));
                    }
                } else if word.as_literal() != Some("") {
                    selected = word
                        .as_literal()
                        .and_then(|name| command.child(name))
                        .map(|child| (at, child));
                    if selected.is_none() && recovery.is_none() && command.path.is_empty() {
                        return None;
                    }
                    break;
                }
            }
            let Some((at, child)) = selected.or(recovery) else {
                return Some(command);
            };
            remaining.remove(at);
            command = child;
        }
    }
}

pub(in crate::models) struct GhFlag<'a> {
    row: &'a GhOption,
    pub(in crate::models) name: &'a str,
    pub(in crate::models) index: usize,
    pub(in crate::models) value_index: usize,
    pub(in crate::models) value: Option<Word>,
}

impl GhFlag<'_> {
    pub(in crate::models) fn enabled(&self) -> bool {
        self.row.switch() && pflag_bool(self.value.as_ref()) == Some(true)
    }
}

pub(in crate::models) struct GhArguments<'a> {
    pub(in crate::models) path: &'a str,
    pub(in crate::models) flags: Vec<GhFlag<'a>>,
    pub(in crate::models) operands: Vec<usize>,
    pub(in crate::models) rejected: Vec<(u32, String)>,
    pub(in crate::models) invalid: Vec<&'a str>,
    pub(in crate::models) missing_value: bool,
    pub(in crate::models) declared: bool,
    pub(in crate::models) informational: bool,
    separator: Option<usize>,
    pub(in crate::models) command_indices: Vec<usize>,
    project_repo: bool,
}

impl GhArguments<'static> {
    pub(in crate::models) fn parse(argv: &[Word]) -> Option<Self> {
        let mut remaining: Vec<_> = (1..argv.len()).collect();
        let command = GhCommand::discover(argv, &mut remaining)?;
        let command_indices = (1..argv.len())
            .filter(|index| !remaining.contains(index))
            .collect();
        if command.path == "extension exec" {
            // DisableFlagParsing gives the extension the entire argument tail.
            return Some(Self {
                path: command.path,
                flags: Vec::new(),
                operands: remaining,
                rejected: Vec::new(),
                invalid: Vec::new(),
                missing_value: false,
                declared: false,
                informational: false,
                separator: None,
                command_indices,
                project_repo: false,
            });
        }
        remaining.insert(0, 0);
        let words: Vec<_> = remaining.iter().map(|&index| argv[index].clone()).collect();
        let scanned = scan_pflag(&words, &command.spec);
        let mut rejected = scanned
            .unknown_flags
            .iter()
            .map(|(index, name)| (remaining[*index as usize] as u32, name.clone()))
            .collect::<Vec<_>>();
        let mut flags = Vec::new();
        let mut invalid = Vec::new();
        let mut missing_value = false;
        let mut short_help = None;
        let mut parse_error = None;
        for flag in scanned.flags {
            let index = remaining[flag.index as usize];
            let row = command
                .option(flag.name)
                .expect("scan uses registered flags");
            if row.kind == GhOptionKind::ShortHelp {
                short_help.get_or_insert(index as u32);
                continue;
            }
            if flag.value.is_none() && !row.switch()
                || flag
                    .value
                    .as_ref()
                    .and_then(Word::as_literal)
                    .is_some_and(|value| {
                        if row.switch() {
                            pflag_bool(flag.value.as_ref()).is_none()
                        } else {
                            !valid_value(row, value)
                        }
                    })
            {
                missing_value |= flag.value.is_none() && !row.switch();
                invalid.push(row.canonical);
                parse_error = Some(
                    parse_error.map_or(index as u32, |earlier: u32| earlier.min(index as u32)),
                );
                // Keep rejected scalar values available to the declaration's
                // selector checks. A bad switch value sets no switch.
                if row.switch() || flag.value.is_none() {
                    continue;
                }
            }
            flags.push(GhFlag {
                row,
                name: row.canonical,
                index,
                value_index: flag.value_index.map_or(index, |i| remaining[i as usize]),
                // Share the accepted Go Boolean with downstream effect models.
                value: flag.value.map(|value| {
                    if row.switch()
                        && let Some(enabled) = pflag_bool(Some(&value))
                    {
                        Word::literal(if enabled { "true" } else { "false" })
                    } else {
                        value
                    }
                }),
            });
        }
        rejected.sort_by_key(|&(index, _)| index);
        // The same reading without rejected option words can still end
        // here. A bad value of a known option never counts as help.
        let index_of_error = parse_error;
        let enabled = |action| {
            flags
                .iter()
                .rfind(|flag| flag.row.action == action)
                .is_some_and(GhFlag::enabled)
        };
        let informational = if let Some(index) = short_help {
            // A rejection from another letter in the same word follows h.
            index_of_error.is_none_or(|error| error >= index)
        } else {
            index_of_error.is_none() && (enabled(Action::Help) || enabled(Action::Version))
        };
        Some(Self {
            path: command.path,
            flags,
            rejected,
            invalid,
            missing_value,
            declared: command.declared,
            informational,
            operands: scanned
                .operands
                .iter()
                .map(|(index, _)| remaining[*index as usize])
                .collect(),
            separator: scanned.dashdash.map(|index| remaining[index as usize]),
            command_indices,
            project_repo: command.project_repo,
        })
    }
}

impl GhArguments<'_> {
    pub(in crate::models) fn last(&self, name: &str) -> Option<&GhFlag<'_>> {
        self.flags.iter().rfind(|flag| flag.name == name)
    }

    pub(in crate::models) fn enabled(&self, name: &str) -> bool {
        self.last(name).is_some_and(GhFlag::enabled)
    }

    /// The declaration consumes effects using canonical spellings. Leave
    /// display choices and independently modeled options out of that argv.
    /// Each projected word keeps the position of its original shell word.
    pub(in crate::models) fn projected(&self, argv: &[Word]) -> Vec<(usize, Word)> {
        let mut words = vec![(0, argv[0].clone())];
        words.extend(
            self.command_indices
                .iter()
                .copied()
                .zip(self.path.split_whitespace().map(Word::literal)),
        );
        let start = words.len();
        for flag in &self.flags {
            if self.path == "auth status"
                && matches!(flag.name, "--show-token" | "--active" | "--no-refresh")
            {
                continue;
            }
            if !(matches!(flag.row.action, Action::Modeled | Action::LocalGit)
                || self.path == "api" && !matches!(flag.row.action, Action::Help | Action::Version)
                || flag.name == "--repo" && self.project_repo
                || flag.row.action == Action::Preview
                    && matches!(
                        self.path,
                        "extension upgrade" | "pr create" | "repo set-default" | "secret set"
                    )
                    && self.rejected.is_empty()
                    && self.invalid.is_empty())
            {
                continue;
            }
            let name = flag.name;
            let method = if self.path == "api" && name == "--method" {
                flag.value
                    .as_ref()
                    .and_then(Word::as_literal)
                    .map(|method| Word::literal(method.to_ascii_uppercase()))
            } else {
                None
            };
            let value = method.as_ref().or(flag.value.as_ref());
            if flag.row.switch() {
                let word =
                    value.map_or_else(|| Word::literal(name), |value| assignment(name, value));
                words.push((flag.index, word));
            } else if let Some(value) = value {
                if flag.index == flag.value_index {
                    words.push((flag.index, assignment(name, value)));
                } else {
                    words.push((flag.index, Word::literal(name)));
                    words.push((flag.value_index, value.clone()));
                }
            }
        }
        for &index in &self.operands {
            words.push((index, argv[index].clone()));
        }
        if let Some(index) = self.separator {
            words.push((index, argv[index].clone()));
        }
        words[start..].sort_by_key(|(index, _)| *index);
        words
    }

    pub(in crate::models) fn describe_options(
        &self,
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        node: ProvenanceRef,
    ) {
        for name in &self.invalid {
            boundary(
                builder,
                node,
                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                BoundaryClass::Unmodeled,
                &["network", "process"],
                &format!("gh {name}: option requires a valid value"),
            );
        }
        for flag in &self.flags {
            if self.invalid.contains(&flag.name)
                || flag.row.kind != GhOptionKind::Repeated
                    && self
                        .last(flag.name)
                        .is_some_and(|last| !std::ptr::eq(last, flag))
                || flag.row.switch()
                    && flag.row.kind != GhOptionKind::NilBool
                    && pflag_bool(flag.value.as_ref()) == Some(false)
            {
                continue;
            }
            let value = flag.value.as_ref();
            match flag.row.action {
                Action::Read | Action::Write | Action::Attachment | Action::Field => {
                    let value = value.and_then(|word| match flag.row.action {
                        Action::Field => word.split_assignment().and_then(|(_, value)| {
                            crate::models::args::attached_value(&value, "@")
                        }),
                        Action::Attachment => attachment_path(builder, ctx, word),
                        _ => Some(word.clone()),
                    });
                    let Some(value) = value else {
                        if flag.row.action != Action::Field {
                            option_boundary(
                                builder,
                                node,
                                flag.name,
                                &["filesystem"],
                                "input path is unresolved",
                            );
                        }
                        continue;
                    };
                    if value.as_literal() == Some("-") && flag.row.action == Action::Attachment {
                        option_boundary(
                            builder,
                            node,
                            flag.name,
                            &["filesystem"],
                            "requires a file path",
                        );
                    } else if value.as_literal() == Some("-")
                        && matches!(flag.row.action, Action::Read | Action::Field)
                    {
                        option_boundary(builder, node, flag.name, &["dataflow"], "reads stdin");
                    } else if value.as_literal() != Some("") {
                        let operation = if flag.row.action == Action::Write {
                            "filesystem.write"
                        } else {
                            "filesystem.read"
                        };
                        fs_arg_effect(
                            builder,
                            ctx,
                            node,
                            flag.value_index as u32,
                            &value,
                            operation,
                            ctx.resolve_fs_word(&value),
                            Attrs::new(),
                        );
                    }
                }
                Action::OutputPath => repo_read_file_output(builder, ctx, node, self, flag),
                Action::Recover => recovery_file_boundary(builder, ctx, node, flag),
                Action::LocalGit if !self.enabled("--view") => option_boundary(
                    builder,
                    node,
                    flag.name,
                    &["git"],
                    "unsets the default remote in local Git configuration if one is configured",
                ),
                Action::Stdin => {
                    option_boundary(builder, node, flag.name, &["dataflow"], "reads stdin")
                }
                Action::Launch => option_boundary(
                    builder,
                    node,
                    flag.name,
                    &["process"],
                    "command depends on the environment",
                ),
                Action::Preview => {
                    let detail = match self.path {
                        "pr create" => "skips pull request creation but may still push the branch",
                        "issue develop" => "lists existing linked branches",
                        "extension upgrade" => "checks versions without installing upgrades",
                        "secret set" => "reads a public key and outputs encrypted data",
                        "repo set-default" => "reads the current remote selection",
                        "codespace ssh" => "prints OpenSSH configuration",
                        _ => "changes which command steps run",
                    };
                    option_boundary(builder, node, flag.name, &["network", "process"], detail);
                }
                Action::Selection if flag.name != "--repo" || !self.project_repo => {
                    option_boundary(
                        builder,
                        node,
                        flag.name,
                        &["network"],
                        "changes the host, account, repository or remote selection",
                    );
                }
                Action::Cascade if !self.operands.is_empty() => {
                    option_boundary(
                        builder,
                        node,
                        flag.name,
                        &["network"],
                        "private forks are selected by GitHub",
                    );
                }
                Action::Request => option_boundary(
                    builder,
                    node,
                    flag.name,
                    &["network"],
                    "changes the request or selection",
                ),
                _ => {}
            }
        }
    }
}

fn assignment(name: &str, value: &Word) -> Word {
    Word::new(
        std::iter::once(WordPart::Literal(format!("{name}=")))
            .chain(value.parts.iter().cloned())
            .collect(),
    )
}

pub(super) fn option_boundary(
    builder: &mut PlanBuilder,
    node: ProvenanceRef,
    name: &str,
    domains: &[&str],
    detail: &str,
) {
    boundary(
        builder,
        node,
        BoundaryReason::MODEL_COVERAGE,
        BoundaryClass::Unmodeled,
        domains,
        &format!("gh {name}: {detail}"),
    );
}

pub(super) fn observe_path(builder: &mut PlanBuilder, resource: &ResourceExpr) -> Option<PathFact> {
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = resource
    else {
        return None;
    };
    match builder.budget().observe_path(path) {
        ObservationOutcome::Path(fact) => Some(fact),
        _ => None,
    }
}

fn valid_value(row: &GhOption, value: &str) -> bool {
    if !row.values.is_empty() {
        return row
            .values
            .iter()
            .any(|choice| choice.eq_ignore_ascii_case(value));
    }
    let kind = row.kind;
    if kind == GhOptionKind::Duration {
        return valid_duration(value);
    }
    let signed = kind == GhOptionKind::Int;
    if !signed && !matches!(kind, GhOptionKind::Uint | GhOptionKind::Uint16) {
        return true;
    }
    if !signed && value.starts_with(['+', '-']) {
        return false;
    }
    let (negative, digits) = value.strip_prefix('-').map_or(
        (false, value.strip_prefix('+').unwrap_or(value)),
        |digits| (true, digits),
    );
    let (radix, digits) = if let Some(rest) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        (16, rest)
    } else if let Some(rest) = digits
        .strip_prefix("0b")
        .or_else(|| digits.strip_prefix("0B"))
    {
        (2, rest)
    } else if let Some(rest) = digits
        .strip_prefix("0o")
        .or_else(|| digits.strip_prefix("0O"))
    {
        (8, rest)
    } else if digits.starts_with('0') {
        (8, digits)
    } else {
        (10, digits)
    };
    let digits = if radix != 10 {
        digits.strip_prefix('_').unwrap_or(digits)
    } else {
        digits
    };
    if digits.starts_with(['_', '+', '-']) || digits.ends_with('_') || digits.contains("__") {
        return false;
    }
    let Ok(number) = u64::from_str_radix(&digits.replace('_', ""), radix) else {
        return false;
    };
    if signed {
        number <= i64::MAX as u64 + u64::from(negative)
    } else {
        !negative && (kind != GhOptionKind::Uint16 || u16::try_from(number).is_ok())
    }
}

// pflag's durations use time.ParseDuration: signed sequences of numbers
// with units, or a bare zero. Range is bounded by a signed nanosecond count.
fn valid_duration(value: &str) -> bool {
    let mut rest = value.strip_prefix(['+', '-']).unwrap_or(value);
    if rest == "0" {
        return true;
    }
    let mut total = 0f64;
    while !rest.is_empty() {
        let whole = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        let mut end = whole;
        let mut fraction = 0;
        if let Some(tail) = rest[whole..].strip_prefix('.') {
            fraction = tail.len() - tail.trim_start_matches(|c: char| c.is_ascii_digit()).len();
            end += fraction + 1;
        }
        if whole == 0 && fraction == 0 {
            return false;
        }
        let Ok(value) = rest[..end].parse::<f64>() else {
            return false;
        };
        rest = &rest[end..];
        let Some((tail, nanos)) = [
            ("ns", 1f64),
            ("us", 1e3),
            ("µs", 1e3),
            ("μs", 1e3),
            ("ms", 1e6),
            ("s", 1e9),
            ("m", 60e9),
            ("h", 3600e9),
        ]
        .into_iter()
        .find_map(|(unit, nanos)| rest.strip_prefix(unit).map(|tail| (tail, nanos))) else {
            return false;
        };
        total += value * nanos;
        rest = tail;
    }
    total <= i64::MAX as f64 && !matches!(value, "" | "+" | "-")
}
