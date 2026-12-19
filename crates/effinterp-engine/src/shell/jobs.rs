//! Fork-bomb shape: a loop that provably repeats forever and starts
//! background jobs the shell never reaps, so the number of live processes
//! grows without bound.
//!
//! Every rule keys on the parsed construct, never on a command name a script
//! chose: a constant loop condition, `&`, and the job-control builtins
//! (`wait`, `disown`) that decide whether a started job is reaped. A shape
//! this module cannot read off the tree is inconclusive, not a fork bomb.

use crate::word::Word;
use effinterp_proto::ByteSpan;

use super::lex::{self, Seg, WordTok};
use super::parse::{self, ShellGroupKind, ShellItem, ShellSimpleCommand};

/// Bound on recursion into nested groups while reading a loop body.
const MAX_DEPTH: u32 = 32;

/// The direct background command whose PID a two-command shell call prints.
pub fn shell_reported_background_pid(source: &str) -> Option<ByteSpan> {
    let items = job_items(source)?;
    let [start, report] = items.as_slice() else {
        return None;
    };
    let started = simple_background(start)?;
    let report = simple_foreground(report)?;
    if !report.redirs.is_empty() || !super::job_values::fixed_output_redirections(started) {
        return None;
    }
    let (head, arguments) = report.words.split_first()?;
    match (parse::unquoted_literal_text(head)?.as_str(), arguments) {
        ("echo", [pid]) if last_background_pid(pid, source) => {}
        ("printf", [format, pid])
            if matches!(format.segs.as_slice(), [Seg::Literal { text, .. }] if text == "%s\\n")
                && last_background_pid(pid, source) => {}
        _ => return None,
    }
    Some(ByteSpan {
        start: started.span.start,
        end: started.span.end,
    })
}

/// Simple jobs immediately followed by a disown of the last background PID.
pub fn shell_disowned_commands(source: &str) -> Vec<ByteSpan> {
    let Some(items) = job_items(source) else {
        return Vec::new();
    };
    items
        .windows(2)
        .filter_map(|pair| {
            let started = simple_background(&pair[0])?;
            let disown = simple_foreground(&pair[1])?;
            let (head, arguments) = disown.words.split_first()?;
            (disown.redirs.is_empty()
                && parse::unquoted_literal_text(head).as_deref() == Some("disown")
                && match arguments {
                    [] => items
                        .first()
                        .is_some_and(|item| std::ptr::eq(item, &pair[0])),
                    [pid] => last_background_pid(pid, source),
                    _ => false,
                })
            .then_some(ByteSpan {
                start: started.span.start,
                end: started.span.end,
            })
        })
        .collect()
}

fn job_items(source: &str) -> Option<Vec<ShellItem>> {
    if source.len() > 16 * 1024 {
        return None;
    }
    let lexed = lex::lex(source);
    lexed
        .error
        .is_none()
        .then(|| parse::parse_shell_items(&lexed.toks, source.len() as u32))
}

fn simple_background(item: &ShellItem) -> Option<&ShellSimpleCommand> {
    let ShellItem::Group {
        kind: ShellGroupKind::Background,
        items,
    } = item
    else {
        return None;
    };
    let [item] = items.as_slice() else {
        return None;
    };
    simple_foreground(item)
}

fn simple_foreground(item: &ShellItem) -> Option<&ShellSimpleCommand> {
    let ShellItem::Pipeline {
        cmds,
        conditional: false,
        short_circuit: None,
    } = item
    else {
        return None;
    };
    let [command] = cmds.as_slice() else {
        return None;
    };
    command.assignments.is_empty().then_some(command)
}

fn last_background_pid(word: &WordTok, source: &str) -> bool {
    matches!(
        source.get(word.span.start as usize..word.span.end as usize),
        Some("$!" | "\"$!\"" | "${!}" | "\"${!}\"")
    )
}

/// Whether `while`/`until` with this condition and body spawns without bound.
/// `until` inverts the condition's polarity.
pub(crate) fn unbounded_loop(cond: &[ShellItem], body: &[ShellItem], until: bool) -> bool {
    constant_status(cond) == Some(!until) && unbounded_body(body)
}

/// The condition's command head, when the condition is one command. A script
/// can define a function of that name, and then the condition is that body
/// rather than the builtin this module read.
pub(crate) fn condition_head(cond: &[ShellItem]) -> Option<String> {
    let [ShellItem::Pipeline { cmds, .. }] = cond else {
        return None;
    };
    let [cmd] = cmds.as_slice() else {
        return None;
    };
    cmd.words.first().and_then(parse::unquoted_literal_text)
}

/// Whether a loop body that always repeats spawns background jobs without
/// bound. The caller establishes that the loop itself never terminates.
pub(crate) fn unbounded_body(body: &[ShellItem]) -> bool {
    let mut jobs = Jobs::default();
    scan_jobs(body, &mut jobs, 0);
    jobs.unbounded()
}

/// What one pass over a loop body does to this shell's job table.
#[derive(Default)]
struct Jobs {
    /// Job starts and reaps in the order the body performs them.
    events: Vec<JobEvent>,
    /// A started job that no `wait` in this shell can ever reap.
    escaped: bool,
    /// The body leaves the loop, so it runs a bounded number of times.
    leaves: bool,
    /// A construct whose jobs or reaping cannot be read off the shape.
    unknown: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JobEvent {
    Start,
    ReapAll,
    ReapOne,
}

impl Jobs {
    fn unbounded(&self) -> bool {
        // An unread construct may hold the `break` or the `wait` that bounds
        // the loop, so it decides nothing either way.
        if self.leaves || self.unknown {
            return false;
        }
        if self.escaped {
            return true;
        }
        // A no-operand wait empties this shell's running-job table. Otherwise
        // each selective wait can discharge at most one launch per pass.
        !self.events.contains(&JobEvent::ReapAll)
            && self
                .events
                .iter()
                .filter(|event| **event == JobEvent::Start)
                .count()
                > self
                    .events
                    .iter()
                    .filter(|event| **event == JobEvent::ReapOne)
                    .count()
    }

    /// Whether a job this list started is still running when it completes.
    fn leftover(&self) -> bool {
        let mut running = 0usize;
        for event in &self.events {
            match event {
                JobEvent::Start => running += 1,
                JobEvent::ReapAll => running = 0,
                JobEvent::ReapOne => running = running.saturating_sub(1),
            }
        }
        running != 0
    }

    /// Whether this list has anything to say about the job table at all.
    fn relevant(&self) -> bool {
        !self.events.is_empty() || self.escaped || self.leaves || self.unknown
    }
}

fn scan_jobs(items: &[ShellItem], jobs: &mut Jobs, depth: u32) {
    if depth >= MAX_DEPTH {
        jobs.unknown = true;
        return;
    }
    for item in items {
        match item {
            ShellItem::Group {
                kind: ShellGroupKind::Background,
                ..
            } => jobs.events.push(JobEvent::Start),
            // A subshell owns the jobs it starts. Ones it leaves running
            // outlive it, and no `wait` in this shell can reach them.
            ShellItem::Group {
                kind: ShellGroupKind::Subshell,
                items,
            } => {
                let mut inner = Jobs::default();
                scan_jobs(items, &mut inner, depth + 1);
                jobs.unknown |= inner.unknown;
                jobs.escaped |= inner.escaped || inner.leftover();
            }
            // A brace group runs in this shell; `if` and `case` reach the
            // parser as their condition followed by the arms inside one.
            ShellItem::Group {
                kind:
                    ShellGroupKind::Brace | ShellGroupKind::Case { .. } | ShellGroupKind::Redirected,
                items,
            } => scan_alternatives(items, jobs, depth + 1),
            // Loop bodies, short-circuit operands, and pipeline stages run on
            // some paths only, or in shells of their own.
            ShellItem::Group { items, .. } | ShellItem::For { items, .. } => {
                jobs.unknown |= probe(items, depth + 1);
            }
            ShellItem::Alternatives { arms, .. } => {
                jobs.unknown |= arms.iter().any(|arm| probe(arm, depth + 1));
            }
            ShellItem::Pipeline {
                cmds, conditional, ..
            } => {
                let Some(builtin) = job_builtin(cmds) else {
                    continue;
                };
                if *conditional {
                    jobs.unknown = true;
                    continue;
                }
                match builtin {
                    JobBuiltin::WaitAll => jobs.events.push(JobEvent::ReapAll),
                    JobBuiltin::WaitOne => jobs.events.push(JobEvent::ReapOne),
                    // The job leaves the table, so no later `wait` reaps it.
                    JobBuiltin::Disown => jobs.escaped |= jobs.leftover(),
                    JobBuiltin::Leave => jobs.leaves = true,
                }
            }
            // A definition starts nothing until it is called.
            ShellItem::Function { .. } => {}
            ShellItem::UnboundedSpawn { .. } | ShellItem::CaseMatch { .. } => {}
            ShellItem::Unsupported { .. }
            | ShellItem::UnwalkedExpansion { .. }
            | ShellItem::ParseError { .. } => jobs.unknown = true,
        }
    }
}

/// Scan a brace group, resolving a constant `if` condition to the one arm it
/// selects. `if false; then wait; fi` reaps nothing.
fn scan_alternatives(items: &[ShellItem], jobs: &mut Jobs, depth: u32) {
    let Some((ShellItem::Alternatives { arms, .. }, cond)) = items.split_last() else {
        scan_jobs(items, jobs, depth);
        return;
    };
    scan_jobs(cond, jobs, depth);
    // Two arms are `if COND; then ...; else ...`, in that order.
    let taken = match (constant_status(cond), arms.len()) {
        (Some(true), 2) => Some(0),
        (Some(false), 2) => Some(1),
        _ => None,
    };
    match taken {
        Some(index) => scan_jobs(&arms[index], jobs, depth + 1),
        None => jobs.unknown |= arms.iter().any(|arm| probe(arm, depth + 1)),
    }
}

/// Whether a region that runs only on some paths touches the job table.
fn probe(items: &[ShellItem], depth: u32) -> bool {
    let mut jobs = Jobs::default();
    scan_jobs(items, &mut jobs, depth);
    jobs.relevant()
}

enum JobBuiltin {
    WaitAll,
    WaitOne,
    Disown,
    Leave,
}

/// The job-control builtin a foreground pipeline runs, if any. Only a single
/// command carries the builtin's effect on this shell's job table.
fn job_builtin(cmds: &[ShellSimpleCommand]) -> Option<JobBuiltin> {
    let [cmd] = cmds else {
        return None;
    };
    let head = cmd.words.first().and_then(parse::unquoted_literal_text)?;
    match head.as_str() {
        "wait" => Some(
            if cmd.words[1..].iter().all(|word| {
                matches!(
                    parse::unquoted_literal_text(word).as_deref(),
                    Some("-f" | "--")
                )
            }) {
                JobBuiltin::WaitAll
            } else {
                JobBuiltin::WaitOne
            },
        ),
        "disown" => Some(JobBuiltin::Disown),
        "break" | "exit" | "return" => Some(JobBuiltin::Leave),
        _ => None,
    }
}

/// The exit status a condition list always produces, when its shape fixes it.
pub(super) fn constant_status(items: &[ShellItem]) -> Option<bool> {
    let [item] = items else {
        return None;
    };
    match item {
        ShellItem::Pipeline {
            cmds,
            conditional: false,
            ..
        } => match cmds.as_slice() {
            [cmd] => command_status(cmd),
            _ => None,
        },
        // `(( EXPR ))` reaches the parser as a doubled subshell around the
        // expression's words.
        ShellItem::Group {
            kind: ShellGroupKind::Subshell,
            items,
        } => match items.as_slice() {
            [
                ShellItem::Group {
                    kind: ShellGroupKind::Subshell,
                    items,
                },
            ] => arithmetic_status(items),
            _ => None,
        },
        _ => None,
    }
}

pub(super) fn command_status(cmd: &ShellSimpleCommand) -> Option<bool> {
    if !cmd.assignments.is_empty() || !cmd.redirs.is_empty() {
        return None;
    }
    let (head, rest) = cmd.words.split_first()?;
    let head = parse::unquoted_literal_text(head)?;
    // An operand is fixed text when quoted, or unquoted without a character
    // the shell expands; `test -n ""` tests the empty string.
    let rest = rest
        .iter()
        .map(|word| super::fixed_literal_word_text(word, super::WordExpansions::COMMAND_WORD))
        .collect::<Option<Vec<_>>>()?;
    let rest = rest.as_slice();
    match head.as_str() {
        "true" | ":" | "/bin/true" | "/usr/bin/true" if rest.is_empty() => Some(true),
        "false" | "/bin/false" | "/usr/bin/false" if rest.is_empty() => Some(false),
        // A one-operand test is a string test: true when the string is not
        // empty; `-n` and `-z` test one string's length; `=` and `!=` compare
        // two strings, the `-eq` family two integers, and a leading `!`
        // negates. The parser drops `[[`'s closing word, and `[[` matches the
        // right side of a comparison as a pattern and evaluates the operands
        // of a numeric one, so only its string tests and their negations are
        // decided.
        "[" => match rest {
            [operands @ .., closer] if closer == "]" => test_status(operands),
            _ => None,
        },
        "test" => test_status(rest),
        "[[" => {
            let negations = rest.iter().take_while(|word| *word == "!").count();
            let operands = &rest[negations..];
            (1..=2)
                .contains(&operands.len())
                .then(|| test_status(operands))
                .flatten()
                .map(|status| status ^ (negations % 2 == 1))
        }
        _ => None,
    }
}

/// The status of `test`, `[` or `[[` from the words it ran with, where each
/// is known text the request itself supplied: `X=; [ -z "$X" ]` is true. An
/// operand any environment value flowed into is not decided, since the
/// agent's shell may hold a variable the host does not show (`[ -n "$CI" ]`).
/// `[` and `test` take their operands after field splitting, which the words
/// are. `[[` does not split, so its words are read only where each operand
/// stayed one word; then only its string tests and their negations are
/// decided, as from its syntax.
pub(super) fn expanded_test_status(
    cmd: &ShellSimpleCommand,
    words: &[Word],
    producers: &[Vec<crate::flow::FlowRef>],
) -> Option<bool> {
    if !cmd.assignments.is_empty()
        || !cmd.redirs.is_empty()
        || producers.iter().any(|producers| !producers.is_empty())
    {
        return None;
    }
    // The head is read from the syntax: an unquoted `[` expands as a pattern.
    let head = parse::unquoted_literal_text(cmd.words.first()?)?;
    let rest = words
        .get(1..)?
        .iter()
        .map(|word| word.as_literal().map(str::to_string))
        .collect::<Option<Vec<_>>>()?;
    let rest = rest.as_slice();
    match head.as_str() {
        "[" => match rest {
            [operands @ .., closer] if closer == "]" => test_status(operands),
            _ => None,
        },
        "test" => test_status(rest),
        "[[" if words.len() == cmd.words.len() => {
            let negations = rest.iter().take_while(|word| *word == "!").count();
            let operands = &rest[negations..];
            (1..=2)
                .contains(&operands.len())
                .then(|| test_status(operands))
                .flatten()
                .map(|status| status ^ (negations % 2 == 1))
        }
        _ => None,
    }
}

/// The name a lone `[ -v NAME ]`, `test -v NAME` or `[[ -v NAME ]]` tests
/// for being set, where NAME is fixed text naming a variable. bash and zsh
/// test whether the variable is set; a shell without `-v` (dash) fails the
/// test, so only a finding that the name is unset decides it the same way
/// in every shell. A `!` before `-v` is not read, since such a shell fails
/// the negated test too.
pub(super) fn variable_set_test_name(cmd: &ShellSimpleCommand) -> Option<String> {
    if !cmd.assignments.is_empty() || !cmd.redirs.is_empty() {
        return None;
    }
    let (head, rest) = cmd.words.split_first()?;
    let head = parse::unquoted_literal_text(head)?;
    let rest = rest
        .iter()
        .map(|word| super::fixed_literal_word_text(word, super::WordExpansions::COMMAND_WORD))
        .collect::<Option<Vec<_>>>()?;
    let name = match (head.as_str(), rest.as_slice()) {
        ("[", [option, name, closer]) if option == "-v" && closer == "]" => name,
        ("test" | "[[", [option, name]) if option == "-v" => name,
        _ => return None,
    };
    let mut chars = name.chars();
    (chars.next().is_some_and(lex::is_name_start) && chars.all(lex::is_name_char))
        .then(|| name.clone())
}

/// The status of `test` over fixed operands, by the POSIX rules for one to
/// four of them: with three, a binary operator in the middle wins over a
/// leading `!`.
fn test_status(operands: &[String]) -> Option<bool> {
    match operands {
        [operand] => Some(!operand.is_empty()),
        [bang, operand] if bang == "!" => Some(operand.is_empty()),
        [op, operand] if op == "-n" => Some(!operand.is_empty()),
        [op, operand] if op == "-z" => Some(operand.is_empty()),
        [left, op, right] if op == "=" || op == "==" => Some(left == right),
        [left, op, right] if op == "!=" => Some(left != right),
        [left, op, right]
            if matches!(op.as_str(), "-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge") =>
        {
            let (left, right) = (left.parse::<i64>().ok()?, right.parse::<i64>().ok()?);
            Some(match op.as_str() {
                "-eq" => left == right,
                "-ne" => left != right,
                "-lt" => left < right,
                "-le" => left <= right,
                "-gt" => left > right,
                _ => left >= right,
            })
        }
        [bang, rest @ ..] if bang == "!" && (2..=3).contains(&rest.len()) => {
            test_status(rest).map(|status| !status)
        }
        _ => None,
    }
}

/// The status of `(( EXPR ))` when EXPR is a literal integer.
fn arithmetic_status(items: &[ShellItem]) -> Option<bool> {
    let [
        ShellItem::Pipeline {
            cmds,
            conditional: false,
            ..
        },
    ] = items
    else {
        return None;
    };
    let [cmd] = cmds.as_slice() else {
        return None;
    };
    if !cmd.assignments.is_empty() || !cmd.redirs.is_empty() {
        return None;
    }
    let [word] = cmd.words.as_slice() else {
        return None;
    };
    Some(parse::unquoted_literal_text(word)?.parse::<i64>().ok()? != 0)
}

/// A cycle through these bodies cannot terminate by changing a predicate or
/// redefining a function. A dynamic branch keeps only the ordinary cycle boundary.
pub(super) fn invariant_recursion(items: &[ShellItem], in_cycle: &dyn Fn(&str) -> bool) -> bool {
    fn scan(items: &[ShellItem], depth: u32, in_cycle: &dyn Fn(&str) -> bool) -> bool {
        depth < MAX_DEPTH
            && items.iter().enumerate().all(|(index, item)| {
                // A synchronous recursive call may never return to launch a
                // later job. Only background lists can precede another item.
                (index + 1 == items.len()
                    || matches!(
                        item,
                        ShellItem::Group {
                            kind: ShellGroupKind::Background,
                            ..
                        }
                    ))
                    && match item {
                        ShellItem::Pipeline {
                            cmds,
                            conditional: false,
                            ..
                        } => cmds.iter().all(|cmd| {
                            cmd.assignments.is_empty()
                                && cmd.redirs.is_empty()
                                && cmd
                                    .words
                                    .iter()
                                    .all(|word| parse::unquoted_literal_text(word).is_some())
                                && cmd
                                    .words
                                    .first()
                                    .and_then(parse::unquoted_literal_text)
                                    .is_some_and(|name| in_cycle(&name))
                        }),
                        ShellItem::Group {
                            kind:
                                ShellGroupKind::Brace
                                | ShellGroupKind::Case { .. }
                                | ShellGroupKind::Redirected
                                | ShellGroupKind::Background
                                | ShellGroupKind::Coprocess { .. },
                            items,
                        } => scan(items, depth + 1, in_cycle),
                        _ => false,
                    }
            })
    }
    scan(items, 0, in_cycle)
}
