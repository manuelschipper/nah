//! PowerShell loop values: the values a `foreach ($x in LIST)` statement, a
//! pipeline into `ForEach-Object { ... }` (or `%`, or `foreach` in pipeline
//! position) and a counted `for ($i = A; $i -lt B; $i++)` loop bind their
//! variable to, each walked as one iteration bound to its value, so a body
//! that deletes `$x` is judged on every path the list names rather than on
//! one unknown binding (as the shell's `loop_values.rs` does for bash).
//!
//! A list is read (`list_values`) only where the language says what it
//! holds: an array subexpression `@(...)` or a comma list of single-quoted
//! or double-quoted strings, integers, `$HOME`, `$env:NAME` and variables
//! the session bound (`Session::values`), one such value alone, or a range
//! of integer literals (`1..3`). The same reader binds `$name = LIST`
//! assignments. A list it cannot read, or one longer than
//! `max_value_cardinality`, leaves the loop walked once under an unknown
//! binding, as before.
//!
//! ForEach-Object's `-Begin`, `-Process`, `-End` and `-Parallel` blocks and
//! its positional blocks are read by `foreach_object_blocks`; a form it
//! cannot read still has every block walked once. After a walked loop its
//! variable holds what the last iteration left: an empty list leaves it as
//! it was, and a counted `for` ends on the first value its condition
//! refuses (`counter_final_value`).

use effinterp_proto::ProvenanceRef;

use crate::builder::PlanBuilder;
use crate::nest::Nest;

use super::path_resolution::expand_home_variable;
use super::ps_words::{PsVariable, bracketed, ps_variable};
use super::script_blocks::exits_early;
use super::{Session, powershell_boundary, script};

/// The variables `ForEach-Object` binds to the current pipeline value
/// (about_Automatic_Variables): `$_` and its alias `$PSItem`.
pub(super) const PIPELINE_VALUE_VARIABLES: &[&str] = &["_", "PSItem"];

/// How a counted `for` header steps its counter: `for ($i = from; $i OP to;
/// $i += step)`.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct PsCounter<'a> {
    pub(super) variable: &'a str,
    pub(super) from: i64,
    pub(super) comparison: CounterComparison,
    pub(super) to: i64,
    pub(super) step: i64,
}

/// The comparison operator of a counted `for` loop's condition.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(super) enum CounterComparison {
    Less,
    LessOrEqual,
    Greater,
    GreaterOrEqual,
    NotEqual,
}

impl CounterComparison {
    fn holds(self, value: i64, bound: i64) -> bool {
        match self {
            Self::Less => value < bound,
            Self::LessOrEqual => value <= bound,
            Self::Greater => value > bound,
            Self::GreaterOrEqual => value >= bound,
            Self::NotEqual => value != bound,
        }
    }
}

/// The variable a loop header binds and where its values come from.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum PsLoopBinding<'a> {
    /// `foreach ($variable in collection)`.
    Each {
        variable: &'a str,
        collection: &'a str,
    },
    /// A counted `for` header.
    Counter(PsCounter<'a>),
}

/// The name of a plain `$name` or `${name}` variable the script may
/// assign, without its `$` and braces: not `$HOME`, `$env:NAME`, `$true`,
/// `$null` or `$PROFILE`.
pub(super) fn session_variable_name(text: &str) -> Option<&str> {
    let name = text.trim().strip_prefix('$')?;
    match ps_variable(name) {
        Some((PsVariable::Session, length)) if length == name.len() => Some(
            name.strip_prefix('{')
                .and_then(|braced| braced.strip_suffix('}'))
                .unwrap_or(name),
        ),
        _ => None,
    }
}

/// A counted `for` header, `$i = A; $i OP B; STEP`, where A and B are
/// integer literals, OP is `-lt`, `-le`, `-gt`, `-ge` or `-ne`, and STEP is
/// `$i++`, `++$i`, `$i--`, `--$i`, `$i += N` or `$i -= N` on the same
/// variable.
pub(super) fn ps_counter<'a>(
    initializer: &'a str,
    condition: &str,
    iterator: &str,
) -> Option<PsCounter<'a>> {
    let (variable, from) = initializer.split_once('=')?;
    let variable = session_variable_name(variable)?;
    let from = integer(from)?;
    let same = |text: &str| {
        session_variable_name(text).is_some_and(|name| name.eq_ignore_ascii_case(variable))
    };
    let mut words = condition.split_whitespace();
    let (left, operator, right) = (words.next()?, words.next()?, words.next()?);
    if words.next().is_some() || !same(left) {
        return None;
    }
    let comparison = match operator.to_ascii_lowercase().as_str() {
        "-lt" => CounterComparison::Less,
        "-le" => CounterComparison::LessOrEqual,
        "-gt" => CounterComparison::Greater,
        "-ge" => CounterComparison::GreaterOrEqual,
        "-ne" => CounterComparison::NotEqual,
        _ => return None,
    };
    let to = integer(right)?;
    let iterator = iterator.trim();
    let step = if let Some(name) = iterator.strip_suffix("++").or(iterator.strip_prefix("++")) {
        same(name).then_some(1)?
    } else if let Some(name) = iterator.strip_suffix("--").or(iterator.strip_prefix("--")) {
        same(name).then_some(-1)?
    } else if let Some((name, amount)) = iterator.split_once("+=") {
        same(name).then_some(integer(amount)?)?
    } else if let Some((name, amount)) = iterator.split_once("-=") {
        same(name).then_some(integer(amount)?.checked_neg()?)?
    } else {
        return None;
    };
    Some(PsCounter {
        variable,
        from,
        comparison,
        to,
        step,
    })
}

/// An integer literal, as PowerShell reads `007` or `-3`.
fn integer(text: &str) -> Option<i64> {
    let text = text.trim();
    let digits = text.strip_prefix('-').unwrap_or(text);
    (!digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// The values a counted `for` loop binds its counter to, in order, or
/// `None` where it would run more than `limit` times.
fn counter_values(counter: &PsCounter<'_>, limit: usize) -> Option<Vec<String>> {
    let mut values = Vec::new();
    let mut value = counter.from;
    while counter.comparison.holds(value, counter.to) {
        if values.len() >= limit {
            return None;
        }
        values.push(value.to_string());
        value = value.checked_add(counter.step)?;
    }
    Some(values)
}

/// The value a counted `for` loop leaves in its counter after `iterations`
/// runs of its body: the first one its condition refuses.
pub(super) fn counter_final_value(counter: &PsCounter<'_>, iterations: usize) -> Option<i64> {
    let iterations = i64::try_from(iterations).ok()?;
    counter
        .step
        .checked_mul(iterations)
        .and_then(|advance| counter.from.checked_add(advance))
}

/// An integer range `A..B` of literals: every integer from A to B, both
/// included, counting down where B is below A. `None` for any other text or
/// a range longer than `limit`.
fn range_values(expression: &str, limit: usize) -> Option<Vec<String>> {
    let (from, to) = expression.split_once("..")?;
    let (from, to) = (integer(from)?, integer(to)?);
    if from.abs_diff(to) >= limit as u64 {
        return None;
    }
    Some(if from <= to {
        (from..=to).map(|value| value.to_string()).collect()
    } else {
        (to..=from).rev().map(|value| value.to_string()).collect()
    })
}

/// Split `text` at each top-level `separators` character, outside quoted
/// strings and brackets. `None` where a quote or bracket never closes.
fn split_top_level<'a>(text: &'a str, separators: &[char]) -> Option<Vec<&'a str>> {
    let mut pieces = Vec::new();
    let mut quote = None;
    let mut depth: u32 = 0;
    let mut start = 0;
    for (index, character) in text.char_indices() {
        if let Some(open) = quote {
            if character == open {
                quote = None;
            }
            continue;
        }
        match character {
            '\'' | '"' => quote = Some(character),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.checked_sub(1)?,
            _ if depth == 0 && separators.contains(&character) => {
                pieces.push(&text[start..index]);
                start = index + character.len_utf8();
            }
            _ => {}
        }
    }
    (quote.is_none() && depth == 0).then(|| {
        pieces.push(&text[start..]);
        pieces
    })
}

/// The values `expression` holds as a list PowerShell enumerates, where the
/// grammar can read every one of them (module doc). `None` where it cannot,
/// or where the list holds more than `max_value_cardinality` values.
pub(super) fn list_values(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &Session,
    expression: &str,
    node: ProvenanceRef,
) -> Option<Vec<String>> {
    let limit = usize::try_from(nest.limits.max_value_cardinality).unwrap_or(usize::MAX);
    let expression = expression.trim();
    if let Some(values) = range_values(expression, limit) {
        return Some(values);
    }
    // `@(...)` collects what each statement inside outputs into one flat
    // array; a comma or a new statement separates its values.
    let (elements, flattens) = if let Some(rest) = expression.strip_prefix('@') {
        let (inner, after) = bracketed(rest, '(', ')')?;
        if !after.trim().is_empty() {
            return None;
        }
        let elements = split_top_level(inner, &[',', ';', '\n', '\r'])?;
        let elements = elements
            .into_iter()
            .filter(|element| !element.trim().is_empty())
            .collect::<Vec<_>>();
        (elements, true)
    } else {
        let inner = match bracketed(expression, '(', ')') {
            Some((inner, after)) if after.trim().is_empty() => inner,
            Some(_) => return None,
            None => expression,
        };
        let elements = split_top_level(inner, &[','])?;
        let flattens = elements.len() == 1;
        (elements, flattens)
    };
    let mut values = Vec::new();
    for element in elements {
        let element_values = element_values(builder, nest, session, element.trim(), node)?;
        // A comma list keeps an array element as one nested value, which a
        // path cannot be.
        if !flattens && element_values.len() != 1 {
            return None;
        }
        values.extend(element_values);
        if values.len() > limit {
            return None;
        }
    }
    Some(values)
}

/// The values one list element holds: a quoted string, an integer, or a
/// variable the analysis knows the value of. `None` for anything else.
fn element_values(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &Session,
    element: &str,
    node: ProvenanceRef,
) -> Option<Vec<String>> {
    if let Some(inner) = element
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
    {
        return (!inner.contains('\'')).then(|| vec![inner.to_string()]);
    }
    if let Some(inner) = element
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    {
        if inner.contains(['"', '`']) || inner.contains("$(") {
            return None;
        }
        if !inner.contains('$') {
            return Some(vec![inner.to_string()]);
        }
        return expand_home_variable(builder, nest, Some(session), inner, node)
            .ok()
            .map(|value| vec![value]);
    }
    if let Some(value) = integer(element) {
        return Some(vec![value.to_string()]);
    }
    let name = element.strip_prefix('$')?;
    let (variable, length) = ps_variable(name)?;
    if length != name.len() {
        return None;
    }
    match variable {
        PsVariable::Home | PsVariable::Environment(_) => {
            expand_home_variable(builder, nest, Some(session), element, node)
                .ok()
                .map(|value| vec![value])
        }
        PsVariable::Session => session
            .value(name.trim_matches(['{', '}']))
            .map(<[String]>::to_vec),
        PsVariable::Boolean | PsVariable::Null | PsVariable::Profile => None,
    }
}

/// The script blocks of a `ForEach-Object` pipeline element (through its
/// `%` and `foreach` aliases too) and when each runs.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct ForEachObjectBlocks<'a> {
    /// Runs once, before the first value.
    pub(super) begin: Option<&'a str>,
    /// Run for each value, in order, with `$_` bound to it.
    pub(super) process: Vec<&'a str>,
    /// Runs once, after the last value.
    pub(super) end: Option<&'a str>,
    /// `-Parallel`: each value runs `process` in a runspace of its own,
    /// which sees none of this session's variables, functions or aliases.
    pub(super) parallel: bool,
    /// Whether every parameter was read. Where one was not, the blocks are
    /// still known, but not when each runs.
    pub(super) read: bool,
    /// The redirections written after the element, empty for none.
    pub(super) redirections: &'a str,
}

impl<'a> ForEachObjectBlocks<'a> {
    /// Every block, in the order written for the forms the reader assigns.
    pub(super) fn blocks(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.begin
            .into_iter()
            .chain(self.process.iter().copied())
            .chain(self.end)
    }
}

/// The script blocks a `ForEach-Object` pipeline element runs: named
/// `-Begin`, `-Process`, `-End` or `-Parallel` blocks (with `-ThrottleLimit`
/// or `-TimeoutSeconds N` beside `-Parallel`), or positional blocks, where
/// one is the process block, two are begin and process, three begin, process
/// and end, and more add process blocks before the last
/// (about ForEach-Object `-RemainingScripts`). Any other parameter or word
/// leaves the form unread (`read`), with its blocks still listed. `None`
/// where the element is not ForEach-Object, holds no block, or a block never
/// closes.
pub(super) fn foreach_object_blocks<'a>(
    session: &Session,
    element: &'a str,
) -> Option<ForEachObjectBlocks<'a>> {
    let element = element.trim();
    let end = element
        .find(|character: char| character.is_whitespace() || character == '{')
        .unwrap_or(element.len());
    let (head, mut rest) = element.split_at(end);
    if !session.runs_cmdlet(head, "ForEach-Object") {
        return None;
    }
    let mut form = ForEachObjectBlocks {
        read: true,
        ..ForEachObjectBlocks::default()
    };
    let mut positional = Vec::new();
    let (mut begin, mut process, mut end, mut parallel) = (None, None, None, None);
    let mut unread_blocks = Vec::new();
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        if let Some(redirections) = super::script_blocks::trailing_redirections(rest) {
            form.redirections = redirections;
            break;
        }
        if rest.starts_with('{') {
            let (block, after) = bracketed(rest, '{', '}')?;
            positional.push(block);
            rest = after;
            continue;
        }
        if let Some(named) = rest.strip_prefix('-') {
            let name_end = named
                .find(|character: char| character.is_whitespace() || matches!(character, ':' | '{'))
                .unwrap_or(named.len());
            let name = &named[..name_end];
            let after = named[name_end..]
                .strip_prefix(':')
                .unwrap_or(&named[name_end..]);
            let after = after.trim_start();
            // PowerShell takes any prefix that names one parameter; the
            // common parameters `-ErrorAction` and `-PipelineVariable` make
            // `-E` and `-P` ambiguous.
            let names = |parameter: &str, shortest: usize| {
                name.len() >= shortest
                    && parameter
                        .get(..name.len())
                        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(name))
            };
            let slot = if names("Begin", 1) {
                Some(&mut begin)
            } else if names("Process", 2) {
                Some(&mut process)
            } else if names("End", 2) {
                Some(&mut end)
            } else if names("Parallel", 2) {
                Some(&mut parallel)
            } else {
                None
            };
            if let Some(slot) = slot
                && after.starts_with('{')
            {
                let (block, after) = bracketed(after, '{', '}')?;
                if slot.replace(block).is_some() {
                    form.read = false;
                }
                rest = after;
                continue;
            }
            let value_end = after.find(char::is_whitespace).unwrap_or(after.len());
            if (names("ThrottleLimit", 2) || names("TimeoutSeconds", 2))
                && integer(&after[..value_end]).is_some()
            {
                rest = &after[value_end..];
                continue;
            }
            // An unread parameter: a block after it is still one of the
            // element's blocks.
            form.read = false;
            rest = after;
            if rest.starts_with('{') {
                let (block, after) = bracketed(rest, '{', '}')?;
                unread_blocks.push(block);
                rest = after;
            }
            continue;
        }
        form.read = false;
        let word_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        rest = &rest[word_end..];
    }
    let named = begin.is_some() || process.is_some() || end.is_some();
    if let Some(block) = parallel {
        form.parallel = true;
        form.process.push(block);
        form.read &= !named && positional.is_empty();
        form.process.extend(positional);
        form.begin = begin;
        form.process.extend(process);
        form.end = end;
    } else if named {
        form.begin = begin;
        form.process.extend(process);
        form.end = end;
        // Positional blocks beside named ones are `-RemainingScripts`.
        form.read &= positional.is_empty();
        form.process.extend(positional);
    } else {
        match positional.len() {
            0 => {}
            1 => form.process = positional,
            count => {
                form.begin = Some(positional[0]);
                if count >= 3 {
                    form.end = positional.pop();
                }
                form.process = positional[1..].to_vec();
            }
        }
    }
    form.process.extend(unread_blocks);
    let has_block = form.blocks().next().is_some();
    has_block.then_some(form)
}

/// The values a loop header binds its variable to, in order, where the
/// grammar reads them. `None` leaves the loop walked once.
pub(super) fn loop_binding_values(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &Session,
    binding: &PsLoopBinding<'_>,
    node: ProvenanceRef,
) -> Option<Vec<String>> {
    match binding {
        PsLoopBinding::Each { collection, .. } => {
            list_values(builder, nest, session, collection, node)
        }
        PsLoopBinding::Counter(counter) => {
            let limit = usize::try_from(nest.limits.max_value_cardinality).unwrap_or(usize::MAX);
            counter_values(counter, limit)
        }
    }
}

/// Walk `body` once per value, in order, with each of `variables` bound to
/// that value. A counted `for` loop (`counter`) reads its counter again
/// after each iteration, so a body that leaves the counter other than it
/// was bound leaves the remaining iterations unknown: they are walked once
/// more with no variable value known, behind a boundary. A body that may
/// leave early (`break`, `return`, ...) leaves the variables it assigned
/// with the values of whichever iteration it left in, so those are
/// forgotten. Returns whether every iteration was fully understood. The
/// caller decides what `variables` hold afterwards.
#[allow(clippy::too_many_arguments)]
pub(super) fn walk_loop_values(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    variables: &[&str],
    values: Vec<String>,
    counter: bool,
    body: &str,
    cwd: Option<&str>,
    node: ProvenanceRef,
    depth: u32,
) -> bool {
    let assigned_from = session.assigned.len();
    let mut complete = true;
    for value in values {
        if nest.budget.timed_out() {
            builder.note_deadline();
            return false;
        }
        for variable in variables {
            session.bind_value(variable, vec![value.clone()]);
        }
        complete &= script(builder, nest, session, body, cwd, node, depth);
        let counter_kept = variables
            .iter()
            .all(|variable| session.value(variable) == Some(std::slice::from_ref(&value)));
        if counter && !counter_kept {
            powershell_boundary(
                builder,
                node,
                "PowerShell loop counter is not known after its body",
            );
            session.values.clear();
            script(builder, nest, session, body, cwd, node, depth);
            session.values.clear();
            return false;
        }
    }
    // Which iteration the loop left in, and which of its statements ran
    // there, is not known, so no variable the body assigned keeps a value.
    if exits_early(body) {
        let assigned = session.assigned[assigned_from..].to_vec();
        for name in assigned {
            session.unbind_value(&name);
        }
    }
    complete
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counted_for_headers_read_their_counter() {
        let counter = ps_counter("$i = 0", " $i -lt 3", " $i++").expect("a counter");
        assert_eq!(
            counter_values(&counter, 64),
            Some(vec!["0".into(), "1".into(), "2".into()])
        );
        let down = ps_counter("$i=5", "$i -GE 1", "$i -= 2").expect("a counter");
        assert_eq!(
            counter_values(&down, 64),
            Some(vec!["5".into(), "3".into(), "1".into()])
        );
        let endless = ps_counter("$i = 0", "$i -ne 1", "$i += 2").expect("a counter");
        assert_eq!(counter_values(&endless, 64), None);
        assert_eq!(ps_counter("$i = 0", "$j -lt 3", "$i++"), None);
        // Variable names ignore letter case, and braces are not part of one.
        assert!(ps_counter("${i} = 0", "$I -lt 3", "$i++").is_some());
        assert_eq!(ps_counter("$i = $n", "$i -lt 3", "$i++"), None);
        assert_eq!(
            range_values("3..1", 64),
            Some(vec!["3".into(), "2".into(), "1".into()])
        );
        assert_eq!(range_values("1..100", 64), None);
    }

    #[test]
    fn foreach_object_reads_when_each_block_runs() {
        let session = Session::default();
        let read = |element| foreach_object_blocks(&session, element).expect("ForEach-Object");
        let one = read("% { rm $_ }");
        assert_eq!((one.process, one.read), (vec![" rm $_ "], true));
        assert_eq!(read("foreach{ rm $_ }").process, vec![" rm $_ "]);
        let named = read("ForEach-Object -Begin { b } -Pr:{ p } -End { e } 2>$null");
        assert_eq!(
            (
                named.begin,
                named.process,
                named.end,
                named.read,
                named.redirections
            ),
            (Some(" b "), vec![" p "], Some(" e "), true, "2>$null")
        );
        let positional = read("% { b } { p1 } { p2 } { e }");
        assert_eq!(
            (positional.begin, positional.process, positional.end),
            (Some(" b "), vec![" p1 ", " p2 "], Some(" e "))
        );
        assert_eq!(read("% { b } { p }").begin, Some(" b "));
        let parallel = read("% -Parallel { p } -ThrottleLimit 4");
        assert_eq!((parallel.parallel, parallel.read), (true, true));
        // Unread forms keep their blocks.
        let unread = read("% -AsJob -Parallel { p }");
        assert_eq!((unread.read, unread.process), (false, vec![" p "]));
        let unread = read("% -Begin { b } { p }");
        assert_eq!((unread.read, unread.blocks().count()), (false, 2));
        assert_eq!(foreach_object_blocks(&session, "% -MemberName Name"), None);
        assert_eq!(foreach_object_blocks(&session, "Where-Object { $_ }"), None);
    }
}
