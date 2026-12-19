//! PowerShell constructs whose body is a script block: `while`, `do`, `for`
//! and `foreach` loops, `function` definitions and calls, and `Start-Job`.
//! A loop whose header binds known values (`loop_values.rs`) walks its body
//! once per value; any other body is walked once, as the statements it
//! holds, and the process growth a loop or a recursion certifies is stated
//! as the `process.code_execution` evidence `machine/fork-bomb` reads.

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain, ProvenanceRef,
};

use crate::builder::{KNOWN_DOMAINS, PlanBuilder};
use crate::lang::process_growth::{
    ProcessGrowth, ProcessGrowthSource, interpreter_process, state_process_growth,
};
use crate::nest::Nest;

use super::loop_values::{
    PsLoopBinding, counter_final_value, loop_binding_values, ps_counter, session_variable_name,
    walk_loop_values,
};
use super::ps_words::{bracketed, ps_statement_words};
use super::{
    MAX_NESTED_SOURCE_DEPTH, Session, construct_redirections, powershell_boundary, script,
    statement,
};

/// One construct with a script-block body, as written in one statement.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum PsBlockConstruct<'a> {
    /// `function NAME { BODY }`: defines NAME; the body runs at each call.
    Function { name: &'a str, body: &'a str },
    /// A loop that runs `body` again and again. `unbounded` says nothing in
    /// its header ever ends it (`while ($true)`, `for (;;)`); `header_read`
    /// says the header runs no command of its own and binds nothing the
    /// grammar does not model. `header` is the header's text, which may
    /// assign a variable each time round: a `foreach` binding (`$f in 1..3`),
    /// a `for` header, or a `while`/`do` condition. `binding` is the variable
    /// a `foreach` or counted `for` header binds to each value, where the
    /// grammar reads it; `assignment` is a `while` condition that assigns a
    /// variable before each pass (`while ($line = $r.ReadLine())`), which the
    /// walk runs as a statement ahead of the body; `redirections` are the
    /// redirections written after the loop (`2>$null`, `> out.txt`), empty
    /// for none.
    Loop {
        body: &'a str,
        unbounded: bool,
        header_read: bool,
        header: &'a str,
        binding: Option<PsLoopBinding<'a>>,
        assignment: Option<&'a str>,
        redirections: &'a str,
    },
}

/// A function the source defined, with the body each call runs.
pub(super) struct PsFunction {
    pub(super) name: String,
    pub(super) body: String,
}

/// A function body being walked: the name it was called by, and the
/// session's background-launch, unread-statement and early-exit counts when
/// it was entered.
pub(super) struct ActiveFunction {
    name: String,
    background_launches: u32,
    unread_statements: u32,
    early_exits: u32,
}

/// The statements that may end a loop or a function body before its end.
const EARLY_EXITS: &[&str] = &["break", "continue", "return", "exit", "throw"];

/// Whether `statement` opens a construct with a script-block body that a
/// later statement of the split source closes, so the statements up to the
/// close must be read with it.
pub(super) fn opens_block_construct(statement: &str) -> bool {
    (starts_with_block_keyword(statement) || start_job_block(statement.trim_start()).is_some())
        && brace_balance(statement) > 0
}

/// Whether `statement` is the header of a loop or function whose block
/// opens on a later line (`while ($true)`, then `{` on the next line), which
/// PowerShell reads as one construct.
pub(super) fn block_header_alone(statement: &str) -> bool {
    starts_with_block_keyword(statement) && !statement.contains('{')
}

/// Whether the first word of `statement` is a keyword that takes a script
/// block, in any letter case.
fn starts_with_block_keyword(statement: &str) -> bool {
    let first = statement
        .trim_start()
        .split(|character: char| character.is_whitespace() || matches!(character, '(' | '{'))
        .next()
        .unwrap_or("");
    ["function", "while", "do", "for", "foreach"]
        .iter()
        .any(|keyword| first.eq_ignore_ascii_case(keyword))
}

/// How many more `{` than `}` a statement holds outside its quoted strings.
pub(super) fn brace_balance(text: &str) -> i64 {
    let mut balance = 0;
    let mut quote = None;
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        if let Some(open) = quote {
            if character == open {
                quote = None;
            }
            continue;
        }
        match character {
            '\'' | '"' => quote = Some(character),
            '`' => {
                characters.next();
            }
            '{' => balance += 1,
            '}' => balance -= 1,
            _ => {}
        }
    }
    balance
}

/// The rest of `text` after a keyword, case-insensitively, where the keyword
/// ends at whitespace or a bracket.
fn after_keyword<'a>(text: &'a str, keyword: &str) -> Option<&'a str> {
    let head = text.get(..keyword.len())?;
    let rest = &text[keyword.len()..];
    (head.eq_ignore_ascii_case(keyword)
        && rest.starts_with(|character: char| {
            character.is_whitespace() || matches!(character, '(' | '{')
        }))
    .then(|| rest.trim_start())
}

/// Whether a loop condition is a constant the loop never leaves while it
/// holds: `$true` or a nonzero integer.
fn constant_true(condition: &str) -> bool {
    let condition = condition.trim();
    condition.eq_ignore_ascii_case("$true")
        || !condition.is_empty()
            && condition.bytes().all(|byte| byte.is_ascii_digit())
            && condition.bytes().any(|byte| byte != b'0')
}

/// Whether a `do ... until` condition is a constant that never ends it.
fn constant_false(condition: &str) -> bool {
    let condition = condition.trim();
    condition.eq_ignore_ascii_case("$false")
        || !condition.is_empty() && condition.bytes().all(|byte| byte == b'0')
}

/// The assignment evaluated by `while ($name = VALUE)` or by a comparison
/// of that parenthesized assignment with `$null`.
fn while_assignment(condition: &str) -> Option<&str> {
    if super::assignment(condition).is_some() {
        return Some(condition);
    }
    let (candidate, comparison) = bracketed(condition.trim_start(), '(', ')')?;
    super::assignment(candidate)?;
    let mut words = comparison.split_whitespace();
    let operator = words.next()?;
    let operand = words.next()?;
    (operator.eq_ignore_ascii_case("-ne")
        && operand.eq_ignore_ascii_case("$null")
        && words.next().is_none())
    .then_some(candidate)
}

/// A `foreach` header split at its `in` keyword, which PowerShell reads in
/// any letter case and between any whitespace: the variable and the
/// collection.
fn in_keyword(header: &str) -> Option<(&str, &str)> {
    let words = header
        .char_indices()
        .filter(|(_, character)| character.is_whitespace());
    for (at, _) in words {
        let rest = &header[at..].trim_start();
        let start = header.len() - rest.len();
        if rest
            .get(..2)
            .is_some_and(|word| word.eq_ignore_ascii_case("in"))
            && rest[2..].starts_with(char::is_whitespace)
        {
            return Some((&header[..at], &header[start + 2..]));
        }
    }
    None
}

/// Whether a `foreach` collection is a range of integer literals
/// (`1..3`), which runs the body a fixed number of times and no command.
fn literal_range(collection: &str) -> bool {
    let integer = |text: &str| {
        let text = text.trim();
        let digits = text.strip_prefix('-').unwrap_or(text);
        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
    };
    collection
        .split_once("..")
        .is_some_and(|(from, to)| integer(from) && integer(to))
}

/// The script-block construct one statement is, if the grammar reads it.
pub(super) fn ps_block_construct(statement: &str) -> Option<PsBlockConstruct<'_>> {
    let statement = statement.trim();
    if let Some(rest) = after_keyword(statement, "function") {
        let end = rest.find(|character: char| character.is_whitespace() || character == '{')?;
        let (name, rest) = rest.split_at(end);
        let named = !name.is_empty()
            && name
                .chars()
                .all(|character| character.is_alphanumeric() || matches!(character, '-' | '_'));
        let (body, after) = bracketed(rest.trim_start(), '{', '}')?;
        return (named && after.trim().is_empty())
            .then_some(PsBlockConstruct::Function { name, body });
    }
    if let Some(rest) = after_keyword(statement, "while") {
        let (condition, rest) = bracketed(rest, '(', ')')?;
        let (body, after) = bracketed(rest.trim_start(), '{', '}')?;
        let unbounded = constant_true(condition);
        return trailing_redirections(after).map(|redirections| PsBlockConstruct::Loop {
            body,
            unbounded,
            header_read: unbounded,
            header: condition,
            binding: None,
            assignment: while_assignment(condition),
            redirections,
        });
    }
    if let Some(rest) = after_keyword(statement, "do") {
        let (body, after) = bracketed(rest, '{', '}')?;
        let after = after.trim_start();
        let (unbounded, condition, rest) = if let Some(rest) = after_keyword(after, "while") {
            let (condition, rest) = bracketed(rest, '(', ')')?;
            (constant_true(condition), condition, rest)
        } else {
            let rest = after_keyword(after, "until")?;
            let (condition, rest) = bracketed(rest, '(', ')')?;
            (constant_false(condition), condition, rest)
        };
        return trailing_redirections(rest).map(|redirections| PsBlockConstruct::Loop {
            body,
            unbounded,
            header_read: unbounded,
            header: condition,
            binding: None,
            assignment: None,
            redirections,
        });
    }
    if let Some(rest) = after_keyword(statement, "foreach") {
        let (header, rest) = bracketed(rest, '(', ')')?;
        let (body, after) = bracketed(rest.trim_start(), '{', '}')?;
        let (variable, collection) = in_keyword(header)?;
        let header_read = variable.trim().starts_with('$') && literal_range(collection);
        let binding = session_variable_name(variable).map(|variable| PsLoopBinding::Each {
            variable,
            collection,
        });
        return trailing_redirections(after).map(|redirections| PsBlockConstruct::Loop {
            body,
            unbounded: false,
            header_read,
            header,
            binding,
            assignment: None,
            redirections,
        });
    }
    if let Some(rest) = after_keyword(statement, "for") {
        let (header, rest) = bracketed(rest, '(', ')')?;
        let (body, after) = bracketed(rest.trim_start(), '{', '}')?;
        let parts = header.split(';').collect::<Vec<_>>();
        let [initializer, condition, iterator] = parts[..] else {
            return None;
        };
        let condition = condition.trim();
        let unbounded = condition.is_empty() || constant_true(condition);
        let header_read = unbounded && initializer.trim().is_empty() && iterator.trim().is_empty();
        let binding = ps_counter(initializer, condition, iterator).map(PsLoopBinding::Counter);
        return trailing_redirections(after).map(|redirections| PsBlockConstruct::Loop {
            body,
            unbounded,
            header_read,
            header,
            binding,
            assignment: None,
            redirections,
        });
    }
    None
}

/// `Start-Job { BODY }` or `Start-Job -ScriptBlock { BODY }`, or its alias
/// `sajb`: the body a background job runs. Any other parameter is not read.
pub(super) fn start_job_block(statement: &str) -> Option<&str> {
    let statement = statement.trim();
    let end = statement.find(|character: char| character.is_whitespace())?;
    let (head, rest) = statement.split_at(end);
    if !head.eq_ignore_ascii_case("Start-Job") && !head.eq_ignore_ascii_case("sajb") {
        return None;
    }
    let mut rest = rest.trim_start();
    if let Some(named) = rest.strip_prefix('-') {
        let end = named.find(|character: char| character.is_whitespace())?;
        let parameter = &named[..end];
        // PowerShell accepts any prefix that names one parameter; `-S`
        // alone is ambiguous with `-PSVersion`'s neighbours, so at least
        // `-Sc` is required.
        if parameter.len() < 2
            || !"ScriptBlock"
                .get(..parameter.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(parameter))
        {
            return None;
        }
        rest = named[end..].trim_start();
    }
    let (body, after) = bracketed(rest, '{', '}')?;
    after.trim().is_empty().then_some(body)
}

/// One of PowerShell's flow-control keywords, as a statement of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ControlKeyword {
    /// The keyword, lowercase: `break`, `continue`, `return`, `exit` or
    /// `throw`.
    pub(super) keyword: &'static str,
    /// Whether the grammar read the keyword's argument.
    pub(super) read: bool,
}

impl ControlKeyword {
    /// Whether the keyword ends only the function or script block it is
    /// written in (about_Return). `break` and `continue` unwind to the
    /// nearest enclosing loop, also in a caller, and `exit` and `throw`
    /// end the callers too unless a `trap` or `try` takes the error.
    pub(super) fn ends_only_its_function(self) -> bool {
        self.keyword == "return"
    }
}

/// A statement that is one of PowerShell's flow-control keywords
/// (about_Break, about_Continue, about_Return, about_Exit, about_Throw).
/// None of them launches a program. `break` and `continue` take only a
/// loop label; `return`, `exit` and `throw` take one value, which is read
/// when it runs no command: a literal, a single-quoted string, a
/// double-quoted string that expands nothing, or a variable.
pub(super) fn control_keyword_statement(statement: &str) -> Option<ControlKeyword> {
    let statement = statement.trim();
    let end = statement
        .find(char::is_whitespace)
        .unwrap_or(statement.len());
    let (keyword, argument) = statement.split_at(end);
    let keyword = EARLY_EXITS
        .iter()
        .find(|early| early.eq_ignore_ascii_case(keyword))?;
    let keyword = *keyword;
    let argument = argument.trim();
    let control = |read| Some(ControlKeyword { keyword, read });
    if argument.is_empty() {
        return control(true);
    }
    let Ok(parsed) = super::ps_words::ps_statement_words(argument) else {
        return control(false);
    };
    let [word] = &parsed.words[..] else {
        return control(false);
    };
    let plain = |text: &str| {
        !text.is_empty()
            && text.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '_' | '.')
            })
    };
    let label = matches!(keyword, "break" | "continue");
    let read = parsed.redirections.is_empty()
        && word.elements.is_empty()
        && word.expansion == super::ps_words::PsExpansion::Text
        && if label {
            !word.quoted && plain(&word.text)
        } else if word.quoted {
            !word.expandable
        } else {
            plain(word.text.strip_prefix('$').unwrap_or(&word.text))
        };
    control(read)
}

/// Whether one of `statements` is a `trap` statement, whose handler takes
/// an error thrown anywhere in its scope, before or after it
/// (about_Trap); with `continue` the scope goes on after the statement
/// that threw.
pub(super) fn holds_trap(statements: &[(String, bool)]) -> bool {
    statements.iter().any(|(statement, _)| {
        let statement = statement.trim_start();
        statement
            .get(..4)
            .is_some_and(|word| word.eq_ignore_ascii_case("trap"))
            && statement[4..].starts_with(|character: char| {
                character.is_whitespace() || matches!(character, '{' | '[')
            })
    })
}

/// The text after a construct's closing bracket where it is nothing but
/// redirections of the construct's output (`2>$null`, `> out.txt`), or
/// nothing at all.
pub(super) fn trailing_redirections(after: &str) -> Option<&str> {
    let after = after.trim();
    if after.is_empty() {
        return Some(after);
    }
    ps_statement_words(after)
        .ok()
        .filter(|parsed| parsed.words.is_empty() && !parsed.redirections.is_empty())
        .map(|_| after)
}

/// Whether `text` may assign the variable `name`: it names the variable
/// other than as a `$name` that only reads it, so `$name =`, `$name += 1`,
/// `foreach ($name in ...)` and a bare `name`, such as the value of
/// `-OutVariable name`, all count. Over-counting only drops a binding.
fn may_assign_variable(text: &str, name: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let name = name.to_ascii_lowercase();
    let identifier = |c: char| c.is_ascii_alphanumeric() || c == '_';
    lower.match_indices(&name).any(|(at, _)| {
        let before = lower[..at].chars().next_back();
        let after = &lower[at + name.len()..];
        if before.is_some_and(identifier) || after.starts_with(identifier) {
            return false;
        }
        let used = before == Some('$') || lower[..at].ends_with("${");
        let after = after.strip_prefix('}').unwrap_or(after).trim_start();
        !used
            || after
                .strip_prefix("in")
                .is_some_and(|rest| rest.starts_with(char::is_whitespace))
            || (after.starts_with('=') && !after.starts_with("=="))
            || ["+=", "-=", "*=", "/=", "%=", "++", "--", "??="]
                .iter()
                .any(|operator| after.starts_with(operator))
    })
}

/// Whether any statement of a body may end the loop or function early.
pub(super) fn exits_early(body: &str) -> bool {
    super::ps_words::ps_statements(body).map_or(true, |statements| {
        statements.iter().any(|(statement, _)| {
            let first = statement
                .trim_start()
                .split(|character: char| !character.is_alphanumeric())
                .next()
                .unwrap_or("");
            EARLY_EXITS
                .iter()
                .any(|keyword| first.eq_ignore_ascii_case(keyword))
        })
    })
}

/// Run one script-block construct. A function definition records its body
/// for later calls. A loop whose header binds values the grammar reads walks
/// its body once per value; any other loop walks its body once, and an
/// unbounded loop whose every statement was read and that launches a
/// background process each time round states the loop's process growth.
/// Returns whether the construct was fully understood.
#[allow(clippy::too_many_arguments)]
pub(super) fn run_block_construct(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    construct: PsBlockConstruct<'_>,
    cwd: Option<&str>,
    node: ProvenanceRef,
    depth: u32,
) -> bool {
    match construct {
        PsBlockConstruct::Function { name, body } => {
            session.define_function(name);
            session.function_bodies.push(PsFunction {
                name: name.to_string(),
                body: body.to_string(),
            });
            true
        }
        PsBlockConstruct::Loop {
            body,
            unbounded,
            header_read,
            header,
            binding,
            assignment,
            redirections,
        } => {
            // A redirection opens its file before the loop writes to it.
            let redirected =
                construct_redirections(builder, nest, session, redirections, cwd, node);
            if let Some(binding) = binding
                && let Some(values) = loop_binding_values(builder, nest, session, &binding, node)
            {
                let complete = match binding {
                    // The variable holds what the last iteration left in it,
                    // and an empty list leaves it as it was.
                    PsLoopBinding::Each { variable, .. } => walk_loop_values(
                        builder,
                        nest,
                        session,
                        &[variable],
                        values,
                        false,
                        body,
                        cwd,
                        node,
                        depth,
                    ),
                    // The counter ends on the first value its condition
                    // refuses, once the body kept it as bound throughout.
                    PsLoopBinding::Counter(counter) => {
                        let last = values.last().cloned();
                        let finished = counter_final_value(&counter, values.len());
                        let complete = walk_loop_values(
                            builder,
                            nest,
                            session,
                            &[counter.variable],
                            values,
                            true,
                            body,
                            cwd,
                            node,
                            depth,
                        );
                        let kept = last.is_none_or(|last| {
                            session.value(counter.variable) == Some(std::slice::from_ref(&last))
                        });
                        match finished {
                            Some(finished) if kept && complete && !exits_early(body) => {
                                session.bind_value(counter.variable, vec![finished.to_string()]);
                            }
                            _ => session.unbind_value(counter.variable),
                        }
                        complete
                    }
                };
                return complete && redirected;
            }
            // The assignment runs before each pass, so the body reads what
            // it binds; it states its own boundary where it is not read.
            let header_read = match assignment {
                Some(assignment) => {
                    statement(builder, nest, session, assignment, false, cwd, node, depth)
                }
                None => {
                    if !header_read {
                        powershell_boundary(builder, node, "PowerShell loop header is not modeled");
                    }
                    header_read
                }
            };
            let launches = session.background_launches;
            let unread = session.unread_statements;
            let exits = session.early_exits;
            let returns = session.function_returns;
            // The body is walked once for however many times it runs: a
            // value a variable held before the loop may not hold on a later
            // round once the header or body assigns it, and what the walk
            // assigned may not have run at all, so neither is followed into
            // the body or out of the loop.
            let unassigned = |session: &mut Session| {
                session.values.retain(|(name, _)| {
                    !may_assign_variable(header, name) && !may_assign_variable(body, name)
                });
            };
            unassigned(session);
            let complete = script(builder, nest, session, body, cwd, node, depth);
            unassigned(session);
            if unbounded
                && header_read
                && complete
                && session.unread_statements == unread
                && session.early_exits == exits
                && session.function_returns == returns
                && session.background_launches > launches
                && !exits_early(body)
            {
                state_process_growth(
                    builder,
                    ProcessGrowth {
                        process: interpreter_process("powershell"),
                        realm: effinterp_proto::ExecutionRealm::Host,
                        source: ProcessGrowthSource::Loop,
                        grows: false,
                    },
                    vec![node],
                );
            }
            header_read && complete && redirected
        }
    }
}

/// The body of the function `name` a call runs, where `name` resolves to a
/// function the source defined: no alias of that name, built-in or defined,
/// takes precedence (about_Command_Precedence).
pub(super) fn called_function<'s>(session: &'s Session, name: &str) -> Option<&'s str> {
    let aliased = super::resolved_command(name) != name
        || session
            .aliases
            .iter()
            .any(|alias| alias.eq_ignore_ascii_case(name));
    if aliased {
        return None;
    }
    session
        .function_bodies
        .iter()
        .rev()
        .find(|function| function.name.eq_ignore_ascii_case(name))
        .map(|function| function.body.as_str())
}

/// Call a function the source defined: walk its body in the session. A call
/// of a function whose body is already being walked re-enters it, which the
/// walk does not follow; it states the recursion instead, and that every
/// level keeps a background process growing when the body launched one on
/// its way back here and read every statement it ran so far.
#[allow(clippy::too_many_arguments)]
pub(super) fn call_function(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    name: &str,
    body: &str,
    cwd: Option<&str>,
    node: ProvenanceRef,
    depth: u32,
) -> bool {
    if let Some(entered) = session
        .active_functions
        .iter()
        .position(|frame| frame.name.eq_ignore_ascii_case(name))
    {
        let frame = &session.active_functions[entered];
        let grows = session.background_launches > frame.background_launches
            && session.unread_statements == frame.unread_statements
            && session.early_exits == frame.early_exits
            && session.active_functions[entered..].iter().all(|frame| {
                session
                    .function_bodies
                    .iter()
                    .rev()
                    .find(|function| function.name.eq_ignore_ascii_case(&frame.name))
                    .is_some_and(|function| !exits_early(&function.body))
            });
        state_process_growth(
            builder,
            ProcessGrowth {
                process: interpreter_process("powershell"),
                realm: effinterp_proto::ExecutionRealm::Host,
                source: ProcessGrowthSource::Function,
                grows,
            },
            vec![node],
        );
        builder.boundary(Boundary {
            reason: BoundaryReason::EXECUTION_CYCLE,
            class: BoundaryClass::Limit,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: KNOWN_DOMAINS
                .iter()
                .map(|domain| Domain::new(*domain))
                .collect(),
            provenance: vec![node],
            limit: None,
            detail: Some(format!(
                "PowerShell function \"{name}\" re-entered while active"
            )),
        });
        return false;
    }
    if depth >= MAX_NESTED_SOURCE_DEPTH {
        builder.note_executed_input_limit();
        let mut saturated = super::powershell_unsupported_boundary(node);
        saturated.reason = BoundaryReason::LIMIT_SATURATED;
        saturated.class = BoundaryClass::Limit;
        saturated.limit = Some("max_execution_depth".into());
        builder.boundary(saturated);
        return false;
    }
    session.active_functions.push(ActiveFunction {
        name: name.to_string(),
        background_launches: session.background_launches,
        unread_statements: session.unread_statements,
        early_exits: session.early_exits,
    });
    let returns = session.function_returns;
    // A function body runs in a scope of its own: it reads the caller's
    // variables, and what it assigns is gone when it returns
    // (about_Scopes). A statement it did not read may have written the
    // caller's scope (`$script:x`, `Set-Variable -Scope`), so nothing the
    // caller bound survives one.
    let caller_values = session.values.clone();
    let unread = session.unread_statements;
    let complete = script(builder, nest, session, body, cwd, node, depth + 1);
    session.values = if session.unread_statements == unread {
        caller_values
    } else {
        Vec::new()
    };
    session.active_functions.pop();
    // A return ends only the body it is written in.
    session.function_returns = returns;
    complete
}

/// `Start-Job { BODY }` runs BODY in a background job: a new PowerShell
/// process that inherits none of this session's functions, aliases or
/// variables, and whose starting location is not this one (Windows
/// PowerShell starts it in the user's Documents folder). The body is walked
/// in a session of its own with no known location, and the job counts as a
/// background launch this session never waits for. A statement of the body
/// the grammar did not read leaves this session's statement read (it cannot
/// stop a loop or a recursion here) and marks `unread_job_statements`.
pub(super) fn start_job(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    body: &str,
    node: ProvenanceRef,
    depth: u32,
) -> bool {
    session.background_launches += 1;
    if depth >= MAX_NESTED_SOURCE_DEPTH {
        builder.note_executed_input_limit();
        let mut saturated = super::powershell_unsupported_boundary(node);
        saturated.reason = BoundaryReason::LIMIT_SATURATED;
        saturated.class = BoundaryClass::Limit;
        saturated.limit = Some("max_execution_depth".into());
        builder.boundary(saturated);
        return false;
    }
    let mut job = Session::default();
    let complete = script(builder, nest, &mut job, body, None, node, depth + 1);
    session.unread_job_statements |= !complete || job.unread_job_statements;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_constructs_read_their_headers_and_bodies() {
        assert_eq!(
            ps_block_construct("function f { Start-Job { f }; f }"),
            Some(PsBlockConstruct::Function {
                name: "f",
                body: " Start-Job { f }; f "
            })
        );
        for (source, unbounded, header_read) in [
            ("while ($true) { Start-Process pwsh }", true, true),
            ("while (1) { x }", true, true),
            ("while (Test-Path x) { x }", false, false),
            ("for (;;) { x }", true, true),
            ("for ($i = 0; $i -lt 3; $i++) { x }", false, false),
            ("do { x } while ($true)", true, true),
            ("do { x } until ($false)", true, true),
            ("do { x } until ($done)", false, false),
            ("foreach ($f in 1..3) { x }", false, true),
            ("foreach ($f IN 1..3) { x }", false, true),
            ("foreach ($f\tin\t1..3) { x }", false, true),
            ("foreach ($f in (Get-ChildItem)) { x }", false, false),
        ] {
            let Some(PsBlockConstruct::Loop {
                unbounded: read_unbounded,
                header_read: read_header,
                ..
            }) = ps_block_construct(source)
            else {
                panic!("{source} is a loop");
            };
            assert_eq!(
                (read_unbounded, read_header),
                (unbounded, header_read),
                "{source}"
            );
        }
        assert_eq!(ps_block_construct("while ($true) { x } extra"), None);
        assert_eq!(start_job_block("Start-Job -ScriptBlock { f }"), Some(" f "));
        assert_eq!(start_job_block("sajb { f }"), Some(" f "));
        assert_eq!(start_job_block("Start-Job -Name j { f }"), None);
    }
}
