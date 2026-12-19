//! The PowerShell lexer: a script's statements, each statement's words and
//! redirections, and the variable a `$` names.

/// The commands of the source: its statements and each element of their
/// pipelines, with comments removed and line continuations joined.
/// Each command is returned with whether it pipes into the next one.
pub(super) fn ps_statements(source: &str) -> Result<Vec<(String, bool)>, &'static str> {
    // PowerShell reads a script's byte order mark as its encoding, not as
    // text: a file Windows PowerShell wrote, UTF-16 or UTF-8, starts with
    // one, and `source_text` keeps it at the head of the decoded text.
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    if source.contains(['\u{2018}', '\u{2019}', '\u{201c}', '\u{201d}']) {
        return Err("PowerShell smart-quote delimiters are not modeled");
    }
    let mut statements = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    // Separators inside parentheses belong to the expression they hold, as
    // the header of `for (;;)` or a subexpression `$(a; b)`.
    let mut parentheses: u32 = 0;
    // So do separators inside a hashtable literal, `@{ a = 1; b = 2 }`.
    let mut hashtables: u32 = 0;
    // A `#` opens a comment only where a token can start.
    let mut token_start = true;
    let mut characters = source.chars().peekable();
    while let Some(character) = characters.next() {
        if let Some(open) = quote {
            current.push(character);
            if character == open {
                quote = None;
            }
            continue;
        }
        match character {
            '@' if token_start => match here_string(&characters) {
                Some((literal, rest)) => {
                    current.push_str(&literal);
                    characters = rest;
                    token_start = false;
                }
                None if characters.peek() == Some(&'{') => {
                    current.push('@');
                    current.extend(characters.next());
                    hashtables += 1;
                    token_start = true;
                }
                None => {
                    current.push('@');
                    token_start = false;
                }
            },
            '\'' | '"' => {
                quote = Some(character);
                current.push(character);
                token_start = false;
            }
            '`' => {
                if characters
                    .next_if(|next| matches!(next, '\n' | '\r'))
                    .is_some()
                {
                    while characters
                        .next_if(|next| matches!(next, '\n' | '\r'))
                        .is_some()
                    {}
                } else {
                    // An escaped character is literal, so an escaped `;` or
                    // `|` stays inside its statement.
                    current.push('`');
                    current.extend(characters.next());
                    token_start = false;
                }
            }
            '#' if token_start => {
                while characters
                    .next_if(|next| !matches!(next, '\n' | '\r'))
                    .is_some()
                {}
            }
            // `<# … #>` comments out everything between its delimiters, across
            // as many lines as it spans, and does not nest.
            '<' if token_start && characters.peek() == Some(&'#') => {
                characters.next();
                let mut previous = None;
                let mut closed = false;
                for character in characters.by_ref() {
                    if previous == Some('#') && character == '>' {
                        closed = true;
                        break;
                    }
                    previous = Some(character);
                }
                if !closed {
                    return Err("PowerShell block comment is unterminated");
                }
            }
            // `||` chains pipelines conditionally, which is not modeled; the
            // word grammar refuses it.
            '|' if characters.peek() == Some(&'|') => {
                current.push('|');
                current.extend(characters.next());
                token_start = false;
            }
            '(' => {
                parentheses += 1;
                current.push(character);
                token_start = false;
            }
            ')' => {
                parentheses = parentheses.saturating_sub(1);
                current.push(character);
                token_start = false;
            }
            '}' if hashtables > 0 => {
                hashtables -= 1;
                current.push(character);
                token_start = false;
            }
            ';' | '|' | '\n' | '\r' if parentheses > 0 || hashtables > 0 => {
                current.push(character);
                token_start = true;
            }
            // Each element of a pipeline is a command of its own; what one
            // passes to the next adds input, not a different command.
            ';' | '|' | '\n' | '\r' => {
                statements.push((std::mem::take(&mut current), character == '|'));
                token_start = true;
            }
            character if character.is_whitespace() => {
                current.push(character);
                token_start = true;
            }
            character => {
                current.push(character);
                token_start = false;
            }
        }
    }
    if quote.is_some() {
        return Err("PowerShell quoted argument is unterminated");
    }
    statements.push((current, false));
    statements.retain(|(statement, _)| !statement.trim().is_empty());
    Ok(statements)
}

/// A here-string that opens right after an `@`: `@'`, a line break, the
/// value, a line break and `'@`, or the same with `"`. Returns the quoted
/// string of the same value and the source after the closing `@`. A value
/// that holds its own quote character has no such string and is left for the
/// word grammar to refuse.
fn here_string<'a>(
    after: &std::iter::Peekable<std::str::Chars<'a>>,
) -> Option<(String, std::iter::Peekable<std::str::Chars<'a>>)> {
    let mut rest = after.clone();
    let quote = rest.next_if(|next| matches!(next, '\'' | '"'))?;
    while rest
        .next_if(|next| matches!(next, ' ' | '\t' | '\r'))
        .is_some()
    {}
    rest.next_if_eq(&'\n')?;
    let mut value = String::new();
    loop {
        let character = rest.next()?;
        if character == quote {
            return None;
        }
        if character == '\n' && rest.next_if_eq(&quote).is_some() {
            rest.next_if_eq(&'@')?;
            break;
        }
        value.push(character);
    }
    let value = value.strip_suffix('\r').unwrap_or(&value);
    Some((format!("{quote}{value}{quote}"), rest))
}

/// The `environment.read` effects that supplied bytes to an expanded
/// PowerShell word, each with the byte range of the word's text it filled.
pub(super) type EnvironmentValueRanges = Vec<(std::ops::Range<usize>, u32)>;

/// One PowerShell argument word, with the quoting that decides whether it
/// expands variables or names a parameter.
#[derive(Clone)]
pub(crate) struct PsWord {
    pub(crate) text: String,
    pub(crate) quoted: bool,
    /// Whether the word starts with a quoted segment. `-Name:'value'` quotes
    /// only its value, so it still names a parameter.
    pub(crate) leading_quote: bool,
    pub(crate) expandable: bool,
    /// The elements of a comma collection; empty for a single value. A
    /// cmdlet binds each element as a value of its own, while a native
    /// program receives a list written with literal elements as one argument,
    /// the elements joined with commas (about_Parsing), which is the word's
    /// `text`: `rundll32 powrprof,SetSuspendState` passes
    /// `powrprof,SetSuspendState`. The lexer refuses an element that expands.
    pub(super) elements: Vec<String>,
    /// What the word holds where its text alone does not say, once its
    /// variables are expanded.
    pub(super) expansion: PsExpansion,
    /// Whether this word runs a nested statement list: `$()` always does,
    /// and a plain grouping expression does when its body holds a command
    /// or pipeline rather than only a value expression.
    pub(super) runs_nested_statements: bool,
    /// The `environment.read` effects whose values the word's expansion
    /// holds (`$env:NAME`, `$HOME`), so a command that prints the word or
    /// passes it on carries them.
    pub(super) environment_reads: Vec<u32>,
    /// Environment reads and the exact bytes they supplied to this word.
    pub(super) environment_value_ranges: EnvironmentValueRanges,
    /// Values a parent frontend had already expanded into this word.
    pub(super) source_value_producers: Vec<crate::flow::FlowRef>,
    /// Bytes of this word in the parsed statement source.
    pub(super) source_range: std::ops::Range<usize>,
    /// The entries of a hashtable literal, `@{ KEY = VALUE; ... }`, in the
    /// order written; empty for any other word. Such a word has no text and
    /// its expansion is `Unestablished`, so a reader that does not take a
    /// hashtable sees a value it does not know.
    pub(super) entries: Vec<PsDictionaryEntry>,
}

/// One `KEY = VALUE` entry of a hashtable literal.
#[derive(Clone)]
pub(crate) struct PsDictionaryEntry {
    pub(super) key: String,
    pub(super) value: PsWord,
}

/// The value of an expanded word where its text is not that value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) enum PsExpansion {
    /// The word's text is its value.
    #[default]
    Text,
    /// Exactly one of several texts: `$PROFILE` names the profile of
    /// whichever PowerShell host runs the source, Windows PowerShell or
    /// PowerShell 7, which the analysis does not know.
    OneOf(Vec<String>),
    /// A variable the analysis does not establish, alone: `$target` or a
    /// script argument `$args[0]`. Its value comes from the session or the
    /// script's caller, outside the call.
    Unestablished,
    /// The output of the command a subexpression runs, `(COMMAND)` or
    /// `$(COMMAND)`; the word's text is COMMAND.
    Subexpression,
}

impl PsWord {
    /// The values the word binds to a parameter.
    pub(crate) fn values(&self) -> Vec<String> {
        if self.elements.is_empty() {
            vec![self.text.clone()]
        } else {
            self.elements.clone()
        }
    }
}

/// One statement's command words and the files its redirections write.
#[derive(Default)]
pub(crate) struct PsStatement {
    pub(crate) words: Vec<PsWord>,
    pub(crate) redirections: Vec<PsRedirection>,
}

/// One redirection of a statement's output stream.
pub(crate) struct PsRedirection {
    /// `>>` adds to the file; `>` replaces it.
    pub(super) append: bool,
    /// The file the stream writes, or `None` where the operator merges the
    /// stream into another one instead (`2>&1`) or discards it (`2> $null`).
    pub(super) target: Option<PsWord>,
    /// Whether the success stream (`1`, the default, or `*`) no longer flows
    /// down the pipeline: `> FILE` and `1>&2` take it, while `2>&1` and
    /// `*>&1` only join other streams to it.
    pub(super) diverts_success: bool,
    /// Whether the stream goes to `$null`, which drops it.
    pub(super) discarded: bool,
}

impl PsRedirection {
    /// Whether the success stream no longer reaches the invocation's own
    /// output: a file or `$null` takes it. `1>&2` still prints it, on the
    /// error stream.
    pub(super) fn withholds_success(&self) -> bool {
        self.diverts_success && (self.target.is_some() || self.discarded)
    }
}

/// Split one statement into its words and redirections, refusing any expansion
/// or expression operator whose value the literal grammar cannot recover.
pub(crate) fn ps_statement_words(statement: &str) -> Result<PsStatement, &'static str> {
    statement_words(statement, false)
}

/// Split a command the frontend runs into its words and redirections, as
/// `ps_statement_words` does, where an argument may also be one whole
/// subexpression, `(COMMAND)` or `$(COMMAND)`, whose word holds the command
/// it runs (`PsExpansion::Subexpression`).
pub(super) fn ps_command_words(statement: &str) -> Result<PsStatement, &'static str> {
    statement_words(statement, true)
}

fn statement_words(statement: &str, subexpressions: bool) -> Result<PsStatement, &'static str> {
    let mut parsed = PsStatement::default();
    let mut rest = statement.trim();
    while !rest.is_empty() {
        let start = statement.len() - rest.len();
        if let Some((redirection, remainder)) = redirection(rest)? {
            parsed.redirections.push(redirection);
            rest = remainder.trim_start();
            continue;
        }
        if subexpressions && let Some((mut word, remainder)) = subexpression_word(rest) {
            word.source_range = start + word.source_range.start..start + word.source_range.end;
            parsed.words.push(word);
            rest = remainder.trim_start();
            continue;
        }
        let (mut word, remainder) = ps_word(rest)?;
        word.source_range = start + word.source_range.start..start + word.source_range.end;
        parsed.words.push(word);
        rest = remainder.trim_start();
    }
    // Only a web request reads a hashtable literal, as its `-Body` or
    // `-Headers`; any other command's stays an argument the grammar refuses.
    if parsed.words.iter().any(|word| !word.entries.is_empty())
        && !parsed
            .words
            .split_first()
            .is_some_and(|(head, _)| head.entries.is_empty() && super::runs_web_request(head))
    {
        return Err("PowerShell argument contains an expansion, comment, or expression operator");
    }
    Ok(parsed)
}

/// The text inside the bracket that opens `text`, and what follows its
/// matching close, skipping quoted strings. `None` where `text` does not
/// open with `open` or the bracket never closes.
pub(super) fn bracketed(text: &str, open: char, close: char) -> Option<(&str, &str)> {
    let rest = text.strip_prefix(open)?;
    let mut depth = 1;
    let mut quote = None;
    let mut escaped = false;
    for (index, character) in rest.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if let Some(opened) = quote {
            if character == opened {
                quote = None;
            }
            continue;
        }
        match character {
            '\'' | '"' => quote = Some(character),
            '`' => escaped = true,
            _ if character == open => depth += 1,
            _ if character == close => {
                depth -= 1;
                if depth == 0 {
                    return Some((&rest[..index], &rest[index + 1..]));
                }
            }
            _ => {}
        }
    }
    None
}

/// An argument that is one whole subexpression, `(COMMAND)` or
/// `$(COMMAND)`, ended by whitespace or the statement's end: its word holds
/// COMMAND. An empty one is left to `ps_word`, which drops it.
fn subexpression_word(rest: &str) -> Option<(PsWord, &str)> {
    let original_len = rest.len();
    let (inner, after) = leading_group(rest)?;
    let inner = inner.trim();
    (!inner.is_empty() && (after.is_empty() || after.starts_with(char::is_whitespace))).then(|| {
        (
            PsWord {
                text: inner.to_string(),
                quoted: false,
                leading_quote: false,
                expandable: false,
                elements: Vec::new(),
                expansion: PsExpansion::Subexpression,
                runs_nested_statements: rest.starts_with("$(") || group_runs_commands(inner),
                environment_reads: Vec::new(),
                environment_value_ranges: Vec::new(),
                source_value_producers: Vec::new(),
                source_range: 0..original_len - after.len(),
                entries: Vec::new(),
            },
            after,
        )
    })
}

/// The inside of `(...)` or `$(...)` and the text after the closing parenthesis.
pub(super) fn leading_group(expression: &str) -> Option<(&str, &str)> {
    bracketed(expression.strip_prefix('$').unwrap_or(expression), '(', ')')
}

/// The inside of a parenthesized group that encloses the whole expression.
pub(super) fn parenthesized(expression: &str) -> Option<&str> {
    let (inner, after) = leading_group(expression)?;
    after.trim().is_empty().then_some(inner)
}

/// The nested statement bodies PowerShell evaluates in `expression`, in
/// evaluation order: `$()`, unquoted `@()`, and grouping expressions whose
/// body holds a command or pipeline. A nested body belongs to its enclosing
/// body's walk, and a single-quoted spelling is literal text.
pub(super) fn evaluated_statement_bodies(expression: &str) -> Result<Vec<&str>, &'static str> {
    let mut bodies = Vec::new();
    let mut rest = expression;
    let mut quote = None;
    while !rest.is_empty() {
        let mut characters = rest.char_indices();
        let Some((index, character)) = characters.next() else {
            break;
        };
        if character == '`' && quote != Some('\'') {
            let skipped = characters
                .next()
                .map_or(character.len_utf8(), |(next, c)| next + c.len_utf8());
            rest = &rest[skipped..];
            continue;
        }
        if matches!(character, '\'' | '"') {
            match quote {
                Some(opened) if opened == character => quote = None,
                None => quote = Some(character),
                _ => {}
            }
            rest = &rest[character.len_utf8()..];
            continue;
        }
        let evaluates = rest.starts_with("$(") && quote != Some('\'')
            || rest.starts_with("@(") && quote.is_none();
        if evaluates {
            let grouped = &rest[1..];
            let Some((body, after)) = bracketed(grouped, '(', ')') else {
                return Err("PowerShell subexpression is unterminated");
            };
            bodies.push(body);
            rest = after;
            continue;
        }
        if character == '('
            && quote.is_none()
            && grouping_operator_at(expression, rest)
            && let Some((body, after)) = bracketed(rest, '(', ')')
            && group_runs_commands(body)
        {
            bodies.push(body);
            rest = after;
            continue;
        }
        rest = &rest[index + character.len_utf8()..];
    }
    Ok(bodies)
}

/// Whether `expression` is exactly one nested statement evaluation.
pub(super) fn whole_evaluated_statements(expression: &str) -> bool {
    let expression = expression.trim();
    let explicit = expression
        .strip_prefix(['$', '@'])
        .and_then(|rest| bracketed(rest, '(', ')'))
        .is_some_and(|(_, after)| after.trim().is_empty());
    explicit
        || bracketed(expression, '(', ')')
            .is_some_and(|(body, after)| after.trim().is_empty() && group_runs_commands(body))
}

/// Whether `rest` starts a grouping operator rather than the argument list
/// of a method or function name immediately before it.
fn grouping_operator_at(expression: &str, rest: &str) -> bool {
    let prefix = &expression[..expression.len() - rest.len()];
    prefix.chars().next_back().is_none_or(|before| {
        before.is_whitespace() || !before.is_ascii_alphanumeric() && before != '_'
    })
}

/// Whether a grouping expression contains a command or pipeline. PowerShell
/// enters statement mode for a bare name, while the value forms below stay
/// expressions; nested command groups and command-bearing assignments are
/// checked recursively.
fn group_runs_commands(group: &str) -> bool {
    ps_statements(group).is_ok_and(|statements| {
        statements
            .iter()
            .any(|(statement, _)| statement_runs_commands(statement))
    })
}

fn statement_runs_commands(statement: &str) -> bool {
    let statement = statement.trim();
    if statement.is_empty() {
        return false;
    }
    if let Some(assigned) = session_assignment_value(statement) {
        return group_runs_commands(assigned);
    }
    if let Some((body, after)) = bracketed(statement, '(', ')')
        && after.trim().is_empty()
    {
        return group_runs_commands(body);
    }
    let Some(first) = statement.chars().next() else {
        return false;
    };
    let starts_number = first.is_ascii_digit()
        || (first == '.'
            && statement
                .chars()
                .nth(1)
                .is_some_and(|next| next.is_ascii_digit()));
    !(matches!(first, '$' | '\'' | '"' | '[' | '{' | '@' | '+' | '-' | '!') || starts_number)
}

/// The right side of a simple session-variable assignment.
fn session_assignment_value(statement: &str) -> Option<&str> {
    let variable = statement.strip_prefix('$')?;
    let (PsVariable::Session, length) = ps_variable(variable)? else {
        return None;
    };
    let value = variable[length..].trim_start().strip_prefix('=')?;
    (!value.starts_with('=')).then(|| value.trim())
}

/// A redirection operator: a stream selector (`1`-`6`, or `*` for every
/// stream) that only counts where a token starts, `>` or `>>`, and then either
/// `&1`/`&2` or `$null` — which name no file — or the file the stream writes.
/// The operator also ends the word it runs into, so `Write-Output x>file`
/// redirects rather than naming a word `x>file`.
fn redirection(rest: &str) -> Result<Option<(PsRedirection, &str)>, &'static str> {
    let stream_selected = matches!(rest.as_bytes().first(), Some(b'*' | b'1'..=b'6'));
    let from_success = !stream_selected || matches!(rest.as_bytes()[0], b'*' | b'1');
    let Some(after) = rest[usize::from(stream_selected)..].strip_prefix('>') else {
        return Ok(None);
    };
    let (append, after) = match after.strip_prefix('>') {
        Some(after) => (true, after),
        None => (false, after),
    };
    if let Some(merged) = after.strip_prefix('&') {
        // Only `>&1` and `>&2` merge streams; `>>&` is not an operator.
        let Some(stream) = merged.strip_prefix(['1', '2']).filter(|_| !append) else {
            return Err("PowerShell redirection merges an unrecognized stream");
        };
        return Ok(Some((
            PsRedirection {
                append,
                target: None,
                diverts_success: from_success && !merged.starts_with('1'),
                discarded: false,
            },
            stream,
        )));
    }
    let after = after.trim_start();
    if after.is_empty() {
        return Err("PowerShell redirection names no file");
    }
    let (target, after) = ps_word(after)?;
    if !target.elements.is_empty() || !target.entries.is_empty() {
        return Err("PowerShell redirection names a collection");
    }
    let discarded = !target.quoted && target.text.eq_ignore_ascii_case("$null");
    Ok(Some((
        PsRedirection {
            append,
            target: (!discarded).then_some(target),
            diverts_success: from_success,
            discarded,
        },
        after,
    )))
}

/// One word. Segments that touch concatenate into one argument
/// (about_parsing), so `C:\Users\"test dir"` is a single word; the word ends
/// at whitespace or at the redirection operator that follows it. A word that
/// opens with a quoted string is the exception: it ends at the closing quote,
/// and what touches it is the next argument, so `"C:\"Users` is two words.
/// Elements joined by commas form one collection argument.
pub(super) fn ps_word(rest: &str) -> Result<(PsWord, &str), &'static str> {
    if rest.starts_with("@{") {
        return ps_dictionary(rest);
    }
    let original_len = rest.len();
    let mut text = String::new();
    let mut elements = Vec::new();
    let mut quoted = false;
    let mut expandable = false;
    // A single-quoted segment keeps its `$` literal, so a word that also has
    // an expandable segment cannot be expanded as one string.
    let mut literal_dollar = false;
    let leading_quote = rest.starts_with(['\'', '"']);
    let mut rest = rest;
    let mut first = true;
    loop {
        match rest.chars().next() {
            Some(quote @ ('\'' | '"')) => {
                let body = &rest[1..];
                let Some(end) = body.find(quote) else {
                    return Err("PowerShell quoted argument is unterminated");
                };
                let segment = &body[..end];
                if quote == '"' && segment.contains('`') {
                    return Err("PowerShell expandable string contains an escape");
                }
                rest = &body[end + 1..];
                if rest.starts_with(quote) {
                    // A doubled delimiter escapes the quote character itself.
                    return Err("PowerShell quoted argument escapes its delimiter");
                }
                text.push_str(segment);
                quoted = true;
                if segment.contains('$') {
                    if quote == '"' {
                        expandable = true;
                    } else {
                        literal_dollar = true;
                    }
                }
            }
            Some(',') if !first => {
                elements.push(std::mem::take(&mut text));
                rest = rest[1..].trim_start();
                if rest.is_empty() {
                    return Err("PowerShell collection has no element after its comma");
                }
                continue;
            }
            _ => {
                let end = rest
                    .find(|character: char| {
                        character.is_whitespace() || matches!(character, '>' | '\'' | '"' | ',')
                    })
                    .unwrap_or(rest.len());
                let segment = &rest[..end];
                // An initial at sign followed by a name splats a variable;
                // `@(` and `@{` begin expressions. Native tools also use
                // literal operands such as curl's `@.env`, which stay text.
                let expands_at = text.is_empty()
                    && segment.strip_prefix('@').is_some_and(|after| {
                        after.is_empty()
                            || after.starts_with(['(', '{'])
                            || after
                                .chars()
                                .next()
                                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                    });
                if segment.is_empty() || expands_at {
                    return Err(
                        "PowerShell argument contains an expansion, comment, or expression operator",
                    );
                }
                // An empty subexpression expands to nothing.
                let segment = &segment.replace("$()", "");
                let mut scan = segment.as_str();
                while let Some(index) = scan.find(['$', '`', '|', '&', '(', ')', '{', '}', '<']) {
                    let after = &scan[index + 1..];
                    let Some((_, length)) =
                        ps_variable(after).filter(|_| scan[index..].starts_with('$'))
                    else {
                        return Err(
                            "PowerShell argument contains an expansion, comment, or expression operator",
                        );
                    };
                    scan = &after[length..];
                }
                text.push_str(segment);
                expandable |= segment.contains('$');
                rest = &rest[end..];
            }
        }
        let opening_quote = first && quoted;
        first = false;
        if rest.is_empty()
            || rest.starts_with(char::is_whitespace)
            || rest.starts_with('>')
            || opening_quote && !rest.starts_with(',')
        {
            break;
        }
    }
    if literal_dollar && expandable {
        return Err("PowerShell argument concatenates a literal and an expandable dollar");
    }
    if !elements.is_empty() {
        if expandable {
            return Err("PowerShell collection element contains an expansion");
        }
        elements.push(std::mem::take(&mut text));
        text = elements.join(",");
    }
    Ok((
        PsWord {
            text,
            quoted,
            leading_quote,
            expandable,
            elements,
            expansion: PsExpansion::Text,
            runs_nested_statements: false,
            environment_reads: Vec::new(),
            environment_value_ranges: Vec::new(),
            source_value_producers: Vec::new(),
            source_range: 0..original_len - rest.len(),
            entries: Vec::new(),
        },
        rest,
    ))
}

pub(super) enum PsVariable<'a> {
    Home,
    Environment(&'a str),
    /// `$true` or `$false`.
    Boolean,
    /// `$null`, which binds no value.
    Null,
    /// `$PROFILE`, the automatic variable that names the current host's
    /// profile scripts (about_Profiles).
    Profile,
    /// A variable the script itself assigns. Its value is known only where
    /// the session recorded the assignment.
    Session,
}

/// Whether the suffix of a variable is a single literal array index.
pub(super) fn variable_index(suffix: &str) -> bool {
    suffix
        .strip_prefix('[')
        .and_then(|index| index.strip_suffix(']'))
        .is_some_and(|index| !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit()))
}

/// The variable named after a `$`, and how many bytes name it: `HOME`, an
/// environment variable `env:NAME`, `true` or `false`, `null`, `PROFILE`, or
/// a session variable, each optionally in braces. Any other drive-qualified
/// name is not read.
pub(super) fn ps_variable(text: &str) -> Option<(PsVariable<'_>, usize)> {
    let identifier = |text: &str| {
        text.find(|character: char| !character.is_ascii_alphanumeric() && character != '_')
            .unwrap_or(text.len())
    };
    let (name, length) = match text.strip_prefix('{') {
        Some(braced) => {
            let end = braced.find('}')?;
            (&braced[..end], end + 2)
        }
        None => {
            let mut end = identifier(text);
            if text[..end].eq_ignore_ascii_case("env") && text[end..].starts_with(':') {
                end += 1 + identifier(&text[end + 1..]);
            }
            (&text[..end], end)
        }
    };
    let found = match name.split_once(':') {
        Some((drive, name))
            if drive.eq_ignore_ascii_case("env")
                && !name.is_empty()
                && identifier(name) == name.len() =>
        {
            PsVariable::Environment(name)
        }
        Some(_) => return None,
        None if name.eq_ignore_ascii_case("HOME") => PsVariable::Home,
        None if name.eq_ignore_ascii_case("true") || name.eq_ignore_ascii_case("false") => {
            PsVariable::Boolean
        }
        None if name.eq_ignore_ascii_case("null") => PsVariable::Null,
        None if name.eq_ignore_ascii_case("PROFILE") => PsVariable::Profile,
        None if !name.is_empty() && identifier(name) == name.len() => PsVariable::Session,
        None => return None,
    };
    Some((found, length))
}

/// A hashtable literal word, `@{ KEY = VALUE; ... }` (about_Hash_Tables):
/// entries end at `;` or a line break, each KEY is a bare name or a quoted
/// string, and each VALUE is one word. A nested hashtable, a script block,
/// or a value that is not one word is refused.
fn ps_dictionary(rest: &str) -> Result<(PsWord, &str), &'static str> {
    const REFUSED: &str = "PowerShell hashtable literal is not modeled";
    let original_len = rest.len();
    let body = &rest[2..];
    let mut quote = None;
    let mut end = None;
    for (at, character) in body.char_indices() {
        match (quote, character) {
            (Some(open), character) if character == open => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(character),
            (None, '{') => return Err(REFUSED),
            (None, '}') => {
                end = Some(at);
                break;
            }
            _ => {}
        }
    }
    let end = end.ok_or("PowerShell hashtable literal is unterminated")?;
    let after = &body[end + 1..];
    if !(after.is_empty() || after.starts_with(char::is_whitespace) || after.starts_with('>')) {
        return Err(REFUSED);
    }
    let mut entries = Vec::new();
    let mut entry_text = String::new();
    let mut quote = None;
    let mut texts = Vec::new();
    for character in body[..end].chars() {
        match (quote, character) {
            (Some(open), character) if character == open => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(character),
            (None, ';' | '\n' | '\r') => {
                texts.push(std::mem::take(&mut entry_text));
                continue;
            }
            _ => {}
        }
        entry_text.push(character);
    }
    texts.push(entry_text);
    for text in texts
        .iter()
        .map(|text| text.trim())
        .filter(|text| !text.is_empty())
    {
        let (key, value) = text.split_once('=').ok_or(REFUSED)?;
        let key = key.trim();
        let key = match key.chars().next() {
            Some(open @ ('\'' | '"')) => key
                .strip_prefix(open)
                .and_then(|key| key.strip_suffix(open))
                .filter(|key| !key.contains(['$', '`', open]))
                .ok_or(REFUSED)?,
            _ if !key.is_empty()
                && key.chars().all(|character| {
                    character.is_ascii_alphanumeric() || matches!(character, '_' | '-')
                }) =>
            {
                key
            }
            _ => return Err(REFUSED),
        };
        let (value, left) = ps_word(value.trim())?;
        if !left.trim().is_empty() || !value.entries.is_empty() {
            return Err(REFUSED);
        }
        entries.push(PsDictionaryEntry {
            key: key.to_string(),
            value,
        });
    }
    let rest = after;
    Ok((
        PsWord {
            text: String::new(),
            quoted: false,
            leading_quote: false,
            expandable: false,
            elements: Vec::new(),
            expansion: PsExpansion::Unestablished,
            runs_nested_statements: false,
            environment_reads: Vec::new(),
            environment_value_ranges: Vec::new(),
            source_value_producers: Vec::new(),
            source_range: 0..original_len - rest.len(),
            entries,
        },
        rest,
    ))
}
