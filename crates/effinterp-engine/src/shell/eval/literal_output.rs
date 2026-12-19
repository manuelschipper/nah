//! Exact output for shell producers whose arguments are all literal.

use effinterp_proto::{PathPlatform, ResourceExpr};

use crate::models::{PrintedPathDelimiter, PrintedPaths, StdinValue};
use crate::word::{Word, WordPart};

use super::printed_pattern::{is_carryable_printed_pattern, is_plain_pattern_literal};

/// Builtins that never write to stdout, only a status: what a capture or a
/// pipe holds of them is nothing, whatever their arguments.
pub(super) fn prints_nothing(name: &str) -> bool {
    matches!(name, "[" | "test" | "true" | "false" | ":")
}

/// Render an exact stream shape when all unknown words carry the same PID.
pub(super) fn render_pid_words(
    name: Option<&str>,
    arguments: &[&Word],
    max_bytes: u64,
) -> Option<Word> {
    use effinterp_proto::ResourceExpr;
    let mut pid: Option<&ResourceExpr> = None;
    const OTHER: char = '\u{e001}';
    let arguments = arguments
        .iter()
        .map(|word| {
            word.parts
                .iter()
                .map(|part| match part {
                    WordPart::Literal(text) if !text.contains([SUPPLIED, OTHER]) => {
                        Some(text.clone())
                    }
                    WordPart::Value(value)
                        if value.background_launch().is_some()
                            && pid.is_none_or(|prior| prior == value) =>
                    {
                        pid = Some(value);
                        Some(SUPPLIED.to_string())
                    }
                    _ => None,
                })
                .collect::<Option<String>>()
        })
        .collect::<Option<Vec<_>>>()?;
    let pid = pid?;
    let render = |arguments: &[String]| {
        let words = arguments.iter().map(String::as_str).collect::<Vec<_>>();
        if name == Some("echo") {
            render_echo(&words, true).filter(|text| text.len() as u64 <= max_bytes)
        } else {
            render(name, &words, None, max_bytes)
        }
    };
    let output = render(&arguments)?;
    let other = render(
        &arguments
            .iter()
            .map(|arg| arg.replace(SUPPLIED, &OTHER.to_string()))
            .collect::<Vec<_>>(),
    )?;
    // Literal escapes can print the marker too. Only fragments that move
    // with the argument establish the actual output slot.
    if !output.split(SUPPLIED).eq(other.split(OTHER)) {
        return None;
    }
    let mut parts = Vec::new();
    for (index, text) in output.split(SUPPLIED).enumerate() {
        if index != 0 {
            parts.push(WordPart::Value(pid.clone()));
        }
        if !text.is_empty() {
            parts.push(WordPart::Literal(text.to_owned()));
        }
    }
    Some(Word::new(parts))
}

enum PatternArg<'a> {
    Literal(&'a str),
    Glob(String),
}

/// Collapse a `Word` carrying at least one `WordPart::Glob` and only plain
/// literal pieces (such as `[Literal("/home/me"), Glob("/*")]` from `~/*` in
/// `eval_simple_command`) into one carryable glob pattern string.
fn carryable_glob_word(word: &Word, platform: PathPlatform) -> Option<String> {
    let mut combined = String::new();
    let mut has_glob = false;
    for part in &word.parts {
        match part {
            WordPart::Literal(text) => {
                if !is_plain_pattern_literal(text, platform) {
                    return None;
                }
                combined.push_str(&crate::paths::escape_fs_glob_path(text));
            }
            WordPart::Glob(pattern) => {
                has_glob = true;
                combined.push_str(pattern);
            }
            _ => return None,
        }
    }
    let combined = crate::paths::shell_glob_path(&combined, platform).into_owned();
    (has_glob && is_carryable_printed_pattern(&combined)).then_some(combined)
}

fn parse_pattern_arguments<'a>(
    arguments: &[&'a Word],
    platform: PathPlatform,
) -> Option<Vec<PatternArg<'a>>> {
    let mut parsed = Vec::with_capacity(arguments.len());
    let mut has_glob = false;
    for word in arguments {
        if let Some(text) = word.as_literal() {
            if text.contains('\0') {
                return None;
            }
            parsed.push(PatternArg::Literal(text));
        } else if let Some(pattern) = carryable_glob_word(word, platform) {
            has_glob = true;
            parsed.push(PatternArg::Glob(pattern));
        } else {
            return None;
        }
    }
    has_glob.then_some(parsed)
}

fn is_gnu_echo_option(arg: &str) -> bool {
    arg.len() > 1
        && arg.starts_with('-')
        && arg[1..]
            .chars()
            .all(|option| matches!(option, 'n' | 'e' | 'E'))
}

/// Whether a carryable glob in `echo`'s first non-option operand position could
/// expand to an `echo` option (`-[neE]+`, or `--help`/`--version` for an
/// external `/bin/echo`), which would suppress output or enable `-e` escapes.
fn glob_may_match_echo_option(glob: &str, is_twin: bool) -> bool {
    let Some(first) = glob.chars().next() else {
        return true;
    };
    if !matches!(first, '-' | '*' | '?' | '[') {
        return false;
    }
    #[derive(Clone, Copy)]
    enum BracketState {
        Outside,
        Start,
        AfterNegation,
        Inside,
    }
    let mut bracket = BracketState::Outside;
    let mut has_non_short_opt_char = false;
    let mut has_non_twin_opt_char = false;
    for ch in glob.chars() {
        match bracket {
            BracketState::Outside => match ch {
                '[' => bracket = BracketState::Start,
                '*' | '?' | '-' | 'n' | 'e' | 'E' => {}
                'h' | 'l' | 'p' | 'v' | 'r' | 's' | 'i' | 'o' => {
                    has_non_short_opt_char = true;
                }
                _ => {
                    has_non_short_opt_char = true;
                    has_non_twin_opt_char = true;
                }
            },
            BracketState::Start => {
                bracket = if matches!(ch, '!' | '^') {
                    BracketState::AfterNegation
                } else {
                    BracketState::Inside
                };
            }
            BracketState::AfterNegation => {
                bracket = BracketState::Inside;
            }
            BracketState::Inside => {
                if ch == ']' {
                    bracket = BracketState::Outside;
                }
            }
        }
    }
    if is_twin {
        !has_non_twin_opt_char
    } else {
        !has_non_short_opt_char
    }
}

/// Parse `echo` options over pattern arguments, returning `(newline, operands)`
/// or `None` when escape decoding is enabled, an external `echo` receives
/// ambiguous options/backslashes, or the first operand glob could match an option.
fn parse_echo_pattern_operands<'a, 'b>(
    parsed: &'b [PatternArg<'a>],
    is_twin: bool,
) -> Option<(bool, &'b [PatternArg<'a>])> {
    let (newline, words) = if is_twin {
        if matches!(parsed, [PatternArg::Literal("--help" | "--version")]) {
            return None;
        }
        let (newline, rest) = match parsed {
            [PatternArg::Literal("-n"), rest @ ..] => (false, rest),
            rest => (true, rest),
        };
        if matches!(rest.first(), Some(PatternArg::Literal(w)) if is_gnu_echo_option(w))
            || rest
                .iter()
                .any(|arg| matches!(arg, PatternArg::Literal(w) if w.contains('\\')))
        {
            return None;
        }
        (newline, rest)
    } else {
        let mut newline = true;
        let mut escapes = false;
        let mut offset = 0;
        while let Some(PatternArg::Literal(arg)) = parsed.get(offset)
            && is_gnu_echo_option(arg)
        {
            for option in arg[1..].chars() {
                match option {
                    'n' => newline = false,
                    'e' => escapes = true,
                    'E' => escapes = false,
                    _ => unreachable!(),
                }
            }
            offset += 1;
        }
        if escapes {
            return None;
        }
        (newline, &parsed[offset..])
    };
    match words.first() {
        None => return None,
        Some(PatternArg::Glob(glob)) if glob_may_match_echo_option(glob, is_twin) => return None,
        _ => {}
    }
    Some((newline, words))
}

/// Output of `echo`, `printf`, or pass-through `cat` when at least one
/// argument is a pathname-expansion pattern (`WordPart::Glob`), carrying each
/// pattern as [`ResourceExpr::printed_pattern`] so a shell running the output
/// or an unquoted capture/variable under default IFS can judge the pattern's
/// reach while quoted or non-default-IFS consumers keep it opaque.
pub(super) fn render_pattern_words(
    name: Option<&str>,
    arguments: &[&Word],
    stdin: Option<&Word>,
    cwd: Option<&str>,
    platform: PathPlatform,
    max_bytes: u64,
) -> Option<Word> {
    let raw_name = name?;
    let utility = system_twin(raw_name).unwrap_or(raw_name);
    if utility == "cat" && arguments.is_empty() {
        let stdin = stdin?;
        if word_has_only_literal_and_printed_patterns(stdin) {
            return Some(stdin.clone());
        }
        return None;
    }
    let parsed = parse_pattern_arguments(arguments, platform)?;
    let make_pattern = |glob: &str| {
        WordPart::Value(ResourceExpr::printed_pattern(
            glob.to_owned(),
            cwd.map(str::to_owned),
        ))
    };
    let mut parts = Vec::new();
    let mut total_bytes: u64 = 0;
    let push_lit = |parts: &mut Vec<WordPart>, total_bytes: &mut u64, text: &str| -> Option<()> {
        if text.is_empty() {
            return Some(());
        }
        *total_bytes = total_bytes.saturating_add(text.len() as u64);
        if *total_bytes > max_bytes {
            return None;
        }
        parts.push(WordPart::Literal(text.to_owned()));
        Some(())
    };
    let push_glob = |parts: &mut Vec<WordPart>, total_bytes: &mut u64, glob: &str| -> Option<()> {
        *total_bytes = total_bytes.saturating_add(glob.len() as u64);
        if *total_bytes > max_bytes {
            return None;
        }
        parts.push(make_pattern(glob));
        Some(())
    };
    let is_twin = system_twin(raw_name).is_some();
    match utility {
        "echo" => {
            let (newline, words) = parse_echo_pattern_operands(&parsed, is_twin)?;
            for (index, arg) in words.iter().enumerate() {
                if index > 0 {
                    push_lit(&mut parts, &mut total_bytes, " ")?;
                }
                match arg {
                    PatternArg::Literal(text) => push_lit(&mut parts, &mut total_bytes, text)?,
                    PatternArg::Glob(glob) => push_glob(&mut parts, &mut total_bytes, glob)?,
                }
            }
            if newline {
                push_lit(&mut parts, &mut total_bytes, "\n")?;
            }
            Some(Word::new(parts))
        }
        "printf" => {
            if is_twin
                && matches!(
                    parsed.as_slice(),
                    [PatternArg::Literal("--help" | "--version")]
                )
            {
                return None;
            }
            let (separated, rest) = match parsed.as_slice() {
                [PatternArg::Literal("--"), rest @ ..] => (true, rest),
                rest => (false, rest),
            };
            let [PatternArg::Literal(format), values @ ..] = rest else {
                return None;
            };
            if !separated && format.starts_with('-')
                || is_twin && !shared_printf_escapes(format)
                || values.is_empty()
            {
                return None;
            }
            let (prefix, suffix) = single_percent_s_format(format, false)?;
            let is_hspace = |c: char| matches!(c, ' ' | '\t');
            let word_sep = prefix.chars().all(is_hspace)
                && suffix.chars().all(is_hspace)
                && (!prefix.is_empty() || !suffix.is_empty());
            let cmd_sep = suffix.trim_end_matches(is_hspace).ends_with(['\n', ';']);
            if !word_sep && !cmd_sep {
                return None;
            }
            for arg in values {
                push_lit(&mut parts, &mut total_bytes, &prefix)?;
                match arg {
                    PatternArg::Literal(text) => push_lit(&mut parts, &mut total_bytes, text)?,
                    PatternArg::Glob(glob) => push_glob(&mut parts, &mut total_bytes, glob)?,
                }
                push_lit(&mut parts, &mut total_bytes, &suffix)?;
            }
            Some(Word::new(parts))
        }
        _ => None,
    }
}

/// Output of `echo`, `printf`, or argumentless `cat` as [`PrintedPaths`] for
/// pipe consumers (`xargs`, `grep`, `while read`), preserving whether the
/// stream separates items by NUL (`printf '%s\0'`), one per line (`printf '%s\n'`),
/// or whitespace (`echo`, `printf '%s '`, `printf '%s\t'`).
pub(super) fn render_printed_paths(
    name: Option<&str>,
    arguments: &[&Word],
    stdin: Option<&StdinValue>,
    platform: PathPlatform,
    max_bytes: u64,
) -> Option<PrintedPaths> {
    let raw_name = name?;
    let utility = system_twin(raw_name).unwrap_or(raw_name);
    if utility == "cat" && arguments.is_empty() {
        return stdin?.paths.clone();
    }
    let parsed = parse_pattern_arguments(arguments, platform)?;
    let is_twin = system_twin(raw_name).is_some();
    let (delimiter, operands) = match utility {
        "echo" => {
            let (_, words) = parse_echo_pattern_operands(&parsed, is_twin)?;
            (PrintedPathDelimiter::Whitespace, words)
        }
        "printf" => {
            if is_twin
                && matches!(
                    parsed.as_slice(),
                    [PatternArg::Literal("--help" | "--version")]
                )
            {
                return None;
            }
            let (separated, rest) = match parsed.as_slice() {
                [PatternArg::Literal("--"), rest @ ..] => (true, rest),
                rest => (false, rest),
            };
            let [PatternArg::Literal(format), values @ ..] = rest else {
                return None;
            };
            if !separated && format.starts_with('-')
                || is_twin && !shared_printf_escapes(format)
                || values.is_empty()
            {
                return None;
            }
            let (prefix, suffix) = single_percent_s_format(format, true)?;
            let delimiter = if prefix.is_empty() && suffix == "\0" {
                PrintedPathDelimiter::Nul
            } else if prefix.is_empty() && suffix == "\n" {
                PrintedPathDelimiter::Newline
            } else if prefix.chars().all(|c| matches!(c, ' ' | '\t' | '\n'))
                && suffix.chars().all(|c| matches!(c, ' ' | '\t' | '\n'))
                && (!prefix.is_empty() || !suffix.is_empty())
            {
                PrintedPathDelimiter::Whitespace
            } else {
                return None;
            };
            (delimiter, values)
        }
        _ => return None,
    };
    let mut paths = Vec::with_capacity(operands.len());
    let mut total_bytes: u64 = 0;
    for arg in operands {
        match arg {
            PatternArg::Literal(text) => {
                // Non-NUL xargs splits on whitespace and parses quotes/backslashes,
                // so a literal carrying them cannot certify adjacent items' boundaries.
                if delimiter != PrintedPathDelimiter::Nul
                    && (text.is_empty()
                        || text
                            .chars()
                            .any(|c| c.is_whitespace() || matches!(c, '\'' | '"' | '\\')))
                {
                    return None;
                }
                total_bytes = total_bytes.saturating_add(text.len() as u64);
                if total_bytes > max_bytes {
                    return None;
                }
                paths.push(Word::literal(*text));
            }
            PatternArg::Glob(glob) => {
                total_bytes = total_bytes.saturating_add(glob.len() as u64);
                if total_bytes > max_bytes {
                    return None;
                }
                paths.push(Word::new(vec![WordPart::Glob(glob.clone())]));
            }
        }
    }
    Some(PrintedPaths {
        paths,
        delimiter,
        condition: None,
        under: None,
        filtered: false,
    })
}

fn word_has_only_literal_and_printed_patterns(word: &Word) -> bool {
    let mut has_pattern = false;
    fn check_expr(expr: &ResourceExpr, has_pattern: &mut bool) -> bool {
        match expr {
            ResourceExpr::Literal { value } => !value.contains('\0'),
            ResourceExpr::Join { parts } => parts.iter().all(|part| check_expr(part, has_pattern)),
            expr if expr.printed_pattern_parts().is_some() => {
                *has_pattern = true;
                true
            }
            _ => false,
        }
    }
    let ok = word.parts.iter().all(|part| match part {
        WordPart::Literal(text) => !text.contains('\0'),
        WordPart::Value(expr) => check_expr(expr, &mut has_pattern),
        _ => false,
    });
    ok && has_pattern
}

/// Split a printf format containing exactly one plain `%s` conversion into its
/// decoded literal prefix and suffix. Rejects `%b`, `%c`, or multiple
/// conversions where a multi-match glob would recycle into different slots.
fn single_percent_s_format(format: &str, allow_nul: bool) -> Option<(String, String)> {
    let mut chars = format.chars().peekable();
    let mut prefix = String::new();
    let mut suffix = String::new();
    let mut seen_s = false;
    while let Some(character) = chars.next() {
        let target = if seen_s { &mut suffix } else { &mut prefix };
        match character {
            '%' => match chars.next()? {
                '%' => target.push('%'),
                's' if !seen_s => seen_s = true,
                _ => return None,
            },
            '\\' => {
                let decoded = decode_escape(&mut chars, PrintfEscapeContext::Format)?;
                if decoded == '\0' && !allow_nul {
                    return None;
                }
                target.push(decoded);
            }
            '\0' => return None,
            character => target.push(character),
        }
    }
    seen_s.then_some((prefix, suffix))
}

/// Stands in an argument for text the shell supplies at run time, so that
/// `render_words` can find where that text lands in the output.
const SUPPLIED: char = '\u{e000}';

/// `render` for `echo` and `printf` arguments that may hold text the shell
/// supplies at run time (`printf '{"sha":"%s"}' "$(git rev-parse HEAD)"`):
/// the output keeps each such text as an unknown part between the literal
/// text around it. An output whose literal text depends on the supplied text
/// (an option word, a printf format, text whose escapes are decoded) is not
/// recovered.
pub(super) fn render_words(
    name: Option<&str>,
    arguments: &[&Word],
    stdin: Option<&str>,
    max_bytes: u64,
) -> Option<Word> {
    let arguments = supplied_texts(arguments)?;
    let arguments = arguments.iter().map(String::as_str).collect::<Vec<_>>();
    let output = render(name, &arguments, stdin, max_bytes)?;
    let mut parts = Vec::new();
    for (index, literal) in output.split(SUPPLIED).enumerate() {
        if index > 0 {
            parts.push(WordPart::Unknown);
        }
        if !literal.is_empty() {
            parts.push(WordPart::Literal(literal.to_string()));
        }
    }
    Some(Word::new(parts))
}

/// Each argument's text, with `SUPPLIED` standing for each part the shell
/// supplies at run time.
fn supplied_texts(arguments: &[&Word]) -> Option<Vec<String>> {
    arguments
        .iter()
        .map(|word| {
            word.parts
                .iter()
                .map(|part| match part {
                    WordPart::Literal(text) if !text.contains(SUPPLIED) => Some(text.clone()),
                    // A pattern may expand to several words.
                    WordPart::Literal(_) | WordPart::Glob(_) => None,
                    _ => Some(SUPPLIED.to_string()),
                })
                .collect::<Option<String>>()
        })
        .collect()
}

/// `render_words` for a `printf` whose last argument is unquoted, so the
/// shell may make it no word or several, and whose first word fills the
/// format's last conversion (`printf '{"sha":"%s","force":true}' $(git
/// rev-parse HEAD)`); `fixed` holds the arguments before it. No word writes
/// one pass with an empty value, and each further word repeats the format, so
/// every output starts with the first pass up to that conversion and ends
/// with the format's text after it. The output keeps those two texts around
/// one unknown part; it is not the exact output.
pub(super) fn render_printf_open_tail(
    name: Option<&str>,
    fixed: &[&Word],
    max_bytes: u64,
) -> Option<Word> {
    if !name.is_some_and(|name| name == "printf" || system_twin(name) == Some("printf")) {
        return None;
    }
    let tail = Word::new(vec![WordPart::Unknown]);
    let arguments = fixed.iter().copied().chain([&tail]).collect::<Vec<_>>();
    let texts = supplied_texts(&arguments)?;
    let (format, values) = match texts.as_slice() {
        [separator, format, values @ ..] if separator == "--" => (format, values),
        [format, values @ ..] => (format, values),
        [] => return None,
    };
    tail_fills_last_conversion(format, values.len())
        .then(|| render_words(name, &arguments, None, max_bytes))
        .flatten()
}

/// Whether a printf format's last conversion is a `%s` that the last of
/// `values` arguments fills. A `%b` anywhere is refused: a later pass may hand
/// it a word whose `\c` ends the output before the format's closing text.
fn tail_fills_last_conversion(format: &str, values: usize) -> bool {
    let mut chars = format.chars();
    let mut conversions = 0;
    let mut last = None;
    while let Some(character) = chars.next() {
        match character {
            '\\' => {
                chars.next();
            }
            '%' => match chars.next() {
                Some('%') => {}
                Some(conversion @ ('s' | 'c')) => {
                    conversions += 1;
                    last = Some(conversion);
                }
                _ => return false,
            },
            _ => {}
        }
    }
    conversions == values && last == Some('s')
}

pub(super) fn render(
    name: Option<&str>,
    arguments: &[&str],
    stdin: Option<&str>,
    max_bytes: u64,
) -> Option<String> {
    let utility = name.map(crate::models::utility_base);
    let output = match (utility, arguments) {
        (Some("echo"), arguments) => render_echo(arguments, false),
        (Some("printf"), arguments) => {
            render_printf_arguments(arguments, max_bytes, name != utility)
        }
        (Some("cat"), []) => stdin.map(str::to_owned),
        // Reversing characters beyond ASCII depends on the locale.
        (Some("rev"), []) => stdin.filter(|text| text.is_ascii()).map(|text| {
            text.split_inclusive('\n')
                .map(|line| match line.strip_suffix('\n') {
                    Some(line) => line.chars().rev().chain(['\n']).collect::<String>(),
                    None => line.chars().rev().collect(),
                })
                .collect()
        }),
        (Some("tr"), [from, to]) => stdin.and_then(|text| translate(from, to, text)),
        (Some(path), arguments) => render_system_twin(path, arguments, stdin, max_bytes),
        _ => None,
    }?;
    // NUL bytes stay: a pipe carries them to consumers like `xargs -0`.
    // Callers that turn the output into shell words or source text refuse it.
    ((output.len() as u64) <= max_bytes).then_some(output)
}

/// `tr SET1 SET2` over ASCII text, for sets GNU and BSD read alike: plain
/// characters and ascending `a-z` ranges, no escapes, classes or options,
/// each character of SET1 once, and SET2 no shorter than SET1.
fn translate(from: &str, to: &str, text: &str) -> Option<String> {
    let from = tr_set(from)?;
    let to = tr_set(to)?;
    if to.len() < from.len()
        || from
            .iter()
            .enumerate()
            .any(|(index, ch)| from[..index].contains(ch))
        || !text.is_ascii()
    {
        return None;
    }
    Some(
        text.chars()
            .map(|ch| {
                from.iter()
                    .position(|&c| c == ch)
                    .map_or(ch, |index| to[index])
            })
            .collect(),
    )
}

fn tr_set(set: &str) -> Option<Vec<char>> {
    if set.is_empty() || set.starts_with('-') || !set.is_ascii() || set.contains(['\\', '[', ']']) {
        return None;
    }
    let chars = set.chars().collect::<Vec<_>>();
    let mut expanded = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        if chars.get(index + 1) == Some(&'-') && index + 2 < chars.len() {
            let (start, end) = (chars[index], chars[index + 2]);
            if start > end {
                return None;
            }
            expanded.extend(start..=end);
            index += 3;
        } else {
            expanded.push(chars[index]);
            index += 1;
        }
    }
    Some(expanded)
}

/// The program a standard system directory spelling of `echo`, `printf`, or
/// `cat` names: `/usr/bin/printf` is the external twin of the builtin.
pub(super) fn system_twin(path: &str) -> Option<&str> {
    ["/bin/", "/usr/bin/", "/sbin/", "/usr/sbin/"]
        .iter()
        .find_map(|dir| path.strip_prefix(dir))
        .filter(|program| matches!(*program, "echo" | "printf" | "cat"))
}

/// Output of an external twin with literal arguments, where GNU and BSD agree
/// with the builtin. GNU prints usage for a lone `--help` or `--version`. BSD
/// `echo` takes only one leading `-n`, prints a later option word such as `-e`
/// literally, and stops output at `\c`; GNU reads those as options and plain
/// text, so such spellings stay unknown.
fn render_system_twin(
    path: &str,
    arguments: &[&str],
    stdin: Option<&str>,
    max_bytes: u64,
) -> Option<String> {
    if matches!(arguments, ["--help" | "--version"]) {
        return None;
    }
    match system_twin(path)? {
        "printf" => render_printf_arguments(arguments, max_bytes, true),
        "cat" if arguments.is_empty() => stdin.map(str::to_owned),
        "echo" => {
            let (newline, words) = match arguments {
                ["-n", words @ ..] => (false, words),
                words => (true, words),
            };
            let gnu_option = |word: &&str| {
                word.len() > 1
                    && word.starts_with('-')
                    && word[1..]
                        .chars()
                        .all(|option| matches!(option, 'n' | 'e' | 'E'))
            };
            if words.first().is_some_and(gnu_option)
                || words.iter().any(|word| word.contains('\\'))
                || words.first().is_some_and(|word| word.starts_with(SUPPLIED))
            {
                return None;
            }
            let mut output = words.join(" ");
            if newline {
                output.push('\n');
            }
            Some(output)
        }
        _ => None,
    }
}

/// Whether every escape in a printf format or `%b` argument is one GNU and BSD
/// printf decode alike: BSD has no `\x`, `\u`, or `\U`, and after `\0` one
/// reads three more octal digits where the other reads two. `%s` copies its
/// argument verbatim in both, so it needs no check.
fn shared_printf_escapes(text: &str) -> bool {
    let mut chars = text.chars().peekable();
    while let Some(character) = chars.next() {
        if character != '\\' {
            continue;
        }
        match chars.next() {
            Some('a' | 'b' | 'f' | 'n' | 'r' | 't' | 'v' | '\\' | '1'..='7') => {}
            Some('0') => {
                let mut digits = 0;
                while chars.next_if(|digit| digit.is_digit(8)).is_some() {
                    digits += 1;
                }
                if digits > 2 {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

fn render_echo(arguments: &[&str], supplied_is_pid: bool) -> Option<String> {
    let mut newline = true;
    let mut escapes = false;
    let mut offset = 0;
    while let Some(argument) = arguments.get(offset)
        && argument.len() > 1
        && argument.starts_with('-')
        && argument[1..]
            .chars()
            .all(|option| matches!(option, 'n' | 'e' | 'E'))
    {
        for option in argument[1..].chars() {
            match option {
                'n' => newline = false,
                'e' => escapes = true,
                'E' => escapes = false,
                _ => unreachable!(),
            }
        }
        offset += 1;
    }
    let text = arguments[offset..].join(" ");
    // Supplied text in option position may be an option, and its escapes
    // (`\c` ends the output) are not known.
    if !supplied_is_pid && text.starts_with(SUPPLIED) || escapes && text.contains(SUPPLIED) {
        return None;
    }
    let mut output = String::new();
    let mut ended = false;
    if escapes {
        ended = decode_escaped_text(&text, &mut output)?;
    } else {
        output.push_str(&text);
    }
    if newline && !ended {
        output.push('\n');
    }
    Some(output)
}

/// `shared` limits the interpreted escapes to those GNU and BSD printf share,
/// for the external twin; the builtin decodes Bash's full set.
fn render_printf_arguments(arguments: &[&str], max_bytes: u64, shared: bool) -> Option<String> {
    // After `--` a format may start with `-`: `printf -- --hard` prints
    // `--hard`; without it, such a word is an option.
    let (separated, arguments) = match arguments {
        ["--", arguments @ ..] => (true, arguments),
        arguments => (false, arguments),
    };
    let [format, arguments @ ..] = arguments else {
        return None;
    };
    if !separated && format.starts_with('-')
        || format.contains(SUPPLIED)
        || shared && !shared_printf_escapes(format)
    {
        return None;
    }
    render_printf(format, arguments, max_bytes, shared)
}

fn render_printf(format: &str, arguments: &[&str], max_bytes: u64, shared: bool) -> Option<String> {
    let mut output = String::new();
    let mut offset = 0;
    loop {
        let (consumed, ended) =
            render_printf_once(format, &arguments[offset..], &mut output, shared)?;
        if output.len() as u64 > max_bytes {
            return None;
        }
        if ended || consumed == 0 || offset + consumed >= arguments.len() {
            return Some(output);
        }
        offset += consumed;
    }
}

/// One pass over the format: the arguments it consumed, and whether a `%b`
/// argument's `\c` ended all output.
fn render_printf_once(
    format: &str,
    arguments: &[&str],
    output: &mut String,
    shared: bool,
) -> Option<(usize, bool)> {
    let mut chars = format.chars().peekable();
    let mut consumed = 0;
    while let Some(character) = chars.next() {
        match character {
            '%' => match chars.next()? {
                '%' => output.push('%'),
                's' => {
                    output.push_str(arguments.get(consumed).copied().unwrap_or(""));
                    consumed += 1;
                }
                // The first character, verbatim. Bash writes a whole multibyte
                // character where other printfs write one byte, so only ASCII is exact.
                // An empty or missing argument writes a NUL byte in Bash 5 and
                // nothing in Bash 3.2, so its output is unknown.
                'c' => {
                    let first = arguments.get(consumed)?.chars().next()?;
                    if !first.is_ascii() {
                        return None;
                    }
                    output.push(first);
                    consumed += 1;
                }
                'b' => {
                    let argument = arguments.get(consumed).copied().unwrap_or("");
                    if argument.contains(SUPPLIED) || shared && !shared_printf_escapes(argument) {
                        return None;
                    }
                    consumed += 1;
                    if decode_escaped_text(argument, output)? {
                        return Some((consumed, true));
                    }
                }
                _ => return None,
            },
            '\\' => output.push(decode_escape(&mut chars, PrintfEscapeContext::Format)?),
            character => output.push(character),
        }
    }
    Some((consumed, false))
}

/// Whether a `\c` ended the output: in `echo -e` text and a printf `%b`
/// argument, Bash and BSD printf write nothing after it.
fn decode_escaped_text(input: &str, output: &mut String) -> Option<bool> {
    let mut chars = input.chars().peekable();
    while let Some(character) = chars.next() {
        match character {
            '\\' if chars.next_if_eq(&'c').is_some() => return Some(true),
            '\\' => output.push(decode_escape(&mut chars, PrintfEscapeContext::PercentB)?),
            character => output.push(character),
        }
    }
    Some(false)
}

#[derive(Clone, Copy)]
enum PrintfEscapeContext {
    Format,
    PercentB,
}

fn decode_escape(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    context: PrintfEscapeContext,
) -> Option<char> {
    let escape = chars.next()?;
    Some(match escape {
        'a' => '\u{7}',
        'b' => '\u{8}',
        'e' | 'E' => '\u{1b}',
        'f' => '\u{c}',
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        'v' => '\u{b}',
        '0' => {
            if matches!(context, PrintfEscapeContext::Format) {
                decode_octal_byte(chars, 0, 2)?
            } else {
                decode_octal_byte(chars, 0, 3)?
            }
        }
        '1'..='7' => decode_octal_byte(chars, escape.to_digit(8)?, 2)?,
        'x' => decode_ascii_byte(decode_digits(chars, 16, 1, 2)?)?,
        'u' => char::from_u32(decode_ascii_digits(chars, 4)?)?,
        'U' => char::from_u32(decode_ascii_digits(chars, 8)?)?,
        '\\' => '\\',
        '\'' | '"' if matches!(context, PrintfEscapeContext::Format) => escape,
        _ => return None,
    })
}

fn decode_octal_byte(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    mut value: u32,
    remaining: usize,
) -> Option<char> {
    for _ in 0..remaining {
        let Some(digit) = chars.peek().and_then(|character| character.to_digit(8)) else {
            break;
        };
        chars.next();
        value = value * 8 + digit;
    }
    decode_ascii_byte(value)
}

fn decode_ascii_byte(value: u32) -> Option<char> {
    let byte = (value & 0xff) as u8;
    byte.is_ascii().then(|| char::from(byte))
}

fn decode_digits(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    radix: u32,
    minimum: usize,
    maximum: usize,
) -> Option<u32> {
    let mut value = 0;
    let mut consumed = 0;
    while consumed < maximum {
        let Some(digit) = chars.peek().and_then(|character| character.to_digit(radix)) else {
            break;
        };
        chars.next();
        value = value * radix + digit;
        consumed += 1;
    }
    (consumed >= minimum).then_some(value)
}

fn decode_ascii_digits(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    width: usize,
) -> Option<u32> {
    let value = decode_digits(chars, 16, width, width)?;
    (value <= 0x7f).then_some(value)
}
