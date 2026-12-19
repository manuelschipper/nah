use crate::PathPlatform;

/// Filesystem glob syntax failures and deterministic matching budget exhaustion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GlobError {
    InvalidPattern,
    Limit,
}

#[derive(Debug)]
enum Token {
    Literal(char),
    Star,
    Any,
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
        classes: Vec<NamedClass>,
    },
}

/// A POSIX character class (`[:alpha:]`) inside a bracket expression. A
/// member outside ASCII is classified as a UTF-8 locale would, by its Unicode
/// properties.
#[derive(Debug, Clone, Copy)]
enum NamedClass {
    Alnum,
    Alpha,
    Blank,
    Cntrl,
    Digit,
    Graph,
    Lower,
    Print,
    Punct,
    Space,
    Upper,
    Word,
    Xdigit,
}

impl NamedClass {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "alnum" => Self::Alnum,
            "alpha" => Self::Alpha,
            "blank" => Self::Blank,
            "cntrl" => Self::Cntrl,
            "digit" => Self::Digit,
            "graph" => Self::Graph,
            "lower" => Self::Lower,
            "print" => Self::Print,
            "punct" => Self::Punct,
            "space" => Self::Space,
            "upper" => Self::Upper,
            "word" => Self::Word,
            "xdigit" => Self::Xdigit,
            _ => return None,
        })
    }

    fn contains(self, c: char) -> bool {
        match self {
            Self::Alnum => c.is_alphanumeric(),
            Self::Alpha => c.is_alphabetic(),
            Self::Blank => matches!(c, ' ' | '\t'),
            Self::Cntrl => c.is_control(),
            Self::Digit => c.is_ascii_digit(),
            Self::Graph => !c.is_whitespace() && !c.is_control(),
            Self::Lower => c.is_lowercase(),
            Self::Print => !c.is_control(),
            Self::Punct => {
                c.is_ascii_punctuation()
                    || !c.is_ascii()
                        && !c.is_alphanumeric()
                        && !c.is_whitespace()
                        && !c.is_control()
            }
            Self::Space => c.is_whitespace(),
            Self::Upper => c.is_uppercase(),
            Self::Word => c.is_alphanumeric() || c == '_',
            Self::Xdigit => c.is_ascii_hexdigit(),
        }
    }
}

/// Whether a bracket expression's members include `c`, before negation.
fn class_contains(
    ranges: &[(char, char)],
    classes: &[NamedClass],
    c: char,
    work: &mut usize,
) -> Result<bool, GlobError> {
    let mut contained = false;
    for (start, end) in ranges {
        step(work)?;
        contained |= *start <= c && c <= *end;
    }
    for class in classes {
        step(work)?;
        contained |= class.contains(c);
    }
    Ok(contained)
}

/// The rest of a `[.c.]` collating symbol or `[=c=]` equivalence class after
/// its opening `[.` or `[=`: the one character it names. Each names only
/// itself, as in the C locale; a multi-character name is rejected.
fn bracket_symbol(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    delimiter: char,
) -> Result<char, GlobError> {
    let symbol = chars.next().ok_or(GlobError::InvalidPattern)?;
    if chars.next() != Some(delimiter) || chars.next() != Some(']') {
        return Err(GlobError::InvalidPattern);
    }
    Ok(symbol)
}

#[derive(Debug)]
enum Segment {
    Descendants,
    Tokens(Vec<Token>),
}

fn parse(pattern: &str, allow_parents: bool) -> Result<Vec<Segment>, GlobError> {
    parse_namespace(pattern, allow_parents, Some('/'), true)
}

fn parse_namespace(
    pattern: &str,
    allow_parents: bool,
    separator: Option<char>,
    recursive: bool,
) -> Result<Vec<Segment>, GlobError> {
    let mut segments = Vec::new();
    let mut fragments = pattern.split(|c| Some(c) == separator).peekable();
    while let Some(mut segment) = fragments.next() {
        // An escaped slash is still a literal filesystem separator.
        if fragments.peek().is_some()
            && segment
                .bytes()
                .rev()
                .take_while(|byte| *byte == b'\\')
                .count()
                % 2
                == 1
        {
            segment = &segment[..segment.len() - 1];
        }
        if segment == "**" {
            if !recursive {
                return Err(GlobError::InvalidPattern);
            }
            segments.push(Segment::Descendants);
            continue;
        }
        let mut chars = segment.chars().peekable();
        let mut tokens = Vec::new();
        while let Some(c) = chars.next() {
            tokens.push(match c {
                '\\' => Token::Literal(chars.next().ok_or(GlobError::InvalidPattern)?),
                '*' => {
                    if chars.peek() == Some(&'*') {
                        return Err(GlobError::InvalidPattern);
                    }
                    Token::Star
                }
                '?' => Token::Any,
                '[' => {
                    let negated = matches!(chars.peek(), Some('!' | '^'));
                    if negated {
                        chars.next();
                    }
                    let mut ranges = Vec::new();
                    let mut classes = Vec::new();
                    // A `]` first in the expression is one of its members.
                    let mut first = true;
                    loop {
                        let start = chars.next().ok_or(GlobError::InvalidPattern)?;
                        if start == ']' && !first {
                            break;
                        }
                        first = false;
                        let start = match (start, chars.peek()) {
                            ('[', Some(':')) => {
                                chars.next();
                                let mut name = String::new();
                                while !(name.ends_with(':') && chars.peek() == Some(&']')) {
                                    name.push(chars.next().ok_or(GlobError::InvalidPattern)?);
                                }
                                chars.next();
                                name.pop();
                                classes.push(
                                    NamedClass::parse(&name).ok_or(GlobError::InvalidPattern)?,
                                );
                                continue;
                            }
                            ('[', Some('=')) => {
                                chars.next();
                                let symbol = bracket_symbol(&mut chars, '=')?;
                                ranges.push((symbol, symbol));
                                continue;
                            }
                            ('[', Some('.')) => {
                                chars.next();
                                bracket_symbol(&mut chars, '.')?
                            }
                            ('\\', _) => chars.next().ok_or(GlobError::InvalidPattern)?,
                            (start, _) => start,
                        };
                        let end = if chars.peek() == Some(&'-') {
                            chars.next();
                            let end = chars.next().ok_or(GlobError::InvalidPattern)?;
                            match (end, chars.peek()) {
                                (']', _) => {
                                    ranges.push((start, start));
                                    ranges.push(('-', '-'));
                                    break;
                                }
                                ('[', Some('.')) => {
                                    chars.next();
                                    bracket_symbol(&mut chars, '.')?
                                }
                                ('\\', _) => chars.next().ok_or(GlobError::InvalidPattern)?,
                                (end, _) => end,
                            }
                        } else {
                            start
                        };
                        if start > end {
                            return Err(GlobError::InvalidPattern);
                        }
                        ranges.push((start, end));
                    }
                    Token::Class {
                        negated,
                        ranges,
                        classes,
                    }
                }
                ']' => return Err(GlobError::InvalidPattern),
                c => Token::Literal(c),
            });
        }
        if !allow_parents
            && matches!(
                tokens.as_slice(),
                [Token::Literal('.'), Token::Literal('.')]
            )
        {
            return Err(GlobError::InvalidPattern);
        }
        segments.push(Segment::Tokens(tokens));
    }
    Ok(segments)
}

/// Validate the filesystem glob grammar in linear time, independently of match budgets.
pub(crate) fn validate_glob(pattern: &str) -> Result<(), GlobError> {
    parse(pattern, false).map(|_| ())
}

/// Split a literal parent prefix from a valid glob tail, decoding prefix escapes.
/// Reject malformed syntax and parents after wildcards throughout the operand.
pub fn glob_parent_prefix(pattern: &str) -> Option<(String, &str)> {
    let segments = parse(pattern, true).ok()?;
    let mut prefix = Vec::new();
    let mut parent = false;
    let mut offset = 0;
    for (segment, raw) in segments.iter().zip(pattern.split_inclusive('/')) {
        let Segment::Tokens(tokens) = segment else {
            break;
        };
        let literal: Option<String> = tokens
            .iter()
            .map(|token| match token {
                Token::Literal(c) => Some(*c),
                _ => None,
            })
            .collect();
        let Some(literal) = literal else { break };
        parent |= literal == "..";
        prefix.push(literal);
        offset += raw.len();
    }
    let tail = &pattern[offset..];
    if !parent || tail.is_empty() || validate_glob(tail).is_err() {
        return None;
    }
    Some((format!("{}/", prefix.join("/")), tail))
}

// Collapse literal prefix parents, separators and current-directory segments. Keep
// wildcard tokens and escapes verbatim; never traverse a wildcard with a parent.
pub(crate) fn normalize_glob(pattern: &str, platform: PathPlatform) -> String {
    collapse_parents(pattern, false, platform)
}

/// `pattern` normalized with each parent after a wildcard segment collapsed
/// too, or `None` when no parent follows a wildcard. The collapse is lexical:
/// `X/*/..` reads as `X`, which is right for a match that is a directory. A
/// match that is a symlink to a directory resolves `..` at its target's
/// parent, which the pattern cannot express, so a caller that uses this
/// reading must state that gap beside it. A parent after `**`, which may
/// select no directory, or after a segment that may name `.` or `..` itself
/// (`.*`) is never collapsed.
pub fn collapse_wildcard_parents(pattern: &str, platform: PathPlatform) -> Option<String> {
    let collapsed = collapse_parents(pattern, true, platform);
    (collapsed != normalize_glob(pattern, platform)).then_some(collapsed)
}

fn collapse_parents(pattern: &str, across_wildcards: bool, platform: PathPlatform) -> String {
    let Ok(segments) = parse(pattern, true) else {
        return pattern.to_string();
    };
    let mut wildcard = false;
    let mut starts: Vec<(usize, usize, bool)> = Vec::new();
    let mut result = String::new();
    let mut root_len = 0;
    let mut trailing_separator_len = 0;
    let windows_root_components = match (platform, pattern.as_bytes()) {
        (PathPlatform::Windows, [drive, b':', b'/', ..]) if drive.is_ascii_alphabetic() => 1,
        // `split_inclusive('/')` represents a UNC root as four fragments:
        // `/`, `/`, `server/`, `share/`. Pin all four so a parent after the
        // share cannot climb into the authority or turn a device share such
        // as `//./C:` into a different path.
        (PathPlatform::Windows, [b'/', b'/', server, ..]) if *server != b'/' => 4,
        _ => 0,
    };
    for (index, (fragment, parsed)) in pattern.split_inclusive('/').zip(segments).enumerate() {
        let (mut segment, mut separator) = fragment
            .strip_suffix('/')
            .map_or((fragment, ""), |segment| (segment, "/"));
        if !separator.is_empty()
            && segment
                .bytes()
                .rev()
                .take_while(|byte| *byte == b'\\')
                .count()
                % 2
                == 1
        {
            segment = &segment[..segment.len() - 1];
            separator = r"\/";
        }
        let parent = matches!(&parsed, Segment::Tokens(tokens)
            if matches!(tokens.as_slice(), [Token::Literal('.'), Token::Literal('.') ]));
        wildcard |= !matches!(&parsed, Segment::Tokens(tokens)
            if tokens.iter().all(|token| matches!(token, Token::Literal(_))));
        if index < windows_root_components {
            result.push_str(segment);
            result.push_str(separator);
            root_len = result.len();
        } else if parent {
            if wildcard && !across_wildcards {
                return pattern.to_string();
            }
            if let Some((start, separator_len, collapsible)) = starts.pop() {
                if !collapsible {
                    return pattern.to_string();
                }
                result.truncate(start);
                trailing_separator_len = separator_len;
            } else if root_len == 0 {
                return pattern.to_string();
            }
        } else if index == 0 && segment.is_empty() {
            result.push_str(separator);
            root_len = result.len();
        } else if !matches!(segment, "" | "." | r"\.") {
            let collapsible = match &parsed {
                Segment::Descendants => false,
                Segment::Tokens(tokens) => [".", ".."]
                    .iter()
                    .all(|name| segment_match(tokens, name, true, false, &mut 0) == Ok(false)),
            };
            starts.push((result.len(), trailing_separator_len, collapsible));
            result.push_str(segment);
            result.push_str(separator);
            trailing_separator_len = separator.len();
        }
    }
    if result.len() > root_len {
        result.truncate(result.len() - trailing_separator_len);
    }
    if result.is_empty() && !pattern.is_empty() {
        result.push('.');
    }
    result
}

fn step(work: &mut usize) -> Result<(), GlobError> {
    *work += 1;
    if *work > crate::RELATION_WORK_LIMIT {
        Err(GlobError::Limit)
    } else {
        Ok(())
    }
}

fn segment_match(
    tokens: &[Token],
    text: &str,
    hidden: bool,
    fold_case: bool,
    work: &mut usize,
) -> Result<bool, GlobError> {
    if tokens.is_empty() {
        return Ok(text.is_empty());
    }
    if hidden && text.starts_with('.') && !matches!(tokens.first(), Some(Token::Literal('.'))) {
        return Ok(false);
    }
    let chars: Vec<_> = text.chars().collect();
    if tokens
        .iter()
        .all(|token| !matches!(token, Token::Class { .. }))
    {
        return wildcard_match(tokens, &chars, fold_case, work);
    }
    segment_program(tokens, &chars, hidden, fold_case, work)
}

/// [`segment_match`] for a segment without a bracket expression, which a
/// recursive glob such as `**/*.js` matches against every path a walk
/// lists. The dynamic program takes one step per token and one per token
/// and character whatever it finds, so those steps are charged at once, and
/// a leading dot the program would keep from a wildcard is already settled
/// by the caller: the text is matched by backtracking to the last star.
fn wildcard_match(
    tokens: &[Token],
    chars: &[char],
    fold_case: bool,
    work: &mut usize,
) -> Result<bool, GlobError> {
    *work = work.saturating_add(tokens.len().saturating_mul(1 + chars.len()));
    if *work > crate::RELATION_WORK_LIMIT {
        return Err(GlobError::Limit);
    }
    let (mut token, mut at) = (0, 0);
    // The last star and the text position it has consumed up to.
    let mut star = None;
    while at < chars.len() {
        match tokens.get(token) {
            Some(Token::Star) => {
                star = Some((token, at));
                token += 1;
            }
            Some(Token::Any) => {
                token += 1;
                at += 1;
            }
            Some(Token::Literal(expected))
                if if fold_case {
                    expected.eq_ignore_ascii_case(&chars[at])
                } else {
                    *expected == chars[at]
                } =>
            {
                token += 1;
                at += 1;
            }
            _ => match star {
                Some((star_token, star_at)) => {
                    star = Some((star_token, star_at + 1));
                    token = star_token + 1;
                    at = star_at + 1;
                }
                None => return Ok(false),
            },
        }
    }
    Ok(tokens[token..]
        .iter()
        .all(|token| matches!(token, Token::Star)))
}

/// The dynamic program [`segment_match`] runs over a segment's tokens and
/// the characters of one path component.
fn segment_program(
    tokens: &[Token],
    chars: &[char],
    hidden: bool,
    fold_case: bool,
    work: &mut usize,
) -> Result<bool, GlobError> {
    let mut row = vec![false; chars.len() + 1];
    row[0] = true;
    for token in tokens {
        step(work)?;
        let mut diagonal = row[0];
        row[0] = matches!(token, Token::Star) && diagonal;
        for (i, c) in chars.iter().enumerate() {
            step(work)?;
            let wildcard_allowed = !hidden || i != 0 || *c != '.';
            // The old row at i is the diagonal, and the new row at i is
            // already available to a star that consumes one more character.
            let matched = match token {
                Token::Literal(expected) => {
                    diagonal
                        && if fold_case {
                            expected.eq_ignore_ascii_case(c)
                        } else {
                            expected == c
                        }
                }
                Token::Star => row[i + 1] || wildcard_allowed && row[i],
                Token::Any => wildcard_allowed && diagonal,
                Token::Class {
                    negated,
                    ranges,
                    classes,
                } => {
                    if !wildcard_allowed || !diagonal {
                        false
                    } else {
                        let contained = class_contains(ranges, classes, *c, work)?;
                        let alternate = if c.is_ascii_uppercase() {
                            c.to_ascii_lowercase()
                        } else {
                            c.to_ascii_uppercase()
                        };
                        let contained = contained
                            || fold_case
                                && alternate != *c
                                && class_contains(ranges, classes, alternate, work)?;
                        contained != *negated
                    }
                }
            };
            diagonal = std::mem::replace(&mut row[i + 1], matched);
        }
    }
    Ok(row[chars.len()])
}

/// Match a whole filesystem path. Ordinary wildcards stay inside segments and
/// exclude leading dots; whole-segment `**` includes hidden descendants.
/// One call permits 65,536 combined input bytes and 1,048,576 state transitions.
pub(crate) fn glob_match(pattern: &str, text: &str) -> Result<bool, GlobError> {
    if pattern.len().saturating_add(text.len()) > MATCH_BYTE_LIMIT {
        return Err(GlobError::Limit);
    }
    match_namespace(pattern, text, Some('/'), true, true, &mut 0)
}

/// The most combined pattern and text bytes one glob match reads.
const MATCH_BYTE_LIMIT: usize = 65_536;

/// One position of a glob as [`globs_may_overlap`] reads it.
#[derive(Clone, Copy, PartialEq)]
enum OverlapToken {
    /// `*` or `**`: any text, separators included.
    Any,
    /// `?` or a bracket expression: one character, whichever.
    One,
    Literal(char),
}

fn overlap_tokens(pattern: &str) -> Vec<OverlapToken> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::new();
    let mut at = 0;
    while let Some(&c) = chars.get(at) {
        at += 1;
        tokens.push(match c {
            '*' => {
                while chars.get(at) == Some(&'*') {
                    at += 1;
                }
                OverlapToken::Any
            }
            '?' => OverlapToken::One,
            // A bracket expression stands for one character; its first
            // character may be `]`, and an unterminated `[` is itself.
            '[' => match chars
                .get(at + 1..)
                .and_then(|rest| rest.iter().position(|&c| c == ']'))
            {
                Some(end) => {
                    at += end + 2;
                    OverlapToken::One
                }
                None => OverlapToken::Literal('['),
            },
            '\\' => {
                at += 1;
                OverlapToken::Literal(chars.get(at - 1).copied().unwrap_or('\\'))
            }
            c => OverlapToken::Literal(c),
        });
    }
    tokens
}

/// Whether some path may match both filesystem globs. The answer
/// over-approximates: a wildcard is read as crossing separators and leading
/// dots, a bracket expression as any one character, and globs past
/// [`MATCH_BYTE_LIMIT`] combined bytes may overlap. `false` proves no path
/// matches both.
pub fn globs_may_overlap(left: &str, right: &str) -> bool {
    if left.len().saturating_add(right.len()) > MATCH_BYTE_LIMIT {
        return true;
    }
    let (left, right) = (overlap_tokens(left), overlap_tokens(right));
    // `meets[j]`, for the current `i`: whether `left[i..]` and `right[j..]`
    // match a common text. Filled from the ends back.
    let mut next = vec![false; right.len() + 1];
    for i in (0..=left.len()).rev() {
        let mut meets = vec![false; right.len() + 1];
        for j in (0..=right.len()).rev() {
            meets[j] = match (left.get(i), right.get(j)) {
                (None, None) => true,
                (Some(OverlapToken::Any), _) => next[j] || (j < right.len() && meets[j + 1]),
                (_, Some(OverlapToken::Any)) => meets[j + 1] || (i < left.len() && next[j]),
                (Some(a), Some(b)) => {
                    let compatible = match (a, b) {
                        (OverlapToken::Literal(a), OverlapToken::Literal(b)) => a == b,
                        _ => true,
                    };
                    compatible && next[j + 1]
                }
                _ => false,
            };
        }
        next = meets;
    }
    next[0]
}

/// Which parts of a filesystem glob may compare ASCII case insensitively.
/// This is independent of the wildcard grammar and the hidden-entry rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FsGlobCase {
    /// All components use their original case.
    Sensitive,
    /// Only whole literal components use case-insensitive filesystem lookup.
    LiteralComponents,
    /// The wildcard comparisons themselves are case-insensitive.
    Insensitive,
}

/// A filesystem glob parsed once, to match many whole paths as
/// [`crate::glob_match`] matches each: every answer, limit included, is the
/// one it gives that path.
pub struct FsGlob {
    pattern_len: usize,
    /// None for a pattern too long to match any path, which is never parsed.
    parsed: Option<ParsedNamespace>,
}

impl FsGlob {
    pub fn new(pattern: &str) -> Self {
        Self {
            pattern_len: pattern.len(),
            parsed: (pattern.len() <= MATCH_BYTE_LIMIT)
                .then(|| ParsedNamespace::new(pattern, Some('/'), true)),
        }
    }

    /// Whether `text` matches; exceeding the match budget is
    /// [`crate::MatchReason::Limit`], never a silent `false`.
    pub fn matches(&self, text: &str) -> Result<bool, crate::MatchReason> {
        self.matches_with_case(text, FsGlobCase::Sensitive, false)
    }

    /// Match with the requested case comparison policy, without rewriting
    /// the glob grammar. `include_hidden` admits a leading dot.
    pub fn matches_with_case(
        &self,
        text: &str,
        case: FsGlobCase,
        include_hidden: bool,
    ) -> Result<bool, crate::MatchReason> {
        let parsed = match &self.parsed {
            Some(parsed) if self.pattern_len.saturating_add(text.len()) <= MATCH_BYTE_LIMIT => {
                parsed
            }
            _ => return Err(crate::MatchReason::Limit),
        };
        parsed
            .matches_with_case(text, !include_hidden, case, &mut 0)
            .map_err(|error| match error {
                GlobError::InvalidPattern => crate::MatchReason::InvalidInput,
                GlobError::Limit => crate::MatchReason::Limit,
            })
    }
}

pub(crate) fn glob_match_hidden(pattern: &str, text: &str) -> Result<bool, GlobError> {
    if pattern.len().saturating_add(text.len()) > 65_536 {
        return Err(GlobError::Limit);
    }
    match_namespace(pattern, text, Some('/'), false, true, &mut 0)
}

pub(crate) fn archive_glob_match(pattern: &str, name: &str) -> Result<bool, GlobError> {
    if pattern.len().saturating_add(name.len()) > MATCH_BYTE_LIMIT {
        return Err(GlobError::Limit);
    }
    // Archive readers do not share a locale or POSIX bracket extensions.
    if !pattern.is_ascii()
        || pattern.contains(['\\', '\0'])
        || ["[:", "[.", "[="]
            .iter()
            .any(|syntax| pattern.contains(syntax))
    {
        return Err(GlobError::InvalidPattern);
    }
    match_namespace(pattern, name, None, false, false, &mut 0)
}

pub(crate) fn validate_namespace(
    pattern: &str,
    separator: Option<char>,
    recursive: bool,
) -> Result<(), GlobError> {
    parse_namespace(pattern, true, separator, recursive).map(|_| ())
}

pub(crate) fn match_namespace(
    pattern: &str,
    text: &str,
    separator: Option<char>,
    hidden: bool,
    recursive: bool,
    work: &mut usize,
) -> Result<bool, GlobError> {
    ParsedNamespace::new(pattern, separator, recursive).matches(text, hidden, work)
}

/// A namespace glob as [`match_namespace`] parses it, or the parse failure
/// every match of it reports. Parsing spends no match budget, so parsing
/// once and matching many texts gives each text the answer and the work
/// count [`match_namespace`] gives it.
pub(crate) struct ParsedNamespace {
    segments: Result<Vec<Segment>, GlobError>,
    /// The text of each segment that holds only literal characters.
    literals: Vec<Option<String>>,
    separator: Option<char>,
}

impl ParsedNamespace {
    pub(crate) fn new(pattern: &str, separator: Option<char>, recursive: bool) -> Self {
        let segments = parse_namespace(pattern, false, separator, recursive);
        let literals = segments
            .iter()
            .flatten()
            .map(|segment| match segment {
                Segment::Tokens(tokens) => tokens
                    .iter()
                    .map(|token| match token {
                        Token::Literal(c) => Some(*c),
                        _ => None,
                    })
                    .collect(),
                Segment::Descendants => None,
            })
            .collect();
        Self {
            segments,
            literals,
            separator,
        }
    }

    pub(crate) fn matches(
        &self,
        text: &str,
        hidden: bool,
        work: &mut usize,
    ) -> Result<bool, GlobError> {
        self.matches_with_case(text, hidden, FsGlobCase::Sensitive, work)
    }

    fn matches_with_case(
        &self,
        text: &str,
        hidden: bool,
        case: FsGlobCase,
        work: &mut usize,
    ) -> Result<bool, GlobError> {
        let segments = self.segments.as_ref().map_err(|error| *error)?;
        let text: Vec<_> = match self.separator {
            Some(separator) => text.split(separator).collect(),
            None => vec![text],
        };
        // The text components the segments so far match a prefix up to,
        // in order, starting from the empty prefix. Each segment takes one
        // step, and one per text component, whatever the row holds; those
        // are charged at once, which passes the limit exactly when one of
        // them would. Only a component the segment can continue from is
        // matched.
        let mut live = vec![0];
        let per_row = text.len().saturating_add(1);
        for (segment, literal) in segments.iter().zip(&self.literals) {
            *work = work.saturating_add(per_row);
            if *work > crate::RELATION_WORK_LIMIT {
                return Err(GlobError::Limit);
            }
            match segment {
                Segment::Descendants => {
                    if let Some(&first) = live.first() {
                        live.clear();
                        live.extend(first..=text.len());
                    }
                }
                Segment::Tokens(tokens) => {
                    let mut kept = 0;
                    for index in 0..live.len() {
                        let at = live[index];
                        if at < text.len()
                            && match literal {
                                Some(literal) => literal_match(
                                    literal,
                                    tokens.len(),
                                    text[at],
                                    hidden,
                                    case != FsGlobCase::Sensitive,
                                    work,
                                )?,
                                None => segment_match(
                                    tokens,
                                    text[at],
                                    hidden,
                                    case == FsGlobCase::Insensitive,
                                    work,
                                )?,
                            }
                        {
                            live[kept] = at + 1;
                            kept += 1;
                        }
                    }
                    live.truncate(kept);
                }
            }
        }
        Ok(live.last() == Some(&text.len()))
    }
}

/// [`segment_match`] for a segment of `tokens` literal characters spelling
/// `literal`, which matches only that text. The dynamic program would take
/// one step per token and one per token and character of `text` before
/// answering, so those steps are charged at once: the total, and whether it
/// passes the limit, are the same.
fn literal_match(
    literal: &str,
    tokens: usize,
    text: &str,
    hidden: bool,
    fold_case: bool,
    work: &mut usize,
) -> Result<bool, GlobError> {
    let answered_unread =
        tokens == 0 || hidden && text.starts_with('.') && !literal.starts_with('.');
    if !answered_unread {
        *work = work.saturating_add(tokens.saturating_mul(1 + text.chars().count()));
        if *work > crate::RELATION_WORK_LIMIT {
            return Err(GlobError::Limit);
        }
    }
    Ok(if fold_case {
        literal.eq_ignore_ascii_case(text)
    } else {
        literal == text
    })
}

pub(crate) fn glob_witness(pattern: &str, work: &mut usize) -> Result<Option<String>, GlobError> {
    let segments = parse(pattern, false)?;
    let mut result = Vec::new();
    for segment in segments {
        step(work)?;
        let Segment::Tokens(tokens) = segment else {
            continue;
        };
        let mut text = String::new();
        for token in tokens {
            step(work)?;
            match token {
                Token::Literal(c) => text.push(c),
                Token::Star => (),
                Token::Any => text.push('x'),
                Token::Class {
                    negated,
                    ranges,
                    classes,
                } => {
                    let mut selected = None;
                    for code in 33..=255 {
                        step(work)?;
                        let c = char::from_u32(code).unwrap();
                        if c == '/' || text.is_empty() && c == '.' {
                            continue;
                        }
                        if class_contains(&ranges, &classes, c, work)? != negated {
                            selected = Some(c);
                            break;
                        }
                    }
                    let Some(c) = selected else {
                        return Ok(None);
                    };
                    text.push(c);
                }
            }
        }
        result.push(text);
    }
    let candidate = result.join("/");
    Ok(Some(if candidate.is_empty() && pattern.starts_with('/') {
        "/".to_string()
    } else {
        candidate
    }))
}

pub(crate) fn validate_contextual_glob(pattern: &str) -> Result<(), GlobError> {
    let segments = parse(pattern, true)?;
    let mut wildcard = false;
    for segment in segments {
        match segment {
            Segment::Descendants => wildcard = true,
            Segment::Tokens(tokens) => {
                if wildcard
                    && matches!(
                        tokens.as_slice(),
                        [Token::Literal('.'), Token::Literal('.')]
                    )
                {
                    return Err(GlobError::InvalidPattern);
                }
                wildcard |= tokens
                    .iter()
                    .any(|token| !matches!(token, Token::Literal(_)));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_unc_roots_keep_their_authority_and_share() {
        for (pattern, expected) in [
            ("//server/share/../*", "//server/share/*"),
            ("//server/share/../../other/*", "//server/share/other/*"),
            ("//./C:/Windows/*", "//./C:/Windows/*"),
        ] {
            assert_eq!(
                normalize_glob(pattern, PathPlatform::Windows),
                expected,
                "{pattern}"
            );
        }
    }

    #[test]
    fn globs_overlap_unless_their_literals_disagree() {
        for (left, right, overlap) in [
            ("/w/curl_*.deb", "/w/curl_*_*.deb", true),
            ("/w/curl_*.deb", "/w/curl_8.5_amd64.deb", true),
            ("/w/tool*", "/w/tool", true),
            ("/w/a?c", "/w/abc", true),
            ("/w/[ab]x", "/w/cx", true),
            ("/w/*/bin/*", "/w/out/bin/tool", true),
            ("/w/curl_*.deb", "/w/wget_*_*.deb", false),
            ("/w/*.zip", "/w/tool_*_*.deb", false),
            ("/w/x*y", "/w/*z", false),
            ("/w/a\\*", "/w/ab", false),
        ] {
            assert_eq!(globs_may_overlap(left, right), overlap, "{left} {right}");
            assert_eq!(globs_may_overlap(right, left), overlap, "{right} {left}");
        }
    }

    /// The namespace program as a grid of every segment and text component,
    /// stepping once per cell: what `ParsedNamespace::matches_with_case`
    /// must answer and charge.
    fn grid_program(
        parsed: &ParsedNamespace,
        text: &str,
        hidden: bool,
        work: &mut usize,
    ) -> Result<bool, GlobError> {
        let segments = parsed.segments.as_ref().map_err(|error| *error)?;
        let text: Vec<_> = text.split('/').collect();
        let mut row = vec![false; text.len() + 1];
        row[0] = true;
        for segment in segments {
            step(work)?;
            let mut diagonal = std::mem::take(&mut row[0]);
            if let Segment::Descendants = segment {
                row[0] = diagonal;
            }
            for i in 0..text.len() {
                step(work)?;
                let matched = match segment {
                    Segment::Descendants => row[i + 1] || row[i],
                    Segment::Tokens(tokens) => {
                        diagonal && segment_match(tokens, text[i], hidden, false, work)?
                    }
                };
                diagonal = std::mem::replace(&mut row[i + 1], matched);
            }
        }
        Ok(row[text.len()])
    }

    /// Matching follows only the components a segment can continue from,
    /// with the grid program's answer and work, including at the limit.
    #[test]
    fn namespace_matches_answer_and_charge_as_the_grid_program() {
        let patterns = [
            "/repo/**/*.js",
            "/repo/**",
            "/repo/*/x",
            "**/a/**/b",
            "/a/**/**/c?",
            "*/*",
            "/[a-c]*/**/.env",
            "/repo/src",
            "",
        ];
        let texts = [
            "/repo/a.js",
            "/repo/src/lib/a.js",
            "/repo/.hidden/a.js",
            "/repo",
            "/repo/x",
            "/repo/y/x",
            "a/b",
            "a/x/b/y/b",
            "/a/b/c1",
            "/b/c/.env",
            "",
            "/repo/src",
        ];
        for pattern in patterns {
            let parsed = ParsedNamespace::new(pattern, Some('/'), true);
            for text in texts {
                for hidden in [true, false] {
                    let mut cost = 0;
                    let answer = grid_program(&parsed, text, hidden, &mut cost);
                    assert_eq!(
                        parsed.matches(text, hidden, &mut 0),
                        answer,
                        "{pattern} {text} {hidden}"
                    );
                    for start in [
                        crate::RELATION_WORK_LIMIT - cost,
                        crate::RELATION_WORK_LIMIT - cost + 1,
                    ] {
                        let (mut expected, mut charged) = (start, start);
                        assert_eq!(
                            parsed.matches(text, hidden, &mut charged),
                            grid_program(&parsed, text, hidden, &mut expected),
                            "{pattern} {text} {hidden} {start}"
                        );
                        if expected <= crate::RELATION_WORK_LIMIT {
                            assert_eq!(charged, expected, "{pattern} {text} {hidden}");
                        }
                    }
                }
            }
        }
    }

    /// A segment without a bracket expression gets the dynamic program's
    /// answer and work charge, including where that charge passes the limit.
    #[test]
    fn wildcard_segments_match_and_charge_as_the_dynamic_program() {
        let patterns = [
            "*", "*.js", "?", "a*", "*a*", "*a*b", "a?c", "*?x", ".*", ".?*", "*.*", "x*y*z",
            "?*?", "é*", "A*.JS",
        ];
        let texts = [
            "", "a", "ab", "abc", "a.js", "x.JS", ".js", ".hidden", "aaab", "axbyz", "xyz",
            "xayaz", "é", "éa", "acb", "a*c",
        ];
        for pattern in patterns {
            let Ok(segments) = parse_namespace(pattern, false, Some('/'), true) else {
                panic!("{pattern}");
            };
            let [Segment::Tokens(tokens)] = segments.as_slice() else {
                panic!("{pattern}");
            };
            for text in texts {
                let chars: Vec<_> = text.chars().collect();
                for (hidden, fold_case) in
                    [(true, false), (false, false), (true, true), (false, true)]
                {
                    // `segment_match` as it was: the program after the
                    // leading-dot rule.
                    let program = |work: &mut usize| {
                        if hidden
                            && text.starts_with('.')
                            && !matches!(tokens.first(), Some(Token::Literal('.')))
                        {
                            Ok(false)
                        } else {
                            segment_program(tokens, &chars, hidden, fold_case, work)
                        }
                    };
                    let mut cost = 0;
                    let answer = program(&mut cost);
                    for start in [
                        0,
                        crate::RELATION_WORK_LIMIT - cost,
                        crate::RELATION_WORK_LIMIT - cost + 1,
                    ] {
                        let (mut expected, mut charged) = (start, start);
                        assert_eq!(
                            segment_match(tokens, text, hidden, fold_case, &mut charged),
                            program(&mut expected),
                            "{pattern} {text} {hidden} {fold_case} {start}"
                        );
                        if expected <= crate::RELATION_WORK_LIMIT {
                            assert_eq!(charged, expected, "{pattern} {text} {hidden} {start}");
                        }
                    }
                    assert!(answer.is_ok());
                }
            }
        }
    }

    /// A literal segment's answer and work charge are the dynamic program's,
    /// including where that charge first passes the limit.
    #[test]
    fn literal_segments_match_and_charge_as_the_dynamic_program() {
        let long = "x".repeat(700);
        let literals = ["", "a", ".git", "proj", "é", r"\*", long.as_str()];
        let texts = [
            "",
            "a",
            "A",
            ".git",
            ".a",
            "proj",
            "projx",
            "é",
            "*",
            long.as_str(),
        ];
        for literal in literals {
            let Ok(segments) = parse_namespace(literal, false, Some('/'), true) else {
                panic!("{literal}");
            };
            let [Segment::Tokens(tokens)] = segments.as_slice() else {
                panic!("{literal}");
            };
            let spelled: String = tokens
                .iter()
                .map(|token| match token {
                    Token::Literal(c) => *c,
                    _ => panic!("{literal}"),
                })
                .collect();
            for text in texts {
                for (hidden, fold_case) in
                    [(true, false), (false, false), (true, true), (false, true)]
                {
                    let mut cost = 0;
                    let answer = segment_match(tokens, text, hidden, fold_case, &mut cost);
                    for start in [
                        0,
                        crate::RELATION_WORK_LIMIT - cost,
                        crate::RELATION_WORK_LIMIT - cost + 1,
                    ] {
                        let (mut expected, mut charged) = (start, start);
                        assert_eq!(
                            literal_match(
                                &spelled,
                                tokens.len(),
                                text,
                                hidden,
                                fold_case,
                                &mut charged
                            ),
                            segment_match(tokens, text, hidden, fold_case, &mut expected),
                            "{literal} {text} {hidden} {start}"
                        );
                        if expected <= crate::RELATION_WORK_LIMIT {
                            assert_eq!(charged, expected, "{literal} {text} {hidden} {start}");
                        }
                    }
                    assert!(answer.is_ok());
                }
            }
        }
    }
}

#[cfg(kani)]
mod kani_proofs;
