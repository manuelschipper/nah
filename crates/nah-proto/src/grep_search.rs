//! The subset of recursive grep whose non-matches Nah can establish: fixed
//! strings, and the basic and extended regular expressions that translate
//! into a pattern matching at least every line grep's own does.

use crate::ctx::Platform;
use crate::observation::DescendantObservation;
use serde::{Deserialize, Serialize};

pub const MAX_FILE_BYTES: u64 = 64 * 1024;

/// How grep reads its patterns: `-F`, the default `-G`, or `-E`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrepSyntax {
    Fixed,
    Basic,
    Extended,
}

/// What a match must span: any part of a line, a whole word (`-w`), or the
/// whole line (`-x`, which wins over `-w`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrepExtent {
    Substring,
    Word,
    Line,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GrepSearch {
    pub patterns: Vec<String>,
    pub syntax: GrepSyntax,
    pub ignore_case: bool,
    pub extent: GrepExtent,
}

/// The characters that make a basic or extended pattern more than its text.
const PATTERN_SYNTAX: [char; 14] = [
    '.', '[', ']', '\\', '*', '^', '$', '+', '?', '{', '}', '(', ')', '|',
];

impl GrepSearch {
    /// The search, or None when a pattern needs semantics outside the
    /// supported subset. A pattern that holds no syntax is its own text,
    /// whichever syntax reads it.
    pub fn new(
        patterns: Vec<String>,
        syntax: GrepSyntax,
        ignore_case: bool,
        extent: GrepExtent,
    ) -> Option<Self> {
        let syntax = if patterns
            .iter()
            .all(|pattern| !pattern.contains(PATTERN_SYNTAX))
        {
            GrepSyntax::Fixed
        } else {
            syntax
        };
        let search = Self {
            patterns,
            syntax,
            ignore_case,
            extent,
        };
        (!search.needs_regex() || search.regex().is_some()).then_some(search)
    }

    /// Whether lines are matched with [`Self::regex`] rather than as plain
    /// substrings.
    fn needs_regex(&self) -> bool {
        self.syntax != GrepSyntax::Fixed || self.extent != GrepExtent::Substring
    }

    /// Share the host's bounded, bytes-free proof format with frozen replays.
    pub fn non_matching_paths(
        &self,
        snapshot: &DescendantObservation,
        platform: Platform,
        mut read: impl FnMut(&crate::ctx::AbsolutePath) -> Option<Vec<u8>>,
    ) -> Vec<crate::ctx::AbsolutePath> {
        let regex = self.regex();
        let mut remaining = 1024 * 1024;
        environment_paths(snapshot, platform)
            .into_iter()
            .take(128)
            .filter_map(|path| {
                if remaining < MAX_FILE_BYTES {
                    return None;
                }
                let bytes = read(path)?;
                remaining -= (bytes.len() as u64).min(MAX_FILE_BYTES);
                (bytes.len() as u64 <= MAX_FILE_BYTES
                    && self.matches_with(regex.as_ref(), &bytes) == Some(false))
                .then(|| path.clone())
            })
            .collect()
    }

    /// None means that the bytes need semantics outside the supported subset.
    /// Refuse binary text and non-ASCII case folding rather than guessing the
    /// process locale, and non-ASCII text for a regular expression, whose
    /// `.` and classes the locale decides. String search bounds work even
    /// for repetitive literals.
    pub fn matches(&self, bytes: &[u8]) -> Option<bool> {
        self.matches_with(self.regex().as_ref(), bytes)
    }

    fn matches_with(&self, regex: Option<&regex::Regex>, bytes: &[u8]) -> Option<bool> {
        if bytes.contains(&0) || self.ignore_case && !bytes.is_ascii() {
            return None;
        }
        let text = std::str::from_utf8(bytes).ok()?;
        if self.needs_regex() {
            let regex = regex?;
            if !text.is_ascii() {
                return None;
            }
            return Some(
                text.split_inclusive('\n')
                    .any(|line| regex.is_match(line.strip_suffix('\n').unwrap_or(line))),
            );
        }
        let text = if self.ignore_case {
            std::borrow::Cow::Owned(text.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(text)
        };
        Some(text.split_inclusive('\n').any(|line| {
            self.patterns.iter().any(|pattern| {
                if self.ignore_case {
                    line.contains(&pattern.to_ascii_lowercase())
                } else {
                    line.contains(pattern)
                }
            })
        }))
    }

    /// One expression matching a line whenever grep would match it with any
    /// of the patterns. A whole-word match is one that starts the line or
    /// follows a character outside ASCII letters, digits and `_`, and ends
    /// the line or precedes one; each pattern alone matching at least grep's
    /// own, so does each pattern between those edges.
    fn regex(&self) -> Option<regex::Regex> {
        let (prefix, suffix) = match self.extent {
            GrepExtent::Substring => ("", ""),
            GrepExtent::Word => ("(?:^|[^0-9A-Za-z_])", "(?:[^0-9A-Za-z_]|$)"),
            GrepExtent::Line => ("^", "$"),
        };
        let alternatives = self
            .patterns
            .iter()
            .map(|pattern| {
                match self.syntax {
                    GrepSyntax::Fixed => Some(regex::escape(pattern)),
                    GrepSyntax::Basic => posix_pattern(pattern, false),
                    GrepSyntax::Extended => posix_pattern(pattern, true),
                }
                .map(|pattern| format!("{prefix}(?:{pattern}){suffix}"))
            })
            .collect::<Option<Vec<_>>>()?;
        regex::RegexBuilder::new(&alternatives.join("|"))
            .case_insensitive(self.ignore_case)
            .size_limit(1 << 20)
            .build()
            .ok()
    }
}

/// `pattern`, a GNU grep basic (or with `extended`, extended) regular
/// expression of ASCII text, in the `regex` crate's syntax, matching every
/// line the original matches and possibly more: None for whatever this
/// cannot read so, such as back-references, collating elements and equivalence
/// classes, a quantifier with nothing to repeat, or a letter range in a
/// negated class, which some locales collate otherwise. Where BSD grep reads
/// an escape as the plain character, the translation matches both readings.
fn posix_pattern(pattern: &str, extended: bool) -> Option<String> {
    if !pattern.is_ascii() {
        return None;
    }
    let chars = pattern
        .as_bytes()
        .iter()
        .map(|&byte| byte as char)
        .collect::<Vec<_>>();
    let mut out = String::new();
    // The next character starts an expression: a basic `*` there is literal.
    let mut at_start = true;
    // The previous token can be repeated.
    let mut repeatable = false;
    let mut depth = 0usize;
    let mut index = 0;
    let literal = |out: &mut String, c: char| out.push_str(&regex::escape(&c.to_string()));
    while index < chars.len() {
        let c = chars[index];
        let start = std::mem::replace(&mut at_start, false);
        index += 1;
        match c {
            '\\' => {
                let next = *chars.get(index)?;
                index += 1;
                match next {
                    '(' if !extended => {
                        out.push('(');
                        depth += 1;
                        at_start = true;
                        repeatable = false;
                    }
                    ')' if !extended => {
                        depth = depth.checked_sub(1)?;
                        out.push(')');
                        repeatable = true;
                    }
                    '|' if !extended => {
                        out.push('|');
                        at_start = true;
                        repeatable = false;
                    }
                    '{' if !extended => {
                        if !repeatable {
                            return None;
                        }
                        index = interval(&chars, index, false, &mut out)?;
                        repeatable = false;
                    }
                    '+' | '?' if !extended => {
                        if !repeatable {
                            return None;
                        }
                        out.push(next);
                        repeatable = false;
                    }
                    'b' | '<' | '>' => {
                        out.push_str("(?:\\b|");
                        literal(&mut out, next);
                        out.push(')');
                        repeatable = false;
                    }
                    'w' => {
                        out.push_str("\\w");
                        repeatable = true;
                    }
                    's' => {
                        out.push_str("[\\ss]");
                        repeatable = true;
                    }
                    next if next.is_ascii_punctuation() => {
                        literal(&mut out, next);
                        repeatable = true;
                    }
                    // Back-references and the other escapes.
                    _ => return None,
                }
            }
            '*' | '+' | '?' if repeatable && (c == '*' || extended) => {
                out.push(c);
                repeatable = false;
            }
            '*' if !extended && start => {
                literal(&mut out, c);
                repeatable = true;
            }
            '*' | '+' | '?' if c == '*' || extended => return None,
            '{' if extended => {
                if !repeatable {
                    return None;
                }
                index = interval(&chars, index, true, &mut out)?;
                repeatable = false;
            }
            '(' if extended => {
                out.push('(');
                depth += 1;
                at_start = true;
                repeatable = false;
            }
            ')' if extended => {
                depth = depth.checked_sub(1)?;
                out.push(')');
                repeatable = true;
            }
            '|' if extended => {
                out.push('|');
                at_start = true;
                repeatable = false;
            }
            '^' if extended || start => {
                out.push('^');
                // A basic `*` after a leading anchor is literal too.
                at_start = !extended;
                repeatable = false;
            }
            '$' if extended
                || index == chars.len()
                || chars.get(index) == Some(&'\\')
                    && matches!(chars.get(index + 1), Some(')' | '|')) =>
            {
                out.push('$');
                repeatable = false;
            }
            '.' => {
                out.push('.');
                repeatable = true;
            }
            '[' => {
                index = bracket(&chars, index, &mut out)?;
                repeatable = true;
            }
            _ => {
                literal(&mut out, c);
                repeatable = true;
            }
        }
    }
    (depth == 0).then_some(out)
}

/// The interval whose bounds start at `index`, closed by `}` (extended) or
/// `\}` (basic), pushed onto `out`; the index after it.
fn interval(chars: &[char], mut index: usize, extended: bool, out: &mut String) -> Option<usize> {
    // None for no digits; Some(None) for a bound past what grep repeats.
    let number = |index: &mut usize| {
        let start = *index;
        while chars.get(*index).is_some_and(char::is_ascii_digit) {
            *index += 1;
        }
        (*index > start).then(|| {
            chars[start..*index]
                .iter()
                .collect::<String>()
                .parse::<u16>()
                .ok()
                .filter(|bound| *bound <= 255)
        })
    };
    let low = number(&mut index);
    let high = if chars.get(index) == Some(&',') {
        index += 1;
        Some(number(&mut index))
    } else {
        None
    };
    if !extended {
        (chars.get(index) == Some(&'\\')).then_some(())?;
        index += 1;
    }
    (chars.get(index) == Some(&'}')).then_some(())?;
    match (low, high) {
        (Some(low), None) => out.push_str(&format!("{{{}}}", low?)),
        (low, Some(None)) => out.push_str(&format!("{{{},}}", low.unwrap_or(Some(0))?)),
        (low, Some(Some(high))) => {
            let (low, high) = (low.unwrap_or(Some(0))?, high?);
            if high < low {
                return None;
            }
            out.push_str(&format!("{{{low},{high}}}"));
        }
        (None, None) => return None,
    }
    Some(index + 1)
}

/// The bracket expression that starts after the `[` at `index - 1`, pushed
/// onto `out`; the index after its `]`.
fn bracket(chars: &[char], mut index: usize, out: &mut String) -> Option<usize> {
    let negated = chars.get(index) == Some(&'^');
    if negated {
        index += 1;
    }
    let mut items = String::new();
    let mut first = true;
    loop {
        let c = *chars.get(index)?;
        if c == ']' && !first {
            break;
        }
        first = false;
        if c == '[' && matches!(chars.get(index + 1), Some(':' | '=' | '.')) {
            if chars[index + 1] != ':' {
                return None;
            }
            let rest = chars[index + 2..].iter().collect::<String>();
            let (name, _) = rest.split_once(":]")?;
            if ![
                "alnum", "alpha", "blank", "cntrl", "digit", "graph", "lower", "print", "punct",
                "space", "upper", "xdigit",
            ]
            .contains(&name)
            {
                return None;
            }
            items.push_str(&format!("[:{name}:]"));
            index += 2 + name.len() + 2;
            continue;
        }
        if chars.get(index + 1) == Some(&'-') && chars.get(index + 2).is_some_and(|end| *end != ']')
        {
            let end = chars[index + 2];
            let same_class = |test: fn(&char) -> bool| test(&c) && test(&end);
            if c > end {
                return None;
            }
            if same_class(char::is_ascii_digit) {
                items.push_str(&format!("{c}-{end}"));
            } else if !negated
                && (same_class(char::is_ascii_lowercase) || same_class(char::is_ascii_uppercase))
            {
                // A locale may collate either case into a letter range.
                let (low, high) = (c.to_ascii_lowercase(), end.to_ascii_lowercase());
                let (upper_low, upper_high) = (low.to_ascii_uppercase(), high.to_ascii_uppercase());
                items.push_str(&format!("{low}-{high}{upper_low}-{upper_high}"));
            } else {
                return None;
            }
            index += 3;
            continue;
        }
        // A POSIX bracket takes a backslash literally; these characters are
        // the class syntax of the `regex` crate.
        if matches!(c, '\\' | '[' | ']' | '^' | '-' | '&' | '~') {
            items.push('\\');
        }
        items.push(c);
        index += 1;
    }
    out.push('[');
    if negated {
        out.push('^');
    }
    out.push_str(&items);
    out.push(']');
    Some(index + 1)
}

/// Whether a file at `path` can carry an environment label by its name.
pub fn environment_candidate(path: &str, platform: Platform) -> bool {
    crate::labels::sensitivity::environment_file(path, platform)
        || crate::labels::credential_file::CredentialFile::at(path, platform)
            .is_some_and(crate::labels::credential_file::CredentialFile::environment)
}

/// Visible files that can carry an environment label, by their name or a
/// followed target. Non-matches are recorded under these visible names.
pub fn environment_paths(
    snapshot: &DescendantObservation,
    platform: Platform,
) -> Vec<&crate::ctx::AbsolutePath> {
    let candidate = |path: &str| environment_candidate(path, platform);
    snapshot
        .paths()
        .iter()
        .filter(|path| {
            candidate(path.as_str())
                || snapshot.links().iter().any(|(visible, target)| {
                    path.as_str()
                        .strip_prefix(visible.as_str())
                        .filter(|rest| rest.is_empty() || rest.starts_with('/'))
                        .is_some_and(|rest| candidate(&format!("{}{rest}", target.as_str())))
                })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{GrepExtent, GrepSearch, GrepSyntax};

    /// Whether each pattern, read as `syntax`, matches a line of the text,
    /// or None where Nah cannot say.
    fn matches(pattern: &str, syntax: GrepSyntax, text: &str) -> Option<bool> {
        GrepSearch::new(vec![pattern.into()], syntax, false, GrepExtent::Substring)?
            .matches(text.as_bytes())
    }

    #[test]
    fn regular_expressions_match_at_least_what_grep_matches() {
        use GrepSyntax::{Basic, Extended};
        let env = "TOKEN=private\nsecret[value]\nMixedCase=value\n";
        for (pattern, syntax, expected) in [
            ("T.*", Basic, Some(true)),
            ("", Basic, Some(true)),
            ("class .*Generator", Basic, Some(false)),
            ("def \\(foo\\|bar\\)", Basic, Some(false)),
            ("TOKEN\\|nothing", Basic, Some(true)),
            ("secret\\[[^]]*\\]", Basic, Some(true)),
            ("secret\\[x[^]]*\\]", Basic, Some(false)),
            ("^MixedCase=", Basic, Some(true)),
            ("^Case", Basic, Some(false)),
            ("value$", Basic, Some(true)),
            ("a$b", Basic, Some(false)),
            ("*TOKEN", Basic, Some(false)),
            ("TOK[a-z]N", Basic, Some(true)),
            ("x{2}", Basic, Some(false)),
            ("TO\\{2\\}", Basic, Some(false)),
            ("TO\\{1,\\}KEN", Basic, Some(true)),
            ("[[:digit:]]", Basic, Some(false)),
            ("\\bTOKEN\\b", Basic, Some(true)),
            ("TOK(EN|X)+", Extended, Some(true)),
            ("(foo|bar)baz", Extended, Some(false)),
            ("^[A-Z]+=", Extended, Some(true)),
            ("x{,3}a", Extended, Some(true)),
            ("\\(T\\)", Extended, Some(false)),
            // Back-references, collating classes, a negated letter range and
            // a quantifier with nothing to repeat are not read.
            ("\\(T\\)\\1", Basic, None),
            ("[[=a=]]", Basic, None),
            ("[^a-z]", Basic, None),
            ("+x", Extended, None),
            ("a**", Basic, None),
            ("x\\{3", Basic, None),
            ("(x", Extended, None),
            ("\\W", Basic, None),
        ] {
            assert_eq!(
                matches(pattern, syntax, env),
                expected,
                "{pattern} {syntax:?}"
            );
        }
        assert_eq!(matches("T.*", Basic, "caf\u{e9} TOKEN\n"), None);
        assert_eq!(matches("TOKEN", Basic, "caf\u{e9} TOKEN\n"), Some(true));
        let folded = GrepSearch::new(
            vec!["mixed[a-z]ase".into()],
            Basic,
            true,
            GrepExtent::Substring,
        )
        .unwrap();
        assert_eq!(folded.matches(env.as_bytes()), Some(true));
    }

    #[test]
    fn whole_words_and_lines_match_only_where_grep_can() {
        use GrepExtent::{Line, Word};
        use GrepSyntax::{Basic, Fixed};
        let env = "tier=blue\nteamname=example\nkey_id=a.b\n";
        for (pattern, syntax, extent, expected) in [
            ("blue", Fixed, Word, true),
            ("team", Fixed, Word, false),
            ("tier", Fixed, Word, true),
            ("key", Fixed, Word, false),
            ("a.b", Fixed, Word, true),
            ("a", Fixed, Word, true),
            ("blue", Fixed, Line, false),
            ("tier=blue", Fixed, Line, true),
            ("team.*", Basic, Word, true),
            ("t[a-z]*", Basic, Word, true),
            ("tea", Basic, Line, false),
            ("tier=.*", Basic, Line, true),
        ] {
            let search = GrepSearch::new(vec![pattern.into()], syntax, false, extent).unwrap();
            assert_eq!(
                search.matches(env.as_bytes()),
                Some(expected),
                "{pattern} {syntax:?} {extent:?}"
            );
        }
        let folded = GrepSearch::new(vec!["BLUE".into()], Fixed, true, Line).unwrap();
        assert_eq!(folded.matches(b"Blue\n"), Some(true));
    }
}
