//! How pathname expansion spells shell patterns for downstream matchers.

use crate::program_roles::{ProgramCapability, shell_has_capability};
use effinterp_proto::{
    BoundaryClass, BoundaryReason, Fact, ObservationOutcome, PathKind, PathPlatform, ResourceExpr,
};

use crate::builder::{PlanBuilder, ScriptInterpreter};
use crate::paths::{join_cwd, shell_glob_path};
use crate::shell::lex::ShellSpan;
use crate::shell::shell_env::ShellEnv;
use crate::shell::{Converted, Shell};
use crate::word::{Word, WordPart};

use super::super::redirection::DESCRIPTOR_PARAMETER;
use super::MAX_DOTGLOB_COMPONENTS;

/// Whether unquoted text carries a filename pattern. Beyond the plain
/// metacharacters, an extended glob group opens with `+(`, `@(` or `!(`.
pub(super) fn has_pathname_pattern_syntax(text: &str) -> bool {
    text.contains(['*', '?', '['])
        || text
            .match_indices('(')
            .any(|(at, _)| text[..at].ends_with(['+', '@', '!']))
}

/// The patterns that select under bash's default matching what `pattern`
/// selects under `dotglob`, where a wildcard that starts a component also
/// takes a leading `.`: `pattern` itself, and each reading with a `.` spelled
/// where such components start. A class leads to a hidden name only where it
/// can match `.`. None for a `**` component, or more such components than
/// are read.
pub(in crate::shell::eval) fn dotglob_patterns(pattern: &str) -> Option<Vec<String>> {
    let mut patterns = vec![String::new()];
    let mut hidden = 0;
    for (index, component) in pattern.split('/').enumerate() {
        let shown = if component.starts_with("**") {
            return None;
        } else if component.starts_with('*') {
            Some(format!(".{component}"))
        } else if let Some(rest) = component.strip_prefix('?') {
            Some(format!(".{rest}"))
        } else if let Some(body) = component.strip_prefix('[') {
            bracket_class_end(body)
                .filter(|end| {
                    let class = &body[..end - 1];
                    class.starts_with(['!', '^'])
                        || class.contains(['.', '-'])
                        || class.contains("[:")
                })
                .map(|end| format!(".{}", &body[end..]))
        } else if component.len() > 1
            && component.starts_with(['?', '*', '+', '@', '!'])
            && component[1..].starts_with('(')
        {
            Some(".*".to_owned())
        } else {
            None
        };
        let variants = match shown {
            Some(shown) => {
                hidden += 1;
                if hidden > MAX_DOTGLOB_COMPONENTS {
                    return None;
                }
                vec![component.to_owned(), shown]
            }
            None => vec![component.to_owned()],
        };
        patterns = patterns
            .iter()
            .flat_map(|prefix| {
                variants.iter().map(move |variant| {
                    if index == 0 {
                        variant.clone()
                    } else {
                        format!("{prefix}/{variant}")
                    }
                })
            })
            .collect();
    }
    Some(patterns)
}

/// `pattern` as `nocaseglob` matches it: each component with a wildcard,
/// the ones bash matches against the names its directory holds, folded by
/// `fold_case`; the others as spelled.
pub(in crate::shell::eval) fn fold_wildcard_components(pattern: &str) -> String {
    pattern
        .split('/')
        .map(|component| {
            if component.contains(['*', '?', '[', '(']) {
                fold_case(component)
            } else {
                component.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// The length of a bracket class's body and its closing `]`, read after its
/// opening `[`: a leading `!` or `^` and a first `]` are members. None for
/// a class that does not close.
fn bracket_class_end(body: &str) -> Option<usize> {
    let mut characters = body.char_indices().peekable();
    if let Some((_, '!' | '^')) = characters.peek() {
        characters.next();
    }
    if let Some((_, ']')) = characters.peek() {
        characters.next();
    }
    while let Some((at, character)) = characters.next() {
        match character {
            '\\' => {
                characters.next();
            }
            ']' => return Some(at + 1),
            _ => {}
        }
    }
    None
}

/// `component` matching each ASCII letter in either case: `a` reads as
/// `[aA]`, and a bracket class takes the other case of its members too. A
/// class naming a character class (`[[:upper:]]`) takes every letter.
fn fold_case(component: &str) -> String {
    let mut folded = String::new();
    let mut rest = component;
    while let Some(character) = rest.chars().next() {
        rest = &rest[character.len_utf8()..];
        match character {
            '\\' => {
                let Some(escaped) = rest.chars().next() else {
                    folded.push('\\');
                    break;
                };
                rest = &rest[escaped.len_utf8()..];
                if escaped.is_ascii_alphabetic() {
                    folded.push_str(&either_case(escaped));
                } else {
                    folded.push('\\');
                    folded.push(escaped);
                }
            }
            '[' => match bracket_class_end(rest) {
                Some(end) => {
                    let body = &rest[..end - 1];
                    rest = &rest[end..];
                    let (negation, members) = match body.strip_prefix(['!', '^']) {
                        Some(members) => (&body[..1], members),
                        None => ("", body),
                    };
                    let other = if members.contains("[:") {
                        "[:alpha:]".to_owned()
                    } else {
                        // Each letter swapped and the rest kept, so a range
                        // `a-f` adds `A-F`.
                        members
                            .chars()
                            .map(|member| {
                                if member.is_ascii_uppercase() {
                                    member.to_ascii_lowercase()
                                } else {
                                    member.to_ascii_uppercase()
                                }
                            })
                            .collect()
                    };
                    folded.push('[');
                    folded.push_str(negation);
                    folded.push_str(members);
                    folded.push_str(&other);
                    folded.push(']');
                }
                None => folded.push('['),
            },
            letter if letter.is_ascii_alphabetic() => folded.push_str(&either_case(letter)),
            other => folded.push(other),
        }
    }
    folded
}

fn either_case(letter: char) -> String {
    format!(
        "[{}{}]",
        letter.to_ascii_lowercase(),
        letter.to_ascii_uppercase()
    )
}

/// Whether the pattern text `parts` spell so far leaves a bracket class
/// open, so a later unquoted `]` closes it: in `[*'(']x`, the quoted `(` is
/// a member of the class `[*(]`. A quoted literal inside the class only
/// adds members, and a part that is not text ends the reading.
pub(super) fn leaves_glob_bracket_open(parts: &[WordPart]) -> bool {
    // Inside a class: whether a member has been read, so a `]` closes it,
    // and whether the next character may still negate it.
    let mut class: Option<(bool, bool)> = None;
    for part in parts {
        match part {
            WordPart::Glob(text) => {
                let mut characters = text.chars();
                while let Some(character) = characters.next() {
                    class = match (class, character) {
                        (None, '\\') => {
                            characters.next();
                            None
                        }
                        (None, '[') => Some((false, true)),
                        (None, _) => None,
                        (Some((false, true)), '!' | '^') => Some((false, false)),
                        (Some((true, _)), ']') => None,
                        (Some(_), '\\') => {
                            characters.next();
                            Some((true, false))
                        }
                        (Some(_), _) => Some((true, false)),
                    };
                }
            }
            WordPart::Literal(text) if !text.is_empty() => {
                class = class.map(|_| (true, false));
            }
            WordPart::Literal(_) => {}
            _ => class = None,
        }
    }
    class.is_some()
}

/// Pathname expansion follows parameter expansion only outside quotes. Keep
/// finite alternatives so each bound value retains its own wildcard syntax.
/// Inside a pattern, all unquoted expansion bytes (including escapes and class
/// delimiters) participate in that syntax, even without their own wildcard.
pub(super) fn expand_unquoted_globs(
    parts: &mut [WordPart],
    in_pattern: bool,
    platform: PathPlatform,
) {
    for part in parts {
        match part {
            WordPart::Literal(value) if in_pattern || value.contains(['*', '?', '[']) => {
                // An unquoted expansion's bytes participate in the shell's
                // glob grammar. Git Bash treats every backslash in a Windows
                // path fragment as a separator, including HOMEPATH and a
                // relative fragment joined to a drive or MSYS mount.
                let value = if platform == PathPlatform::Windows {
                    value.replace('\\', "/")
                } else {
                    std::mem::take(value)
                };
                *part = WordPart::Glob(value);
            }
            // A descriptor number is one digit string: it never splits into
            // fields and holds no pattern character.
            WordPart::Value(ResourceExpr::Parameter { name })
                if name.starts_with(DESCRIPTOR_PARAMETER) => {}
            // This symbol names the field selected by the expansion, after
            // splitting and globbing. A surrounding pattern is a new selection.
            WordPart::Value(ResourceExpr::Property { name, .. })
                if name == "shell.expansion" && !in_pattern => {}
            // Captured resources are not shell fields: their bytes may split or
            // expand into pathnames. Preserve them only in quoted expansions.
            WordPart::Value(value)
                if !in_pattern
                    && (value.background_launch().is_some()
                        || value.captured_file_path().is_some()
                        || super::field_splitting::printed_segment_or_nothing(value)) => {}
            WordPart::Value(_) => *part = WordPart::Unknown,
            WordPart::Union(alternatives) => {
                for alternative in alternatives {
                    expand_unquoted_globs(&mut alternative.parts, in_pattern, platform);
                }
            }
            _ => {}
        }
    }
}

/// The scheme of a pattern spelled as a URL, `SCHEME://...`.
fn url_scheme(pattern: &str) -> Option<&str> {
    let (scheme, _) = pattern.split_once("://")?;
    (scheme.starts_with(|ch: char| ch.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '.' | '-')))
    .then_some(scheme)
}

/// The word bash leaves for an unmatched URL pattern: the URL as written.
fn spell_literally(converted: &mut Converted, url: String) {
    converted.raw.clone_from(&url);
    converted.word = Word::literal(url);
}

/// The URL text bash leaves for a pattern that matches no pathname.
enum UnmatchedUrl {
    /// The pattern matches nothing.
    Certain(String),
    /// The host does not show whether the pattern matches.
    Possible(String),
}

impl Shell<'_> {
    /// Preserve unmatched URL text before shell options change how a pattern
    /// is spelled. Downstream pathname matchers use Bash's default options.
    pub(super) fn glob_under_options(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        span: ShellSpan,
        word: &mut Word,
    ) {
        if let Some(UnmatchedUrl::Certain(url)) = self.unmatched_url_pattern(builder, env, word) {
            *word = Word::literal(url);
        }
        if (env.nocaseglob || env.dotglob)
            && word
                .parts
                .iter()
                .any(|part| matches!(part, WordPart::Glob(_)))
        {
            let resolved = (!env.dotglob)
                .then(|| self.case_insensitive_glob(builder, env, word))
                .flatten();
            // Under `dotglob` the pattern stays one word here, and
            // `expand_words` reads it as the fields `dotglob_patterns` names.
            let spelled = match word.parts.as_slice() {
                [WordPart::Glob(pattern)] => {
                    let pattern = shell_glob_path(pattern, self.nest.path_platform);
                    if env.dotglob && dotglob_patterns(&pattern).is_none() {
                        None
                    } else {
                        Some(Word::new(vec![WordPart::Glob(if env.nocaseglob {
                            fold_wildcard_components(&pattern)
                        } else {
                            pattern.into_owned()
                        })]))
                    }
                }
                _ => None,
            };
            match resolved.or(spelled) {
                Some(resolved) => *word = resolved,
                None => self.opaque_boundary(
                    builder,
                    BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                    BoundaryClass::Unsupported,
                    "pathname expansion under nocaseglob or dotglob cannot be spelled as a pattern",
                    span,
                ),
            }
        }
    }

    /// Apply pathname expansion to separate argv fields. Under `dotglob`,
    /// each hidden-name pattern becomes a field of its own.
    pub(super) fn glob_fields_under_options(
        &self,
        builder: &PlanBuilder,
        env: &ShellEnv,
        choices: &mut [Vec<Converted>],
    ) {
        // Fields split from an unquoted expansion. Under `nocaseglob`
        // `convert_word` already folded a pattern, which then no longer
        // spells the word.
        for converted in choices.iter_mut().flatten().filter(|_| !env.nocaseglob) {
            if let Some(UnmatchedUrl::Certain(url)) =
                self.unmatched_url_pattern(builder, env, &converted.word)
            {
                spell_literally(converted, url);
            }
        }
        // Under `dotglob` a pattern selects what its readings with a
        // leading `.` select as well, each as fields of its own.
        if env.dotglob {
            for choice in choices {
                *choice = std::mem::take(choice)
                    .into_iter()
                    .flat_map(|converted| {
                        let patterns = match converted.word.parts.as_slice() {
                            [WordPart::Glob(pattern)] => {
                                dotglob_patterns(&shell_glob_path(pattern, self.nest.path_platform))
                            }
                            _ => None,
                        };
                        match patterns {
                            Some(patterns) => patterns
                                .into_iter()
                                .map(|pattern| Converted {
                                    word: Word::new(vec![WordPart::Glob(pattern.clone())]),
                                    raw: pattern,
                                    ..converted.clone()
                                })
                                .collect(),
                            None => vec![converted],
                        }
                    })
                    .collect();
            }
        }
    }

    /// Where the walk cannot show whether an unquoted URL's pattern matches,
    /// as after a step it cannot read, bash runs the command either with the
    /// URL as written or with the names it matched: both are argv readings.
    /// Each argv gains one more reading that holds every such URL as
    /// written, so each literal URL is judged while the pattern reading keeps
    /// the matches. One reading for the whole argv, not one per word, keeps
    /// the readings linear in the number of URLs.
    pub(super) fn add_literal_url_readings(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        variants: &mut Vec<Vec<Converted>>,
    ) {
        if env.nocaseglob {
            return;
        }
        let mut literal_variants = Vec::new();
        for variant in variants.iter() {
            let mut literal = None;
            for (field, converted) in variant.iter().enumerate() {
                if let Some(UnmatchedUrl::Possible(url)) =
                    self.unmatched_url_pattern(builder, env, &converted.word)
                {
                    let literal: &mut Vec<Converted> =
                        literal.get_or_insert_with(|| variant.clone());
                    spell_literally(&mut literal[field], url);
                }
            }
            literal_variants.extend(literal);
        }
        for literal in literal_variants {
            let Some(span) = literal.first().map(|converted| converted.span) else {
                continue;
            };
            let bytes = literal.iter().map(crate::shell::converted_bytes).sum();
            if !self.charge(builder, literal.len() as u64, bytes, span) {
                return;
            }
            variants.push(literal);
        }
    }

    /// Under `nocaseglob`, bash matches a pattern against the entries its
    /// directory really holds, whatever their case. The case-sensitive path
    /// manifest cannot certify that, but a complete host listing of the one
    /// directory the final component searches can. The word resolves only when
    /// exactly one entry matches; no listing, no match, several matches, or a
    /// pattern this matching cannot fold keeps the boundary.
    fn case_insensitive_glob(
        &self,
        builder: &PlanBuilder,
        env: &ShellEnv,
        word: &Word,
    ) -> Option<Word> {
        let [WordPart::Glob(pattern)] = word.parts.as_slice() else {
            return None;
        };
        // A bracket expression does not survive case folding.
        if pattern
            .rsplit('/')
            .next()
            .is_some_and(|name| name.contains('['))
        {
            return None;
        }
        let (directory, name, _, entries) = self.glob_directory_listing(builder, env, pattern)?;
        let folded = name.to_lowercase();
        let mut matched = None;
        for entry in &entries {
            let entry = entry.rsplit('/').next().unwrap_or(entry);
            if effinterp_proto::glob_match(&folded, &entry.to_lowercase()).ok()? {
                if matched.is_some() {
                    return None;
                }
                matched = Some(entry);
            }
        }
        let entry = matched?;
        Some(Word::literal(match directory {
            Some("/") => format!("/{entry}"),
            Some(directory) => format!("{directory}/{entry}"),
            None => entry.to_owned(),
        }))
    }

    /// The word bash leaves for a URL that holds a pattern character, as in
    /// an unquoted `https://host/path?q=1`, when the pattern matches nothing
    /// (`url_pattern_matches`): certainly, or possibly where the host does
    /// not show whether it matches, as after a step the walk cannot read.
    /// Bash then leaves the word unchanged, unless `nullglob` or `failglob`
    /// is on. Called before `nocaseglob` folds the pattern, so the pattern
    /// still spells the word. Other POSIX shells leave it unchanged too;
    /// zsh's default `NOMATCH` stops the command instead, so where the shell
    /// may be zsh, or is one Nah cannot recover, the word stays unresolved.
    fn unmatched_url_pattern(
        &self,
        builder: &PlanBuilder,
        env: &ShellEnv,
        word: &Word,
    ) -> Option<UnmatchedUrl> {
        let [WordPart::Glob(pattern)] = word.parts.as_slice() else {
            return None;
        };
        url_scheme(pattern)?;
        let leaves_unchanged = match builder.script_interpreter() {
            ScriptInterpreter::Root | ScriptInterpreter::Unknown => true,
            ScriptInterpreter::Program(program) => {
                shell_has_capability(program, ProgramCapability::UnmatchedPatternLiteral)
            }
            ScriptInterpreter::Unresolved => false,
        };
        if !leaves_unchanged {
            return None;
        }
        if env.nullglob || env.failglob {
            return None;
        }
        let matches = self.url_pattern_matches(builder, env, pattern);
        if matches == Some(true) {
            return None;
        }
        // Quote removal: the pattern escapes each quoted character.
        let mut literal = String::new();
        let mut characters = pattern.chars();
        while let Some(character) = characters.next() {
            literal.push(match character {
                '\\' => characters.next()?,
                character => character,
            });
        }
        Some(match matches {
            Some(_) => UnmatchedUrl::Certain(literal),
            None => UnmatchedUrl::Possible(literal),
        })
    }

    /// Whether a URL pattern may match a pathname, or `None` when the host
    /// does not show it. A match lies beneath `./SCHEME:`, the URL's first
    /// component, so the components are followed from the working
    /// directory: a literal one must exist, and be a directory where the
    /// pattern goes on, and the first one holding a wildcard is matched
    /// against its directory's listing. No match is proven only when a
    /// component ends every path, and only while nothing the call did may
    /// have changed what lies beneath `./SCHEME:`.
    fn url_pattern_matches(
        &self,
        builder: &PlanBuilder,
        env: &ShellEnv,
        pattern: &str,
    ) -> Option<bool> {
        let wildcard = |text: &str| {
            let mut characters = text.chars();
            while let Some(character) = characters.next() {
                match character {
                    '\\' => {
                        characters.next();
                    }
                    '*' | '?' | '[' => return true,
                    _ => {}
                }
            }
            false
        };
        let scheme = url_scheme(pattern)?;
        if !builder.is_host_realm() {
            return None;
        }
        let mut directory = env.cwd.as_deref()?.trim_end_matches('/').to_owned();
        let budget = builder.budget();
        let scheme_directory = format!("{directory}/{scheme}:");
        if !scheme_directory.starts_with('/')
            || budget
                .initial_listing_refusal(&scheme_directory, budget.unmodeled_steps())
                .is_some()
            || !matches!(
                builder.written_source(&scheme_directory, |_, _| false),
                crate::builder::WrittenSource::Host
            )
        {
            return None;
        }
        let components = pattern
            .split('/')
            .filter(|component| !component.is_empty())
            .collect::<Vec<_>>();
        for (index, component) in components.iter().enumerate() {
            let last = index + 1 == components.len();
            if wildcard(component) {
                let ObservationOutcome::Listing(listing) =
                    budget.observe_listing(&directory, Some(1), budget.unmodeled_steps())
                else {
                    return None;
                };
                // A bracket expression does not survive case folding.
                if env.nocaseglob && component.contains('[') {
                    return None;
                }
                let component = if env.nocaseglob {
                    component.to_lowercase()
                } else {
                    (*component).to_owned()
                };
                let mut matched = false;
                for entry in &listing.entries {
                    let name = if env.nocaseglob {
                        entry.path.to_lowercase()
                    } else {
                        entry.path.clone()
                    };
                    matched |= effinterp_proto::glob_match_hidden(&component, &name).ok()?;
                }
                // Beyond a matched wildcard component the pattern reaches
                // several directories; they are not followed.
                return Some(matched);
            }
            let mut name = String::new();
            let mut characters = component.chars();
            while let Some(character) = characters.next() {
                name.push(match character {
                    '\\' => characters.next()?,
                    character => character,
                });
            }
            directory = format!("{directory}/{name}");
            let ObservationOutcome::Path(fact) = budget.observe_path(&directory) else {
                return None;
            };
            let target = match &fact.followed {
                Fact::Known(target) => target.kind.known().copied(),
                Fact::Unavailable(_) => (fact.kind != PathKind::Symlink).then_some(fact.kind),
            };
            match target? {
                PathKind::Missing => return Some(false),
                PathKind::Directory if !last => {}
                _ if !last => return Some(false),
                _ => return Some(true),
            }
        }
        None
    }

    /// The literal directory spelling and final component of `pattern`, the
    /// directory it searches, and that directory's served listing. Wildcards
    /// or escapes before the final component search more than one directory.
    pub(in crate::shell) fn glob_directory_listing<'p>(
        &self,
        builder: &PlanBuilder,
        env: &ShellEnv,
        pattern: &'p str,
    ) -> Option<(Option<&'p str>, &'p str, String, Vec<String>)> {
        let (directory, name) = match pattern.rsplit_once('/') {
            Some(("", name)) => (Some("/"), name),
            Some((directory, name)) => (Some(directory), name),
            None => (None, pattern),
        };
        if directory.is_some_and(|directory| directory.contains(['*', '?', '[', '\\']))
            || !builder.is_host_realm()
        {
            return None;
        }
        let cwd = env.cwd.as_deref()?;
        let searched = join_cwd(cwd, directory.unwrap_or("."));
        if !searched.starts_with('/') {
            return None;
        }
        let entries = self
            .nest
            .source_siblings(&format!("{}/{name}", searched.trim_end_matches('/')))?;
        Some((directory, name, searched, entries))
    }
}
