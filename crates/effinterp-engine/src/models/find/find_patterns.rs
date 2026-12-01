use super::FIND_MAX_PATTERN_NAMES;

/// The name find tests with `-name`: the last component, trailing slashes
/// ignored.
pub(super) fn find_entry_name(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() && path.starts_with('/') {
        return "/";
    }
    trimmed.rsplit('/').next().unwrap_or(trimmed)
}

pub(super) enum FindToken {
    Literal(char),
    Any,
    Star,
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

/// Whether an unanchored exclusion pattern (GNU tar's default, Info-ZIP's
/// `-x`) drops the member `name` and so its whole subtree: the pattern, whose
/// `*` also matches `/`, matches the name or a trailing run of its
/// components. `None` for a pattern this does not read.
pub(in crate::models) fn unanchored_exclusion_drops(pattern: &str, name: &str) -> Option<bool> {
    let name = name.trim_matches('/');
    let mut suffix = name;
    loop {
        if find_fnmatch(pattern, suffix, false)? {
            return Some(true);
        }
        match suffix.split_once('/') {
            Some((_, rest)) => suffix = rest,
            None => return Some(false),
        }
    }
}

/// Whether an anchored exclusion pattern (Info-ZIP's `-x`, matched against
/// the whole name, `*` also matching `/`) drops the member `name` however it
/// is stored, with or without its leading `/`. `None` for a pattern this does
/// not read.
pub(in crate::models) fn anchored_exclusion_drops(pattern: &str, name: &str) -> Option<bool> {
    Some(
        find_fnmatch(pattern, name, false)?
            && find_fnmatch(pattern, name.trim_start_matches('/'), false)?,
    )
}

/// find's shell pattern test, fnmatch without FNM_PATHNAME or FNM_PERIOD:
/// `*`, `?` and bracket expressions also match `/` and a leading dot. C-locale
/// named classes such as `[[:alpha:]]` are read; `None` for a bracket
/// expression this does not read, a collating symbol (`[.`), an equivalence
/// class (`[=`) or an unknown class name (see `find_bracket`).
pub(super) fn find_fnmatch(pattern: &str, text: &str, fold: bool) -> Option<bool> {
    find_fnmatch_with_slash(pattern, text, fold, true)
}

pub(in crate::models) fn find_fnmatch_with_slash(
    pattern: &str,
    text: &str,
    fold: bool,
    match_slash: bool,
) -> Option<bool> {
    let fold_case = |value: &str| {
        if fold {
            value.to_lowercase()
        } else {
            value.to_owned()
        }
    };
    let tokens = find_pattern_tokens(&fold_case(pattern))?;
    let text: Vec<char> = fold_case(text).chars().collect();
    let mut row = vec![false; text.len() + 1];
    row[0] = true;
    for token in &tokens {
        let mut next = vec![false; text.len() + 1];
        if matches!(token, FindToken::Star) {
            next[0] = row[0];
            for i in 0..text.len() {
                next[i + 1] = row[i + 1] || next[i] && (match_slash || text[i] != '/');
            }
        } else {
            for (i, character) in text.iter().enumerate() {
                next[i + 1] = row[i]
                    && match token {
                        FindToken::Literal(literal) => literal == character,
                        FindToken::Class { negated, ranges } => {
                            (match_slash || *character != '/')
                                && (ranges
                                    .iter()
                                    .any(|(start, end)| start <= character && character <= end)
                                    != *negated)
                        }
                        FindToken::Any | FindToken::Star => match_slash || *character != '/',
                    };
            }
        }
        row = next;
    }
    Some(row[text.len()])
}

/// Parses a find pattern using C-locale bracket classes.
pub(super) fn find_pattern_tokens(pattern: &str) -> Option<Vec<FindToken>> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::new();
    let mut k = 0;
    while k < chars.len() {
        tokens.push(match chars[k] {
            '*' => FindToken::Star,
            '?' => FindToken::Any,
            '\\' if k + 1 < chars.len() => {
                k += 1;
                FindToken::Literal(chars[k])
            }
            '[' => match find_bracket(&chars[k + 1..])? {
                Some((negated, ranges, length)) => {
                    k += length;
                    FindToken::Class { negated, ranges }
                }
                None => FindToken::Literal('['),
            },
            character => FindToken::Literal(character),
        });
        k += 1;
    }
    Some(tokens)
}

/// A bracket expression after its `[`: whether it is negated, its ranges,
/// and how many characters it spans through its `]`. `Some(None)` when no
/// `]` closes it, so the `[` is literal. Named classes read as the C
/// locale's; `None` for a collating element or equivalence class.
#[allow(clippy::type_complexity)]
fn find_bracket(chars: &[char]) -> Option<Option<(bool, Vec<(char, char)>, usize)>> {
    let negated = matches!(chars.first(), Some('!' | '^'));
    let mut k = usize::from(negated);
    let mut ranges = Vec::new();
    // A range endpoint, `\` escaping the character after it.
    let endpoint = |k: &mut usize| -> Option<char> {
        let character = *chars.get(*k)?;
        if character == '\\' {
            *k += 1;
        }
        let character = *chars.get(*k)?;
        *k += 1;
        Some(character)
    };
    loop {
        let Some(&character) = chars.get(k) else {
            return Some(None);
        };
        if character == ']' && !ranges.is_empty() {
            return Some(Some((negated, ranges, k + 1)));
        }
        if character == '[' && matches!(chars.get(k + 1), Some('.' | '=')) {
            return None;
        }
        if character == '[' && chars.get(k + 1) == Some(&':') {
            let rest: String = chars[k + 2..].iter().collect();
            let Some((name, _)) = rest.split_once(":]") else {
                return Some(None);
            };
            ranges.extend(find_named_class(name)?);
            k += name.chars().count() + 4;
            continue;
        }
        let Some(start) = endpoint(&mut k) else {
            return Some(None);
        };
        if chars.get(k) == Some(&'-') && chars.get(k + 1).is_some_and(|next| *next != ']') {
            k += 1;
            let Some(end) = endpoint(&mut k) else {
                return Some(None);
            };
            ranges.push((start, end));
        } else {
            ranges.push((start, start));
        }
    }
}

/// The C locale's characters of a named bracket class.
fn find_named_class(name: &str) -> Option<Vec<(char, char)>> {
    Some(match name {
        "alpha" => vec![('A', 'Z'), ('a', 'z')],
        "digit" => vec![('0', '9')],
        "alnum" => vec![('0', '9'), ('A', 'Z'), ('a', 'z')],
        "upper" => vec![('A', 'Z')],
        "lower" => vec![('a', 'z')],
        "xdigit" => vec![('0', '9'), ('A', 'F'), ('a', 'f')],
        "space" => vec![(' ', ' '), ('\t', '\r')],
        "blank" => vec![(' ', ' '), ('\t', '\t')],
        "punct" => vec![('!', '/'), (':', '@'), ('[', '`'), ('{', '~')],
        "cntrl" => vec![('\0', '\x1f'), ('\x7f', '\x7f')],
        "print" => vec![(' ', '~')],
        "graph" => vec![('!', '~')],
        _ => return None,
    })
}

/// Every name a pattern without `*` or `?` matches, when there are at most
/// sixteen, so each can be looked up as an exact entry.
pub(super) fn find_pattern_names(pattern: &str, fold: bool) -> Option<Vec<String>> {
    let mut names = vec![String::new()];
    for token in find_pattern_tokens(pattern)? {
        let mut choices: Vec<char> = match token {
            FindToken::Literal(character) => vec![character],
            FindToken::Class {
                negated: false,
                ranges,
            } => {
                let mut choices = Vec::new();
                for (start, end) in ranges {
                    if (end as u32).saturating_sub(start as u32) as usize >= FIND_MAX_PATTERN_NAMES
                    {
                        return None;
                    }
                    choices.extend(start..=end);
                }
                choices
            }
            _ => return None,
        };
        if fold {
            if !choices.iter().all(char::is_ascii) {
                return None;
            }
            choices = choices
                .iter()
                .flat_map(|character| {
                    [
                        character.to_ascii_lowercase(),
                        character.to_ascii_uppercase(),
                    ]
                })
                .collect();
        }
        choices.sort_unstable();
        choices.dedup();
        if names.len() * choices.len() > FIND_MAX_PATTERN_NAMES {
            return None;
        }
        names = names
            .iter()
            .flat_map(|name| choices.iter().map(move |choice| format!("{name}{choice}")))
            .collect();
    }
    // No entry has an empty name, one with `/`, or the names `.` and `..`.
    names.retain(|name| !matches!(name.as_str(), "" | "." | "..") && !name.contains('/'));
    Some(names)
}

/// Filesystem globs for the entries a `-name` pattern matches. The glob's
/// wildcards do not match a leading dot, so a pattern that can match a
/// hidden name also gets globs that spell the dot. `None` when the pattern
/// does not translate.
pub(in crate::models) fn find_name_globs(pattern: &str, fold: bool) -> Option<Vec<String>> {
    // A locale-dependent equivalence class can select more than its written
    // character. Keep a simple surrounding name bound and allow any text
    // there; the caller still reports the unread predicate boundary.
    let mut tokens = find_pattern_tokens(pattern).or_else(|| {
        let (prefix, class) = pattern.split_once("[[=")?;
        let (class, suffix) = class.split_once("=]]")?;
        if class.is_empty()
            || [prefix, class, suffix]
                .iter()
                .any(|part| part.contains(['[', ']', '\\']))
        {
            return None;
        }
        find_pattern_tokens(&format!("{prefix}*{suffix}"))
    })?;
    tokens
        .dedup_by(|next, previous| matches!((next, previous), (FindToken::Star, FindToken::Star)));
    // `-`, `!` and `^` are special only inside a bracket expression.
    let spell_char = |character: char, bracketed: bool, glob: &mut String| {
        if matches!(character, '*' | '?' | '[' | ']' | '\\')
            || bracketed && matches!(character, '-' | '!' | '^')
        {
            glob.push('\\');
        }
        glob.push(character);
    };
    let spell = |tokens: &[FindToken]| -> Option<String> {
        let mut glob = String::new();
        for token in tokens {
            match token {
                FindToken::Literal('/') => return None,
                FindToken::Literal(character) if fold && character.is_ascii_alphabetic() => {
                    glob.push('[');
                    glob.push(character.to_ascii_lowercase());
                    glob.push(character.to_ascii_uppercase());
                    glob.push(']');
                }
                FindToken::Literal(character) => spell_char(*character, false, &mut glob),
                FindToken::Any => glob.push('?'),
                FindToken::Star => glob.push('*'),
                FindToken::Class { negated, ranges } => {
                    glob.push('[');
                    if *negated {
                        glob.push('!');
                    }
                    for &(start, end) in ranges {
                        if start > end {
                            return None;
                        }
                        let mut cases = vec![(start, end)];
                        if fold && start.is_ascii_alphabetic() && end.is_ascii_alphabetic() {
                            cases.push((start.to_ascii_lowercase(), end.to_ascii_lowercase()));
                            cases.push((start.to_ascii_uppercase(), end.to_ascii_uppercase()));
                        }
                        for (start, end) in cases {
                            spell_char(start, true, &mut glob);
                            if start != end {
                                glob.push('-');
                                spell_char(end, true, &mut glob);
                            }
                        }
                    }
                    glob.push(']');
                }
            }
        }
        Some(glob)
    };
    let mut globs = vec![spell(&tokens)?];
    let admits_dot = match tokens.first() {
        Some(FindToken::Star) => {
            // `*` may match the dot and more, or nothing before a dot.
            globs.push(format!(".{}", spell(&tokens)?));
            if matches!(tokens.get(1), Some(FindToken::Literal('.'))) {
                globs.push(spell(&tokens[1..])?);
            }
            false
        }
        Some(FindToken::Any) => true,
        Some(FindToken::Class { negated, ranges }) => {
            ranges
                .iter()
                .any(|&(start, end)| start <= '.' && '.' <= end)
                != *negated
        }
        _ => false,
    };
    if admits_dot {
        globs.push(format!(".{}", spell(&tokens[1..])?));
    }
    globs
        .iter()
        .all(|glob| effinterp_proto::validate_glob(glob).is_ok())
        .then_some(globs)
}

/// Whether a `-path` pattern holds for every entry below the start path
/// find spells `root`: the root's spelling and a `/`, then only `*`.
pub(super) fn find_path_selects_every_entry(pattern: &str, root: &str) -> bool {
    let rest = if root.ends_with('/') {
        pattern.strip_prefix(root)
    } else {
        pattern
            .strip_prefix(root)
            .and_then(|rest| rest.strip_prefix('/'))
    };
    rest.unwrap_or(pattern)
        .chars()
        .all(|character| character == '*')
        && pattern.contains('*')
}

/// A glob for every entry below `base` that a `-path` test with `pattern` can
/// pass, where the start path is spelled `spelled`. find matches the pattern
/// against the whole path it prints, the start path as spelled and the entry
/// below it, and its `*` crosses `/`: `*/.ssh/*` passes everything below any
/// `.ssh` directory, `BASE/**/.ssh/**`, and `./util/*` from `.` everything
/// below `BASE/util`. The glob may match more than the pattern passes, never
/// less.
///
/// `None` for a pattern this does not spell: one that ignores case, has a
/// wildcard other than a whole `*` between slashes, does not begin with `*`
/// or the start path, or names a directory the start path already lies
/// under.
pub(super) fn find_path_glob(
    pattern: &str,
    fold: bool,
    spelled: &str,
    base: &str,
) -> Option<String> {
    if fold || pattern.contains(['?', '[', '\\']) || spelled.contains(['*', '?', '[', '\\']) {
        return None;
    }
    let start = format!("{}/", spelled.trim_end_matches('/'));
    let below = match pattern.strip_prefix(start.as_str()) {
        Some(below) => below,
        None if pattern.starts_with("*/") => pattern,
        None => return None,
    };
    let mut glob = base.to_owned();
    for segment in below.split('/') {
        if segment == "*" {
            glob.push_str("/**");
        } else if segment.is_empty()
            || segment.contains('*')
            || format!("/{start}").contains(&format!("/{segment}/"))
        {
            return None;
        } else {
            glob.push('/');
            glob.push_str(&crate::paths::escape_fs_glob_path(segment));
        }
    }
    Some(glob)
}
