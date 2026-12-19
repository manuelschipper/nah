//! Pathname-expansion words carried from `echo`/`printf` into a nested shell
//! script (`echo rm -rf /* | sh`, `bash <(echo rm -rf ~/*)`, `sh -c "$(echo rm -rf /*)"`).
//!
//! A pathname-expansion word prints its matching entries (or itself when
//! unmatched without `nullglob`), which in a nested shell has the same reach as
//! the pattern itself when the printed words land only as standalone operands
//! of commands whose heads are fixed. Any position where word splitting or
//! globbing of an entry name could alter command words fails closed.

use effinterp_proto::{PathPlatform, ResourceExpr};

use crate::models::{PrintedPathDelimiter, PrintedPaths};
use crate::shell::lex::{Seg, ShellSpan, WordTok};
use crate::shell::parse::{ShellItem, ShellSimpleCommand};
use crate::shell::shell_env::ShellEnv;
use crate::shell::{Shell, lex, parse};
use crate::word::{Word, WordPart};

use super::word_expansion::field_splitting::{effective_ifs, word_from_split_field};
use super::word_expansion::pathname_expansion::{dotglob_patterns, fold_wildcard_components};

/// Characters in a glob pattern that would split, quote, escape, or trigger
/// shell syntax or extglob expansion when carried into a nested shell script.
fn is_unsafe_pattern_char(ch: char) -> bool {
    ch == '\0'
        || ch.is_whitespace()
        || matches!(
            ch,
            ';' | '|'
                | '&'
                | '('
                | ')'
                | '<'
                | '>'
                | '\''
                | '"'
                | '`'
                | '$'
                | '#'
                | '\\'
                | '{'
                | '}'
        )
}

/// Whether `pattern` is a standard POSIX pathname-expansion pattern (`*`, `?`,
/// or a closed `[...]`) free of whitespace, shell metacharacters, escapes, and
/// extglob groups, so carrying it into a nested shell operand preserves its
/// exact token boundary.
pub(in crate::shell) fn is_carryable_printed_pattern(pattern: &str) -> bool {
    if pattern.is_empty() || pattern.starts_with('~') || pattern.chars().any(is_unsafe_pattern_char)
    {
        return false;
    }
    if pattern.contains(['*', '?']) {
        return true;
    }
    // `[` alone without a closing `]` is not a pathname pattern.
    pattern
        .find('[')
        .is_some_and(|open| pattern[open + 1..].contains(']'))
}

/// Whether literal text (such as an expanded `$HOME` or a quoted prefix inside
/// a glob word) is safe to splice into a carried glob pattern without changing
/// how the nested shell tokenizes or globs it. A Windows separator is accepted
/// because callers encode and canonicalize it before testing carryability.
pub(in crate::shell::eval) fn is_plain_pattern_literal(text: &str, platform: PathPlatform) -> bool {
    !text.chars().any(|ch| {
        (is_unsafe_pattern_char(ch) && !(platform == PathPlatform::Windows && ch == '\\'))
            || matches!(ch, '*' | '?' | '[' | ']')
    })
}

impl Shell<'_> {
    /// Home directory for tilde expansion in a printer argument (`~` or `~/`).
    pub(super) fn resolved_tilde_home(&self, env: &ShellEnv) -> Option<String> {
        if env.unread_source {
            return None;
        }
        let home = if env.unset.contains("HOME") {
            self.nest.account_home()?.to_string()
        } else {
            self.fixed_parameter_text(env, "HOME")?
        };
        (!home.is_empty()).then_some(home)
    }

    /// Expand a post-brace `WordTok` into pathname-expansion glob word(s) when
    /// it carries standard unquoted glob syntax (with tilde expansion applied
    /// first, matching bash's expansion order). Returns `None` for plain
    /// literals, extglobs, unestablished expansions, or unsafe prefixes.
    pub(super) fn pathname_pattern_words(
        &self,
        env: &ShellEnv,
        tok: &WordTok,
    ) -> Option<Vec<Word>> {
        let mut pattern = String::new();
        let mut has_unquoted_glob = false;
        let mut open_bracket = false;
        for (index, segment) in tok.segs.iter().enumerate() {
            match segment {
                Seg::Literal {
                    text,
                    quoted: false,
                } if index == 0 && text.starts_with("~/") => {
                    let home = self.resolved_tilde_home(env)?;
                    if !is_plain_pattern_literal(&home, self.nest.path_platform) {
                        return None;
                    }
                    let tail = &text[1..];
                    if tail.contains(['~', '(']) {
                        return None;
                    }
                    if tail.contains(['*', '?']) {
                        has_unquoted_glob = true;
                    }
                    for ch in tail.chars() {
                        if open_bracket && ch == ']' {
                            has_unquoted_glob = true;
                            open_bracket = false;
                        } else if ch == '[' {
                            open_bracket = true;
                        }
                    }
                    pattern.push_str(&crate::paths::escape_fs_glob_path(&home));
                    pattern.push_str(tail);
                }
                Seg::Literal {
                    text,
                    quoted: false,
                } => {
                    if text.contains(['~', '(']) {
                        return None;
                    }
                    if text.contains(['*', '?']) {
                        has_unquoted_glob = true;
                    }
                    for ch in text.chars() {
                        if open_bracket && ch == ']' {
                            has_unquoted_glob = true;
                            open_bracket = false;
                        } else if ch == '[' {
                            open_bracket = true;
                        }
                    }
                    pattern.push_str(text);
                }
                Seg::Literal { text, quoted: true } => {
                    let escaped = crate::paths::escape_fs_glob_path(text);
                    let text = crate::paths::shell_glob_path(&escaped, self.nest.path_platform);
                    if !is_plain_pattern_literal(&text, self.nest.path_platform) {
                        return None;
                    }
                    pattern.push_str(&text);
                }
                Seg::Env { name, quoted: true } => {
                    let value = self.fixed_parameter_text(env, name)?;
                    if !is_plain_pattern_literal(&value, self.nest.path_platform) {
                        return None;
                    }
                    pattern.push_str(&crate::paths::escape_fs_glob_path(&value));
                }
                Seg::Env {
                    name,
                    quoted: false,
                } => {
                    let ifs = effective_ifs(env)?;
                    let value = self.fixed_parameter_text(env, name)?;
                    if !is_plain_pattern_literal(&value, self.nest.path_platform)
                        || value.chars().any(|ch| ifs.contains(ch))
                    {
                        return None;
                    }
                    pattern.push_str(&crate::paths::escape_fs_glob_path(&value));
                }
                _ => return None,
            }
        }
        let pattern = crate::paths::shell_glob_path(&pattern, self.nest.path_platform).into_owned();
        if !has_unquoted_glob || !is_carryable_printed_pattern(&pattern) {
            return None;
        }
        let folded = if env.nocaseglob {
            fold_wildcard_components(&pattern)
        } else {
            pattern
        };
        if env.dotglob {
            let expanded = dotglob_patterns(&folded)?;
            if expanded.iter().any(|p| !is_carryable_printed_pattern(p)) {
                return None;
            }
            Some(
                expanded
                    .into_iter()
                    .map(|p| Word::new(vec![WordPart::Glob(p)]))
                    .collect(),
            )
        } else {
            Some(vec![Word::new(vec![WordPart::Glob(folded)])])
        }
    }
}

/// Convert a `Word` composed only of literal and `printed_pattern` parts into
/// a `ResourceExpr` for command substitution value recovery.
pub(super) fn printed_pattern_word_to_resource(word: Word) -> Option<ResourceExpr> {
    let mut parts = Vec::with_capacity(word.parts.len());
    for part in word.parts {
        match part {
            WordPart::Literal(value) if !value.is_empty() => {
                parts.push(ResourceExpr::Literal { value });
            }
            WordPart::Literal(_) => {}
            WordPart::Value(value) if value.printed_pattern_parts().is_some() => {
                parts.push(value);
            }
            _ => return None,
        }
    }
    match <[_; 1]>::try_from(parts) {
        Ok([only]) => Some(only),
        Err(parts) if parts.is_empty() => None,
        Err(parts) => Some(ResourceExpr::Join { parts }),
    }
}

enum PrintedSegment<'a> {
    Text(&'a str),
    Pattern(&'a str),
}

fn collect_resource_segments<'a>(
    expr: &'a ResourceExpr,
    consumer_cwd: Option<&str>,
    out: &mut Vec<PrintedSegment<'a>>,
) -> bool {
    match expr {
        ResourceExpr::Literal { value } => {
            if !value.is_empty() {
                out.push(PrintedSegment::Text(value));
            }
            true
        }
        ResourceExpr::Join { parts } => parts
            .iter()
            .all(|part| collect_resource_segments(part, consumer_cwd, out)),
        expr => {
            let Some((glob, producer_cwd)) = expr.printed_pattern_parts() else {
                return false;
            };
            if !is_carryable_printed_pattern(glob) {
                return false;
            }
            if !crate::paths::is_absolute(glob) && producer_cwd != consumer_cwd {
                return false;
            }
            out.push(PrintedSegment::Pattern(glob));
            true
        }
    }
}

fn collect_word_segments<'a>(
    word: &'a Word,
    consumer_cwd: Option<&str>,
    out: &mut Vec<PrintedSegment<'a>>,
) -> bool {
    for part in &word.parts {
        match part {
            WordPart::Literal(value) => {
                if !value.is_empty() {
                    out.push(PrintedSegment::Text(value));
                }
            }
            WordPart::Value(expr) => {
                // Only accept `WordPart::Value` pieces that themselves carry a
                // printed pattern; a sibling `ResourceExpr::Literal` from
                // `$(cat FILE)` must stay with its capture-ordering path.
                let before = out.len();
                if !collect_resource_segments(expr, consumer_cwd, out) {
                    return false;
                }
                if !out[before..]
                    .iter()
                    .any(|seg| matches!(seg, PrintedSegment::Pattern(_)))
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

/// Whether `expr` carries any `shell.printed_pattern` value. Unquoted captures
/// and variable uses under the default IFS expand carried patterns to
/// `WordPart::Glob` during field splitting; any `printed_pattern` that still
/// reaches filesystem path resolution (e.g. quoted `"$(echo ~/*)"`, non-default
/// IFS, or mixed with adjacent text) stays unresolved.
pub(crate) fn contains_printed_pattern(expr: &ResourceExpr) -> bool {
    if expr.printed_pattern_parts().is_some() {
        return true;
    }
    match expr {
        ResourceExpr::Join { parts }
        | ResourceExpr::Union {
            alternatives: parts,
        } => parts.iter().any(contains_printed_pattern),
        ResourceExpr::Property { base, .. } => contains_printed_pattern(base),
        _ => false,
    }
}

/// Split collected literal and `printed_pattern` segments on default-IFS
/// whitespace (`' '`, `'\t'`, `'\n'`), requiring every carried pattern to stand
/// on its own (bounded on both sides by stream ends or default-IFS whitespace)
/// so adjacent text or another pattern cannot fuse onto its matches.
fn split_printed_segments(
    segments: &[PrintedSegment<'_>],
    mut make_literal: impl FnMut(&str) -> Option<Word>,
) -> Option<Vec<Word>> {
    if !segments
        .iter()
        .any(|seg| matches!(seg, PrintedSegment::Pattern(_)))
    {
        return None;
    }
    let mut fields = Vec::new();
    let mut current_literal = String::new();
    let mut at_boundary = true;
    for segment in segments {
        match segment {
            PrintedSegment::Text(text) => {
                if text.contains('\0') {
                    return None;
                }
                for ch in text.chars() {
                    if matches!(ch, ' ' | '\t' | '\n') {
                        if !current_literal.is_empty() {
                            fields.push(make_literal(&current_literal)?);
                            current_literal.clear();
                        }
                        at_boundary = true;
                    } else {
                        // Non-whitespace immediately following a pattern fuses onto
                        // the pattern's last match.
                        if !at_boundary && current_literal.is_empty() {
                            return None;
                        }
                        current_literal.push(ch);
                        at_boundary = false;
                    }
                }
            }
            PrintedSegment::Pattern(glob) => {
                if !at_boundary {
                    return None;
                }
                fields.push(Word::new(vec![WordPart::Glob((*glob).to_owned())]));
                at_boundary = false;
            }
        }
    }
    if !current_literal.is_empty() {
        fields.push(make_literal(&current_literal)?);
    }
    (!fields.is_empty()).then_some(fields)
}

/// Recover argv fields from a lone unquoted capture or variable value carrying
/// one or more `shell.printed_pattern` segments under the default IFS (` \t\n`).
///
/// Each carried pattern becomes a standalone `WordPart::Glob` when bounded by
/// default-IFS whitespace and valid in `consumer_cwd`; literal fields between
/// patterns undergo the same unquoted pathname expansion as literal captures.
pub(in crate::shell::eval) fn split_printed_pattern_fields(
    expr: &ResourceExpr,
    consumer_cwd: Option<&str>,
) -> Option<Vec<Word>> {
    let mut segments = Vec::new();
    if !collect_resource_segments(expr, consumer_cwd, &mut segments) {
        return None;
    }
    split_printed_segments(&segments, |literal| {
        if literal.contains('\\') {
            return None;
        }
        let word = word_from_split_field(&[(literal.to_owned(), false)]);
        (!matches!(word.parts.as_slice(), [WordPart::Unknown])).then_some(word)
    })
}

/// Recover `PrintedPaths` from a here-string `Word` carrying `printed_pattern`
/// segments (e.g. `xargs rm -rf <<< "$(echo ~/*)"`), using whitespace framing
/// since captured output may join multiple matches with spaces on one line.
pub(in crate::shell::eval) fn printed_paths_from_pattern_word(
    word: &Word,
    consumer_cwd: Option<&str>,
) -> Option<PrintedPaths> {
    let mut segments = Vec::new();
    if !collect_word_segments(word, consumer_cwd, &mut segments) {
        return None;
    }
    let paths = split_printed_segments(&segments, |literal| {
        (!literal.contains(['\'', '"', '\\'])).then(|| Word::literal(literal))
    })?;
    Some(PrintedPaths {
        paths,
        delimiter: PrintedPathDelimiter::Whitespace,
        condition: None,
        under: None,
        filtered: false,
    })
}

/// Recover shell script text from a `Word` carrying one or more
/// [`ResourceExpr::printed_pattern`] segments when every carried pattern lands
/// only as a standalone operand of a command with a fixed literal head, so
/// entry-name word splitting cannot change the script's command words.
///
/// Returns `None` for pure-literal words (handled by the ordinary literal
/// path), words with unknown parts, or scripts where a pattern lands in a
/// command head, assignment, redirection, comment, or after a directory change
/// when relative.
pub(crate) fn printed_pattern_script_text(
    word: &Word,
    consumer_cwd: Option<&str>,
) -> Option<String> {
    let mut segments = Vec::new();
    if !collect_word_segments(word, consumer_cwd, &mut segments) {
        return None;
    }
    let pattern_count = segments
        .iter()
        .filter(|segment| matches!(segment, PrintedSegment::Pattern(_)))
        .count();
    if pattern_count == 0 {
        return None;
    }

    // Pick a placeholder prefix guaranteed not to occur in any text segment.
    let mut salt = 0usize;
    let prefix = loop {
        let candidate = if salt == 0 {
            "__effinterp_pat_".to_string()
        } else {
            format!("__effinterp_pat{salt}_")
        };
        if segments.iter().all(|segment| match segment {
            PrintedSegment::Text(text) => !text.contains(&candidate),
            PrintedSegment::Pattern(_) => true,
        }) {
            break candidate;
        }
        salt += 1;
    };

    let mut probe = String::new();
    let mut placeholders: Vec<(String, &str)> = Vec::with_capacity(pattern_count);
    for segment in &segments {
        match segment {
            PrintedSegment::Text(text) => {
                if text.contains('\0') {
                    return None;
                }
                probe.push_str(text);
            }
            PrintedSegment::Pattern(glob) => {
                let token = format!("{prefix}{}__", placeholders.len());
                probe.push_str(&token);
                placeholders.push((token, glob));
            }
        }
    }

    let lexed = lex::lex(&probe);
    if lexed.error.is_some() {
        return None;
    }
    let items = parse::parse_shell_items(&lexed.toks, probe.len() as u32);
    if items.is_empty() {
        return None;
    }

    let mut replacements: Vec<(ShellSpan, &str)> = Vec::with_capacity(placeholders.len());
    let mut cwd_changed = false;
    if !validate_items(
        &items,
        &prefix,
        &placeholders,
        &mut cwd_changed,
        &mut replacements,
    ) {
        return None;
    }
    if replacements.len() != placeholders.len() {
        return None;
    }

    replacements.sort_by_key(|(span, _)| span.start);
    let mut reconstructed = String::with_capacity(probe.len());
    let mut cursor = 0usize;
    for (span, glob) in replacements {
        let start = span.start as usize;
        let end = span.end as usize;
        if start < cursor || end > probe.len() || start > end {
            return None;
        }
        let gap = &probe[cursor..start];
        if gap.contains(&prefix) {
            return None;
        }
        reconstructed.push_str(gap);
        reconstructed.push_str(glob);
        cursor = end;
    }
    let tail = &probe[cursor..];
    if tail.contains(&prefix) {
        return None;
    }
    reconstructed.push_str(tail);
    Some(reconstructed)
}

fn validate_items<'a>(
    items: &[ShellItem],
    prefix: &str,
    placeholders: &[(String, &'a str)],
    cwd_changed: &mut bool,
    replacements: &mut Vec<(ShellSpan, &'a str)>,
) -> bool {
    for item in items {
        match item {
            ShellItem::Pipeline { cmds, .. } => {
                for cmd in cmds {
                    if !validate_command(cmd, prefix, placeholders, cwd_changed, replacements) {
                        return false;
                    }
                }
            }
            ShellItem::Group { items, .. } => {
                if !validate_items(items, prefix, placeholders, cwd_changed, replacements) {
                    return false;
                }
            }
            ShellItem::Alternatives { arms, .. } => {
                let mut any_changed = *cwd_changed;
                for arm in arms {
                    let mut arm_changed = *cwd_changed;
                    if !validate_items(arm, prefix, placeholders, &mut arm_changed, replacements) {
                        return false;
                    }
                    any_changed |= arm_changed;
                }
                *cwd_changed = any_changed;
            }
            ShellItem::For { items, .. } => {
                if !validate_items(items, prefix, placeholders, cwd_changed, replacements) {
                    return false;
                }
            }
            ShellItem::CaseMatch { .. } | ShellItem::Function { .. } => {}
            ShellItem::Unsupported { .. }
            | ShellItem::UnboundedSpawn { .. }
            | ShellItem::UnwalkedExpansion { .. }
            | ShellItem::ParseError { .. } => return false,
        }
    }
    true
}

fn validate_command<'a>(
    cmd: &ShellSimpleCommand,
    prefix: &str,
    placeholders: &[(String, &'a str)],
    cwd_changed: &mut bool,
    replacements: &mut Vec<(ShellSpan, &'a str)>,
) -> bool {
    let Some((head, operands)) = cmd.words.split_first() else {
        return true;
    };
    let head_name = parse::command_name_text(head);
    let has_placeholder = operands.iter().any(|word| word_contains(word, prefix));
    if word_contains(head, prefix) {
        return false;
    }
    if has_placeholder {
        let Some(head_name) = head_name.as_deref() else {
            return false;
        };
        if head_name.is_empty() || head_name.contains(prefix) {
            return false;
        }
        for operand in operands {
            if !word_contains(operand, prefix) {
                continue;
            }
            let [Seg::Literal { text, .. }] = operand.segs.as_slice() else {
                return false;
            };
            let Some((_, glob)) = placeholders.iter().find(|(token, _)| token == text) else {
                return false;
            };
            if !crate::paths::is_absolute(glob) && *cwd_changed {
                return false;
            }
            replacements.push((operand.span, glob));
        }
    }
    if head_name.as_deref().is_none_or(|name| {
        crate::shell::shell_builtin(name) && !crate::shell::EFFECTLESS_BUILTINS.contains(&name)
    }) {
        *cwd_changed = true;
    }
    true
}

fn word_contains(word: &WordTok, needle: &str) -> bool {
    word.segs.iter().any(|seg| match seg {
        Seg::Literal { text, .. } => text.contains(needle),
        Seg::Env { name, .. } => name.contains(needle),
        Seg::Param { name, .. } => name.contains(needle),
        Seg::CommandSub { source, .. } => source.contains(needle),
        _ => false,
    })
}
