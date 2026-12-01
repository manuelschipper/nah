//! Replay a single substitution over the supplied pattern space.

use effinterp_proto::{SedRegexDialect, SedSubstitution};

use super::script_effects::skip_delimited;
use crate::models::literal_substitution::LiteralSubstitution;

mod posix;

const MAX_PATTERN_BYTES: usize = 256;
const MAX_REPLACEMENT_BYTES: usize = 256;
const MAX_LINE_BYTES: usize = 256;
const MAX_EXPRESSION_BYTES: usize = MAX_PATTERN_BYTES + MAX_REPLACEMENT_BYTES + 4096;

/// The starts of the pattern, replacement, and flags in an `s` command.
pub(super) fn substitution_fields(chars: &[char], start: usize) -> Option<(usize, usize, usize)> {
    if chars.get(start) != Some(&'s') {
        return None;
    }
    let delimiter = *chars.get(start + 1)?;
    if !delimiter.is_ascii() || matches!(delimiter, '\\' | '\n' | '\0') {
        return None;
    }
    let pattern = start + 2;
    let replacement = skip_delimited(chars, pattern, delimiter, true)?;
    let flags = skip_delimited(chars, replacement, delimiter, false)?;
    Some((pattern, replacement, flags))
}

#[derive(Default)]
pub(super) struct SubstitutionFlags {
    pub(super) global: bool,
    pub(super) occurrence: Option<usize>,
    pub(super) insensitive: bool,
    pub(super) multiline: bool,
    print: bool,
    pub(super) write_to: Option<String>,
}

pub(super) fn substitution_flags(mut flags: &[char], gnu: bool) -> Option<SubstitutionFlags> {
    let mut result = SubstitutionFlags::default();
    while let Some((&flag, rest)) = flags.split_first() {
        flags = rest;
        match flag {
            ' ' | '\t' => {}
            'g' if !result.global => result.global = true,
            'p' if !result.print => result.print = true,
            'i' | 'I' => result.insensitive = true,
            'm' | 'M' if gnu => result.multiline = true,
            '0'..='9' if result.occurrence.is_none() && (gnu || flag != '0') => {
                let len = flags.iter().take_while(|c| c.is_ascii_digit()).count();
                let value = std::iter::once(&flag)
                    .chain(&flags[..len])
                    .collect::<String>()
                    .parse::<i32>()
                    .ok()?;
                result.occurrence = Some(usize::try_from(value).ok().filter(|&n| n != 0)?);
                flags = &flags[len..];
            }
            'w' => {
                let path: String = flags.iter().collect();
                let path = path.trim_start_matches([' ', '\t']);
                if path.is_empty() || path.contains(['\\', '\0']) {
                    return None;
                }
                result.write_to = Some(path.to_owned());
                break;
            }
            _ => return None,
        }
    }
    (gnu || !result.global || result.occurrence.is_none()).then_some(result)
}

pub struct SedSubstitutionEvaluator<'a> {
    matcher: Matcher<'a>,
    extra_output: bool,
}

enum Matcher<'a> {
    Literal(LiteralSubstitution<'a>),
    Regex(posix::Substitution),
}

pub fn sed_substitution(spec: &SedSubstitution) -> Option<SedSubstitutionEvaluator<'_>> {
    if spec.script.len() > MAX_EXPRESSION_BYTES || spec.script.contains('\0') {
        return None;
    }
    let chars: Vec<_> = spec.script.chars().collect();
    let (pattern, replacement, flags) = substitution_fields(&chars, 0)?;
    let gnu = matches!(
        spec.dialect,
        SedRegexDialect::Gnu | SedRegexDialect::GnuPosix
    );
    let options = substitution_flags(&chars[flags..], gnu)?;
    if options.multiline && spec.dialect != SedRegexDialect::Gnu {
        return None;
    }
    let extra_output = options.print || options.write_to.is_some();
    let pattern_end = spec.script.char_indices().nth(replacement - 1)?.0;
    let replacement_end = spec.script.char_indices().nth(flags - 1)?.0;
    let pattern = &spec.script[pattern..pattern_end];
    let replacement = &spec.script[pattern_end + 1..replacement_end];
    if pattern.len() > MAX_PATTERN_BYTES || replacement.len() > MAX_REPLACEMENT_BYTES {
        return None;
    }
    if !options.insensitive
        && let Some(literal) = LiteralSubstitution::new(
            pattern,
            replacement,
            options.occurrence.unwrap_or(1),
            options.global,
        )
    {
        return Some(SedSubstitutionEvaluator {
            matcher: Matcher::Literal(literal),
            extra_output,
        });
    }
    let matcher = posix::Substitution::compile(pattern, replacement, chars[1], spec, &options)?;
    Some(SedSubstitutionEvaluator {
        matcher: Matcher::Regex(matcher),
        extra_output,
    })
}

impl SedSubstitutionEvaluator<'_> {
    pub fn apply_line(&self, line: &str, max_bytes: u64) -> Option<String> {
        if line.len() > MAX_LINE_BYTES || line.contains(['\0', '\n']) {
            return None;
        }
        match &self.matcher {
            Matcher::Literal(literal) => literal.apply_line(line, max_bytes),
            Matcher::Regex(regex) => regex.apply_line(line, max_bytes),
        }
    }

    /// The command's extra output stays outside the substituted line.
    pub fn has_extra_output(&self) -> bool {
        self.extra_output
    }
}
