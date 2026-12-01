use effinterp_proto::{SedLineEdit, SedRegexDialect, SedSubstitution};

use super::invocation::SedInvocation;
use super::substitution::{substitution_fields, substitution_flags};

/// Compare the numbered edits of each viable reading of sed's arguments.
pub(super) fn sed_line_edits<'a>(
    mut readings: impl Iterator<Item = (&'a SedInvocation<'a>, Option<String>)>,
    modifiers_allowed: impl Fn(&SedInvocation<'_>) -> bool,
    cwd: Option<&str>,
) -> Option<Vec<SedLineEdit>> {
    let (first, program) = readings.next()?;
    let mut edits = line_edits(first, &program?, modifiers_allowed(first), cwd)?;
    for (reading, program) in readings {
        let other = line_edits(reading, &program?, modifiers_allowed(reading), cwd)?;
        if other.len() != edits.len() {
            return None;
        }
        for (edit, other) in edits.iter_mut().zip(other) {
            if (edit.first, edit.last, edit.command) != (other.first, other.last, other.command) {
                return None;
            }
            if edit.substitution != other.substitution || first.files != reading.files {
                edit.substitution = None;
            }
        }
    }
    Some(edits)
}

/// The line edits of one reading of a sed invocation; see [`sed_line_edits`].
fn line_edits(
    sed: &SedInvocation<'_>,
    program: &str,
    modifiers_allowed: bool,
    cwd: Option<&str>,
) -> Option<Vec<SedLineEdit>> {
    if !sed.in_place
        || sed.null_data
        || sed.quiet
        || sed.terminal
        || !sed.unknown.is_empty()
        || sed.files.is_empty()
    {
        return None;
    }
    let chars: Vec<char> = program.chars().collect();
    let mut i = 0;
    let skip_blanks = |i: &mut usize| {
        while chars.get(*i).is_some_and(|c| matches!(c, ' ' | '\t')) {
            *i += 1;
        }
    };
    let line = |i: &mut usize| -> Option<Option<u64>> {
        if chars.get(*i) == Some(&'$') {
            *i += 1;
            return Some(None);
        }
        let start = *i;
        while chars.get(*i).is_some_and(char::is_ascii_digit) {
            *i += 1;
        }
        let number: u64 = chars[start..*i].iter().collect::<String>().parse().ok()?;
        (number > 0).then_some(Some(number))
    };
    let mut edits = Vec::new();
    loop {
        while chars
            .get(i)
            .is_some_and(|c| matches!(c, ' ' | '\t' | ';' | '\n'))
        {
            i += 1;
        }
        if i == chars.len() {
            break;
        }
        let first = line(&mut i)?;
        skip_blanks(&mut i);
        let last = if chars.get(i) == Some(&',') {
            i += 1;
            skip_blanks(&mut i);
            line(&mut i)?
        } else {
            first
        };
        skip_blanks(&mut i);
        let start = i;
        let command = *chars.get(i)?;
        i += 1;
        let mut substitution = None;
        match command {
            'd' => {}
            's' => {
                let (_, _, flags_start) = substitution_fields(&chars, start)?;
                i = flags_start;
                while chars.get(i).is_some_and(|c| !matches!(c, ';' | '\n' | '#')) {
                    if chars[i] == 'w' {
                        // The filename extends through semicolons to the end of the line.
                        while chars.get(i).is_some_and(|c| *c != '\n') {
                            i += 1;
                        }
                        break;
                    }
                    i += 1;
                }
                if let [(_, file)] = sed.files.as_slice()
                    && let Some(extended) = sed.extended
                    && let Some(flags) = substitution_flags(&chars[flags_start..i], sed.gnu)
                    && (!(flags.insensitive || flags.multiline) || modifiers_allowed)
                {
                    let write_to = match flags.write_to {
                        // Lexical cleanup of a parent component can change
                        // which file the OS opens through a symlink.
                        Some(output)
                            if output.split('/').any(|part| part == "..")
                                || matches!(output.rsplit('/').next(), Some("" | "."))
                                || file.as_literal()?.split('/').any(|part| part == "..") =>
                        {
                            return None;
                        }
                        Some(output) => Some(crate::paths::join_source_path(cwd, &output)?.1),
                        None => None,
                    };
                    substitution = Some(SedSubstitution {
                        script: chars[start..i].iter().collect(),
                        extended,
                        dialect: SedRegexDialect::Portable,
                        c_locale: false,
                        write_to,
                    });
                }
                if chars.get(i) == Some(&'#') {
                    if !sed.gnu {
                        return None;
                    }
                    while chars.get(i).is_some_and(|c| *c != '\n') {
                        i += 1;
                    }
                }
            }
            // The text runs to an unescaped newline.
            'i' | 'a' | 'c' => {
                while i < chars.len() && chars[i] != '\n' {
                    i += if chars[i] == '\\' { 2 } else { 1 };
                }
            }
            _ => return None,
        }
        edits.push(SedLineEdit {
            first,
            last,
            command,
            substitution,
        });
    }
    if edits.len() > 1 {
        for edit in &mut edits {
            edit.substitution = None;
        }
    }
    (!edits.is_empty()).then_some(edits)
}
