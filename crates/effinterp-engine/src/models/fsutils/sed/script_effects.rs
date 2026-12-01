use crate::locale_match::{LocaleCategory, bracket_locale_categories};

/// What a literal sed script does outside its stream.
#[derive(Default)]
pub(super) struct SedScriptEffects {
    /// Regex addresses and substitutions with an explicit case-insensitive
    /// modifier, with the script argument each match belongs to.
    pub(super) case_insensitive: Vec<(u32, &'static str)>,
    pub(super) locale_brackets: Vec<(u32, LocaleCategory)>,
    pub(super) case_conversion: Vec<u32>,
    pub(super) multiline_substitution: bool,
    /// Shell command text GNU sed runs, with the argv index of the script
    /// word that states it: the argument of `e COMMAND`, or the text a bare
    /// `e` or `s///e` runs when the script itself determines the line.
    pub(super) commands: Vec<(u32, String)>,
    /// A bare `e` runs input lines as sed read them.
    pub(super) runs_input_lines: bool,
    /// The script runs an input line after an edit the walk does not
    /// compute: any other `s///e`, or a bare `e` after such an edit.
    pub(super) runs_edited_input: bool,
    /// The walk stopped at a command it does not read through: `w`/`W`
    /// (write a file), `r`/`R` (read a file), the `s///w` flag, or anything
    /// unrecognized; or a script word is not literal. What follows is
    /// unread, so the script keeps a boundary.
    pub(super) unparsed: bool,
}

/// What the pattern space holds where the walk stands.
enum PatternSpace {
    /// The input line as sed read it.
    Input,
    /// Text an unconditional whole-line substitution left on every line.
    Text(String),
    Unknown,
}

/// Walk sed's scripts in order for the commands with effects outside the
/// stream; see [`SedScriptEffects`]. GNU sed joins its scripts with newlines into
/// one program, so text left open at the end of one script continues into
/// the next, and a quit in one ends the scripts after it.
pub(super) fn sed_script_effects(scripts: &[(u32, Option<String>)]) -> SedScriptEffects {
    let mut walk = SedWalk {
        found: SedScriptEffects::default(),
        pattern: PatternSpace::Input,
        branched: false,
    };
    // Each character with the argv index of the script word it comes from.
    let mut program: Vec<(char, u32)> = Vec::new();
    for (index, script) in scripts {
        match script {
            Some(text) => {
                if !program.is_empty() {
                    program.push(('\n', *index));
                }
                program.extend(text.chars().map(|c| (c, *index)));
            }
            None => {
                if walk.walk(&program) {
                    return walk.found;
                }
                program.clear();
                walk.stop();
            }
        }
    }
    walk.walk(&program);
    walk.found
}

struct SedWalk {
    found: SedScriptEffects,
    pattern: PatternSpace,
    /// A branch came earlier, so it may jump past a later quit.
    branched: bool,
}

impl SedWalk {
    /// The walk cannot read on: what follows is unread, and anything after
    /// it starts from an unknown line that unread labels may reach.
    fn stop(&mut self) -> bool {
        self.found.unparsed = true;
        self.pattern = PatternSpace::Unknown;
        self.branched = true;
        false
    }

    /// Walk one literal program; true when an unconditional quit ends it, so
    /// nothing after it runs.
    fn walk(&mut self, program: &[(char, u32)]) -> bool {
        let chars: Vec<char> = program.iter().map(|(c, _)| *c).collect();
        let n = chars.len();
        // The command has an address, or sits in an addressed block, so it
        // may not run on every line. An unaddressed block runs its commands
        // on every line, as if they stood outside it.
        let mut addressed = false;
        // Whether each open block may not run on every line.
        let mut blocks: Vec<bool> = Vec::new();
        let mut i = 0;
        while i < n {
            let conditional = addressed || blocks.last() == Some(&true);
            match chars[i] {
                ' ' | '\t' => i += 1,
                '\n' | ';' => {
                    addressed = false;
                    i += 1;
                }
                // Addresses (`5`, `$`, `1,3`, `0~4`), and negation.
                '0'..='9' | '$' | ',' | '!' | '~' => {
                    addressed = true;
                    i += 1;
                }
                // `/regex/` or `\cREGEXc` address.
                '/' | '\\' => {
                    let index = program[i].1;
                    let delimiter = i + usize::from(chars[i] == '\\');
                    let Some(&delim) = chars.get(delimiter) else {
                        return self.stop();
                    };
                    let Some(after) = skip_delimited(&chars, delimiter + 1, delim, true) else {
                        return self.stop();
                    };
                    addressed = true;
                    i = after;
                    let mut insensitive = false;
                    while let Some('I' | 'M' | ' ' | '\t') = chars.get(i) {
                        insensitive |= chars[i] == 'I';
                        i += 1;
                    }
                    if insensitive {
                        self.found.case_insensitive.push((index, "address"));
                    }
                    let pattern: String = chars[delimiter + 1..after - 1].iter().collect();
                    self.found.locale_brackets.extend(
                        bracket_locale_categories(&pattern)
                            .into_iter()
                            .filter(|category| {
                                !insensitive || *category != LocaleCategory::CharacterType
                            })
                            .map(|category| (index, category)),
                    );
                }
                's' => {
                    let index = program[i].1;
                    let Some(&delim) = chars.get(i + 1) else {
                        return self.stop();
                    };
                    let Some(after_pattern) = skip_delimited(&chars, i + 2, delim, true) else {
                        return self.stop();
                    };
                    let Some(after_replacement) =
                        skip_delimited(&chars, after_pattern, delim, false)
                    else {
                        return self.stop();
                    };
                    let pattern: String = chars[i + 2..after_pattern - 1].iter().collect();
                    let replacement: String =
                        chars[after_pattern..after_replacement - 1].iter().collect();
                    let mut escapes = replacement.chars();
                    while let Some(character) = escapes.next() {
                        if character == '\\'
                            && matches!(escapes.next(), Some('L' | 'l' | 'U' | 'u'))
                        {
                            self.found.case_conversion.push(index);
                            break;
                        }
                    }
                    i = after_replacement;
                    let mut execute = false;
                    let mut whole_line = true;
                    let mut writes = false;
                    let mut insensitive = false;
                    while i < n && !matches!(chars[i], ';' | '\n' | '}' | '#') {
                        match chars[i] {
                            'e' => execute = true,
                            // Case-insensitive matching and the first match
                            // still replace a whole-line pattern's line.
                            'I' | 'i' => insensitive = true,
                            'g' | 'p' | ' ' | '\t' => {}
                            // A later match, or multiline mode, where `.`
                            // stops at a newline, can leave part of it.
                            '0'..='9' => {
                                let start = i;
                                while chars.get(i + 1).is_some_and(char::is_ascii_digit) {
                                    i += 1;
                                }
                                whole_line &= chars[start..=i]
                                    .iter()
                                    .skip_while(|digit| **digit == '0')
                                    .eq(['1'].iter());
                            }
                            'm' | 'M' => {
                                whole_line = false;
                                self.found.multiline_substitution = true;
                            }
                            // `w FILE` runs to end of line.
                            'w' => {
                                writes = true;
                                break;
                            }
                            _ => return self.stop(),
                        }
                        i += 1;
                    }
                    if insensitive {
                        self.found.case_insensitive.push((index, "substitution"));
                    }
                    self.found.locale_brackets.extend(
                        bracket_locale_categories(&pattern)
                            .into_iter()
                            .filter(|category| {
                                !insensitive || *category != LocaleCategory::CharacterType
                            })
                            .map(|category| (index, category)),
                    );
                    // A pattern matching the whole line, replaced by text
                    // with no `&` or escape, leaves exactly that text.
                    let constant = whole_line
                        && matches!(pattern.as_str(), ".*" | "^.*" | ".*$" | "^.*$")
                        && !replacement.contains(['\\', '&', '\n']);
                    if execute {
                        if constant {
                            self.found.commands.push((index, replacement));
                        } else {
                            self.found.runs_edited_input = true;
                        }
                        // The command's output replaces the line.
                        self.pattern = PatternSpace::Unknown;
                    } else if constant && !conditional {
                        self.pattern = PatternSpace::Text(replacement);
                    } else {
                        self.pattern = PatternSpace::Unknown;
                    }
                    // The execution stands; the written file is not modeled.
                    if writes {
                        return self.stop();
                    }
                    addressed = false;
                }
                'y' => {
                    let Some(&delim) = chars.get(i + 1) else {
                        return self.stop();
                    };
                    let Some(after_source) = skip_delimited(&chars, i + 2, delim, false) else {
                        return self.stop();
                    };
                    match skip_delimited(&chars, after_source, delim, false) {
                        Some(j) => i = j,
                        None => return self.stop(),
                    }
                    self.pattern = PatternSpace::Unknown;
                    addressed = false;
                }
                '{' => {
                    blocks.push(conditional);
                    addressed = false;
                    i += 1;
                }
                '}' => {
                    blocks.pop();
                    addressed = false;
                    i += 1;
                }
                // An unconditional quit, or delete, which starts the next
                // cycle, ends the program unless an earlier branch can jump
                // past it.
                'q' | 'Q' | 'd' if !conditional && !self.branched => return true,
                // Stream-only commands that keep the line.
                'p' | 'P' | 'h' | 'H' | 'l' | '=' | 'q' | 'Q' => {
                    addressed = false;
                    i += 1;
                }
                // `D` restarts the cycle with what is left of the edited
                // line, so a bare `e` before it may run edited text too.
                'D' => {
                    self.found.runs_edited_input |= self.found.runs_input_lines;
                    self.pattern = PatternSpace::Unknown;
                    addressed = false;
                    i += 1;
                }
                'd' | 'n' | 'N' | 'g' | 'G' | 'x' | 'z' => {
                    self.pattern = PatternSpace::Unknown;
                    addressed = false;
                    i += 1;
                }
                // A label ends at `;`, a blank or `}` in GNU sed, so the
                // script continues after it: `$!b;e CMD` runs CMD. Reading
                // the rest as commands is also safe where another sed takes
                // the whole line as the label, since that only keeps a
                // boundary. A branch may land on a label with any line.
                // An unconditional `b` without a label jumps to the end of
                // the program, so it ends it as a quit does.
                'b' | 't' | 'T' | ':' => {
                    let command = chars[i];
                    i += 1;
                    while i < n && matches!(chars[i], ' ' | '\t') {
                        i += 1;
                    }
                    let label = i;
                    while i < n && !matches!(chars[i], ';' | '\n' | ' ' | '\t' | '}') {
                        i += 1;
                    }
                    if command == 'b' && i == label && !conditional && !self.branched {
                        return true;
                    }
                    if command == ':' {
                        self.pattern = PatternSpace::Unknown;
                    } else {
                        self.branched = true;
                    }
                    addressed = false;
                }
                // GNU `e` takes the rest of the line, `;` and `}` included,
                // as its command, read as `a` text is: a leading backslash
                // is dropped, an escaped newline continues it, and escapes
                // are decoded. Without one it runs the line being edited and
                // puts the output in its place.
                'e' => {
                    let index = program[i].1;
                    i += 1;
                    while i < n && matches!(chars[i], ' ' | '\t') {
                        i += 1;
                    }
                    if i == n || chars[i] == '\n' {
                        match &self.pattern {
                            PatternSpace::Input => self.found.runs_input_lines = true,
                            PatternSpace::Text(text) => {
                                self.found.commands.push((index, text.clone()))
                            }
                            PatternSpace::Unknown => self.found.runs_edited_input = true,
                        }
                        self.pattern = PatternSpace::Unknown;
                    } else {
                        let mut command = String::new();
                        if chars[i] == '\\' {
                            match chars.get(i + 1) {
                                None => return self.stop(),
                                Some('\n') => {}
                                Some(&c) => command.push(c),
                            }
                            i += 2;
                        }
                        let start = i;
                        while i < n && chars[i] != '\n' {
                            if chars[i] == '\\' {
                                i += 1;
                            }
                            i += 1;
                        }
                        command.push_str(&gnu_text(&chars[start..i.min(n)]));
                        self.found.commands.push((index, command));
                    }
                    addressed = false;
                }
                // A comment runs to the end of its line, whatever it holds.
                '#' => {
                    while i < n && chars[i] != '\n' {
                        i += 1;
                    }
                }
                // Output text runs to end of line (an escaped newline
                // continues `a\` text).
                'a' | 'i' | 'c' => {
                    if chars[i] == 'c' {
                        self.pattern = PatternSpace::Unknown;
                    }
                    while i < n && chars[i] != '\n' {
                        if chars[i] == '\\' {
                            i += 1;
                        }
                        i += 1;
                    }
                    addressed = false;
                }
                // `w`, `W`, `r`, `R`, and anything unrecognized.
                _ => return self.stop(),
            }
        }
        false
    }
}

// The character after an unescaped closing delimiter, or None when
// the delimiter never closes.
pub(super) fn skip_delimited(
    chars: &[char],
    mut i: usize,
    delim: char,
    regex: bool,
) -> Option<usize> {
    while i < chars.len() {
        match chars[i] {
            '\\' => i += 2,
            c if c == delim => return Some(i + 1),
            '[' if regex => i = skip_bracket_expression(chars, i + 1)?,
            '\n' if regex => return None,
            _ => i += 1,
        }
    }
    None
}

pub(super) fn skip_bracket_expression(chars: &[char], mut i: usize) -> Option<usize> {
    i += usize::from(chars.get(i) == Some(&'^'));
    // A closing bracket can be a literal first member.
    i += usize::from(chars.get(i) == Some(&']'));
    loop {
        match chars.get(i..)? {
            [] | ['\n', ..] => return None,
            [']', ..] => return Some(i + 1),
            ['[', marker @ (':' | '.' | '='), ..] => {
                // POSIX character classes, collating elements, and
                // equivalence classes have their own closing bracket.
                i += 2;
                loop {
                    match *chars.get(i)? {
                        '\n' => return None,
                        c if c == *marker && chars.get(i + 1) == Some(&']') => {
                            i += 2;
                            break;
                        }
                        _ => i += 1,
                    }
                }
            }
            _ => i += 1,
        }
    }
}

/// Decode the escapes GNU sed reads in `a`, `i`, `c` and `e` text: the
/// control escapes, `\dNNN`, `\oNNN`, `\xHH` and `\cX`. Any other escaped
/// character, a newline included, stands for itself.
fn gnu_text(text: &[char]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < text.len() {
        let c = text[i];
        i += 1;
        if c != '\\' {
            out.push(c);
            continue;
        }
        let Some(&escaped) = text.get(i) else {
            break;
        };
        i += 1;
        match escaped {
            'a' => out.push('\x07'),
            'f' => out.push('\x0c'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'v' => out.push('\x0b'),
            'c' => {
                if let Some(&control) = text.get(i) {
                    i += 1;
                    out.push(char::from(control.to_ascii_uppercase() as u8 ^ 0x40));
                }
            }
            'd' | 'o' | 'x' => {
                let (radix, width) = match escaped {
                    'd' => (10, 3),
                    'o' => (8, 3),
                    _ => (16, 2),
                };
                let digits = text[i..]
                    .iter()
                    .take(width)
                    .take_while(|digit| digit.is_digit(radix))
                    .count();
                if digits == 0 {
                    out.push(escaped);
                } else {
                    let value = text[i..i + digits]
                        .iter()
                        .filter_map(|digit| digit.to_digit(radix))
                        .fold(0, |value, digit| value * radix + digit);
                    out.push(char::from(value as u8));
                    i += digits;
                }
            }
            other => out.push(other),
        }
    }
    out
}
