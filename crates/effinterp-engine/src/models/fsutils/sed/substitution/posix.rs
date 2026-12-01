//! Match the parsed expression in the session's locale, under a per-line step budget.

use effinterp_proto::{SedRegexDialect, SedSubstitution};

use super::SubstitutionFlags;

mod pattern;

use pattern::{Atom, MAX_CAPTURES, Pattern, Piece};

// Count candidate states, transitions and compared back-reference bytes.
// The budget covers every starting position and every occurrence on a line.
const MAX_MATCH_STEPS: usize = 16_384;

pub(super) struct Substitution {
    pattern: Pattern,
    replacement: Vec<Replacement>,
    referenced: u16,
    occurrence: usize,
    global: bool,
    c_locale: bool,
    insensitive: bool,
}

enum Replacement {
    Byte(u8),
    Capture(usize),
}

impl Substitution {
    pub(super) fn compile(
        pattern: &str,
        replacement: &str,
        delimiter: char,
        spec: &SedSubstitution,
        flags: &SubstitutionFlags,
    ) -> Option<Self> {
        if pattern.is_empty()
            || !spec.c_locale && (!pattern.is_ascii() || flags.insensitive)
            || flags.insensitive
                && !matches!(spec.dialect, SedRegexDialect::Gnu | SedRegexDialect::Bsd)
        {
            return None;
        }
        // M only changes matching across embedded LF. This evaluator
        // receives one input record, without its terminator.
        let (pattern, groups) = pattern::parse(pattern.as_bytes(), delimiter as u8, spec)?;
        let replacement = replacement_parts(replacement, delimiter)?;
        let mut referenced = 0;
        for part in &replacement {
            if let Replacement::Capture(index) = *part {
                if index > groups {
                    return None;
                }
                if index > 0 {
                    referenced |= 1 << (index - 1);
                }
            }
        }
        // BSD's case folding for pattern back-references is unproved.
        let allow_pattern_references = !(flags.insensitive && spec.dialect == SedRegexDialect::Bsd);
        if !pattern.supports_captures(referenced, allow_pattern_references) {
            return None;
        }
        Some(Self {
            pattern,
            replacement,
            referenced,
            occurrence: flags.occurrence.unwrap_or(1),
            global: flags.global,
            c_locale: spec.c_locale,
            insensitive: flags.insensitive,
        })
    }

    pub(super) fn apply_line(&self, line: &str, max_bytes: u64) -> Option<String> {
        if !self.c_locale && !line.is_ascii() {
            return None;
        }
        let mut matcher = Matcher {
            line: line.as_bytes(),
            insensitive: self.insensitive,
            remaining: MAX_MATCH_STEPS,
        };
        let mut output = Vec::new();
        let mut append = |bytes: &[u8]| {
            if (output.len() as u64).saturating_add(bytes.len() as u64) > max_bytes {
                return None;
            }
            output.extend_from_slice(bytes);
            Some(())
        };
        let mut search = 0;
        let mut copied = 0;
        let mut previous_end = None;
        let mut count = 0;
        while let Some((start, matched, captures_agree)) =
            matcher.find(&self.pattern, search, self.referenced)?
        {
            let end = matched.end;
            let empty = start == end;
            if !empty || previous_end != Some(start) {
                previous_end = Some(end);
                count += 1;
                if count >= self.occurrence {
                    // Different implementations can choose different
                    // captures for the same longest overall match.
                    if !captures_agree {
                        return None;
                    }
                    append(&matcher.line[copied..start])?;
                    for part in &self.replacement {
                        match *part {
                            Replacement::Byte(byte) => append(&[byte])?,
                            Replacement::Capture(0) => append(&matcher.line[start..end])?,
                            Replacement::Capture(index) => {
                                append(matched.capture(matcher.line, index - 1))?;
                            }
                        }
                    }
                    copied = end;
                    if !self.global {
                        break;
                    }
                }
            }
            // An empty match immediately following a match is not counted.
            search = end + usize::from(empty);
        }
        append(&matcher.line[copied..])?;
        String::from_utf8(output).ok()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Match {
    end: usize,
    captures: [Option<(usize, usize)>; MAX_CAPTURES],
}

impl Match {
    fn capture(self, line: &[u8], index: usize) -> &[u8] {
        self.captures[index].map_or(&[], |(start, end)| &line[start..end])
    }
}

struct Matcher<'a> {
    line: &'a [u8],
    insensitive: bool,
    remaining: usize,
}

impl Matcher<'_> {
    fn spend(&mut self, steps: usize) -> Option<()> {
        self.remaining = self.remaining.checked_sub(steps)?;
        Some(())
    }

    fn find(
        &mut self,
        pattern: &Pattern,
        from: usize,
        referenced: u16,
    ) -> Option<Option<(usize, Match, bool)>> {
        for start in from..=self.line.len() {
            let initial = Match {
                end: start,
                captures: [None; MAX_CAPTURES],
            };
            let matches = self.expression(pattern, initial)?;
            let Some(best) = matches.iter().copied().max_by_key(|m| m.end) else {
                continue;
            };
            let mut captures_agree = true;
            if referenced != 0 {
                for other in matches.into_iter().filter(|m| m.end == best.end) {
                    for index in (0..MAX_CAPTURES).filter(|&index| referenced & (1 << index) != 0) {
                        let bytes = best.capture(self.line, index);
                        self.spend(bytes.len().max(1))?;
                        captures_agree &= bytes == other.capture(self.line, index);
                    }
                }
            }
            return Some(Some((start, best, captures_agree)));
        }
        Some(None)
    }

    fn expression(&mut self, pattern: &Pattern, initial: Match) -> Option<Vec<Match>> {
        let mut endings = Vec::new();
        for branch in &pattern.branches {
            self.spend(1)?;
            let mut states = vec![initial];
            for piece in branch {
                let mut next = Vec::new();
                for state in states {
                    self.piece(piece, state, &mut next)?;
                }
                states = next;
                if states.is_empty() {
                    break;
                }
            }
            endings.extend(states);
        }
        Some(endings)
    }

    fn piece(&mut self, piece: &Piece, initial: Match, endings: &mut Vec<Match>) -> Option<()> {
        if (piece.min, piece.max) == (1, Some(1)) {
            return self.atom(&piece.atom, initial, endings);
        }
        let mut states = vec![initial];
        let mut following = Vec::new();
        let mut count = 0;
        while !states.is_empty() {
            if count >= piece.min {
                self.spend(states.len())?;
                endings.extend_from_slice(&states);
            }
            if piece.max == Some(count) {
                break;
            }
            for state in states.drain(..) {
                let start = following.len();
                self.atom(&piece.atom, state, &mut following)?;
                // Once the minimum is met, further non-progressing states
                // with the same captures cannot change this match.
                if count >= piece.min && following[start..].contains(&state) {
                    let mut i = start;
                    while i < following.len() {
                        if following[i] == state {
                            following.swap_remove(i);
                        } else {
                            i += 1;
                        }
                    }
                }
            }
            std::mem::swap(&mut states, &mut following);
            count += 1;
        }
        Some(())
    }

    fn atom(&mut self, atom: &Atom, mut state: Match, endings: &mut Vec<Match>) -> Option<()> {
        self.spend(1)?;
        let at = state.end;
        let next = self.line.get(at).copied();
        let insensitive = self.insensitive;
        let same = |a: u8, b: u8| a == b || insensitive && a.eq_ignore_ascii_case(&b);
        let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
        let width = match atom {
            Atom::Byte(byte) if next.is_some_and(|next| same(*byte, next)) => 1,
            Atom::Class(set, negated)
                if next.is_some_and(|byte| {
                    let member = set.contains(byte)
                        || self.insensitive
                            && (set.contains(byte.to_ascii_lowercase())
                                || set.contains(byte.to_ascii_uppercase()));
                    member != *negated
                }) =>
            {
                1
            }
            Atom::Any if next.is_some() => 1,
            Atom::Start if at == 0 => 0,
            Atom::End if at == self.line.len() => 0,
            Atom::WordStart | Atom::WordEnd => {
                let left = at > 0 && word(self.line[at - 1]);
                let right = next.is_some_and(word);
                if left == right || right != matches!(atom, Atom::WordStart) {
                    return Some(());
                }
                0
            }
            Atom::Group(index, pattern) => {
                for mut matched in self.expression(pattern, state)? {
                    self.spend(1)?;
                    matched.captures[*index] = Some((at, matched.end));
                    endings.push(matched);
                }
                return Some(());
            }
            Atom::Reference(index) => {
                let Some((left, right)) = state.captures[*index] else {
                    return Some(());
                };
                let width = right - left;
                self.spend(width)?;
                if !self.line.get(at..at + width).is_some_and(|candidate| {
                    candidate
                        .iter()
                        .zip(&self.line[left..right])
                        .all(|(&a, &b)| same(a, b))
                }) {
                    return Some(());
                }
                width
            }
            _ => return Some(()),
        };
        state.end += width;
        endings.push(state);
        Some(())
    }
}

fn replacement_parts(text: &str, delimiter: char) -> Option<Vec<Replacement>> {
    let mut parts = Vec::new();
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        let byte = match ch {
            '&' => {
                parts.push(Replacement::Capture(0));
                continue;
            }
            '\\' => match chars.next()? {
                c if c == delimiter && !c.is_ascii_alphanumeric() => c,
                c @ ('\\' | '&' | '\n') => c,
                digit @ '1'..='9' if digit != delimiter => {
                    parts.push(Replacement::Capture(digit as usize - '0' as usize));
                    continue;
                }
                _ => return None,
            },
            '\0' | '\n' => return None,
            ch => ch,
        };
        let mut utf8 = [0; 4];
        parts.extend(byte.encode_utf8(&mut utf8).bytes().map(Replacement::Byte));
    }
    Some(parts)
}
