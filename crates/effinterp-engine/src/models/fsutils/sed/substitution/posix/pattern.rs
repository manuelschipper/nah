//! Parse the BRE and ERE syntax shared by the selected sed implementations.

use effinterp_proto::{SedRegexDialect, SedSubstitution};

pub(super) const MAX_CAPTURES: usize = 9;
const MAX_INTERVAL: usize = 255;

pub(super) struct Pattern {
    pub(super) branches: Vec<Vec<Piece>>,
}

impl Pattern {
    pub(super) fn supports_captures(
        &self,
        replacement_references: u16,
        allow_pattern_references: bool,
    ) -> bool {
        let (nested_captures, pattern_references) = self.capture_uses(false);
        (allow_pattern_references || pattern_references == 0)
            && nested_captures & (pattern_references | replacement_references) == 0
    }

    fn capture_uses(&self, inside_repeat: bool) -> (u16, u16) {
        let mut nested_captures = 0;
        let mut pattern_references = 0;
        for piece in self.branches.iter().flatten() {
            match &piece.atom {
                Atom::Group(index, pattern) => {
                    // Which captures survive a later iteration that omits them
                    // depends on the regex implementation.
                    if inside_repeat {
                        nested_captures |= 1 << index;
                    }
                    let (nested, references) =
                        pattern.capture_uses(inside_repeat || piece.max.is_none_or(|max| max > 1));
                    nested_captures |= nested;
                    pattern_references |= references;
                }
                Atom::Reference(index) => pattern_references |= 1 << index,
                _ => {}
            }
        }
        (nested_captures, pattern_references)
    }
}

pub(super) struct Piece {
    pub(super) atom: Atom,
    pub(super) min: usize,
    pub(super) max: Option<usize>,
}

pub(super) enum Atom {
    Byte(u8),
    Class(ByteSet, bool),
    Any,
    Start,
    End,
    WordStart,
    WordEnd,
    Group(usize, Pattern),
    Reference(usize),
}

#[derive(Default)]
pub(super) struct ByteSet([u64; 4]);

impl ByteSet {
    fn add(&mut self, byte: u8) {
        self.0[usize::from(byte / 64)] |= 1 << (byte % 64);
    }

    pub(super) fn contains(&self, byte: u8) -> bool {
        self.0[usize::from(byte / 64)] & (1 << (byte % 64)) != 0
    }
}

pub(super) fn parse(
    text: &[u8],
    delimiter: u8,
    spec: &SedSubstitution,
) -> Option<(Pattern, usize)> {
    let mut parser = Parser {
        text,
        delimiter,
        spec,
        groups: 0,
        closed: 0,
    };
    let pattern = parser.expression(false)?;
    parser.text.is_empty().then_some((pattern, parser.groups))
}

struct Parser<'a> {
    text: &'a [u8],
    delimiter: u8,
    spec: &'a SedSubstitution,
    groups: usize,
    closed: u16,
}

impl Parser<'_> {
    fn token(&self, operator: u8) -> Option<usize> {
        let escaped = !self.spec.extended;
        if escaped && self.delimiter == operator {
            return None;
        }
        if escaped {
            self.text.starts_with(&[b'\\', operator]).then_some(2)
        } else {
            self.text.starts_with(&[operator]).then_some(1)
        }
    }

    fn take_operator(&mut self, operator: u8) -> bool {
        let Some(width) = self.token(operator) else {
            return false;
        };
        self.text = &self.text[width..];
        true
    }

    fn alternation(&self) -> bool {
        (self.spec.extended || self.spec.dialect == SedRegexDialect::Gnu)
            && self.token(b'|').is_some()
    }

    fn expression(&mut self, grouped: bool) -> Option<Pattern> {
        let mut branches = Vec::new();
        loop {
            let mut sequence = Vec::new();
            while !self.text.is_empty() && !self.alternation() && self.token(b')').is_none() {
                let atom = self.atom(grouped, sequence.is_empty())?;
                let after_atom = self.text.len();
                let (min, max) = self.repeat()?;
                if self.text.len() != after_atom
                    && matches!(
                        atom,
                        Atom::Start
                            | Atom::End
                            | Atom::WordStart
                            | Atom::WordEnd
                            | Atom::Reference(_)
                    )
                {
                    return None;
                }
                sequence.push(Piece { atom, min, max });
            }
            // Empty alternatives/groups have implementation-specific syntax.
            if sequence.is_empty() {
                return None;
            }
            branches.push(sequence);
            if !self.alternation() {
                return Some(Pattern { branches });
            }
            self.take_operator(b'|');
        }
    }

    fn atom(&mut self, grouped: bool, first: bool) -> Option<Atom> {
        if self.take_operator(b'(') {
            let index = self.groups;
            if index == MAX_CAPTURES {
                return None;
            }
            self.groups += 1;
            let inner = self.expression(true)?;
            if !self.take_operator(b')') {
                return None;
            }
            self.closed |= 1 << index;
            return Some(Atom::Group(index, inner));
        }
        let (&byte, rest) = self.text.split_first()?;
        self.text = rest;
        Some(match byte {
            b'[' => return self.bracket(),
            b'.' => Atom::Any,
            b'^' if self.spec.extended || first => {
                if !self.spec.extended && grouped && self.spec.dialect != SedRegexDialect::Gnu {
                    return None;
                }
                Atom::Start
            }
            b'$' if self.spec.extended
                || self.text.is_empty()
                || self.token(b')').is_some()
                || self.alternation() =>
            {
                if !self.spec.extended && grouped && self.spec.dialect != SedRegexDialect::Gnu {
                    return None;
                }
                Atom::End
            }
            b'\\' => {
                let (&escaped, rest) = self.text.split_first()?;
                self.text = rest;
                match escaped {
                    c if c == self.delimiter => {
                        if c.is_ascii_alphanumeric() || b".[\\*^$()+?{}|".contains(&c) {
                            return None;
                        }
                        Atom::Byte(c)
                    }
                    b'1'..=b'9'
                        if !self.spec.extended || self.spec.dialect == SedRegexDialect::Gnu =>
                    {
                        let index = usize::from(escaped - b'1');
                        if self.closed & (1 << index) == 0 {
                            return None;
                        }
                        Atom::Reference(index)
                    }
                    b'n' | b'\n' => Atom::Byte(b'\n'),
                    b'.' | b'[' | b'\\' | b'*' | b'^' | b'$' => Atom::Byte(escaped),
                    b'(' | b')' | b'+' | b'?' | b'{' | b'}' | b'|' if self.spec.extended => {
                        Atom::Byte(escaped)
                    }
                    _ => return None,
                }
            }
            b'*' if first && !self.spec.extended && self.spec.dialect == SedRegexDialect::Gnu => {
                Atom::Byte(byte)
            }
            b'*' | b'\0' | b'\n' => return None,
            b'+' | b'?' | b'{' | b'}' if self.spec.extended => return None,
            _ => Atom::Byte(byte),
        })
    }

    fn repeat(&mut self) -> Option<(usize, Option<usize>)> {
        if let Some(rest) = self.text.strip_prefix(b"*") {
            self.text = rest;
            // Adjacent quantifiers have implementation-specific behavior.
            // The atom parser declines them.
            Some((0, None))
        } else if (self.spec.extended || self.spec.dialect == SedRegexDialect::Gnu)
            && self.take_operator(b'+')
        {
            Some((1, None))
        } else if (self.spec.extended || self.spec.dialect == SedRegexDialect::Gnu)
            && self.take_operator(b'?')
        {
            Some((0, Some(1)))
        } else if self.take_operator(b'{') {
            let min = self.number()?;
            let max = if let Some(rest) = self.text.strip_prefix(b",") {
                self.text = rest;
                if self.token(b'}').is_some() {
                    None
                } else {
                    Some(self.number()?)
                }
            } else {
                Some(min)
            };
            (max.is_none_or(|max| min <= max) && self.take_operator(b'}')).then_some((min, max))
        } else {
            Some((1, Some(1)))
        }
    }

    fn number(&mut self) -> Option<usize> {
        let mut bytes = self
            .text
            .iter()
            .copied()
            .take_while(u8::is_ascii_digit)
            .peekable();
        bytes.peek()?;
        let mut n = 0;
        for byte in bytes {
            n = 10 * n + usize::from(byte - b'0');
            if n > MAX_INTERVAL {
                return None;
            }
            self.text = &self.text[1..];
        }
        Some(n)
    }

    fn bracket(&mut self) -> Option<Atom> {
        if let Some(rest) = self.text.strip_prefix(b"[:<:]]") {
            self.text = rest;
            return (self.spec.dialect == SedRegexDialect::Bsd && self.spec.c_locale)
                .then_some(Atom::WordStart);
        }
        if let Some(rest) = self.text.strip_prefix(b"[:>:]]") {
            self.text = rest;
            return (self.spec.dialect == SedRegexDialect::Bsd && self.spec.c_locale)
                .then_some(Atom::WordEnd);
        }
        let negated = self.text.starts_with(b"^");
        self.text = &self.text[usize::from(negated)..];
        // A named class needs an inner pair of brackets. GNU sed rejects
        // spellings such as [:alpha:] even though other tools accept them.
        if let Some(rest) = self.text.strip_prefix(b":")
            && let Some(end) = rest.iter().position(|&b| b == b']')
            && let Some(name) = rest[..end].strip_suffix(b":")
            && name.iter().any(|&b| b != b':')
            && !name.iter().any(|b| matches!(b, b'-' | b'['))
        {
            return None;
        }
        let mut set = ByteSet::default();
        let mut first = true;
        while first || !self.text.starts_with(b"]") {
            let raw_hyphen = self.text.starts_with(b"-");
            let Some(left) = self.bracket_member(&mut set)? else {
                if self.text.starts_with(b"-") && !self.text.starts_with(b"-]") {
                    return None;
                }
                first = false;
                continue;
            };
            if self.text.starts_with(b"-") && !self.text.starts_with(b"-]") {
                if !self.spec.c_locale || raw_hyphen {
                    return None;
                }
                self.text = &self.text[1..];
                let right = self.bracket_member(&mut set)??;
                if left > right || self.text.starts_with(b"-") && !self.text.starts_with(b"-]") {
                    return None;
                }
                for byte in left..=right {
                    set.add(byte);
                }
            } else {
                set.add(left);
            }
            first = false;
        }
        self.text = &self.text[1..];
        Some(Atom::Class(set, negated))
    }

    /// A single collating element may be a range endpoint. Classes add
    /// their members directly to the set.
    fn bracket_member(&mut self, set: &mut ByteSet) -> Option<Option<u8>> {
        if let [b'[', marker @ (b':' | b'.' | b'='), rest @ ..] = self.text {
            if !self.spec.c_locale {
                return None;
            }
            let end = rest.windows(2).position(|pair| pair == [*marker, b']'])?;
            self.text = &rest[end + 2..];
            if *marker == b':' {
                add_class(set, &rest[..end])?;
                return Some(None);
            }
            let [byte] = rest[..end] else { return None };
            if *marker == b'=' {
                set.add(byte);
                return Some(None);
            }
            return Some(Some(byte));
        }
        let (&byte, rest) = self.text.split_first()?;
        self.text = rest;
        (!matches!(byte, b'\\' | b'\n' | b'\0')).then_some(Some(byte))
    }
}

fn add_class(set: &mut ByteSet, name: &[u8]) -> Option<()> {
    let member: fn(u8) -> bool = match name {
        b"alnum" => |b| b.is_ascii_alphanumeric(),
        b"alpha" => |b| b.is_ascii_alphabetic(),
        b"blank" => |b| matches!(b, b' ' | b'\t'),
        b"cntrl" => |b| b.is_ascii_control(),
        b"digit" => |b| b.is_ascii_digit(),
        b"graph" => |b| b.is_ascii_graphic(),
        b"lower" => |b| b.is_ascii_lowercase(),
        b"print" => |b| b.is_ascii_graphic() || b == b' ',
        b"punct" => |b| b.is_ascii_punctuation(),
        b"space" => |b| matches!(b, b' ' | b'\t'..=b'\r'),
        b"upper" => |b| b.is_ascii_uppercase(),
        b"xdigit" => |b| b.is_ascii_hexdigit(),
        _ => return None,
    };
    for byte in 0..=127 {
        if member(byte) {
            set.add(byte);
        }
    }
    Some(())
}
