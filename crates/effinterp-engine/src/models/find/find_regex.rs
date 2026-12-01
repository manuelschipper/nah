use std::{iter::Peekable, str::Bytes};

/// Structural regex errors find can know without running the target's
/// compiler or knowing its locale. A pattern outside this check may still
/// fail to compile.
#[derive(Clone, Copy)]
pub(super) struct RegexDialect {
    bare_groups: bool,
    list_escapes: bool,
    class_syntax_varies: bool,
    bsd_intervals: bool,
}

impl RegexDialect {
    const BASIC: Self = Self {
        bare_groups: false,
        list_escapes: false,
        class_syntax_varies: false,
        bsd_intervals: false,
    };
    const EXTENDED: Self = Self {
        bare_groups: true,
        ..Self::BASIC
    };
    pub(super) const GNU_DEFAULT: Self = Self {
        class_syntax_varies: true,
        ..Self::BASIC
    };
    pub(super) const BSD_BASIC: Self = Self {
        bsd_intervals: true,
        ..Self::BASIC
    };
    pub(super) const BSD_EXTENDED: Self = Self {
        bare_groups: true,
        ..Self::BSD_BASIC
    };

    pub(super) fn gnu(name: &str) -> Option<Self> {
        // findutils lib/regextype.c selects the gnulib regex.h syntax bits.
        Some(match name {
            "emacs" | "findutils-default" => Self::GNU_DEFAULT,
            "ed" | "grep" | "posix-basic" | "posix-minimal-basic" | "sed" => Self::BASIC,
            "egrep" | "posix-egrep" | "posix-extended" => Self::EXTENDED,
            "awk" | "gnu-awk" | "posix-awk" => Self {
                list_escapes: true,
                ..Self::EXTENDED
            },
            _ => return None,
        })
    }

    pub(super) fn proves_invalid(self, pattern: &str) -> bool {
        // Avoid locale-specific parsing and the C-string terminator.
        if !pattern.is_ascii() || pattern.contains('\0') {
            return false;
        }
        // GNU's Emacs syntax did not always enable POSIX named classes.
        self.proves_invalid_in(pattern, true)
            && (!self.class_syntax_varies || self.proves_invalid_in(pattern, false))
    }

    fn proves_invalid_in(self, pattern: &str, named_classes: bool) -> bool {
        let mut bytes = pattern.bytes().peekable();
        let mut groups = 0usize;
        let mut repeat_operand = false;
        while let Some(byte) = bytes.next() {
            let (byte, escaped) = if byte == b'\\' {
                let Some(next) = bytes.next() else {
                    return true;
                };
                (next, true)
            } else {
                (byte, false)
            };
            repeat_operand = match byte {
                b'(' if escaped != self.bare_groups => {
                    groups += 1;
                    false
                }
                b')' if !self.bare_groups && escaped && groups == 0 => return true,
                b')' if escaped != self.bare_groups => {
                    groups = groups.saturating_sub(1);
                    true
                }
                b'{' if self.bsd_intervals && escaped != self.bare_groups && repeat_operand => {
                    if reversed_interval(bytes.clone(), self.bare_groups) {
                        return true;
                    }
                    false
                }
                b'|' | b'+' | b'?' if self.bare_groups && !escaped => false,
                b'*' if !escaped => false,
                b'{' | b'}' => false,
                b'[' if !escaped => {
                    if bytes.peek() == Some(&b'^') {
                        bytes.next();
                    }
                    if bytes.peek() == Some(&b']') {
                        bytes.next();
                    }
                    loop {
                        match bytes.next() {
                            Some(b']') => break,
                            Some(b'\\') if self.list_escapes => {
                                bytes.next();
                            }
                            Some(b'[') => {
                                if let Some(marker) = bytes.next_if(|&byte| {
                                    matches!(byte, b'.' | b'=') || named_classes && byte == b':'
                                }) {
                                    // Skip a complete nested item. Its meaning may
                                    // depend on the locale; its delimiters do not.
                                    loop {
                                        match bytes.next() {
                                            Some(byte)
                                                if byte == marker
                                                    && bytes.next_if_eq(&b']').is_some() =>
                                            {
                                                break;
                                            }
                                            Some(b']') | None => return false,
                                            Some(_) => {}
                                        }
                                    }
                                }
                            }
                            Some(_) => {}
                            None => return true,
                        }
                    }
                    true
                }
                _ => true,
            };
        }
        groups != 0
    }
}

fn reversed_interval(mut bytes: Peekable<Bytes<'_>>, bare: bool) -> bool {
    let Some(lower) = decimal(&mut bytes) else {
        return false;
    };
    if bytes.next() != Some(b',') {
        return false;
    }
    let Some(upper) = decimal(&mut bytes) else {
        return false;
    };
    lower > upper && (bare || bytes.next() == Some(b'\\')) && bytes.next() == Some(b'}')
}

fn decimal(bytes: &mut Peekable<Bytes<'_>>) -> Option<i32> {
    let mut value = i32::from(bytes.next_if(u8::is_ascii_digit)? - b'0');
    while let Some(byte) = bytes.next_if(u8::is_ascii_digit) {
        value = value
            .saturating_mul(10)
            .saturating_add(i32::from(byte - b'0'));
    }
    Some(value)
}
