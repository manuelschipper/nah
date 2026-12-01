#[derive(Clone, Debug, PartialEq)]
pub(super) enum AwkToken {
    /// A string literal, or None when an escape leaves its value unknown.
    Text(Option<String>),
    Name(String),
    Number(Option<u32>),
    Regex(String),
    Newline,
    Punct(&'static str),
}

/// Operators the scan distinguishes, longest first so `>>` is not read as `>`.
const AWK_PUNCT: [&str; 40] = [
    ">>", "|&", "||", "&&", ">=", "<=", "==", "!=", "++", "--", "+=", "-=", "*=", "/=", "%=", "^=",
    ">", "<", "|", "(", ")", "[", "]", "{", "}", ";", ",", "@", "$", "=", "!", "?", ":", "~", "+",
    "-", "*", "/", "%", "^",
];

/// Words after which a `/` starts a regex rather than dividing an operand.
const AWK_KEYWORDS: [&str; 6] = ["print", "printf", "return", "in", "case", "getline"];

pub(super) fn awk_escaped_character(character: char) -> Option<char> {
    match character {
        '"' | '\\' | '/' => Some(character),
        'n' => Some('\n'),
        't' => Some('\t'),
        'r' => Some('\r'),
        // Octal, other control and implementation-specific escapes are unknown.
        _ => None,
    }
}

/// Distinguish an awk operand end from a keyword or operator that needs a value.
pub(super) fn awk_operand_end(token: Option<&AwkToken>) -> bool {
    match token {
        Some(AwkToken::Text(_) | AwkToken::Number(_) | AwkToken::Regex(_)) => true,
        Some(AwkToken::Name(name)) => !AWK_KEYWORDS.contains(&name.as_str()),
        Some(AwkToken::Punct(punct)) => matches!(*punct, ")" | "]" | "++" | "--"),
        _ => false,
    }
}

/// Scan awk tokens, distinguishing regex literals from division by operand position.
pub(super) fn scan_awk_tokens(text: &str) -> Result<Vec<AwkToken>, &'static str> {
    const UNTERMINATED: &str = "awk program has an unterminated string or regex";
    let mut tokens = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&'\n') => {
                chars.next();
            }
            '\n' => tokens.push(AwkToken::Newline),
            c if c.is_whitespace() => {}
            '#' => {
                while chars.peek().is_some_and(|c| *c != '\n') {
                    chars.next();
                }
            }
            '"' => {
                let mut value = Some(String::new());
                loop {
                    match chars.next().ok_or(UNTERMINATED)? {
                        '"' => break,
                        '\n' => return Err(UNTERMINATED),
                        '\\' => {
                            let decoded = awk_escaped_character(chars.next().ok_or(UNTERMINATED)?);
                            match (decoded, value.as_mut()) {
                                (Some(c), Some(value)) => value.push(c),
                                _ => value = None,
                            }
                        }
                        c => {
                            if let Some(value) = value.as_mut() {
                                value.push(c);
                            }
                        }
                    }
                }
                tokens.push(AwkToken::Text(value));
            }
            '/' if !awk_operand_end(tokens.last()) => {
                let mut regex = String::new();
                loop {
                    match chars.next().ok_or(UNTERMINATED)? {
                        '/' => break,
                        '\n' => return Err(UNTERMINATED),
                        '\\' => {
                            regex.push('\\');
                            regex.push(chars.next().ok_or(UNTERMINATED)?);
                        }
                        c => regex.push(c),
                    }
                }
                tokens.push(AwkToken::Regex(regex));
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let mut name = c.to_string();
                while let Some(c) = chars.next_if(|c| c.is_ascii_alphanumeric() || *c == '_') {
                    name.push(c);
                }
                tokens.push(AwkToken::Name(name));
            }
            c if c.is_ascii_digit() || c == '.' => {
                let mut number = c.to_digit(10);
                while let Some(ch) = chars.next_if(|c| c.is_ascii_alphanumeric() || *c == '.') {
                    // A leading zero can select a different radix across awks.
                    number = number
                        .filter(|&number| number != 0)
                        .zip(ch.to_digit(10))
                        .and_then(|(number, digit)| number.checked_mul(10)?.checked_add(digit));
                }
                tokens.push(AwkToken::Number(number));
            }
            c => {
                let next = chars.peek().copied();
                let punct = AWK_PUNCT.iter().find(|punct| {
                    let mut expected = punct.chars();
                    expected.next() == Some(c)
                        && match expected.next() {
                            Some(second) => next == Some(second),
                            None => true,
                        }
                });
                match punct {
                    Some(punct) => {
                        if punct.len() == 2 {
                            chars.next();
                        }
                        tokens.push(AwkToken::Punct(punct));
                    }
                    None => tokens.push(AwkToken::Punct("")),
                }
            }
        }
    }
    Ok(tokens)
}

/// The index just past the bracket that closes the one at `open`.
pub(super) fn awk_after_closing_delimiter(tokens: &[AwkToken], open: usize) -> usize {
    let mut depth = 0usize;
    for (index, token) in tokens.iter().enumerate().skip(open) {
        match token {
            AwkToken::Punct("(" | "[") => depth += 1,
            AwkToken::Punct(")" | "]") => {
                depth -= 1;
                if depth == 0 {
                    return index + 1;
                }
            }
            _ => {}
        }
    }
    tokens.len()
}
