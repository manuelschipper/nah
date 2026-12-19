//! What cmd's `echo` prints. `echo TEXT` writes TEXT and a CRLF exactly as
//! the line spells it after phase-one `%` expansion: quotes stay, `^` outside quotes
//! escapes the next character, and each redirection is cut out together with
//! its target, leaving the spaces around it. `echo` alone, or `echo on` and
//! `echo off`, reports or sets the echo state instead, and `echo.` prints an
//! empty line.

/// Characters that end the word `echo` and start the text it prints, besides
/// a space or tab: `echo.` prints an empty line, `echo:text` prints `text`.
const ECHO_DELIMITERS: [char; 7] = ['.', ',', ';', '=', '(', '/', ':'];

/// Whether a command word names `echo`, alone or joined to its text by one
/// of the delimiters cmd reads after it (`echo.`, `echo:text`).
pub(super) fn names_echo(head: &str) -> bool {
    head.get(..4)
        .is_some_and(|echo| echo.eq_ignore_ascii_case("echo"))
        && head[4..]
            .chars()
            .next()
            .is_none_or(|delimiter| ECHO_DELIMITERS.contains(&delimiter))
}

pub(super) struct EchoOutput {
    /// Exact printed bytes, if all the expanded values are known.
    pub(super) text: Option<String>,
    /// Environment reads whose expanded text appears in the output.
    pub(super) reads: Vec<u32>,
}

/// The bytes `echo` prints after phase-one expansion, with their environment
/// reads. `read_at` takes a byte offset in `command`. The `deferred` callback
/// resolves a placeholder when possible. An opaque value still has a read.
pub(super) fn echo_output(
    command: &str,
    deferred: impl Fn(char) -> Option<Option<String>>,
    read_at: impl Fn(usize) -> Option<u32>,
) -> Option<EchoOutput> {
    let command_len = command.len();
    let command = command.trim_start().trim_start_matches('@').trim_start();
    let head = command.get(..4)?;
    if !head.eq_ignore_ascii_case("echo") {
        return None;
    }
    let mut rest = command[4..].chars();
    let delimiter = rest.next()?;
    let rest = rest.as_str();
    match delimiter {
        ' ' | '\t' => {
            let state = rest.trim();
            if state.is_empty()
                || state.eq_ignore_ascii_case("on")
                || state.eq_ignore_ascii_case("off")
            {
                return None;
            }
        }
        delimiter if ECHO_DELIMITERS.contains(&delimiter) => {}
        _ => return None,
    }
    let mut printed = String::new();
    let mut known = true;
    let mut reads = Vec::new();
    let mut last_read = None;
    let mut quoted = false;
    let mut remaining = rest;
    while let Some(mut character) = remaining.chars().next() {
        let mut offset = command_len - remaining.len();
        remaining = &remaining[character.len_utf8()..];
        match character {
            '"' => quoted = !quoted,
            '^' if !quoted => {
                offset = command_len - remaining.len();
                character = remaining.chars().next()?;
                remaining = &remaining[character.len_utf8()..];
            }
            '<' | '>' if !quoted => {
                // A handle number written against the operator belongs to it.
                if printed.ends_with(|c: char| c.is_ascii_digit())
                    && printed[..printed.len() - 1]
                        .chars()
                        .next_back()
                        .is_none_or(char::is_whitespace)
                {
                    printed.pop();
                    last_read = None;
                }
                remaining = remaining.strip_prefix('>').unwrap_or(remaining);
                if let Some(handle) = remaining.strip_prefix('&') {
                    remaining = handle.trim_start_matches(|c: char| c.is_ascii_digit());
                    continue;
                }
                remaining = remaining.trim_start();
                remaining = match remaining.strip_prefix('"') {
                    Some(target) => target.split_once('"').map_or("", |(_, after)| after),
                    None => remaining.trim_start_matches(|c: char| !c.is_whitespace()),
                };
                continue;
            }
            _ => {}
        }
        if let Some(read) = last_read
            && reads.last() != Some(&read)
        {
            reads.push(read);
        }
        last_read = read_at(offset);
        match deferred(character) {
            Some(Some(text)) => printed.push_str(&text),
            Some(None) => {
                known = false;
                printed.push(character);
            }
            None => printed.push(character),
        }
    }
    if let Some(read) = last_read
        && reads.last() != Some(&read)
    {
        reads.push(read);
    }
    printed.push_str("\r\n");
    Some(EchoOutput {
        text: known.then_some(printed),
        reads,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `\u{E000}` stands for a deferred `boom.bat`, `\u{E001}` for a
    /// deferred value with no known text.
    fn printed(command: &str) -> Option<String> {
        echo_output(
            command,
            |character| match character {
                '\u{E000}' => Some(Some("boom.bat".into())),
                '\u{E001}' => Some(None),
                _ => None,
            },
            |_| None,
        )?
        .text
    }

    #[test]
    fn echo_prints_its_text_without_escapes_or_redirections() {
        assert_eq!(
            printed("echo select disk 0").as_deref(),
            Some("select disk 0\r\n")
        );
        assert_eq!(
            printed("echo \u{E000}^|\u{E000}").as_deref(),
            Some("boom.bat|boom.bat\r\n")
        );
        assert_eq!(
            printed("echo \"a^b\" 2>nul c").as_deref(),
            Some("\"a^b\"  c\r\n")
        );
        assert_eq!(printed("echo.").as_deref(), Some("\r\n"));
        assert_eq!(printed("echo 100%").as_deref(), Some("100%\r\n"));
        assert_eq!(printed("echo off"), None);
        assert_eq!(printed("echo \u{E001}"), None);
    }
}
