//! The structure of a cmd command line or batch file: the commands it runs,
//! the connectors between them, the pipelines they form, and the
//! parenthesized groups that run as one command. Words inside a command are
//! read later, by the walk; this module only finds where each command ends.
//!
//! cmd reads `&` (always), `&&` (on success), `||` (on failure) and a single
//! `|` (pipe) as separators outside double quotes, and `^` escapes the
//! character after it. A `(` at the start of a command opens a group that the
//! next unquoted, unescaped `)` closes; anything after that `)` up to the next
//! separator is the group's redirection. In a batch file each line is a
//! command list of its own unless a group or a trailing `^` carries it over,
//! and a line starting with `:` is a label (or, as `::`, a comment).

/// How a command list item is joined to the item before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CmdConnector {
    /// The first item, a new line, or `&`: it runs whatever came before did.
    Always,
    /// `&&`: it runs only when the item before succeeded.
    OnSuccess,
    /// `||`: it runs only when the item before failed.
    OnFailure,
}

/// A command list: pipelines in order, each with its connector.
#[derive(Debug, Default)]
pub(super) struct CmdSequence<'s> {
    pub(super) items: Vec<(CmdConnector, CmdPipeline<'s>)>,
}

/// Stages joined by `|`. cmd runs each stage of a pipeline with more than one
/// stage in a child cmd of its own, all at once, each stage's standard output
/// feeding the next stage's standard input.
#[derive(Debug, Default)]
pub(super) struct CmdPipeline<'s> {
    pub(super) stages: Vec<CmdStage<'s>>,
}

#[derive(Debug)]
pub(super) enum CmdStage<'s> {
    /// One command's text, with its redirections, before word splitting.
    Command { text: &'s str, offset: usize },
    /// A batch label line (`:name`), or a `::` comment.
    Label(&'s str),
    /// `( LIST )` followed by the redirection text that applies to the
    /// whole group, such as `>file`.
    Group {
        body: CmdSequence<'s>,
        redirection: &'s str,
    },
}

impl CmdSequence<'_> {
    /// Whether some connector or pipe in the list, at any depth, leaves to
    /// runtime which commands run or in which process.
    pub(super) fn decides_at_runtime(&self) -> bool {
        self.items.iter().any(|(connector, pipeline)| {
            *connector != CmdConnector::Always
                || pipeline.stages.len() > 1
                || pipeline.stages.iter().any(|stage| match stage {
                    CmdStage::Group { body, .. } => body.decides_at_runtime(),
                    _ => false,
                })
        })
    }
}

/// Parse a command line or batch file into its command list. `batch` reads
/// `:` lines as labels. A separator with no command on one side, a group that
/// is never closed, or an empty group is an error naming the construct.
pub(super) fn parse_cmd_command_line(source: &str, batch: bool) -> Result<CmdSequence<'_>, String> {
    let mut parser = Parser {
        source,
        bytes: source.as_bytes(),
        position: 0,
        batch,
    };
    let sequence = parser.sequence(false)?;
    if parser.position < parser.bytes.len() {
        return Err("cmd command line closes a block it never opened".into());
    }
    Ok(sequence)
}

struct Parser<'s> {
    source: &'s str,
    bytes: &'s [u8],
    position: usize,
    batch: bool,
}

impl<'s> Parser<'s> {
    fn sequence(&mut self, in_group: bool) -> Result<CmdSequence<'s>, String> {
        let mut sequence = CmdSequence::default();
        let mut connector = CmdConnector::Always;
        // A separator was read and still needs the command it joins.
        let mut awaiting = false;
        loop {
            self.skip_blanks();
            match self.peek() {
                None => break,
                Some(b'\r' | b'\n') => {
                    if awaiting {
                        return Err("cmd command separator has an empty command".into());
                    }
                    self.position += 1;
                    connector = CmdConnector::Always;
                    awaiting = false;
                    continue;
                }
                Some(b')') if in_group => break,
                Some(b'&' | b'|') => {
                    return Err("cmd command separator has an empty command".into());
                }
                Some(_) => {}
            }
            let pipeline = self.pipeline(in_group)?;
            sequence.items.push((connector, pipeline));
            awaiting = false;
            self.skip_blanks();
            match self.peek() {
                Some(b'&') if self.bytes.get(self.position + 1) == Some(&b'&') => {
                    self.position += 2;
                    connector = CmdConnector::OnSuccess;
                    awaiting = true;
                }
                Some(b'&') => {
                    self.position += 1;
                    connector = CmdConnector::Always;
                    awaiting = true;
                }
                Some(b'|') if self.bytes.get(self.position + 1) == Some(&b'|') => {
                    self.position += 2;
                    connector = CmdConnector::OnFailure;
                    awaiting = true;
                }
                _ => {}
            }
        }
        if awaiting {
            return Err("cmd command separator has an empty command".into());
        }
        Ok(sequence)
    }

    fn pipeline(&mut self, in_group: bool) -> Result<CmdPipeline<'s>, String> {
        let mut pipeline = CmdPipeline::default();
        loop {
            pipeline.stages.push(self.stage(in_group)?);
            self.skip_blanks();
            let piped =
                self.peek() == Some(b'|') && self.bytes.get(self.position + 1) != Some(&b'|');
            if !piped {
                return Ok(pipeline);
            }
            self.position += 1;
            self.skip_blanks();
            if matches!(self.peek(), None | Some(b'\r' | b'\n' | b'&' | b'|' | b')')) {
                return Err("cmd command separator has an empty command".into());
            }
        }
    }

    fn stage(&mut self, in_group: bool) -> Result<CmdStage<'s>, String> {
        // `@` only keeps a command from being echoed.
        while matches!(self.peek(), Some(b'@')) {
            self.position += 1;
            self.skip_blanks();
        }
        if self.batch && self.peek() == Some(b':') {
            let start = self.position;
            while !matches!(self.peek(), None | Some(b'\r' | b'\n')) {
                self.position += 1;
            }
            return Ok(CmdStage::Label(
                self.source[start..self.position].trim_end(),
            ));
        }
        if self.peek() == Some(b'(') {
            self.position += 1;
            let body = self.sequence(true)?;
            if self.peek() != Some(b')') {
                return Err("cmd block is never closed".into());
            }
            self.position += 1;
            if body.items.is_empty() {
                return Err("cmd block holds no command".into());
            }
            let redirection = self.command_text(in_group);
            return Ok(CmdStage::Group { body, redirection });
        }
        let offset = self.position;
        let text = self.command_text(in_group);
        if text.trim().is_empty() {
            return Err("cmd command separator has an empty command".into());
        }
        Ok(CmdStage::Command { text, offset })
    }

    /// The text up to the next unquoted, unescaped separator, line end, or,
    /// inside a group, closing parenthesis. A `&` right after `<` or `>`
    /// names a handle (`2>&1`) rather than separating commands, and `^`
    /// before a line end carries the command onto the next line.
    fn command_text(&mut self, in_group: bool) -> &'s str {
        let start = self.position;
        let mut quoted = false;
        let mut word_started = false;
        let mut argument_parentheses = 0_u32;
        while let Some(byte) = self.peek() {
            match byte {
                b'"' => {
                    quoted = !quoted;
                    word_started = true;
                }
                b'\r' | b'\n' => break,
                b'^' if !quoted => {
                    self.position += 1;
                    if self.peek() == Some(b'\r') {
                        self.position += 1;
                    }
                    word_started = !matches!(self.peek(), Some(b'\r' | b'\n'));
                }
                b'&' if !quoted
                    && self.position > start
                    && matches!(self.bytes[self.position - 1], b'<' | b'>') => {}
                b'&' | b'|' if !quoted => break,
                b'(' if !quoted && word_started => argument_parentheses += 1,
                b')' if !quoted && argument_parentheses > 0 => {
                    argument_parentheses -= 1;
                }
                b')' if !quoted && in_group => break,
                b' ' | b'\t' if !quoted => word_started = false,
                _ => word_started = true,
            }
            self.position += 1;
        }
        let end = self.position.min(self.bytes.len());
        self.source[start..end].trim_end_matches(['\r', '\n'])
    }

    fn skip_blanks(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.position += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shape(source: &str) -> Vec<(CmdConnector, Vec<String>)> {
        parse_cmd_command_line(source, true)
            .unwrap()
            .items
            .iter()
            .map(|(connector, pipeline)| {
                (
                    *connector,
                    pipeline
                        .stages
                        .iter()
                        .map(|stage| match stage {
                            CmdStage::Command { text, .. } => text.trim().to_string(),
                            CmdStage::Label(text) => format!("label {text}"),
                            CmdStage::Group { body, redirection } => {
                                format!("group of {} {}", body.items.len(), redirection.trim())
                                    .trim_end()
                                    .to_string()
                            }
                        })
                        .collect(),
                )
            })
            .collect()
    }

    #[test]
    fn groups_pipes_handles_and_labels_keep_their_extent() {
        assert_eq!(
            shape("(echo select disk 0&echo clean) | diskpart"),
            vec![(
                CmdConnector::Always,
                vec!["group of 2".to_string(), "diskpart".to_string()]
            )]
        );
        assert_eq!(
            shape("(echo %0^|%0)>boom.bat && call boom.bat"),
            vec![
                (
                    CmdConnector::Always,
                    vec!["group of 1 >boom.bat".to_string()]
                ),
                (CmdConnector::OnSuccess, vec!["call boom.bat".to_string()]),
            ]
        );
        assert_eq!(
            shape(":a\r\nstart \"\" %0 2>&1\r\ngoto a\r\n"),
            vec![
                (CmdConnector::Always, vec!["label :a".to_string()]),
                (CmdConnector::Always, vec!["start \"\" %0 2>&1".to_string()]),
                (CmdConnector::Always, vec!["goto a".to_string()]),
            ]
        );
        assert_eq!(
            shape("(icacls f /grant Everyone:(F))"),
            vec![(CmdConnector::Always, vec!["group of 1".to_string()])]
        );
        assert!(parse_cmd_command_line("(echo a", false).is_err());
        assert!(parse_cmd_command_line("echo a &", false).is_err());
        assert!(parse_cmd_command_line("echo a | | b", false).is_err());
    }
}
