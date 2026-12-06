//! Literal command launches, backticks and the decoder origin of command text.

use super::{PerlCompiler, PerlFailure, PerlPendingStep};
use crate::lang::perl::token_shapes::{decoded_literal_text, decodes, perl_literal_text};
use crate::lang::perl::tokenize::{PerlToken, tokenize};

/// A plain local scalar in an interpolated command. A package name or
/// subscript refers to a different value even if it starts with a local name.
fn command_scalar(text: &str) -> Option<(&str, &str)> {
    let text = text.strip_prefix('$')?;
    let braced = text.strip_prefix('{');
    let name = braced.unwrap_or(text);
    let first = *name.as_bytes().first()?;
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return None;
    }
    let end = name
        .bytes()
        .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        .count();
    let tail = &name[end..];
    let tail = if braced.is_some() {
        tail.strip_prefix('}')?
    } else if tail.starts_with(['[', '{', '\'']) || tail.starts_with("::") || tail.starts_with("->")
    {
        return None;
    } else {
        tail
    };
    Some((&name[..end], tail))
}

impl PerlCompiler<'_, '_> {
    /// Decoder origin survives an unknown result, while ordinary assignments clear it.
    pub(super) fn record_decoded_binding(&mut self, binding: &[PerlToken]) -> bool {
        if let [PerlToken::Variable(name), PerlToken::Punct('='), value @ ..] = binding {
            if decodes(value, &self.imports) {
                // Keep the decoder's origin even when its result is unknown.
                self.variables.remove(name);
                self.tracked_values.remove(name);
                self.runtime.remove(name);
                let text = decoded_literal_text(value, &self.imports);
                self.decoded.insert(name.clone(), text);
                return true;
            }
            self.decoded.remove(name);
        }
        false
    }

    /// Captured stdout becomes runtime data. Decoder interpolation needs proven shell words.
    pub(super) fn backtick_statement(
        &mut self,
        statement: &[PerlToken],
        binding: &[PerlToken],
    ) -> Result<bool, PerlFailure> {
        let (command, destination, captured) = match binding {
            [
                PerlToken::Variable(name),
                PerlToken::Punct('='),
                PerlToken::InterpolatedCommand(command),
            ] => (Some(command), Some(name), true),
            [PerlToken::InterpolatedCommand(command)] => (Some(command), None, true),
            [
                PerlToken::Name(print),
                PerlToken::InterpolatedCommand(command),
            ]
            | [
                PerlToken::Name(print),
                PerlToken::Punct('('),
                PerlToken::InterpolatedCommand(command),
                PerlToken::Punct(')'),
            ] if matches!(print.as_str(), "print" | "say") => (Some(command), None, false),
            _ => (None, None, false),
        };
        if let Some(command) = command {
            let Some(source) = self.decoded_interpolated_command(command)? else {
                return Err("Perl interpolated command is not analyzed".into());
            };
            if let Some(name) = destination {
                self.variables.remove(name);
                self.tracked_values.remove(name);
                self.runtime.insert(name.clone());
            }
            if let Some(command) = source {
                self.pending.push(PerlPendingStep::Shell {
                    command,
                    captured,
                    sockets: self
                        .standard_sockets
                        .iter()
                        .map(|(descriptor, endpoint)| (*descriptor, endpoint.clone()))
                        .collect(),
                });
            } else {
                self.record_decoded_execution(true);
            }
            return Ok(true);
        }
        if let [
            PerlToken::Variable(name),
            PerlToken::Punct('='),
            PerlToken::Command(command),
        ] = binding
        {
            // The captured output is runtime data, never a literal.
            self.variables.remove(name);
            self.tracked_values.remove(name);
            self.runtime.insert(name.clone());
            self.pending.push(PerlPendingStep::Shell {
                command: command.clone(),
                captured: true,
                sockets: Vec::new(),
            });
            return Ok(true);
        }
        if let [PerlToken::Command(command)] = statement {
            self.pending.push(PerlPendingStep::Shell {
                command: command.clone(),
                captured: true,
                sockets: Vec::new(),
            });
            return Ok(true);
        }
        Ok(false)
    }

    /// One operand is shell source. Multiple operands form an exact argv.
    pub(super) fn launch_perl_command(&mut self, args: &[&[PerlToken]]) -> Result<(), PerlFailure> {
        let variables = &self.variables;
        let budget = self.budget;
        let effects = &mut self.pending;
        match args {
            [argument] => {
                let command = perl_literal_text(argument, variables, budget)?;
                effects.push(PerlPendingStep::Shell {
                    command,
                    captured: false,
                    sockets: self
                        .standard_sockets
                        .iter()
                        .map(|(descriptor, endpoint)| (*descriptor, endpoint.clone()))
                        .collect(),
                });
            }
            _ => {
                let argv = args
                    .iter()
                    .map(|arg| perl_literal_text(arg, variables, budget))
                    .collect::<Result<Vec<_>, _>>()?;
                effects.push(PerlPendingStep::Argv(argv));
            }
        }
        Ok(())
    }

    /// Check decoder origin before splitting commas in its argument list.
    pub(super) fn perl_value_is_decoded(&self, tokens: &[PerlToken]) -> bool {
        matches!(tokens, [PerlToken::Variable(name)] if self.decoded.contains_key(name))
            || decodes(tokens, &self.imports)
    }

    /// The decoded interpolations in backticks or qx. The inner option is
    /// present only when every interpolation is a proven data word.
    fn decoded_interpolated_command(
        &self,
        mut rest: &str,
    ) -> Result<Option<Option<String>>, PerlFailure> {
        // Keep the whole expression when an inner quoted argument itself
        // contains the closing characters.
        if let Some(expression) = rest
            .trim()
            .strip_prefix("@{[")
            .and_then(|text| text.strip_suffix("]}"))
        {
            let (tokens, stop) = tokenize(
                expression.trim(),
                self.max_bytes,
                self.imports.require_search.is_some(),
                &mut |_| None,
            )?;
            if stop.is_none() && self.perl_value_is_decoded(&tokens) {
                return Ok(Some(None));
            }
        }

        let mut source = String::new();
        let mut ranges = Vec::new();
        let mut found_decoder = false;
        let mut complete = true;
        while let Some(start) = rest.find(['$', '@', '\\']) {
            source.push_str(&rest[..start]);
            rest = &rest[start..];
            let text = if let Some((name, tail)) = command_scalar(rest) {
                rest = tail;
                let decoded = self.decoded.get(name);
                found_decoder |= decoded.is_some();
                decoded.cloned().flatten().filter(|_| self.conditional == 0)
            } else if let Some(expression) = rest.strip_prefix("@{[")
                && let Some((expression, tail)) = expression.split_once("]}")
            {
                rest = tail;
                let (tokens, stop) = tokenize(
                    expression.trim(),
                    self.max_bytes,
                    self.imports.require_search.is_some(),
                    &mut |_| None,
                )?;
                if stop.is_none() && self.perl_value_is_decoded(&tokens) {
                    found_decoder = true;
                    match tokens.as_slice() {
                        [PerlToken::Variable(name)] if self.conditional == 0 => {
                            self.decoded.get(name).cloned().flatten()
                        }
                        _ => decoded_literal_text(&tokens, &self.imports),
                    }
                } else {
                    None
                }
            } else {
                let escaped = rest.starts_with('\\');
                rest = &rest[1..];
                if escaped && let Some(character) = rest.chars().next() {
                    rest = &rest[character.len_utf8()..];
                }
                None
            };
            if let Some(text) = text.filter(|text| {
                complete && text.len() <= self.max_bytes.saturating_sub(source.len())
            }) {
                let start = source.len();
                source.push_str(&text);
                ranges.push(start..source.len());
            } else {
                complete = false;
            }
        }
        source.push_str(rest);
        Ok(found_decoder.then(|| {
            (complete
                && source.len() <= self.max_bytes
                && crate::shell::decoded_shell_arguments(&source, &ranges))
            .then_some(source)
        }))
    }

    /// Decoded Perl may change later statements' meaning, so compilation stops there.
    pub(super) fn record_decoded_execution(&mut self, shell: bool) {
        self.pending.push(PerlPendingStep::DecodedCode { shell });
        if shell {
            self.refusals
                .insert("Perl command of decoded text is not analyzed".into());
        } else {
            // String eval can change any later fact in this interpreter.
            self.refusals
                .insert("Perl eval of decoded text is not analyzed".into());
            self.halted = true;
        }
    }
}
