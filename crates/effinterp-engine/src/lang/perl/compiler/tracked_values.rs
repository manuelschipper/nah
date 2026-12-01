//! Tracked values preserve the source step of bytes flowing into later statements.

use crate::resource_transfer::TransferBinding;

use super::compilation_unit::{PerlStatement, split_perl_statements};
use super::{MAX_NESTING, PerlCompiler, PerlFailure, PerlPendingStep};
use crate::lang::perl::token_shapes::{call_end, perl_closing_brace};
use crate::lang::perl::tokenize::PerlToken;

/// A value the grammar tracks besides literal text. A slot is the index of a
/// pending step.
#[derive(Clone, PartialEq)]
pub(super) enum PerlTrackedValue {
    /// The `HTTP::Tiny` class name.
    Class,
    /// An `HTTP::Tiny` client.
    Client,
    /// The response to the request at this slot.
    Response(u32),
    /// A response's `{content}`: the bytes the request at this slot received.
    Content(u32),
    /// A filehandle opened for reading by the `filesystem.read` at this slot.
    Handle(u32),
    /// Bytes read from the file the `filesystem.read` at this slot opened.
    FileData(u32),
    /// A connected socket and the download effect supplying bytes read from it.
    Socket { endpoint: String, read: u32 },
    /// A value whose contents the grammar does not follow, such as a
    /// response's status.
    Opaque,
}

impl PerlCompiler<'_, '_> {
    /// Whether `tokens` is an expression over tracked values: an HTTP::Tiny
    /// method chain, a tracked variable, a `<$handle>` read or a `do` block.
    pub(super) fn is_perl_tracked_value(&self, tokens: &[PerlToken]) -> bool {
        match tokens {
            [
                PerlToken::Name(class),
                PerlToken::Punct('-'),
                PerlToken::Punct('>'),
                ..,
            ] => class == "HTTP::Tiny" && self.imports.http_loaded,
            [PerlToken::Variable(name)]
            | [
                PerlToken::Variable(name),
                PerlToken::Punct('-'),
                PerlToken::Punct('>'),
                ..,
            ] => self.tracked_values.contains_key(name),
            [
                PerlToken::Punct('<'),
                PerlToken::Variable(name),
                PerlToken::Punct('>'),
            ] => {
                matches!(
                    self.tracked_values.get(name),
                    Some(PerlTrackedValue::Handle(_))
                )
            }
            [PerlToken::Name(keyword), PerlToken::Punct('{'), ..] => {
                keyword == "do" && perl_closing_brace(&tokens[1..]) == Ok(tokens.len() - 2)
            }
            _ => false,
        }
    }

    /// A statement over tracked values, or `None` for any other statement:
    /// a binding, an `eval`, `system` or `exec` of a response body, a `print`
    /// of received or read bytes, a bare expression, or `local $/`, which
    /// only changes how `<$handle>` splits what it reads.
    pub(super) fn compile_tracked_value_statement(
        &mut self,
        statement: &[PerlToken],
    ) -> Option<Result<(), PerlFailure>> {
        if let [PerlToken::Name(local), PerlToken::Special('/'), rest @ ..] = statement
            && local == "local"
            && matches!(rest, [] | [PerlToken::Punct('='), PerlToken::Name(_)])
            && rest
                .last()
                .is_none_or(|value| *value == PerlToken::Name("undef".into()))
        {
            return Some(Ok(()));
        }
        let binding = statement
            .strip_prefix(&[PerlToken::Name("my".into())])
            .unwrap_or(statement);
        if let [PerlToken::Variable(name), PerlToken::Punct('='), value @ ..] = binding
            && self.is_perl_tracked_value(value)
        {
            self.variables.remove(name);
            self.tracked_values.remove(name);
            self.decoded.remove(name);
            return Some(self.compile_perl_tracked_value(value).map(|value| {
                if value != PerlTrackedValue::Opaque {
                    self.tracked_values.insert(name.clone(), value);
                }
            }));
        }
        if let [PerlToken::Name(name), argument @ ..] = statement
            && matches!(name.as_str(), "eval" | "system" | "exec" | "print" | "say")
        {
            let argument = match argument {
                [PerlToken::Punct('('), inner @ .., PerlToken::Punct(')')]
                    if call_end(statement) == Some(statement.len()) =>
                {
                    inner
                }
                other => other,
            };
            if !self.is_perl_tracked_value(argument) {
                return None;
            }
            return Some(self.compile_perl_tracked_value(argument).and_then(|value| {
                if matches!(name.as_str(), "print" | "say") {
                    if let PerlTrackedValue::Content(source) | PerlTrackedValue::FileData(source) =
                        value
                    {
                        self.pending.push(PerlPendingStep::Output(source));
                    }
                    return Ok(());
                }
                let PerlTrackedValue::Content(request) = value else {
                    return Err(format!("Perl {name} of a runtime value is not analyzed").into());
                };
                // The received source is not read here: whatever it does
                // may change any later fact, so nothing after it is compiled.
                self.transfers
                    .push(TransferBinding::new(request, self.pending.len() as u32));
                self.pending.push(PerlPendingStep::RemoteCode {
                    shell: name != "eval",
                });
                self.refusals.insert(format!(
                    "Perl {name} of an HTTP response body is not analyzed"
                ));
                self.halted = true;
                Ok(())
            }));
        }
        self.is_perl_tracked_value(statement)
            .then(|| self.compile_perl_tracked_value(statement).map(|_| ()))
    }

    /// Evaluate an expression `is_perl_tracked_value` accepts, publishing the requests
    /// and reads it performs.
    pub(super) fn compile_perl_tracked_value(
        &mut self,
        tokens: &[PerlToken],
    ) -> Result<PerlTrackedValue, PerlFailure> {
        if self.nesting >= MAX_NESTING {
            return Err("Perl expression nests too deeply to model".into());
        }
        match tokens {
            [
                PerlToken::Punct('<'),
                PerlToken::Variable(name),
                PerlToken::Punct('>'),
            ] => {
                return match self.tracked_values.get(name) {
                    Some(PerlTrackedValue::Handle(read)) => Ok(PerlTrackedValue::FileData(*read)),
                    _ => Err("Perl readline handle is not a file opened for reading".into()),
                };
            }
            [
                PerlToken::Name(keyword),
                PerlToken::Punct('{'),
                body @ ..,
                PerlToken::Punct('}'),
            ] if keyword == "do" => {
                self.nesting += 1;
                let result = self.do_block_value(body);
                self.nesting -= 1;
                return result;
            }
            _ => {}
        }
        let (mut value, mut rest) = match tokens {
            [PerlToken::Name(class), rest @ ..] if class == "HTTP::Tiny" => {
                (PerlTrackedValue::Class, rest)
            }
            [PerlToken::Variable(name), rest @ ..] => (
                self.tracked_values
                    .get(name)
                    .cloned()
                    .ok_or_else(|| format!("Perl variable ${name} holds no tracked value"))?,
                rest,
            ),
            _ => return Err("Perl expression is outside the bounded literal grammar".into()),
        };
        while let [PerlToken::Punct('-'), PerlToken::Punct('>'), after @ ..] = rest {
            match after {
                [
                    PerlToken::Punct('{'),
                    PerlToken::Name(key) | PerlToken::Text(key, _),
                    PerlToken::Punct('}'),
                    tail @ ..,
                ] => {
                    value = match value {
                        PerlTrackedValue::Response(request) if key == "content" => {
                            PerlTrackedValue::Content(request)
                        }
                        PerlTrackedValue::Response(_) => PerlTrackedValue::Opaque,
                        _ => {
                            return Err(
                                "Perl subscript of an untracked value is not modeled".into()
                            );
                        }
                    };
                    rest = tail;
                }
                [PerlToken::Name(method), tail @ ..] => {
                    let (arguments, tail) = match call_end(after) {
                        Some(end) => (&after[2..end - 1], &after[end..]),
                        None => (&[][..], tail),
                    };
                    value = self.http_tiny_method_call(&value, method, arguments)?;
                    rest = tail;
                }
                _ => break,
            }
        }
        if !rest.is_empty() {
            return Err(
                "Perl expression over a tracked value is outside the bounded literal grammar"
                    .into(),
            );
        }
        Ok(value)
    }

    /// A `do { ... }` block: its statements run in order and the last one is
    /// its value.
    fn do_block_value(&mut self, body: &[PerlToken]) -> Result<PerlTrackedValue, PerlFailure> {
        let statements = split_perl_statements(body)?;
        let mut value = PerlTrackedValue::Opaque;
        for (index, statement) in statements.iter().enumerate() {
            let PerlStatement::Simple(statement) = statement else {
                return Err("Perl nested named sub is not modeled".into());
            };
            if index + 1 == statements.len() && self.is_perl_tracked_value(statement) {
                value = self.compile_perl_tracked_value(statement)?;
            } else {
                self.dispatch_perl_statement(statement)?;
            }
        }
        Ok(value)
    }
}
