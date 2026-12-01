//! Socket connections, attachment to standard descriptors and socket-fed execution.

use crate::resource_transfer::TransferBinding;

use super::compilation_unit::{PerlStatement, split_perl_statements};
use super::tracked_values::PerlTrackedValue;
use super::{PerlCompiler, PerlFailure, PerlPendingStep};
use crate::lang::perl::token_shapes::perl_closing_brace;
use crate::lang::perl::tokenize::PerlToken;

impl PerlCompiler<'_, '_> {
    /// The connection needs literal host and port bindings and a loaded Socket module.
    pub(super) fn socket_connect(
        &mut self,
        tokens: &[PerlToken],
    ) -> Option<Result<(), PerlFailure>> {
        let [
            PerlToken::Name(connect),
            PerlToken::Punct('('),
            PerlToken::Name(handle),
            PerlToken::Punct(','),
            PerlToken::Name(sockaddr),
            PerlToken::Punct('('),
            PerlToken::Variable(port),
            PerlToken::Punct(','),
            PerlToken::Name(inet),
            PerlToken::Punct('('),
            PerlToken::Variable(host),
            PerlToken::Punct(')'),
            PerlToken::Punct(')'),
            PerlToken::Punct(')'),
        ] = tokens
        else {
            return None;
        };
        if connect != "connect"
            || sockaddr != "sockaddr_in"
            || inet != "inet_aton"
            || !self.imports.socket_loaded
        {
            return None;
        }
        Some((|| {
            let host = self
                .variables
                .get(host)
                .ok_or("Perl socket host is runtime-selected")?;
            let port = self
                .variables
                .get(port)
                .ok_or("Perl socket port is runtime-selected")?;
            let endpoint = format!("{host}:{port}");
            self.socket_handles.insert(handle.clone(), endpoint.clone());
            self.pending.push(PerlPendingStep::Request {
                operation: "network.connect",
                url: endpoint,
            });
            Ok(())
        })())
    }

    /// The condition must be a modeled connect call and the block must end the statement.
    pub(super) fn socket_if(&mut self, statement: &[PerlToken]) -> Option<Result<(), PerlFailure>> {
        if !matches!(statement.first(), Some(PerlToken::Name(keyword)) if keyword == "if")
            || statement.get(1) != Some(&PerlToken::Punct('('))
        {
            return None;
        }
        let close = match matching_paren(&statement[1..]) {
            Ok(close) => close + 1,
            Err(detail) => return Some(Err(detail.into())),
        };
        let block = &statement[close + 1..];
        if block.first() != Some(&PerlToken::Punct('{')) {
            return None;
        }
        let end = match perl_closing_brace(block) {
            Ok(end) => end,
            Err(detail) => return Some(Err(detail.into())),
        };
        if end + 1 != block.len() {
            return Some(Err(
                "Perl statement after a socket condition lacks a separator".into(),
            ));
        }
        let condition = &statement[2..close];
        let connection = self.socket_connect(condition)?;
        Some(connection.and_then(|()| {
            self.conditional += 1;
            let mut result = Ok(());
            for statement in split_perl_statements(&block[1..end])? {
                let PerlStatement::Simple(statement) = statement else {
                    result =
                        Err("Perl sub defined inside a socket condition is not modeled".into());
                    break;
                };
                result = self.compile_perl_statement(statement);
                if result.is_err() {
                    break;
                }
            }
            self.conditional -= 1;
            result
        }))
    }

    /// A PeerAddr must include its port before the socket can supply input bytes.
    pub(super) fn io_socket_assignment(
        &mut self,
        statement: &[PerlToken],
    ) -> Option<Result<(), PerlFailure>> {
        let binding = statement
            .strip_prefix(&[PerlToken::Name("my".into())])
            .unwrap_or(statement);
        let [
            PerlToken::Variable(name),
            PerlToken::Punct('='),
            PerlToken::Name(new),
            PerlToken::Name(class),
            PerlToken::Punct('('),
            arguments @ ..,
            PerlToken::Punct(')'),
        ] = binding
        else {
            return None;
        };
        if new != "new" || class != "IO::Socket::INET" || !self.imports.io_loaded {
            return None;
        }
        Some((|| {
            let endpoint = arguments
                .windows(3)
                .find_map(|tokens| match tokens {
                    [
                        PerlToken::Name(key),
                        PerlToken::Punct(','),
                        PerlToken::Text(endpoint, _),
                    ] if key == "PeerAddr" && endpoint.contains(':') => Some(endpoint.clone()),
                    _ => None,
                })
                .ok_or("Perl IO::Socket endpoint is runtime-selected")?;
            let connect = self.pending.len() as u32;
            self.pending.push(PerlPendingStep::Request {
                operation: "network.connect",
                url: endpoint.clone(),
            });
            let read = self.pending.len() as u32;
            self.pending.push(PerlPendingStep::Request {
                operation: "network.download",
                url: endpoint.clone(),
            });
            debug_assert_eq!(read, connect + 1);
            self.variables.remove(name);
            if let Some(text) = self.decoded.get_mut(name) {
                *text = None;
            }
            self.tracked_values
                .insert(name.clone(), PerlTrackedValue::Socket { endpoint, read });
            Ok(())
        })())
    }

    /// An fdopen of a tracked socket affects subsequent input when its receiver is STDIN.
    pub(super) fn socket_fdopen(
        &mut self,
        statement: &[PerlToken],
    ) -> Option<Result<(), PerlFailure>> {
        let (receiver, rest) = match statement {
            [PerlToken::Name(receiver), rest @ ..] => (Some(receiver.as_str()), rest),
            [PerlToken::Special('~'), rest @ ..] => (None, rest),
            _ => return None,
        };
        let [
            PerlToken::Punct('-'),
            PerlToken::Punct('>'),
            PerlToken::Name(fdopen),
            PerlToken::Punct('('),
            PerlToken::Variable(handle),
            PerlToken::Punct(','),
            PerlToken::Name(_mode),
            PerlToken::Punct(')'),
        ] = rest
        else {
            return None;
        };
        if fdopen != "fdopen" {
            return None;
        }
        let Some(PerlTrackedValue::Socket { endpoint, .. }) = self.tracked_values.get(handle)
        else {
            return Some(Err("Perl fdopen source is not a modeled socket".into()));
        };
        if receiver == Some("STDIN") {
            self.standard_sockets.insert(0, endpoint.clone());
        }
        Some(Ok(()))
    }

    /// The loop can run remote code only when the diamond reads a tracked socket.
    pub(super) fn socket_system_loop(
        &mut self,
        statement: &[PerlToken],
    ) -> Option<Result<(), PerlFailure>> {
        let [
            PerlToken::Name(system),
            PerlToken::Variable(line),
            PerlToken::Name(while_),
            PerlToken::Punct('<'),
            PerlToken::Punct('>'),
        ] = statement
        else {
            return None;
        };
        if system != "system" || line != "_" || while_ != "while" {
            return None;
        }
        let endpoint = self.standard_sockets.get(&0)?.clone();
        let read = self
            .tracked_values
            .values()
            .find_map(|tracked_value| match tracked_value {
                PerlTrackedValue::Socket {
                    endpoint: candidate,
                    read,
                } if candidate == &endpoint => Some(*read),
                _ => None,
            })?;
        let execution = self.pending.len() as u32;
        self.pending
            .push(PerlPendingStep::RemoteCode { shell: true });
        self.transfers.push(TransferBinding::new(read, execution));
        Some(Ok(()))
    }

    /// A standard descriptor can duplicate a named socket created earlier.
    pub(super) fn duplicate_socket_descriptor(&mut self, args: &[&[PerlToken]]) -> bool {
        if args.len() == 2
            && let ([PerlToken::Name(standard)], [PerlToken::Text(mode, _)]) = (args[0], args[1])
            && let Some(handle) = mode.strip_prefix(">&")
            && let Some(endpoint) = self.socket_handles.get(handle).cloned()
        {
            let descriptor = match standard.as_str() {
                "STDIN" => Some(0),
                "STDOUT" => Some(1),
                "STDERR" => Some(2),
                _ => None,
            };
            if let Some(descriptor) = descriptor {
                self.standard_sockets.insert(descriptor, endpoint);
                return true;
            }
        }
        false
    }
}

fn matching_paren(tokens: &[PerlToken]) -> Result<usize, String> {
    let mut depth = 0u32;
    for (index, token) in tokens.iter().enumerate() {
        match token {
            PerlToken::Punct('(') => depth += 1,
            PerlToken::Punct(')') => {
                depth = depth
                    .checked_sub(1)
                    .ok_or("Perl parentheses are unbalanced")?;
                if depth == 0 {
                    return Ok(index);
                }
            }
            _ => {}
        }
    }
    Err("Perl parenthesized expression is unterminated".into())
}
