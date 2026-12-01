//! Statement refusal, dispatch order and routing for modeled calls.

use super::{PerlCompiler, PerlFailure};
use crate::lang::perl::token_shapes::{
    call_end, constant_operand, perl_literal_text, refused_statement_is_inert,
    split_at_lowest_operator,
};
use crate::lang::perl::tokenize::PerlToken;

pub(super) fn unsupported_perl_call(name: &str) -> PerlFailure {
    format!("Perl {name} call or argument shape is outside the bounded literal grammar").into()
}

impl PerlCompiler<'_, '_> {
    /// Keep the effects before a refusal, and continue only if later facts
    /// are still valid.
    ///
    /// Analysis budget failures propagate to the compiler entry point.
    pub(super) fn compile_perl_statement(
        &mut self,
        statement: &[PerlToken],
    ) -> Result<(), PerlFailure> {
        if self.halted {
            return Ok(());
        }
        match self.dispatch_perl_statement(statement) {
            Err(PerlFailure::Refused(detail)) => {
                self.refusals.insert(detail);
                self.halted = !refused_statement_is_inert(statement, self.conditional > 0);
                Ok(())
            }
            result => result,
        }
    }

    /// Compile one simple statement: charge the step budget, fold constants,
    /// split logical operators and statement modifiers, then model the
    /// builtin, module call or tracked value the statement names.
    pub(super) fn dispatch_perl_statement(
        &mut self,
        statement: &[PerlToken],
    ) -> Result<(), PerlFailure> {
        if !self.budget.try_charge_steps(statement.len() as u64) {
            return Err(PerlFailure::AnalysisSteps);
        }
        // A constant expression, including a short-circuit chain that stops
        // at a constant, does nothing.
        if constant_operand(statement).is_some() {
            return Ok(());
        }
        if let Some(result) = self.socket_if(statement) {
            return result;
        }
        if let Some(result) = self.socket_connect(statement) {
            return result;
        }
        if let Some(result) = self.io_socket_assignment(statement) {
            return result;
        }
        if let Some(result) = self.socket_fdopen(statement) {
            return result;
        }
        if let Some(result) = self.socket_system_loop(statement) {
            return result;
        }
        if let Some((left, operator, right)) = split_at_lowest_operator(statement)
            && (operator.starts_with(char::is_alphabetic)
                || call_end(left) == Some(left.len())
                || constant_operand(left).is_some())
        {
            return self.compile_logical_operands(left, operator, right);
        }
        if let Some(result) = self.compile_tracked_value_statement(statement) {
            return result;
        }
        if let Some(result) = self.file_deletion(statement) {
            return result;
        }
        if let Some(result) = self.compile_perl_readline_loop(statement) {
            return result;
        }
        if statement.contains(&PerlToken::Punct('{')) {
            return Err(
                "Perl block, hash or anonymous sub is outside the bounded literal grammar".into(),
            );
        }
        let binding = statement
            .strip_prefix(&[PerlToken::Name("my".into())])
            .unwrap_or(statement);
        if self.record_decoded_binding(binding)
            || self.backtick_statement(statement, binding)?
            || self.scalar_binding_statement(binding)?
        {
            return Ok(());
        }
        let Some(PerlToken::Name(name)) = statement.first() else {
            return Err(
                "Perl statement is not a literal binding or supported filesystem call".into(),
            );
        };
        // `name(...)` is a whole call whatever operators follow it.
        if let Some(end) = call_end(statement)
            && end < statement.len()
        {
            self.dispatch_perl_statement(&statement[..end])?;
            let rest = &statement[end..];
            if rest.iter().all(|token| {
                matches!(
                    token,
                    PerlToken::Punct(_) | PerlToken::Number(_) | PerlToken::Text(_, _)
                )
            }) {
                return Ok(());
            }
            return Err(format!(
                "Perl expression after the {name} call is outside the bounded literal grammar"
            )
            .into());
        }
        let mut args = &statement[1..];
        if args.first() == Some(&PerlToken::Punct('('))
            && args.last() == Some(&PerlToken::Punct(')'))
        {
            args = &args[1..args.len() - 1];
        }
        // A decoder's arguments can contain commas even when the launch
        // receives one command string, so check its value before splitting.
        if matches!(name.as_str(), "eval" | "system" | "exec") && self.perl_value_is_decoded(args) {
            self.record_decoded_execution(name != "eval");
            return Ok(());
        }
        let args: Vec<_> = if args.is_empty() {
            Vec::new()
        } else {
            args.split(|token| *token == PerlToken::Punct(','))
                .collect()
        };
        if let Some(body) = self.subs.get(name).cloned() {
            return self.call_named_sub(name, &body, &args);
        }
        match name.as_str() {
            "print" if self.print_environment_output(&args) => Ok(()),
            "socket"
                if self.imports.socket_loaded
                    && args
                        .first()
                        .is_some_and(|argument| matches!(argument, [PerlToken::Name(_)])) =>
            {
                Ok(())
            }
            "open" if self.duplicate_socket_descriptor(&args) => Ok(()),
            "mkdir" | "chmod" | "rename" | "copy" | "move" | "File::Copy::copy"
            | "File::Copy::move" | "open" | "sysopen" | "truncate" => {
                self.filesystem_call(name, &args)
            }
            "system" | "exec" if !args.is_empty() => self.launch_perl_command(&args),
            "do" | "require" if args.len() == 1 => self.load_perl_file(name, args[0]),
            "eval" if args.len() == 1 => {
                let source = perl_literal_text(args[0], &self.variables, self.budget)?;
                self.compile_string_eval(&source)
            }
            _ => Err(unsupported_perl_call(name)),
        }
    }
}
