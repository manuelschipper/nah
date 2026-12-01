//! Execution order and binding uncertainty for readline loops and logical operators.

use super::compilation_unit::{PerlStatement, split_perl_statements};
use super::{MAX_NESTING, PerlCompiler, PerlFailure};
use crate::lang::perl::token_shapes::{constant_operand, is_perl_readline, perl_closing_brace};
use crate::lang::perl::tokenize::PerlToken;

impl PerlCompiler<'_, '_> {
    /// `while (my $LINE = <FH>) { BODY }`: the body runs once per line of
    /// input, none or many times, with LINE bound to that line. The loop is
    /// the whole statement; anything after its closing brace is refused.
    pub(super) fn compile_perl_readline_loop(
        &mut self,
        statement: &[PerlToken],
    ) -> Option<Result<(), PerlFailure>> {
        let [PerlToken::Name(keyword), PerlToken::Punct('('), rest @ ..] = statement else {
            return None;
        };
        if keyword != "while" {
            return None;
        }
        let close = rest
            .iter()
            .position(|token| *token == PerlToken::Punct(')'))?;
        let condition = &rest[..close];
        let condition = condition
            .strip_prefix(&[PerlToken::Name("my".into())])
            .unwrap_or(condition);
        let [PerlToken::Variable(name), PerlToken::Punct('='), read @ ..] = condition else {
            return None;
        };
        if !is_perl_readline(read) {
            return None;
        }
        let block = &rest[close + 1..];
        if block.first() != Some(&PerlToken::Punct('{')) {
            return None;
        }
        let end = match perl_closing_brace(block) {
            Ok(end) => end,
            Err(detail) => return Some(Err(detail.into())),
        };
        if end + 1 != block.len() {
            return Some(Err(
                "Perl statement after a while loop lacks a separator".into()
            ));
        }
        let body = &block[1..end];
        let name = name.clone();
        Some((|| {
            let outer = self.snapshot_scalar_bindings();
            self.variables.remove(&name);
            self.tracked_values.remove(&name);
            self.decoded.remove(&name);
            self.runtime.insert(name);
            self.conditional += 1;
            let mut result = Ok(());
            for statement in split_perl_statements(body)? {
                let PerlStatement::Simple(statement) = statement else {
                    result = Err("Perl sub defined inside a loop is not modeled".into());
                    break;
                };
                result = self.compile_perl_statement(statement);
                if result.is_err() {
                    break;
                }
            }
            self.conditional -= 1;
            self.restore_scalar_bindings(outer);
            result
        })())
    }

    /// Compile an operand that may not run: a variable it binds has no known
    /// value afterwards.
    fn maybe(&mut self, tokens: &[PerlToken]) -> Result<(), PerlFailure> {
        let outer = self.snapshot_scalar_bindings();
        self.conditional += 1;
        let result = self.compile_perl_statement(tokens);
        self.conditional -= 1;
        self.restore_scalar_bindings(outer);
        result
    }

    /// `left OPERATOR right`: the first operand always runs, and the other
    /// runs unless a constant first operand rules it out. Both `xor` operands run.
    pub(super) fn compile_logical_operands(
        &mut self,
        left: &[PerlToken],
        operator: &str,
        right: &[PerlToken],
    ) -> Result<(), PerlFailure> {
        if self.nesting >= MAX_NESTING {
            return Err("Perl operator chain nests too deeply to model".into());
        }
        self.nesting += 1;
        let result = self.operands(left, operator, right);
        self.nesting -= 1;
        result
    }

    /// Compile `left OPERATOR right` or a statement modifier in evaluation
    /// order. A constant first operand decides whether the other runs at all;
    /// otherwise the other operand may not run.
    fn operands(
        &mut self,
        left: &[PerlToken],
        operator: &str,
        right: &[PerlToken],
    ) -> Result<(), PerlFailure> {
        // A statement modifier evaluates its condition first.
        let (first, then) = if matches!(operator, "if" | "unless") {
            (right, left)
        } else {
            (left, right)
        };
        if operator == "xor" {
            if constant_operand(first).is_none() {
                self.compile_perl_statement(first)?;
            }
            return self.compile_perl_statement(then);
        }
        let Some((defined, truth)) = constant_operand(first) else {
            self.compile_perl_statement(first)?;
            return self.maybe(then);
        };
        let runs = match operator {
            "if" | "and" | "&&" => truth,
            "//" => !defined,
            _ => !truth,
        };
        if runs {
            self.compile_perl_statement(then)
        } else {
            Ok(())
        }
    }
}
