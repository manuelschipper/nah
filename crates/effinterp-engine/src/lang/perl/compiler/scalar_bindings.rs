//! Scalar bindings for literal text and input that is known only at runtime.

use std::collections::BTreeMap;

use super::tracked_values::PerlTrackedValue;
use super::{PerlCompiler, PerlFailure};
use crate::lang::perl::token_shapes::{is_perl_readline, perl_literal_text, perl_number};
use crate::lang::perl::tokenize::PerlToken;

pub(super) type PerlScalarBindings = (
    BTreeMap<String, String>,
    BTreeMap<String, PerlTrackedValue>,
    BTreeMap<String, Option<String>>,
);

impl PerlCompiler<'_, '_> {
    /// A literal replaces tracked or runtime data. A line of input stays runtime data.
    pub(super) fn scalar_binding_statement(
        &mut self,
        binding: &[PerlToken],
    ) -> Result<bool, PerlFailure> {
        let budget = self.budget;
        match binding {
            [PerlToken::Variable(name), PerlToken::Punct('='), value @ ..]
                if value.len() == 1 || value.contains(&PerlToken::Punct('.')) =>
            {
                let value = match value {
                    [PerlToken::Number(value)] => perl_number(value)?.to_string(),
                    value => perl_literal_text(value, &self.variables, budget)?,
                };
                self.tracked_values.remove(name);
                self.runtime.remove(name);
                self.variables.insert(name.clone(), value);
                return Ok(true);
            }
            // `<FH>` reads a line of input: runtime data.
            [PerlToken::Variable(name), PerlToken::Punct('='), read @ ..]
                if is_perl_readline(read) =>
            {
                self.variables.remove(name);
                self.tracked_values.remove(name);
                self.runtime.insert(name.clone());
                return Ok(true);
            }
            // `chomp` drops a trailing newline: a literal loses it, and a
            // runtime value stays one.
            [PerlToken::Name(chomp), operand @ ..] if chomp == "chomp" => {
                let operand = operand
                    .strip_prefix(&[PerlToken::Punct('(')])
                    .and_then(|operand| operand.strip_suffix(&[PerlToken::Punct(')')]))
                    .unwrap_or(operand);
                if let [PerlToken::Variable(name)] = operand {
                    if let Some(value) = self.variables.get_mut(name) {
                        if value.ends_with('\n') {
                            value.pop();
                        }
                        return Ok(true);
                    }
                    if self.runtime.contains(name) {
                        return Ok(true);
                    }
                }
            }
            _ => {}
        }
        Ok(false)
    }

    /// Only the bindings that conditional statements or named subs may invalidate.
    pub(super) fn snapshot_scalar_bindings(&self) -> PerlScalarBindings {
        (
            self.variables.clone(),
            self.tracked_values.clone(),
            self.decoded.clone(),
        )
    }

    /// Return to the bindings held before code that may not have run, keeping
    /// only those it left unchanged.
    pub(super) fn restore_scalar_bindings(&mut self, outer: PerlScalarBindings) {
        let variables = std::mem::replace(&mut self.variables, outer.0);
        self.variables
            .retain(|name, value| variables.get(name) == Some(value));
        let tracked_values = std::mem::replace(&mut self.tracked_values, outer.1);
        self.tracked_values
            .retain(|name, value| tracked_values.get(name) == Some(value));
        self.decoded.retain(|name, text| {
            let Some(earlier) = outer.2.get(name) else {
                return false;
            };
            if text != earlier {
                *text = None;
            }
            true
        });
    }
}
