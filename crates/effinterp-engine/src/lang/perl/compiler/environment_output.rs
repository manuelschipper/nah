//! Environment data disclosed by literal print operands on standard output.

use super::{PerlCompiler, PerlPendingStep};
use crate::lang::perl::tokenize::PerlToken;

impl PerlCompiler<'_, '_> {
    /// All operands must be literal, and stdout must be free of socket redirection.
    pub(super) fn print_environment_output(&mut self, args: &[&[PerlToken]]) -> bool {
        if !self.standard_sockets.contains_key(&1) {
            let mut reads = Vec::new();
            let literal = args.iter().all(|arg| {
                arg.split(|token| *token == PerlToken::Punct('.'))
                    .all(|operand| match operand {
                        [PerlToken::Text(_, names)] => {
                            reads.extend(names.iter().cloned());
                            true
                        }
                        [PerlToken::Number(_)] => true,
                        _ => false,
                    })
            });
            if literal && !reads.is_empty() {
                self.pending.push(PerlPendingStep::EnvironmentOutput(reads));
                return true;
            }
        }
        false
    }
}
