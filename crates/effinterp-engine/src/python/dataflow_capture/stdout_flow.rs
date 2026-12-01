//! Python stdout flow selects the argument values that reach the program's stdout.

use rustpython_parser::ast::{self, Expr};

use crate::python::PythonWalker;
use crate::python::text_flow::print_emitted;

impl PythonWalker<'_, '_> {
    /// The arguments whose text `call` writes to this program's own stdout:
    /// those a `print` emits, or what `sys.stdout.write` is given.
    pub(in crate::python) fn stdout_values<'e>(
        &self,
        call: &'e ast::ExprCall,
    ) -> Option<Vec<&'e Expr>> {
        match self.imports.resolve_callee(&call.func).as_deref() {
            Some("print") if self.prints_to_stdout(call) => Some(print_emitted(call)),
            Some("sys.stdout.write" | "sys.stdout.writelines" | "sys.stdout.buffer.write")
                if self.imports.ordinary_stdout() =>
            {
                Some(call.args.iter().collect())
            }
            _ => None,
        }
    }

    /// `print` writes its arguments to this program's own stdout: no `file`,
    /// `file=None`, or `file=sys.stdout`.
    pub(in crate::python) fn prints_to_stdout(&self, call: &ast::ExprCall) -> bool {
        self.imports.ordinary_stdout()
            && call.keywords.iter().all(|keyword| {
                keyword.arg.as_deref() != Some("file")
                    || matches!(&keyword.value, Expr::Constant(constant)
                        if matches!(constant.value, ast::Constant::None))
                    || self.imports.resolve_callee(&keyword.value).as_deref() == Some("sys.stdout")
            })
    }

    /// Walk a `print` inside a function being summarized: record the body's
    /// effects whose bytes its emitted values carry, so a caller connects
    /// them to its own stdout.
    pub(in crate::python) fn capture_print(&mut self, call: &ast::ExprCall, emitted: Vec<&Expr>) {
        self.call(call);
        self.walk_expr(&call.func);
        let mut printed = Vec::new();
        let mut params = Vec::new();
        for argument in call
            .args
            .iter()
            .chain(call.keywords.iter().map(|keyword| &keyword.value))
        {
            if emitted.iter().any(|value| std::ptr::eq(*value, argument)) {
                printed.extend(self.capture_value(argument));
                params.extend(self.returned_params(argument));
            } else {
                self.walk_expr(argument);
            }
        }
        if let Some(capture) = self.capture.as_mut() {
            capture.stdout.extend(printed);
            capture.stdout.sort_unstable();
            capture.stdout.dedup();
            // A printed parameter prints what the caller passes for it.
            for param in params {
                if !capture.param_flows.contains(&(param.clone(), None)) {
                    capture.param_flows.push((param, None));
                }
            }
        }
    }
}
