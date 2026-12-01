//! Python source execution within the current interpreter.

use effinterp_proto::{AttrValue, ResourceExpr};
use rustpython_parser::ast::{self, Expr};
use rustpython_parser::text_size::TextRange;

use super::PythonWalker;
use crate::python::call_resolution::python_call_argument;
use crate::python::resolve::str_literal;
use crate::value::unresolved_resource;
use crate::word::Word;

impl PythonWalker<'_, '_> {
    /// A literal `eval`/`exec` body is source this frontend can read, so
    /// it is entered like any other nested program, as is a literal
    /// compiled in place and a file read whole (`exec(open(P).read())`).
    /// Only a string the runtime supplies stays opaque. Explicit
    /// globals/locals change which names the body sees, so they keep it
    /// opaque too.
    pub(super) fn model_eval_or_exec(&mut self, name: &str, call: &ast::ExprCall, span: TextRange) {
        let plain = call.args.len() == 1 && call.keywords.is_empty() && self.capture.is_none();
        let body = plain
            .then(|| {
                call.args
                    .first()
                    .and_then(|arg| str_literal(arg).or_else(|| self.compiled_literal(arg)))
            })
            .flatten();
        let file = plain
            .then(|| call.args.first().and_then(|arg| self.whole_file_read(arg)))
            .flatten();
        match (body, file) {
            (Some(source), _) => self.nest_python_source(&source, span),
            (None, Some(path)) if self.nest_python_file(&path, span, false) => {}
            _ => {
                if name == "exec"
                    && plain
                    && let Some(decoded) = self.decoded_exec(call)
                {
                    self.nest_decoded_exec(decoded, span);
                    return;
                }
                self.opaque_call(name, span);
                self.dynamic_code_execution(span);
            }
        }
    }

    /// `runpy.run_path(P)` runs the file P names in this process.
    pub(super) fn model_run_path(&mut self, name: &str, call: &ast::ExprCall, span: TextRange) {
        let path = (self.capture.is_none() && call.args.len() + call.keywords.len() == 1)
            .then(|| python_call_argument(call, 0, "path_name"))
            .flatten()
            .map(|path| self.resolve_fs(path));
        if !path.is_some_and(|path| self.nest_python_file(&path, span, true)) {
            self.opaque_call(name, span);
            self.dynamic_code_execution(span);
        }
    }

    /// `exec`/`eval` of source this frontend cannot read runs it in the
    /// interpreter executing this program. The code itself stays opaque (the
    /// caller's boundary); this effect is the sink the argument's bytes reach,
    /// the way a shell `eval` of a runtime string is.
    fn dynamic_code_execution(&mut self, span: TextRange) {
        let node = self.span_node(span);
        let resource = self.interpreter_resource();
        self.emit_request(
            "process.code_execution",
            resource,
            std::collections::BTreeMap::from([(
                "source".to_string(),
                AttrValue::String("argument".to_string()),
            )]),
            node,
            None,
        );
    }

    /// The interpreter process executing this source, when the launch names it.
    pub(in crate::python) fn interpreter_resource(&self) -> ResourceExpr {
        match self
            .import_search
            .as_ref()
            .and_then(|search| search.executable.as_deref())
        {
            Some(executable) => ResourceExpr::Concrete {
                identity: crate::paths::process_identity_with_cwd(
                    &[Word::literal(executable)],
                    self.builder.current_execution_cwd(),
                ),
            },
            None => unresolved_resource("process"),
        }
    }

    /// The source of `compile(<literal>, <literal filename>, <mode>)` when the
    /// callee is the builtin `compile`.
    fn compiled_literal(&self, expr: &Expr) -> Option<String> {
        let Expr::Call(call) = expr else {
            return None;
        };
        (self.imports.resolve_callee(&call.func).as_deref() == Some("compile"))
            .then(|| literal_compile_source(call))
            .flatten()
    }
}

/// The source of `compile(source, filename, mode)` when all three are literals
/// and the mode is one `compile` accepts, so the code object runs exactly that
/// source. Keywords such as `flags` stay outside this form.
pub(super) fn literal_compile_source(call: &ast::ExprCall) -> Option<String> {
    let [source, filename, mode] = call.args.as_slice() else {
        return None;
    };
    (call.keywords.is_empty()
        && str_literal(filename).is_some()
        && matches!(
            str_literal(mode).as_deref(),
            Some("exec" | "eval" | "single")
        ))
    .then(|| str_literal(source))
    .flatten()
}
