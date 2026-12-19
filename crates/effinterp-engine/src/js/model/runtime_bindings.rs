//! Runtime bindings and callee identity for Node.js, Deno, and Bun.

use effinterp_proto::{HostContext, JavaScriptRuntime, ResourceExpr};
use oxc_ast::ast::{Expression, IdentifierReference};

use crate::builder::PlanBuilder;
use crate::js::expression_values::unparen;
use crate::js::resolve::{self, JsModuleCall};
use crate::js::walker::JsWalker;
use crate::value::unresolved_resource;

/// The JavaScript runtime executing a program, from the command that launched
/// it or the host's stated runtime. Deno and Bun expose their own globals;
/// Deno has no `require`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::js) enum JsRuntime {
    Node,
    Deno,
    Bun,
}

impl JsRuntime {
    /// The runtime running the current execution: the host's stated runtime
    /// for source the analyzed subject runs itself (OpenCode Code Mode runs
    /// its script with Bun's globals), else the program that launched it.
    pub(in crate::js) fn of_current_execution(
        builder: &PlanBuilder,
        context: Option<&HostContext>,
    ) -> Self {
        if builder.runs_in_root_process() {
            return match context.map(|context| context.javascript_runtime) {
                Some(JavaScriptRuntime::Bun) => Self::Bun,
                Some(JavaScriptRuntime::Node) | None => Self::Node,
            };
        }
        Self::launched_by(builder.launching_command())
    }

    /// Derive the runtime from the launch spelling, defaulting to Node.js without a known launcher.
    fn launched_by(command: Option<&str>) -> Self {
        // The launch records the spelling typed, such as `DENO` or `bun.exe`.
        let command = command
            .map(|command| crate::models::folded_program(command).unwrap_or(command.to_string()));
        match command.as_deref() {
            Some("deno") => Self::Deno,
            Some("bun") => Self::Bun,
            _ => Self::Node,
        }
    }
}

/// Runtime bindings guaranteed by ECMAScript, plus Node's `process` receiver.
pub(in crate::js) const JS_RUNTIME_GLOBALS: &[&str] = &[
    "AggregateError",
    "Array",
    "ArrayBuffer",
    "AsyncDisposableStack",
    "Atomics",
    "BigInt",
    "BigInt64Array",
    "BigUint64Array",
    "Boolean",
    "DataView",
    "Date",
    "DisposableStack",
    "Error",
    "EvalError",
    "FinalizationRegistry",
    "Float16Array",
    "Float32Array",
    "Float64Array",
    "Function",
    "Infinity",
    "Int16Array",
    "Int32Array",
    "Int8Array",
    "Intl",
    "Iterator",
    "JSON",
    "Map",
    "Math",
    "NaN",
    "Number",
    "Object",
    "Promise",
    "Proxy",
    "RangeError",
    "ReferenceError",
    "Reflect",
    "RegExp",
    "Set",
    "SharedArrayBuffer",
    "String",
    "SuppressedError",
    "Symbol",
    "SyntaxError",
    "TypeError",
    "URIError",
    "Uint16Array",
    "Uint32Array",
    "Uint8Array",
    "Uint8ClampedArray",
    "WeakMap",
    "WeakRef",
    "WeakSet",
    "WebAssembly",
    "decodeURI",
    "decodeURIComponent",
    "encodeURI",
    "encodeURIComponent",
    "escape",
    "eval",
    "globalThis",
    "isFinite",
    "isNaN",
    "parseFloat",
    "parseInt",
    "process",
    "undefined",
    "unescape",
];

/// Node built-in modules are runtime-owned rather than selected from a
/// file-backed dependency.
pub(crate) fn is_node_builtin_module(specifier: &str) -> bool {
    specifier.starts_with("node:")
        || matches!(
            specifier,
            "_http_agent"
                | "_http_client"
                | "_http_common"
                | "_http_incoming"
                | "_http_outgoing"
                | "_http_server"
                | "_stream_duplex"
                | "_stream_passthrough"
                | "_stream_readable"
                | "_stream_transform"
                | "_stream_wrap"
                | "_stream_writable"
                | "_tls_common"
                | "_tls_wrap"
                | "assert"
                | "assert/strict"
                | "async_hooks"
                | "buffer"
                | "child_process"
                | "cluster"
                | "console"
                | "constants"
                | "crypto"
                | "dgram"
                | "diagnostics_channel"
                | "dns"
                | "dns/promises"
                | "domain"
                | "events"
                | "fs"
                | "fs/promises"
                | "http"
                | "http2"
                | "https"
                | "inspector"
                | "inspector/promises"
                | "module"
                | "net"
                | "os"
                | "path"
                | "path/posix"
                | "path/win32"
                | "perf_hooks"
                | "process"
                | "punycode"
                | "querystring"
                | "readline"
                | "readline/promises"
                | "repl"
                | "stream"
                | "stream/consumers"
                | "stream/promises"
                | "stream/web"
                | "string_decoder"
                | "sys"
                | "timers"
                | "timers/promises"
                | "tls"
                | "trace_events"
                | "tty"
                | "url"
                | "util"
                | "util/types"
                | "v8"
                | "vm"
                | "wasi"
                | "worker_threads"
                | "zlib"
        )
}

/// Find the identifier under calls or member access so callers can check for shadowing.
pub(in crate::js) fn js_callee_base_name<'a>(expr: &'a Expression<'_>) -> Option<&'a str> {
    js_callee_base_identifier(expr).map(|id| id.name.as_str())
}

/// The identifier [`js_callee_base_name`] names.
fn js_callee_base_identifier<'e, 'a>(
    expr: &'e Expression<'a>,
) -> Option<&'e IdentifierReference<'a>> {
    match unparen(expr) {
        Expression::Identifier(id) => Some(id),
        Expression::StaticMemberExpression(m) => js_callee_base_identifier(&m.object),
        Expression::ComputedMemberExpression(m) => js_callee_base_identifier(&m.object),
        Expression::CallExpression(c) => js_callee_base_identifier(&c.callee),
        _ => None,
    }
}

impl<'a> JsWalker<'_, 'a> {
    /// Resolve a callee to an effect API after checking for a local binding that shadows it.
    pub(in crate::js) fn resolve_effect_callee(
        &self,
        callee: &Expression<'a>,
    ) -> Option<JsModuleCall> {
        if matches!(unparen(callee), Expression::Identifier(id)
            if id.name.as_str() == "fetch"
                && self.active_bodies.last().is_some_and(|body| body.local_names.contains("fetch")))
        {
            return None;
        }
        if self.callee_base_shadowed_locally(callee) {
            return None;
        }
        self.runtime_global_callee(callee)
            .or_else(|| resolve::resolve_js_api_callee(callee, self.bindings))
    }

    /// Whether the name a callee starts from is a local of the running body
    /// that holds something other than a module it loaded
    /// (`function f(fs) { fs.rmSync(p) }`, unlike
    /// `function f() { const fs = require('fs'); fs.rmSync(p) }`). A module
    /// load the loader owner named is the module, whatever local holds the
    /// loader (`const r = createRequire(__filename); r('fs').rmSync(p)`).
    pub(in crate::js) fn callee_base_shadowed_locally(&self, callee: &Expression<'a>) -> bool {
        if self.names_loaded_module(callee) {
            return false;
        }
        js_callee_base_identifier(callee).is_some_and(|id| {
            self.active_bodies
                .last()
                .is_some_and(|body| body.local_names.contains(id.name.as_str()))
                && !matches!(
                    self.bindings.local_reference(id),
                    Some(
                        resolve::JsLocalReference::Module(_)
                            | resolve::JsLocalReference::Member(..)
                    )
                )
        })
    }

    /// Whether a member callee reads its members from a module load the
    /// loader owner named (`r('fs').rmSync`, `load('fs').promises.rm`).
    fn names_loaded_module(&self, callee: &Expression<'a>) -> bool {
        match unparen(callee) {
            Expression::StaticMemberExpression(member) => match unparen(&member.object) {
                Expression::CallExpression(call) => self
                    .bindings
                    .loaded_literals
                    .contains_key(&(call.span.start, call.span.end)),
                object => self.names_loaded_module(object),
            },
            _ => false,
        }
    }

    /// A call on the runtime's own global the program does not rebind:
    /// `Deno.removeSync(...)` under Deno, `Bun.write(...)` under Bun, and the
    /// chained `Bun.file(path).delete()` and `new Deno.Command(...).output()`.
    fn runtime_global_callee(&self, callee: &Expression<'a>) -> Option<JsModuleCall> {
        let Expression::StaticMemberExpression(member) = unparen(callee) else {
            return None;
        };
        let method = member.property.name.as_str();
        let (receiver, function) = match unparen(&member.object) {
            Expression::Identifier(receiver) => (receiver, method.to_string()),
            Expression::CallExpression(inner) => {
                let Expression::StaticMemberExpression(factory) = unparen(&inner.callee) else {
                    return None;
                };
                let Expression::Identifier(receiver) = unparen(&factory.object) else {
                    return None;
                };
                (receiver, format!("{}.{method}", factory.property.name))
            }
            Expression::NewExpression(inner) => {
                let Expression::StaticMemberExpression(class) = unparen(&inner.callee) else {
                    return None;
                };
                let Expression::Identifier(receiver) = unparen(&class.object) else {
                    return None;
                };
                (receiver, format!("{}.{method}", class.property.name))
            }
            _ => return None,
        };
        let module = self.js_runtime_global_module(receiver.name.as_str())?;
        Some(JsModuleCall {
            module: module.to_string(),
            function,
        })
    }

    /// The model module for `name` when it is the running runtime's global.
    pub(super) fn js_runtime_global_module(&self, name: &str) -> Option<&'static str> {
        let module = match (name, self.runtime) {
            ("Deno", JsRuntime::Deno) => "deno",
            ("Bun", JsRuntime::Bun) => "bun",
            _ => return None,
        };
        let rebound = self.bindings.declared.contains(name)
            || self
                .active_bodies
                .iter()
                .any(|body| body.local_names.contains(name));
        (!rebound).then_some(module)
    }

    /// The interpreter process running this program, such as `node`.
    pub(super) fn js_interpreter_resource(&self) -> ResourceExpr {
        match self.builder.launching_command() {
            Some(command) => ResourceExpr::Concrete {
                identity: crate::paths::process_identity_with_cwd(
                    &[crate::word::Word::literal(command)],
                    self.builder.current_execution_cwd(),
                ),
            },
            None => unresolved_resource("process"),
        }
    }
}
