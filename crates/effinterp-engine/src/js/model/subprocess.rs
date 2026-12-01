//! Node.js, Deno, and Bun subprocess launch and inheritance rules.

use effinterp_proto::{
    Effect, Modality, Operation, ProvenanceRef, ResourceExpr, ResourceIdentity, Subject,
};
use oxc_ast::ast::{Argument, CallExpression, Expression};

use super::argument_words::js_literal_string;
use super::object_literals::{JsObjectLiteralBindings, StaticOptionValue};
use crate::builder::RuntimeShell;
use crate::js::call_arguments::{argument_expr, logical_call_argument};
use crate::js::expression_values::unparen;
use crate::js::literal_members::{
    ObjectPropertyProjection, object_property, object_property_projection,
};
use crate::js::walker::JsWalker;
use crate::nest::{Transition, word_resource};
use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};

/// The argument holding a `spawn` or `execFile` call's options: the second
/// is the argv when it is an array or a name not bound to an options object.
pub(in crate::js) fn subprocess_options_index(
    call: &CallExpression<'_>,
    bindings: &JsObjectLiteralBindings,
) -> usize {
    if logical_call_argument(&call.arguments, 1)
        .and_then(|(expr, _)| expr)
        .is_some_and(|expr| match unparen(expr) {
            Expression::ArrayExpression(_) => true,
            Expression::Identifier(id) => !bindings.contains_key(id.name.as_str()),
            _ => false,
        })
    {
        2
    } else {
        1
    }
}

/// What a `child_process` `shell` option selects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::js) enum ShellOption {
    /// No shell for `spawn` and `execFile`; `/bin/sh` for `exec`: the option
    /// is absent, false, or the argument is a callback.
    Disabled,
    /// `shell: true`: `/bin/sh`.
    Default,
    /// A literal shell program.
    Program(String),
    /// A value Nah cannot recover, which may enable a shell or not.
    Unresolved,
}

impl ShellOption {
    /// The shell selected in place of `/bin/sh`, when a shell runs.
    pub(in crate::js) fn runtime_shell(self) -> Option<RuntimeShell> {
        match self {
            Self::Disabled | Self::Default => None,
            Self::Program(program) => Some(RuntimeShell::Program(program)),
            Self::Unresolved => Some(RuntimeShell::Unresolved),
        }
    }
}

/// The `shell` option in call argument `index`. A property is known only
/// when no later open spread could override it; `string` resolves a value
/// such as a name bound to a string.
pub(in crate::js) fn subprocess_shell_option<'a>(
    call: &CallExpression<'a>,
    index: usize,
    bindings: &JsObjectLiteralBindings,
    string: &dyn Fn(&Expression<'a>) -> Option<String>,
) -> ShellOption {
    let Some(options) = logical_call_argument(&call.arguments, index)
        .and_then(|(expr, _)| expr)
        .map(unparen)
    else {
        return ShellOption::Disabled;
    };
    let value = match options {
        Expression::Identifier(id) => {
            let Some(object) = bindings.get(id.name.as_str()) else {
                return ShellOption::Unresolved;
            };
            return match object.values.get("shell") {
                Some(StaticOptionValue::Bool(true)) => ShellOption::Default,
                Some(StaticOptionValue::Bool(false)) => ShellOption::Disabled,
                Some(StaticOptionValue::String(shell)) => ShellOption::Program(shell.clone()),
                Some(StaticOptionValue::Unresolved) => ShellOption::Unresolved,
                None if object.open => ShellOption::Unresolved,
                None => ShellOption::Disabled,
            };
        }
        Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_) => {
            return ShellOption::Disabled;
        }
        options => match object_property_projection(options, "shell") {
            ObjectPropertyProjection::Value(value) => value,
            ObjectPropertyProjection::Missing => return ShellOption::Disabled,
            ObjectPropertyProjection::Unbounded => return ShellOption::Unresolved,
        },
    };
    match unparen(value) {
        Expression::BooleanLiteral(value) if value.value => ShellOption::Default,
        Expression::BooleanLiteral(_) | Expression::NullLiteral(_) => ShellOption::Disabled,
        Expression::Identifier(id) if id.name == "undefined" => ShellOption::Disabled,
        Expression::StringLiteral(value) => ShellOption::Program(value.value.to_string()),
        value => string(value).map_or(ShellOption::Unresolved, ShellOption::Program),
    }
}

/// Reconstruct the shell command from a literal program and any literal array arguments.
pub(in crate::js) fn shell_command_source(call: &CallExpression<'_>) -> Option<String> {
    let mut words = vec![js_literal_string(call.arguments.first()?.as_expression()?)?];
    if let Some(Expression::ArrayExpression(arguments)) = call
        .arguments
        .get(1)
        .and_then(Argument::as_expression)
        .map(unparen)
    {
        for argument in &arguments.elements {
            words.push(js_literal_string(argument.as_expression()?)?);
        }
    }
    Some(words.join(" "))
}

impl<'a> JsWalker<'_, 'a> {
    /// Only the command and shell-joined argv are code. Options and callbacks
    /// are inputs to the launch, not bytes the shell runs.
    pub(in crate::js) fn child_shell_arguments<'b>(
        &self,
        call: &'b CallExpression<'a>,
    ) -> Option<&'b [Argument<'a>]> {
        let callee = self.resolve_effect_callee(&call.callee)?;
        if callee.module != "child_process" {
            return None;
        }
        let count = match callee.function.as_str() {
            "exec" | "execSync" => 1,
            "spawn" | "spawnSync" => {
                let index = subprocess_options_index(call, &self.object_literal_vars);
                if !matches!(
                    self.child_shell(call, index),
                    ShellOption::Default | ShellOption::Program(_)
                ) {
                    return None;
                }
                index
            }
            _ => return None,
        };
        Some(&call.arguments[..count.min(call.arguments.len())])
    }

    /// Interpret a child_process launch as argv or shell source according to its options.
    pub(super) fn model_child_process_call(&mut self, function: &str, call: &CallExpression<'a>) {
        let node = self.span_node(call.span);
        match function {
            "fork" => {
                self.builder.effect(Effect {
                    request_assurance: effinterp_proto::RequestAssurance::Conservative,
                    id: Default::default(),
                    operation: Operation::new("process.exec"),
                    resource: unresolved_resource("process"),
                    attributes: Default::default(),
                    modality: Modality::May,
                    realm: effinterp_proto::ExecutionRealm::Host,
                    condition: None,
                    execution: effinterp_proto::ExecutionNodeRef(0),
                    provenance: vec![node],
                });
                self.unresolved_call(call.span, "fork child behavior", Some(&call.callee));
            }
            "exec" | "execSync" => {
                let expr = call.arguments.first().and_then(argument_expr);
                let command = expr.map(|expr| self.js_expression_word(expr));
                let Some(cwd) = self.child_cwd(call, 1) else {
                    self.opaque(call.span, "child_process cwd option is not a literal path");
                    return;
                };
                let shell = self.child_shell(call, 1);
                if matches!(shell, ShellOption::Default | ShellOption::Disabled)
                    && self.nest.path_platform != effinterp_proto::PathPlatform::Windows
                    && let Some(expr) = expr
                    && let Some(source) = self.shell_with_decoded_arguments([expr])
                {
                    self.nest_child_shell(source, node, cwd, None);
                    return;
                }
                let (cmd, node) = match command.as_ref().and_then(Word::as_literal) {
                    Some(cmd) => (cmd.to_string(), node),
                    None => match expr.map(|expr| self.environment_command(expr)) {
                        Some(Ok((cmd, host_environment))) => (
                            cmd,
                            self.span_with_cwd_and_environment(call.span, false, &host_environment),
                        ),
                        Some(Err(variables)) => {
                            self.record_unknown_child_shell(call, 1, cwd.as_deref());
                            self.opaque_needing(
                                call.span,
                                "child_process with non-literal command",
                                variables,
                            );
                            return;
                        }
                        None => {
                            self.opaque(call.span, "child_process with non-literal command");
                            return;
                        }
                    },
                };
                self.nest_child_shell(cmd, node, cwd, shell.runtime_shell());
            }
            "execFile" | "execFileSync" | "spawn" | "spawnSync" => {
                let options_index = subprocess_options_index(call, &self.object_literal_vars);
                let Some(cwd) = self.child_cwd(call, options_index) else {
                    self.opaque(call.span, "child_process cwd option is not a literal path");
                    return;
                };
                // Only a shell the options provably disable runs the file as argv.
                let shell = self.child_shell(call, options_index);
                if matches!(function, "spawn" | "spawnSync")
                    && shell == ShellOption::Default
                    && self.nest.path_platform != effinterp_proto::PathPlatform::Windows
                    && options_index == 2
                    && let Some(file) = call.arguments.first().and_then(argument_expr)
                    && let Some(Expression::ArrayExpression(argv)) =
                        call.arguments.get(1).and_then(argument_expr).map(unparen)
                    && let Some(args) = argv
                        .elements
                        .iter()
                        .map(|arg| arg.as_expression())
                        .collect::<Option<Vec<_>>>()
                    && let Some(source) =
                        self.shell_with_decoded_arguments(std::iter::once(file).chain(args))
                {
                    self.nest_child_shell(source, node, cwd, None);
                    return;
                }
                let file = call.arguments.first();
                let file_word = file
                    .and_then(argument_expr)
                    .map(|expr| self.js_expression_word(expr));
                let Some(file_word) = file_word else {
                    self.opaque(call.span, "child_process with non-literal file");
                    return;
                };
                let mut words = vec![file_word];
                // With a shell, the second argument is argv only when the
                // options come third.
                let argv = call
                    .arguments
                    .get(1)
                    .filter(|_| shell == ShellOption::Disabled || options_index == 2);
                match argv {
                    Some(Argument::ArrayExpression(arr)) => {
                        words.extend(self.argv_words_from_array_elements(&arr.elements));
                    }
                    Some(arg) => {
                        if let Some(expr) = argument_expr(arg) {
                            if let Some(extra) = self.tracked_argv_words(expr) {
                                words.extend(extra);
                            } else {
                                words.push(Word::new(vec![WordPart::Unknown]));
                            }
                        } else {
                            words.push(Word::new(vec![WordPart::Unknown]));
                        }
                    }
                    None => {}
                }
                if shell != ShellOption::Disabled {
                    // The shell runs the file and its arguments joined by spaces.
                    let Some(source) = words
                        .iter()
                        .map(Word::as_literal)
                        .collect::<Option<Vec<_>>>()
                    else {
                        if matches!(function, "spawn" | "spawnSync")
                            && matches!(shell, ShellOption::Default | ShellOption::Program(_))
                        {
                            self.record_unknown_child_shell(call, options_index, cwd.as_deref());
                        }
                        self.opaque(call.span, "child_process shell with non-literal command");
                        return;
                    };
                    self.nest_child_shell(source.join(" "), node, cwd, shell.runtime_shell());
                    return;
                }
                self.nest_child_argv(&words, node, cwd);
            }
            _ => {}
        }
    }

    fn shell_with_decoded_arguments<'b>(
        &self,
        expressions: impl IntoIterator<Item = &'b Expression<'a>>,
    ) -> Option<String>
    where
        'a: 'b,
    {
        let mut source = String::new();
        let mut decoded = Vec::new();
        for (index, expr) in expressions.into_iter().enumerate() {
            if index != 0 {
                source.push(' ');
            }
            self.append_decoded_shell_text(expr, &mut source, &mut decoded, 0)?;
        }
        crate::shell::decoded_shell_arguments(&source, &decoded).then_some(source)
    }

    /// Deno's command object and Bun's spawn options supply argv and cwd.
    pub(super) fn runtime_subprocess_call(&mut self, function: &str, call: &CallExpression<'a>) {
        let (argv, options) = match function {
            // `new Deno.Command(command, { args: [...] }).output()`
            "Command.output" | "Command.outputSync" | "Command.spawn" => {
                let Expression::StaticMemberExpression(member) = unparen(&call.callee) else {
                    return;
                };
                let Expression::NewExpression(command) = unparen(&member.object) else {
                    return;
                };
                let program = command.arguments.first().and_then(argument_expr);
                let options = command.arguments.get(1).and_then(argument_expr);
                let args = match options.map(|options| object_property_projection(options, "args"))
                {
                    None | Some(ObjectPropertyProjection::Missing) => Some(Vec::new()),
                    Some(ObjectPropertyProjection::Value(Expression::ArrayExpression(args))) => {
                        Some(self.argv_words_from_array_elements(&args.elements))
                    }
                    Some(_) => None,
                };
                let argv = program
                    .zip(args)
                    .map(|(program, args)| [vec![self.js_expression_word(program)], args].concat());
                (argv, options)
            }
            // `Bun.spawn([...], options)` or `Bun.spawn({ cmd: [...], ... })`
            _ => {
                let first = call.arguments.first().and_then(argument_expr);
                let (command, options) = match first.map(unparen) {
                    Some(Expression::ObjectExpression(_)) => {
                        (first.and_then(|first| object_property(first, "cmd")), first)
                    }
                    _ => (first, call.arguments.get(1).and_then(argument_expr)),
                };
                let argv = match command.map(unparen) {
                    Some(Expression::ArrayExpression(argv)) if !argv.elements.is_empty() => {
                        Some(self.argv_words_from_array_elements(&argv.elements))
                    }
                    _ => None,
                };
                (argv, options)
            }
        };
        let Some(argv) = argv else {
            self.opaque(call.span, "runtime subprocess with non-literal argv");
            return;
        };
        let Some(cwd) = self.options_cwd(options) else {
            self.opaque(
                call.span,
                "runtime subprocess cwd option is not a literal path",
            );
            return;
        };
        let node = self.span_node(call.span);
        self.nest_child_argv(&argv, node, cwd);
    }

    /// What a `child_process` `shell` option in the call's `index` argument
    /// selects, resolving names bound to strings.
    fn child_shell(&self, call: &CallExpression<'a>, index: usize) -> ShellOption {
        subprocess_shell_option(call, index, &self.object_literal_vars, &|value| {
            self.js_expression_word(value)
                .as_literal()
                .map(str::to_string)
        })
    }

    /// The directory a `child_process` `cwd` option in the call's `index`
    /// argument starts the child in; see `options_cwd`. That argument may be a
    /// callback instead, and an options object bound to a name keeps only
    /// whether it names a cwd.
    fn child_cwd(&self, call: &CallExpression<'a>, index: usize) -> Option<Option<String>> {
        match logical_call_argument(&call.arguments, index)
            .and_then(|(expr, _)| expr)
            .map(unparen)
        {
            Some(Expression::Identifier(id))
                if self
                    .object_literal_vars
                    .get(id.name.as_str())
                    .is_some_and(|object| object.values.contains_key("cwd")) =>
            {
                None
            }
            Some(options @ Expression::ObjectExpression(_)) => self.options_cwd(Some(options)),
            _ => Some(None),
        }
    }

    /// The directory a subprocess `cwd` option starts the child in:
    /// `Some(None)` when the options name no cwd, so the child inherits the
    /// program's, and `Some(Some(dir))` for a literal path resolved against the
    /// program's current cwd. A cwd that is not a literal path is `None`: the
    /// child's relative paths then have no known directory.
    fn options_cwd(&self, options: Option<&Expression<'a>>) -> Option<Option<String>> {
        let value = match options.map(|options| object_property_projection(options, "cwd")) {
            None | Some(ObjectPropertyProjection::Missing) => return Some(None),
            Some(ObjectPropertyProjection::Value(value)) => value,
            Some(ObjectPropertyProjection::Unbounded) => return None,
        };
        if matches!(unparen(value), Expression::Identifier(id) if id.name == "undefined")
            || matches!(unparen(value), Expression::NullLiteral(_))
        {
            return Some(None);
        }
        match crate::paths::resolve_fs_path_with_cwd(
            self.js_expression_word(value).as_literal()?,
            self.runtime_cwd_resource.clone(),
        ) {
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } if path.starts_with('/') => Some(Some(path)),
            _ => None,
        }
    }

    /// Start a child in `cwd` when a subprocess option names one, otherwise in
    /// the program's current cwd. An option's directory, like a proven chdir's,
    /// has no repository namespace.
    fn child_transition(
        &self,
        transition: Transition,
        cwd: Option<String>,
        node: ProvenanceRef,
    ) -> Transition {
        // The child inherits each name the program set before launching it,
        // with a value this walk does not track.
        let transition = transition.environment(
            self.written_environment
                .iter()
                .map(|name| (name.clone(), Some(unresolved_resource("value"))))
                .collect(),
            Default::default(),
            Default::default(),
        );
        match cwd {
            Some(cwd) => transition
                .exec_cwd(Some(&cwd))
                .source_cwd(None)
                .runtime_cwd(None)
                .cwd(
                    crate::paths::resolve_fs_path_with_cwd(&cwd, None),
                    Some(node),
                ),
            None => self.after_chdir(transition),
        }
    }

    /// Whether the host shows `path` absent and this plan has not changed it.
    /// A child whose cwd is absent fails to spawn with ENOENT and never runs.
    fn host_path_missing(&self, path: &str) -> bool {
        matches!(
            self.builder.written_source(path, |_, _| false),
            crate::builder::WrittenSource::Host
        ) && matches!(
            self.builder.budget().observe_path(path),
            effinterp_proto::ObservationOutcome::Path(fact)
                if fact.kind == effinterp_proto::PathKind::Missing
        )
    }

    /// Record the shell's code input without treating its opaque bytes as a literal command.
    fn record_unknown_child_shell(
        &mut self,
        call: &CallExpression<'a>,
        arg_count: usize,
        cwd: Option<&str>,
    ) {
        let code = &call.arguments[..arg_count.min(call.arguments.len())];
        if !self.code_producers(code).is_empty()
            && !cwd.is_some_and(|cwd| self.host_path_missing(cwd))
        {
            self.record_code_execution(call.span, unresolved_resource("process"));
        }
    }

    /// Run `source` in a child shell started from `cwd` or the program's current cwd.
    fn nest_child_shell(
        &mut self,
        source: String,
        node: ProvenanceRef,
        cwd: Option<String>,
        shell: Option<RuntimeShell>,
    ) {
        if cwd
            .as_deref()
            .is_some_and(|cwd| self.host_path_missing(cwd))
        {
            return;
        }
        let transition = self.child_transition(
            Transition::file(Subject::Shell {
                source,
                cwd: cwd
                    .clone()
                    .or_else(|| self.current_js_cwd().map(str::to_string)),
                context: Default::default(),
            })
            .runtime_shell(shell)
            .source_cwd(self.nest.current_runtime_cwd().as_deref())
            .runtime_cwd(self.nest.current_runtime_cwd().as_deref())
            .cwd(
                self.builder.current_execution_cwd(),
                self.nest.current_cwd_node(),
            ),
            cwd,
            node,
        );
        self.nest
            .nest(self.builder, transition, &[node], self.depth);
    }

    /// Launch `words` as a child process started from `cwd` or the program's current cwd.
    fn nest_child_argv(&mut self, words: &[Word], node: ProvenanceRef, cwd: Option<String>) {
        if cwd
            .as_deref()
            .is_some_and(|cwd| self.host_path_missing(cwd))
        {
            return;
        }
        let transition = self.child_transition(
            Transition::exec(words.iter().map(word_resource).collect(), words.to_vec())
                .exec_cwd(self.current_js_cwd())
                .cwd(
                    self.builder.current_execution_cwd(),
                    (self.nest.current_runtime_cwd().as_deref() == self.runtime_cwd)
                        .then(|| self.nest.current_cwd_node())
                        .flatten(),
                )
                .runtime_cwd(self.nest.current_runtime_cwd().as_deref()),
            cwd,
            node,
        );
        self.nest
            .nest(self.builder, transition, &[node], self.depth);
    }

    /// A shell command string built from literals and environment values,
    /// such as `"rm -rf " + os.homedir()`. Its text, with the host-context
    /// nodes it read, once the host supplies every variable in it; otherwise
    /// the variables still unsupplied, so the host can be asked for them.
    fn environment_command(
        &mut self,
        expr: &Expression<'a>,
    ) -> Result<(String, Vec<ProvenanceRef>), Vec<String>> {
        let Some(mut resource) = crate::js::source_string::source_string_resource(
            expr,
            &self.source_env,
            &self.unbounded_source_env,
            self.process_runtime,
            &self.evaluated_source_strings,
        ) else {
            return Err(Vec::new());
        };
        let mut provenance = Vec::new();
        self.resolve_host_environment(&mut resource, &mut provenance);
        let parts = match resource {
            ResourceExpr::Join { parts } => parts,
            resource => vec![resource],
        };
        let mut text = String::new();
        let mut unsupplied = Vec::new();
        let mut unknown = false;
        for part in parts {
            match part {
                ResourceExpr::Literal { value } => text.push_str(&value),
                ResourceExpr::Environment { name } => unsupplied.push(name),
                _ => unknown = true,
            }
        }
        match (unknown, unsupplied.is_empty()) {
            (false, true) => Ok((text, provenance)),
            (false, false) => Err(unsupplied),
            (true, _) => Err(Vec::new()),
        }
    }
}
