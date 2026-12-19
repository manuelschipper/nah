//! Filesystem API effects shared by the JavaScript walk and repository summaries.

use effinterp_proto::{
    AttrValue, Effect, Modality, Operation, ProvenanceRef, ResourceExpr, ResourceIdentity,
};
use oxc_ast::ast::{CallExpression, Expression, ObjectPropertyKind};
use oxc_span::GetSpan;

use super::MAX_JSON_LITERAL_DEPTH;
use super::argument_words::js_literal_string;
use super::decoded_bytes::node_decode;
use super::external_call_effect;
use super::object_literals::{StaticOptionValue, js_call_option, js_call_option_true};
use crate::js::call_arguments::{logical_call_argument, logical_call_argument_count};
use crate::js::expression_values::unparen;
use crate::js::resolve;
use crate::js::source_string_state::SourceStringState;
use crate::js::walker::JsWalker;
use crate::paths::fs_resource_uses_cwd;
use crate::resource_transfer::TransferBinding;
use crate::value::unresolved_resource;

/// The `fs` function a Deno or Bun file API performs. A `file.` function is
/// a method of a `Bun.file(path)` receiver, which names the path
/// (<https://bun.com/docs/api/file-io>): `delete()` removes it, and `text()`,
/// `json()`, `bytes()`, `arrayBuffer()` and `stream()` read its contents.
pub(super) fn runtime_fs_function(module: &str, function: &str) -> Option<&'static str> {
    Some(match (module, function) {
        ("deno", "remove") => "rm",
        ("deno", "removeSync") => "rmSync",
        ("deno", "writeFile" | "writeTextFile") | ("bun", "write") => "writeFile",
        ("deno", "writeFileSync" | "writeTextFileSync") => "writeFileSync",
        ("bun", "file.delete") => "unlink",
        ("bun", "file.text" | "file.json" | "file.bytes" | "file.arrayBuffer" | "file.stream") => {
            "readFile"
        }
        _ => return None,
    })
}

/// Whether a Bun file API takes its path from the `Bun.file(path)` receiver
/// rather than from its own arguments.
pub(super) fn acts_on_bun_file_receiver(module: &str, function: &str) -> bool {
    module == "bun" && function.starts_with("file.")
}

/// The `(operation, appends)` an `fs` API function performs on its first path
/// argument, or None if it is not a modeled path-targeting call. Shared by the
/// execution frontend and the summary extractor so the taxonomy lives in one
/// place.
pub(in crate::js) fn fs_operation(function: &str) -> Option<(&'static str, bool)> {
    Some(match function {
        "readFile" | "readFileSync" | "read" | "createReadStream" | "open" | "openSync" => {
            ("filesystem.read", false)
        }
        "chmod" | "chmodSync" | "lchmod" | "lchmodSync" | "fchmod" | "fchmodSync" | "chown"
        | "chownSync" => ("filesystem.metadata", false),
        "writeFile" | "writeFileSync" | "createWriteStream" | "truncate" | "truncateSync" => {
            ("filesystem.write", false)
        }
        "appendFile" | "appendFileSync" => ("filesystem.write", true),
        "unlink" | "unlinkSync" | "rm" | "rmSync" | "rmdir" | "rmdirSync" => {
            ("filesystem.delete", false)
        }
        "mkdir" | "mkdirSync" | "mkdtemp" => ("filesystem.create", false),
        // A rename moves the source entry; `filesystem.move` is the semantic
        // layer over the source-delete / destination-write pair.
        "rename" | "renameSync" => ("filesystem.move", false),
        "copyFile" | "copyFileSync" | "cp" | "cpSync" => ("filesystem.read", false),
        _ => return None,
    })
}

/// `link(existingPath, newPath)` and `symlink(target, path)` create their
/// second argument; they stay out of [`fs_operation`], whose effect lands on
/// the first argument.
fn is_fs_link(function: &str) -> bool {
    matches!(function, "link" | "linkSync" | "symlink" | "symlinkSync")
}

fn fs_program_input(function: &str) -> bool {
    matches!(
        function,
        "readFile"
            | "readFileSync"
            | "read"
            | "createReadStream"
            | "copyFile"
            | "copyFileSync"
            | "cp"
            | "cpSync"
    )
}

fn fs_content_output(function: &str) -> bool {
    matches!(
        function,
        "writeFile" | "writeFileSync" | "appendFile" | "appendFileSync"
    )
}

fn fs_metadata_action(function: &str) -> Option<&'static str> {
    match function {
        "chmod" | "chmodSync" | "lchmod" | "lchmodSync" | "fchmod" | "fchmodSync" => Some("chmod"),
        "chown" | "chownSync" => Some("chown"),
        _ => None,
    }
}

/// `fchmod(fd, mode)` changes the file an open descriptor names, which the
/// model does not track, so its effect lands on an unresolved file.
fn fs_takes_descriptor(function: &str) -> bool {
    matches!(function, "fchmod" | "fchmodSync")
}

/// The mode a literal chmod `mode` argument sets. Node reads a number as the
/// mode and a string of octal digits in base 8, and rejects other strings.
fn fs_literal_mode(mode: &Expression<'_>) -> Option<u32> {
    match unparen(mode) {
        Expression::NumericLiteral(literal)
            if literal.value.fract() == 0.0
                && (0.0..=f64::from(u32::MAX)).contains(&literal.value) =>
        {
            Some(literal.value as u32)
        }
        Expression::StringLiteral(literal)
            if literal
                .value
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'7')) =>
        {
            u32::from_str_radix(&literal.value, 8).ok()
        }
        _ => None,
    }
}

/// The `(read, write)` access `fs.open` takes on its path, from the literal
/// flags argument. Node defaults to `"r"`; `w`, `a`, and `x` write, and `+`
/// adds the access the leading letter did not select.
fn fs_open_access(flags: Option<&str>) -> (bool, bool) {
    let flags = flags.unwrap_or("r");
    (
        flags.contains('r') || flags.contains('+'),
        flags.contains(['w', 'a', 'x', '+']),
    )
}

/// Which source-side interaction anchors an `fs` transfer's pairing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::js) enum FsTransferSource {
    /// A proven rename deletes the source directory entry and invents no
    /// source content read.
    EntryDelete,
    /// A copy reads the source content and leaves the source entry in place.
    ContentRead,
}

/// The transfer an `fs` function performs from its first (source) path
/// argument to its second (destination) path argument, or `None` when the
/// function is not a transfer.
pub(in crate::js) fn fs_transfer(function: &str) -> Option<FsTransferSource> {
    match function {
        "rename" | "renameSync" => Some(FsTransferSource::EntryDelete),
        "copyFile" | "copyFileSync" | "cp" | "cpSync" => Some(FsTransferSource::ContentRead),
        _ => None,
    }
}

/// Whether an `fs` function also writes a second (destination) path, and the
/// operation to record for it.
pub(in crate::js) fn fs_dest_operation(function: &str) -> Option<&'static str> {
    fs_transfer(function).map(|_| "filesystem.write")
}

/// The argument containing recursive options for filesystem calls that
/// support them.
pub(in crate::js) fn fs_recursive_options(function: &str) -> Option<usize> {
    match function {
        "rm" | "rmSync" | "rmdir" | "rmdirSync" => Some(1),
        "cp" | "cpSync" => Some(2),
        _ => None,
    }
}

/// A recognized filesystem API needs enough logical arguments when arity is known.
pub(super) fn has_fs_call_model(function: &str, call: &CallExpression<'_>) -> bool {
    let minimum = if fs_dest_operation(function).is_some()
        || matches!(
            function,
            "writeFile" | "writeFileSync" | "appendFile" | "appendFileSync"
        ) {
        2
    } else {
        1
    };
    let minimum = if is_fs_link(function) { 2 } else { minimum };
    (fs_operation(function).is_some() || is_fs_link(function))
        && logical_call_argument_count(&call.arguments).is_none_or(|count| count >= minimum)
}

/// Compose external filesystem effects from already-lowered arguments.
/// There is no call AST at a re-exported call site.
pub(super) fn external_fs_call_effects(
    function: &str,
    args: &[ResourceExpr],
) -> Option<Vec<Effect>> {
    let arg = |i: usize, family: &str| args.get(i).cloned().unwrap_or(unresolved_resource(family));
    let (operation, append) = fs_operation(function)?;
    let target = if fs_takes_descriptor(function) {
        unresolved_resource("filesystem")
    } else {
        arg(0, "filesystem")
    };
    let mut first = external_call_effect(operation, target);
    if fs_program_input(function) {
        first.attributes.insert(
            "access_purpose".to_string(),
            AttrValue::String("program_input".into()),
        );
    }
    if fs_content_output(function) {
        if !append && args.len() == 2 {
            first
                .attributes
                .insert("truncate".into(), AttrValue::Bool(true));
        }
        first.attributes.insert(
            "disclosure".to_string(),
            AttrValue::String("contents".into()),
        );
        if let Some(ResourceExpr::Literal { value }) = args.get(1) {
            first
                .attributes
                .insert("written_content".into(), AttrValue::String(value.clone()));
        }
    }
    if append {
        first
            .attributes
            .insert("append".to_string(), effinterp_proto::AttrValue::Bool(true));
    }
    if let Some(action) = fs_metadata_action(function) {
        first.attributes.insert(
            "action".to_string(),
            effinterp_proto::AttrValue::String(action.into()),
        );
    }
    let mut out = vec![first];
    // A rename's source entry delete is the atomic endpoint the
    // `filesystem.move` layer stands for.
    if fs_transfer(function) == Some(FsTransferSource::EntryDelete) {
        out.push(external_call_effect(
            "filesystem.delete",
            arg(0, "filesystem"),
        ));
    }
    if let Some(op) = fs_dest_operation(function) {
        let mut destination = external_call_effect(op, arg(1, "filesystem"));
        destination.attributes.insert(
            "disclosure".to_string(),
            AttrValue::String("contents".into()),
        );
        out.push(destination);
    }
    Some(out)
}

impl<'a> JsWalker<'_, 'a> {
    /// Model filesystem calls with effects anchored to each operand's evaluation state.
    pub(super) fn model_js_fs_call(
        &mut self,
        function: &str,
        call: &CallExpression<'a>,
        argument_states: &[SourceStringState],
    ) {
        if is_fs_link(function) {
            self.fs_link_call(function, call, argument_states);
            return;
        }
        let Some((operation, append)) = fs_operation(function) else {
            return;
        };
        if call.arguments.is_empty() {
            return;
        }
        if matches!(function, "open" | "openSync") {
            self.fs_open_call(call, argument_states);
            return;
        }
        let target = logical_call_argument(&call.arguments, 0);
        if target.is_some_and(|(expr, _)| expr.is_none())
            && self.logical_call_argument_has_concatenation(&call.arguments, 0, argument_states)
        {
            self.unmodeled_dynamic(
                call.span,
                "filesystem argument concatenation is not statically bounded",
            );
        }
        let (resource, node) = if fs_takes_descriptor(function) {
            let resource = unresolved_resource("filesystem");
            (resource, self.span_node(call.span))
        } else {
            let (resource, uses_cwd, host_environment) = self.arg_fs_resource(
                target.and_then(|(expr, _)| expr),
                target.and_then(|(_, syntax_index)| argument_states.get(syntax_index)),
            );
            (
                resource,
                self.span_with_cwd_and_environment(call.span, uses_cwd, &host_environment),
            )
        };
        let mut attributes = std::collections::BTreeMap::new();
        if append {
            attributes.insert("append".to_string(), effinterp_proto::AttrValue::Bool(true));
        }
        if let Some(action) = fs_metadata_action(function) {
            attributes.insert(
                "action".to_string(),
                effinterp_proto::AttrValue::String(action.into()),
            );
        }
        if fs_metadata_action(function) == Some("chmod") {
            match logical_call_argument(&call.arguments, 1)
                .and_then(|(mode, _)| mode)
                .and_then(fs_literal_mode)
            {
                Some(mode) => {
                    attributes.insert("spec".into(), AttrValue::String(format!("{mode:o}")));
                    attributes.extend(
                        crate::permission_mode::granted(crate::permission_mode::numeric(mode))
                            .map(|grant| (grant.to_string(), AttrValue::Bool(true))),
                    );
                }
                None => self.unmodeled_dynamic(
                    call.span,
                    "chmod mode is not a literal, so the permissions it grants are unknown",
                ),
            }
        }
        if fs_program_input(function) {
            attributes.insert(
                "access_purpose".to_string(),
                AttrValue::String("program_input".into()),
            );
        }
        if fs_content_output(function) {
            if !append && call.arguments.len() == 2 {
                attributes.insert("truncate".into(), AttrValue::Bool(true));
            }
            attributes.insert(
                "disclosure".to_string(),
                AttrValue::String("contents".into()),
            );
            if let Some(content) = logical_call_argument(&call.arguments, 1)
                .and_then(|(expression, _)| expression)
                .and_then(js_literal_string)
            {
                attributes.insert("written_content".into(), AttrValue::String(content));
            } else if !append
                && let Some(Expression::CallExpression(stringify)) =
                    logical_call_argument(&call.arguments, 1)
                        .and_then(|(expression, _)| expression)
                        .map(unparen)
                && let Expression::StaticMemberExpression(member) = unparen(&stringify.callee)
                && matches!(unparen(&member.object), Expression::Identifier(name) if name.name == "JSON")
                && member.property.name == "stringify"
                && self.bindings.is_runtime_text(&member.object)
                && !self.bindings.member_was_reassigned("JSON.stringify")
                && let Some(fields) = json_stringify_fields(stringify)
            {
                attributes.insert(
                    "written_json_fields".into(),
                    AttrValue::String(fields.to_string()),
                );
            }
            // A literal string is written in the encoding the options name,
            // as a string or as `{encoding}`; other data is decoded bytes.
            let data =
                logical_call_argument(&call.arguments, 1).and_then(|(expression, _)| expression);
            let encoding = match js_call_option(call, 2, "encoding", &self.object_literal_vars) {
                Some(StaticOptionValue::String(encoding)) => Some(encoding),
                _ => logical_call_argument(&call.arguments, 2)
                    .and_then(|(expression, _)| expression)
                    .and_then(js_literal_string),
            };
            let bytes = match (data.and_then(js_literal_string), encoding) {
                (Some(text), Some(encoding)) => node_decode(&text, &encoding),
                (Some(_), None) => None,
                (None, _) => data.and_then(|data| self.decoded_literal_bytes(data)),
            };
            if let Some(format) = bytes.as_deref().and_then(crate::embedded_archive::format) {
                let node = self.span_node(call.span);
                if self.builder.source_from_subject(Some(node)) {
                    attributes.insert(
                        crate::embedded_archive::ATTRIBUTE.into(),
                        AttrValue::String(format.into()),
                    );
                }
            }
        }
        let recursive = fs_recursive_options(function).is_some_and(|index| {
            js_call_option_true(call, index, "recursive", &self.object_literal_vars)
        });
        let dest_operation = fs_dest_operation(function);
        // Like `mv`, a rename takes the whole entry: a directory's tree.
        if recursive && dest_operation.is_none()
            || fs_transfer(function) == Some(FsTransferSource::EntryDelete)
        {
            attributes.insert(
                "recursive".to_string(),
                effinterp_proto::AttrValue::Bool(true),
            );
        }
        // Rename/copy also affect a second path.
        let first_slot = self.builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new(operation),
            resource: resource.clone(),
            attributes,
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance: vec![node],
        });
        // A copy pairs its source content read; a rename pairs the source
        // entry delete the `filesystem.move` layer stands for.
        let source_slot = match fs_transfer(function) {
            Some(FsTransferSource::ContentRead) => first_slot,
            Some(FsTransferSource::EntryDelete) => self.builder.effect(Effect {
                request_assurance: effinterp_proto::RequestAssurance::Conservative,
                id: Default::default(),
                operation: Operation::new("filesystem.delete"),
                resource,
                attributes: Default::default(),
                modality: Modality::May,
                realm: effinterp_proto::ExecutionRealm::Host,
                condition: None,
                execution: effinterp_proto::ExecutionNodeRef(0),
                provenance: vec![node],
            }),
            None => None,
        };
        if let Some(op) = dest_operation
            && let Some((dest, syntax_index)) = logical_call_argument(&call.arguments, 1)
        {
            if dest.is_none()
                && self.logical_call_argument_has_concatenation(&call.arguments, 1, argument_states)
            {
                self.unmodeled_dynamic(
                    call.span,
                    "filesystem argument concatenation is not statically bounded",
                );
            }
            let (resource, uses_cwd, host_environment) =
                self.arg_fs_resource(dest, argument_states.get(syntax_index));
            let node = self.span_with_cwd_and_environment(call.span, uses_cwd, &host_environment);
            let mut destination_attributes = std::collections::BTreeMap::from([(
                "disclosure".to_string(),
                AttrValue::String("contents".into()),
            )]);
            if recursive {
                destination_attributes.insert("recursive".to_string(), AttrValue::Bool(true));
            }
            let destination_slot = self.builder.effect(Effect {
                request_assurance: effinterp_proto::RequestAssurance::Conservative,
                id: Default::default(),
                operation: Operation::new(op),
                resource,
                attributes: destination_attributes,
                modality: Modality::May,
                realm: effinterp_proto::ExecutionRealm::Host,
                condition: None,
                execution: effinterp_proto::ExecutionNodeRef(0),
                provenance: vec![node],
            });
            if let (Some(source), Some(destination)) = (source_slot, destination_slot) {
                self.builder
                    .transfer_binding(TransferBinding::exact(source, destination));
            }
        }
    }

    /// `fs.open(path, flags)` opens the path for reading, writing, or both.
    /// The signature is `open(path[, flags[, mode]], callback)`, so a function
    /// in the flags position means the call took Node's `"r"` default. Any
    /// other unrecoverable flags value leaves the access undecided.
    fn fs_open_call(&mut self, call: &CallExpression<'a>, argument_states: &[SourceStringState]) {
        let target = logical_call_argument(&call.arguments, 0);
        let (resource, uses_cwd, host_environment) = self.arg_fs_resource(
            target.and_then(|(expr, _)| expr),
            target.and_then(|(_, syntax_index)| argument_states.get(syntax_index)),
        );
        let node = self.span_with_cwd_and_environment(call.span, uses_cwd, &host_environment);
        let given = logical_call_argument(&call.arguments, 1).and_then(|(expr, _)| expr);
        let flags = given.and_then(|expr| {
            self.js_expression_word(expr)
                .as_literal()
                .map(str::to_string)
        });
        if flags.is_none()
            && given.is_some_and(|expr| {
                !matches!(
                    unparen(expr),
                    Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)
                )
            })
        {
            self.unmodeled_dynamic(call.span, "fs.open flags are not statically bounded");
        }
        let (read, write) = fs_open_access(flags.as_deref());
        if read {
            self.fs_effect("filesystem.read", resource.clone(), false, node);
        }
        if write {
            self.fs_effect(
                "filesystem.write",
                resource,
                flags.as_deref().is_some_and(|flags| flags.contains('a')),
                node,
            );
        }
    }

    /// A hard link creates a second name for the source inode, so it keeps
    /// the same metadata source and exact relation as `ln`. A symbolic link
    /// records only its kind on the new directory entry.
    fn fs_link_call(
        &mut self,
        function: &str,
        call: &CallExpression<'a>,
        argument_states: &[SourceStringState],
    ) {
        let symbolic = function.starts_with("symlink");
        let [source, destination] = [0, 1].map(|index| {
            let argument = logical_call_argument(&call.arguments, index);
            if argument.is_some_and(|(expr, _)| expr.is_none())
                && self.logical_call_argument_has_concatenation(
                    &call.arguments,
                    index,
                    argument_states,
                )
            {
                self.unmodeled_dynamic(
                    call.span,
                    "filesystem argument concatenation is not statically bounded",
                );
            }
            self.arg_fs_resource(
                argument.and_then(|(expr, _)| expr),
                argument.and_then(|(_, syntax_index)| argument_states.get(syntax_index)),
            )
        });
        let (destination, uses_cwd, host_environment) = destination;
        let node = self.span_with_cwd_and_environment(call.span, uses_cwd, &host_environment);
        let destination = self.builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new("filesystem.create"),
            resource: destination,
            attributes: symbolic
                .then(|| ("symlink".to_string(), AttrValue::Bool(true)))
                .into_iter()
                .collect(),
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance: vec![node],
        });
        let (source, uses_cwd, host_environment) = source;
        if symbolic
            || !matches!(
                source,
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { .. }
                }
            )
        {
            return;
        }
        let node = self.span_with_cwd_and_environment(call.span, uses_cwd, &host_environment);
        let source = self.builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new("filesystem.read"),
            resource: source,
            attributes: [("metadata".to_string(), AttrValue::Bool(true))].into(),
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance: vec![node],
        });
        if let (Some(source), Some(destination)) = (source, destination) {
            self.builder
                .transfer_binding(TransferBinding::exact(source, destination));
        }
    }

    fn fs_effect(
        &mut self,
        operation: &str,
        resource: ResourceExpr,
        append: bool,
        node: ProvenanceRef,
    ) {
        self.builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new(operation),
            resource,
            attributes: append
                .then(|| ("append".to_string(), AttrValue::Bool(true)))
                .into_iter()
                .collect(),
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance: vec![node],
        });
    }

    fn arg_fs_resource(
        &mut self,
        expr: Option<&Expression<'a>>,
        state: Option<&SourceStringState>,
    ) -> (ResourceExpr, bool, Vec<ProvenanceRef>) {
        let (resource, uses_cwd) = self.arg_fs_resource_expr(expr, state);
        let mut resource = resource;
        let mut provenance = Vec::new();
        self.resolve_host_environment(&mut resource, &mut provenance);
        if !provenance.is_empty() {
            resource = if let Some(value) = crate::paths::bound_fs_text(&resource) {
                crate::paths::resolve_fs_path_with_cwd(&value, self.runtime_cwd_resource.clone())
            } else {
                effinterp_proto::normalize_resource(resource, effinterp_proto::PathPlatform::Posix)
            };
        }
        (resource, uses_cwd, provenance)
    }

    fn arg_fs_resource_expr(
        &mut self,
        expr: Option<&Expression<'a>>,
        state: Option<&SourceStringState>,
    ) -> (ResourceExpr, bool) {
        match expr {
            Some(expr) => {
                let resource = match self.sink_string_concatenation(expr, "filesystem", state) {
                    Some(resource) => resource,
                    None => {
                        if self.is_string_concatenation_at(expr, state) {
                            self.unmodeled_dynamic(
                                expr.span(),
                                "filesystem argument concatenation is not statically bounded",
                            );
                        }
                        resolve::js_fs_resource(
                            expr,
                            self.runtime_cwd_resource.clone(),
                            self.source_cwd,
                            state.map_or(&self.param_env, |state| &state.param_env),
                            self.bindings,
                        )
                    }
                };
                let without_cwd = resolve::js_fs_resource(
                    expr,
                    None,
                    self.source_cwd,
                    &self.cwd_param_env,
                    self.bindings,
                );
                (resource, fs_resource_uses_cwd(&without_cwd))
            }
            None => (unresolved_resource("filesystem"), false),
        }
    }
}

/// Literal replacer lists filter every object, including objects inside
/// arrays. Formatting changes whitespace only when the padding is JSON space.
fn json_stringify_fields(call: &CallExpression<'_>) -> Option<serde_json::Value> {
    if !(1..=3).contains(&call.arguments.len()) {
        return None;
    }
    let mut value = json_literal(call.arguments[0].as_expression()?, 0)?;
    if let Some(replacer) = call.arguments.get(1) {
        match unparen(replacer.as_expression()?) {
            Expression::NullLiteral(_) => {}
            Expression::ArrayExpression(array) => {
                let keys = array
                    .elements
                    .iter()
                    .map(|key| match unparen(key.as_expression()?) {
                        Expression::StringLiteral(text) => Some(text.value.to_string()),
                        _ => None,
                    })
                    .collect::<Option<std::collections::BTreeSet<_>>>()?;
                retain_json_properties(&mut value, &keys);
            }
            _ => return None,
        }
    }
    if let Some(space) = call.arguments.get(2) {
        match unparen(space.as_expression()?) {
            Expression::NumericLiteral(_) | Expression::NullLiteral(_) => {}
            Expression::StringLiteral(text)
                if text
                    .value
                    .chars()
                    .take(10)
                    .all(|ch| matches!(ch, ' ' | '\t' | '\r' | '\n')) => {}
            _ => return None,
        }
    }
    Some(value)
}

fn retain_json_properties(
    value: &mut serde_json::Value,
    keys: &std::collections::BTreeSet<String>,
) {
    match value {
        serde_json::Value::Object(object) => {
            object.retain(|key, _| keys.contains(key));
            for value in object.values_mut() {
                retain_json_properties(value, keys);
            }
        }
        serde_json::Value::Array(array) => {
            for value in array {
                retain_json_properties(value, keys);
            }
        }
        _ => {}
    }
}

/// The JSON value serialized from literal data. Getters, spreads, computed
/// keys and calls do not establish serialized members.
fn json_literal(expr: &Expression<'_>, depth: usize) -> Option<serde_json::Value> {
    if depth >= MAX_JSON_LITERAL_DEPTH {
        return None;
    }
    match unparen(expr) {
        Expression::NullLiteral(_) => Some(serde_json::Value::Null),
        Expression::BooleanLiteral(value) => Some(value.value.into()),
        Expression::NumericLiteral(value) => {
            serde_json::Number::from_f64(value.value).map(Into::into)
        }
        Expression::StringLiteral(value) => Some(value.value.to_string().into()),
        Expression::ArrayExpression(array) => array
            .elements
            .iter()
            .map(|value| json_literal(value.as_expression()?, depth + 1))
            .collect::<Option<Vec<_>>>()
            .map(Into::into),
        Expression::ObjectExpression(object) => object
            .properties
            .iter()
            .map(|property| {
                let ObjectPropertyKind::ObjectProperty(property) = property else {
                    return None;
                };
                let key = property.key.static_name().filter(|key| {
                    !property.computed && !property.method && key.as_ref() != "__proto__"
                })?;
                Some((key.to_string(), json_literal(&property.value, depth + 1)?))
            })
            .collect::<Option<serde_json::Map<_, _>>>()
            .map(Into::into),
        _ => None,
    }
}
