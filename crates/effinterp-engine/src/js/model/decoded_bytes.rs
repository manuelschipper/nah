//! JavaScript stream decoders and literal bytes recovered for file writes.

use effinterp_proto::{AttrValue, Effect, Modality, Operation, ProvenanceKind};
use oxc_ast::ast::{BinaryOperator, CallExpression, Expression};
use oxc_span::Span;

use super::argument_words::js_literal_string;
use crate::js::call_arguments::argument_expr;
use crate::js::expression_values::unparen;
use crate::js::walker::JsWalker;

/// The bytes Node decodes `text` to under `encoding`: base64 in either
/// alphabet with or without padding, hex, or latin1, whose code points are
/// the bytes. `None` for a text encoding such as utf8, or a code point latin1
/// cannot hold.
pub(super) fn node_decode(text: &str, encoding: &str) -> Option<Vec<u8>> {
    match encoding {
        "base64" | "base64url" => {
            let mut text = text
                .trim_end_matches('=')
                .replace('-', "+")
                .replace('_', "/");
            let digits = text
                .bytes()
                .filter(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
                .count();
            text.extend(std::iter::repeat_n('=', (4 - digits % 4) % 4));
            crate::embedded_archive::decode_base64(text.as_bytes(), false)
        }
        "hex" => crate::embedded_archive::decode_hex(text.as_bytes()),
        "latin1" | "binary" => text.chars().map(|char| u8::try_from(char).ok()).collect(),
        _ => None,
    }
}

impl<'a> JsWalker<'_, 'a> {
    /// Recover only primitive strings, so a const cannot refer to bytes a
    /// later mutation of a Buffer would change.
    pub(in crate::js) fn decoded_shell_string(&self, expr: &Expression<'a>) -> Option<String> {
        let call = match unparen(expr) {
            Expression::Identifier(id) => {
                let symbol = self
                    .scoping
                    .get_reference(id.reference_id.get()?)
                    .symbol_id()?;
                return self.decoded_shell_strings.get(&symbol).cloned();
            }
            Expression::CallExpression(call) => call,
            _ => return None,
        };
        match unparen(&call.callee) {
            Expression::Identifier(id)
                if id.name == "atob"
                    && self.decodes(call)
                    && !self.bindings.member_was_reassigned("atob")
                    && !self.bindings.member_was_reassigned("globalThis.atob") =>
            {
                let text = js_literal_string(argument_expr(call.arguments.first()?)?)?;
                if text.contains(['-', '_']) {
                    return None;
                }
                // atob returns a Latin-1 string. The shell proof accepts only
                // ASCII words, whose bytes in UTF-8 are identical.
                String::from_utf8(node_decode(&text, "base64")?)
                    .ok()
                    .filter(|text| text.is_ascii())
            }
            Expression::StaticMemberExpression(member)
                if member.property.name == "toString"
                    && !self.bindings.member_was_reassigned("Buffer.from")
                    && !self
                        .bindings
                        .member_was_reassigned("Buffer.prototype.toString") =>
            {
                match call.arguments.as_slice() {
                    [] => {}
                    [encoding]
                        if matches!(
                            argument_expr(encoding)
                                .and_then(js_literal_string)
                                .as_deref(),
                            Some("utf8" | "utf-8")
                        ) => {}
                    _ => return None,
                }
                let Expression::CallExpression(buffer) = unparen(&member.object) else {
                    return None;
                };
                if !matches!(unparen(&buffer.callee), Expression::StaticMemberExpression(from)
                    if from.property.name == "from" && self.bindings.is_runtime_text(&from.object))
                    || !self.decodes(buffer)
                {
                    return None;
                }
                let [text, encoding] = buffer.arguments.as_slice() else {
                    return None;
                };
                let text = js_literal_string(argument_expr(text)?)?;
                let encoding = js_literal_string(argument_expr(encoding)?)?;
                if encoding == "hex" && !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return None;
                }
                String::from_utf8(node_decode(&text, &encoding)?).ok()
            }
            _ => None,
        }
    }

    pub(super) fn append_decoded_shell_text(
        &self,
        expr: &Expression<'a>,
        source: &mut String,
        decoded: &mut Vec<std::ops::Range<usize>>,
        depth: u32,
    ) -> Option<()> {
        if depth >= crate::lang::frontend::MAX_WALK_DEPTH {
            return None;
        }
        if let Some(text) = js_literal_string(expr) {
            source.push_str(&text);
        } else if let Some(text) = self.decoded_shell_string(expr) {
            let start = source.len();
            source.push_str(&text);
            decoded.push(start..source.len());
        } else {
            match unparen(expr) {
                Expression::TemplateLiteral(template) => {
                    for (index, quasi) in template.quasis.iter().enumerate() {
                        source.push_str(quasi.value.cooked.as_ref()?.as_str());
                        if let Some(expr) = template.expressions.get(index) {
                            self.append_decoded_shell_text(expr, source, decoded, depth + 1)?;
                        }
                    }
                }
                Expression::BinaryExpression(sum) if sum.operator == BinaryOperator::Addition => {
                    self.append_decoded_shell_text(&sum.left, source, decoded, depth + 1)?;
                    self.append_decoded_shell_text(&sum.right, source, decoded, depth + 1)?;
                }
                _ => return None,
            }
        }
        (source.len() as u64 <= self.nest.limits.max_source_bytes).then_some(())
    }

    /// Record recognized stream decoders even when the input bytes are unknown.
    pub(super) fn model_decode_call(&mut self, call: &CallExpression<'a>) -> bool {
        if self.decodes(call) {
            self.stream_decode(call.span);
            return true;
        }
        false
    }

    /// The bytes a write stores for `data` in code this module spells:
    /// `Buffer.from(literal, encoding)` for the encodings [`Self::decodes`]
    /// names, `Buffer.from` of an array of byte numbers, or a `const` bound
    /// to either.
    pub(in crate::js) fn decoded_literal_bytes(&self, expr: &Expression<'a>) -> Option<Vec<u8>> {
        let call = match unparen(expr) {
            Expression::CallExpression(call) => call,
            Expression::Identifier(id) => {
                return self.decoded_literal_vars.get(id.name.as_str()).cloned();
            }
            _ => return None,
        };
        let Expression::StaticMemberExpression(member) = unparen(&call.callee) else {
            return None;
        };
        if let [array] = call.arguments.as_slice()
            && let Some(Expression::ArrayExpression(array)) = argument_expr(array).map(unparen)
            && member.property.name == "from"
            && self.bindings.is_runtime_text(&member.object)
            && matches!(unparen(&member.object), Expression::Identifier(id) if id.name == "Buffer")
        {
            return array
                .elements
                .iter()
                .map(|element| match element.as_expression().map(unparen) {
                    Some(Expression::NumericLiteral(number))
                        if number.value.fract() == 0.0 && (0.0..=255.0).contains(&number.value) =>
                    {
                        Some(number.value as u8)
                    }
                    _ => None,
                })
                .collect();
        }
        if !self.decodes(call) {
            return None;
        }
        let [text, encoding] = call.arguments.as_slice() else {
            return None;
        };
        node_decode(
            &argument_expr(text).and_then(js_literal_string)?,
            &argument_expr(encoding).and_then(js_literal_string)?,
        )
    }

    /// `Buffer.from(text, "base64")` (or `"base64url"` or `"hex"`) and
    /// `atob(text)` decode text, and zlib's synchronous decompressors return
    /// the decompressed bytes. A `Buffer` or `atob` the program binds in the
    /// module, the running function or an enclosing block is some other
    /// function.
    fn decodes(&self, call: &CallExpression<'a>) -> bool {
        let local = |name: &str| {
            self.bindings.declared.contains(name)
                || self
                    .active_bodies
                    .last()
                    .is_some_and(|body| body.local_names.contains(name))
                || self
                    .block_bindings
                    .iter()
                    .any(|(_, names)| names.contains(name))
        };
        (match unparen(&call.callee) {
            Expression::StaticMemberExpression(member) => {
                matches!(unparen(&member.object), Expression::Identifier(id)
                    if id.name.as_str() == "Buffer" && !local("Buffer"))
                    && member.property.name.as_str() == "from"
                    && matches!(
                        call.arguments.get(1).and_then(argument_expr).map(unparen),
                        Some(Expression::StringLiteral(encoding))
                            if matches!(encoding.value.as_str(), "base64" | "base64url" | "hex")
                    )
            }
            Expression::Identifier(id) => {
                id.name.as_str() == "atob" && !local("atob") && call.arguments.len() == 1
            }
            _ => false,
        }) || self
            .resolve_effect_callee(&call.callee)
            .is_some_and(|callee| {
                callee.module == "zlib"
                    && matches!(
                        callee.function.as_str(),
                        "gunzipSync"
                            | "inflateSync"
                            | "inflateRawSync"
                            | "unzipSync"
                            | "brotliDecompressSync"
                            | "zstdDecompressSync"
                    )
            })
    }

    /// A decoder runs inside the interpreter executing this program, so that
    /// interpreter performs the transform. Whether the operand is valid input
    /// is not asserted.
    fn stream_decode(&mut self, span: Span) {
        let node = self.span_node(span);
        let model = self.builder.node(
            ProvenanceKind::ModelApplication {
                model: "js/base64@v0".to_string(),
            },
            &[node],
        );
        let resource = self.js_interpreter_resource();
        self.builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Exact,
            id: Default::default(),
            operation: Operation::new("process.stream_transform"),
            resource,
            attributes: [("transform".to_string(), AttrValue::String("decode".into()))]
                .into_iter()
                .collect(),
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance: vec![node, model],
        });
    }
}
