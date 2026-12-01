use std::collections::HashMap;

use lib_ruby_parser::Node;

use super::super::syntax::{ruby_constant_path, ruby_integer, ruby_literal_string};

/// An entry remembers a decoder even when its exact bytes are unknown.
pub(in crate::lang::ruby) type RubyDecodedLocals = HashMap<String, Option<String>>;

pub(in crate::lang::ruby) fn invalidate_decoded_literals(
    node: &Node,
    locals: &mut RubyDecodedLocals,
) {
    match node {
        // A read can give Ruby code an alias to the mutable decoded string.
        Node::Lvar(local) => {
            if let Some(text) = locals.get_mut(&local.name) {
                *text = None;
            }
        }
        // A compound assignment can replace a local, and a loop or block can
        // reach a use again after a later assignment in the same body.
        Node::Masgn(_)
        | Node::OpAsgn(_)
        | Node::Block(_)
        | Node::Numblock(_)
        | Node::While(_)
        | Node::WhilePost(_)
        | Node::Until(_)
        | Node::UntilPost(_)
        | Node::For(_) => {
            locals.values_mut().for_each(|text| *text = None);
        }
        _ => {}
    }
}

/// A call that returns the decoded or decompressed bytes of its one
/// argument or receiver: `Base64.decode64`, `Base64.strict_decode64` or
/// `Base64.urlsafe_decode64`; `Zlib::Inflate.inflate`, `Zlib.inflate` or
/// `Zlib.gunzip`; `unpack1` with a literal base64 or uuencoded template;
/// or `pack` with a hex template.
pub(in crate::lang::ruby) fn is_ruby_decoded_value(node: &Node) -> bool {
    let Node::Send(call) = node else {
        return false;
    };
    let receiver = call.recv.as_deref().and_then(ruby_constant_path);
    let template = call.args.first().and_then(ruby_literal_string);
    match (call.method_name.as_str(), receiver.as_deref()) {
        ("decode64" | "strict_decode64" | "urlsafe_decode64", Some("Base64"))
        | ("inflate", Some("Zlib::Inflate" | "Zlib"))
        | ("gunzip", Some("Zlib")) => call.args.len() == 1,
        ("unpack1", _) => {
            call.recv.is_some() && matches!(template.as_deref(), Some("m" | "m0" | "u"))
        }
        ("pack", _) => call.recv.is_some() && matches!(template.as_deref(), Some("H*" | "h*")),
        _ => false,
    }
}

pub(in crate::lang::ruby) fn ruby_value_is_decoded(
    node: &Node,
    locals: &RubyDecodedLocals,
) -> bool {
    match node {
        Node::Lvar(local) => locals.contains_key(&local.name),
        other => is_ruby_decoded_value(other),
    }
}

pub(in crate::lang::ruby) fn ruby_decoded_literal_text(node: &Node) -> Option<String> {
    if let Node::Send(call) = node
        && call.method_name == "pack"
        && (call.args.len() != 1
            || !matches!(call.recv.as_deref(), Some(Node::Array(array))
            if matches!(array.elements.as_slice(), [element]
                if ruby_literal_string(element).is_some_and(|text| text.bytes().all(|byte| byte.is_ascii_hexdigit())))))
    {
        return None;
    }
    String::from_utf8(ruby_decoded_literal_bytes(node)?).ok()
}

/// The bytes a write of `node` stores when the program spells them: a
/// string literal's own bytes, which `File.write` and `File.binwrite` write
/// as they are, or what a [`is_ruby_decoded_value`] base64 or hex decode of a literal
/// returns: `Base64.decode64("...")` and its strict and URL-safe forms,
/// `"...".unpack1("m")`, and `["..."].pack("H*")`.
pub(super) fn ruby_decoded_literal_bytes(node: &Node) -> Option<Vec<u8>> {
    use crate::embedded_archive::{decode_base64, decode_hex};
    let call = match node {
        Node::Str(text) => return Some(text.value.as_raw().clone()),
        Node::Send(call) => call,
        _ => return None,
    };
    if !is_ruby_decoded_value(node) {
        return None;
    }
    let template = call.args.first().and_then(ruby_literal_string);
    match (call.method_name.as_str(), template.as_deref()) {
        ("decode64" | "strict_decode64", _) => {
            decode_base64(ruby_literal_string(call.args.first()?)?.as_bytes(), false)
        }
        ("urlsafe_decode64", _) => {
            decode_base64(ruby_literal_string(call.args.first()?)?.as_bytes(), true)
        }
        ("unpack1", Some("m" | "m0")) => {
            let Node::Str(receiver) = call.recv.as_deref()? else {
                return None;
            };
            let offset = match call.args.as_slice() {
                [_] => 0,
                [_, Node::Kwargs(keywords)] => match keywords.pairs.as_slice() {
                    [Node::Pair(pair)] => match (&*pair.key, &*pair.value) {
                        (Node::Sym(key), Node::Int(index))
                            if key.name.as_raw() == b"offset" && index.operator_l.is_none() =>
                        {
                            ruby_integer(&index.value)? as usize
                        }
                        _ => return None,
                    },
                    _ => return None,
                },
                _ => return None,
            };
            decode_base64(receiver.value.as_raw().get(offset..)?, false)
        }
        ("pack", Some("H*")) => match call.recv.as_deref()? {
            Node::Array(array) => match array.elements.as_slice() {
                [element] => decode_hex(ruby_literal_string(element)?.as_bytes()),
                _ => None,
            },
            _ => None,
        },
        _ => None,
    }
}
