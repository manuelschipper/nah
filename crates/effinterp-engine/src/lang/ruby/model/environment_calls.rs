use effinterp_proto::{Effect, ResourceExpr, ResourceIdentity};
use lib_ruby_parser::Node;
use lib_ruby_parser::nodes::{Index, Send};

use crate::value::unresolved_resource;

use super::super::syntax::{ruby_constant_path, ruby_literal_string};
use super::{RubyModeledSend, ruby_modeled_effect};

/// ENV methods use the first key or a literal hash to name the affected variables.
pub(super) fn model_ruby_env_call(s: &Send) -> RubyModeledSend {
    match s.method_name.as_str() {
        "fetch" | "[]" | "key?" | "has_key?" | "include?" | "member?" => {
            RubyModeledSend::effects(vec![ruby_modeled_effect(
                "environment.read",
                ruby_env_key_resource(&s.args),
                false,
            )])
        }
        "[]=" | "store" => {
            RubyModeledSend::effects(vec![env_write(ruby_env_key_resource(&s.args), false)])
        }
        "delete" => RubyModeledSend::effects(vec![env_write(ruby_env_key_resource(&s.args), true)]),
        "update" | "merge!" | "replace" => RubyModeledSend::effects(env_hash_writes(&s.args)),
        "clear" => RubyModeledSend::effects(vec![env_write(ruby_env_key_resource(&[]), true)]),
        _ => RubyModeledSend::None,
    }
}

/// `ENV[...]` read (an Index node), when the receiver is ENV.
pub(in crate::lang::ruby) fn ruby_env_index_read(ix: &Index) -> Option<Effect> {
    if ruby_constant_path(&ix.recv).as_deref() != Some("ENV") {
        return None;
    }
    Some(ruby_modeled_effect(
        "environment.read",
        ruby_env_key_resource(&ix.indexes),
        false,
    ))
}

/// The environment-variable resource of an ENV subscript/fetch key list.
pub(in crate::lang::ruby) fn ruby_env_key_resource(indexes: &[Node]) -> ResourceExpr {
    match indexes
        .first()
        .and_then(ruby_literal_string)
        .filter(|name| !name.is_empty())
    {
        Some(name) => ResourceExpr::Concrete {
            identity: ResourceIdentity::EnvironmentVariable { name },
        },
        None => unresolved_resource("environment"),
    }
}

fn env_write(resource: ResourceExpr, unset: bool) -> Effect {
    let mut effect = ruby_modeled_effect("environment.write", resource, false);
    if unset {
        effect
            .attributes
            .insert("unset".to_string(), effinterp_proto::AttrValue::Bool(true));
    }
    effect
}

fn env_hash_writes(args: &[Node]) -> Vec<Effect> {
    let Some(argument) = args.first() else {
        return Vec::new();
    };
    let pairs = match argument {
        Node::Hash(hash) => hash.pairs.as_slice(),
        Node::Kwargs(kwargs) => kwargs.pairs.as_slice(),
        _ => return vec![env_write(ruby_env_key_resource(&[]), false)],
    };
    pairs
        .iter()
        .map(|node| {
            let resource = match node {
                Node::Pair(pair) => match pair.key.as_ref() {
                    Node::Sym(key) => Some(key.name.to_string_lossy()),
                    key => ruby_literal_string(key),
                }
                .filter(|name| !name.is_empty())
                .map(|name| ResourceExpr::Concrete {
                    identity: ResourceIdentity::EnvironmentVariable { name },
                })
                .unwrap_or_else(|| ruby_env_key_resource(&[])),
                _ => ruby_env_key_resource(&[]),
            };
            env_write(resource, false)
        })
        .collect()
}
