use std::collections::HashMap;

use effinterp_proto::{Boundary, BoundaryClass, BoundaryReason, Domain, ResourceExpr};
use lib_ruby_parser::Node;

use super::super::syntax::{ruby_integer, ruby_literal_string};
use super::resource_values::resolve_ruby_resource_value;
use super::{RubyModeledSend, ruby_modeled_effect};

/// Publish a file permission change with the grants a literal mode establishes.
/// FileUtils (and Rake) also accepts symbolic modes and skips a proven truthy `noop:`.
/// An unknown mode leaves the change and a boundary for its grants.
pub(super) fn model_ruby_chmod(
    args: &[Node],
    env: &HashMap<String, ResourceExpr>,
    cwd: Option<&str>,
    recursive: bool,
    file_utils: bool,
) -> RubyModeledSend {
    let Some((mode, paths)) = args.split_first() else {
        return RubyModeledSend::None;
    };
    if file_utils && paths.iter().any(proven_noop) {
        return RubyModeledSend::effects(Vec::new());
    }
    let grants = match mode {
        Node::Int(mode) => ruby_integer(&mode.value).map(crate::permission_mode::numeric),
        Node::Str(_) if file_utils => ruby_literal_string(mode).and_then(|mode| {
            crate::permission_mode::symbolic(&mode, crate::permission_mode::Dialect::FileUtils)
        }),
        _ => None,
    };
    let effects = paths
        .iter()
        .flat_map(|path| match path {
            Node::Array(list) => list.elements.iter().collect::<Vec<_>>(),
            path => vec![path],
        })
        .filter(|path| !matches!(path, Node::Hash(_) | Node::Kwargs(_) | Node::BlockPass(_)))
        .map(|path| {
            let mut change = ruby_modeled_effect(
                "filesystem.metadata",
                resolve_ruby_resource_value(path, env, cwd),
                recursive,
            );
            change.attributes.insert(
                "action".to_string(),
                effinterp_proto::AttrValue::String("chmod".into()),
            );
            for grant in grants.into_iter().flat_map(crate::permission_mode::granted) {
                change
                    .attributes
                    .insert(grant.to_string(), effinterp_proto::AttrValue::Bool(true));
            }
            change
        })
        .collect();
    let boundary = (!grants.is_some_and(crate::permission_mode::established)).then(|| Boundary {
        reason: BoundaryReason::UNMODELED_DYNAMIC,
        class: BoundaryClass::Unresolved,
        scope: effinterp_proto::BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: vec![Domain::new("filesystem")],
        provenance: Vec::new(),
        limit: None,
        detail: Some(
            "chmod mode is not a literal the model reads, so the permissions it grants are unknown"
                .into(),
        ),
    });
    RubyModeledSend::Effects {
        effects,
        transfers: Vec::new(),
        boundary,
    }
}

/// Whether a keyword-argument hash sets `noop:` to a literal truthy value.
/// Ruby keeps the last duplicate key, so only the last `noop` counts, and a
/// `**splat` or a computed key (`key => false`) after it may override it.
fn proven_noop(node: &Node) -> bool {
    let pairs = match node {
        Node::Kwargs(kwargs) => &kwargs.pairs,
        Node::Hash(hash) => &hash.pairs,
        _ => return false,
    };
    for pair in pairs.iter().rev() {
        let Node::Pair(pair) = pair else {
            return false;
        };
        match pair.key.as_ref() {
            Node::Sym(key) if key.name.to_string().ok().as_deref() == Some("noop") => {
                return matches!(
                    pair.value.as_ref(),
                    Node::True(_) | Node::Int(_) | Node::Float(_) | Node::Str(_) | Node::Sym(_)
                );
            }
            // A literal key other than the symbol `:noop` cannot override it.
            Node::Sym(_) | Node::Str(_) | Node::Int(_) => {}
            _ => return false,
        }
    }
    false
}
