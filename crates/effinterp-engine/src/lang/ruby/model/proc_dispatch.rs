use std::collections::HashMap;
use std::rc::Rc;

use effinterp_proto::ResourceExpr;
use lib_ruby_parser::Node;
use lib_ruby_parser::nodes::Send;

use crate::lang::frontend::MAX_CALLBACK_VALUES;
use crate::value::unresolved_resource;

use super::super::syntax::ruby_parameter_names;
use super::resource_values::resolve_ruby_resource_value;

/// A proc body kept for later dispatch rather than walked at assignment.
#[derive(Clone)]
pub(in crate::lang::ruby) struct RubyProcDefinition {
    pub(in crate::lang::ruby) params: Vec<String>,
    pub(in crate::lang::ruby) body: Rc<Node>,
}

/// Capture a receiverless proc or lambda assigned directly to a local.
pub(in crate::lang::ruby) fn ruby_assigned_proc(
    node: &Node,
) -> Option<(String, RubyProcDefinition)> {
    let Node::Lvasgn(assignment) = node else {
        return None;
    };
    let Node::Block(block) = assignment.value.as_deref()? else {
        return None;
    };
    let Node::Send(call) = &*block.call else {
        return None;
    };
    if call.recv.is_some() || !matches!(call.method_name.as_str(), "proc" | "lambda") {
        return None;
    }
    Some((
        assignment.name.clone(),
        RubyProcDefinition {
            params: ruby_parameter_names(&block.args),
            body: Rc::new(block.body.as_deref()?.clone()),
        },
    ))
}

/// Keep distinct proc bodies by AST identity. A full candidate set reports truncation.
pub(in crate::lang::ruby) fn push_ruby_proc_candidate(
    procs: &mut HashMap<String, Vec<RubyProcDefinition>>,
    name: String,
    proc_def: RubyProcDefinition,
) -> bool {
    let candidates = procs.entry(name).or_default();
    if candidates
        .iter()
        .any(|candidate| Rc::ptr_eq(&candidate.body, &proc_def.body))
    {
        return false;
    }
    if candidates.len() >= MAX_CALLBACK_VALUES {
        return true;
    }
    candidates.push(proc_def);
    false
}

/// Only call or yield on a tracked proc local can invoke its saved bodies.
pub(in crate::lang::ruby) fn ruby_invoked_procs(
    s: &Send,
    procs: &HashMap<String, Vec<RubyProcDefinition>>,
) -> Vec<RubyProcDefinition> {
    if !matches!(s.method_name.as_str(), "call" | "yield") {
        return Vec::new();
    }
    let Some(Node::Lvar(local)) = s.recv.as_deref() else {
        return Vec::new();
    };
    procs.get(&local.name).cloned().unwrap_or_default()
}

/// Recover saved bodies only for explicit block passes of a tracked local.
pub(in crate::lang::ruby) fn ruby_block_pass_procs(
    s: &Send,
    procs: &HashMap<String, Vec<RubyProcDefinition>>,
) -> Vec<RubyProcDefinition> {
    s.args
        .iter()
        .flat_map(|argument| {
            let Node::BlockPass(pass) = argument else {
                return Vec::new();
            };
            let Some(Node::Lvar(local)) = pass.value.as_deref() else {
                return Vec::new();
            };
            procs.get(&local.name).cloned().unwrap_or_default()
        })
        .collect()
}

/// Only a direct array receiver supplies values. A truncated array adds an unresolved argument set.
pub(in crate::lang::ruby) fn ruby_yielded_argument_sets(
    s: &Send,
    env: &HashMap<String, ResourceExpr>,
    cwd: Option<&str>,
) -> Vec<Vec<ResourceExpr>> {
    let Some(Node::Array(array)) = s.recv.as_deref() else {
        return vec![Vec::new()];
    };
    let mut arguments: Vec<Vec<ResourceExpr>> = array
        .elements
        .iter()
        .take(MAX_CALLBACK_VALUES)
        .map(|element| vec![resolve_ruby_resource_value(element, env, cwd)])
        .collect();
    if array.elements.len() > MAX_CALLBACK_VALUES {
        arguments.push(vec![unresolved_resource("value")]);
    }
    arguments
}
