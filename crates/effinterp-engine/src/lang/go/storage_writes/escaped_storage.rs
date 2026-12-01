//! Go expressions that hand addresses or writable callables to untracked storage.

use gosyn::ast::{Element, Expression};
use gosyn::token::Operator;

use crate::lang::frontend::MAX_WALK_DEPTH;

use super::super::declared_types::go_function_locals;
use super::rebindings::{go_assigned_outer_names, go_assignment_base_name};

/// The binding `&x`, `&x.f`, `&x[i]` addresses.
pub(in crate::lang::go) fn go_addressed_name(expr: &Expression) -> Option<String> {
    match expr {
        Expression::Paren(paren) => go_addressed_name(&paren.expr),
        Expression::Operation(operation)
            if operation.op == Operator::And && operation.y.is_none() =>
        {
            go_assignment_base_name(&operation.x)
        }
        _ => None,
    }
}

/// The bindings whose address an expression hands to storage the walk does not
/// track. `exempt` marks the two positions the walk does follow: the whole
/// expression (`p := &x` binds a tracked alias) and a direct call argument
/// (the call's own write analysis decides it); everything nested below either
/// one escapes.
pub(in crate::lang::go) fn go_escaped_address_names(
    expr: &Expression,
    exempt: bool,
    out: &mut Vec<String>,
    depth: u32,
) {
    if depth >= MAX_WALK_DEPTH {
        return;
    }
    let depth = depth + 1;
    let nested = |expr: &Expression, out: &mut Vec<String>| {
        go_escaped_address_names(expr, false, out, depth);
    };
    match expr {
        Expression::Operation(operation)
            if operation.op == Operator::And && operation.y.is_none() =>
        {
            if !exempt
                && let Some(name) = go_assignment_base_name(&operation.x)
                && !out.contains(&name)
            {
                out.push(name);
            }
            nested(&operation.x, out);
        }
        Expression::Paren(paren) => go_escaped_address_names(&paren.expr, exempt, out, depth),
        Expression::Call(call) => {
            nested(&call.func, out);
            for argument in &call.args {
                go_escaped_address_names(argument, true, out, depth);
            }
        }
        Expression::Operation(operation) => {
            nested(&operation.x, out);
            if let Some(right) = &operation.y {
                nested(right, out);
            }
        }
        Expression::Star(star) => nested(&star.right, out),
        Expression::Selector(selector) => nested(&selector.x, out),
        Expression::Index(index) => {
            nested(&index.left, out);
            nested(&index.index, out);
        }
        Expression::IndexList(index) => {
            nested(&index.left, out);
            for argument in &index.indices {
                nested(argument, out);
            }
        }
        Expression::Slice(slice) => {
            nested(&slice.left, out);
            for index in slice.index.iter().flatten() {
                nested(index, out);
            }
        }
        Expression::TypeAssert(assertion) => nested(&assertion.left, out),
        Expression::Ellipsis(ellipsis) => {
            if let Some(element) = &ellipsis.elt {
                nested(element, out);
            }
        }
        Expression::Range(range) => nested(&range.right, out),
        Expression::List(values) => {
            for value in values {
                nested(value, out);
            }
        }
        Expression::CompositeLit(literal) => escaped_address_literal(&literal.val, out, depth),
        _ => {}
    }
}

fn escaped_address_literal(literal: &gosyn::ast::LiteralValue, out: &mut Vec<String>, depth: u32) {
    if depth >= MAX_WALK_DEPTH {
        return;
    }
    for element in &literal.values {
        for part in [element.key.as_ref(), Some(&element.val)]
            .into_iter()
            .flatten()
        {
            match part {
                Element::Expr(value) => go_escaped_address_names(value, false, out, depth + 1),
                Element::LitValue(nested) => escaped_address_literal(nested, out, depth + 1),
            }
        }
    }
}

/// The callables an expression hands to storage the walk stops following, with
/// what each one may write of the caller's own bindings.
#[derive(Default)]
pub(in crate::lang::go) struct GoEscapedCallables {
    /// The outer names the escaping function literals assign.
    pub(in crate::lang::go) closure_writes: Vec<String>,
    /// `(receiver, method)` of a method taken as a value instead of called.
    pub(in crate::lang::go) method_values: Vec<(String, String)>,
    /// The plain names handed to that storage, each of which may hold a
    /// closure this file registered.
    pub(in crate::lang::go) named_values: Vec<String>,
}

impl GoEscapedCallables {
    /// Take on everything another expression of the same block handed over.
    pub(in crate::lang::go) fn merge(&mut self, other: &GoEscapedCallables) {
        self.closure_writes
            .extend(other.closure_writes.iter().cloned());
        self.method_values
            .extend(other.method_values.iter().cloned());
        self.named_values.extend(other.named_values.iter().cloned());
    }
}

/// A function literal captures the storage of every outer name its body
/// assigns, and a method value captures its receiver's, so both hold what `&x`
/// holds: a second name for the caller's storage. The walk follows exactly two
/// positions — a literal bound to a plain name, whose later `f()` `enter_go_local_call`
/// applies, and a direct call argument, which `walk_go_call` decides once it knows
/// whether it entered the literal — and `exempt` marks them. A callable
/// anywhere else may run where nothing here can see it, so what it writes is
/// stale from that point on — including a plain name holding a closure this
/// file registered, which reaches its body only when it is called by that
/// name. A method value is never followed: no call through the name it is
/// bound to reaches the method body.
pub(in crate::lang::go) fn go_escaped_callables(
    expr: &Expression,
    exempt: bool,
    out: &mut GoEscapedCallables,
    depth: u32,
) {
    if depth >= MAX_WALK_DEPTH {
        return;
    }
    let depth = depth + 1;
    let nested = |expr: &Expression, out: &mut GoEscapedCallables| {
        go_escaped_callables(expr, false, out, depth);
    };
    match expr {
        Expression::FuncLit(literal) => {
            if exempt {
                return;
            }
            // A literal nested in this body escapes where that body stores it,
            // which the walk of that body decides; the names this one assigns
            // already cover what its own nested literals write.
            for name in go_assigned_outer_names(&literal.body, go_function_locals(&literal.typ)) {
                if !out.closure_writes.contains(&name) {
                    out.closure_writes.push(name);
                }
            }
        }
        Expression::Ident(ident) => {
            // A name carries whatever closure this file bound to it, which
            // `escape_callables` resolves; a name holding anything else says
            // nothing about the caller's bindings.
            if exempt {
                return;
            }
            if !out.named_values.contains(&ident.name) {
                out.named_values.push(ident.name.clone());
            }
        }
        Expression::Paren(paren) => go_escaped_callables(&paren.expr, exempt, out, depth),
        Expression::Call(call) => {
            // The target of a call is invoked, not stored: an immediately
            // invoked literal is walked, and a method call's receiver write is
            // `escaped_call_arguments`' business.
            match &*call.func {
                // A name this file registered a closure under is applied by
                // `enter_go_local_call` where the call runs, so it is followed, not
                // escaped.
                Expression::FuncLit(_) | Expression::Ident(_) => {}
                Expression::Selector(selector) => nested(&selector.x, out),
                other => nested(other, out),
            }
            for argument in &call.args {
                go_escaped_callables(argument, true, out, depth);
            }
        }
        Expression::Selector(selector) => {
            if let Expression::Ident(base) = &*selector.x {
                out.method_values
                    .push((base.name.clone(), selector.sel.name.clone()));
            }
            nested(&selector.x, out);
        }
        Expression::Operation(operation) => {
            nested(&operation.x, out);
            if let Some(right) = &operation.y {
                nested(right, out);
            }
        }
        Expression::Star(star) => nested(&star.right, out),
        Expression::Index(index) => {
            nested(&index.left, out);
            nested(&index.index, out);
        }
        Expression::IndexList(index) => {
            nested(&index.left, out);
            for argument in &index.indices {
                nested(argument, out);
            }
        }
        Expression::Slice(slice) => {
            nested(&slice.left, out);
            for index in slice.index.iter().flatten() {
                nested(index, out);
            }
        }
        Expression::TypeAssert(assertion) => nested(&assertion.left, out),
        Expression::Ellipsis(ellipsis) => {
            if let Some(element) = &ellipsis.elt {
                nested(element, out);
            }
        }
        Expression::Range(range) => nested(&range.right, out),
        Expression::List(values) => {
            for value in values {
                nested(value, out);
            }
        }
        Expression::CompositeLit(literal) => escaped_callables_literal(&literal.val, out, depth),
        _ => {}
    }
}

fn escaped_callables_literal(
    literal: &gosyn::ast::LiteralValue,
    out: &mut GoEscapedCallables,
    depth: u32,
) {
    if depth >= MAX_WALK_DEPTH {
        return;
    }
    for element in &literal.values {
        for part in [element.key.as_ref(), Some(&element.val)]
            .into_iter()
            .flatten()
        {
            match part {
                Element::Expr(value) => go_escaped_callables(value, false, out, depth + 1),
                Element::LitValue(nested) => escaped_callables_literal(nested, out, depth + 1),
            }
        }
    }
}
