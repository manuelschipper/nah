//! Go block writes that can race a deferred call or goroutine.

use std::collections::HashSet;

use gosyn::ast::{DeclStmt, Element, Expression, Statement};
use gosyn::token::Operator;

use crate::lang::frontend::MAX_WALK_DEPTH;

use super::super::declared_types::go_function_locals;
use super::escaped_storage::{
    GoEscapedCallables, go_addressed_name, go_escaped_address_names, go_escaped_callables,
};
use super::rebindings::{go_assigned_outer_names, go_assignment_base_name};

/// What the statements of a block write, without ordering any of it: the
/// names they assign to a binding that already exists, the storage their
/// pointers name, and the names the function literals among them assign.
///
/// A callable this walk cannot place in program order — a deferred body, a
/// goroutine — is walked without every name in `names`, because none of those
/// writes is ordered against the moment it runs. `aliases` and `copies` give
/// that widening the pointers of the whole block instead of only the ones
/// bound above the statement, so `q := &p` below a `defer` still costs `p` its
/// value.
///
/// A write need not be an assignment the block states: Go hands a callee the
/// caller's own storage, so `mutate(&p)` and a method assigning through a
/// pointer receiver write as surely as `*q = v` does. `calls` keeps the calls
/// themselves, because what one writes is a question about the callee's body
/// and the values the walk holds, not about the block's text.
#[derive(Default)]
pub(in crate::lang::go) struct GoBlockWrites {
    pub(in crate::lang::go) names: HashSet<String>,
    /// `(pointer, target)` of every `&x` the block binds to a name.
    aliases: Vec<(String, String)>,
    /// `(destination, source)` of every plain copy, which addresses the same
    /// storage when the source turns out to be one of those pointers.
    copies: Vec<(String, String)>,
    /// Every call the block states, in whatever order it states them.
    pub(in crate::lang::go) calls: Vec<gosyn::ast::Call>,
    /// Every callable the block hands to storage this walk does not follow.
    /// What one writes is a question about the file's own declarations — a
    /// method value writes its receiver only when the method assigns through
    /// it — so the callables are kept whole and resolved where the widening
    /// is applied, exactly as `calls` are.
    pub(in crate::lang::go) callables: GoEscapedCallables,
}

impl GoBlockWrites {
    /// `q := &p` and `q := p` seen as text, in whatever order the block states
    /// them. The blank identifier names no storage: `_ = q` discards the
    /// pointer instead of keeping a second name for what it addresses.
    fn record_alias(&mut self, name: &str, value: Option<&Expression>) {
        let Some(value) = value else {
            return;
        };
        if name == "_" {
            return;
        }
        match go_addressed_name(value) {
            Some(target) if target != name => self.aliases.push((name.to_string(), target)),
            Some(_) => {}
            None => {
                if let Expression::Ident(source) = value {
                    self.copies.push((name.to_string(), source.name.clone()));
                }
            }
        }
    }

    /// The alias pairs a copy of a pointer adds, resolved until no copy adds
    /// another: `q := &p; r := q` puts `r` over `p`'s storage too.
    pub(in crate::lang::go) fn alias_pairs(&self) -> Vec<(String, String)> {
        let mut pairs = self.aliases.clone();
        let mut grew = true;
        while grew {
            grew = false;
            for (destination, source) in &self.copies {
                let targets: Vec<String> = pairs
                    .iter()
                    .filter(|(pointer, _)| pointer == source)
                    .map(|(_, target)| target.clone())
                    .collect();
                for target in targets {
                    let pair = (destination.clone(), target);
                    if pair.0 != pair.1 && !pairs.contains(&pair) {
                        pairs.push(pair);
                        grew = true;
                    }
                }
            }
        }
        pairs
    }
}

/// The names a statement list assigns to a binding that already exists: `=`,
/// `++`/`--`, and a `range` that assigns rather than declares. A callable this
/// walk cannot place in program order — a deferred body, a goroutine — reads
/// these names at a moment none of those writes is ordered against, so inside
/// it they hold no known value. Declarations are absent: a name only ever
/// declared keeps the one value it was given.
///
/// A write reached through a name counts as one: `c.Path = v`, `xs[i] = v` and
/// `*p = v` all replace part of what `c`, `xs` and `p` name, which the body
/// would otherwise read as it stood at the declaration.
///
/// A write a function literal of the block makes counts as one too: the walk
/// places no literal's body in program order either, so a name an immediately
/// invoked literal, a stored closure, or another deferred body assigns is no
/// more ordered against the read than a statement's own write is.
///
/// A write a callee makes through storage the block hands it counts as one as
/// well. An address the block gives to storage this walk does not follow —
/// a composite literal, a collection element — is recorded here as a name; a
/// direct call argument and a method receiver are left to the call itself,
/// whose `escaped_call_arguments` reads the callee's own write behaviour.
pub(in crate::lang::go) fn collect_go_block_writes(
    stmts: &[Statement],
    out: &mut GoBlockWrites,
    depth: u32,
) {
    if depth >= MAX_WALK_DEPTH {
        return;
    }
    let depth = depth + 1;
    for stmt in stmts {
        match stmt {
            Statement::Assign(assign) => {
                if assign.op != Operator::Define {
                    for target in &assign.left {
                        if let Some(name) = go_assignment_base_name(target) {
                            out.names.insert(name);
                        }
                    }
                }
                for (index, target) in assign.left.iter().enumerate() {
                    if let Expression::Ident(id) = target {
                        out.record_alias(&id.name, assign.right.get(index));
                    }
                }
                for (index, value) in assign.right.iter().enumerate() {
                    // `m[k] = &c` / `h.C = &c` store the address in storage no
                    // name of this walk addresses, exactly as in program order;
                    // only `p = &c` binds a tracked alias.
                    let exempt = matches!(assign.left.get(index), Some(Expression::Ident(_)));
                    stated_writes(value, exempt, out, depth);
                }
            }
            Statement::IncDec(incdec) => {
                if let Some(name) = go_assignment_base_name(&incdec.expr) {
                    out.names.insert(name);
                }
            }
            Statement::Declaration(DeclStmt::Variable(declaration)) => {
                for spec in &declaration.specs {
                    for (index, id) in spec.name.iter().enumerate() {
                        out.record_alias(&id.name, spec.values.get(index));
                    }
                    for value in &spec.values {
                        stated_writes(value, true, out, depth);
                    }
                }
            }
            Statement::Block(block) => collect_go_block_writes(&block.list, out, depth),
            Statement::If(if_stmt) => {
                if let Some(init) = &if_stmt.init {
                    collect_go_block_writes(std::slice::from_ref(init), out, depth);
                }
                stated_writes(&if_stmt.cond, true, out, depth);
                collect_go_block_writes(&if_stmt.body.list, out, depth);
                if let Some(other) = &if_stmt.else_ {
                    collect_go_block_writes(std::slice::from_ref(other), out, depth);
                }
            }
            Statement::For(for_stmt) => {
                for part in [&for_stmt.init, &for_stmt.cond, &for_stmt.post]
                    .into_iter()
                    .flatten()
                {
                    collect_go_block_writes(std::slice::from_ref(part), out, depth);
                }
                collect_go_block_writes(&for_stmt.body.list, out, depth);
            }
            Statement::Range(range) => {
                if !matches!(range.op, Some((_, Operator::Define)) | None) {
                    for target in [&range.key, &range.value].into_iter().flatten() {
                        if let Some(name) = go_assignment_base_name(target) {
                            out.names.insert(name);
                        }
                    }
                }
                stated_writes(&range.expr, true, out, depth);
                collect_go_block_writes(&range.body.list, out, depth);
            }
            Statement::Switch(switch) => {
                if let Some(init) = &switch.init {
                    collect_go_block_writes(std::slice::from_ref(init), out, depth);
                }
                if let Some(tag) = &switch.tag {
                    stated_writes(tag, true, out, depth);
                }
                for clause in &switch.block.body {
                    for value in &clause.list {
                        stated_writes(value, true, out, depth);
                    }
                    collect_go_block_writes(&clause.body, out, depth);
                }
            }
            Statement::TypeSwitch(switch) => {
                // Its init and its `v := x.(type)` guard state writes where
                // they stand, exactly as a value switch's init and tag do.
                for part in [&switch.init, &switch.tag].into_iter().flatten() {
                    collect_go_block_writes(std::slice::from_ref(part), out, depth);
                }
                for clause in &switch.block.body {
                    collect_go_block_writes(&clause.body, out, depth);
                }
            }
            Statement::Select(select) => {
                for clause in &select.body.body {
                    if let Some(comm) = &clause.comm {
                        collect_go_block_writes(std::slice::from_ref(comm), out, depth);
                    }
                    collect_go_block_writes(&clause.body, out, depth);
                }
            }
            Statement::Label(labeled) => {
                collect_go_block_writes(std::slice::from_ref(&labeled.stmt), out, depth)
            }
            Statement::Expr(expr) => stated_writes(&expr.expr, true, out, depth),
            Statement::Go(go) => stated_call(&go.call, out, depth),
            Statement::Defer(defer) => stated_call(&defer.call, out, depth),
            Statement::Send(send) => {
                stated_writes(&send.chan, true, out, depth);
                // A channel carries the address to a receiver neither walk
                // follows, as in program order.
                stated_writes(&send.value, false, out, depth);
            }
            Statement::Return(ret) => {
                for value in &ret.ret {
                    stated_writes(value, true, out, depth);
                }
            }
            _ => {}
        }
    }
}

/// What one expression of the block states, without ordering any of it: the
/// outer names its function literals assign, the bindings whose address it
/// hands to storage this walk does not follow, and the calls it makes.
///
/// The address forms are marked exactly as the in-order walk marks them — a
/// direct call argument is exempt, and so is the whole expression wherever
/// the walk binds it to a name it tracks (`p := &x`) — so a pointer nothing
/// writes through still leaves the name it addresses exact. Where the in-order
/// walk lets the whole expression escape instead, because it hands the address
/// to storage no name of the walk addresses (`m[k] = &x`, `ch <- &x`), the
/// caller passes `exempt` as false and the address counts here too.
fn stated_writes(expr: &Expression, exempt: bool, out: &mut GoBlockWrites, depth: u32) {
    let mut escaped = Vec::new();
    go_escaped_address_names(expr, exempt, &mut escaped, depth);
    out.names.extend(escaped);
    go_escaped_callables(expr, exempt, &mut out.callables, depth);
    closure_writes(expr, out, depth);
}

/// The same for the call of a `go` or `defer` statement, whose func and
/// arguments are evaluated where the statement stands.
fn stated_call(call: &gosyn::ast::Call, out: &mut GoBlockWrites, depth: u32) {
    let mut escaped = Vec::new();
    go_escaped_address_names(&call.func, true, &mut escaped, depth);
    go_escaped_callables(&call.func, true, &mut out.callables, depth);
    for argument in &call.args {
        go_escaped_address_names(argument, true, &mut escaped, depth);
        go_escaped_callables(argument, true, &mut out.callables, depth);
    }
    out.names.extend(escaped);
    closure_writes_call(call, out, depth);
}

/// The outer names the function literals of an expression assign, and the
/// bindings they hand to storage or to a callee. Such a literal runs where this
/// walk cannot place it — immediately, at a later call through the name it is
/// stored under, or inside a callee — so a body that itself runs out of order
/// is no more ordered against its writes than against the block's own.
fn closure_writes(expr: &Expression, out: &mut GoBlockWrites, depth: u32) {
    if depth >= MAX_WALK_DEPTH {
        return;
    }
    let depth = depth + 1;
    match expr {
        // The names its own nested literals assign are already part of this.
        Expression::FuncLit(literal) => {
            out.names.extend(go_assigned_outer_names(
                &literal.body,
                go_function_locals(&literal.typ),
            ));
            // The literal states writes of its own, and every way it hands an
            // enclosing binding away reaches that binding just as the block's
            // own text does: a callee it hands the address to, an address it
            // puts in storage this walk does not follow, and a pointer it binds
            // to a name of its own and writes through.
            let mut inner = GoBlockWrites::default();
            collect_go_block_writes(&literal.body.list, &mut inner, depth);
            out.calls.append(&mut inner.calls);
            out.names.extend(inner.names);
            out.aliases.append(&mut inner.aliases);
            out.copies.append(&mut inner.copies);
            out.callables.merge(&inner.callables);
        }
        Expression::Call(call) => closure_writes_call(call, out, depth),
        Expression::Paren(paren) => closure_writes(&paren.expr, out, depth),
        Expression::Star(star) => closure_writes(&star.right, out, depth),
        Expression::Selector(selector) => closure_writes(&selector.x, out, depth),
        Expression::Operation(operation) => {
            closure_writes(&operation.x, out, depth);
            if let Some(right) = &operation.y {
                closure_writes(right, out, depth);
            }
        }
        Expression::Index(index) => {
            closure_writes(&index.left, out, depth);
            closure_writes(&index.index, out, depth);
        }
        Expression::IndexList(index) => {
            closure_writes(&index.left, out, depth);
            for argument in &index.indices {
                closure_writes(argument, out, depth);
            }
        }
        Expression::Slice(slice) => {
            closure_writes(&slice.left, out, depth);
            for index in slice.index.iter().flatten() {
                closure_writes(index, out, depth);
            }
        }
        Expression::TypeAssert(assert) => closure_writes(&assert.left, out, depth),
        Expression::Ellipsis(ellipsis) => {
            if let Some(element) = &ellipsis.elt {
                closure_writes(element, out, depth);
            }
        }
        Expression::Range(range) => closure_writes(&range.right, out, depth),
        Expression::List(values) => {
            for value in values {
                closure_writes(value, out, depth);
            }
        }
        Expression::CompositeLit(literal) => closure_writes_literal(&literal.val, out, depth),
        _ => {}
    }
}

fn closure_writes_call(call: &gosyn::ast::Call, out: &mut GoBlockWrites, depth: u32) {
    out.calls.push(call.clone());
    closure_writes(&call.func, out, depth);
    for argument in &call.args {
        closure_writes(argument, out, depth);
    }
}

fn closure_writes_literal(literal: &gosyn::ast::LiteralValue, out: &mut GoBlockWrites, depth: u32) {
    if depth >= MAX_WALK_DEPTH {
        return;
    }
    for element in &literal.values {
        for part in [element.key.as_ref(), Some(&element.val)]
            .into_iter()
            .flatten()
        {
            match part {
                Element::Expr(value) => closure_writes(value, out, depth + 1),
                Element::LitValue(nested) => closure_writes_literal(nested, out, depth + 1),
            }
        }
    }
}
