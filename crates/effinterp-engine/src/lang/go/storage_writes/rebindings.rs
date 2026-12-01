//! Go rebindings and writes to storage passed into a body, with lexical shadowing.

use std::collections::{BTreeSet, HashMap, HashSet};

use gosyn::ast::{BlockStmt, DeclStmt, Declaration, Element, Expression, File, Statement};
use gosyn::token::Operator;

use crate::lang::frontend::MAX_WALK_DEPTH;

use super::super::declared_types::{go_field_names, go_function_locals};

/// What one walk of a body collects: the names it assigns that it does not
/// declare itself, and the calls it hands one of those names to.
#[derive(Default)]
struct Rebinds {
    names: BTreeSet<String>,
    sites: Vec<GoEscapeSite>,
    /// A local name -> the caller storage it addresses. Seeded with the
    /// parameters and receiver that hand this body the caller's own storage,
    /// and extended by every copy of one (`q := p`), so a write through the
    /// copy is recorded as a write through the original.
    aliases: HashMap<String, String>,
    /// The handed names whose storage leaves this body for somewhere the
    /// analysis cannot follow it: returned, stored in a composite literal, sent
    /// on a channel, or assigned to a name that is not a fresh local. The
    /// caller keeps a live second name for that storage after the call, so its
    /// exact view of the binding is as stale as a write through it would make
    /// it.
    escaped: HashSet<String>,
}

/// A call that hands a binding of the enclosing function to a callee, so a
/// write the callee performs reaches the enclosing function's caller too.
#[derive(Clone)]
pub(in crate::lang::go) struct GoEscapeSite {
    /// The callee as this file spells it, or `None` for a shape no name
    /// describes (a call result, an element, a literal).
    pub(in crate::lang::go) callee: Option<GoEscapeCallee>,
    /// The callee name is one the enclosing body declares, so it shadows the
    /// package function of that name and only a closure bound to it describes
    /// what the call does.
    pub(in crate::lang::go) callee_local: bool,
    /// Argument position -> the outer name handed over there.
    pub(in crate::lang::go) handed: Vec<(usize, String)>,
    /// The outer name the call runs a method on.
    pub(in crate::lang::go) receiver: Option<String>,
}

#[derive(Clone)]
pub(in crate::lang::go) enum GoEscapeCallee {
    Func(String),
    Method { recv: String, method: String },
}

/// Package-level names this file assigns somewhere other than their
/// declaration, so composition never substitutes a rebound variable's
/// initializer as the package's exact value. A name the enclosing function
/// declares itself (parameter, receiver, `:=`, `var`) shadows the package
/// variable and is not recorded.
pub(in crate::lang::go) fn collect_go_package_rebindings(file: &File) -> BTreeSet<String> {
    let mut out = Rebinds::default();
    for decl in &file.decl {
        match decl {
            Declaration::Function(fd) => {
                let Some(body) = &fd.body else { continue };
                let mut scope = go_function_locals(&fd.typ);
                if let Some(recv) = &fd.recv {
                    scope.extend(go_field_names(recv));
                }
                let mut scopes = vec![scope];
                rebindings_block(body, &mut scopes, &mut out, 0);
            }
            // `var handler = func() { target = "..." }`: the literal runs
            // wherever the value is called, and assigns the package name.
            Declaration::Variable(variable) => {
                for value in variable.specs.iter().flat_map(|spec| &spec.values) {
                    rebindings_expr(value, &mut Vec::new(), &mut out, 0);
                }
            }
            _ => {}
        }
    }
    out.names
}

fn rebindings_block(
    block: &BlockStmt,
    scopes: &mut Vec<HashSet<String>>,
    out: &mut Rebinds,
    depth: u32,
) {
    rebindings_stmts(&block.list, scopes, out, depth);
}

fn rebindings_stmts(
    stmts: &[Statement],
    scopes: &mut Vec<HashSet<String>>,
    out: &mut Rebinds,
    depth: u32,
) {
    if depth >= MAX_WALK_DEPTH {
        return;
    }
    scopes.push(HashSet::new());
    for stmt in stmts {
        rebindings_stmt(stmt, scopes, out, depth + 1);
    }
    scopes.pop();
}

fn rebindings_stmt(
    stmt: &Statement,
    scopes: &mut Vec<HashSet<String>>,
    out: &mut Rebinds,
    depth: u32,
) {
    if depth >= MAX_WALK_DEPTH {
        return;
    }
    match stmt {
        Statement::Assign(assign) => {
            for value in &assign.right {
                rebindings_expr(value, scopes, out, depth);
            }
            for (index, target) in assign.left.iter().enumerate() {
                if assign.op == Operator::Define {
                    if let Expression::Ident(id) = target {
                        record_alias(&id.name, assign.right.get(index), out);
                    }
                    declare_rebinding_scope(target, scopes);
                } else {
                    record_rebinding(target, scopes, out);
                    rebindings_expr(target, scopes, out, depth);
                    // `g = p` / `h.C = p` puts the storage somewhere this body
                    // does not own; `q := p` binds a fresh local, which
                    // `record_alias` follows instead.
                    if let Some(value) = assign.right.get(index) {
                        record_escaped_storage(value, out, depth);
                    }
                }
            }
        }
        Statement::IncDec(incdec) => record_rebinding(&incdec.expr, scopes, out),
        Statement::Declaration(DeclStmt::Variable(d)) => {
            for spec in &d.specs {
                for value in &spec.values {
                    rebindings_expr(value, scopes, out, depth);
                }
                for (index, id) in spec.name.iter().enumerate() {
                    record_alias(&id.name, spec.values.get(index), out);
                    declare_local(&id.name, scopes);
                }
            }
        }
        Statement::Declaration(DeclStmt::Const(d)) => {
            for spec in &d.specs {
                for value in &spec.values {
                    rebindings_expr(value, scopes, out, depth);
                }
                for id in &spec.name {
                    declare_local(&id.name, scopes);
                }
            }
        }
        Statement::Declaration(DeclStmt::Type(_)) | Statement::Empty(_) => {}
        Statement::Block(block) => rebindings_block(block, scopes, out, depth),
        Statement::If(if_stmt) => {
            scopes.push(HashSet::new());
            if let Some(init) = &if_stmt.init {
                rebindings_stmt(init, scopes, out, depth + 1);
            }
            rebindings_expr(&if_stmt.cond, scopes, out, depth);
            rebindings_block(&if_stmt.body, scopes, out, depth);
            if let Some(other) = &if_stmt.else_ {
                rebindings_stmt(other, scopes, out, depth + 1);
            }
            scopes.pop();
        }
        Statement::For(for_stmt) => {
            scopes.push(HashSet::new());
            for part in [&for_stmt.init, &for_stmt.cond, &for_stmt.post]
                .into_iter()
                .flatten()
            {
                rebindings_stmt(part, scopes, out, depth + 1);
            }
            rebindings_block(&for_stmt.body, scopes, out, depth);
            scopes.pop();
        }
        Statement::Range(range) => {
            scopes.push(HashSet::new());
            rebindings_expr(&range.expr, scopes, out, depth);
            for target in [&range.key, &range.value].into_iter().flatten() {
                match range.op {
                    Some((_, Operator::Define)) => declare_rebinding_scope(target, scopes),
                    // `for _, f = range xs`: the loop assigns an existing name.
                    Some(_) => record_rebinding(target, scopes, out),
                    None => {}
                }
            }
            rebindings_block(&range.body, scopes, out, depth);
            scopes.pop();
        }
        Statement::Switch(switch) => {
            scopes.push(HashSet::new());
            if let Some(init) = &switch.init {
                rebindings_stmt(init, scopes, out, depth + 1);
            }
            if let Some(tag) = &switch.tag {
                rebindings_expr(tag, scopes, out, depth);
            }
            for clause in &switch.block.body {
                for value in &clause.list {
                    rebindings_expr(value, scopes, out, depth);
                }
                rebindings_stmts(&clause.body, scopes, out, depth);
            }
            scopes.pop();
        }
        Statement::TypeSwitch(switch) => {
            scopes.push(HashSet::new());
            for part in [&switch.init, &switch.tag].into_iter().flatten() {
                rebindings_stmt(part, scopes, out, depth + 1);
            }
            for clause in &switch.block.body {
                rebindings_stmts(&clause.body, scopes, out, depth);
            }
            scopes.pop();
        }
        Statement::Select(select) => {
            for clause in &select.body.body {
                scopes.push(HashSet::new());
                if let Some(comm) = &clause.comm {
                    rebindings_stmt(comm, scopes, out, depth + 1);
                }
                rebindings_stmts(&clause.body, scopes, out, depth);
                scopes.pop();
            }
        }
        Statement::Label(labeled) => rebindings_stmt(&labeled.stmt, scopes, out, depth + 1),
        Statement::Go(go) => rebindings_call(&go.call, scopes, out, depth),
        Statement::Defer(defer) => rebindings_call(&defer.call, scopes, out, depth),
        Statement::Expr(expr) => rebindings_expr(&expr.expr, scopes, out, depth),
        Statement::Send(send) => {
            rebindings_expr(&send.chan, scopes, out, depth);
            rebindings_expr(&send.value, scopes, out, depth);
            record_escaped_storage(&send.value, out, depth);
        }
        Statement::Return(ret) => {
            for value in &ret.ret {
                rebindings_expr(value, scopes, out, depth);
                record_escaped_storage(value, out, depth);
            }
        }
        Statement::Branch(_) => {}
    }
}

fn rebindings_call(
    call: &gosyn::ast::Call,
    scopes: &mut Vec<HashSet<String>>,
    out: &mut Rebinds,
    depth: u32,
) {
    record_escape_site(call, scopes, out);
    rebindings_expr(&call.func, scopes, out, depth);
    for arg in &call.args {
        rebindings_expr(arg, scopes, out, depth);
    }
}

/// Record what a call hands to its callee: the outer names passed as bare
/// arguments or as `&x`, and an outer name the call runs a method on. Both are
/// the caller's own storage when the callee writes through them.
fn record_escape_site(call: &gosyn::ast::Call, scopes: &[HashSet<String>], out: &mut Rebinds) {
    let (callee, receiver) = match &*call.func {
        Expression::Ident(id) => (Some(GoEscapeCallee::Func(id.name.clone())), None),
        Expression::Selector(selector) => match &*selector.x {
            Expression::Ident(base) if !declared_in_scopes(&base.name, scopes) => (
                Some(GoEscapeCallee::Method {
                    recv: base.name.clone(),
                    method: selector.sel.name.clone(),
                }),
                Some(base.name.clone()),
            ),
            _ => (None, None),
        },
        _ => (None, None),
    };
    let handed: Vec<(usize, String)> = call
        .args
        .iter()
        .enumerate()
        .filter_map(|(index, argument)| {
            handed_over_name(argument, scopes).map(|name| (index, name))
        })
        .collect();
    if handed.is_empty() && receiver.is_none() {
        return;
    }
    let callee_local = match &callee {
        Some(GoEscapeCallee::Func(name)) => declared_in_scopes(name, scopes),
        _ => false,
    };
    out.sites.push(GoEscapeSite {
        callee,
        callee_local,
        handed,
        receiver,
    });
}

/// The outer binding an argument hands over: `x` or `&x` on a name no
/// enclosing scope of this body declares.
fn handed_over_name(argument: &Expression, scopes: &[HashSet<String>]) -> Option<String> {
    let inner = match argument {
        Expression::Paren(paren) => return handed_over_name(&paren.expr, scopes),
        Expression::Operation(operation)
            if operation.op == Operator::And && operation.y.is_none() =>
        {
            &*operation.x
        }
        other => other,
    };
    let Expression::Ident(id) = inner else {
        return None;
    };
    (!declared_in_scopes(&id.name, scopes)).then(|| id.name.clone())
}

/// Descends into function literals, whose bodies assign package names wherever
/// the literal is later called.
fn rebindings_expr(
    expr: &Expression,
    scopes: &mut Vec<HashSet<String>>,
    out: &mut Rebinds,
    depth: u32,
) {
    if depth >= MAX_WALK_DEPTH {
        return;
    }
    match expr {
        Expression::FuncLit(literal) => {
            scopes.push(go_function_locals(&literal.typ));
            rebindings_block(&literal.body, scopes, out, depth + 1);
            scopes.pop();
        }
        Expression::Call(call) => rebindings_call(call, scopes, out, depth + 1),
        Expression::Paren(paren) => rebindings_expr(&paren.expr, scopes, out, depth + 1),
        Expression::Star(star) => rebindings_expr(&star.right, scopes, out, depth + 1),
        Expression::Selector(selector) => rebindings_expr(&selector.x, scopes, out, depth + 1),
        Expression::Operation(operation) => {
            rebindings_expr(&operation.x, scopes, out, depth + 1);
            if let Some(right) = &operation.y {
                rebindings_expr(right, scopes, out, depth + 1);
            }
        }
        Expression::Index(index) => {
            rebindings_expr(&index.left, scopes, out, depth + 1);
            rebindings_expr(&index.index, scopes, out, depth + 1);
        }
        Expression::IndexList(index) => {
            rebindings_expr(&index.left, scopes, out, depth + 1);
            for argument in &index.indices {
                rebindings_expr(argument, scopes, out, depth + 1);
            }
        }
        Expression::Slice(slice) => {
            rebindings_expr(&slice.left, scopes, out, depth + 1);
            for index in slice.index.iter().flatten() {
                rebindings_expr(index, scopes, out, depth + 1);
            }
        }
        Expression::TypeAssert(assert) => rebindings_expr(&assert.left, scopes, out, depth + 1),
        Expression::Ellipsis(ellipsis) => {
            if let Some(element) = &ellipsis.elt {
                rebindings_expr(element, scopes, out, depth + 1);
            }
        }
        Expression::Range(range) => rebindings_expr(&range.right, scopes, out, depth + 1),
        Expression::List(values) => {
            for value in values {
                rebindings_expr(value, scopes, out, depth + 1);
            }
        }
        Expression::CompositeLit(literal) => {
            // A struct, slice, or map literal keeps whatever storage it is
            // given, and the walk does not follow what holds the literal.
            record_escaped_literal(&literal.val, out, depth + 1);
            rebindings_literal(&literal.val, scopes, out, depth + 1)
        }
        _ => {}
    }
}

fn rebindings_literal(
    literal: &gosyn::ast::LiteralValue,
    scopes: &mut Vec<HashSet<String>>,
    out: &mut Rebinds,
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
                Element::Expr(value) => rebindings_expr(value, scopes, out, depth + 1),
                Element::LitValue(nested) => rebindings_literal(nested, scopes, out, depth + 1),
            }
        }
    }
}

/// `x = ...` on a name no enclosing scope declares assigns a package name.
///
/// A write reached THROUGH a name (`pkg.Value = ...`, `cfg.Field = ...`,
/// `*p = ...`, `xs[i] = ...`) is recorded twice: as the qualified name it
/// assigns, which is the form a write from another package takes, and as the
/// base name, whose declaration no longer describes what it holds.
fn record_rebinding(target: &Expression, scopes: &[HashSet<String>], out: &mut Rebinds) {
    if let Expression::Selector(selector) = target
        && let Expression::Ident(base) = &*selector.x
        && !declared_in_scopes(&base.name, scopes)
    {
        out.names
            .insert(format!("{}.{}", base.name, selector.sel.name));
    }
    let Some(name) = go_assignment_base_name(target) else {
        return;
    };
    if !declared_in_scopes(&name, scopes) {
        out.names.insert(name);
        return;
    }
    // A write THROUGH a local that addresses the caller's storage (`q := p;
    // q.Path = v`) assigns what the original names; rebinding the local itself
    // (`q = other`) assigns only the copy.
    if !matches!(target, Expression::Ident(_))
        && let Some(storage) = out.aliases.get(&name).cloned()
    {
        out.names.insert(storage);
    }
}

/// Record the bindings an expression hands to storage this body's caller
/// cannot see the end of: `return p`, `Holder{C: p}`, `ch <- p`, `g = p`. The
/// caller of such a body keeps a pointer it cannot follow, so the argument it
/// handed over is no longer exactly what it was.
///
/// A field read (`p.Path`) hands over the field's value rather than the
/// storage, so it names nothing.
fn record_escaped_storage(expr: &Expression, out: &mut Rebinds, depth: u32) {
    if depth >= MAX_WALK_DEPTH {
        return;
    }
    let depth = depth + 1;
    let escaped = |name: String, out: &mut Rebinds| {
        if let Some(storage) = out.aliases.get(&name).cloned() {
            out.escaped.insert(storage);
        }
        out.escaped.insert(name);
    };
    match expr {
        Expression::Ident(id) => escaped(id.name.clone(), out),
        Expression::Paren(paren) => record_escaped_storage(&paren.expr, out, depth),
        Expression::Operation(operation)
            if operation.op == Operator::And && operation.y.is_none() =>
        {
            if let Some(name) = go_assignment_base_name(&operation.x) {
                escaped(name, out);
            }
        }
        Expression::Operation(operation) => {
            record_escaped_storage(&operation.x, out, depth);
            if let Some(right) = &operation.y {
                record_escaped_storage(right, out, depth);
            }
        }
        // A callee may keep what it is handed and return it on.
        Expression::Call(call) => {
            for argument in &call.args {
                record_escaped_storage(argument, out, depth);
            }
        }
        Expression::List(values) => {
            for value in values {
                record_escaped_storage(value, out, depth);
            }
        }
        Expression::CompositeLit(literal) => record_escaped_literal(&literal.val, out, depth),
        _ => {}
    }
}

fn record_escaped_literal(literal: &gosyn::ast::LiteralValue, out: &mut Rebinds, depth: u32) {
    if depth >= MAX_WALK_DEPTH {
        return;
    }
    for element in &literal.values {
        match &element.val {
            Element::Expr(value) => record_escaped_storage(value, out, depth + 1),
            Element::LitValue(nested) => record_escaped_literal(nested, out, depth + 1),
        }
    }
}

/// `q := p` copies a name that addresses the caller's storage, so the copy
/// addresses it too. A copy of anything else is a value Go duplicates.
fn record_alias(name: &str, value: Option<&Expression>, out: &mut Rebinds) {
    let Some(Expression::Ident(source)) = value else {
        return;
    };
    if let Some(storage) = out.aliases.get(&source.name).cloned() {
        out.aliases.insert(name.to_string(), storage);
    }
}

fn declared_in_scopes(name: &str, scopes: &[HashSet<String>]) -> bool {
    scopes.iter().any(|scope| scope.contains(name))
}

/// The name an assignment target is reached through: `x`, `x.f`, `x[i]`, `*x`.
///
/// The parser builds a dereference in an expression position as a unary `Star`
/// operation, not as `Expression::Star` (which it reserves for pointer types),
/// so `*p = v` and `(*p).f = v` are only recognized through the operation arm.
pub(in crate::lang::go) fn go_assignment_base_name(target: &Expression) -> Option<String> {
    match target {
        Expression::Ident(id) => Some(id.name.clone()),
        Expression::Selector(selector) => go_assignment_base_name(&selector.x),
        Expression::Index(index) => go_assignment_base_name(&index.left),
        Expression::IndexList(index) => go_assignment_base_name(&index.left),
        Expression::Star(star) => go_assignment_base_name(&star.right),
        Expression::Paren(paren) => go_assignment_base_name(&paren.expr),
        Expression::TypeAssert(assertion) => go_assignment_base_name(&assertion.left),
        Expression::Operation(operation)
            if operation.op == Operator::Star && operation.y.is_none() =>
        {
            go_assignment_base_name(&operation.x)
        }
        _ => None,
    }
}

/// The names a function body assigns that it does not declare itself: the
/// bindings a closure writes in its enclosing scope, and the arguments a callee
/// writes through its parameters.
pub(in crate::lang::go) fn go_assigned_outer_names(
    body: &BlockStmt,
    declared: HashSet<String>,
) -> BTreeSet<String> {
    let mut out = Rebinds::default();
    let mut scopes = vec![declared];
    rebindings_block(body, &mut scopes, &mut out, 0);
    out.names
}

/// What a body writes of the storage its caller handed it: the parameters and
/// the receiver it assigns through directly, and the calls that hand one of
/// them on, which `resolve_escaping_writes` follows into their callees.
pub(in crate::lang::go) struct GoBodyWrites {
    pub(in crate::lang::go) through: Vec<bool>,
    pub(in crate::lang::go) receiver: bool,
    pub(in crate::lang::go) escapes: Vec<GoEscapeSite>,
}

/// Count storage escaping this body with the writes that make the caller lose its exact value.
pub(in crate::lang::go) fn collect_go_body_writes(
    body: &BlockStmt,
    params: &[String],
    receiver: Option<&str>,
    handed_storage: &HashSet<String>,
) -> GoBodyWrites {
    let mut out = Rebinds {
        aliases: handed_storage
            .iter()
            .map(|name| (name.clone(), name.clone()))
            .collect(),
        ..Rebinds::default()
    };
    let mut scopes = vec![HashSet::new()];
    rebindings_block(body, &mut scopes, &mut out, 0);
    let own: HashSet<&str> = params.iter().map(String::as_str).chain(receiver).collect();
    // Storage that leaves the body counts with storage the body assigns: in
    // both cases the caller's exact view of the argument does not survive the
    // call.
    GoBodyWrites {
        through: params
            .iter()
            .map(|param| out.names.contains(param) || out.escaped.contains(param))
            .collect(),
        receiver: receiver
            .is_some_and(|name| out.names.contains(name) || out.escaped.contains(name)),
        escapes: out
            .sites
            .into_iter()
            .filter_map(|site| {
                let site = GoEscapeSite {
                    callee: site.callee,
                    callee_local: site.callee_local,
                    handed: site
                        .handed
                        .into_iter()
                        .filter(|(_, name)| own.contains(name.as_str()))
                        .collect(),
                    receiver: site.receiver.filter(|name| own.contains(name.as_str())),
                };
                (!site.handed.is_empty() || site.receiver.is_some()).then_some(site)
            })
            .collect(),
    }
}

fn declare_rebinding_scope(target: &Expression, scopes: &mut [HashSet<String>]) {
    if let Expression::Ident(id) = target {
        declare_local(&id.name, scopes);
    }
}

fn declare_local(name: &str, scopes: &mut [HashSet<String>]) {
    if let Some(scope) = scopes.last_mut() {
        scope.insert(name.to_string());
    }
}
