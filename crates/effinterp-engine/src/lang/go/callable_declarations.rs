//! Go callable declarations and the identities assigned to their bodies.

use std::collections::{BTreeSet, HashMap, HashSet};

use gosyn::ast::{BlockStmt, DeclStmt, Declaration, Element, Expression, File, FuncLit, Statement};
use gosyn::token::Operator;

use crate::lang::frontend::MAX_WALK_DEPTH;

use super::declared_types::{
    go_base_type_ident, go_field_names, go_field_types, go_function_locals, go_named_type,
};
use super::storage_writes::rebindings::{
    GoEscapeCallee, GoEscapeSite, collect_go_body_writes, go_assigned_outer_names,
};

#[derive(Clone)]
pub(super) struct GoCallable {
    pub(super) params: Vec<String>,
    /// Per parameter: whether the body assigns through it, so a caller that
    /// handed it a pointer, a slice, or a map loses its exact view of that
    /// argument once the call returns. A parameter the body hands on to a
    /// callee that writes through it counts too.
    pub(super) writes_through: Vec<bool>,
    /// A method's receiver name, and whether the body assigns through it: a
    /// pointer receiver is the caller's own storage exactly as a parameter is.
    pub(super) receiver: Option<String>,
    pub(super) writes_receiver: bool,
    /// The calls in this body that hand a parameter or the receiver on, so the
    /// writes a callee performs are attributed to the caller too.
    escapes: Vec<GoEscapeSite>,
    /// The names a closure body assigns that it does not declare itself: the
    /// caller's own bindings it rebinds when it runs.
    pub(super) assigns_outer: BTreeSet<String>,
    /// Declared parameter, result, and receiver types as written (`Options`,
    /// `global.Options`). Assignment provenance for method dispatch.
    pub(super) types: HashMap<String, String>,
    pub(super) locals: HashSet<String>,
    pub(super) body: BlockStmt,
    pub(super) is_closure: bool,
    /// Two functions of this file each bound a different closure to this name.
    /// Closures are registered by the name they are bound to, so nothing here
    /// says which of them a call site names: the call resolves to neither.
    ambiguous: bool,
}

/// Collect callable declarations. Package functions take precedence over closures with the same name.
pub(super) fn collect_go_callables(file: &File) -> HashMap<String, GoCallable> {
    let mut out = HashMap::new();
    let mut init_ordinal = 0;
    for decl in &file.decl {
        if let Declaration::Function(fd) = decl {
            let Some(body) = &fd.body else { continue };
            let params: Vec<String> = fd
                .typ
                .params
                .list
                .iter()
                .flat_map(|field| field.name.iter().map(|id| id.name.clone()))
                .collect();
            let mut types = go_field_types(&fd.typ.params);
            types.extend(go_field_types(&fd.typ.result));
            let constraints = generic_constraints(&fd.typ);
            for typ in types.values_mut() {
                if let Some(constraint) = constraints.get(typ) {
                    *typ = constraint.clone();
                }
            }
            let mut locals = go_field_names(&fd.typ.params);
            locals.extend(go_field_names(&fd.typ.result));
            // Methods key as `Type.Method` (the receiver type's base
            // identifier) — the form instance dispatch resolves at composition
            // time. A bare call can never reach them.
            let key = match &fd.recv {
                Some(recv) => {
                    types.extend(go_field_types(recv));
                    locals.extend(go_field_names(recv));
                    let Some(typ) = recv.list.first().and_then(|f| go_base_type_ident(&f.typ))
                    else {
                        continue;
                    };
                    format!("{typ}.{}", fd.name.name)
                }
                None if fd.name.name == "init" => {
                    let key = format!("init#{init_ordinal}");
                    init_ordinal += 1;
                    key
                }
                None => fd.name.name.clone(),
            };
            let receiver = fd
                .recv
                .as_ref()
                .and_then(|recv| recv.list.first())
                .and_then(|field| field.name.first())
                .map(|id| id.name.clone());
            let mut handed = handed_field_names(&fd.typ.params);
            if let Some(recv) = &fd.recv {
                handed.extend(handed_field_names(recv));
            }
            let writes = collect_go_body_writes(body, &params, receiver.as_deref(), &handed);
            out.entry(key).or_insert(GoCallable {
                params,
                writes_through: writes.through,
                writes_receiver: writes.receiver,
                escapes: writes.escapes,
                receiver,
                assigns_outer: BTreeSet::new(),
                types,
                locals,
                body: body.clone(),
                is_closure: false,
                ambiguous: false,
            });
        }
    }
    // Function literals bound to locals (`dial := func() {...}`) act as named
    // functions: a later `dial()` resolves like any local call. Top-level
    // functions were collected first, so they win name collisions.
    for decl in &file.decl {
        match decl {
            Declaration::Function(fd) => {
                if let Some(body) = &fd.body {
                    collect_closures(body, &mut out);
                }
            }
            Declaration::Variable(variable) => {
                for value in variable.specs.iter().flat_map(|spec| &spec.values) {
                    if let Expression::FuncLit(literal) = value {
                        register_go_function_literal(literal, &mut out);
                    }
                    collect_func_literals(value, &mut out);
                }
            }
            _ => {}
        }
    }
    resolve_escaping_writes(&mut out);
    out
}

/// List body-bearing declarations in source order, then any remaining callable keys by name.
pub(super) fn declared_go_callable_names(
    file: &File,
    funcs: &HashMap<String, GoCallable>,
) -> Vec<String> {
    let mut names = Vec::new();
    for declaration in &file.decl {
        let Declaration::Function(function) = declaration else {
            continue;
        };
        if function.body.is_none() {
            continue;
        }
        let name = match &function.recv {
            Some(receiver) => receiver
                .list
                .first()
                .and_then(|field| go_base_type_ident(&field.typ))
                .map(|owner| format!("{owner}.{}", function.name.name)),
            None => Some(function.name.name.clone()),
        };
        if let Some(name) = name
            && !names.contains(&name)
        {
            names.push(name);
        }
    }
    let mut remaining: Vec<String> = funcs
        .keys()
        .filter(|name| !names.contains(*name))
        .cloned()
        .collect();
    remaining.sort();
    names.extend(remaining);
    names
}

/// Follow the storage a function hands on: a parameter or receiver passed to a
/// callee that writes through that position is written by the caller too, so a
/// forwarded pointer costs the original caller its exact view. Iterated to a
/// fixpoint because forwarding chains through several functions.
fn resolve_escaping_writes(funcs: &mut HashMap<String, GoCallable>) {
    let sites: Vec<(String, Vec<GoEscapeSite>)> = funcs
        .iter()
        .filter(|(_, function)| !function.escapes.is_empty())
        .map(|(key, function)| (key.clone(), function.escapes.clone()))
        .collect();
    loop {
        let mut writes: Vec<(String, String)> = Vec::new();
        for (caller, sites) in &sites {
            for site in sites {
                let target = escape_target(funcs, caller, site).and_then(|key| funcs.get(&key));
                for (index, name) in &site.handed {
                    let written = match target {
                        Some(function) => {
                            function.writes_through.get(*index).copied().unwrap_or(true)
                        }
                        // A callee this file cannot read may write any of them.
                        None => true,
                    };
                    if written {
                        writes.push((caller.clone(), name.clone()));
                    }
                }
                if let Some(name) = &site.receiver
                    && target.is_none_or(|function| function.writes_receiver)
                {
                    writes.push((caller.clone(), name.clone()));
                }
            }
        }
        let mut changed = false;
        for (caller, name) in writes {
            let Some(function) = funcs.get_mut(&caller) else {
                continue;
            };
            if let Some(index) = function.params.iter().position(|param| *param == name)
                && !function.writes_through[index]
            {
                function.writes_through[index] = true;
                changed = true;
            }
            if function.receiver.as_deref() == Some(name.as_str()) && !function.writes_receiver {
                function.writes_receiver = true;
                changed = true;
            }
        }
        if !changed {
            return;
        }
    }
}

/// The function a bare name reaches, when the file binds exactly one body to
/// it. A name two closures share names neither.
pub(super) fn unambiguous_go_callable<'a>(
    funcs: &'a HashMap<String, GoCallable>,
    name: &str,
) -> Option<&'a GoCallable> {
    funcs.get(name).filter(|function| !function.ambiguous)
}

/// The key of the function a call site names, when this file declares it: a
/// plain name, or a method resolved through the receiver's declared type.
fn escape_target(
    funcs: &HashMap<String, GoCallable>,
    caller: &str,
    site: &GoEscapeSite,
) -> Option<String> {
    match site.callee.as_ref()? {
        // A parameter, a result, or a name the body declares shadows every
        // package function of that name, so `run(c, apply)` calls the value it
        // was handed, not the sibling `apply`, whose write behaviour says
        // nothing about it. A shadowing name resolves only to a closure bound
        // to it: `apply := func(...)` beside a package `apply` leaves the
        // package function registered under the name.
        GoEscapeCallee::Func(name) => (!funcs
            .get(caller)
            .is_some_and(|function| function.locals.contains(name))
            && unambiguous_go_callable(funcs, name)
                .is_some_and(|function| !site.callee_local || function.is_closure))
        .then(|| name.clone()),
        GoEscapeCallee::Method { recv, method } => {
            let typ = funcs.get(caller)?.types.get(recv)?;
            let base = typ.rsplit('.').next().unwrap_or(typ.as_str());
            let key = format!("{base}.{method}");
            funcs.contains_key(&key).then_some(key)
        }
    }
}

/// Name package init functions by their declaration order, independently of main.
pub(super) fn go_init_names(file: &File) -> Vec<String> {
    let count = file
        .decl
        .iter()
        .filter(|decl| {
            matches!(decl, Declaration::Function(fd) if fd.recv.is_none() && fd.name.name == "init")
        })
        .count();
    (0..count).map(|index| format!("init#{index}")).collect()
}

/// Register `name := func(...) {...}` / `var name = func(...) {...}` bindings
/// in `block` (nested blocks and closure bodies included) as callable
/// functions.
fn collect_closures(block: &BlockStmt, out: &mut HashMap<String, GoCallable>) {
    for stmt in &block.list {
        closure_stmt(stmt, out);
    }
}

fn closure_stmt(stmt: &Statement, out: &mut HashMap<String, GoCallable>) {
    fn bind(
        name: Option<&gosyn::ast::Ident>,
        value: &Expression,
        out: &mut HashMap<String, GoCallable>,
    ) {
        if let (Some(id), Expression::FuncLit(fl)) = (name, value) {
            let params: Vec<String> = fl
                .typ
                .params
                .list
                .iter()
                .flat_map(|field| field.name.iter().map(|i| i.name.clone()))
                .collect();
            let locals = go_function_locals(&fl.typ);
            let writes = collect_go_body_writes(
                &fl.body,
                &params,
                None,
                &handed_field_names(&fl.typ.params),
            );
            match out.entry(id.name.clone()) {
                std::collections::hash_map::Entry::Occupied(mut existing) => {
                    // A top-level function keeps the name (it was collected
                    // first and wins); a second closure under it makes the name
                    // say nothing about which body a call site reaches.
                    let held = existing.get_mut();
                    if held.is_closure && held.body.pos != fl.body.pos {
                        held.ambiguous = true;
                    }
                }
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(GoCallable {
                        writes_through: writes.through,
                        writes_receiver: false,
                        escapes: writes.escapes,
                        receiver: None,
                        assigns_outer: go_assigned_outer_names(&fl.body, locals.clone()),
                        params,
                        types: function_types(&fl.typ),
                        locals,
                        body: fl.body.clone(),
                        is_closure: true,
                        ambiguous: false,
                    });
                }
            }
            collect_closures(&fl.body, out);
        }
    }
    match stmt {
        Statement::Assign(a) => {
            for (l, r) in a.left.iter().zip(&a.right) {
                let name = match l {
                    Expression::Ident(id) => Some(id),
                    _ => None,
                };
                bind(name, r, out);
                collect_func_literals(r, out);
            }
        }
        Statement::Declaration(DeclStmt::Variable(d)) => {
            for spec in &d.specs {
                for (id, value) in spec.name.iter().zip(&spec.values) {
                    bind(Some(id), value, out);
                    collect_func_literals(value, out);
                }
            }
        }
        Statement::If(i) => {
            collect_closures(&i.body, out);
            if let Some(e) = &i.else_ {
                closure_stmt(e, out);
            }
        }
        Statement::For(f) => collect_closures(&f.body, out),
        Statement::Range(r) => {
            collect_func_literals(&r.expr, out);
            collect_closures(&r.body, out);
        }
        Statement::Block(b) => collect_closures(b, out),
        Statement::Expr(expr) => collect_func_literals(&expr.expr, out),
        Statement::Return(ret) => {
            for expr in &ret.ret {
                // `return func() {...}`: the caller receives the literal
                // itself, so it needs the callable identity `value_of` gives
                // it to be entered where the returned value is called.
                if let Expression::FuncLit(literal) = expr {
                    register_go_function_literal(literal, out);
                }
                collect_func_literals(expr, out);
            }
        }
        Statement::Switch(s) => {
            for clause in &s.block.body {
                for st in clause.body.iter() {
                    closure_stmt(st, out);
                }
            }
        }
        _ => {}
    }
}

/// Give a function literal the identity shared by discovery and value recovery, based on its source offset.
pub(super) fn go_function_literal_name(literal: &FuncLit) -> String {
    format!("func#{}", literal.typ.pos)
}

/// Register a function literal and discover the closures declared in its body.
pub(super) fn register_go_function_literal(
    literal: &FuncLit,
    out: &mut HashMap<String, GoCallable>,
) {
    let name = go_function_literal_name(literal);
    let params: Vec<String> = literal
        .typ
        .params
        .list
        .iter()
        .flat_map(|field| field.name.iter().map(|id| id.name.clone()))
        .collect();
    let locals = go_function_locals(&literal.typ);
    let writes = collect_go_body_writes(
        &literal.body,
        &params,
        None,
        &handed_field_names(&literal.typ.params),
    );
    let assigns_outer = go_assigned_outer_names(&literal.body, locals.clone());
    out.entry(name).or_insert(GoCallable {
        params,
        writes_through: writes.through,
        writes_receiver: false,
        escapes: writes.escapes,
        receiver: None,
        assigns_outer,
        types: function_types(&literal.typ),
        locals,
        body: literal.body.clone(),
        is_closure: true,
        ambiguous: false,
    });
    collect_closures(&literal.body, out);
}

fn collect_func_literals(expr: &Expression, out: &mut HashMap<String, GoCallable>) {
    match expr {
        Expression::FuncLit(literal) => register_go_function_literal(literal, out),
        Expression::Paren(paren) => collect_func_literals(&paren.expr, out),
        Expression::Operation(operation) => {
            collect_func_literals(&operation.x, out);
            if let Some(right) = &operation.y {
                collect_func_literals(right, out);
            }
        }
        Expression::Star(star) => collect_func_literals(&star.right, out),
        Expression::Call(call) => {
            collect_func_literals(&call.func, out);
            for arg in &call.args {
                collect_func_literals(arg, out);
            }
        }
        Expression::Selector(selector) => collect_func_literals(&selector.x, out),
        Expression::Index(index) => {
            collect_func_literals(&index.left, out);
            collect_func_literals(&index.index, out);
        }
        Expression::IndexList(index) => {
            collect_func_literals(&index.left, out);
            for argument in &index.indices {
                collect_func_literals(argument, out);
            }
        }
        Expression::CompositeLit(literal) => collect_literal_func_literals(&literal.val, out, 0),
        _ => {}
    }
}

/// Recognize the callback field names shared by command scanning and value recovery.
pub(super) fn is_go_callback_field(name: &str) -> bool {
    matches!(
        name,
        "Run"
            | "RunE"
            | "PreRun"
            | "PreRunE"
            | "PostRun"
            | "PostRunE"
            | "PersistentPreRun"
            | "PersistentPreRunE"
            | "PersistentPostRun"
            | "PersistentPostRunE"
            | "Action"
    )
}

fn collect_literal_func_literals(
    literal: &gosyn::ast::LiteralValue,
    out: &mut HashMap<String, GoCallable>,
    depth: u32,
) {
    if depth >= MAX_WALK_DEPTH {
        return;
    }
    for element in &literal.values {
        let callback = matches!(
            element.key.as_ref(),
            Some(Element::Expr(Expression::Ident(id))) if is_go_callback_field(&id.name)
        );
        match &element.val {
            Element::Expr(Expression::FuncLit(literal)) if callback => {
                register_go_function_literal(literal, out);
            }
            Element::Expr(Expression::CompositeLit(nested)) => {
                collect_literal_func_literals(&nested.val, out, depth + 1)
            }
            Element::Expr(value) => collect_func_literals(value, out),
            Element::LitValue(nested) => collect_literal_func_literals(nested, out, depth + 1),
        }
    }
}

/// Parameter and receiver names declared with a type Go passes by reference —
/// a pointer, a slice, a map — through which a body writes the caller's own
/// storage.
fn handed_field_names(fields: &gosyn::ast::FieldList) -> HashSet<String> {
    fields
        .list
        .iter()
        .filter(|field| passed_by_reference(&field.typ))
        .flat_map(|field| field.name.iter().map(|id| id.name.clone()))
        .collect()
}

fn passed_by_reference(typ: &Expression) -> bool {
    match typ {
        Expression::TypePointer(_)
        | Expression::Star(_)
        | Expression::TypeSlice(_)
        | Expression::TypeMap(_) => true,
        Expression::Paren(paren) => passed_by_reference(&paren.expr),
        Expression::Operation(operation) if operation.y.is_none() => operation.op == Operator::Star,
        _ => false,
    }
}

fn function_types(typ: &gosyn::ast::FuncType) -> HashMap<String, String> {
    let mut types = go_field_types(&typ.params);
    types.extend(go_field_types(&typ.result));
    let constraints = generic_constraints(typ);
    for value in types.values_mut() {
        if let Some(constraint) = constraints.get(value) {
            *value = constraint.clone();
        }
    }
    types
}

fn generic_constraints(typ: &gosyn::ast::FuncType) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for field in &typ.typ_params.list {
        let Some(constraint) = go_named_type(&field.typ) else {
            continue;
        };
        for name in &field.name {
            out.insert(name.name.clone(), constraint.clone());
        }
    }
    out
}
