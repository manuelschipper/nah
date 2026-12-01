//! Go construction sites and return evidence used to identify receiver instances.

use gosyn::ast::{BlockStmt, Expression, Statement};

/// The class a returned expression unambiguously constructs: `&Type{...}` /
/// `Type{...}` (also `pkg.Type{...}`, as written).
pub(super) fn go_constructed_class(expr: &Expression) -> Option<String> {
    match expr {
        Expression::Paren(p) => go_constructed_class(&p.expr),
        Expression::Operation(op) if op.y.is_none() => go_constructed_class(&op.x),
        Expression::CompositeLit(cl) => match &*cl.typ {
            Expression::Ident(id) => Some(id.name.clone()),
            Expression::Selector(sel) => match &*sel.x {
                Expression::Ident(pkg) => Some(format!("{}.{}", pkg.name, sel.sel.name)),
                _ => None,
            },
            _ => None,
        },
        _ => None,
    }
}

/// The type `new(T)` allocates. Go's predeclared `new` takes exactly one
/// argument and that argument is the type name a method call dispatches on.
pub(super) fn go_allocated_class(func: &Expression, args: &[Expression]) -> Option<String> {
    let Expression::Ident(name) = func else {
        return None;
    };
    if name.name != "new" || args.len() != 1 {
        return None;
    }
    match &args[0] {
        Expression::Ident(typ) => Some(typ.name.clone()),
        Expression::Selector(sel) => match &*sel.x {
            Expression::Ident(pkg) => Some(format!("{}.{}", pkg.name, sel.sel.name)),
            _ => None,
        },
        _ => None,
    }
}

/// Attribute a composite construction site to the literal span inside wrappers.
pub(super) fn go_construction_site(expr: &Expression) -> Option<((usize, usize), String)> {
    match expr {
        Expression::Paren(p) => go_construction_site(&p.expr),
        Expression::Operation(op) if op.y.is_none() => go_construction_site(&op.x),
        Expression::Star(star) => go_construction_site(&star.right),
        Expression::CompositeLit(literal) => Some((literal.val.pos, go_constructed_class(expr)?)),
        _ => None,
    }
}

/// Per-return-tuple-index constructed classes, when every `return` in the body
/// (closures excluded) agrees. Empty when nothing is unambiguously constructed.
pub(super) fn go_returned_instances(body: &BlockStmt) -> Vec<Option<String>> {
    fn visit(block: &BlockStmt, merged: &mut Option<Vec<Option<String>>>) {
        for stmt in &block.list {
            visit_stmt(stmt, merged);
        }
    }
    fn visit_stmt(stmt: &Statement, merged: &mut Option<Vec<Option<String>>>) {
        match stmt {
            Statement::Return(r) => {
                let classes: Vec<Option<String>> = r.ret.iter().map(go_constructed_class).collect();
                match merged {
                    None => *merged = Some(classes),
                    Some(prev) => {
                        if prev.len() != classes.len() {
                            prev.clear();
                        } else {
                            for (p, c) in prev.iter_mut().zip(classes) {
                                if *p != c {
                                    *p = None;
                                }
                            }
                        }
                    }
                }
            }
            Statement::If(i) => {
                visit(&i.body, merged);
                if let Some(e) = &i.else_ {
                    visit_stmt(e, merged);
                }
            }
            Statement::For(f) => visit(&f.body, merged),
            Statement::Range(r) => visit(&r.body, merged),
            Statement::Block(b) => visit(b, merged),
            Statement::Switch(s) => {
                for clause in &s.block.body {
                    for st in clause.body.iter() {
                        visit_stmt(st, merged);
                    }
                }
            }
            _ => {}
        }
    }
    let mut merged = None;
    visit(body, &mut merged);
    let out = merged.unwrap_or_default();
    if out.iter().all(Option::is_none) {
        Vec::new()
    } else {
        out
    }
}

/// Per-return-tuple-index local name when every return agrees.
pub(super) fn go_return_bindings(body: &BlockStmt) -> Vec<Option<String>> {
    #[derive(Clone)]
    enum ReturnBinding {
        Unseen,
        Named(String),
        Ambiguous,
    }

    fn visit(block: &BlockStmt, merged: &mut Option<Vec<ReturnBinding>>) {
        for stmt in &block.list {
            visit_stmt(stmt, merged);
        }
    }
    fn visit_stmt(stmt: &Statement, merged: &mut Option<Vec<ReturnBinding>>) {
        match stmt {
            Statement::Return(r) => {
                let prev = merged.get_or_insert_with(|| vec![ReturnBinding::Unseen; r.ret.len()]);
                if prev.len() != r.ret.len() {
                    prev.clear();
                    return;
                }
                for (old, expr) in prev.iter_mut().zip(&r.ret) {
                    let Expression::Ident(id) = expr else {
                        *old = ReturnBinding::Ambiguous;
                        continue;
                    };
                    if id.name == "nil" {
                        continue;
                    }
                    match old {
                        ReturnBinding::Unseen => *old = ReturnBinding::Named(id.name.clone()),
                        ReturnBinding::Named(name) if *name == id.name => {}
                        ReturnBinding::Named(_) | ReturnBinding::Ambiguous => {
                            *old = ReturnBinding::Ambiguous;
                        }
                    }
                }
            }
            Statement::If(i) => {
                visit(&i.body, merged);
                if let Some(e) = &i.else_ {
                    visit_stmt(e, merged);
                }
            }
            Statement::For(f) => visit(&f.body, merged),
            Statement::Range(r) => visit(&r.body, merged),
            Statement::Block(b) => visit(b, merged),
            Statement::Switch(s) => {
                for clause in &s.block.body {
                    for statement in clause.body.iter() {
                        visit_stmt(statement, merged);
                    }
                }
            }
            _ => {}
        }
    }

    let mut merged = None;
    visit(body, &mut merged);
    let result: Vec<Option<String>> = merged
        .unwrap_or_default()
        .into_iter()
        .map(|binding| match binding {
            ReturnBinding::Named(name) => Some(name),
            ReturnBinding::Unseen | ReturnBinding::Ambiguous => None,
        })
        .collect();
    if result.iter().all(Option::is_none) {
        Vec::new()
    } else {
        result
    }
}
