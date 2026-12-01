//! Normalize finite keyword expansions and partial applications before dispatch.
//! The expression walker still visits the original callee and operands once.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::rc::Rc;

use rustpython_parser::ast::{self, Constant, Expr, Ranged};

use super::{PythonWalker, model::PythonModeledValue, summary_capture::free_origin_parts};

#[derive(Clone)]
pub(super) struct CallBinding(Rc<Binding>);

impl PartialEq for CallBinding {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for CallBinding {}

impl CallBinding {
    pub(super) fn is_mapping(&self) -> bool {
        matches!(self.0.as_ref(), Binding::Mapping(_))
    }
}

enum Binding {
    Mapping(Vec<ast::Keyword>),
    Partial(ast::ExprCall),
}

/// Scope-qualified bindings a same-file callable can reach through its body.
#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct CallBindingAccess {
    pub(super) names: BTreeSet<String>,
    pub(super) opaque: bool,
    pub(super) untracked_values: bool,
}

impl PythonWalker<'_, '_> {
    pub(super) fn bind_call<'a>(&self, call: &'a ast::ExprCall) -> Option<Cow<'a, ast::ExprCall>> {
        let stored = self.call_binding_name(&call.func);
        let inline = match call.func.as_ref() {
            Expr::Call(constructor) => self.partial_call(constructor),
            _ => None,
        };
        let partial = inline
            .as_ref()
            .or_else(|| match stored.as_ref()?.0.as_ref() {
                Binding::Partial(call) => Some(call),
                Binding::Mapping(_) => None,
            });
        let expanded = call.keywords.iter().any(|keyword| keyword.arg.is_none());
        if partial.is_none() && !expanded {
            return Some(Cow::Borrowed(call));
        }
        let mut keywords = Vec::new();
        for keyword in &call.keywords {
            let items = if keyword.arg.is_some() {
                vec![keyword.clone()]
            } else if let Some(items) = self.keyword_mapping(&keyword.value, 0) {
                items
            } else {
                return Some(Cow::Borrowed(call));
            };
            for keyword in items {
                // Multiple values in the invocation itself raise before dispatch.
                if keywords
                    .iter()
                    .any(|prior: &ast::Keyword| prior.arg == keyword.arg)
                {
                    return None;
                }
                keywords.push(keyword);
            }
            if keywords.len() > self.nest.limits.value_limits().max_cardinality {
                return Some(Cow::Borrowed(call));
            }
        }
        let mut bound = call.clone();
        if let Some(partial) = partial {
            if call.args.iter().any(Expr::is_starred_expr)
                || partial.args.len() + call.args.len()
                    > self.nest.limits.value_limits().max_cardinality
            {
                return Some(Cow::Borrowed(call));
            }
            bound.func = partial.func.clone();
            bound.args.splice(..0, partial.args.iter().cloned());
            // Call keywords replace the partial's stored defaults.
            let mut defaults = partial.keywords.clone();
            keywords
                .into_iter()
                .for_each(|keyword| set_keyword(&mut defaults, keyword));
            keywords = defaults;
        }
        bound.keywords = keywords;
        Some(Cow::Owned(bound))
    }

    pub(super) fn call_binding_value(&self, expr: &Expr, evaluated: bool) -> Option<CallBinding> {
        if let Expr::Name(_) = expr {
            return self.call_binding_name(expr);
        }
        let snapshot = |expr: &Expr| self.snapshot_call_argument(expr, evaluated);
        if let Expr::Call(call) = expr
            && let Some(mut partial) = self.partial_call(call)
        {
            partial.args = partial.args.iter().map(snapshot).collect::<Option<_>>()?;
            for keyword in &mut partial.keywords {
                keyword.value = snapshot(&keyword.value)?;
            }
            return Some(CallBinding(Rc::new(Binding::Partial(partial))));
        }
        let mut keywords = self.keyword_mapping(expr, 0)?;
        for keyword in &mut keywords {
            keyword.value = snapshot(&keyword.value)?;
        }
        Some(CallBinding(Rc::new(Binding::Mapping(keywords))))
    }

    pub(super) fn bind_evaluated_call_value(&mut self, targets: &[Expr], expr: &Expr) {
        if !matches!(expr, Expr::Dict(_) | Expr::Call(_))
            || !targets.iter().all(Expr::is_name_expr)
            || targets
                .iter()
                .any(|target| self.call_binding_name(target).is_some())
        {
            return;
        }
        if let Some(binding) = self.call_binding_value(expr, true) {
            for target in targets {
                let Expr::Name(name) = target else { continue };
                self.modeled_values.insert(
                    name.id.to_string(),
                    PythonModeledValue::CallBinding(binding.clone()),
                );
            }
        }
    }

    pub(super) fn fixed_keyword_dict(&self, call: &ast::ExprCall) -> bool {
        matches!(
            self.imports.resolve_callee(&call.func).as_deref(),
            Some("dict" | "builtins.dict")
        ) && self.keyword_mapping(&Expr::Call(call.clone()), 0).is_some()
    }

    pub(super) fn partial_call(&self, call: &ast::ExprCall) -> Option<ast::ExprCall> {
        if self.imports.resolve_callee(&call.func).as_deref() != Some("functools.partial") {
            return None;
        }
        // The constructor itself has the normal call binding rules, including **.
        let call = self.bind_call(call)?;
        let (func, args) = call.args.split_first()?;
        if !matches!(func, Expr::Name(_) | Expr::Attribute(_))
            || args.len() + call.keywords.len() > self.nest.limits.value_limits().max_cardinality
            || call.keywords.iter().any(|keyword| keyword.arg.is_none())
        {
            return None;
        }
        let target = self.imports.resolve_callee(func)?;
        if args.iter().any(Expr::is_starred_expr) {
            return None;
        }
        Some(ast::ExprCall {
            range: call.range,
            func: Box::new(super::resolve::captured_callee(&target, func.range())),
            args: args.to_vec(),
            keywords: call.keywords.clone(),
        })
    }

    fn snapshot_call_argument(&self, expr: &Expr, evaluated: bool) -> Option<Expr> {
        // Names and computed expressions must not be re-evaluated at the
        // later call. Keep only values we can freeze at construction.
        if matches!(expr, Expr::Constant(_))
            || matches!(expr, Expr::UnaryOp(op) if matches!(op.op, ast::UnaryOp::USub | ast::UnaryOp::UAdd)
                && matches!(op.operand.as_ref(), Expr::Constant(value) if matches!(value.value, Constant::Int(_))))
        {
            return Some(expr.clone());
        }
        let value = match expr {
            Expr::Name(name) if !self.path_vars.contains(name.id.as_str()) => self
                .known_scalar(expr)
                .or_else(|| self.known_string(expr).map(Constant::Str)),
            Expr::Attribute(_) => self.known_scalar(expr),
            _ if evaluated => self.known_scalar(expr),
            _ => None,
        };
        let Some(value) = value else {
            return (evaluated || matches!(expr, Expr::Name(_)))
                .then(|| self.snapshot_logging_argument(expr))
                .flatten();
        };
        Some(Expr::Constant(ast::ExprConstant {
            range: expr.range(),
            value,
            kind: None,
        }))
    }

    fn keyword_name(&self, key: &Expr) -> Option<String> {
        match key {
            Expr::Name(name) if !self.path_vars.contains(name.id.as_str()) => {
                self.known_string(key)
            }
            _ => super::resolve::str_literal(key),
        }
    }

    fn keyword_mapping(&self, expr: &Expr, depth: usize) -> Option<Vec<ast::Keyword>> {
        if depth >= 32 {
            return None;
        }
        let limit = self.nest.limits.value_limits().max_cardinality;
        let mut result = Vec::new();
        match expr {
            Expr::Name(_) => {
                let binding = self.call_binding_name(expr)?;
                if let Binding::Mapping(keywords) = binding.0.as_ref() {
                    return Some(keywords.clone());
                }
                return None;
            }
            Expr::Dict(dict) if dict.keys.len() <= limit => {
                for (key, value) in dict.keys.iter().zip(&dict.values) {
                    if let Some(key) = key {
                        let key = self.keyword_name(key)?;
                        set_keyword(
                            &mut result,
                            ast::Keyword {
                                range: value.range(),
                                arg: Some(ast::Identifier::new(key)),
                                value: value.clone(),
                            },
                        );
                    } else {
                        for keyword in self.keyword_mapping(value, depth + 1)? {
                            set_keyword(&mut result, keyword);
                        }
                    }
                    if result.len() > limit {
                        return None;
                    }
                }
            }
            Expr::Call(call)
                if matches!(
                    self.imports.resolve_callee(&call.func).as_deref(),
                    Some("dict" | "builtins.dict")
                ) && call.args.len() <= 1
                    && call.keywords.len() <= limit =>
            {
                if let Some(arg) = call.args.first() {
                    if let Some(items) = super::literal_values::sequence_expr_elements(arg) {
                        if items.len() > limit {
                            return None;
                        }
                        for item in items {
                            let [key, value] = super::literal_values::sequence_expr_elements(item)?
                            else {
                                return None;
                            };
                            let key = self.keyword_name(key)?;
                            set_keyword(
                                &mut result,
                                ast::Keyword {
                                    range: value.range(),
                                    arg: Some(ast::Identifier::new(key)),
                                    value: value.clone(),
                                },
                            );
                        }
                    } else {
                        result = self.keyword_mapping(arg, depth + 1)?;
                    }
                }
                let mut supplied = Vec::new();
                for keyword in &call.keywords {
                    let items = if keyword.arg.is_some() {
                        vec![keyword.clone()]
                    } else {
                        self.keyword_mapping(&keyword.value, depth + 1)?
                    };
                    for keyword in items {
                        if supplied.contains(&keyword.arg) {
                            return None;
                        }
                        supplied.push(keyword.arg.clone());
                        set_keyword(&mut result, keyword);
                    }
                    if result.len() > limit {
                        return None;
                    }
                }
            }
            _ => return None,
        }
        Some(result)
    }

    fn call_binding_name(&self, expr: &Expr) -> Option<CallBinding> {
        let Expr::Name(name) = expr else { return None };
        self.named_call_binding(name.id.as_str())
    }

    fn named_call_binding(&self, name: &str) -> Option<CallBinding> {
        match self.modeled_values.get(name)? {
            PythonModeledValue::CallBinding(binding) => Some(binding.clone()),
            _ => None,
        }
    }

    pub(super) fn note_call_binding_access(&mut self, name: &str) {
        if let Some(capture) = &mut self.capture
            && let Some(origin) = capture.free.get(name)
        {
            capture.call_binding_access.names.insert(origin.clone());
        }
    }

    pub(super) fn apply_call_binding_access(&mut self, name: &str) {
        let Some(access) = self.summary_call_binding_access.get(name).cloned() else {
            self.invalidate_call_bindings();
            return;
        };
        if access.opaque {
            self.invalidate_call_bindings();
        }
        if let Some(capture) = &mut self.capture {
            capture.call_binding_access.untracked_values |= access.untracked_values;
        }
        for origin in &access.names {
            let Some((owner, name)) = free_origin_parts(origin) else {
                continue;
            };
            let local = owner == self.current_function.as_deref().unwrap_or_default();
            let owner_in_scope = self
                .capture
                .as_ref()
                .and_then(|capture| capture.free.get(name))
                .map_or(local, |held| held == origin);
            if owner_in_scope {
                self.invalidate_named_call_binding(name);
            }
            if !local && let Some(capture) = &mut self.capture {
                capture.call_binding_access.names.insert(origin.clone());
            }
        }
    }

    pub(super) fn escape_call_binding_item(&mut self, container: &Expr) {
        if let Some(binding) = self.call_binding_name(container) {
            self.invalidate_bound_logging_objects(&binding);
        }
    }

    fn invalidate_bound_logging_objects(&mut self, binding: &CallBinding) {
        match binding.0.as_ref() {
            Binding::Mapping(keywords) => {
                self.invalidate_captured_logging_objects(keywords.iter().map(|kw| &kw.value));
            }
            Binding::Partial(call) => {
                self.invalidate_captured_logging_objects(
                    call.args
                        .iter()
                        .chain(call.keywords.iter().map(|kw| &kw.value)),
                );
            }
        }
    }

    pub(super) fn invalidate_call_binding(&mut self, mut expr: &Expr) {
        loop {
            match expr {
                Expr::Attribute(attr) => expr = &attr.value,
                Expr::Subscript(sub) => expr = &sub.value,
                _ => break,
            }
        }
        if let Expr::Name(name) = expr {
            self.invalidate_named_call_binding(name.id.as_str());
        }
    }

    fn invalidate_named_call_binding(&mut self, name: &str) {
        if let Some(binding) = self.named_call_binding(name) {
            self.invalidate_bound_logging_objects(&binding);
            self.modeled_values.retain(
                |_, value| !matches!(value, PythonModeledValue::CallBinding(other) if other == &binding),
            );
        }
    }

    pub(super) fn invalidate_call_bindings(&mut self) {
        if let Some(capture) = &mut self.capture {
            capture.call_binding_access.opaque = true;
        }
        self.modeled_values
            .retain(|_, value| !matches!(value, PythonModeledValue::CallBinding(_)));
    }
}

pub(super) fn repeats_positional_argument(call: &ast::ExprCall, positional: &[&str]) -> bool {
    let ordinary = call
        .args
        .iter()
        .filter(|arg| !arg.is_starred_expr())
        .count();
    call.keywords.iter().any(|keyword| {
        keyword
            .arg
            .as_deref()
            .is_some_and(|name| positional.iter().take(ordinary).any(|param| *param == name))
    })
}

fn set_keyword(keywords: &mut Vec<ast::Keyword>, keyword: ast::Keyword) {
    if let Some(prior) = keywords.iter_mut().find(|prior| prior.arg == keyword.arg) {
        *prior = keyword;
    } else {
        keywords.push(keyword);
    }
}
