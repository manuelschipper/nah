use std::collections::{HashMap, HashSet};

use syn::{Expr, Pat};

use crate::{ObjectIdentity, SemanticValue, TypeRef, ValueArgument};

use super::super::super::call_resolution::dispatch_types::{
    PEEL_METHODS, base_type_ident, peels_outer_receiver_type, receiver_type_ref,
    receiver_type_ref_from_path,
};
use super::super::super::call_resolution::{RustFunction, RustFunctions, RustUseResolver};
use super::super::super::model::command_receiver;
use super::super::super::syntax::{path_segments, single_ident};

/// True-prelude types whose associated calls (`String::new`, `Vec::from`) are
/// std, not repo items — no edge and no boundary when the name has no binding.
pub(super) const RUST_PRELUDE_TYPES: &[&str] = &[
    "String", "Vec", "Box", "Option", "Result", "Some", "None", "Ok", "Err", "Default", "Clone",
    "Copy", "Drop", "From", "Into", "TryFrom", "TryInto", "Iterator", "ToString",
];

/// Receiver type evidence in a Rust call scope. Declared parameters seed
/// the scope, and local bindings refine it as the call-edge walk visits them.
#[derive(Clone, Default)]
pub(super) struct RustCallReceiverTypes {
    pub(super) impl_type: Option<String>,
    pub(super) params: HashSet<String>,
    param_types: HashMap<String, String>,
    param_receiver_types: HashMap<String, TypeRef>,
    receiver_shadow_types: HashSet<String>,
    var_types: HashMap<String, String>,
    var_receiver_types: HashMap<String, TypeRef>,
    /// Names holding a `std::process::Command`, so their builder chains are
    /// recognized as modeled effect chains rather than dispatch edges.
    pub(super) command_receivers: HashSet<String>,
}

impl RustCallReceiverTypes {
    pub(super) fn for_fn(f: &RustFunction, uses: &RustUseResolver) -> Self {
        Self {
            impl_type: f.impl_type.clone(),
            params: f.params.iter().cloned().collect(),
            param_types: f.param_types.clone(),
            param_receiver_types: f.param_receiver_types.clone(),
            receiver_shadow_types: f.receiver_shadow_types.clone(),
            var_types: HashMap::new(),
            var_receiver_types: HashMap::new(),
            command_receivers: f.command_params(uses),
        }
    }

    /// Bind receiver type evidence before visiting the initializer's calls.
    pub(super) fn bind_local_receiver_types(
        &mut self,
        name: &str,
        pat: &Pat,
        expr: &Expr,
        uses: &RustUseResolver,
        fns: &RustFunctions,
    ) {
        // `let x: T = ...` annotation, or a constructor call
        // (`Type::new` / `Type::from_args`, wrappers peeled).
        self.var_receiver_types.remove(name);
        if let Pat::Type(pt) = pat
            && let Some(t) = base_type_ident(&pt.ty)
        {
            self.var_types.insert(name.to_string(), t);
        } else if let Some(t) = constructor_class_name(expr, uses, self, Some(fns)) {
            self.var_types.insert(name.to_string(), t);
        }
        if let Pat::Type(pt) = pat {
            if let Some(ty) = receiver_type_ref(&pt.ty, uses, &self.receiver_shadow_types) {
                self.var_receiver_types.insert(name.to_string(), ty);
            }
        } else if let Some(ty) = constructor_receiver_type(expr, uses, &self.receiver_shadow_types)
        {
            self.var_receiver_types.insert(name.to_string(), ty);
        }
        if command_receiver(expr, uses, &self.command_receivers) {
            self.command_receivers.insert(name.to_string());
        }
    }

    /// Closure and loop bindings carry the class name alone.
    pub(super) fn set_receiver_class_name(&mut self, name: String, class: String) {
        self.var_types.insert(name, class);
    }

    /// The class a name is known to hold, from declared parameter types or
    /// typed locals.
    pub(super) fn receiver_class_name(&self, name: &str) -> Option<&String> {
        self.var_types
            .get(name)
            .or_else(|| self.param_types.get(name))
    }

    fn receiver_type_of(&self, name: &str) -> Option<&TypeRef> {
        self.var_receiver_types
            .get(name)
            .or_else(|| self.param_receiver_types.get(name))
    }
}

/// Associated functions that construct `Type` (`Type::new`, `Type::from_args`,
/// `Type::deduce`). A same-file return type is authoritative and wins over
/// this name list; a helper like `Type::filename() -> String` must not type
/// the local as `Type`.
fn is_associated_constructor(method: &str) -> bool {
    matches!(
        method,
        "new" | "default" | "parse" | "create" | "build" | "deduce" | "from"
    ) || method.starts_with("from_")
        || method.starts_with("try_from")
        || method.starts_with("with_")
}

fn constructor_receiver_type(
    expr: &Expr,
    uses: &RustUseResolver,
    class_names: &HashSet<String>,
) -> Option<TypeRef> {
    match expr {
        Expr::Try(try_) => constructor_receiver_type(&try_.expr, uses, class_names),
        Expr::Paren(paren) => constructor_receiver_type(&paren.expr, uses, class_names),
        Expr::Reference(reference) => constructor_receiver_type(&reference.expr, uses, class_names),
        Expr::MethodCall(method) if PEEL_METHODS.contains(&method.method.to_string().as_str()) => {
            constructor_receiver_type(&method.receiver, uses, class_names)
        }
        Expr::Call(call) => {
            let segments = path_segments(&call.func)?;
            let method = segments.last()?;
            if segments.len() < 2 || !is_associated_constructor(method) {
                return None;
            }
            receiver_type_ref_from_path(&segments[..segments.len() - 1], uses, class_names)
        }
        _ => None,
    }
}

/// The class an initializer expression constructs, for typing a `let` local:
/// a struct literal, a same-file associated function that returns the type,
/// or a cross-file associated constructor (`Type::new` / `Type::from_args`).
/// `Self` resolves to the enclosing impl type. Wrappers are peeled.
fn constructor_class_name(
    expr: &Expr,
    uses: &RustUseResolver,
    scope: &RustCallReceiverTypes,
    fns: Option<&RustFunctions>,
) -> Option<String> {
    match expr {
        Expr::Try(t) => constructor_class_name(&t.expr, uses, scope, fns),
        Expr::Paren(p) => constructor_class_name(&p.expr, uses, scope, fns),
        Expr::Reference(r) => constructor_class_name(&r.expr, uses, scope, fns),
        Expr::Await(a) => constructor_class_name(&a.base, uses, scope, fns),
        Expr::MethodCall(m) if PEEL_METHODS.contains(&m.method.to_string().as_str()) => {
            constructor_class_name(&m.receiver, uses, scope, fns)
        }
        Expr::Struct(s) => {
            let t = s.path.segments.last()?.ident.to_string();
            (!RUST_PRELUDE_TYPES.contains(&t.as_str())).then_some(t)
        }
        Expr::Call(c) => {
            let segs = path_segments(&c.func)?;
            let (head, method) = match segs.len() {
                2 => (segs[0].as_str(), segs[1].as_str()),
                n if n > 2 => (segs[n - 2].as_str(), segs[n - 1].as_str()),
                _ => return None,
            };
            if method.chars().next().is_some_and(char::is_uppercase) {
                return None; // `Enum::Variant(...)`
            }
            let type_name = if head == "Self" {
                scope.impl_type.clone()?
            } else {
                head.to_string()
            };
            if !type_name.chars().next().is_some_and(char::is_uppercase)
                || RUST_PRELUDE_TYPES.contains(&type_name.as_str())
                || uses.resolve_use_path(&segs).starts_with("std::")
            {
                return None;
            }
            if let Some(fns) = fns {
                let key = format!("{type_name}.{method}");
                if let Some(ret) = fns.get(&key).and_then(|d| d.ret_class.clone()) {
                    return Some(ret);
                }
                if fns.get(&key).is_some() {
                    return None; // same-file, known not to return the type
                }
            }
            is_associated_constructor(method).then_some(type_name)
        }
        _ => None,
    }
}

fn receiver_type_label(ty: &TypeRef) -> String {
    match ty {
        TypeRef::Repo { name, .. } => name.clone(),
        TypeRef::External { path } => path
            .rsplit("::")
            .find(|part| !part.is_empty())
            .unwrap_or(path)
            .to_string(),
    }
}

/// How a method receiver refers to an instance, when its provenance is
/// unambiguous: `self`, a declared/typed name, `self.attr`, `var.attr`, or a
/// direct `Type::new(...)` constructor chain. None for opaque receivers.
pub(super) fn rust_receiver_identity(
    expr: &Expr,
    scope: &RustCallReceiverTypes,
    uses: &RustUseResolver,
    fns: &RustFunctions<'_>,
) -> Option<(String, SemanticValue)> {
    match expr {
        Expr::Try(t) => {
            let (label, mut receiver) = rust_receiver_identity(&t.expr, scope, uses, fns)?;
            receiver.evidence.ty = None;
            Some((label, receiver))
        }
        Expr::Paren(p) => rust_receiver_identity(&p.expr, scope, uses, fns),
        Expr::Reference(r) => rust_receiver_identity(&r.expr, scope, uses, fns),
        // A pass-through adapter keeps the receiver's identity
        // (`commit.clone().preprocess(..)`).
        Expr::MethodCall(m) if PEEL_METHODS.contains(&m.method.to_string().as_str()) => {
            let (label, mut receiver) = rust_receiver_identity(&m.receiver, scope, uses, fns)?;
            if peels_outer_receiver_type(&m.method.to_string()) {
                receiver.evidence.ty = None;
            }
            Some((label, receiver))
        }
        Expr::Path(p) => {
            let name = single_ident(&p.path)?;
            if name == "self" {
                return Some((
                    "self".to_string(),
                    SemanticValue::object(ObjectIdentity::Receiver),
                ));
            }
            if let Some(t) = scope.receiver_class_name(&name) {
                return Some((
                    t.clone(),
                    SemanticValue::object(ObjectIdentity::Class {
                        name: t.clone(),
                        constructor: Vec::new(),
                    })
                    .with_type(scope.receiver_type_of(&name).cloned()),
                ));
            }
            if let Some(ty) = scope.receiver_type_of(&name) {
                let label = receiver_type_label(ty);
                return Some((
                    label.clone(),
                    SemanticValue::object(ObjectIdentity::Class {
                        name: label,
                        constructor: Vec::new(),
                    })
                    .with_type(Some(ty.clone())),
                ));
            }
            if scope.command_receivers.contains(&name) {
                return Some((
                    "Command".to_string(),
                    SemanticValue::object(ObjectIdentity::Class {
                        name: "Command".to_string(),
                        constructor: Vec::new(),
                    })
                    .with_type(Some(TypeRef::External {
                        path: "std::process::Command".to_string(),
                    })),
                ));
            }
            if scope.params.contains(&name) {
                return Some((
                    name.clone(),
                    SemanticValue::object(ObjectIdentity::Parameter {
                        name,
                        fallback: None,
                    }),
                ));
            }
            Some((
                name.clone(),
                SemanticValue::object(ObjectIdentity::Local {
                    name,
                    fallback: None,
                }),
            ))
        }
        Expr::Field(f) => {
            let attr = match &f.member {
                syn::Member::Named(id) => id.to_string(),
                syn::Member::Unnamed(_) => return None,
            };
            match &*f.base {
                Expr::Path(p) => {
                    let base = single_ident(&p.path)?;
                    let receiver_type = if base == "self" {
                        scope.impl_type.as_ref().and_then(|class| {
                            fns.class_receiver_types
                                .get(class)
                                .and_then(|fields| fields.get(&attr))
                                .cloned()
                        })
                    } else {
                        scope.receiver_class_name(&base).and_then(|class| {
                            fns.class_receiver_types
                                .get(class)
                                .and_then(|fields| fields.get(&attr))
                                .cloned()
                        })
                    };
                    if base == "self" {
                        Some((
                            format!("self.{attr}"),
                            SemanticValue::object(ObjectIdentity::ReceiverProperty(attr))
                                .with_type(receiver_type),
                        ))
                    } else {
                        Some((
                            format!("{base}.{attr}"),
                            SemanticValue::object(ObjectIdentity::LocalProperty {
                                name: base,
                                property: attr,
                            })
                            .with_type(receiver_type),
                        ))
                    }
                }
                _ => None,
            }
        }
        // `Type::new(a, b).method(...)`: the receiver is a fresh instance.
        Expr::Call(c) => {
            let segs = path_segments(&c.func)?;
            if segs.len() < 2 || !is_associated_constructor(segs.last()?) {
                return None;
            }
            let type_path = &segs[..segs.len() - 1];
            let head = type_path.last()?;
            let t = if head == "Self" {
                scope.impl_type.clone()?
            } else if head.chars().next().is_some_and(char::is_uppercase) {
                head.clone()
            } else {
                return None;
            };
            let receiver_type =
                receiver_type_ref_from_path(type_path, uses, &scope.receiver_shadow_types);
            Some((
                t.clone(),
                SemanticValue::object(ObjectIdentity::Class {
                    name: t,
                    constructor: Vec::new(),
                })
                .with_type(receiver_type),
            ))
        }
        _ => None,
    }
}

/// Call arguments that carry a typed instance into the callee, by positional
/// index: `self`, typed names, `self.attr`, and direct constructors.
pub(super) fn rust_object_arguments(
    args: &[&Expr],
    scope: &RustCallReceiverTypes,
    uses: &RustUseResolver,
    fns: &RustFunctions<'_>,
) -> Vec<ValueArgument> {
    args.iter()
        .enumerate()
        .filter_map(|(index, a)| {
            let (_, instance) = rust_receiver_identity(a, scope, uses, fns)?;
            // A bare untyped Var argument carries no typing worth recording.
            if matches!(
                instance.as_object().map(|object| &object.identity),
                Some(ObjectIdentity::Local { name, .. }) if name == "?"
            ) {
                return None;
            }
            Some(ValueArgument {
                name: None,
                index,
                value: instance,
            })
        })
        .collect()
}
