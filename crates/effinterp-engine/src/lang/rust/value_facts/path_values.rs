//! Rust path value recovery for standard Path and PathBuf receivers.

use crate::{SemanticValue, SemanticValueKind, TypeRef, canonical_rust_std_type};

/// Read a Rust path's literal text or known source spelling.
pub(in crate::lang::rust) fn rust_path_literal(value: &SemanticValue) -> Option<&str> {
    match &value.kind {
        SemanticValueKind::Literal(value) => Some(value),
        SemanticValueKind::Path {
            source: Some(value),
            ..
        } => Some(value),
        _ => None,
    }
}

pub(super) fn rust_path_value_is_trackable(value: &SemanticValue) -> bool {
    match &value.kind {
        SemanticValueKind::Literal(_)
        | SemanticValueKind::Path { .. }
        | SemanticValueKind::Environment(_)
        | SemanticValueKind::Parameter(_)
        | SemanticValueKind::Join(_) => true,
        SemanticValueKind::Alias { value, .. } => rust_path_value_is_trackable(value),
        SemanticValueKind::Union(values) => values.iter().all(rust_path_value_is_trackable),
        _ => false,
    }
}

pub(super) fn rust_path_constructor_type(resolved: &str) -> Option<TypeRef> {
    let (receiver, _) = resolved.rsplit_once("::")?;
    let path = canonical_rust_std_type(receiver)?;
    matches!(path.as_str(), "std::path::Path" | "std::path::PathBuf")
        .then_some(TypeRef::External { path })
}

/// Require standard Rust path type evidence for the receiver or every receiver alternative.
pub(super) fn rust_std_path_receiver(value: &SemanticValue) -> bool {
    if matches!(
        &value.evidence.ty,
        Some(TypeRef::External { path })
            if matches!(path.as_str(), "std::path::Path" | "std::path::PathBuf")
    ) {
        return true;
    }
    match &value.kind {
        SemanticValueKind::Alias { value, .. } | SemanticValueKind::Exception(value) => {
            rust_std_path_receiver(value)
        }
        SemanticValueKind::Union(values) => values.iter().all(rust_std_path_receiver),
        _ => false,
    }
}

pub(super) fn rust_path_join(value: &SemanticValue, part: &SemanticValue) -> SemanticValue {
    SemanticValue::new(SemanticValueKind::Join(vec![value.clone(), part.clone()]))
        .with_type(value.evidence.ty.clone())
}

pub(super) fn rust_path_parent(value: &SemanticValue) -> SemanticValue {
    let Some(path) = rust_path_literal(value) else {
        return SemanticValue::unresolved("filesystem");
    };
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() && path.starts_with('/') {
        return SemanticValue::literal("/").with_type(value.evidence.ty.clone());
    }
    let Some((parent, _)) = trimmed.rsplit_once('/') else {
        return SemanticValue::unresolved("filesystem");
    };
    let parent = if parent.is_empty() && path.starts_with('/') {
        "/"
    } else {
        parent
    };
    if parent.is_empty() {
        SemanticValue::unresolved("filesystem")
    } else {
        SemanticValue::literal(parent).with_type(value.evidence.ty.clone())
    }
}

pub(super) fn rust_path_with_extension(
    value: &SemanticValue,
    extension: &SemanticValue,
) -> SemanticValue {
    let (Some(path), Some(extension)) = (rust_path_literal(value), rust_path_literal(extension))
    else {
        return SemanticValue::unresolved("filesystem");
    };
    SemanticValue::literal(
        std::path::Path::new(path)
            .with_extension(extension)
            .to_string_lossy()
            .into_owned(),
    )
    .with_type(value.evidence.ty.clone())
}

pub(super) fn rust_path_with_file_name(
    value: &SemanticValue,
    name: &SemanticValue,
) -> SemanticValue {
    let (Some(path), Some(name)) = (rust_path_literal(value), rust_path_literal(name)) else {
        return SemanticValue::unresolved("filesystem");
    };
    SemanticValue::literal(
        std::path::Path::new(path)
            .with_file_name(name)
            .to_string_lossy()
            .into_owned(),
    )
    .with_type(value.evidence.ty.clone())
}
