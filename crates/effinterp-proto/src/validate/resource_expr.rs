use super::ValidationError;
use crate::resource::{ContainerStorage, ResourceExpr, ResourceIdentity};

/// Resource expression structure includes joins, unions, and patterns nested in identity fields.
pub(super) fn validate_resource_expr_structure(
    effect: usize,
    expr: &ResourceExpr,
    errors: &mut Vec<ValidationError>,
) {
    if let ResourceExpr::Concrete { identity } = expr {
        for value in identity.infrastructure_values() {
            validate_resource_expr_structure(effect, value, errors);
        }
        if let Some(scope) = identity.scope() {
            for value in scope.values() {
                validate_resource_expr_structure(effect, value, errors);
            }
        }
    }
    match expr {
        ResourceExpr::Concrete { identity } => match identity {
            ResourceIdentity::Artifact {
                endpoint,
                name,
                reference,
                ..
            } => {
                for resource in [endpoint.as_ref(), name.as_ref()]
                    .into_iter()
                    .chain(reference.value())
                {
                    validate_resource_expr_structure(effect, resource, errors);
                }
            }
            ResourceIdentity::Process { argv, cwd, .. } => {
                for arg in argv {
                    validate_resource_expr_structure(effect, arg, errors);
                }
                if let Some(cwd) = cwd {
                    validate_resource_expr_structure(effect, cwd, errors);
                }
            }
            ResourceIdentity::Container { storage, .. } => {
                for storage in storage {
                    match storage {
                        ContainerStorage::BindMount {
                            host_path,
                            container_path,
                            ..
                        } => {
                            validate_resource_expr_structure(effect, host_path, errors);
                            validate_resource_expr_structure(effect, container_path, errors);
                        }
                        ContainerStorage::Volume { container_path, .. } => {
                            validate_resource_expr_structure(effect, container_path, errors)
                        }
                    }
                }
            }
            ResourceIdentity::GitRepository {
                worktree,
                git_dir,
                pathspec,
            } => {
                for resource in worktree.iter().chain(git_dir).chain(pathspec) {
                    validate_resource_expr_structure(effect, resource, errors);
                }
            }
            _ => {}
        },
        ResourceExpr::Literal { .. }
        | ResourceExpr::Parameter { .. }
        | ResourceExpr::Environment { .. }
        | ResourceExpr::Unresolved { .. } => {}
        ResourceExpr::Property { base, .. } => {
            validate_resource_expr_structure(effect, base, errors)
        }
        ResourceExpr::Join { parts }
        | ResourceExpr::Union {
            alternatives: parts,
        } => {
            if parts.is_empty() {
                errors.push(ValidationError::EmptyResourceParts { effect });
            }
            for part in parts {
                validate_resource_expr_structure(effect, part, errors);
            }
        }
        ResourceExpr::Pattern { pattern } => {
            if pattern.is_empty() {
                errors.push(ValidationError::EmptyPattern { effect });
            } else if pattern.validate().is_err() {
                errors.push(ValidationError::InvalidPattern { effect });
            }
            if let crate::ResourcePattern::Process { argv_prefix, .. } = pattern {
                for arg in argv_prefix {
                    validate_resource_expr_structure(effect, arg, errors);
                }
            }
        }
    }
}
