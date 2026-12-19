use super::ValidationError;
use super::resource_expr::validate_resource_expr_structure;
use super::resource_identity::resource_has_invalid_identity_fields;
use crate::effect::Operation;
use crate::resource::{ResourceExpr, ResourceIdentity, resource_domain};

/// Effect resource validation reports structural and identity errors before
/// operation-family mismatches. The engine uses this order during effect emission.
pub fn validate_effect_resource(
    effect: usize,
    operation: &Operation,
    resource: &ResourceExpr,
    errors: &mut Vec<ValidationError>,
) {
    validate_resource_expr_structure(effect, resource, errors);
    if resource_has_invalid_identity_fields(resource) {
        errors.push(ValidationError::EmptyResourceIdentity { effect });
    }
    if let Some(identity) = incompatible_resource(operation, resource) {
        errors.push(ValidationError::IncompatibleResourceFamily {
            effect,
            operation: operation.0.clone(),
            identity,
        });
    }
}

fn identity_matches_operation(op: &Operation, identity: &ResourceIdentity) -> bool {
    if op.spec().is_some() {
        match identity {
            ResourceIdentity::KubernetesResource { .. }
                if !op.as_str().starts_with("container.resource.") =>
            {
                return false;
            }
            ResourceIdentity::Container { .. }
                if op.as_str().starts_with("container.resource.") =>
            {
                return false;
            }
            _ => {}
        }
    }
    op.spec().is_none_or(|spec| {
        spec.families
            .iter()
            .any(|family| family.0 == crate::identity_family(identity))
    })
}

fn git_filesystem_expr_is_compatible(expr: &ResourceExpr) -> bool {
    match expr {
        ResourceExpr::Concrete { identity } => matches!(identity, ResourceIdentity::FsPath { .. }),
        ResourceExpr::Pattern { pattern } => pattern.domain() == "filesystem",
        ResourceExpr::Unresolved { family } => family.domain() == Some("filesystem"),
        ResourceExpr::Literal { .. }
        | ResourceExpr::Parameter { .. }
        | ResourceExpr::Environment { .. } => true,
        ResourceExpr::Property { base, .. } => git_filesystem_expr_is_compatible(base),
        ResourceExpr::Join { parts }
        | ResourceExpr::Union {
            alternatives: parts,
        } => !parts.is_empty() && parts.iter().all(git_filesystem_expr_is_compatible),
    }
}

fn symbolic_child_is_compatible(op: &Operation, expr: &ResourceExpr) -> bool {
    match expr {
        ResourceExpr::Concrete { identity } => identity_matches_operation(op, identity),
        ResourceExpr::Pattern { pattern } => op
            .spec()
            .is_none_or(|spec| spec.accepts_family(&pattern.family())),
        ResourceExpr::Unresolved { family } => match resource_domain(expr) {
            Some(_) => op.spec().is_none_or(|spec| spec.accepts_family(family)),
            None => matches!(
                family.0.as_ref(),
                "other" | "value" | "unknown" | "object" | "callable" | "collection"
            ),
        },
        ResourceExpr::Literal { .. }
        | ResourceExpr::Parameter { .. }
        | ResourceExpr::Environment { .. } => true,
        ResourceExpr::Property { base, .. } => symbolic_child_is_compatible(op, base),
        ResourceExpr::Join { parts }
        | ResourceExpr::Union {
            alternatives: parts,
        } => {
            !parts.is_empty()
                && parts
                    .iter()
                    .all(|part| symbolic_child_is_compatible(op, part))
        }
    }
}

fn root_resource_is_compatible(op: &Operation, expr: &ResourceExpr) -> bool {
    let domain = op.domain();
    match expr {
        ResourceExpr::Concrete { identity } => {
            identity_matches_operation(op, identity)
                && match identity {
                    ResourceIdentity::GitRepository {
                        worktree,
                        git_dir,
                        pathspec,
                    } => worktree
                        .iter()
                        .chain(git_dir)
                        .chain(pathspec)
                        .all(|expr| git_filesystem_expr_is_compatible(expr)),
                    _ => true,
                }
        }
        ResourceExpr::Pattern { pattern } => op
            .spec()
            .is_none_or(|spec| spec.accepts_family(&pattern.family())),
        ResourceExpr::Unresolved { family } => {
            op.spec().is_none_or(|spec| spec.accepts_family(family))
        }
        ResourceExpr::Union { alternatives } => {
            !alternatives.is_empty()
                && alternatives
                    .iter()
                    .all(|alternative| root_resource_is_compatible(op, alternative))
        }
        ResourceExpr::Literal { .. }
        | ResourceExpr::Parameter { .. }
        | ResourceExpr::Environment { .. }
            if !matches!(domain, "environment" | "git") =>
        {
            true
        }
        ResourceExpr::Property { base, .. } if !matches!(domain, "environment" | "git") => {
            symbolic_child_is_compatible(op, base)
        }
        ResourceExpr::Join { parts } if !matches!(domain, "environment" | "git") => {
            !parts.is_empty()
                && parts
                    .iter()
                    .all(|part| symbolic_child_is_compatible(op, part))
        }
        _ => false,
    }
}

/// Names the root expression when it or one of its typed children is incompatible.
fn incompatible_resource(op: &Operation, expr: &ResourceExpr) -> Option<&'static str> {
    if op.spec().is_none() || root_resource_is_compatible(op, expr) {
        return None;
    }
    match expr {
        ResourceExpr::Concrete { identity } => Some(identity_name(identity)),
        ResourceExpr::Pattern { .. } => Some("pattern"),
        ResourceExpr::Unresolved { .. } => Some("unresolved"),
        ResourceExpr::Union { .. } => Some("union"),
        ResourceExpr::Literal { .. } => Some("literal"),
        ResourceExpr::Parameter { .. } => Some("parameter"),
        ResourceExpr::Environment { .. } => Some("environment-value"),
        ResourceExpr::Property { .. } => Some("property"),
        ResourceExpr::Join { .. } => Some("join"),
    }
}

fn identity_name(identity: &ResourceIdentity) -> &'static str {
    match identity {
        ResourceIdentity::KubernetesResource { .. } => "kubernetes-resource",
        ResourceIdentity::ManagedInfrastructure { .. } => "managed-infrastructure",
        ResourceIdentity::FsPath { .. } => "filesystem-path",
        ResourceIdentity::UserHome { .. } => "user-home",
        ResourceIdentity::EnvironmentVariable { .. } => "environment-variable",
        ResourceIdentity::Artifact { .. } => "artifact",
        ResourceIdentity::GitRepository { .. } => "git-repository",
        ResourceIdentity::Process { .. } => "process",
        ResourceIdentity::NetworkEndpoint { .. } => "network-endpoint",
        ResourceIdentity::Container { .. } => "container",
        ResourceIdentity::DatabaseTable { .. } => "database-table",
        ResourceIdentity::DatabaseSchema { .. } => "database-schema",
        ResourceIdentity::ObjectStore { .. } => "object-store",
        ResourceIdentity::CloudResource { .. } => "cloud-resource",
        ResourceIdentity::MessageTopic { .. } => "message-topic",
        ResourceIdentity::ServiceUnit { .. } => "service-unit",
        ResourceIdentity::ScheduledJob { .. } => "scheduled-job",
        ResourceIdentity::StorageVolume { .. } => "storage-volume",
        ResourceIdentity::BlockDevice { .. } => "block-device",
        ResourceIdentity::CredentialStore { .. } => "credential-store",
        ResourceIdentity::HostSystem { .. } => "host-system",
        ResourceIdentity::RegistryKey { .. } => "registry-key",
    }
}
