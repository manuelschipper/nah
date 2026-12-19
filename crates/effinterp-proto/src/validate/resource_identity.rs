use super::resource_expr::validate_resource_expr_structure;
use crate::resource::{ContainerStorage, ResourceExpr, ResourceIdentity};

fn identity_fields_are_invalid(identity: &ResourceIdentity) -> bool {
    if !crate::resource_scope::valid_resource_scope(identity, false) {
        return true;
    }
    if identity
        .infrastructure_values()
        .into_iter()
        .any(resource_has_invalid_identity_fields)
    {
        return true;
    }
    match identity {
        ResourceIdentity::KubernetesResource { kind, name, .. } => {
            kind.is_empty()
                || matches!(name.as_ref(), ResourceExpr::Literal { value } if value.is_empty())
        }
        ResourceIdentity::ManagedInfrastructure {
            tool,
            resource_type,
            address,
            ..
        } => {
            !matches!(tool.as_str(), "terraform" | "tofu")
                || resource_type.as_ref().is_some_and(String::is_empty)
                || address.as_ref().is_some_and(String::is_empty)
                || resource_type.is_some() != address.is_some()
        }
        ResourceIdentity::Artifact {
            endpoint,
            name,
            reference,
            ..
        } => [endpoint.as_ref(), name.as_ref()]
            .into_iter()
            .chain(reference.value())
            .any(|value| !artifact_field_is_valid(value)),
        ResourceIdentity::FsPath { path } => path.is_empty(),
        ResourceIdentity::UserHome { user } => user.is_empty(),
        ResourceIdentity::EnvironmentVariable { name } => name.is_empty(),
        ResourceIdentity::GitRepository {
            worktree,
            git_dir,
            pathspec,
        } => {
            worktree.is_none() && git_dir.is_none()
                || worktree
                    .iter()
                    .chain(git_dir)
                    .chain(pathspec)
                    .any(|expr| resource_has_invalid_identity_fields(expr))
        }
        ResourceIdentity::Process { executable, .. } => executable.is_empty(),
        ResourceIdentity::NetworkEndpoint { host, .. } => host.is_empty(),
        ResourceIdentity::Container {
            runtime,
            name,
            image,
            ..
        } => {
            runtime.is_empty()
                || name.is_none() && image.is_none()
                || container_storage_has_invalid_identity_fields(identity)
        }
        ResourceIdentity::DatabaseTable { table, .. } => table.is_empty(),
        ResourceIdentity::DatabaseSchema {
            server,
            database,
            schema,
        } => server.is_none() && database.is_none() && schema.is_none(),
        ResourceIdentity::ObjectStore { bucket, .. } => bucket.is_empty(),
        ResourceIdentity::CloudResource {
            service, kind, id, ..
        } => service.is_empty() || kind.is_empty() || id.as_ref().is_some_and(String::is_empty),
        ResourceIdentity::MessageTopic { name, .. } => name.is_empty(),
        ResourceIdentity::ServiceUnit { manager, name }
        | ResourceIdentity::StorageVolume { manager, name } => {
            manager.is_empty() || name.is_empty()
        }
        ResourceIdentity::ScheduledJob { scheduler, .. } => scheduler.is_empty(),
        ResourceIdentity::BlockDevice { device } => device.is_empty(),
        ResourceIdentity::CredentialStore { provider, .. } => provider.is_empty(),
        ResourceIdentity::HostSystem {} => false,
        // Every key segment is a name: no empty segment, so no leading,
        // trailing or doubled separator. An empty key is the hive's root.
        ResourceIdentity::RegistryKey { key, .. } => {
            !key.is_empty() && key.split('\\').any(str::is_empty)
        }
    }
}

fn artifact_field_is_valid(value: &ResourceExpr) -> bool {
    match value {
        ResourceExpr::Concrete { .. } => false,
        ResourceExpr::Literal { value } => !value.is_empty(),
        ResourceExpr::Parameter { name } | ResourceExpr::Environment { name } => !name.is_empty(),
        ResourceExpr::Pattern {
            pattern: crate::ResourcePattern::ArtifactField { glob },
        } => !glob.is_empty(),
        ResourceExpr::Pattern { .. } => false,
        ResourceExpr::Unresolved { family } => {
            family.domain() == Some("artifact") || matches!(family.0.as_ref(), "value" | "unknown")
        }
        ResourceExpr::Property { base, name } => !name.is_empty() && artifact_field_is_valid(base),
        ResourceExpr::Join { parts }
        | ResourceExpr::Union {
            alternatives: parts,
        } => !parts.is_empty() && parts.iter().all(artifact_field_is_valid),
    }
}

fn container_storage_has_invalid_identity_fields(identity: &ResourceIdentity) -> bool {
    let ResourceIdentity::Container { storage, .. } = identity else {
        return false;
    };
    storage.iter().any(|storage| match storage {
        ContainerStorage::BindMount {
            host_path,
            container_path,
            ..
        } => {
            resource_has_invalid_identity_fields(host_path)
                || resource_has_invalid_identity_fields(container_path)
        }
        ContainerStorage::Volume {
            name,
            container_path,
        } => name.is_empty() || resource_has_invalid_identity_fields(container_path),
    })
}

/// Checks concrete resource identity fields throughout the resource expression.
pub(super) fn resource_has_invalid_identity_fields(expr: &ResourceExpr) -> bool {
    match expr {
        ResourceExpr::Concrete { identity } => identity_fields_are_invalid(identity),
        ResourceExpr::Property { base, .. } => resource_has_invalid_identity_fields(base),
        ResourceExpr::Join { parts }
        | ResourceExpr::Union {
            alternatives: parts,
        } => parts.iter().any(resource_has_invalid_identity_fields),
        _ => false,
    }
}

/// Selector identity validation allows explicit scope wildcards and checks the remaining identity fields.
pub fn selector_identity_is_valid(identity: &ResourceIdentity) -> bool {
    if !crate::resource_scope::valid_resource_scope(identity, true) {
        return false;
    }
    let mut identity = identity.clone();
    if let Some(scope) = identity.scope_mut() {
        let unknowns = crate::ResourceScope::<ResourceExpr>::new(scope.kind);
        for (dimension, value) in &mut scope.identity {
            if matches!(value, crate::ScopeValue::Any) {
                *value = unknowns.identity[dimension].clone();
            }
        }
        for value in scope.values() {
            let mut errors = Vec::new();
            validate_resource_expr_structure(0, value, &mut errors);
            if !errors.is_empty() || resource_has_invalid_identity_fields(value) {
                return false;
            }
        }
    }
    for value in identity.infrastructure_values() {
        let mut errors = Vec::new();
        validate_resource_expr_structure(0, value, &mut errors);
        if !errors.is_empty() || resource_has_invalid_identity_fields(value) {
            return false;
        }
    }
    !identity_fields_are_invalid(&identity)
}
