use super::literal_digest::{check_redacted_digest, redacted_literal_digest};
use super::{
    RedactedContainerStorage, RedactedResourceScope, RedactedValidationError, ResourceShape,
};
use crate::{
    ArtifactEcosystem, ArtifactReference, KubernetesNamespace, RegistryHive, ResourceIdentity,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case", deny_unknown_fields)]
pub enum RedactedKubernetesNamespace {
    Cluster,
    Namespaced { namespace: Box<ResourceShape> },
    Unknown { namespace: Box<ResourceShape> },
}

/// Concrete resource identities keep their family and digest literals field by field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "family", rename_all = "snake_case", deny_unknown_fields)]
pub enum ResourceShapeIdentity {
    Artifact {
        ecosystem: ArtifactEcosystem,
        endpoint: Box<ResourceShape>,
        name: Box<ResourceShape>,
        reference: Box<ArtifactReference<ResourceShape>>,
    },
    ServiceUnit {
        manager: String,
        name: String,
    },
    ScheduledJob {
        scheduler: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        owner: Option<String>,
    },
    StorageVolume {
        manager: String,
        name: String,
    },
    BlockDevice {
        device: String,
    },
    CredentialStore {
        provider: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        store: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<String>,
    },
    HostSystem {},
    /// The hive stays; key and value names are digested like any literal.
    RegistryKey {
        hive: RegistryHive,
        key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<String>,
    },
    FsPath {
        digest: String,
    },
    UserHome {
        digest: String,
    },
    EnvironmentVariable {
        name: String,
    },

    GitRepository {
        #[serde(skip_serializing_if = "Option::is_none")]
        worktree: Option<Box<ResourceShape>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        git_dir: Option<Box<ResourceShape>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pathspec: Option<Box<ResourceShape>>,
    },
    Process {
        executable: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        argv: Vec<ResourceShape>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cwd: Option<Box<ResourceShape>>,
    },
    NetworkEndpoint {
        host: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        scheme: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<String>,
    },

    Container {
        runtime: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        image: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        storage: Vec<RedactedContainerStorage>,
    },

    KubernetesResource {
        api_group: String,
        kind: String,
        name: Box<ResourceShape>,
        namespace: RedactedKubernetesNamespace,
        server: Box<ResourceShape>,
        context: Box<ResourceShape>,
    },
    ManagedInfrastructure {
        tool: String,
        configuration_root: Box<ResourceShape>,
        workspace: Box<ResourceShape>,
        resource_type: Option<String>,
        address: Option<String>,
        instance: Box<ResourceShape>,
    },
    DatabaseTable {
        #[serde(skip_serializing_if = "Option::is_none")]
        server: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        database: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        schema: Option<String>,
        table: String,
    },

    DatabaseSchema {
        #[serde(skip_serializing_if = "Option::is_none")]
        server: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        database: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        schema: Option<String>,
    },

    ObjectStore {
        scope: Box<RedactedResourceScope>,
        #[serde(skip_serializing_if = "Option::is_none")]
        provider: Option<String>,
        bucket: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        key: Option<String>,
    },

    CloudResource {
        scope: Box<RedactedResourceScope>,
        #[serde(skip_serializing_if = "Option::is_none")]
        provider: Option<String>,
        service: String,
        kind: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
    },

    MessageTopic {
        scope: Box<RedactedResourceScope>,
        #[serde(skip_serializing_if = "Option::is_none")]
        system: Option<String>,
        name: String,
    },
}

impl ResourceShapeIdentity {
    pub(super) fn from(value: &ResourceIdentity) -> Self {
        match value {
            ResourceIdentity::Artifact {
                ecosystem,
                endpoint,
                name,
                reference,
            } => Self::Artifact {
                ecosystem: *ecosystem,
                endpoint: Box::new(ResourceShape::from(endpoint.as_ref())),
                name: Box::new(ResourceShape::from(name.as_ref())),
                reference: Box::new(reference.as_ref().map(ResourceShape::from)),
            },
            ResourceIdentity::ServiceUnit { manager, name } => Self::ServiceUnit {
                manager: manager.clone(),
                name: redacted_literal_digest(name),
            },
            ResourceIdentity::RegistryKey { hive, key, value } => Self::RegistryKey {
                hive: *hive,
                key: redacted_literal_digest(key),
                value: value.as_ref().map(|value| redacted_literal_digest(value)),
            },
            ResourceIdentity::ScheduledJob { scheduler, owner } => Self::ScheduledJob {
                scheduler: scheduler.clone(),
                owner: owner.as_ref().map(|value| redacted_literal_digest(value)),
            },
            ResourceIdentity::StorageVolume { manager, name } => Self::StorageVolume {
                manager: manager.clone(),
                name: redacted_literal_digest(name),
            },
            ResourceIdentity::BlockDevice { device } => Self::BlockDevice {
                device: redacted_literal_digest(device),
            },
            ResourceIdentity::CredentialStore {
                provider,
                store,
                path,
            } => Self::CredentialStore {
                provider: provider.clone(),
                store: store.as_ref().map(|value| redacted_literal_digest(value)),
                path: path.as_ref().map(|value| redacted_literal_digest(value)),
            },
            ResourceIdentity::HostSystem {} => Self::HostSystem {},
            ResourceIdentity::FsPath { path } => Self::FsPath {
                digest: redacted_literal_digest(path),
            },
            ResourceIdentity::UserHome { user } => Self::UserHome {
                digest: redacted_literal_digest(user),
            },
            ResourceIdentity::EnvironmentVariable { name } => {
                Self::EnvironmentVariable { name: name.clone() }
            }
            ResourceIdentity::GitRepository {
                worktree,
                git_dir,
                pathspec,
            } => Self::GitRepository {
                worktree: worktree
                    .as_ref()
                    .map(|value| Box::new(ResourceShape::from(value.as_ref()))),
                git_dir: git_dir
                    .as_ref()
                    .map(|value| Box::new(ResourceShape::from(value.as_ref()))),
                pathspec: pathspec
                    .as_ref()
                    .map(|value| Box::new(ResourceShape::from(value.as_ref()))),
            },
            ResourceIdentity::Process {
                executable,
                path,
                argv,
                cwd,
            } => Self::Process {
                executable: executable.rsplit('/').next().unwrap_or("").to_string(),
                path: path.as_ref().map(|value| redacted_literal_digest(value)),
                argv: argv.iter().map(ResourceShape::from).collect(),
                cwd: cwd
                    .as_ref()
                    .map(|value| Box::new(ResourceShape::from(value.as_ref()))),
            },
            ResourceIdentity::NetworkEndpoint {
                host,
                scheme,
                port,
                path,
            } => Self::NetworkEndpoint {
                host: redacted_literal_digest(host),
                scheme: scheme.clone(),
                port: port.as_ref().map(|value| *value),
                path: path.as_ref().map(|value| redacted_literal_digest(value)),
            },
            ResourceIdentity::Container {
                runtime,
                name,
                image,
                storage,
            } => Self::Container {
                runtime: runtime.clone(),
                name: name.as_ref().map(|value| redacted_literal_digest(value)),
                image: image.as_ref().map(|value| redacted_literal_digest(value)),
                storage: storage.iter().map(RedactedContainerStorage::from).collect(),
            },
            ResourceIdentity::KubernetesResource {
                api_group,
                kind,
                name,
                namespace,
                server,
                context,
            } => Self::KubernetesResource {
                api_group: api_group.clone(),
                kind: kind.clone(),
                name: Box::new(ResourceShape::from(name.as_ref())),
                namespace: match namespace {
                    KubernetesNamespace::Cluster => RedactedKubernetesNamespace::Cluster,
                    KubernetesNamespace::Namespaced { namespace } => {
                        RedactedKubernetesNamespace::Namespaced {
                            namespace: Box::new(ResourceShape::from(namespace.as_ref())),
                        }
                    }
                    KubernetesNamespace::Unknown { namespace } => {
                        RedactedKubernetesNamespace::Unknown {
                            namespace: Box::new(ResourceShape::from(namespace.as_ref())),
                        }
                    }
                },
                server: Box::new(ResourceShape::from(server.as_ref())),
                context: Box::new(ResourceShape::from(context.as_ref())),
            },
            ResourceIdentity::ManagedInfrastructure {
                tool,
                configuration_root,
                workspace,
                resource_type,
                address,
                instance,
            } => Self::ManagedInfrastructure {
                tool: tool.clone(),
                configuration_root: Box::new(ResourceShape::from(configuration_root.as_ref())),
                workspace: Box::new(ResourceShape::from(workspace.as_ref())),
                resource_type: resource_type.clone(),
                address: address.as_ref().map(|value| redacted_literal_digest(value)),
                instance: Box::new(ResourceShape::from(instance.as_ref())),
            },
            ResourceIdentity::DatabaseTable {
                server,
                database,
                schema,
                table,
            } => Self::DatabaseTable {
                server: server.as_ref().map(|value| redacted_literal_digest(value)),
                database: database
                    .as_ref()
                    .map(|value| redacted_literal_digest(value)),
                schema: schema.as_ref().map(|value| redacted_literal_digest(value)),
                table: redacted_literal_digest(table),
            },
            ResourceIdentity::DatabaseSchema {
                server,
                database,
                schema,
            } => Self::DatabaseSchema {
                server: server.as_ref().map(|value| redacted_literal_digest(value)),
                database: database
                    .as_ref()
                    .map(|value| redacted_literal_digest(value)),
                schema: schema.as_ref().map(|value| redacted_literal_digest(value)),
            },
            ResourceIdentity::ObjectStore {
                scope,
                provider,
                bucket,
                key,
            } => Self::ObjectStore {
                scope: Box::new(RedactedResourceScope::from(scope.as_ref())),
                provider: provider.clone(),
                bucket: redacted_literal_digest(bucket),
                key: key.as_ref().map(|value| redacted_literal_digest(value)),
            },
            ResourceIdentity::CloudResource {
                scope,
                provider,
                service,
                kind,
                id,
            } => Self::CloudResource {
                scope: Box::new(RedactedResourceScope::from(scope.as_ref())),
                provider: provider.clone(),
                service: service.clone(),
                kind: kind.clone(),
                id: id.as_ref().map(|value| redacted_literal_digest(value)),
            },
            ResourceIdentity::MessageTopic {
                scope,
                system,
                name,
            } => Self::MessageTopic {
                scope: Box::new(RedactedResourceScope::from(scope.as_ref())),
                system: system.clone(),
                name: redacted_literal_digest(name),
            },
        }
    }
}

impl ResourceShapeIdentity {
    pub(super) fn check_digests(&self, errors: &mut Vec<RedactedValidationError>) {
        match self {
            Self::Artifact {
                endpoint,
                name,
                reference,
                ..
            } => {
                endpoint.as_ref().check_digests(errors);
                name.as_ref().check_digests(errors);
                if let Some(value) = reference.as_ref().value() {
                    value.check_digests(errors);
                }
            }
            Self::KubernetesResource {
                name,
                namespace,
                server,
                context,
                ..
            } => {
                name.check_digests(errors);
                server.check_digests(errors);
                context.check_digests(errors);
                match namespace {
                    RedactedKubernetesNamespace::Cluster => {}
                    RedactedKubernetesNamespace::Namespaced { namespace }
                    | RedactedKubernetesNamespace::Unknown { namespace } => {
                        namespace.check_digests(errors)
                    }
                }
            }
            Self::ManagedInfrastructure {
                configuration_root,
                workspace,
                address,
                instance,
                ..
            } => {
                configuration_root.check_digests(errors);
                workspace.check_digests(errors);
                instance.check_digests(errors);
                if let Some(address) = address {
                    check_redacted_digest(address, 16, errors);
                }
            }
            Self::ServiceUnit { name, .. } => {
                check_redacted_digest(name, 16, errors);
            }
            Self::RegistryKey { key, value, .. } => {
                check_redacted_digest(key, 16, errors);
                if let Some(value) = value {
                    check_redacted_digest(value, 16, errors);
                }
            }
            Self::ScheduledJob { owner, .. } => {
                if let Some(value) = owner {
                    check_redacted_digest(value, 16, errors);
                }
            }
            Self::StorageVolume { name, .. } => {
                check_redacted_digest(name, 16, errors);
            }
            Self::BlockDevice { device, .. } => {
                check_redacted_digest(device, 16, errors);
            }
            Self::CredentialStore { store, path, .. } => {
                if let Some(value) = store {
                    check_redacted_digest(value, 16, errors);
                }
                if let Some(value) = path {
                    check_redacted_digest(value, 16, errors);
                }
            }
            Self::HostSystem { .. } => {}
            Self::FsPath { digest, .. } | Self::UserHome { digest } => {
                check_redacted_digest(digest, 16, errors);
            }
            Self::EnvironmentVariable { .. } => {}
            Self::GitRepository {
                worktree,
                git_dir,
                pathspec,
                ..
            } => {
                if let Some(value) = worktree {
                    value.as_ref().check_digests(errors);
                }
                if let Some(value) = git_dir {
                    value.as_ref().check_digests(errors);
                }
                if let Some(value) = pathspec {
                    value.as_ref().check_digests(errors);
                }
            }
            Self::Process {
                path, argv, cwd, ..
            } => {
                if let Some(value) = path {
                    check_redacted_digest(value, 16, errors);
                }
                for value in argv {
                    value.check_digests(errors);
                }
                if let Some(value) = cwd {
                    value.as_ref().check_digests(errors);
                }
            }
            Self::NetworkEndpoint { host, path, .. } => {
                check_redacted_digest(host, 16, errors);
                if let Some(value) = path {
                    check_redacted_digest(value, 16, errors);
                }
            }
            Self::Container {
                name,
                image,
                storage,
                ..
            } => {
                if let Some(value) = name {
                    check_redacted_digest(value, 16, errors);
                }
                if let Some(value) = image {
                    check_redacted_digest(value, 16, errors);
                }
                for value in storage {
                    value.check_digests(errors);
                }
            }
            Self::DatabaseTable {
                server,
                database,
                schema,
                table,
                ..
            } => {
                if let Some(value) = server {
                    check_redacted_digest(value, 16, errors);
                }
                if let Some(value) = database {
                    check_redacted_digest(value, 16, errors);
                }
                if let Some(value) = schema {
                    check_redacted_digest(value, 16, errors);
                }
                check_redacted_digest(table, 16, errors);
            }
            Self::DatabaseSchema {
                server,
                database,
                schema,
                ..
            } => {
                if let Some(value) = server {
                    check_redacted_digest(value, 16, errors);
                }
                if let Some(value) = database {
                    check_redacted_digest(value, 16, errors);
                }
                if let Some(value) = schema {
                    check_redacted_digest(value, 16, errors);
                }
            }
            Self::ObjectStore {
                scope, bucket, key, ..
            } => {
                scope.as_ref().check_digests(errors);
                check_redacted_digest(bucket, 16, errors);
                if let Some(value) = key {
                    check_redacted_digest(value, 16, errors);
                }
            }
            Self::CloudResource { scope, id, .. } => {
                scope.as_ref().check_digests(errors);
                if let Some(value) = id {
                    check_redacted_digest(value, 16, errors);
                }
            }
            Self::MessageTopic { scope, name, .. } => {
                scope.as_ref().check_digests(errors);
                check_redacted_digest(name, 16, errors);
            }
        }
    }
}
