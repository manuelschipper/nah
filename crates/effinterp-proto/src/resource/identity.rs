use serde::{Deserialize, Serialize};

use super::ResourceExpr;

/// Storage made visible inside a container. Bind mounts retain both resource
/// expressions so a symbolic host path is not confused with the container
/// path. Named volumes remain distinct from host paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ContainerStorage {
    BindMount {
        host_path: ResourceExpr,
        container_path: ResourceExpr,
        read_only: bool,
    },
    Volume {
        name: String,
        container_path: ResourceExpr,
    },
}

/// Namespace evidence distinguishes cluster scope from an unresolved namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case", deny_unknown_fields)]
pub enum KubernetesNamespace {
    Cluster,
    Namespaced { namespace: Box<ResourceExpr> },
    Unknown { namespace: Box<ResourceExpr> },
}

/// Remote artifact namespace, independent of the process executing publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactEcosystem {
    Oci,
    Npm,
    GithubRelease,
}

/// Whole-artifact scope is different from an unresolved version or tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ArtifactReference<T = ResourceExpr> {
    Version { value: T },
    Tag { value: T },
    Digest { value: T },
    Whole {},
}

impl<T> ArtifactReference<T> {
    /// Read the version, tag or digest value when the reference selects one.
    pub fn value(&self) -> Option<&T> {
        match self {
            Self::Version { value } | Self::Tag { value } | Self::Digest { value } => Some(value),
            Self::Whole {} => None,
        }
    }
    /// Edit the selected version, tag or digest without changing the reference kind.
    pub fn value_mut(&mut self) -> Option<&mut T> {
        match self {
            Self::Version { value } | Self::Tag { value } | Self::Digest { value } => Some(value),
            Self::Whole {} => None,
        }
    }
    /// Transform the reference value while preserving its kind and whole-artifact scope.
    pub fn map<U>(&self, f: impl FnOnce(&T) -> U) -> ArtifactReference<U> {
        match self {
            Self::Version { value } => ArtifactReference::Version { value: f(value) },
            Self::Tag { value } => ArtifactReference::Tag { value: f(value) },
            Self::Digest { value } => ArtifactReference::Digest { value: f(value) },
            Self::Whole {} => ArtifactReference::Whole {},
        }
    }
}

/// A root key of the Windows registry, as `reg.exe` abbreviates it (`HKCU`,
/// `HKLM`, `HKCR`, `HKU`, `HKCC`) and the registry API names it
/// (`HKEY_CURRENT_USER`, ...). Each hive is its own namespace: the same key
/// path under two hives names two keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RegistryHive {
    /// `HKEY_CURRENT_USER`: the invoking user's own settings.
    CurrentUser,
    /// `HKEY_LOCAL_MACHINE`: settings for every user of the machine.
    LocalMachine,
    /// `HKEY_CLASSES_ROOT`: the merged view of file associations and COM
    /// classes from the user's and the machine's `Software\Classes`.
    ClassesRoot,
    /// `HKEY_USERS`: every loaded user profile, keyed by SID.
    Users,
    /// `HKEY_CURRENT_CONFIG`: the current hardware profile.
    CurrentConfig,
}

impl RegistryHive {
    /// The abbreviation `reg.exe` prints and display renders (`HKCU`).
    pub fn abbreviation(self) -> &'static str {
        match self {
            Self::CurrentUser => "HKCU",
            Self::LocalMachine => "HKLM",
            Self::ClassesRoot => "HKCR",
            Self::Users => "HKU",
            Self::CurrentConfig => "HKCC",
        }
    }
}

/// A typed resource identity with explicit namespace uncertainty. Fields that
/// can remain symbolic use ResourceExpr rather than a rendered approximation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "family", rename_all = "snake_case", deny_unknown_fields)]
pub enum ResourceIdentity {
    Artifact {
        ecosystem: ArtifactEcosystem,
        endpoint: Box<ResourceExpr>,
        name: Box<ResourceExpr>,
        reference: Box<ArtifactReference>,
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
    /// A Windows registry key, or one value in it. The registry is a store of
    /// its own, not a filesystem: its keys are not files, path labels (home,
    /// project, protected folders) say nothing about them, and a key path
    /// read as a file path would be relative and land in the working
    /// directory. `key` is the path below the hive, its segments joined by
    /// `\` with no leading or trailing separator; empty names the hive's
    /// root. Key and value names compare case-insensitively, and the spelling
    /// the invocation used is kept. `value` names one value of the key, `""`
    /// being its unnamed default value; absent, the effect acts on the key
    /// itself (creating it, or deleting it with every key below it).
    RegistryKey {
        hive: RegistryHive,
        key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<String>,
    },
    FsPath {
        path: String,
    },
    /// The home directory the account database records for a named user, as
    /// shell `~name` expansion selects it.
    UserHome {
        user: String,
    },
    EnvironmentVariable {
        name: String,
    },
    /// A Git repository and, for path-scoped operations, a pathspec within it.
    /// At least one of `worktree` and `git_dir` must be present.
    GitRepository {
        #[serde(skip_serializing_if = "Option::is_none")]
        worktree: Option<Box<ResourceExpr>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        git_dir: Option<Box<ResourceExpr>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pathspec: Option<Box<ResourceExpr>>,
    },
    Process {
        executable: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        /// At most 64 entries after [`normalize_resource`](super::normalize_resource): a longer argv keeps
        /// its first 63 and ends with an unresolved `process` entry.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        argv: Vec<ResourceExpr>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cwd: Option<Box<ResourceExpr>>,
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
    /// A container instance, e.g. a `docker exec` target.
    Container {
        runtime: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        image: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        storage: Vec<ContainerStorage>,
    },
    /// Kubernetes API identity; a context label is evidence, not a cluster ID.
    KubernetesResource {
        api_group: String,
        kind: String,
        name: Box<ResourceExpr>,
        namespace: KubernetesNamespace,
        server: Box<ResourceExpr>,
        context: Box<ResourceExpr>,
    },
    /// A configuration address, never a physical provider object ID.
    ManagedInfrastructure {
        tool: String,
        configuration_root: Box<ResourceExpr>,
        workspace: Box<ResourceExpr>,
        resource_type: Option<String>,
        address: Option<String>,
        instance: Box<ResourceExpr>,
    },
    /// A database table. Enclosing scope (server, database, schema) is
    /// retained when known so `public.users` on server A is not confused
    /// with the same name elsewhere.
    DatabaseTable {
        #[serde(skip_serializing_if = "Option::is_none")]
        server: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        database: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        schema: Option<String>,
        table: String,
    },
    /// A database schema or the database itself, for schema-level DDL.
    DatabaseSchema {
        #[serde(skip_serializing_if = "Option::is_none")]
        server: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        database: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        schema: Option<String>,
    },
    /// An object-store object or bucket (S3, GCS, Azure Blob). `key` None
    /// means the whole bucket.
    ObjectStore {
        scope: Box<crate::ResourceScope>,
        #[serde(skip_serializing_if = "Option::is_none")]
        provider: Option<String>,
        bucket: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        key: Option<String>,
    },
    /// A cloud resource such as a compute instance or managed database:
    /// `service` (ec2, rds, compute, ...), `kind` (instance, db, ...), `id`.
    /// `id` None is one resource of that kind whose name the invocation does
    /// not state, such as a name read from a file or chosen at a prompt.
    CloudResource {
        scope: Box<crate::ResourceScope>,
        #[serde(skip_serializing_if = "Option::is_none")]
        provider: Option<String>,
        service: String,
        kind: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
    },
    /// A message queue or topic (Kafka topic, RabbitMQ queue, MQTT topic,
    /// Pub/Sub subject). `system` names the broker family when known.
    MessageTopic {
        scope: Box<crate::ResourceScope>,
        #[serde(skip_serializing_if = "Option::is_none")]
        system: Option<String>,
        name: String,
    },
}

impl ResourceIdentity {
    /// Infrastructure identity fields include the namespace expression when one is carried.
    pub fn infrastructure_values(&self) -> Vec<&ResourceExpr> {
        match self {
            Self::KubernetesResource {
                name,
                namespace,
                server,
                context,
                ..
            } => {
                let mut values = vec![name.as_ref(), server.as_ref(), context.as_ref()];
                if let KubernetesNamespace::Namespaced { namespace }
                | KubernetesNamespace::Unknown { namespace } = namespace
                {
                    values.push(namespace);
                }
                values
            }
            Self::ManagedInfrastructure {
                configuration_root,
                workspace,
                instance,
                ..
            } => vec![configuration_root, workspace, instance],
            _ => Vec::new(),
        }
    }

    /// Select the same infrastructure identity fields for in-place rewriting.
    pub fn infrastructure_values_mut(&mut self) -> Vec<&mut ResourceExpr> {
        match self {
            Self::KubernetesResource {
                name,
                namespace,
                server,
                context,
                ..
            } => {
                let mut values = vec![name.as_mut(), server.as_mut(), context.as_mut()];
                if let KubernetesNamespace::Namespaced { namespace }
                | KubernetesNamespace::Unknown { namespace } = namespace
                {
                    values.push(namespace);
                }
                values
            }
            Self::ManagedInfrastructure {
                configuration_root,
                workspace,
                instance,
                ..
            } => vec![configuration_root, workspace, instance],
            _ => Vec::new(),
        }
    }
}
