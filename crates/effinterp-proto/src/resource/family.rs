use std::borrow::Cow;

use serde::{Deserialize, Serialize};

use super::{ResourceExpr, ResourceIdentity};

/// A resource family groups identities that share a namespace, e.g.
/// "filesystem" or "process". Families are open-ended strings so new domains
/// do not require a protocol revision.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ResourceFamily(pub Cow<'static, str>);

impl ResourceFamily {
    pub fn new(family: impl Into<String>) -> Self {
        Self(Cow::Owned(family.into()))
    }

    /// Find the effect domain for a recognized resource family name or selector token.
    pub fn domain(&self) -> Option<&'static str> {
        FAMILY_DOMAINS
            .iter()
            .find(|(_, _, names)| names.contains(&self.0.as_ref()))
            .map(|(domain, _, _)| *domain)
    }
}

/// Map an effect-domain name to the short family token used by selectors
/// (`filesystem` -> `fs`). One definition shared by every renderer.
pub fn selector_family(domain: &str) -> &'static str {
    FAMILY_DOMAINS
        .iter()
        .find(|(_, _, names)| names.contains(&domain))
        .map_or("other", |(_, token, _)| *token)
}

const FAMILY_DOMAINS: &[(&str, &str, &[&str])] = &[
    ("artifact", "artifact", &["artifact"]),
    ("filesystem", "fs", &["filesystem", "fs"]),
    ("process", "proc", &["process", "proc"]),
    ("environment", "env", &["environment", "env"]),
    ("network", "net", &["network", "net"]),
    ("database", "db", &["database", "db"]),
    ("container", "container", &["container"]),
    ("git", "git", &["git"]),
    ("cloud", "cloud", &["cloud"]),
    ("cloud", "obj", &["object", "obj"]),
    ("messaging", "topic", &["messaging", "topic"]),
    ("credential", "cred", &["credential", "cred"]),
    ("system", "sys", &["system", "sys"]),
    ("system", "svc", &["svc"]),
    ("system", "job", &["job"]),
    ("system", "vol", &["vol"]),
    ("system", "blk", &["blk"]),
    ("system", "host", &["host"]),
    ("system", "reg", &["reg"]),
];

/// Return the selector family token for the typed identity.
pub fn identity_family(identity: &ResourceIdentity) -> &'static str {
    match identity {
        ResourceIdentity::Artifact { .. } => "artifact",
        ResourceIdentity::FsPath { .. } | ResourceIdentity::UserHome { .. } => "fs",
        ResourceIdentity::EnvironmentVariable { .. } => "env",
        ResourceIdentity::GitRepository { .. } => "git",
        ResourceIdentity::Process { .. } => "proc",
        ResourceIdentity::NetworkEndpoint { .. } => "net",
        ResourceIdentity::Container { .. } | ResourceIdentity::KubernetesResource { .. } => {
            "container"
        }
        ResourceIdentity::DatabaseTable { .. } | ResourceIdentity::DatabaseSchema { .. } => "db",
        ResourceIdentity::ObjectStore { .. } => "obj",
        ResourceIdentity::CloudResource { .. } | ResourceIdentity::ManagedInfrastructure { .. } => {
            "cloud"
        }
        ResourceIdentity::MessageTopic { .. } => "topic",
        ResourceIdentity::ServiceUnit { .. } => "svc",
        ResourceIdentity::ScheduledJob { .. } => "job",
        ResourceIdentity::StorageVolume { .. } => "vol",
        ResourceIdentity::BlockDevice { .. } => "blk",
        ResourceIdentity::CredentialStore { .. } => "cred",
        ResourceIdentity::HostSystem { .. } => "host",
        ResourceIdentity::RegistryKey { .. } => "reg",
    }
}

/// Derive the effect domain carried by a typed resource expression. Untyped
/// symbolic leaves are ignored when a containing expression has one coherent
/// typed family; conflicting typed families have no single domain.
pub fn resource_domain(expr: &ResourceExpr) -> Option<&'static str> {
    match expr {
        ResourceExpr::Concrete { identity } => {
            ResourceFamily::new(identity_family(identity)).domain()
        }
        ResourceExpr::Property { base, .. } => resource_domain(base),
        ResourceExpr::Join { parts }
        | ResourceExpr::Union {
            alternatives: parts,
        } => {
            let mut domains = parts.iter().filter_map(resource_domain);
            let domain = domains.next()?;
            domains
                .all(|candidate| candidate == domain)
                .then_some(domain)
        }
        ResourceExpr::Pattern { pattern } => pattern.family().domain(),
        ResourceExpr::Unresolved { family } => family.domain(),
        ResourceExpr::Literal { .. }
        | ResourceExpr::Parameter { .. }
        | ResourceExpr::Environment { .. } => None,
    }
}
