use super::{
    ArtifactEcosystem, ArtifactReference, ResourceExpr, ResourceIdentity, selector_family,
};

/// Stable display text. Concrete output uses the selector dialect, while
/// symbolic nodes remain visibly symbolic.
pub fn display_resource(expr: &ResourceExpr) -> String {
    display_resource_inner(expr, false)
}

/// Human display includes namespace uncertainty and labels access evidence separately.
pub fn display_resource_with_scope(expr: &ResourceExpr) -> String {
    display_resource_inner(expr, true)
}

fn display_resource_inner(expr: &ResourceExpr, include_scope: bool) -> String {
    let display = |expr: &ResourceExpr| display_resource_inner(expr, include_scope);
    match expr {
        ResourceExpr::Concrete { identity } => {
            let mut text = display_identity(identity);
            if let Some(scope) = identity.scope().filter(|_| include_scope) {
                text.push_str(&format!(" [{}]", display_scope(scope)));
            }
            text
        }
        ResourceExpr::Literal { value } => format!("{value:?}"),
        ResourceExpr::Parameter { name } => format!("<{name}>"),
        ResourceExpr::Environment { name } => format!("${name}"),
        ResourceExpr::Property { base, name } => format!("{}.{name}", display(base)),
        ResourceExpr::Join { parts } => format!(
            "join({})",
            parts.iter().map(display).collect::<Vec<_>>().join(", ")
        ),
        ResourceExpr::Union { alternatives } => format!(
            "one_of({})",
            alternatives
                .iter()
                .map(display)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        ResourceExpr::Pattern { pattern } => pattern.to_string(),
        ResourceExpr::Unresolved { family } => format!("<{}:?>", selector_family(&family.0)),
    }
}

fn display_scope(scope: &crate::ResourceScope) -> String {
    use crate::ScopeValue;
    let mut fields = vec![format!("{:?}", scope.kind)];
    for (dimension, value) in &scope.identity {
        let value = match value {
            ScopeValue::NotApplicable => continue,
            ScopeValue::Unknown => "?".to_string(),
            ScopeValue::Any => "*".to_string(),
            ScopeValue::Value(value) => display_resource_with_scope(value),
        };
        fields.push(format!("{dimension:?}={value}"));
    }
    for evidence in &scope.access {
        let mut value = display_resource_with_scope(&evidence.value);
        if let Some(origin) = &evidence.origin {
            value.push_str(&format!(" @ {origin:?}"));
        }
        fields.push(format!("access.{:?}={value}", evidence.kind));
    }
    fields.join("; ")
}

/// Render a typed identity in the selector dialect, without separate resource scope evidence.
pub fn display_identity(identity: &ResourceIdentity) -> String {
    match identity {
        ResourceIdentity::KubernetesResource {
            api_group,
            kind,
            name,
            namespace,
            server,
            context,
        } => format!(
            "container:kubernetes/{api_group}/{kind}/{} [{}; server={}; context={}]",
            display_resource(name),
            serde_json::to_string(namespace).unwrap(),
            display_resource(server),
            display_resource(context)
        ),
        ResourceIdentity::ManagedInfrastructure {
            tool,
            configuration_root,
            address,
            workspace,
            instance,
            ..
        } => format!(
            "cloud:managed/{tool}/{}/{} [workspace={}; instance={}]",
            display_resource(configuration_root),
            address.as_deref().unwrap_or("?"),
            display_resource(workspace),
            display_resource(instance)
        ),
        ResourceIdentity::ServiceUnit { name, .. } => format!("svc:{name}"),
        ResourceIdentity::RegistryKey { hive, key, value } => format!(
            "reg:{}{}{key}{}",
            hive.abbreviation(),
            if key.is_empty() { "" } else { "\\" },
            value
                .as_ref()
                .map(|value| format!("[{value}]"))
                .unwrap_or_default()
        ),
        ResourceIdentity::ScheduledJob { scheduler, owner } => format!(
            "job:{scheduler}{}",
            owner.as_ref().map(|o| format!("@{o}")).unwrap_or_default()
        ),
        ResourceIdentity::StorageVolume { manager, name } => format!("vol:{manager}/{name}"),
        ResourceIdentity::BlockDevice { device } => format!("blk:{device}"),
        ResourceIdentity::CredentialStore {
            provider,
            store,
            path,
        } => {
            format!(
                "cred:{}",
                std::iter::once(provider.as_str())
                    .chain(store.as_deref())
                    .chain(path.as_deref())
                    .collect::<Vec<_>>()
                    .join("/")
            )
        }
        ResourceIdentity::HostSystem {} => "host:self".to_string(),
        ResourceIdentity::FsPath { path } => format!("fs:{path}"),
        ResourceIdentity::UserHome { user } => format!("fs:~{user}"),
        ResourceIdentity::EnvironmentVariable { name } => format!("env:{name}"),
        ResourceIdentity::GitRepository {
            worktree,
            git_dir,
            pathspec,
        } => format!(
            "git:worktree={};git_dir={};pathspec={}",
            json_option(&worktree.as_deref().map(display_resource)),
            json_option(&git_dir.as_deref().map(display_resource)),
            json_option(&pathspec.as_deref().map(display_resource))
        ),
        ResourceIdentity::Process {
            executable,
            argv,
            cwd,
            ..
        } => {
            let mut out = format!("proc:{executable}");
            if !argv.is_empty() {
                out.push_str(" [");
                out.push_str(
                    &argv
                        .iter()
                        .map(display_resource)
                        .collect::<Vec<_>>()
                        .join(", "),
                );
                out.push(']');
            }
            if let Some(cwd) = cwd {
                out.push_str(" @ ");
                out.push_str(&display_resource(cwd));
            }
            out
        }
        ResourceIdentity::NetworkEndpoint {
            host,
            scheme,
            port,
            path,
        } => {
            let host = if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
                format!("[{host}]")
            } else {
                host.clone()
            };
            format!(
                "net:{}{host}{}{}",
                scheme
                    .as_deref()
                    .map(|scheme| format!("{scheme}://"))
                    .unwrap_or_default(),
                port.map(|port| format!(":{port}")).unwrap_or_default(),
                path.as_deref()
                    .map(|path| if path.starts_with('/') {
                        path.to_string()
                    } else {
                        format!("/{path}")
                    })
                    .unwrap_or_default()
            )
        }
        ResourceIdentity::Container {
            runtime,
            name,
            image,
            ..
        } => match (name.as_deref(), image.as_deref()) {
            (Some(name), Some(image)) => {
                format!("container:{runtime}:{name} [image={image}]")
            }
            (Some(identity), None) | (None, Some(identity)) => {
                format!("container:{runtime}:{identity}")
            }
            (None, None) => format!("container:{runtime}:?"),
        },
        ResourceIdentity::DatabaseTable {
            server,
            database,
            schema,
            table,
        } => format!(
            "db:server={};database={};schema={};table={}",
            json_option(server),
            json_option(database),
            json_option(schema),
            json_option(&Some(table.clone()))
        ),
        ResourceIdentity::DatabaseSchema {
            server,
            database,
            schema,
        } => format!(
            "db:server={};database={};schema={};table={}",
            json_option(server),
            json_option(database),
            json_option(schema),
            json_option(&None)
        ),
        ResourceIdentity::ObjectStore { bucket, key, .. } => match key {
            Some(key) => format!("obj:{bucket}/{key}"),
            None => format!("obj:{bucket}"),
        },
        ResourceIdentity::CloudResource {
            service, kind, id, ..
        } => format!("cloud:{service}/{kind}/{}", id.as_deref().unwrap_or("?")),
        ResourceIdentity::Artifact {
            ecosystem,
            endpoint,
            name,
            reference,
        } => {
            let ecosystem = match ecosystem {
                ArtifactEcosystem::Oci => "oci",
                ArtifactEcosystem::Npm => "npm",
                ArtifactEcosystem::GithubRelease => "github-release",
            };
            let reference = match reference.as_ref() {
                ArtifactReference::Version { value } => {
                    format!("version={}", display_resource(value))
                }
                ArtifactReference::Tag { value } => format!("tag={}", display_resource(value)),
                ArtifactReference::Digest { value } => {
                    format!("digest={}", display_resource(value))
                }
                ArtifactReference::Whole {} => "whole".into(),
            };
            format!(
                "artifact:{ecosystem} endpoint={} name={} {reference}",
                display_resource(endpoint),
                display_resource(name),
            )
        }
        ResourceIdentity::MessageTopic { name, .. } => format!("topic:{name}"),
    }
}

fn json_option(value: &Option<String>) -> String {
    serde_json::to_string(value).expect("resource field serialization")
}
