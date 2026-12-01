use effinterp_proto::{ContainerStorage, Effect, ResourceExpr, ResourceIdentity};

use super::{SemanticValue, SemanticValueKind, sink_typed_join, unresolved_resource};

impl From<ResourceExpr> for SemanticValue {
    fn from(expr: ResourceExpr) -> Self {
        match expr {
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } => Self::source_literal(path),
            ResourceExpr::Concrete {
                identity:
                    ResourceIdentity::NetworkEndpoint {
                        host,
                        scheme,
                        port,
                        path,
                    },
            } => Self::new(SemanticValueKind::Endpoint {
                host,
                scheme,
                port,
                path,
            }),
            ResourceExpr::Concrete {
                identity:
                    ResourceIdentity::Process {
                        executable,
                        path,
                        argv,
                        cwd,
                    },
            } => Self::new(SemanticValueKind::Process {
                executable,
                path,
                argv: argv.into_iter().map(Self::from).collect(),
                cwd: cwd.map(|value| Box::new(process_cwd_value(*value))),
            }),
            ResourceExpr::Concrete { identity } => Self::new(SemanticValueKind::Resource(identity)),
            ResourceExpr::Literal { value } => Self::literal(value),
            ResourceExpr::Parameter { name } => Self::parameter(name),
            ResourceExpr::Environment { name } => Self::new(SemanticValueKind::Environment(name)),
            ResourceExpr::Property { base, name } => Self::new(SemanticValueKind::Property {
                base: Box::new(Self::from(*base)),
                name,
            }),
            ResourceExpr::Join { parts } => {
                if let [
                    ResourceExpr::Parameter { name },
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path },
                    },
                ] = parts.as_slice()
                    && name == "cwd"
                {
                    Self::source_literal(path.clone())
                } else {
                    Self::new(SemanticValueKind::Join(
                        parts.into_iter().map(Self::from).collect(),
                    ))
                }
            }
            ResourceExpr::Union { alternatives } => Self::new(SemanticValueKind::Union(
                alternatives.into_iter().map(Self::from).collect(),
            )),
            ResourceExpr::Pattern { pattern } => Self::new(SemanticValueKind::Pattern { pattern }),
            ResourceExpr::Unresolved { family } => Self::unresolved(family.0),
        }
    }
}

fn process_cwd_value(expr: ResourceExpr) -> SemanticValue {
    match expr {
        ResourceExpr::Concrete { identity } => {
            SemanticValue::new(SemanticValueKind::Resource(identity))
        }
        ResourceExpr::Join { parts } => SemanticValue::new(SemanticValueKind::Join(
            parts.into_iter().map(process_cwd_value).collect(),
        )),
        expr => SemanticValue::from(expr),
    }
}

impl From<&ResourceExpr> for SemanticValue {
    fn from(expr: &ResourceExpr) -> Self {
        Self::from(expr.clone())
    }
}

/// Lower a semantic value to a resource expression, leaving unbound names as
/// parameters for later resolution.
pub(super) fn lower_resource(value: &SemanticValue) -> ResourceExpr {
    match &value.kind {
        SemanticValueKind::Literal(value) => ResourceExpr::Literal {
            value: value.clone(),
        },
        // A symbol is a name nothing has bound yet, never the text of a
        // resource: rendering it as a literal would claim `lib.Target` is a
        // path. It stays a name a later scope may resolve.
        SemanticValueKind::Parameter(name) | SemanticValueKind::Symbol(name) => {
            ResourceExpr::Parameter { name: name.clone() }
        }
        SemanticValueKind::Union(alternatives) => ResourceExpr::Union {
            alternatives: alternatives.iter().map(lower_resource).collect(),
        },
        SemanticValueKind::Unresolved { family, .. } => unresolved_resource(family),
        SemanticValueKind::Path { parts, .. } => {
            if let [
                SemanticValue {
                    kind: SemanticValueKind::Literal(path),
                    ..
                },
            ] = parts.as_slice()
            {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path: path.clone() },
                }
            } else {
                ResourceExpr::Join {
                    parts: parts.iter().map(lower_resource).collect(),
                }
            }
        }
        SemanticValueKind::Endpoint {
            host,
            scheme,
            port,
            path,
        } => ResourceExpr::Concrete {
            identity: ResourceIdentity::NetworkEndpoint {
                host: host.clone(),
                scheme: scheme.clone(),
                port: *port,
                path: path.clone(),
            },
        },
        SemanticValueKind::Executable(executable) => ResourceExpr::Literal {
            value: executable.clone(),
        },
        SemanticValueKind::Process {
            executable,
            path,
            argv,
            cwd,
        } => ResourceExpr::Concrete {
            identity: ResourceIdentity::Process {
                executable: executable.clone(),
                path: path.clone(),
                argv: argv.iter().map(lower_process_argument).collect(),
                cwd: cwd.as_ref().map(|value| Box::new(lower_resource(value))),
            },
        },
        SemanticValueKind::Cwd(value) => lower_resource(value),
        SemanticValueKind::Environment(name) => ResourceExpr::Environment { name: name.clone() },
        SemanticValueKind::Collection { elements, .. } => ResourceExpr::Union {
            alternatives: elements.iter().map(lower_resource).collect(),
        },
        SemanticValueKind::Property { base, name } => ResourceExpr::Property {
            base: Box::new(lower_resource(base)),
            name: name.clone(),
        },
        SemanticValueKind::Object(_) | SemanticValueKind::Callable(_) => {
            unresolved_resource("value")
        }
        SemanticValueKind::Alias { value, .. } => lower_resource(value),
        SemanticValueKind::Join(parts) => ResourceExpr::Join {
            parts: parts.iter().map(lower_resource).collect(),
        },
        SemanticValueKind::Pattern { pattern } => ResourceExpr::Pattern {
            pattern: pattern.clone(),
        },
        SemanticValueKind::Resource(identity) => ResourceExpr::Concrete {
            identity: lower_identity(identity),
        },
        SemanticValueKind::Exception(value) => lower_resource(value),
    }
}

fn resolved_filesystem_text_concat(parts: &[SemanticValue]) -> Option<String> {
    let (marker, parts) = parts.split_first()?;
    if !matches!(&marker.kind, SemanticValueKind::Literal(value) if value.is_empty()) {
        return None;
    }
    let mut text = String::new();
    let mut has_path = false;
    for part in parts {
        match &part.kind {
            SemanticValueKind::Literal(value) => text.push_str(value),
            SemanticValueKind::Path {
                source: Some(path), ..
            } => {
                has_path = true;
                text.push_str(path);
            }
            _ => return None,
        }
    }
    has_path.then_some(text)
}

/// Lower a value in its consuming effect domain. Filesystem lowering uses a
/// path's saved spelling when available and reconstructs text from endpoint fields.
pub(super) fn lower_resource_for_domain(value: &SemanticValue, domain: &str) -> ResourceExpr {
    match &value.kind {
        SemanticValueKind::Environment(_) if domain == "environment" => {
            unresolved_resource("environment")
        }
        SemanticValueKind::Object(_) | SemanticValueKind::Callable(_) => {
            unresolved_resource(domain)
        }
        SemanticValueKind::Unresolved { family, .. }
            if !matches!(
                family.as_str(),
                "filesystem"
                    | "process"
                    | "environment"
                    | "network"
                    | "database"
                    | "container"
                    | "git"
                    | "cloud"
                    | "messaging"
            ) =>
        {
            unresolved_resource(domain)
        }
        SemanticValueKind::Literal(path) if domain == "filesystem" => {
            crate::paths::resolve_fs_path(path, None)
        }
        SemanticValueKind::Path { parts, source } if domain == "filesystem" => source
            .as_deref()
            .or(match parts.as_slice() {
                [
                    SemanticValue {
                        kind: SemanticValueKind::Literal(path),
                        ..
                    },
                ] => Some(path.as_str()),
                _ => None,
            })
            .map(|path| crate::paths::resolve_fs_path(path, None))
            .unwrap_or_else(|| lower_resource(value)),
        SemanticValueKind::Endpoint {
            host,
            scheme,
            port,
            path,
        } if domain == "filesystem" => crate::paths::resolve_fs_path(
            &endpoint_source(host, scheme.as_deref(), *port, path.as_deref()),
            None,
        ),
        SemanticValueKind::Union(alternatives) => ResourceExpr::Union {
            alternatives: alternatives
                .iter()
                .map(|value| lower_resource_for_domain(value, domain))
                .collect(),
        },
        SemanticValueKind::Collection { elements, .. } => ResourceExpr::Union {
            alternatives: elements
                .iter()
                .map(|value| lower_resource_for_domain(value, domain))
                .collect(),
        },
        SemanticValueKind::Property { base, name } => ResourceExpr::Property {
            base: Box::new(lower_resource_for_domain(base, domain)),
            name: name.clone(),
        },
        SemanticValueKind::Join(parts) => {
            let textual = parts.first().is_some_and(|part| {
                matches!(&part.kind,
                SemanticValueKind::Literal(value) if value.is_empty())
            });
            if domain == "filesystem"
                && let Some(path) = resolved_filesystem_text_concat(parts)
            {
                return crate::paths::resolve_fs_path(&path, None);
            }
            let parts = parts
                .iter()
                .map(|value| match (&value.kind, domain) {
                    (SemanticValueKind::Literal(value), "filesystem") => ResourceExpr::Literal {
                        value: value.clone(),
                    },
                    (
                        SemanticValueKind::Path {
                            source: Some(path), ..
                        },
                        "filesystem",
                    ) if textual => ResourceExpr::Literal {
                        value: path.clone(),
                    },
                    (
                        SemanticValueKind::Path {
                            source: Some(path), ..
                        },
                        "filesystem",
                    ) => ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path: path.clone() },
                    },
                    (
                        SemanticValueKind::Path {
                            source: Some(value),
                            ..
                        },
                        "network",
                    ) => ResourceExpr::Literal {
                        value: value.clone(),
                    },
                    _ => lower_resource_for_domain(value, domain),
                })
                .collect();
            if domain == "network" {
                sink_typed_join(parts, domain)
            } else if domain == "filesystem"
                && let Some(path) =
                    effinterp_proto::fold_fs_join(&parts, effinterp_proto::PathPlatform::Posix)
            {
                crate::paths::resolve_fs_path(&path, None)
            } else {
                ResourceExpr::Join { parts }
            }
        }
        SemanticValueKind::Alias { value, .. } | SemanticValueKind::Exception(value) => {
            lower_resource_for_domain(value, domain)
        }
        _ => lower_resource(value),
    }
}

/// Lower a semantic value into an effect's resource for the effect's domain. A
/// changed resource downgrades the effect's request assurance to conservative.
pub fn lower_effect_value(effect: &mut Effect, value: &SemanticValue) {
    let resource = lower_resource_for_domain(value, effect.operation.domain());
    if resource != effect.resource {
        effect.request_assurance = effinterp_proto::RequestAssurance::Conservative;
    }
    effect.resource = resource;
}

fn endpoint_source(
    host: &str,
    scheme: Option<&str>,
    port: Option<u16>,
    path: Option<&str>,
) -> String {
    let mut endpoint = scheme
        .map(|scheme| format!("{scheme}://"))
        .unwrap_or_default();
    endpoint.push_str(host);
    if let Some(port) = port {
        endpoint.push(':');
        endpoint.push_str(&port.to_string());
    }
    if let Some(path) = path {
        endpoint.push_str(path);
    }
    endpoint
}

fn lower_process_argument(value: &SemanticValue) -> ResourceExpr {
    match &value.kind {
        SemanticValueKind::Path {
            source: Some(path), ..
        } => ResourceExpr::Literal {
            value: path.clone(),
        },
        SemanticValueKind::Endpoint {
            host,
            scheme,
            port,
            path,
        } => ResourceExpr::Literal {
            value: endpoint_source(host, scheme.as_deref(), *port, path.as_deref()),
        },
        _ => lower_resource(value),
    }
}

fn lower_identity(identity: &ResourceIdentity) -> ResourceIdentity {
    match identity {
        ResourceIdentity::Container {
            runtime,
            name,
            image,
            storage,
        } => ResourceIdentity::Container {
            runtime: runtime.clone(),
            name: name.clone(),
            image: image.clone(),
            storage: storage
                .iter()
                .map(|storage| match storage {
                    ContainerStorage::BindMount {
                        host_path,
                        container_path,
                        read_only,
                    } => ContainerStorage::BindMount {
                        host_path: host_path.clone(),
                        container_path: container_path.clone(),
                        read_only: *read_only,
                    },
                    ContainerStorage::Volume {
                        name,
                        container_path,
                    } => ContainerStorage::Volume {
                        name: name.clone(),
                        container_path: container_path.clone(),
                    },
                })
                .collect(),
        },
        identity => identity.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_round_trip_preserves_process_argument_identity() {
        let resource = ResourceExpr::Concrete {
            identity: ResourceIdentity::Process {
                executable: "rm".into(),
                path: None,
                argv: vec![ResourceExpr::Literal { value: "/x".into() }],
                cwd: Some(Box::new(ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath {
                        path: "/tmp".into(),
                    },
                })),
            },
        };
        assert_eq!(
            SemanticValue::from(resource.clone()).lower_resource(),
            resource
        );
    }

    #[test]
    fn resource_round_trip_preserves_symbolic_process_cwd() {
        let resource = ResourceExpr::Concrete {
            identity: ResourceIdentity::Process {
                executable: "rm".into(),
                path: None,
                argv: vec![],
                cwd: Some(Box::new(ResourceExpr::Join {
                    parts: vec![
                        ResourceExpr::Parameter { name: "cwd".into() },
                        ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath {
                                path: "build".into(),
                            },
                        },
                    ],
                })),
            },
        };
        assert_eq!(
            SemanticValue::from(resource.clone()).lower_resource(),
            resource
        );
    }

    #[test]
    fn filesystem_lowering_uses_consumer_context() {
        for operand in ["data/x.txt", "s3://bucket/key.txt"] {
            let value = SemanticValue::source_literal(operand);
            assert_eq!(
                value.lower_resource_for_domain("filesystem"),
                crate::paths::resolve_fs_path(operand, None)
            );
        }

        assert!(matches!(
            SemanticValue::source_literal("https://example.test/v1").lower_resource(),
            ResourceExpr::Concrete {
                identity: ResourceIdentity::NetworkEndpoint { .. }
            }
        ));
    }
}
