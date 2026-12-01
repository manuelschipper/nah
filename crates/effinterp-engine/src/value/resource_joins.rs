use effinterp_proto::{ResourceExpr, ResourceIdentity};

use super::{HOME_DIRECTORY_PROPERTY, SemanticValue, unresolved_resource};

/// Build a symbolic string join whose typed parts belong to its consuming
/// effect domain. A literal segment establishes a filesystem join. A leading
/// URL or bounded environment reference establishes a network join.
pub(crate) fn sink_typed_join(parts: Vec<ResourceExpr>, domain: &str) -> ResourceExpr {
    let unresolved = || unresolved_resource(domain);
    let mut flat = Vec::new();
    let mut pending: Vec<_> = parts.into_iter().rev().collect();
    while let Some(part) = pending.pop() {
        match part {
            ResourceExpr::Join { parts } => pending.extend(parts.into_iter().rev()),
            ResourceExpr::Literal { value } if value.is_empty() => {}
            part => flat.push(part),
        }
    }

    match domain {
        "filesystem"
            if !flat.iter().any(|part| {
                matches!(part, ResourceExpr::Literal { .. })
                    || matches!(
                        part,
                        ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { .. }
                        }
                    )
            }) =>
        {
            return unresolved();
        }
        "network" => {
            let Some(first) = flat.first_mut() else {
                return unresolved();
            };
            if let ResourceExpr::Literal { value } = first {
                let endpoint = SemanticValue::source_literal(value.clone()).lower_resource();
                if matches!(
                    endpoint,
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::NetworkEndpoint { .. }
                    }
                ) {
                    *first = endpoint;
                } else {
                    return unresolved();
                }
            } else if !matches!(
                first,
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::NetworkEndpoint { .. }
                } | ResourceExpr::Environment { .. }
            ) && !matches!(first, ResourceExpr::Unresolved { family }
                if matches!(family.0.as_ref(), "environment" | "network"))
            {
                return unresolved();
            }
        }
        "filesystem" => {}
        _ => return unresolved(),
    }

    for part in &mut flat {
        match part {
            ResourceExpr::Literal { value } if domain == "filesystem" => {
                *part = ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath {
                        path: value.clone(),
                    },
                };
            }
            ResourceExpr::Unresolved { family } if family.0 == "environment" => {
                *part = unresolved();
            }
            ResourceExpr::Unresolved { .. } if effinterp_proto::resource_domain(part).is_none() => {
                *part = unresolved();
            }
            ResourceExpr::Property { name, .. }
                if domain == "filesystem" && name == HOME_DIRECTORY_PROPERTY => {}
            _ => {
                if effinterp_proto::resource_domain(part)
                    .is_some_and(|part_domain| part_domain != domain)
                {
                    return unresolved();
                }
            }
        }
    }
    ResourceExpr::Join { parts: flat }
}

/// String operands concatenate verbatim. Keep segment-shaped continuations when
/// equivalent, and mark other symbolic joins so later bindings remain text.
pub(crate) fn typed_concat(parts: Vec<ResourceExpr>, domain: &str) -> ResourceExpr {
    let resource = sink_typed_join(parts, domain);
    let ResourceExpr::Join { parts } = &resource else {
        return resource;
    };
    if domain != "filesystem"
        || parts.iter().skip(1).all(|part| {
            matches!(part,
            ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } }
            if path.starts_with('/'))
        })
    {
        return resource;
    }
    let mut text = String::new();
    let mut resolved = true;
    let mut fragments = vec![ResourceExpr::Literal {
        value: String::new(),
    }];
    for part in parts {
        match part {
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } => {
                text.push_str(path);
                fragments.push(ResourceExpr::Literal {
                    value: path.clone(),
                });
            }
            part => {
                resolved = false;
                fragments.push(part.clone());
            }
        }
    }
    if resolved {
        ResourceExpr::Literal { value: text }
    } else {
        ResourceExpr::Join { parts: fragments }
    }
}

/// Anchor a relative filesystem text concatenation at the effect's working directory.
pub(crate) fn sink_typed_concat(
    parts: Vec<ResourceExpr>,
    domain: &str,
    cwd: Option<ResourceExpr>,
) -> ResourceExpr {
    let resource = typed_concat(parts, domain);
    if domain == "filesystem" {
        anchor_fs_text_concat(resource, cwd)
    } else {
        resource
    }
}

/// Apply the working directory only to a complete filesystem operand.
pub(crate) fn anchor_fs_text_concat(
    mut resource: ResourceExpr,
    cwd: Option<ResourceExpr>,
) -> ResourceExpr {
    if let ResourceExpr::Join { parts } = &mut resource
        && matches!(parts.first(), Some(ResourceExpr::Literal { value }) if value.is_empty())
        && matches!(parts.get(1), Some(ResourceExpr::Literal { value })
            if !effinterp_proto::is_absolute_path(value, effinterp_proto::PathPlatform::Posix))
    {
        // Keep cwd and its separator inside the text join so suffix bindings
        // concatenate verbatim, including after partial substitution.
        parts.splice(
            1..1,
            [
                cwd.unwrap_or_else(|| ResourceExpr::Parameter { name: "cwd".into() }),
                ResourceExpr::Literal { value: "/".into() },
            ],
        );
    }
    resource
}
