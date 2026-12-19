use std::borrow::Cow;

use serde::Serialize;

use super::{
    ArtifactEcosystem, ContainerStorage, MAX_PROCESS_ARGV, PathPlatform, ResourceExpr,
    ResourceFamily, ResourceIdentity, fold_fs_join, normalize_path, normalize_resource,
};

/// A glob that ends in a separator (`dir/*/`) selects only directories and
/// links to them. Normalization drops the separator, so the narrowing keeps
/// what it said.
fn directories_only(glob: &str, mut narrowing: crate::FsNarrowing) -> crate::FsNarrowing {
    let name = glob.trim_end_matches('/');
    if name.len() < glob.len()
        && !glob.ends_with(r"\/")
        && name
            .rsplit('/')
            .next()
            .is_some_and(|name| name.contains(['*', '?', '[']))
        && narrowing.kinds.is_empty()
    {
        narrowing.kinds = vec![crate::FsEntryKind::Directory, crate::FsEntryKind::Symlink];
    }
    narrowing
}

/// Keep lexical filesystem text intact while normalizing fragments of a join.
pub(super) fn normalize_resource_context(
    expr: ResourceExpr,
    platform: PathPlatform,
    fragment: bool,
) -> ResourceExpr {
    match expr {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { .. },
        } if fragment => expr,
        ResourceExpr::Concrete { identity } => ResourceExpr::Concrete {
            identity: normalize_identity(identity, platform),
        },
        ResourceExpr::Pattern {
            pattern:
                crate::ResourcePattern::FsPath {
                    glob: pattern,
                    narrowing,
                },
        } if !fragment => ResourceExpr::Pattern {
            pattern: crate::ResourcePattern::FsPath {
                glob: crate::glob::normalize_glob(&pattern, platform),
                narrowing: directories_only(&pattern, narrowing),
            },
        },
        ResourceExpr::Pattern {
            pattern: crate::ResourcePattern::EnvironmentVariable { name_glob },
        } => ResourceExpr::Pattern {
            pattern: crate::ResourcePattern::EnvironmentVariable {
                name_glob: canonical_environment_name(&name_glob, platform).into_owned(),
            },
        },
        ResourceExpr::Property { base, name } => ResourceExpr::Property {
            base: Box::new(normalize_resource(*base, platform)),
            name,
        },
        ResourceExpr::Join { parts } => {
            let mut flat = Vec::new();
            for part in parts {
                match normalize_resource_context(part, platform, true) {
                    ResourceExpr::Join { parts } => flat.extend(parts),
                    part => flat.push(part),
                }
            }
            // Only the first pattern can have a literal parent prefix. Flatten the
            // whole join first so a nested tail cannot traverse an earlier wildcard.
            if !fragment && flat.len() > 1 {
                for index in 0..flat.len() {
                    match &flat[index] {
                        ResourceExpr::Pattern {
                            pattern:
                                crate::ResourcePattern::FsPath {
                                    glob: pattern,
                                    narrowing,
                                },
                        } => {
                            if let Some((path, tail)) = crate::glob::glob_parent_prefix(pattern) {
                                let tail = ResourceExpr::Pattern {
                                    pattern: crate::ResourcePattern::FsPath {
                                        glob: tail.to_string(),
                                        narrowing: narrowing.clone(),
                                    },
                                };
                                flat.splice(
                                    index..=index,
                                    [
                                        ResourceExpr::Concrete {
                                            identity: ResourceIdentity::FsPath { path },
                                        },
                                        tail,
                                    ],
                                );
                            }
                            break;
                        }
                        ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { .. },
                        }
                        | ResourceExpr::Literal { .. }
                        | ResourceExpr::Environment { .. }
                        | ResourceExpr::Parameter { .. } => {}
                        _ => break,
                    }
                }
            }
            if flat.len() == 1 {
                normalize_resource_context(flat.pop().unwrap(), platform, fragment)
            } else if !fragment
                && flat.iter().any(|part| {
                    matches!(
                        part,
                        ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { .. }
                        }
                    )
                })
                && let Some(path) = fold_fs_join(&flat, platform)
            {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                }
            } else {
                ResourceExpr::Join { parts: flat }
            }
        }
        ResourceExpr::Union { alternatives } => {
            let mut flat = Vec::new();
            for alternative in alternatives {
                match normalize_resource_context(alternative, platform, fragment) {
                    ResourceExpr::Union { alternatives } => flat.extend(alternatives),
                    alternative => flat.push(alternative),
                }
            }
            flat.sort_by_key(stable_key);
            flat.dedup();
            if flat.len() == 1 {
                flat.pop().unwrap()
            } else {
                ResourceExpr::Union { alternatives: flat }
            }
        }
        other => other,
    }
}

/// Canonicalize a typed identity and the resource expressions in its fields and scope.
pub(crate) fn normalize_identity(
    mut identity: ResourceIdentity,
    platform: PathPlatform,
) -> ResourceIdentity {
    for value in identity.infrastructure_values_mut() {
        *value = normalize_resource(value.clone(), platform);
    }
    if let Some(scope) = identity.scope_mut() {
        crate::normalize_scope(scope, platform);
    }
    match identity {
        ResourceIdentity::Artifact {
            ecosystem,
            endpoint,
            name,
            reference,
        } => {
            let mut endpoint = normalize_resource(*endpoint, platform);
            if ecosystem == ArtifactEcosystem::Oci
                && let ResourceExpr::Literal { value } = &mut endpoint
                && value == "index.docker.io"
            {
                *value = "docker.io".into();
            }
            ResourceIdentity::Artifact {
                ecosystem,
                endpoint: Box::new(endpoint),
                name: Box::new(normalize_resource(*name, platform)),
                reference: Box::new(
                    reference.map(|value| normalize_resource(value.clone(), platform)),
                ),
            }
        }
        ResourceIdentity::FsPath { path } => ResourceIdentity::FsPath {
            path: normalize_path(&path, platform),
        },
        ResourceIdentity::NetworkEndpoint {
            host,
            scheme,
            port,
            path,
        } => {
            let (user, address) = host
                .rsplit_once('@')
                .map_or((None, host.as_str()), |(u, h)| (Some(u), h));
            let address = if address.contains(':')
                && let Some((address, zone)) = address.split_once('%')
            {
                format!("{}%{zone}", address.to_ascii_lowercase())
            } else if address.contains(':') {
                address.to_ascii_lowercase()
            } else {
                let dns = address
                    .strip_suffix('.')
                    .filter(|name| !name.is_empty() && !name.ends_with('.'))
                    .unwrap_or(address);
                dns.to_ascii_lowercase()
            };
            ResourceIdentity::NetworkEndpoint {
                host: user.map_or_else(|| address.clone(), |user| format!("{user}@{address}")),
                scheme: scheme.map(|scheme| scheme.to_ascii_lowercase()),
                port,
                path,
            }
        }
        ResourceIdentity::GitRepository {
            worktree,
            git_dir,
            pathspec,
        } => ResourceIdentity::GitRepository {
            worktree: worktree.map(|expr| Box::new(normalize_resource(*expr, platform))),
            git_dir: git_dir.map(|expr| Box::new(normalize_resource(*expr, platform))),
            pathspec: pathspec.map(|expr| Box::new(normalize_resource(*expr, platform))),
        },
        ResourceIdentity::Process {
            executable,
            path,
            mut argv,
            cwd,
        } => {
            if argv.len() > MAX_PROCESS_ARGV {
                argv.truncate(MAX_PROCESS_ARGV - 1);
                argv.push(ResourceExpr::Unresolved {
                    family: ResourceFamily::new("process"),
                });
            }
            ResourceIdentity::Process {
                executable,
                path: path.map(|path| normalize_path(&path, platform)),
                argv: argv
                    .into_iter()
                    .map(|arg| normalize_resource(arg, platform))
                    .collect(),
                cwd: cwd.map(|cwd| Box::new(normalize_resource(*cwd, platform))),
            }
        }
        ResourceIdentity::Container {
            runtime,
            name,
            image,
            storage,
        } => {
            let mut storage: Vec<_> = storage
                .into_iter()
                .map(|storage| normalize_storage(storage, platform))
                .collect();
            storage.sort_by_key(stable_key);
            storage.dedup();
            let name = name.and_then(|name| {
                let trimmed = name.trim_start_matches('/');
                if trimmed.is_empty() {
                    nonempty(Some(name))
                } else {
                    Some(trimmed.to_string())
                }
            });
            ResourceIdentity::Container {
                runtime: normalize_container_runtime(&runtime),
                name,
                image: nonempty(image.map(|image| image.trim().to_string())),
                storage,
            }
        }
        ResourceIdentity::DatabaseTable {
            server,
            database,
            schema,
            table,
        } => ResourceIdentity::DatabaseTable {
            server: normalized_server(server),
            database: nonempty(database),
            schema: nonempty(schema),
            table,
        },
        ResourceIdentity::DatabaseSchema {
            server,
            database,
            schema,
        } => ResourceIdentity::DatabaseSchema {
            server: normalized_server(server),
            database: nonempty(database),
            schema: nonempty(schema),
        },
        ResourceIdentity::EnvironmentVariable { name } => ResourceIdentity::EnvironmentVariable {
            name: canonical_environment_name(&name, platform).into_owned(),
        },
        other => other,
    }
}

/// The one spelling of an environment variable name on `platform`. Windows
/// keeps one variable per name whatever its case (`%userprofile%` reads
/// `USERPROFILE`), so its names are spelled in upper case, as Python's
/// `os.environ` spells them there; every other host compares names exactly.
///
/// Unsupported: a POSIX container realm under a Windows host, whose
/// variables are case-sensitive, is still read with Windows names.
pub fn canonical_environment_name(name: &str, platform: PathPlatform) -> Cow<'_, str> {
    if platform == PathPlatform::Windows && name.bytes().any(|byte| byte.is_ascii_lowercase()) {
        Cow::Owned(name.to_ascii_uppercase())
    } else {
        Cow::Borrowed(name)
    }
}

/// Canonical runtime name shared by container resources and execution realms.
pub fn normalize_container_runtime(runtime: &str) -> String {
    let runtime = runtime
        .trim()
        .trim_end_matches("://")
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    runtime.strip_suffix(".exe").unwrap_or(&runtime).to_string()
}

fn normalize_storage(storage: ContainerStorage, platform: PathPlatform) -> ContainerStorage {
    match storage {
        ContainerStorage::BindMount {
            host_path,
            container_path,
            read_only,
        } => ContainerStorage::BindMount {
            host_path: normalize_resource(host_path, platform),
            container_path: normalize_resource(container_path, PathPlatform::Posix),
            read_only,
        },
        ContainerStorage::Volume {
            name,
            container_path,
        } => ContainerStorage::Volume {
            name,
            container_path: normalize_resource(container_path, PathPlatform::Posix),
        },
    }
}

fn normalized_server(server: Option<String>) -> Option<String> {
    nonempty(server.map(|server| server.trim().trim_end_matches('.').to_ascii_lowercase()))
}

fn nonempty(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.is_empty())
}

fn stable_key<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value).expect("resource serialization")
}
