//! Lowering declarative resource identities and patterns against a parsed invocation.

use effinterp_model_schema::{ResourceDeclaration, ValueDeclaration};
use effinterp_proto::{ResourceExpr, ResourceIdentity};

use crate::models::args::basename;
use crate::models::{fsutils::dest_in_dir, net::parse_network_endpoint_operand};
use crate::nest::word_resource;
use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};

use super::ParsedInvocation;

impl ParsedInvocation {
    /// Resource evaluation preserves symbolic selections and emits a family-specific
    /// unresolved resource when a required identity component cannot be resolved.
    pub(in crate::models::registry) fn evaluate_resource(
        &self,
        declaration: &ResourceDeclaration,
        current: &Word,
        cwd: Option<ResourceExpr>,
        platform: effinterp_proto::PathPlatform,
    ) -> ResourceExpr {
        match declaration {
            ResourceDeclaration::Value { value } => {
                self.evaluate_value_expr(value, Some(current), cwd)
            }
            ResourceDeclaration::Filesystem {
                path: ValueDeclaration::Cwd,
            } => self.evaluate_value_expr(&ValueDeclaration::Cwd, Some(current), cwd),
            ResourceDeclaration::Filesystem { path } => self
                .evaluate_value_word(path, Some(current))
                .map(|word| {
                    crate::paths::resolve_fs_word_with_cwd_on_platform(&word, cwd, platform)
                })
                .unwrap_or_else(|| unresolved_resource("filesystem")),
            ResourceDeclaration::BasenameInCwd { value } => {
                match self.evaluate_value_word(value, Some(current)) {
                    Some(word) => match word.as_literal() {
                        Some(path) => {
                            let endpoint_path =
                                parse_network_endpoint_operand(path).and_then(|identity| {
                                    let ResourceIdentity::NetworkEndpoint { path, .. } = identity
                                    else {
                                        return None;
                                    };
                                    path
                                });
                            let basename_source = endpoint_path
                                .as_deref()
                                .filter(|path| path.split('/').any(|part| !part.is_empty()))
                                .unwrap_or(path);
                            crate::paths::resolve_fs_word_with_cwd_on_platform(
                                &Word::literal(basename(basename_source)),
                                cwd,
                                platform,
                            )
                        }
                        None => ResourceExpr::Join {
                            parts: vec![
                                crate::paths::resolve_fs_word_with_cwd_on_platform(
                                    &Word::literal("."),
                                    cwd,
                                    platform,
                                ),
                                unresolved_resource("filesystem"),
                            ],
                        },
                    },
                    None => unresolved_resource("filesystem"),
                }
            }
            ResourceDeclaration::InDirectory { directory, entry } => self
                .evaluate_value_word(directory, Some(current))
                .zip(self.evaluate_value_word(entry, Some(current)))
                .map(|(directory_word, entry_word)| {
                    if matches!(entry, ValueDeclaration::TemporaryName { .. }) {
                        if let Some(directory) = directory_word.as_literal()
                            && let [WordPart::Glob(pattern)] = entry_word.parts.as_slice()
                        {
                            return crate::paths::resolve_fs_word_with_cwd_on_platform(
                                &Word::new(vec![WordPart::Glob(format!(
                                    "{}/{pattern}",
                                    directory.trim_end_matches('/')
                                ))]),
                                cwd,
                                platform,
                            );
                        }
                        let mut parts = directory_word.parts;
                        parts.push(WordPart::Literal("/".to_string()));
                        parts.extend(entry_word.parts);
                        let cwd = if matches!(directory, ValueDeclaration::Environment { .. }) {
                            None
                        } else {
                            cwd
                        };
                        crate::paths::resolve_fs_word_with_cwd_on_platform(
                            &Word::new(parts),
                            cwd,
                            platform,
                        )
                    } else if matches!(
                        directory,
                        ValueDeclaration::Environment { .. }
                            | ValueDeclaration::EnvironmentDefault { .. }
                    ) && directory_word.as_literal().is_none()
                    {
                        let mut parts = directory_word.parts;
                        parts.push(WordPart::Literal("/".to_string()));
                        parts.extend(entry_word.parts);
                        crate::paths::resolve_fs_word_with_cwd_on_platform(
                            &Word::new(parts),
                            None,
                            platform,
                        )
                    } else {
                        dest_in_dir(&directory_word, &entry_word, cwd, platform)
                    }
                })
                .unwrap_or_else(|| unresolved_resource("filesystem")),
            ResourceDeclaration::Process {
                executable,
                path,
                argv,
                cwd: process_cwd,
            } => self
                .literal_value(executable, Some(current))
                .map(|executable| ResourceExpr::Concrete {
                    identity: ResourceIdentity::Process {
                        executable,
                        path: self.optional_literal_value(path, Some(current)),
                        argv: argv
                            .iter()
                            .map(|value| {
                                self.evaluate_value_expr(value, Some(current), cwd.clone())
                            })
                            .collect(),
                        cwd: process_cwd.as_ref().map(|value| {
                            Box::new(self.evaluate_value_expr(value, Some(current), cwd.clone()))
                        }),
                    },
                })
                .unwrap_or_else(|| unresolved_resource("process")),
            ResourceDeclaration::Network {
                host,
                scheme,
                port,
                path,
            } => self
                .literal_value(host, Some(current))
                .map(|host| ResourceExpr::Concrete {
                    identity: ResourceIdentity::NetworkEndpoint {
                        host,
                        scheme: self.optional_literal_value(scheme, Some(current)),
                        port: *port,
                        path: self.optional_literal_value(path, Some(current)),
                    },
                })
                .unwrap_or_else(|| unresolved_resource("network")),
            ResourceDeclaration::NetworkUrl { url } => self
                .literal_value(url, Some(current))
                .and_then(|url| parse_network_endpoint_operand(&url))
                .map(|identity| ResourceExpr::Concrete { identity })
                .unwrap_or_else(|| unresolved_resource("network")),
            ResourceDeclaration::Container {
                runtime,
                name,
                image,
            } => self
                .literal_value(runtime, Some(current))
                .map(|runtime| ResourceExpr::Concrete {
                    identity: ResourceIdentity::Container {
                        runtime,
                        name: self.optional_literal_value(name, Some(current)),
                        image: self.optional_literal_value(image, Some(current)),
                        storage: Vec::new(),
                    },
                })
                .unwrap_or_else(|| unresolved_resource("container")),
            ResourceDeclaration::DatabaseTable {
                server,
                database,
                schema,
                table,
            } => self
                .literal_value(table, Some(current))
                .map(|table| ResourceExpr::Concrete {
                    identity: ResourceIdentity::DatabaseTable {
                        server: self.optional_literal_value(server, Some(current)),
                        database: self.optional_literal_value(database, Some(current)),
                        schema: self.optional_literal_value(schema, Some(current)),
                        table,
                    },
                })
                .unwrap_or_else(|| unresolved_resource("database")),
            ResourceDeclaration::DatabaseSchema {
                server,
                database,
                schema,
            } => ResourceExpr::Concrete {
                identity: ResourceIdentity::DatabaseSchema {
                    server: self.optional_literal_value(server, Some(current)),
                    database: self.optional_literal_value(database, Some(current)),
                    schema: self.optional_literal_value(schema, Some(current)),
                },
            },
            ResourceDeclaration::ObjectStore {
                scope,
                provider,
                bucket,
                key,
            } => self
                .literal_value(bucket, Some(current))
                .map(|bucket| ResourceExpr::Concrete {
                    identity: ResourceIdentity::ObjectStore {
                        scope: Box::new(
                            scope.map(|value| self.scope_expr(value, current, cwd.clone())),
                        ),
                        provider: self.optional_literal_value(provider, Some(current)),
                        bucket,
                        key: self.optional_literal_value(key, Some(current)),
                    },
                })
                .unwrap_or_else(|| unresolved_resource("cloud")),
            // An ID the invocation does not state still names one resource of
            // the declared kind.
            ResourceDeclaration::Cloud {
                scope,
                provider,
                service,
                resource_kind,
                id,
            } => self
                .literal_value(service, Some(current))
                .zip(self.literal_value(resource_kind, Some(current)))
                .map(|(service, kind)| ResourceExpr::Concrete {
                    identity: ResourceIdentity::CloudResource {
                        scope: Box::new(
                            scope.map(|value| self.scope_expr(value, current, cwd.clone())),
                        ),
                        provider: self.optional_literal_value(provider, Some(current)),
                        service,
                        kind,
                        id: self.literal_value(id, Some(current)),
                    },
                })
                .unwrap_or_else(|| unresolved_resource("cloud")),
            ResourceDeclaration::Messaging {
                scope,
                system,
                name,
            } => self
                .literal_value(name, Some(current))
                .map(|name| ResourceExpr::Concrete {
                    identity: ResourceIdentity::MessageTopic {
                        scope: Box::new(
                            scope.map(|value| self.scope_expr(value, current, cwd.clone())),
                        ),
                        system: self.optional_literal_value(system, Some(current)),
                        name,
                    },
                })
                .unwrap_or_else(|| unresolved_resource("messaging")),
            ResourceDeclaration::EnvironmentVariable { name } => self
                .literal_value(name, Some(current))
                .filter(|name| !name.is_empty())
                .map(|name| ResourceExpr::Concrete {
                    identity: ResourceIdentity::EnvironmentVariable { name },
                })
                .unwrap_or_else(|| unresolved_resource("environment")),
            ResourceDeclaration::Artifact {
                ecosystem,
                endpoint,
                name,
                reference,
            } => {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::Artifact {
                        ecosystem: *ecosystem,
                        endpoint: Box::new(self.evaluate_value_expr(
                            endpoint,
                            Some(current),
                            cwd.clone(),
                        )),
                        name: Box::new(self.evaluate_value_expr(name, Some(current), cwd.clone())),
                        reference: Box::new(reference.map(|value| {
                            self.evaluate_value_expr(value, Some(current), cwd.clone())
                        })),
                    },
                }
            }
            ResourceDeclaration::GitRepository {
                worktree,
                git_dir,
                pathspec,
            } => ResourceExpr::Concrete {
                identity: ResourceIdentity::GitRepository {
                    worktree: worktree.as_ref().map(|value| {
                        Box::new(self.evaluate_value_expr(value, Some(current), cwd.clone()))
                    }),
                    git_dir: git_dir.as_ref().map(|value| {
                        Box::new(self.evaluate_value_expr(value, Some(current), cwd.clone()))
                    }),
                    pathspec: pathspec.as_ref().map(|value| {
                        Box::new(self.evaluate_value_expr(value, Some(current), cwd.clone()))
                    }),
                },
            },
            ResourceDeclaration::Property { base, name } => ResourceExpr::Property {
                base: Box::new(self.evaluate_resource(base, current, cwd, platform)),
                name: name.clone(),
            },
            ResourceDeclaration::Join { parts } => ResourceExpr::Join {
                parts: parts
                    .iter()
                    .map(|part| self.evaluate_resource(part, current, cwd.clone(), platform))
                    .collect(),
            },
            ResourceDeclaration::Union { alternatives } => {
                let alternatives = alternatives
                    .iter()
                    .filter(|alternative| {
                        !matches!(
                            alternative,
                            ResourceDeclaration::InDirectory {
                                directory: ValueDeclaration::Environment { name },
                                ..
                            } if self.supplied_environment(name) == Some(None)
                        )
                    })
                    .map(|part| self.evaluate_resource(part, current, cwd.clone(), platform))
                    .collect::<Vec<_>>();
                match alternatives.as_slice() {
                    [] => unresolved_resource("filesystem"),
                    [alternative] => alternative.clone(),
                    _ => ResourceExpr::Union { alternatives },
                }
            }
            ResourceDeclaration::Pattern { pattern } => {
                let filesystem = pattern.domain() == "filesystem";
                pattern
                    .try_map_text(|value| match value {
                        ValueDeclaration::Join { .. } => {
                            self.pattern_literal(value, Some(current), cwd.as_ref(), filesystem)
                        }
                        _ => self.literal_value(value, Some(current)),
                    })
                    .map(|pattern| match pattern {
                        effinterp_proto::ResourcePattern::FsPath { glob, .. } => {
                            crate::paths::resolve_fs_word_with_cwd_on_platform(
                                &Word::new(vec![WordPart::Glob(glob)]),
                                cwd,
                                platform,
                            )
                        }
                        // A unit name without glob characters selects exactly
                        // that one unit of its manager.
                        effinterp_proto::ResourcePattern::ServiceUnit {
                            manager: effinterp_proto::Field::Exact { value: manager },
                            name_glob,
                        } if !name_glob.is_empty() && !name_glob.contains(['*', '?', '[']) => {
                            ResourceExpr::Concrete {
                                identity: ResourceIdentity::ServiceUnit {
                                    manager,
                                    name: name_glob,
                                },
                            }
                        }
                        pattern => ResourceExpr::Pattern { pattern },
                    })
                    .unwrap_or_else(|| unresolved_resource(pattern.domain()))
            }
            ResourceDeclaration::Unresolved { family } => unresolved_resource(family),
        }
    }

    fn scope_expr(
        &self,
        value: &ValueDeclaration,
        current: &Word,
        cwd: Option<ResourceExpr>,
    ) -> ResourceExpr {
        match value {
            ValueDeclaration::EnvOrDefault { .. } => {
                self.evaluate_value_expr(value, Some(current), cwd)
            }
            ValueDeclaration::Property { base, name } => ResourceExpr::Property {
                base: Box::new(self.scope_expr(base, current, cwd)),
                name: name.clone(),
            },
            _ => self
                .evaluate_value_word(value, Some(current))
                .map(|word| word_resource(&word))
                .unwrap_or_else(|| self.evaluate_value_expr(value, Some(current), cwd)),
        }
    }

    fn optional_literal_value(
        &self,
        value: &Option<ValueDeclaration>,
        current: Option<&Word>,
    ) -> Option<String> {
        value
            .as_ref()
            .and_then(|value| self.literal_value(value, current))
    }

    fn pattern_literal(
        &self,
        value: &ValueDeclaration,
        current: Option<&Word>,
        cwd: Option<&ResourceExpr>,
        filesystem: bool,
    ) -> Option<String> {
        match value {
            ValueDeclaration::Cwd => match cwd {
                Some(ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                }) => Some(if filesystem {
                    crate::paths::escape_fs_glob_path(path)
                } else {
                    path.clone()
                }),
                Some(ResourceExpr::Literal { value }) => Some(if filesystem {
                    crate::paths::escape_fs_glob_path(value)
                } else {
                    value.clone()
                }),
                _ => None,
            },
            ValueDeclaration::Join { parts, separator } => parts
                .iter()
                .map(|part| self.pattern_literal(part, current, cwd, filesystem))
                .collect::<Option<Vec<_>>>()
                .map(|parts| parts.join(separator)),
            _ => self.literal_value(value, current),
        }
    }
}

/// Resource declaration values include those inside nested resources and pattern text.
pub(in crate::models::registry) fn resource_declaration_values(
    declaration: &ResourceDeclaration,
) -> Vec<&ValueDeclaration> {
    match declaration {
        ResourceDeclaration::Value { value }
        | ResourceDeclaration::Filesystem { path: value }
        | ResourceDeclaration::BasenameInCwd { value }
        | ResourceDeclaration::NetworkUrl { url: value }
        | ResourceDeclaration::EnvironmentVariable { name: value } => vec![value],
        ResourceDeclaration::Pattern { pattern } => pattern.texts(),
        ResourceDeclaration::InDirectory { directory, entry } => vec![directory, entry],
        ResourceDeclaration::Process {
            executable,
            path,
            argv,
            cwd,
        } => std::iter::once(executable)
            .chain(path)
            .chain(argv)
            .chain(cwd)
            .collect(),
        ResourceDeclaration::Network {
            host, scheme, path, ..
        } => std::iter::once(host).chain(scheme).chain(path).collect(),
        ResourceDeclaration::Container {
            runtime,
            name,
            image,
        } => std::iter::once(runtime).chain(name).chain(image).collect(),
        ResourceDeclaration::DatabaseTable {
            server,
            database,
            schema,
            table,
        } => server
            .iter()
            .chain(database)
            .chain(schema)
            .chain([table])
            .collect(),
        ResourceDeclaration::DatabaseSchema {
            server,
            database,
            schema,
        } => server.iter().chain(database).chain(schema).collect(),
        ResourceDeclaration::ObjectStore {
            scope,
            provider,
            bucket,
            key,
        } => provider
            .iter()
            .chain([bucket])
            .chain(key)
            .chain(scope.values())
            .collect(),
        ResourceDeclaration::Cloud {
            scope,
            provider,
            service,
            resource_kind,
            id,
        } => provider
            .iter()
            .chain([service, resource_kind, id])
            .chain(scope.values())
            .collect(),
        ResourceDeclaration::Messaging {
            scope,
            system,
            name,
        } => system.iter().chain([name]).chain(scope.values()).collect(),
        ResourceDeclaration::Artifact {
            endpoint,
            name,
            reference,
            ..
        } => [endpoint, name]
            .into_iter()
            .chain(reference.value())
            .collect(),
        ResourceDeclaration::GitRepository {
            worktree,
            git_dir,
            pathspec,
        } => worktree.iter().chain(git_dir).chain(pathspec).collect(),
        ResourceDeclaration::Property { base, .. } => resource_declaration_values(base),
        ResourceDeclaration::Join { parts } => {
            parts.iter().flat_map(resource_declaration_values).collect()
        }
        ResourceDeclaration::Union { alternatives } => alternatives
            .iter()
            .flat_map(resource_declaration_values)
            .collect(),
        ResourceDeclaration::Unresolved { .. } => vec![],
    }
}
