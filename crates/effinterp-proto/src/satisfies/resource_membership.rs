use super::qualified_identity::is_truncated_process_arg;
use super::scope_relation::path_in_subtree;
use super::union_alternatives::{join_union, replace_join_alternative};
use super::{Match, MatchReason, Proof, RelationEvaluator, and, truth, unknown, yes};
use crate::{PathPlatform, ResourceExpr, ResourceIdentity, ResourcePattern};

impl RelationEvaluator<'_> {
    /// Resource membership returns the first satisfied union alternative's proof.
    pub(super) fn resource_member(
        &mut self,
        identity: &ResourceIdentity,
        expr: &ResourceExpr,
    ) -> Match {
        if let Err(reason) = self.budget.charge(1, 0) {
            return unknown(reason);
        }
        if matches!(expr, ResourceExpr::Join { .. })
            && let Some((path, alternatives)) = join_union(expr)
        {
            return self.match_union_alternatives(alternatives, false, |this, alternative| {
                if let Err(reason) = this.budget.serialized(expr) {
                    return unknown(reason);
                }
                let branch = replace_join_alternative(expr, &path, alternative);
                this.resource_member(identity, &branch)
            });
        }
        if !matches!(expr, ResourceExpr::Union { .. })
            && let Some(domain) = crate::resource_domain(expr)
            && crate::ResourceFamily::new(crate::identity_family(identity)).domain() != Some(domain)
        {
            return Match::NotSatisfied;
        }
        if matches!(expr, ResourceExpr::Join { .. }) {
            match self.joined_glob(expr) {
                Ok(Some((glob, steps))) => {
                    return and(
                        self.pattern_member(
                            identity,
                            &ResourcePattern::FsPath {
                                glob,
                                narrowing: Default::default(),
                            },
                        ),
                        Match::Satisfied {
                            proof: Proof { steps },
                        },
                    );
                }
                Err(reason) => return unknown(reason),
                _ => (),
            }
        }
        match expr {
            ResourceExpr::Union { alternatives } => {
                self.match_union_alternatives(alternatives, false, |this, expr| {
                    this.resource_member(identity, expr)
                })
            }
            ResourceExpr::Pattern { pattern } => self.pattern_member(identity, pattern),
            ResourceExpr::Concrete { identity: expected } => {
                self.exact_identity_match(identity, expected)
            }
            ResourceExpr::Unresolved { .. } => unknown(MatchReason::UnresolvedFamily),
            _ => {
                let fs = matches!(identity, ResourceIdentity::FsPath { .. });
                let value = self
                    .bound_resource_text(expr, fs)
                    .and_then(|(value, proof)| {
                        if fs {
                            self.bound_fs_path(value, proof)
                        } else {
                            Ok((value, proof))
                        }
                    });
                match value {
                    Err(reason) => unknown(reason),
                    Ok((value, steps)) => {
                        let result = match identity {
                            ResourceIdentity::FsPath { path } => {
                                truth(crate::normalize_path(path, self.bindings.platform) == value)
                            }
                            ResourceIdentity::EnvironmentVariable { name } => truth(*name == value),
                            ResourceIdentity::NetworkEndpoint { .. } => {
                                match parse_endpoint(&value) {
                                    Ok(expected) => self.exact_identity_match(identity, &expected),
                                    Err(reason) => unknown(reason),
                                }
                            }
                            _ => unknown(MatchReason::UnsupportedShape),
                        };
                        and(
                            result,
                            Match::Satisfied {
                                proof: Proof { steps },
                            },
                        )
                    }
                }
            }
        }
    }
    /// Missing evidence for a constrained field can leave pattern membership indeterminate.
    pub(super) fn pattern_member(
        &mut self,
        identity: &ResourceIdentity,
        pattern: &ResourcePattern,
    ) -> Match {
        if matches!(pattern, ResourcePattern::ArtifactField { .. }) {
            return unknown(MatchReason::UnsupportedShape);
        }
        if let Err(reason) = self
            .budget
            .serialized(identity)
            .and_then(|_| self.budget.serialized(pattern))
        {
            return unknown(reason);
        }
        let field = |constraint: &crate::Field, value: Option<&String>| match constraint {
            crate::Field::Any => yes(),
            crate::Field::Exact { value: expected } => value.map_or_else(
                || unknown(MatchReason::UnderqualifiedFields),
                |value| truth(value == expected),
            ),
        };
        match (pattern, identity) {
            (ResourcePattern::FsPath { glob, .. }, ResourceIdentity::FsPath { path }) => {
                let (glob, binding_steps) = match self.filesystem_glob(glob) {
                    Ok(value) => value,
                    Err(reason) => return unknown(reason),
                };
                match self.bound_fs_path(path.clone(), binding_steps) {
                    Ok((path, steps)) => and(
                        self.match_relation_glob(&glob, &path, Some('/')),
                        Match::Satisfied {
                            proof: Proof { steps },
                        },
                    ),
                    Err(reason) => unknown(reason),
                }
            }
            (
                ResourcePattern::EnvironmentVariable { name_glob },
                ResourceIdentity::EnvironmentVariable { name },
            ) => self.match_relation_glob(name_glob, name, None),
            (
                ResourcePattern::NetworkEndpoint {
                    host_glob,
                    scheme,
                    port,
                    path_prefix,
                },
                ResourceIdentity::NetworkEndpoint {
                    host,
                    scheme: actual_scheme,
                    port: actual_port,
                    path,
                },
            ) => {
                let mut result = if host_glob.contains(':') {
                    truth(normalize_host(host_glob) == normalize_host(host))
                } else {
                    self.match_relation_glob(
                        &normalize_host(host_glob),
                        &normalize_host(host),
                        Some('.'),
                    )
                };
                result = and(
                    result,
                    match scheme {
                        crate::Field::Any => yes(),
                        crate::Field::Exact { value } => actual_scheme.as_ref().map_or_else(
                            || unknown(MatchReason::UnderqualifiedFields),
                            |actual| truth(value.eq_ignore_ascii_case(actual)),
                        ),
                    },
                );
                result = and(
                    result,
                    match port {
                        crate::PortField::Any => yes(),
                        crate::PortField::Exact { value } => actual_port.map_or_else(
                            || unknown(MatchReason::UnderqualifiedFields),
                            |port| truth(*value == port),
                        ),
                    },
                );
                and(result, optional_prefix(path_prefix, path, true))
            }
            (
                ResourcePattern::DatabaseTable {
                    server,
                    database,
                    schema,
                    table,
                },
                ResourceIdentity::DatabaseTable {
                    server: a,
                    database: b,
                    schema: c,
                    table: d,
                },
            ) => and(
                and(field(server, a.as_ref()), field(database, b.as_ref())),
                and(field(schema, c.as_ref()), field(table, Some(d))),
            ),
            (
                ResourcePattern::DatabaseSchema {
                    server,
                    database,
                    schema,
                },
                ResourceIdentity::DatabaseSchema {
                    server: a,
                    database: b,
                    schema: c,
                },
            ) => and(
                and(field(server, a.as_ref()), field(database, b.as_ref())),
                field(schema, c.as_ref()),
            ),
            (
                ResourcePattern::ObjectStore {
                    provider,
                    bucket,
                    key_prefix,
                },
                ResourceIdentity::ObjectStore {
                    provider: actual,
                    bucket: actual_bucket,
                    key,
                    ..
                },
            ) => and(
                and(
                    field(provider, actual.as_ref()),
                    truth(bucket == actual_bucket),
                ),
                optional_prefix(key_prefix, key, false),
            ),
            (
                ResourcePattern::CloudResource {
                    provider,
                    service,
                    kind,
                    id_glob,
                },
                ResourceIdentity::CloudResource {
                    provider: a,
                    service: b,
                    kind: c,
                    id,
                    ..
                },
            ) => and(
                and(field(provider, a.as_ref()), field(service, Some(b))),
                and(
                    field(kind, Some(c)),
                    match id {
                        Some(id) => self.match_relation_glob(id_glob, id, None),
                        None => unknown(MatchReason::UnderqualifiedFields),
                    },
                ),
            ),
            (
                ResourcePattern::MessageTopic { system, name_glob },
                ResourceIdentity::MessageTopic {
                    system: actual,
                    name,
                    ..
                },
            ) => and(
                field(system, actual.as_ref()),
                self.match_relation_glob(name_glob, name, None),
            ),
            (
                ResourcePattern::ServiceUnit { manager, name_glob },
                ResourceIdentity::ServiceUnit {
                    manager: actual,
                    name,
                },
            ) => and(
                field(manager, Some(actual)),
                self.match_relation_glob(name_glob, name, None),
            ),
            (
                ResourcePattern::Container {
                    runtime,
                    name_glob,
                    image_glob,
                },
                ResourceIdentity::Container {
                    runtime: actual,
                    name,
                    image,
                    ..
                },
            ) => {
                let mut result = field(runtime, Some(actual));
                for (constraint, value) in [(name_glob, name), (image_glob, image)] {
                    if let Some(glob) = constraint {
                        result = and(
                            result,
                            value.as_ref().map_or_else(
                                || unknown(MatchReason::UnderqualifiedFields),
                                |value| self.match_relation_glob(glob, value, None),
                            ),
                        );
                    }
                }
                result
            }
            (
                ResourcePattern::Process {
                    executable,
                    argv_prefix,
                },
                ResourceIdentity::Process {
                    executable: actual,
                    argv,
                    cwd,
                    ..
                },
            ) => {
                let previous_cwd = self.local_cwd.take();
                self.local_cwd = cwd
                    .as_ref()
                    .and_then(|cwd| self.bound_resource_text(cwd, true).ok())
                    .and_then(|(value, steps)| self.bound_fs_path(value, steps).ok());
                let mut result = match executable {
                    crate::TextField::Any => yes(),
                    crate::TextField::Exact { value } => truth(value == actual),
                    crate::TextField::Glob { glob } => self.match_relation_glob(glob, actual, None),
                };
                result = and(
                    result,
                    if argv.len() < argv_prefix.len() && argv.iter().any(is_truncated_process_arg) {
                        unknown(MatchReason::TruncatedArgv)
                    } else {
                        truth(argv.len() >= argv_prefix.len())
                    },
                );
                for (a, b) in argv.iter().zip(argv_prefix) {
                    result = and(result, self.match_argument_expr(a, b));
                }
                self.local_cwd = previous_cwd;
                result
            }
            (
                ResourcePattern::GitRepository {
                    worktree,
                    git_dir,
                    pathspec_glob,
                },
                ResourceIdentity::GitRepository {
                    worktree: a,
                    git_dir: b,
                    pathspec: c,
                },
            ) => {
                let mut result = yes();
                for (expected, value, glob) in [
                    (worktree, a, false),
                    (git_dir, b, false),
                    (pathspec_glob, c, true),
                ] {
                    if let Some(expected) = expected {
                        let matched = match value {
                            None => unknown(MatchReason::UnderqualifiedFields),
                            Some(value) => match self.bound_resource_text(value, true) {
                                Ok((value, _)) => {
                                    if glob {
                                        self.match_relation_glob(expected, &value, Some('/'))
                                    } else {
                                        truth(expected == &value)
                                    }
                                }
                                Err(reason) => unknown(reason),
                            },
                        };
                        result = and(result, matched);
                    }
                }
                result
            }
            _ => Match::NotSatisfied,
        }
    }
}
fn optional_prefix(expected: &Option<String>, actual: &Option<String>, segmented: bool) -> Match {
    expected.as_ref().map_or_else(yes, |prefix| {
        actual.as_ref().map_or_else(
            || unknown(MatchReason::UnderqualifiedFields),
            |value| {
                truth(if segmented {
                    path_in_subtree(prefix, value)
                } else {
                    value.starts_with(prefix)
                })
            },
        )
    })
}
fn normalize_host(host: &str) -> String {
    let identity = crate::resource::normalize_identity(
        ResourceIdentity::NetworkEndpoint {
            host: host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string(),
            scheme: None,
            port: None,
            path: None,
        },
        PathPlatform::Posix,
    );
    let ResourceIdentity::NetworkEndpoint { host, .. } = identity else {
        unreachable!()
    };
    host
}
fn parse_endpoint(text: &str) -> Result<ResourceIdentity, MatchReason> {
    let (scheme, rest) = text
        .split_once("://")
        .map_or((None, text), |(scheme, rest)| {
            (Some(scheme.to_string()), rest)
        });
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    let (host, port) = if let Some(address) = authority.strip_prefix('[') {
        let (host, tail) = address.split_once(']').ok_or(MatchReason::InvalidInput)?;
        (
            host,
            if tail.is_empty() {
                None
            } else {
                Some(tail.strip_prefix(':').ok_or(MatchReason::InvalidInput)?)
            },
        )
    } else if authority.matches(':').count() == 1 {
        let (host, port) = authority.rsplit_once(':').unwrap();
        (host, Some(port))
    } else {
        (authority, None)
    };
    if host.is_empty() {
        return Err(MatchReason::InvalidInput);
    }
    let port = port
        .map(|port| port.parse::<u16>().map_err(|_| MatchReason::InvalidInput))
        .transpose()?;
    Ok(ResourceIdentity::NetworkEndpoint {
        host: host.to_string(),
        scheme,
        port,
        path: (!path.is_empty()).then(|| path.to_string()),
    })
}
