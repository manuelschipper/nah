use effinterp_engine::SourceResolver;

use crate::is_executable;

/// The repository source resolver serves bytes only for paths admitted by the
/// crawl. A leading slash in a repository request denotes the repository root.
pub(crate) struct RepoResolver {
    pub(crate) root: std::path::PathBuf,
    pub(crate) max_file_bytes: u64,
    pub(crate) admitted: std::collections::BTreeSet<String>,
}

impl SourceResolver for RepoResolver {
    fn matching(&self, pattern: &effinterp_engine::SourcePattern) -> Option<Vec<String>> {
        Some(
            self.admitted
                .iter()
                .filter(|path| pattern.matches(path))
                .cloned()
                .collect(),
        )
    }

    fn source_mutation_disjoint(
        &self,
        resource: &effinterp_proto::ResourceExpr,
        request: effinterp_engine::SourceRequest<'_>,
    ) -> bool {
        crate::ShallowSourceResolver::new(&self.root, "", self.max_file_bytes)
            .is_ok_and(|resolver| resolver.source_mutation_disjoint(resource, request))
    }

    fn resolve(
        &self,
        request: effinterp_engine::SourceRequest<'_>,
    ) -> effinterp_engine::SourceResponse {
        use effinterp_engine::{SourceNamespace, SourceRefusal, SourceResponse, UnavailableReason};
        if request.namespace == SourceNamespace::Host {
            return SourceResponse::Refused(SourceRefusal::Unavailable(
                UnavailableReason::NamespaceDenied,
            ));
        }
        if request.purpose == effinterp_engine::SourcePurpose::DependencySource
            && matches!(
                request.requester_language,
                Some("js" | "ts" | "ruby" | "python")
            )
        {
            return SourceResponse::Refused(SourceRefusal::Unavailable(
                UnavailableReason::DependencyDenied,
            ));
        }
        let rel = request.path.trim_start_matches('/');
        if rel.is_empty() || rel.split('/').any(|s| s == "..") || !self.admitted.contains(rel) {
            return SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::Missing));
        }
        let file = self.root.join(rel);
        // Repository source is untrusted: like the crawl, never follow a
        // symlink out of the tree, and respect the file-size bound.
        let Ok(meta) = std::fs::symlink_metadata(&file) else {
            return SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::Missing));
        };
        if !meta.is_file() || meta.len() > self.max_file_bytes {
            return SourceResponse::Refused(if meta.is_file() {
                SourceRefusal::Limit {
                    limit: "max_source_bytes",
                }
            } else {
                SourceRefusal::Unavailable(UnavailableReason::NotAFile)
            });
        }
        if request.purpose == effinterp_engine::SourcePurpose::ExecutableInput
            && !is_executable(&meta)
        {
            return SourceResponse::Refused(SourceRefusal::Unavailable(
                UnavailableReason::NotAFile,
            ));
        }
        std::fs::read(file).map_or_else(
            |_| SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::Missing)),
            SourceResponse::Source,
        )
    }

    fn python_native_candidates_absent(
        &self,
        request: effinterp_engine::SourceRequest<'_>,
    ) -> bool {
        request.namespace == effinterp_engine::SourceNamespace::Repository
            && crate::shallow::python_native_candidates_absent(
                &self.root,
                request.path.trim_start_matches('/'),
            )
    }

    fn siblings(&self, path: &str) -> Option<Vec<String>> {
        let rel = path.trim_start_matches('/');
        let parent = rel.rsplit_once('/').map_or("", |(parent, _)| parent);
        Some(
            self.admitted
                .iter()
                .filter(|candidate| {
                    candidate.as_str() != rel
                        && candidate
                            .rsplit_once('/')
                            .map_or("", |(candidate_parent, _)| candidate_parent)
                            == parent
                })
                .cloned()
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repository_resolver_refuses_host_namespace() {
        let resolver = RepoResolver {
            root: Default::default(),
            max_file_bytes: 1,
            admitted: Default::default(),
        };
        assert_eq!(
            effinterp_engine::SourceResolver::resolve(
                &resolver,
                effinterp_engine::SourceRequest {
                    path: "/work/script.py",
                    namespace: effinterp_engine::SourceNamespace::Host,
                    purpose: effinterp_engine::SourcePurpose::InvocationInput,
                    requester_language: None,
                },
            ),
            effinterp_engine::SourceResponse::Refused(
                effinterp_engine::SourceRefusal::Unavailable(
                    effinterp_engine::UnavailableReason::NamespaceDenied,
                ),
            )
        );
        for language in ["js", "ts", "ruby"] {
            for path in ["cli", "cli.js", "cli.ts", "cli.rb"] {
                assert_eq!(
                    resolver.resolve(effinterp_engine::SourceRequest {
                        path,
                        namespace: effinterp_engine::SourceNamespace::Repository,
                        purpose: effinterp_engine::SourcePurpose::DependencySource,
                        requester_language: Some(language),
                    }),
                    effinterp_engine::SourceResponse::Refused(
                        effinterp_engine::SourceRefusal::Unavailable(
                            effinterp_engine::UnavailableReason::DependencyDenied,
                        ),
                    )
                );
            }
        }
        assert_eq!(
            effinterp_engine::SourceResolver::python_extension_suffixes(
                &resolver,
                "python3.12",
                Some("/work"),
            ),
            None,
        );
    }
}
