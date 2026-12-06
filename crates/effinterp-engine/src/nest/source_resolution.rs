//! Resolve source bytes from modeled writes or the caller’s resolver. An
//! ordered source search stops at the first candidate that is more than a miss.

use effinterp_proto::{ContainerStorage, ResourceExpr};

use super::selected_source_input::set_predicted_source;
use super::{Nest, SelectedSourceInput, source_refusal_reason};
use crate::builder::{PlanBuilder, SourceAuthorship};
use crate::{SourceNamespace, SourcePurpose, SourceRefusal, SourceRequest, SourceResponse};

#[derive(Clone)]
pub(crate) struct ProbedSource {
    path: String,
    namespace: SourceNamespace,
    purpose: SourcePurpose,
    requester_language: Option<String>,
    response: SourceResponse,
}

pub(crate) enum SourceResolution {
    AlreadySelected,
    Source { origin: String, source: String },
    Refused(SourceRefusal),
    UnsupportedEncoding,
    Unavailable,
}

pub(crate) enum SourceCandidate {
    Source(Vec<u8>),
    Written {
        bytes: Vec<u8>,
        conditional: bool,
        subject_spans: Vec<effinterp_proto::ByteSpan>,
    },
    Refused(SourceRefusal),
    ResolverUnavailable,
}

/// The first observed winner of an ordered source search, read under the
/// invocation budget without recording execution evidence.
pub(crate) enum SourceSearchObservation {
    Found { index: usize, bytes: Vec<u8> },
    Missing,
    Refused(SourceRefusal),
    ResolverUnavailable,
}

impl Nest<'_> {
    /// Resolver paths identify host repository files. A foreign realm can
    /// reach one only through an explicit bind mount; translation retains the
    /// host and container identities on the execution node.
    pub(crate) fn resolve_source(
        &self,
        builder: &mut PlanBuilder,
        path: &str,
        purpose: SourcePurpose,
    ) -> SourceResolution {
        self.resolve_source_file(
            builder,
            path,
            purpose,
            &builder.current_execution_component(),
        )
    }

    pub(crate) fn resolve_source_file(
        &self,
        builder: &mut PlanBuilder,
        path: &str,
        purpose: SourcePurpose,
        component: &str,
    ) -> SourceResolution {
        if self.source_resolution_disabled.get() {
            return SourceResolution::Unavailable;
        }
        let (namespace, path) = if builder.is_host_realm() {
            (self.source_namespace(path), path.to_string())
        } else {
            let Some(location) = self.mounted_source_location(builder, path) else {
                self.record_source_boundary(
                    builder,
                    path,
                    purpose,
                    effinterp_proto::ExecutionContent::Unobserved {
                        reason: effinterp_proto::ExecutionInputReason::NamespaceDenied,
                    },
                    component,
                );
                return SourceResolution::Unavailable;
            };
            location
        };
        self.resolve_source_selection(builder, path, namespace, purpose, component)
    }

    /// The resolver can see a container file through its bind mount.
    pub(crate) fn mounted_source_location(
        &self,
        builder: &PlanBuilder,
        path: &str,
    ) -> Option<(SourceNamespace, String)> {
        if !matches!(
            builder.current_realm(),
            effinterp_proto::ExecutionRealm::Container { .. }
        ) {
            return None;
        }
        let host = translate_mount(path, self.mounts.borrow().last()?)?;
        Some((self.source_namespace(&host), host))
    }

    /// The namespace a host path is resolved in: the repository view while a
    /// repository source runs, the host's otherwise.
    fn source_namespace(&self, host_path: &str) -> SourceNamespace {
        let base = self.current_source_cwd();
        if effinterp_proto::is_absolute_path(
            base.as_deref().unwrap_or(host_path),
            self.path_platform,
        ) {
            SourceNamespace::Host
        } else {
            SourceNamespace::Repository
        }
    }

    /// Whether `path` in the host realm resolves to bytes, asked without
    /// recording any evidence. A reader that wants the bytes only when it can
    /// have them asks this first, so a file it cannot read leaves no gap.
    pub(crate) fn host_source_readable(
        &self,
        builder: &PlanBuilder,
        path: &str,
        purpose: SourcePurpose,
    ) -> bool {
        builder.is_host_realm()
            && matches!(
                self.resolve_source_candidate(builder, path, self.source_namespace(path), purpose),
                SourceCandidate::Source(_) | SourceCandidate::Written { .. }
            )
    }

    pub(crate) fn resolve_source_selection(
        &self,
        builder: &mut PlanBuilder,
        path: String,
        namespace: SourceNamespace,
        purpose: SourcePurpose,
        component: &str,
    ) -> SourceResolution {
        let input = self.source_input(
            builder,
            &path,
            purpose,
            effinterp_proto::ExecutionContent::Unobserved {
                reason: effinterp_proto::ExecutionInputReason::ResolverUnavailable,
            },
            component,
        );
        self.resolve_execution_input(builder, path, namespace, purpose, input)
    }

    pub(crate) fn resolve_execution_input(
        &self,
        builder: &mut PlanBuilder,
        path: String,
        namespace: SourceNamespace,
        purpose: SourcePurpose,
        mut input: effinterp_proto::ExecutionInput,
    ) -> SourceResolution {
        use effinterp_proto::ExecutionContent;
        if builder.runtime_input_recorded(&path, &input) {
            return SourceResolution::AlreadySelected;
        }
        let sourced_shell_file = input.requester_component == "shell";
        match self.resolve_source_candidate_with_prediction(
            builder,
            &path,
            namespace,
            purpose,
            sourced_shell_file,
        ) {
            candidate @ (SourceCandidate::Source(_) | SourceCandidate::Written { .. }) => {
                builder.note_code_read(&path);
                self.admit_execution_source(
                    builder,
                    path,
                    candidate,
                    input,
                    |builder, path, input| {
                        self.record_input_boundary(builder, path, input);
                    },
                )
            }
            SourceCandidate::Refused(refusal) => {
                note_unread_executed_input(builder, purpose, refusal);
                input.content = ExecutionContent::Unobserved {
                    reason: source_refusal_reason(refusal),
                };
                self.record_input_boundary(builder, &path, input);
                SourceResolution::Refused(refusal)
            }
            SourceCandidate::ResolverUnavailable => {
                self.record_input_boundary(builder, &path, input);
                SourceResolution::Unavailable
            }
        }
    }

    /// Resolve one ordered runtime search without retaining losing candidates
    /// as selected-input nodes. The resolver sees only candidates up to the
    /// first winner.
    pub(crate) fn resolve_execution_search(
        &self,
        builder: &mut PlanBuilder,
        candidates: Vec<(SourceNamespace, String)>,
        purpose: SourcePurpose,
        input: effinterp_proto::ExecutionInput,
        record_missing: bool,
    ) -> (SourceResolution, bool) {
        self.resolve_execution_search_with(
            builder,
            candidates,
            purpose,
            input,
            record_missing,
            |_, _| {},
            |builder, path, input| self.record_input_boundary(builder, path, input),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn resolve_execution_search_with(
        &self,
        builder: &mut PlanBuilder,
        candidates: Vec<(SourceNamespace, String)>,
        purpose: SourcePurpose,
        mut input: effinterp_proto::ExecutionInput,
        record_missing: bool,
        select: impl FnOnce(usize, &mut effinterp_proto::ExecutionInput),
        mut record_gap: impl FnMut(&mut PlanBuilder, &str, effinterp_proto::ExecutionInput),
    ) -> (SourceResolution, bool) {
        use effinterp_proto::{
            ExecutionAssurance, ExecutionContent, ExecutionInputReason, ExecutionSelection,
            ResourceIdentity,
        };
        let resources = candidates
            .iter()
            .map(|(_, path)| ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path: path.clone() },
            })
            .collect::<Vec<_>>();
        input.selected = None;
        input.selection = ExecutionSelection::Search {
            candidates: resources.clone(),
            selected: None,
        };
        // Every earlier candidate missed, so a recorded one here is the file
        // this search selects, and it has already run.
        for (index, (namespace, path)) in candidates.iter().enumerate() {
            if builder.runtime_input_recorded(path, &input)
                || (purpose == SourcePurpose::DependencySource
                    && builder.dependency_source_recorded(path))
            {
                return (SourceResolution::AlreadySelected, false);
            }
            match self.resolve_source_candidate(builder, path, *namespace, purpose) {
                candidate @ (SourceCandidate::Source(_) | SourceCandidate::Written { .. }) => {
                    input.selected = Some(resources[index].clone());
                    input.selection = ExecutionSelection::Search {
                        candidates: resources,
                        selected: Some(index as u32),
                    };
                    select(index, &mut input);
                    return (
                        self.admit_execution_source(
                            builder,
                            path.clone(),
                            candidate,
                            input,
                            record_gap,
                        ),
                        false,
                    );
                }
                SourceCandidate::Refused(SourceRefusal::Unavailable(
                    crate::UnavailableReason::Missing | crate::UnavailableReason::NotAFile,
                )) => {}
                SourceCandidate::Refused(refusal) => {
                    note_unread_executed_input(builder, purpose, refusal);
                    // The earlier candidates missed. A named write can establish
                    // the file that wins the dependency search even though its
                    // new bytes are not available to the analyzer.
                    if purpose == SourcePurpose::DependencySource
                        && matches!(
                            refusal,
                            SourceRefusal::Unavailable(crate::UnavailableReason::Stale)
                        )
                        && self.has_named_source_write(builder, path)
                    {
                        input.selected = Some(resources[index].clone());
                        input.selection = ExecutionSelection::Search {
                            candidates: resources,
                            selected: Some(index as u32),
                        };
                        select(index, &mut input);
                    } else {
                        input.assurance = ExecutionAssurance::Widened;
                    }
                    input.content = ExecutionContent::Unobserved {
                        reason: source_refusal_reason(refusal),
                    };
                    record_gap(builder, path, input);
                    return (SourceResolution::Refused(refusal), false);
                }
                SourceCandidate::ResolverUnavailable => {
                    input.assurance = ExecutionAssurance::Widened;
                    record_gap(builder, path, input);
                    return (SourceResolution::Unavailable, false);
                }
            }
        }
        if record_missing {
            input.assurance = ExecutionAssurance::Widened;
            input.content = ExecutionContent::Unobserved {
                reason: ExecutionInputReason::Missing,
            };
            let request = candidates.first().map_or_else(
                || input.requester_component.clone(),
                |(_, path)| path.clone(),
            );
            record_gap(builder, &request, input);
        }
        (SourceResolution::Unavailable, true)
    }

    /// Observe an ordered search; missing and non-file candidates fall through.
    /// Callers record the evidence once they know where the search is used.
    pub(crate) fn observe_source_search(
        &self,
        builder: &PlanBuilder,
        candidates: &[(SourceNamespace, String)],
        purpose: SourcePurpose,
    ) -> SourceSearchObservation {
        for (index, (namespace, path)) in candidates.iter().enumerate() {
            match self.resolve_source_candidate(builder, path, *namespace, purpose) {
                SourceCandidate::Source(bytes) => {
                    return SourceSearchObservation::Found { index, bytes };
                }
                SourceCandidate::Written { .. } => {
                    return SourceSearchObservation::Refused(SourceRefusal::Unavailable(
                        crate::UnavailableReason::Stale,
                    ));
                }
                SourceCandidate::Refused(SourceRefusal::Unavailable(
                    crate::UnavailableReason::Missing | crate::UnavailableReason::NotAFile,
                )) => {}
                SourceCandidate::Refused(refusal) => {
                    return SourceSearchObservation::Refused(refusal);
                }
                SourceCandidate::ResolverUnavailable => {
                    return SourceSearchObservation::ResolverUnavailable;
                }
            }
        }
        SourceSearchObservation::Missing
    }

    /// Whether a definite, ordered write names this source but leaves its bytes
    /// unknown. Alias uncertainty, a deletion, and a conditional write do not
    /// establish a search winner.
    pub(crate) fn has_named_source_write(&self, builder: &PlanBuilder, path: &str) -> bool {
        matches!(
            builder.written_source(path, |resource, path| self
                .source_mutation_may_alias(resource, path)),
            crate::builder::WrittenSource::Stale { named_write: true }
        )
    }

    pub(crate) fn source_mutation_may_alias(&self, resource: &ResourceExpr, path: &str) -> bool {
        if self.budget.timed_out() {
            return true;
        }
        self.resolver.is_none_or(|resolver| {
            !resolver.source_mutation_disjoint(
                resource,
                SourceRequest {
                    path,
                    namespace: if effinterp_proto::is_absolute_path(path, self.path_platform) {
                        SourceNamespace::Host
                    } else {
                        SourceNamespace::Repository
                    },
                    purpose: SourcePurpose::InvocationInput,
                    requester_language: None,
                },
            )
        })
    }

    /// Read data under the same admission and mutation rules as source, without
    /// claiming that the file is an executable input. The caller owns any gap.
    pub(crate) fn resolve_data_file(
        &self,
        builder: &PlanBuilder,
        path: &str,
        namespace: SourceNamespace,
    ) -> SourceResolution {
        if !builder.is_host_realm() {
            return SourceResolution::Unavailable;
        }
        self.resolve_host_data_file(builder, path, namespace)
    }

    /// `resolve_data_file` for a path already in the resolver's namespace,
    /// such as one translated through a container's bind mount.
    pub(super) fn resolve_host_data_file(
        &self,
        builder: &PlanBuilder,
        path: &str,
        namespace: SourceNamespace,
    ) -> SourceResolution {
        match self.resolve_source_candidate(
            builder,
            path,
            namespace,
            SourcePurpose::InvocationInput,
        ) {
            SourceCandidate::Source(bytes)
            | SourceCandidate::Written {
                bytes,
                conditional: false,
                ..
            } => match String::from_utf8(bytes) {
                Ok(source) => SourceResolution::Source {
                    origin: path.into(),
                    source,
                },
                Err(_) => SourceResolution::UnsupportedEncoding,
            },
            SourceCandidate::Written {
                conditional: true, ..
            } => SourceResolution::Refused(SourceRefusal::Unavailable(
                crate::UnavailableReason::Ambiguous,
            )),
            SourceCandidate::Refused(refusal) => SourceResolution::Refused(refusal),
            SourceCandidate::ResolverUnavailable => SourceResolution::Unavailable,
        }
    }

    /// Modeled writes take precedence over the initial bytes from the resolver.
    pub(crate) fn resolve_source_candidate(
        &self,
        builder: &PlanBuilder,
        path: &str,
        namespace: SourceNamespace,
        purpose: SourcePurpose,
    ) -> SourceCandidate {
        self.resolve_source_candidate_with_prediction(builder, path, namespace, purpose, false)
    }

    fn resolve_source_candidate_with_prediction(
        &self,
        builder: &PlanBuilder,
        path: &str,
        namespace: SourceNamespace,
        purpose: SourcePurpose,
        sourced_shell_file: bool,
    ) -> SourceCandidate {
        if self.source_resolution_disabled.get() {
            return SourceCandidate::ResolverUnavailable;
        }
        // A name this invocation created as a link is not the file the reader
        // opens; the file it points at is. Resolve that first so the mutation
        // history and the resolver are both asked about one path.
        let aliased = (namespace == SourceNamespace::Host)
            .then(|| builder.created_alias_path(path))
            .flatten();
        let path = aliased.as_ref().map_or(path, |(path, _)| path.as_str());
        let refusal = if self.budget.timed_out() {
            Some(SourceRefusal::Limit {
                limit: "invocation_deadline",
            })
        } else if self.budget.remaining() == 0 {
            Some(SourceRefusal::Limit {
                limit: "max_execution_nodes",
            })
        } else if builder.execution_depth() >= self.limits.max_execution_depth {
            Some(SourceRefusal::Limit {
                limit: "max_execution_depth",
            })
        } else if builder.execution_fanout() >= self.limits.max_execution_fanout {
            Some(SourceRefusal::Limit {
                limit: "max_execution_fanout",
            })
        } else if self.budget.exhausted() {
            Some(SourceRefusal::Limit {
                limit: if self.budget.bytes_saturated() {
                    "max_analysis_bytes"
                } else if self.budget.steps_saturated() {
                    "max_analysis_steps"
                } else {
                    "max_execution_nodes"
                },
            })
        } else if !self.resolved_invocation_sources.borrow().contains(path)
            && self.resolved_invocation_sources.borrow().len() as u64
                >= self.limits.max_resolved_source_files
        {
            Some(SourceRefusal::Limit {
                limit: "max_resolved_source_files",
            })
        } else {
            None
        };
        if let Some(refusal) = refusal {
            return SourceCandidate::Refused(refusal);
        }
        // A descriptor path names bytes the launching shell supplied, not a
        // file on the host.
        let inherited = (namespace == SourceNamespace::Host)
            .then(|| self.budget.descriptor_content_at(path))
            .flatten()
            .and_then(|content| content.as_literal().map(str::to_owned))
            .map(|bytes| crate::builder::WrittenSource::Exact {
                bytes: bytes.into_bytes(),
                subject_spans: Vec::new(),
            });
        let written = inherited.unwrap_or_else(|| {
            builder.written_source(path, |resource, path| {
                self.source_mutation_may_alias(resource, path)
            })
        });
        if self.budget.timed_out() {
            return SourceCandidate::Refused(SourceRefusal::Limit {
                limit: "invocation_deadline",
            });
        }
        let (written, conditional) = match written {
            crate::builder::WrittenSource::Conditional { source, .. } => (*source, true),
            source => (source, false),
        };
        let (copied, appended) = match written {
            crate::builder::WrittenSource::Host => (None, None),
            crate::builder::WrittenSource::Copied { path, .. } => (Some(path), None),
            crate::builder::WrittenSource::Appended {
                prefix,
                bytes,
                subject_spans,
            } => (Some(prefix), Some((bytes, subject_spans))),
            crate::builder::WrittenSource::Exact {
                bytes,
                subject_spans,
            } => {
                return if bytes.len() as u64 > self.limits.max_source_bytes {
                    SourceCandidate::Refused(SourceRefusal::Limit {
                        limit: "max_source_bytes",
                    })
                } else if !self.budget.try_charge_bytes(bytes.len() as u64) {
                    SourceCandidate::Refused(SourceRefusal::Limit {
                        limit: "max_analysis_bytes",
                    })
                } else {
                    SourceCandidate::Written {
                        bytes,
                        conditional,
                        subject_spans,
                    }
                };
            }
            crate::builder::WrittenSource::BackgroundPid(..)
            | crate::builder::WrittenSource::JsonFields(_)
            | crate::builder::WrittenSource::Stale { .. } => {
                return SourceCandidate::Refused(SourceRefusal::Unavailable(
                    crate::UnavailableReason::Stale,
                ));
            }
            crate::builder::WrittenSource::Ambiguous
            | crate::builder::WrittenSource::Conditional { .. } => {
                return SourceCandidate::Refused(SourceRefusal::Unavailable(
                    crate::UnavailableReason::Ambiguous,
                ));
            }
        };
        let Some(resolver) = self.resolver else {
            return SourceCandidate::ResolverUnavailable;
        };
        let observed_path = copied.as_deref().unwrap_or(path);
        self.resolved_invocation_sources
            .borrow_mut()
            .insert(observed_path.to_string());
        let requester_language = builder.current_source_language();
        if sourced_shell_file
            && copied.is_none()
            && let Some(predicted) = resolver.predicted_source(SourceRequest {
                path: observed_path,
                namespace,
                purpose,
                requester_language,
            })
        {
            let (content, authored) = match predicted {
                Ok(predicted) => predicted,
                Err(refusal) => return SourceCandidate::Refused(refusal),
            };
            let len = content.len();
            if len as u64 > self.limits.max_source_bytes {
                return SourceCandidate::Refused(SourceRefusal::Limit {
                    limit: "max_source_bytes",
                });
            }
            if self.budget.timed_out() {
                return SourceCandidate::Refused(SourceRefusal::Limit {
                    limit: "invocation_deadline",
                });
            }
            if !self.budget.try_charge_bytes(len as u64) {
                return SourceCandidate::Refused(SourceRefusal::Limit {
                    limit: "max_analysis_bytes",
                });
            }
            let subject_spans = if authored
                && let Ok(end) = u32::try_from(len)
                && end > 0
            {
                vec![effinterp_proto::ByteSpan { start: 0, end }]
            } else {
                Vec::new()
            };
            return SourceCandidate::Written {
                bytes: content.as_bytes().to_vec(),
                conditional: false,
                subject_spans,
            };
        }
        let cached = self.probed_sources.borrow().iter().position(|source| {
            source.path == observed_path
                && source.namespace == namespace
                && source.purpose == purpose
                && source.requester_language.as_deref() == requester_language
        });
        let response = match cached {
            Some(index) if self.budget.measuring() => {
                self.probed_sources.borrow()[index].response.clone()
            }
            Some(index) => self.probed_sources.borrow_mut().remove(index).response,
            None => resolver.resolve(SourceRequest {
                path: observed_path,
                namespace,
                purpose,
                requester_language,
            }),
        };
        if self.budget.timed_out() {
            return SourceCandidate::Refused(SourceRefusal::Limit {
                limit: "invocation_deadline",
            });
        }
        if cached.is_none() && self.budget.measuring() {
            let bytes = match &response {
                SourceResponse::Source(bytes) => bytes.len() as u64,
                SourceResponse::Refused(_) => 0,
            };
            if bytes <= self.limits.max_source_bytes
                && !matches!(
                    response,
                    SourceResponse::Refused(SourceRefusal::Limit { .. })
                )
            {
                let retained = bytes
                    + observed_path.len() as u64
                    + requester_language.map_or(0, str::len) as u64
                    + std::mem::size_of::<ProbedSource>() as u64;
                if !self.budget.try_charge_bytes(retained) {
                    return SourceCandidate::Refused(SourceRefusal::Limit {
                        limit: "max_analysis_bytes",
                    });
                }
                self.probed_sources.borrow_mut().push(ProbedSource {
                    path: observed_path.to_string(),
                    namespace,
                    purpose,
                    requester_language: requester_language.map(str::to_string),
                    response: response.clone(),
                });
            }
        }
        match response {
            SourceResponse::Source(mut bytes) => {
                let size = bytes
                    .len()
                    .saturating_add(appended.as_ref().map_or(0, |(tail, _)| tail.len()));
                let limit = if size as u64 > self.limits.max_source_bytes {
                    Some("max_source_bytes")
                } else if !self.budget.try_charge_bytes(size as u64) {
                    Some("max_analysis_bytes")
                } else {
                    None
                };
                if let Some(limit) = limit {
                    SourceCandidate::Refused(SourceRefusal::Limit { limit })
                } else if copied.is_some() {
                    let mut subject_spans = Vec::new();
                    if let Some((tail, spans)) = appended {
                        if let Ok(offset) = u32::try_from(bytes.len()) {
                            subject_spans.extend(spans.into_iter().filter_map(|span| {
                                Some(effinterp_proto::ByteSpan {
                                    start: span.start.checked_add(offset)?,
                                    end: span.end.checked_add(offset)?,
                                })
                            }));
                        }
                        bytes.extend(tail);
                    }
                    SourceCandidate::Written {
                        bytes,
                        conditional,
                        subject_spans,
                    }
                } else {
                    SourceCandidate::Source(bytes)
                }
            }
            SourceResponse::Refused(refusal) => SourceCandidate::Refused(refusal),
        }
    }

    fn admit_execution_source(
        &self,
        builder: &mut PlanBuilder,
        path: String,
        candidate: SourceCandidate,
        mut input: effinterp_proto::ExecutionInput,
        mut record_gap: impl FnMut(&mut PlanBuilder, &str, effinterp_proto::ExecutionInput),
    ) -> SourceResolution {
        let (bytes, subject_spans, conditional) = match candidate {
            SourceCandidate::Source(bytes) => (bytes, None, false),
            SourceCandidate::Written {
                bytes,
                conditional,
                subject_spans,
            } => (bytes, Some(subject_spans), conditional),
            _ => unreachable!(),
        };
        if conditional {
            input.content = effinterp_proto::ExecutionContent::Unobserved {
                reason: effinterp_proto::ExecutionInputReason::Ambiguous,
            };
            record_gap(builder, &path, input.clone());
            input.assurance = effinterp_proto::ExecutionAssurance::Widened;
        }
        let authorship = if let Some(spans) = subject_spans {
            set_predicted_source(&mut input, &bytes, spans)
        } else {
            input.content = effinterp_proto::ExecutionContent::Observed {
                digest: effinterp_proto::content_digest(&bytes),
            };
            SourceAuthorship::External
        };
        self.selected_source_inputs.borrow_mut().insert(
            path.clone(),
            SelectedSourceInput {
                input: input.clone(),
                authorship,
            },
        );
        match String::from_utf8(bytes) {
            Ok(source) => SourceResolution::Source {
                origin: path,
                source,
            },
            Err(_) => {
                record_gap(builder, &path, input);
                SourceResolution::UnsupportedEncoding
            }
        }
    }

    pub(crate) fn source_siblings(&self, path: &str) -> Option<Vec<String>> {
        if self.source_resolution_disabled.get() || self.budget.timed_out() {
            return None;
        }
        self.resolver?.siblings(path)
    }
}

/// Translate through the effective bind mount into the resolver's filesystem.
pub(super) fn translate_mount(path: &str, mounts: &[ContainerStorage]) -> Option<String> {
    let (host, suffix) = crate::paths::mounted_path(path, mounts, false)?;
    let ResourceExpr::Concrete {
        identity: effinterp_proto::ResourceIdentity::FsPath { path: host },
    } = host
    else {
        return None;
    };
    if suffix.is_empty() {
        Some(host.clone())
    } else {
        Some(effinterp_proto::normalize_path(
            &format!("{host}/{suffix}"),
            effinterp_proto::PathPlatform::Posix,
        ))
    }
}

/// An executed input refused at the depth bound may hold any program, however
/// it was reached: launched, sourced, fed on stdin or captured. A size refusal
/// counts only for a launched script, because an executable named by path may
/// be a large binary.
fn note_unread_executed_input(
    builder: &mut PlanBuilder,
    purpose: SourcePurpose,
    refusal: SourceRefusal,
) {
    let unread = match refusal {
        SourceRefusal::Limit {
            limit: "max_execution_depth",
        } => true,
        SourceRefusal::Limit {
            limit: "max_source_bytes",
        } => purpose == SourcePurpose::LaunchedScript,
        _ => false,
    };
    if unread {
        builder.note_executed_input_limit();
    }
}
