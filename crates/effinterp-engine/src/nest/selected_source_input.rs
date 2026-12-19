//! Selected execution input evidence ties the bytes to their source
//! authorship and records a typed boundary when analysis cannot use them.

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain, ExecutionEdgeKind,
    ExecutionNode, Subject,
};

use super::{Nest, degrade_nested};
use crate::builder::{KNOWN_DOMAINS, PlanBuilder, SourceAuthorship};
use crate::{SourcePurpose, SourceRefusal};

#[derive(Clone)]
pub(crate) struct SelectedSourceInput {
    pub(crate) input: effinterp_proto::ExecutionInput,
    pub(crate) authorship: SourceAuthorship,
}

impl Nest<'_> {
    /// Build a direct selection in the requesting execution’s current component.
    pub(crate) fn source_input(
        &self,
        builder: &PlanBuilder,
        path: &str,
        purpose: SourcePurpose,
        content: effinterp_proto::ExecutionContent,
        component: &str,
    ) -> effinterp_proto::ExecutionInput {
        use effinterp_proto::*;
        ExecutionInput {
            role: if purpose == SourcePurpose::DependencySource {
                ExecutionInputRole::DependencyRequest
            } else {
                ExecutionInputRole::ExplicitInvocation
            },
            phase: if purpose == SourcePurpose::DependencySource {
                ExecutionPhase::Import
            } else {
                ExecutionPhase::Main
            },
            selected: Some(ResourceExpr::Concrete {
                identity: effinterp_proto::ResourceIdentity::FsPath {
                    path: path.to_string(),
                },
            }),
            assurance: ExecutionAssurance::Exact,
            selector: if purpose == SourcePurpose::DependencySource {
                ExecutionSelector::Dependency {
                    specifier: path.to_string(),
                }
            } else {
                ExecutionSelector::InvocationPath
            },
            requester: builder.current_execution(),
            requester_component: component.to_string(),
            selection: ExecutionSelection::Direct {
                request: path.to_string(),
            },
            content,
        }
    }

    pub(crate) fn source_authorship(&self, path: &str) -> SourceAuthorship {
        self.selected_source_inputs
            .borrow()
            .get(path)
            .map_or(SourceAuthorship::External, |source| {
                source.authorship.clone()
            })
    }

    pub(crate) fn source_is_widened(&self, path: &str) -> bool {
        self.selected_source_inputs
            .borrow()
            .get(path)
            .is_some_and(|source| {
                source.input.assurance == effinterp_proto::ExecutionAssurance::Widened
            })
    }

    /// Record `path` as a possible written module: a candidate of a module
    /// search whose winner is unknown, which a write of this call names, on
    /// every path or only on some. The write may be the file the search
    /// selects, so it is a possible code input (`Alternatives`) of `input`'s
    /// requester; which candidate wins stays the search's own gap.
    /// `candidates` is the search in order. False, recording nothing, unless
    /// such a write names `path`.
    pub(crate) fn record_possible_written_module(
        &self,
        builder: &mut PlanBuilder,
        path: &str,
        candidates: Vec<effinterp_proto::ResourceExpr>,
        mut input: effinterp_proto::ExecutionInput,
    ) -> bool {
        use effinterp_proto::{
            ExecutionAssurance, ExecutionContent, ExecutionInputReason, ExecutionSelection,
        };
        if !self.may_hold_named_source_write(builder, path) {
            return false;
        }
        input.assurance = ExecutionAssurance::Alternatives;
        input.selected = Some(crate::value::fs_path_resource(path));
        input.selection = ExecutionSelection::Search {
            candidates,
            selected: None,
        };
        input.content = ExecutionContent::Unobserved {
            reason: ExecutionInputReason::Stale,
        };
        let component = input.requester_component.clone();
        let selection = builder.next_execution();
        self.record_input_boundary(builder, path, input);
        let selection = builder.execution_at(selection).map(|_| selection);
        builder.module_input_effects(path, Some(&component), selection);
        true
    }

    pub(crate) fn record_source_boundary(
        &self,
        builder: &mut PlanBuilder,
        path: &str,
        purpose: SourcePurpose,
        content: effinterp_proto::ExecutionContent,
        component: &str,
    ) {
        let input = self.source_input(builder, path, purpose, content, component);
        self.record_input_boundary(builder, path, input);
    }

    pub(crate) fn record_input_boundary(
        &self,
        builder: &mut PlanBuilder,
        path: &str,
        input: effinterp_proto::ExecutionInput,
    ) {
        self.record_input_boundary_scoped(builder, path, input, None);
    }

    /// Limit uncertainty to the supplied domains without degrading nested coverage globally.
    pub(crate) fn record_input_boundary_scoped(
        &self,
        builder: &mut PlanBuilder,
        path: &str,
        input: effinterp_proto::ExecutionInput,
        domains: Option<&[&str]>,
    ) {
        let kind = match input.phase {
            effinterp_proto::ExecutionPhase::Import => ExecutionEdgeKind::Import,
            effinterp_proto::ExecutionPhase::Startup => ExecutionEdgeKind::Startup,
            effinterp_proto::ExecutionPhase::Preload => ExecutionEdgeKind::Preload,
            effinterp_proto::ExecutionPhase::NativeLoader => ExecutionEdgeKind::NativeLoader,
            effinterp_proto::ExecutionPhase::BuildHook => ExecutionEdgeKind::BuildHook,
            effinterp_proto::ExecutionPhase::PackageHook => ExecutionEdgeKind::PackageHook,
            effinterp_proto::ExecutionPhase::VcsHook => ExecutionEdgeKind::VcsHook,
            effinterp_proto::ExecutionPhase::Plugin => ExecutionEdgeKind::Plugin,
            _ => ExecutionEdgeKind::Interpreter,
        };
        let boundary = builder.boundary(Boundary {
            reason: if matches!(
                input.content,
                effinterp_proto::ExecutionContent::Observed { .. }
                    | effinterp_proto::ExecutionContent::Predicted { .. }
            ) {
                BoundaryReason::UNSUPPORTED_SOURCE
            } else {
                BoundaryReason::UNRECOVERABLE_SOURCE
            },
            class: BoundaryClass::Unresolved,
            scope: BoundaryScope::Invocation,
            affected_resource: input.selected.clone(),
            callee: None,
            domains: domains
                .unwrap_or(&KNOWN_DOMAINS)
                .iter()
                .map(|d| Domain::new(*d))
                .collect(),
            provenance: Vec::new(),
            limit: None,
            detail: Some(match &input.content {
                effinterp_proto::ExecutionContent::Observed { .. }
                | effinterp_proto::ExecutionContent::Predicted { .. } => {
                    "unsupported source".to_string()
                }
                effinterp_proto::ExecutionContent::Unobserved { reason } => {
                    format!("execution input unobserved: {reason:?}")
                }
            }),
        });
        let node = ExecutionNode {
            subject: Subject::Exec {
                argv: vec![path.to_string()],
                cwd: None,
                context: Default::default(),
            },
            boundary: Some(boundary),
            argv: Vec::new(),
            cwd: builder.current_execution_cwd(),
            environment: Default::default(),
            streams: Default::default(),
            prints_completion: false,
            function_output_unestablished: false,
            mounts: Vec::new(),
            source_span: None,
            realm: builder.current_realm(),
            process_table: builder.current_process_table(),
            assurance: input.assurance,
            evidence: Vec::new(),
            input: Some(input),
        };
        let unobserved_module = node.input.as_ref().and_then(|input| {
            let path = node.selected_source_path()?;
            (input.role == effinterp_proto::ExecutionInputRole::DependencyRequest
                && input.assurance == effinterp_proto::ExecutionAssurance::Exact
                && matches!(
                    input.content,
                    effinterp_proto::ExecutionContent::Unobserved {
                        reason: effinterp_proto::ExecutionInputReason::Stale,
                    }
                )
                && self.has_named_source_write(builder, path))
            .then(|| {
                let data =
                    builder.current_source_language() == Some("js") && path.ends_with(".json");
                (
                    path.to_string(),
                    (!data).then(|| input.requester_component.clone()),
                )
            })
        });
        builder.selected_input_effects(&node);
        if let Some(node) = builder.execution_node(node) {
            builder.execution_edge(node, kind, false, &[]);
            if let Some((path, component)) = unobserved_module {
                builder.module_input_effects(&path, component.as_deref(), Some(node));
            }
        }
        if domains.is_none() {
            degrade_nested(builder);
        }
    }

    pub(crate) fn record_unsupported_source(&self, builder: &mut PlanBuilder, path: &str) {
        let input = self
            .selected_source_inputs
            .borrow()
            .get(path)
            .map(|source| source.input.clone())
            .expect("resolved source evidence");
        self.record_input_boundary(builder, path, input);
    }
}

pub(super) fn set_predicted_source(
    input: &mut effinterp_proto::ExecutionInput,
    bytes: &[u8],
    subject_spans: Vec<effinterp_proto::ByteSpan>,
) -> SourceAuthorship {
    let written_from_subject = matches!(subject_spans.as_slice(), [span]
        if span.start == 0 && span.end as usize == bytes.len());
    input.content = effinterp_proto::ExecutionContent::Predicted {
        digest: effinterp_proto::content_digest(bytes),
        written_from_subject,
    };
    if written_from_subject {
        SourceAuthorship::Subject
    } else if subject_spans.is_empty() || bytes.contains(&0) {
        // Shell interpretation drops NUL bytes, so the raw ranges would drift.
        SourceAuthorship::External
    } else {
        SourceAuthorship::Mixed(subject_spans.into())
    }
}

pub(crate) fn source_refusal_reason(
    refusal: SourceRefusal,
) -> effinterp_proto::ExecutionInputReason {
    use crate::UnavailableReason;
    use effinterp_proto::ExecutionInputReason;
    match refusal {
        SourceRefusal::Limit {
            limit: "max_source_bytes",
        } => ExecutionInputReason::Oversize,
        SourceRefusal::Limit { limit } => ExecutionInputReason::BudgetRefused {
            limit: limit.to_string(),
        },
        SourceRefusal::Unavailable(reason) => match reason {
            UnavailableReason::Missing => ExecutionInputReason::Missing,
            UnavailableReason::Escapes => ExecutionInputReason::Escapes,
            UnavailableReason::NotAFile => ExecutionInputReason::NotAFile,
            UnavailableReason::PermissionDenied => ExecutionInputReason::PermissionDenied,
            UnavailableReason::DependencyDenied => ExecutionInputReason::DependencyNotTraversed,
            UnavailableReason::NamespaceDenied => ExecutionInputReason::NamespaceDenied,
            UnavailableReason::Stale => ExecutionInputReason::Stale,
            UnavailableReason::Mismatched => ExecutionInputReason::Mismatched,
            UnavailableReason::Ambiguous => ExecutionInputReason::Ambiguous,
        },
    }
}
