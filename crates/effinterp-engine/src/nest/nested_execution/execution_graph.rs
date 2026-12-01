//! Limit refusals and active-node cycles record a widened execution in
//! the graph before the transition can enter a new frame.

use std::collections::BTreeMap;

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryRef, BoundaryScope, CoverageLevel, Domain,
    ExecutionAssurance, ExecutionEdgeKind, ExecutionNode, ExecutionNodeRef, ExecutionRealm,
    ProvenanceKind, ProvenanceRef, ResourceExpr, Subject,
};

use super::{EnvironmentInheritance, Nest, ResolvedTransition, Transition, word_resource};
use crate::builder::{KNOWN_DOMAINS, PlanBuilder};
use crate::nest::Charge;
use crate::word::Word;

/// Whether a nested transition may proceed, or why it was refused.
pub(super) enum NestedTransitionGuard {
    Proceed,
    Refused,
}

/// Degrade every known domain to partial: a lost nested transition could
/// affect any of them, so none may read as safe by being absent.
pub(crate) fn degrade_nested(builder: &mut PlanBuilder) {
    builder.global_opacity(CoverageLevel::Partial);
}

impl Nest<'_> {
    /// Check structural limits and charge the budget for one nested transition. On refusal
    /// the saturation boundary/coverage is recorded once and the transition is
    /// closed as opaque against `subject`.
    pub(super) fn guard(
        &self,
        builder: &mut PlanBuilder,
        transition: &ResolvedTransition,
        provenance: &[ProvenanceRef],
        depth: u64,
    ) -> NestedTransitionGuard {
        if builder.execution_fanout() >= self.limits.max_execution_fanout {
            if builder.note_execution_saturated() {
                degrade_nested(builder);
                self.record_opaque(
                    builder,
                    transition,
                    provenance,
                    BoundaryReason::EXECUTION_LIMIT,
                    "max_execution_fanout",
                );
            }
            return NestedTransitionGuard::Refused;
        }
        if depth + 1 >= self.limits.max_execution_depth {
            // What the transition would run is unread, so the call fails
            // closed rather than delegating with a gap.
            builder.note_executed_input_limit();
            let first_in_scope = builder.note_execution_saturated();
            if self.budget.note_depth_saturated() {
                degrade_nested(builder);
            }
            if first_in_scope {
                self.record_opaque(
                    builder,
                    transition,
                    provenance,
                    BoundaryReason::EXECUTION_LIMIT,
                    "max_execution_depth",
                );
            }
            return NestedTransitionGuard::Refused;
        }
        match self.budget.try_charge() {
            Charge::Ok => {}
            Charge::Saturated => {
                if self.budget.note_nodes_saturated() {
                    degrade_nested(builder);
                }
                self.record_opaque(
                    builder,
                    transition,
                    provenance,
                    BoundaryReason::EXECUTION_LIMIT,
                    "max_execution_nodes",
                );
                return NestedTransitionGuard::Refused;
            }
            Charge::StepsSaturated => {
                builder.note_saturated_at("max_analysis_steps", None);
                self.record_opaque(
                    builder,
                    transition,
                    provenance,
                    BoundaryReason::EXECUTION_LIMIT,
                    if self.budget.timed_out() {
                        "invocation_deadline"
                    } else {
                        "max_analysis_steps"
                    },
                );
                return NestedTransitionGuard::Refused;
            }
            Charge::Starved => {
                if self.budget.note_window_starved() {
                    degrade_nested(builder);
                }
                self.record_opaque(
                    builder,
                    transition,
                    provenance,
                    BoundaryReason::BRANCH_STARVED,
                    "max_execution_nodes",
                );
                return NestedTransitionGuard::Refused;
            }
        }
        NestedTransitionGuard::Proceed
    }

    /// Record a nested transition that will be analyzed, returning the
    /// provenance node subsequent effects should trace through. `origin` is
    /// the resolved file the subject's source was read from, when file-backed.
    pub(super) fn record_analyzed(
        &self,
        builder: &mut PlanBuilder,
        transition: ResolvedTransition,
        provenance: &[ProvenanceRef],
        additional_evidence: &[ProvenanceRef],
    ) -> Option<(ExecutionNodeRef, ProvenanceRef)> {
        let kind = transition.kind;
        let source_authorship = if let Some(path) = &transition.origin {
            self.source_authorship(path)
        } else {
            transition.source_authorship.clone().unwrap_or_else(|| {
                builder
                    .source_from_subject(provenance.first().copied())
                    .into()
            })
        };
        let mut evidence = provenance.to_vec();
        evidence.extend(additional_evidence);
        let mut node = execution_node(self, builder, transition, &evidence, None);
        // Environment evidence explains values; the call site owns the span.
        node.source_span = builder.source_span(provenance);
        builder.selected_input_effects(&node);
        let kind = if node
            .input
            .as_ref()
            .is_some_and(|input| input.phase == effinterp_proto::ExecutionPhase::Import)
        {
            ExecutionEdgeKind::Import
        } else {
            kind
        };
        let node = builder.execution_node(node)?;
        builder.set_source_authorship(node, source_authorship);
        builder.execution_edge(node, kind, false, &evidence);
        let scope = builder.node(ProvenanceKind::Execution { node: node.0 }, provenance);
        Some((node, scope))
    }

    fn record_opaque(
        &self,
        builder: &mut PlanBuilder,
        transition: &ResolvedTransition,
        provenance: &[ProvenanceRef],
        reason: BoundaryReason,
        limit_name: &str,
    ) -> Option<ProvenanceRef> {
        let boundary: BoundaryRef = builder.boundary(Boundary {
            reason,
            class: BoundaryClass::Limit,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: KNOWN_DOMAINS.iter().map(|d| Domain::new(*d)).collect(),
            provenance: provenance.to_vec(),
            limit: Some(limit_name.to_string()),
            detail: None,
        });
        let mut node = execution_node(
            self,
            builder,
            transition.clone(),
            provenance,
            Some(boundary),
        );
        node.assurance = ExecutionAssurance::Widened;
        let node = builder.execution_node(node)?;
        builder.execution_edge(node, ExecutionEdgeKind::Widening, false, provenance);
        Some(builder.node(ProvenanceKind::Execution { node: node.0 }, provenance))
    }

    /// Record a site reached after its current execution scope has already
    /// saturated. The caller may still retain source-local command heads, but
    /// the refused nested transition remains explicit in the execution graph.
    pub(crate) fn record_refused_nested_with_cwd(
        &self,
        builder: &mut PlanBuilder,
        subject: Subject,
        provenance: &[ProvenanceRef],
        depth: u64,
        cwd_resource: Option<ResourceExpr>,
        cwd_node: Option<ProvenanceRef>,
    ) -> Option<ProvenanceRef> {
        let (reason, limit_name) = if builder.execution_fanout() >= self.limits.max_execution_fanout
        {
            (BoundaryReason::EXECUTION_LIMIT, "max_execution_fanout")
        } else if depth + 1 >= self.limits.max_execution_depth {
            builder.note_executed_input_limit();
            (BoundaryReason::EXECUTION_LIMIT, "max_execution_depth")
        } else {
            self.budget.exhausted_boundary()?
        };
        let request = Transition::file(subject).cwd(cwd_resource, cwd_node);
        let (environment, _, _, _) = self.inherited_environment(&request);
        let transition = request.resolve(self, builder, environment);
        if self.record_cycle(builder, &transition, provenance) {
            return None;
        }
        self.record_opaque(builder, &transition, provenance, reason, limit_name)
    }

    pub(super) fn record_cycle(
        &self,
        builder: &mut PlanBuilder,
        transition: &ResolvedTransition,
        provenance: &[ProvenanceRef],
    ) -> bool {
        let candidate = execution_node(self, builder, transition.clone(), provenance, None);
        let Some(target) = builder.active_execution(&candidate) else {
            return false;
        };
        let self_launch = (transition.kind == ExecutionEdgeKind::Launch)
            .then(|| self.current_script.borrow().clone())
            .flatten()
            .is_some_and(|(origin, source)| {
                let cwd = match &transition.subject {
                    Subject::Exec { cwd, .. } => cwd.as_deref(),
                    _ => None,
                };
                matches!(transition.subject, Subject::Exec { .. })
                    && crate::shell::literal_child_shell_self_launch(&source, &origin, cwd)
            });
        if self_launch {
            builder.effect(effinterp_proto::Effect {
                request_assurance: effinterp_proto::RequestAssurance::Conservative,
                id: Default::default(),
                operation: effinterp_proto::Operation::new("process.code_execution"),
                resource: ResourceExpr::Concrete {
                    identity: crate::paths::process_identity_with_cwd(
                        &[crate::word::Word::literal("sh")],
                        transition.cwd.clone(),
                    ),
                },
                attributes: BTreeMap::from([
                    (
                        "source".into(),
                        effinterp_proto::AttrValue::String("loop".into()),
                    ),
                    (
                        "process_growth".into(),
                        effinterp_proto::AttrValue::String("unbounded_background_recursion".into()),
                    ),
                ]),
                modality: effinterp_proto::Modality::May,
                realm: transition.realm.clone(),
                condition: None,
                execution: effinterp_proto::ExecutionNodeRef(0),
                provenance: provenance.to_vec(),
            });
        }
        builder.execution_edge(target, transition.kind, true, provenance);
        degrade_nested(builder);
        let boundary = builder.boundary(Boundary {
            reason: BoundaryReason::EXECUTION_CYCLE,
            class: BoundaryClass::Limit,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: KNOWN_DOMAINS
                .iter()
                .map(|domain| Domain::new(*domain))
                .collect(),
            provenance: provenance.to_vec(),
            limit: None,
            detail: Some("exact execution context re-entered an active node".to_string()),
        });
        let mut widened = candidate;
        widened.boundary = Some(boundary);
        widened.assurance = ExecutionAssurance::Widened;
        if let Some(widened) = builder.execution_node(widened) {
            builder.execution_edge(widened, ExecutionEdgeKind::Widening, false, provenance);
        }
        true
    }

    pub(crate) fn unresolved_exec(
        &self,
        builder: &mut PlanBuilder,
        words: &[Word],
        provenance: &[ProvenanceRef],
        boundary: BoundaryRef,
        realm: ExecutionRealm,
        kind: ExecutionEdgeKind,
    ) {
        if words.is_empty() {
            return;
        }
        let mut request =
            Transition::exec(words.iter().map(word_resource).collect(), words.to_vec())
                .kind(kind)
                .realm(realm)
                .mounts(Vec::new())
                .streams(builder.inherited_execution_streams())
                .assurance(ExecutionAssurance::Widened);
        if builder.is_host_realm() && request.realm.as_ref().is_some_and(|realm| !realm.is_host()) {
            request.inherit_environment = EnvironmentInheritance::Isolated;
        }
        let (environment, _, _, _) = self.inherited_environment(&request);
        let transition = request.resolve(self, builder, environment);
        let Some(node) = builder.execution_node(execution_node(
            self,
            builder,
            transition,
            provenance,
            Some(boundary),
        )) else {
            return;
        };
        builder.execution_edge(node, kind, false, provenance);
    }
}

fn execution_node(
    nest: &Nest,
    builder: &PlanBuilder,
    transition: ResolvedTransition,
    provenance: &[ProvenanceRef],
    boundary: Option<BoundaryRef>,
) -> ExecutionNode {
    let mut evidence = provenance.to_vec();
    evidence.extend(transition.cwd_node);
    ExecutionNode {
        subject: transition.subject,
        boundary,
        argv: transition.argv,
        cwd: transition.cwd,
        environment: transition.environment,
        streams: transition.streams,
        prints_completion: transition.prints_completion,
        function_output_unestablished: false,
        mounts: transition.mounts,
        source_span: builder.source_span(provenance),
        realm: transition.realm,
        assurance: transition.assurance,
        evidence,
        input: transition.origin.as_ref().and_then(|path| {
            nest.selected_source_inputs
                .borrow()
                .get(path)
                .map(|source| source.input.clone())
        }),
    }
}
