//! SQL effect emission deduplicates effects and boundaries across lexical
//! readings while retaining the first provenance that reached the plan.

use std::collections::BTreeMap;

use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    Effect, Modality, Operation, ProvenanceKind, ProvenanceRef, ResourceExpr,
};

use crate::builder::PlanBuilder;

use super::connection_scope::ConnectionScope;
use super::lex::SqlSpan;
use super::{DB_DOMAIN, SqlCtx};

/// Per-statement emission context: the statement span plus its provenance
/// nodes, so handlers share attribution without long argument lists.
pub(super) struct SqlEmission<'a> {
    pub(super) span: SqlSpan,
    pub(super) span_node: ProvenanceRef,
    pub(super) model_node: ProvenanceRef,
    pub(super) state: &'a ConnectionScope,
}

pub(super) type SqlEffectAttrs = Vec<(&'static str, AttrValue)>;

pub(super) fn text_attr_value(value: &str) -> AttrValue {
    AttrValue::String(value.to_string())
}

impl SqlCtx<'_> {
    pub(super) fn span_node(&self, builder: &mut PlanBuilder, span: SqlSpan) -> ProvenanceRef {
        builder.node(
            ProvenanceKind::SourceSpan {
                start: span.start,
                end: span.end,
            },
            self.scope.as_slice(),
        )
    }

    pub(super) fn unsupported_sql(&self, builder: &mut PlanBuilder, span: SqlSpan, detail: &str) {
        let key = format!("boundary|{}|{}|{detail}", span.start, span.end);
        if !self.emitted.borrow_mut().insert(key) {
            return;
        }
        let node = self.span_node(builder, span);
        builder.declare_coverage(Domain::new(DB_DOMAIN), CoverageLevel::Partial);
        builder.boundary(Boundary {
            reason: BoundaryReason::UNSUPPORTED_SQL,
            class: BoundaryClass::Unsupported,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: vec![Domain::new(DB_DOMAIN)],
            provenance: vec![node],
            limit: None,
            detail: Some(detail.to_string()),
        });
    }

    pub(super) fn emit_sql_effect(
        &self,
        builder: &mut PlanBuilder,
        e: &SqlEmission,
        operation: &str,
        resource: ResourceExpr,
        attrs: SqlEffectAttrs,
    ) {
        let attributes = attrs
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect::<BTreeMap<_, _>>();
        let key = format!("effect|{operation}|{resource:?}|{attributes:?}");
        if !self.emitted.borrow_mut().insert(key) {
            return;
        }
        builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new(operation),
            resource,
            attributes,
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance: vec![e.span_node, e.model_node],
        });
    }
}
