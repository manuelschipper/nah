use std::collections::BTreeSet;

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryRef, BoundaryScope, CoverageLevel, Domain,
    ProvenanceRef,
};

use super::{KNOWN_DOMAINS, MAX_RESOURCE_DEPTH, PlanBuilder, bound_resource_depth};

impl PlanBuilder {
    pub(crate) fn boundaries_len(&self) -> usize {
        self.boundaries.len()
    }

    pub(crate) fn boundary_at(&self, index: usize) -> Option<&Boundary> {
        self.boundaries.get(index)
    }

    /// Give selected source input boundaries the caller's source location.
    /// A limit shared with other steps of the plan has no single location.
    pub(crate) fn anchor_source_boundaries(&mut self, start: usize, site: ProvenanceRef) {
        for boundary in &mut self.boundaries[start..] {
            if (boundary.reason == BoundaryReason::UNRECOVERABLE_SOURCE
                || boundary.reason == BoundaryReason::UNSUPPORTED_SOURCE)
                && boundary.provenance.is_empty()
            {
                boundary.provenance.push(site);
            }
        }
    }

    /// Drop the boundaries from `start` on that `drop` selects, unless an
    /// execution refers to one of them, since that would shift its ref. A
    /// dropped boundary must repeat one kept, whose coverage it shares.
    pub(crate) fn drop_boundaries_from(&mut self, start: usize, drop: impl Fn(&Boundary) -> bool) {
        if self.execution_nodes.iter().any(|node| {
            node.boundary
                .is_some_and(|boundary| boundary.0 as usize >= start)
        }) {
            return;
        }
        let mut position = 0;
        self.boundaries.retain(|boundary| {
            let keep = position < start || !drop(boundary);
            position += 1;
            keep
        });
    }

    /// Record that a source declared callables but execution entered none of
    /// them. The declaration list is bounded so one diagnostic stays compact.
    pub(crate) fn no_entry_point(
        &mut self,
        declared_callables: &[String],
        domains: &[&str],
        scope: Option<ProvenanceRef>,
    ) -> BoundaryRef {
        let mut detail = format!(
            "no execution root reached; declared callables not executed: {}",
            declared_callables
                .iter()
                .take(8)
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        );
        if declared_callables.len() > 8 {
            detail.push_str(&format!(" (+{} more)", declared_callables.len() - 8));
        }
        self.boundary_with_coverage(
            Boundary {
                reason: BoundaryReason::NO_ENTRY_POINT,
                class: BoundaryClass::Unresolved,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: domains.iter().map(|domain| Domain::new(*domain)).collect(),
                provenance: scope.as_slice().to_vec(),
                limit: None,
                detail: Some(detail),
            },
            CoverageLevel::Partial,
        )
    }

    /// Retain a boundary whose overflow is known to be confined to one domain.
    pub(crate) fn boundary_in_domain(
        &mut self,
        boundary: Boundary,
        domain: &'static str,
    ) -> BoundaryRef {
        self.boundary_with_coverage_in_domain(boundary, CoverageLevel::Partial, domain)
    }

    /// Retain one boundary and introduce the non-full coverage it owns as one
    /// operation. `None` remains stronger than the default partial boundary.
    pub fn boundary_with_coverage(
        &mut self,
        boundary: Boundary,
        level: CoverageLevel,
    ) -> BoundaryRef {
        self.boundary_with_coverage_and_saturation_domains(boundary, level, &KNOWN_DOMAINS, true)
    }

    pub(crate) fn boundary_with_coverage_in_domain(
        &mut self,
        boundary: Boundary,
        level: CoverageLevel,
        domain: &'static str,
    ) -> BoundaryRef {
        self.boundary_with_coverage_and_saturation_domains(boundary, level, &[domain], true)
    }

    /// A gap whose possible writes are already modeled leaves observations fresh.
    pub(crate) fn boundary_with_modeled_writes(&mut self, boundary: Boundary) -> BoundaryRef {
        self.boundary_with_coverage_and_saturation_domains(
            boundary,
            CoverageLevel::Partial,
            &KNOWN_DOMAINS,
            false,
        )
    }

    fn boundary_with_coverage_and_saturation_domains(
        &mut self,
        mut boundary: Boundary,
        level: CoverageLevel,
        domains: &[&str],
        may_write: bool,
    ) -> BoundaryRef {
        assert_ne!(level, CoverageLevel::Full);
        // A step the engine cannot model, resolve or read may create or
        // write files, as New-Item, an unknown program or a build target, so
        // later listings are stale. A limit or a parse failure stops the
        // analysis rather than passing a step by.
        if may_write
            && !matches!(
                boundary.class,
                BoundaryClass::Limit | BoundaryClass::ParseFailure
            )
            && self.is_host_realm()
            && (boundary.domains.is_empty()
                || boundary
                    .domains
                    .iter()
                    .any(|domain| domain.0 == "filesystem"))
        {
            self.budget.note_unmodeled(runs_unread_code(&boundary));
        }
        let family = boundary
            .domains
            .first()
            .map(|domain| domain.0.as_str())
            .unwrap_or("unknown");
        if let Some(resource) = &mut boundary.affected_resource {
            bound_resource_depth(resource, MAX_RESOURCE_DEPTH, family);
            *resource = effinterp_proto::normalize_resource(resource.clone(), self.path_platform);
        }
        for domain in &boundary.domains {
            self.merge_coverage(domain.clone(), level);
        }
        if self.boundaries.len() as u64 >= self.limits.max_boundaries {
            let domains: BTreeSet<&str> = domains
                .iter()
                .copied()
                .chain(boundary.domains.iter().map(|domain| domain.0.as_str()))
                .collect();
            self.note_saturated_domains("max_boundaries", &domains.into_iter().collect::<Vec<_>>());
            // Point at an existing boundary so any Opaque nested resolution
            // referencing this ref stays valid.
            return BoundaryRef(self.boundaries.len().saturating_sub(1) as u32);
        }
        self.boundaries.push(boundary);
        BoundaryRef((self.boundaries.len() - 1) as u32)
    }

    /// Declare opacity across every known effect domain — used by unmodeled
    /// commands and lost nested transitions, whose effects could reach any
    /// domain, not only a fixed few. Absent domains then read as unknown.
    pub fn global_opacity(&mut self, level: CoverageLevel) {
        for domain in KNOWN_DOMAINS {
            self.declare_coverage(Domain::new(domain), level);
        }
    }

    /// Declare coverage for a domain. Merging keeps the worst level declared,
    /// so no caller can restore coverage another caller degraded.
    pub fn declare_coverage(&mut self, domain: Domain, level: CoverageLevel) {
        self.merge_coverage(domain, level);
    }

    /// Assert closure after the root walk, only when no effect boundary remains.
    /// A model's narrow gap domains do not prove other domains unaffected by
    /// omitted behavior. Causal-only gaps do not prevent effect closure.
    pub fn attest_closure(&mut self, domain: Domain) {
        if !self
            .boundaries
            .iter()
            .any(|boundary| boundary.domains.iter().any(|domain| domain.0 != "dataflow"))
        {
            self.merge_coverage(domain, CoverageLevel::Full);
        }
    }

    /// The coverage declared so far, each domain's and the dataflow level.
    pub(crate) fn declared_coverage(&self) -> (Vec<(Domain, CoverageLevel)>, CoverageLevel) {
        (
            self.coverage
                .iter()
                .map(|(domain, level)| (domain.clone(), *level))
                .collect(),
            self.flow_coverage,
        )
    }

    pub(super) fn merge_coverage(&mut self, domain: Domain, level: CoverageLevel) {
        if domain.0 == "dataflow" {
            self.flow_coverage = worse(self.flow_coverage, level);
            return;
        }
        self.coverage
            .entry(domain)
            .and_modify(|current| *current = worse(*current, level))
            .or_insert(level);
    }
}

fn worse(a: CoverageLevel, b: CoverageLevel) -> CoverageLevel {
    use CoverageLevel::*;
    match (a, b) {
        (None, _) | (_, None) => None,
        (Partial, _) | (_, Partial) => Partial,
        (Full, Full) => Full,
    }
}

/// Whether a boundary stands for code the analysis could not read: a program
/// it has no model for, a script, source or inline program it cannot read or
/// recover, or a build target or CI step it cannot resolve. A known
/// program's unmodeled option or subcommand is not such code.
fn runs_unread_code(boundary: &Boundary) -> bool {
    [
        BoundaryReason::UNMODELED_COMMAND,
        BoundaryReason::UNRESOLVED_COMMAND,
        BoundaryReason::UNSUPPORTED_SOURCE,
        BoundaryReason::UNRECOVERABLE_SOURCE,
        BoundaryReason::UNRESOLVED_SOURCE,
        BoundaryReason::DYNAMIC_SOURCE,
        BoundaryReason::UNMODELED_INLINE_CODE,
        BoundaryReason::UNMODELED_DYNAMIC_CODE,
        BoundaryReason::UNRESOLVED_BUILD_TARGET,
        BoundaryReason::UNRESOLVED_CI_STEP,
    ]
    .contains(&boundary.reason)
}
