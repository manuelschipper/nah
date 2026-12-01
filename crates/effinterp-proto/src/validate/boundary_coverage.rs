use std::collections::BTreeMap;

use super::ValidationError;
use super::provenance::validate_provenance_refs;
use super::resource_expr::validate_resource_expr_structure;
use super::resource_identity::resource_has_invalid_identity_fields;
use crate::plan::{
    BoundaryClass, BoundaryReason, BoundaryRef, BoundaryScope, CoverageLevel, DOMAINS, Plan,
};
use crate::resource::resource_domain;

/// Coverage gaps must name exactly the boundaries for each domain in boundary order.
pub(super) fn validate_boundary_coverage(plan: &Plan, errors: &mut Vec<ValidationError>) {
    let mut explained_domains: BTreeMap<&str, Vec<BoundaryRef>> = BTreeMap::new();
    for (i, boundary) in plan.boundaries.iter().enumerate() {
        if boundary.domains.is_empty() {
            errors.push(ValidationError::EmptyBoundaryDomains { boundary: i });
        }
        if !boundary.reason.is_valid() {
            errors.push(ValidationError::MalformedBoundaryReason {
                boundary: i,
                reason: boundary.reason.to_string(),
            });
        }
        for domain in &boundary.domains {
            if domain.0 != "dataflow" && !DOMAINS.contains(&domain.0.as_str()) {
                errors.push(ValidationError::InvalidBoundaryDomain {
                    boundary: i,
                    domain: domain.0.clone(),
                });
            }
            let refs = explained_domains.entry(domain.0.as_str()).or_default();
            if refs.last() != Some(&BoundaryRef(i as u32)) {
                refs.push(BoundaryRef(i as u32));
            }
            if domain.0 != "dataflow" && !plan.coverage.0.contains_key(domain) {
                errors.push(ValidationError::UnclaimedBoundaryDomain {
                    boundary: i,
                    domain: domain.0.clone(),
                });
            }
            if plan.coverage.is_full(domain)
                || domain.0 == "dataflow" && plan.causality.coverage.level == CoverageLevel::Full
            {
                errors.push(ValidationError::BoundaryContradictsCoverage {
                    boundary: i,
                    domain: domain.0.clone(),
                });
            }
        }
        if let Some(resource) = &boundary.affected_resource {
            let domain = resource_domain(resource);
            let mut resource_errors = Vec::new();
            validate_resource_expr_structure(0, resource, &mut resource_errors);
            if !resource_errors.is_empty() || resource_has_invalid_identity_fields(resource) {
                errors.push(ValidationError::InvalidBoundaryResource { boundary: i });
            }
            if domain.is_none()
                || !boundary
                    .domains
                    .iter()
                    .any(|declared| Some(declared.0.as_str()) == domain)
            {
                errors.push(ValidationError::BoundaryResourceDomainMismatch {
                    boundary: i,
                    domain: domain.map(str::to_string),
                });
            }
            if crate::normalize_resource(resource.clone(), crate::PathPlatform::Posix) != *resource
                && crate::normalize_resource(resource.clone(), crate::PathPlatform::Windows)
                    != *resource
            {
                errors.push(ValidationError::NonCanonicalBoundaryResource { boundary: i });
            }
        }
        if boundary.limit.as_ref().is_some_and(String::is_empty)
            || boundary.reason == BoundaryReason::LIMIT_SATURATED
                && (boundary.limit.is_none() || boundary.class != BoundaryClass::Limit)
        {
            errors.push(ValidationError::InvalidBoundaryLimit {
                boundary: i,
                limit: boundary.limit.clone(),
            });
        }
        if boundary.scope == BoundaryScope::Environment
            && (boundary.limit.is_some()
                || !matches!(
                    boundary.class,
                    BoundaryClass::Unmodeled | BoundaryClass::Unresolved
                )
                || !boundary.reason.spec().is_some_and(|spec| spec.environment))
        {
            errors.push(ValidationError::InvalidEnvironmentScope { boundary: i });
        }
        validate_provenance_refs(
            &plan.provenance,
            format!("boundaries[{i}]"),
            &boundary.provenance,
            errors,
        );
    }
    for (domain, level) in &plan.coverage.0 {
        if level.level != CoverageLevel::Full && !explained_domains.contains_key(domain.0.as_str())
        {
            errors.push(ValidationError::UnexplainedCoverage {
                domain: domain.0.clone(),
            });
        }
    }
    if plan.causality.coverage.level != CoverageLevel::Full
        && !explained_domains.contains_key("dataflow")
    {
        errors.push(ValidationError::UnexplainedCausalityCoverage);
    }

    for (domain, claim) in plan
        .coverage
        .0
        .iter()
        .map(|(domain, claim)| (domain.0.as_str(), claim))
        .chain(std::iter::once(("dataflow", &plan.causality.coverage)))
    {
        let expected = explained_domains.get(domain).map_or(&[][..], Vec::as_slice);
        if claim.gaps != expected
            || (claim.level == CoverageLevel::Full && !claim.gaps.is_empty())
            || (claim.level != CoverageLevel::Full && claim.gaps.is_empty())
        {
            errors.push(ValidationError::InvalidCoverageGaps {
                domain: domain.to_string(),
            });
        }
    }
}
