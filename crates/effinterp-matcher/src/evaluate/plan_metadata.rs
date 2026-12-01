use effinterp_proto::{BoundaryClass, BoundaryRef, CoverageLevel, Domain, Subject, ToolCall};

use crate::query::{
    BoundaryDomainsPredicate, BoundaryProvenancePredicate, NativeTool, Outcome, Refusal,
    SubjectKind, TextPredicate, Truth, Unknown, Witness,
};
use crate::validate::Budget;

use super::Evaluator;

impl Evaluator<'_> {
    /// An untyped tool leaves a native subject kind unknown.
    pub(super) fn match_subject_kind(&self, kinds: &[SubjectKind]) -> Outcome {
        let actual = match &self.plan.subject {
            Subject::Exec { .. } => SubjectKind::Exec,
            Subject::Shell { .. } => SubjectKind::ShellCommand,
            Subject::Sql { .. } => SubjectKind::Sql,
            Subject::Source { .. } => SubjectKind::Source,
            Subject::ToolCall { call, .. } => SubjectKind::NativeTool(match call {
                ToolCall::FileRead(_) => NativeTool::FileRead,
                ToolCall::FileWrite(_) => NativeTool::FileWrite,
                ToolCall::FileTransfer(_) => NativeTool::FileTransfer,
                ToolCall::FileDelete(_) => NativeTool::FileDelete,
                ToolCall::FileEdit(_) => NativeTool::FileEdit,
                ToolCall::FileEditBatch(_) => NativeTool::FileEditBatch,
                ToolCall::FilePatch(_) => NativeTool::FilePatch,
                ToolCall::FsGlob(_) => NativeTool::FsGlob,
                ToolCall::FsFind(_) => NativeTool::FsFind,
                ToolCall::FsGrep(_) => NativeTool::FsGrep,
                ToolCall::FsList(_) => NativeTool::FsList,
                // A typed MCP call is known not to be any native tool.
                ToolCall::McpCall(_) => return Outcome::NoMatch,
                ToolCall::Unknown(_) => {
                    return if kinds
                        .iter()
                        .any(|kind| matches!(kind, SubjectKind::NativeTool(_)))
                    {
                        Outcome::Indeterminate(vec![Unknown::SubjectToolUnavailable])
                    } else {
                        Outcome::NoMatch
                    };
                }
            }),
        };
        if kinds.contains(&actual) {
            Outcome::Match(Witness::SubjectKind { kind: actual })
        } else {
            Outcome::NoMatch
        }
    }

    /// Domain coverage requires an explicit Full claim without gaps, or,
    /// for the effect at index `of`, a claim whose every gap is of a separate
    /// command.
    pub(super) fn match_domain_coverage(&self, domain: &str, of: Option<usize>) -> Outcome {
        let covered = self
            .plan
            .coverage
            .0
            .get(&Domain(domain.to_owned()))
            .is_some_and(|claim| match of {
                None => claim.level == CoverageLevel::Full && claim.gaps.is_empty(),
                Some(effect) => {
                    let execution = self.plan.effects[effect].execution;
                    (claim.level == CoverageLevel::Full || !claim.gaps.is_empty())
                        && claim.gaps.iter().all(|gap| {
                            !self
                                .plan
                                .boundary_doubts_execution(gap.0 as usize, execution)
                        })
                }
            });
        if covered {
            Outcome::Match(Witness::Coverage {
                domain: domain.to_owned(),
            })
        } else {
            Outcome::NoMatch
        }
    }

    /// Missing detail or provenance leaves a matching boundary unknown when
    /// the query asks for that evidence.
    /// Proves a boundary exists, as an excuse check needs to defeat itself.
    pub(super) fn match_boundary(
        &self,
        reason: &str,
        class: Option<BoundaryClass>,
        domains: Option<&BoundaryDomainsPredicate>,
        detail: Option<&TextPredicate>,
        provenance: Option<BoundaryProvenancePredicate>,
        budget: &mut Budget,
    ) -> Result<Outcome, Refusal> {
        let mut unknowns = Vec::new();
        for (index, boundary) in self.plan.boundaries.iter().enumerate() {
            budget.charge()?;
            let class = class.map_or(Truth::True, |expected| (boundary.class == expected).into());
            let domains = domains.map_or(Truth::True, |expected| {
                expected.matches(&boundary.domains).into()
            });
            let detail = match (detail, boundary.detail.as_deref()) {
                (None, _) => Truth::True,
                (Some(expected), Some(actual)) => expected.matches(actual).into(),
                (Some(_), None) => Truth::Unknown(vec![Unknown::BoundaryDetailUnavailable]),
            };
            let provenance = match (provenance, boundary.provenance.is_empty()) {
                (None, _) => Truth::True,
                (Some(BoundaryProvenancePredicate::Nonempty), false) => Truth::True,
                (Some(BoundaryProvenancePredicate::Nonempty), true) => {
                    Truth::Unknown(vec![Unknown::BoundaryProvenanceUnavailable])
                }
            };
            let truth = Truth::from(boundary.reason.as_str() == reason)
                .and(|| Ok(class))?
                .and(|| Ok(domains))?
                .and(|| Ok(detail))?
                .and(|| Ok(provenance))?;
            match truth {
                Truth::True => {
                    return Ok(Outcome::Match(Witness::Boundary {
                        boundary: BoundaryRef(index as u32),
                    }));
                }
                Truth::False => {}
                Truth::Unknown(reasons) => unknowns.extend(reasons),
            }
        }
        Ok(if unknowns.is_empty() {
            Outcome::NoMatch
        } else {
            Outcome::Indeterminate(unknowns)
        })
    }
}
