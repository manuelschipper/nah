use super::{Match, MatchKind, ProofStep, RelationEvaluator, and, combine_match_or, step, yes};
use crate::ResourceExpr;

impl RelationEvaluator<'_> {
    /// Union alternatives keep their original indexes in proof steps.
    pub(super) fn match_union_alternatives(
        &mut self,
        alternatives: &[ResourceExpr],
        all: bool,
        mut eval: impl FnMut(&mut Self, &ResourceExpr) -> Match,
    ) -> Match {
        let mut result = if all { yes() } else { Match::NotSatisfied };
        for (index, expr) in alternatives.iter().enumerate() {
            let candidate = step(eval(self, expr), ProofStep::Alternative { index });
            if all {
                result = and(result, candidate);
                if result == Match::NotSatisfied {
                    return result;
                }
            } else {
                match combine_match_or(result.kind(), candidate.kind()) {
                    MatchKind::Satisfied => return candidate,
                    MatchKind::Indeterminate => {
                        result = match (&result, &candidate) {
                            (Match::Indeterminate { .. }, Match::Indeterminate { .. }) => {
                                and(result, candidate)
                            }
                            (Match::Indeterminate { .. }, _) => result,
                            (_, Match::Indeterminate { .. }) => candidate,
                            _ => unreachable!(),
                        };
                    }
                    MatchKind::NotSatisfied => {}
                }
            }
        }
        result
    }
}

/// Finds the first union in join order and returns its path through the join.
pub(super) fn join_union(expr: &ResourceExpr) -> Option<(Vec<usize>, &[ResourceExpr])> {
    match expr {
        ResourceExpr::Union { alternatives } => Some((vec![], alternatives)),
        ResourceExpr::Join { parts } => parts.iter().enumerate().find_map(|(index, part)| {
            let (mut path, alternatives) = join_union(part)?;
            path.insert(0, index);
            Some((path, alternatives))
        }),
        _ => None,
    }
}
pub(super) fn replace_join_alternative(
    expr: &ResourceExpr,
    path: &[usize],
    alternative: &ResourceExpr,
) -> ResourceExpr {
    if path.is_empty() {
        return alternative.clone();
    }
    let ResourceExpr::Join { parts } = expr else {
        unreachable!()
    };
    ResourceExpr::Join {
        parts: parts
            .iter()
            .enumerate()
            .map(|(index, part)| {
                if index == path[0] {
                    replace_join_alternative(part, &path[1..], alternative)
                } else {
                    part.clone()
                }
            })
            .collect(),
    }
}
