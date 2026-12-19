use effinterp_proto::{Condition, ConditionAtom, ConditionKind};

use crate::query::{Refusal, SCHEMA_VERSION, Truth, Unknown};
use crate::validate::QueryLimits;

use super::Evaluator;

impl Evaluator<'_> {
    /// A complete condition contains no widened part, even under a disjunction.
    pub(super) fn match_complete_condition(
        &self,
        condition: &Condition,
        depth: usize,
    ) -> Result<Truth, Refusal> {
        if depth > self.limits.max_condition_depth {
            return Err(Refusal::WorkLimit);
        }
        match condition {
            Condition::Atom { .. } => Ok(Truth::True),
            Condition::All { conditions } | Condition::Any { conditions } => {
                let mut truth = Truth::True;
                for condition in conditions {
                    truth = truth.and(|| self.match_complete_condition(condition, depth + 1))?;
                }
                Ok(truth)
            }
            Condition::Widened => Ok(Truth::Unknown(vec![Unknown::ConditionIncomplete])),
        }
    }

    /// Whether a byte route may pass an occurrence or edge under `condition`.
    /// A route stays on the success path; from schema 7 it may also stay
    /// under its source's own condition, so a flow within one branch arm
    /// holds whenever that arm runs. It may also enter the arms its
    /// destination runs in, so a file the condition command of
    /// `if curl -o f URL; then . ./f; fi` writes reaches the body that runs
    /// it: whenever the destination runs, every occurrence on the route has.
    /// A route never joins two arms of one construct.
    pub(super) fn byte_flow_route_condition(
        &self,
        condition: Option<&Condition>,
        source: Option<&Condition>,
        destination: Option<&Condition>,
    ) -> Result<Truth, Refusal> {
        match condition {
            None => Ok(Truth::True),
            Some(condition)
                if self.schema_version.get() >= SCHEMA_VERSION
                    && (source == Some(condition)
                        || within_route_arms(condition, source, destination)) =>
            {
                Ok(Truth::True)
            }
            Some(condition) => success_path(Some(condition), self.limits),
        }
    }
}

/// Whether a single condition atom asserts that a preceding command succeeded
/// (`ShortCircuit` with positive polarity).
pub(super) const fn atom_on_success_path(kind: ConditionKind, polarity: Option<bool>) -> bool {
    matches!(kind, ConditionKind::ShortCircuit) && matches!(polarity, Some(true))
}

/// Whether an effect or occurrence under `condition` takes place on its
/// invocation's success path: it has no condition, or every atom of its
/// condition asserts that a preceding command succeeded, as the second command
/// of `a && b` does. A widened condition is unknown. This is the one
/// success-path rule over plan conditions: the `success_path` selector
/// condition and byte-flow routes apply it, and so may a caller that reads
/// plan conditions itself.
pub fn success_path(condition: Option<&Condition>, limits: QueryLimits) -> Result<Truth, Refusal> {
    fn holds(condition: &Condition, limits: QueryLimits, depth: usize) -> Result<Truth, Refusal> {
        if depth > limits.max_condition_depth {
            return Err(Refusal::WorkLimit);
        }
        match condition {
            Condition::Atom { atom } => {
                Ok(atom_on_success_path(atom.origin.kind, atom.polarity).into())
            }
            Condition::All { conditions } | Condition::Any { conditions } => {
                let mut truth = Truth::True;
                for condition in conditions {
                    truth = truth.and(|| holds(condition, limits, depth + 1))?;
                }
                Ok(truth)
            }
            Condition::Widened => Ok(Truth::Unknown(vec![Unknown::ConditionIncomplete])),
        }
    }
    condition.map_or(Ok(Truth::True), |condition| holds(condition, limits, 0))
}

/// Whether every atom `condition` conjoins is on the success path or is an
/// arm the route's source or destination runs in. A destination arm must be
/// a branch, loop or short-circuit arm the program selects, not one the
/// source's own construct excludes, nor a callback or execution that may
/// never be dispatched at all.
fn within_route_arms(
    condition: &Condition,
    source: Option<&Condition>,
    destination: Option<&Condition>,
) -> bool {
    fn conjuncts<'a>(condition: &'a Condition, atoms: &mut Vec<&'a ConditionAtom>) -> bool {
        match condition {
            Condition::Atom { atom } => {
                atoms.push(atom);
                true
            }
            Condition::All { conditions } => conditions.iter().all(|c| conjuncts(c, atoms)),
            Condition::Any { .. } | Condition::Widened => false,
        }
    }
    let mut atoms = Vec::new();
    let mut source_arms = Vec::new();
    let mut destination_arms = Vec::new();
    if !conjuncts(condition, &mut atoms) {
        return false;
    }
    if let Some(source) = source {
        conjuncts(source, &mut source_arms);
    }
    if let Some(destination) = destination {
        conjuncts(destination, &mut destination_arms);
    }
    atoms.iter().all(|atom| {
        (atom.origin.kind == ConditionKind::ShortCircuit && atom.polarity == Some(true))
            || source_arms.contains(atom)
            || destination_arms.contains(atom)
                && matches!(
                    atom.origin.kind,
                    ConditionKind::Branch | ConditionKind::Loop | ConditionKind::ShortCircuit
                )
                && !source_arms
                    .iter()
                    .any(|arm| arm.origin == atom.origin && arm.arm != atom.arm)
    })
}
