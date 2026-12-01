//! Coverage of reachable paths by exhaustive branch arms.

/// The arm each exhaustive branch fixes in one write's condition, or `None`
/// when the condition mentions anything but exhaustive `Branch` atoms (a
/// `&&`/`||` region, a non-exhaustive `case`, or a widened formula), which
/// cannot contribute to a coverage proof.
pub(super) fn exhaustive_branch_arms(
    condition: &effinterp_proto::Condition,
) -> Option<std::collections::BTreeMap<effinterp_proto::ConditionOrigin, (u32, u32)>> {
    use effinterp_proto::{Condition, ConditionKind};
    fn walk(
        condition: &Condition,
        arms: &mut std::collections::BTreeMap<effinterp_proto::ConditionOrigin, (u32, u32)>,
    ) -> bool {
        match condition {
            Condition::Atom { atom } => {
                if atom.origin.kind != ConditionKind::Branch || !atom.exhaustive {
                    return false;
                }
                // One term cannot fix the same branch to two arms.
                match arms.get(&atom.origin) {
                    Some((arm, _)) if *arm != atom.arm => false,
                    _ => {
                        arms.insert(atom.origin.clone(), (atom.arm, atom.arms));
                        true
                    }
                }
            }
            Condition::All { conditions } => conditions.iter().all(|inner| walk(inner, arms)),
            Condition::Any { .. } | Condition::Widened => false,
        }
    }
    let mut arms = std::collections::BTreeMap::new();
    walk(condition, &mut arms).then_some(arms)
}

/// Whether a set of branch-arm assignments covers every path: the disjunction
/// of the terms is a tautology over the mutually exclusive, exhaustive arms of
/// each branch. An empty term fixes no branch, so it already covers every path.
pub(in crate::shell) fn branch_arms_cover_paths(
    terms: &[std::collections::BTreeMap<effinterp_proto::ConditionOrigin, (u32, u32)>],
) -> bool {
    if terms.iter().any(|term| term.is_empty()) {
        return true;
    }
    let Some((origin, &(_, arms))) = terms.iter().flat_map(|term| term.iter()).next() else {
        return false;
    };
    let origin = origin.clone();
    (0..arms).all(|arm| {
        let sub: Vec<_> = terms
            .iter()
            .filter(|term| term.get(&origin).is_none_or(|&(fixed, _)| fixed == arm))
            .map(|term| {
                let mut term = term.clone();
                term.remove(&origin);
                term
            })
            .collect();
        !sub.is_empty() && branch_arms_cover_paths(&sub)
    })
}
