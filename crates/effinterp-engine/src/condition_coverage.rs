//! Coverage of reachable paths by exhaustive branch arms.

/// The arm each exhaustive branch fixes in one term's condition, or `None`
/// when the condition mentions anything but exhaustive `Branch` atoms.
pub(crate) fn exhaustive_branch_arms(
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
/// each branch. An empty term fixes no branch, so it covers every path.
pub(crate) fn branch_arms_cover_paths(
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

/// Whether a successful command on the left of `||` and its unconditional
/// fallback cover the short-circuit list's paths. The success condition names
/// a prefix of the failure condition: `a && first || fallback` runs `first`
/// when `a` succeeds and otherwise reaches `fallback`; failure of `first`
/// reaches `fallback` too. Conditions with another conjunct are deliberately
/// excluded because that conjunct can skip the fallback.
pub(crate) fn short_circuit_fallback_covers_paths(
    conditions: &[&effinterp_proto::Condition],
) -> bool {
    use effinterp_proto::{Condition, ConditionKind};

    let atoms = conditions.iter().filter_map(|condition| match condition {
        Condition::Atom { atom }
            if atom.exhaustive && atom.origin.kind == ConditionKind::ShortCircuit =>
        {
            Some(atom)
        }
        _ => None,
    });
    let atoms = atoms.collect::<Vec<_>>();
    atoms.iter().any(|success| {
        success.polarity == Some(true)
            && atoms.iter().any(|fallback| {
                fallback.polarity == Some(false)
                    && success.origin.source_digest == fallback.origin.source_digest
                    && success.origin.call_instance == fallback.origin.call_instance
                    && success.origin.span.start == fallback.origin.span.start
                    && success.origin.span.end <= fallback.origin.span.end
            })
    })
}
