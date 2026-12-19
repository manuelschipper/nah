//! Kani proofs for `satisfies`'s 3-valued `MatchKind` lattice
//! (`combine_match_and`, `combine_match_or`, and widening/union-addition
//! monotonicity).

use super::{MatchKind, combine_match_and, combine_match_or};

fn any_kind() -> MatchKind {
    let v: u8 = kani::any();
    kani::assume(v < 3);
    match v {
        0 => MatchKind::Satisfied,
        1 => MatchKind::NotSatisfied,
        _ => MatchKind::Indeterminate,
    }
}

/// Production `combine_match_and` and `combine_match_or` satisfy the full
/// strong Kleene lattice laws and widening/union-addition monotonicity:
/// - Commutative, associative, idempotent, absorptive, and mutually
///   distributive.
/// - Widening an operand of `combine_match_and` to `Indeterminate` never flips
///   `Satisfied -> NotSatisfied` or `NotSatisfied -> Satisfied`.
/// - Adding an alternative to an existential union (`combine_match_or`) never
///   drops an existing `Satisfied`, and widening `NotSatisfied -> Indeterminate`
///   never creates a false `Satisfied`.
#[kani::proof]
fn satisfies_lattice_and_widening_monotonicity() {
    let a = any_kind();
    let b = any_kind();
    let c = any_kind();

    assert_eq!(combine_match_and(a, b), combine_match_and(b, a));
    assert_eq!(
        combine_match_and(combine_match_and(a, b), c),
        combine_match_and(a, combine_match_and(b, c))
    );
    assert_eq!(combine_match_and(a, a), a);
    assert_eq!(combine_match_and(MatchKind::Satisfied, a), a);
    assert_eq!(
        combine_match_and(MatchKind::NotSatisfied, a),
        MatchKind::NotSatisfied
    );

    assert_eq!(combine_match_or(a, b), combine_match_or(b, a));
    assert_eq!(
        combine_match_or(combine_match_or(a, b), c),
        combine_match_or(a, combine_match_or(b, c))
    );
    assert_eq!(combine_match_or(a, a), a);
    assert_eq!(combine_match_or(MatchKind::NotSatisfied, a), a);
    assert_eq!(
        combine_match_or(MatchKind::Satisfied, a),
        MatchKind::Satisfied
    );

    // Absorption and distributivity.
    assert_eq!(combine_match_and(a, combine_match_or(a, b)), a);
    assert_eq!(combine_match_or(a, combine_match_and(a, b)), a);
    assert_eq!(
        combine_match_and(a, combine_match_or(b, c)),
        combine_match_or(combine_match_and(a, b), combine_match_and(a, c))
    );

    // Widening monotonicity for conjunction (`all == true`).
    let base_and = combine_match_and(a, b);
    let widened_and = combine_match_and(MatchKind::Indeterminate, b);
    if base_and == MatchKind::Satisfied {
        assert_eq!(widened_and, MatchKind::Indeterminate);
    }
    if base_and == MatchKind::NotSatisfied {
        assert_ne!(widened_and, MatchKind::Satisfied);
    }

    // Union-addition and widening monotonicity for disjunction (`all == false`).
    let base_or = combine_match_or(a, b);
    if base_or == MatchKind::Satisfied {
        assert_eq!(combine_match_or(base_or, c), MatchKind::Satisfied);
    }
    if base_or == MatchKind::NotSatisfied {
        assert_eq!(
            combine_match_or(MatchKind::Indeterminate, b),
            MatchKind::Indeterminate
        );
    }
}
