//! Kani proofs for `effinterp-matcher`'s Kleene strong three-valued `Truth`
//! algebra: exact equivalence to strong Kleene logic, concretization soundness,
//! De Morgan and lattice laws, short-circuit refusal propagation, and
//! unknown-witness preservation.

use super::{Refusal, Truth, Unknown};

#[derive(Clone, Copy, Eq, PartialEq)]
enum Kleene {
    False,
    Unknown,
    True,
}

fn kind(truth: &Truth) -> Kleene {
    match truth {
        Truth::False => Kleene::False,
        Truth::Unknown(_) => Kleene::Unknown,
        Truth::True => Kleene::True,
    }
}

fn any_kleene() -> Kleene {
    match kani::any::<u8>() % 3 {
        0 => Kleene::False,
        1 => Kleene::Unknown,
        _ => Kleene::True,
    }
}

fn mk_truth(k: Kleene) -> Truth {
    match k {
        Kleene::False => Truth::False,
        Kleene::Unknown => Truth::Unknown(Vec::new()),
        Kleene::True => Truth::True,
    }
}

fn kleene_and(a: Kleene, b: Kleene) -> Kleene {
    match (a, b) {
        (Kleene::False, _) | (_, Kleene::False) => Kleene::False,
        (Kleene::True, Kleene::True) => Kleene::True,
        _ => Kleene::Unknown,
    }
}

fn kleene_or(a: Kleene, b: Kleene) -> Kleene {
    match (a, b) {
        (Kleene::True, _) | (_, Kleene::True) => Kleene::True,
        (Kleene::False, Kleene::False) => Kleene::False,
        _ => Kleene::Unknown,
    }
}

fn kleene_not(a: Kleene) -> Kleene {
    match a {
        Kleene::False => Kleene::True,
        Kleene::Unknown => Kleene::Unknown,
        Kleene::True => Kleene::False,
    }
}

/// Classical boolean `concrete` refines Kleene truth `abs` (`Unknown ⊑ True`,
/// `Unknown ⊑ False`).
fn refines(concrete: bool, abs: Kleene) -> bool {
    match abs {
        Kleene::True => concrete,
        Kleene::False => !concrete,
        Kleene::Unknown => true,
    }
}

/// Exact equivalence between `Truth::{and, or, not}` and strong Kleene
/// three-valued logic over all 9 input pairs.
#[kani::proof]
#[kani::unwind(2)]
fn truth_matches_strong_kleene_logic() {
    let a = any_kleene();
    let b = any_kleene();

    let and_res = mk_truth(a).and(|| Ok(mk_truth(b))).expect("Ok branch");
    let or_res = mk_truth(a).or(|| Ok(mk_truth(b))).expect("Ok branch");
    let not_res = mk_truth(a).not();

    assert_eq!(kind(&and_res), kleene_and(a, b));
    assert_eq!(kind(&or_res), kleene_or(a, b));
    assert_eq!(kind(&not_res), kleene_not(a));
}

/// Complete strong Kleene algebraic and abstract-interpretation soundness laws
/// (valid for `Truth::{and, or, not}` by [`truth_matches_strong_kleene_logic`]):
/// refinement preservation, double negation, De Morgan, commutativity,
/// associativity, idempotence, absorption, identities, and annihilators.
#[kani::proof]
fn strong_kleene_algebra_and_refinement_laws() {
    let a = any_kleene();
    let b = any_kleene();
    let c = any_kleene();
    let ca: bool = kani::any();
    let cb: bool = kani::any();

    // Refinement soundness: refining Unknown to True/False can never flip a
    // definite True to False or False to True.
    if refines(ca, a) && refines(cb, b) {
        assert!(refines(ca && cb, kleene_and(a, b)));
        assert!(refines(ca || cb, kleene_or(a, b)));
        assert!(refines(!ca, kleene_not(a)));
    }

    // Double negation.
    assert_eq!(kleene_not(kleene_not(a)), a);

    // Commutativity.
    let ab_and = kleene_and(a, b);
    let ab_or = kleene_or(a, b);
    assert_eq!(ab_and, kleene_and(b, a));
    assert_eq!(ab_or, kleene_or(b, a));

    // De Morgan.
    assert_eq!(kleene_not(ab_and), kleene_or(kleene_not(a), kleene_not(b)));
    assert_eq!(kleene_not(ab_or), kleene_and(kleene_not(a), kleene_not(b)));

    // Associativity.
    assert_eq!(kleene_and(ab_and, c), kleene_and(a, kleene_and(b, c)));
    assert_eq!(kleene_or(ab_or, c), kleene_or(a, kleene_or(b, c)));

    // Idempotence and absorption.
    assert_eq!(kleene_and(a, a), a);
    assert_eq!(kleene_or(a, a), a);
    assert_eq!(kleene_and(a, ab_or), a);
    assert_eq!(kleene_or(a, ab_and), a);

    // Identities and annihilators.
    assert_eq!(kleene_and(Kleene::True, a), a);
    assert_eq!(kleene_and(Kleene::False, a), Kleene::False);
    assert_eq!(kleene_or(Kleene::False, a), a);
    assert_eq!(kleene_or(Kleene::True, a), Kleene::True);
}

/// Annihilators short-circuit before evaluating the right-hand thunk (so a
/// refusal on the right is never observed), while non-annihilators propagate
/// refusals faithfully.
#[kani::proof]
#[kani::unwind(2)]
fn truth_short_circuits_annihilators_and_propagates_refusals() {
    let ka = any_kleene();

    let and_res = mk_truth(ka).and(|| Err(Refusal::WorkLimit));
    match ka {
        Kleene::False => {
            assert!(matches!(and_res, Ok(Truth::False)));
        }
        Kleene::True | Kleene::Unknown => {
            assert!(matches!(and_res, Err(Refusal::WorkLimit)));
        }
    }

    let or_res = mk_truth(ka).or(|| Err(Refusal::WorkLimit));
    match ka {
        Kleene::True => {
            assert!(matches!(or_res, Ok(Truth::True)));
        }
        Kleene::False | Kleene::Unknown => {
            assert!(matches!(or_res, Err(Refusal::WorkLimit)));
        }
    }
}

fn mk_unknown(cond: bool) -> Unknown {
    if cond {
        Unknown::ConditionUnavailable
    } else {
        Unknown::ModalityUnavailable
    }
}

fn is_cond(u: &Unknown) -> bool {
    matches!(u, Unknown::ConditionUnavailable)
}

/// Combining two `Unknown` truths preserves every unknown witness from both
/// sides (neither `and`, `or`, nor `not` drops unknown reasons).
#[kani::proof]
#[kani::unwind(4)]
fn truth_preserves_unknown_witnesses() {
    let c1: bool = kani::any();
    let c2: bool = kani::any();

    let make_left = |cond: bool| {
        let mut v = Vec::with_capacity(2);
        v.push(mk_unknown(cond));
        Truth::Unknown(v)
    };
    let make_right = |cond: bool| {
        let mut v = Vec::with_capacity(1);
        v.push(mk_unknown(cond));
        Truth::Unknown(v)
    };

    let Truth::Unknown(and_u) = make_left(c1).and(|| Ok(make_right(c2))).expect("Ok branch") else {
        unreachable!("Unknown && Unknown is Unknown");
    };
    assert_eq!(and_u.len(), 2);
    assert_eq!(is_cond(&and_u[0]), c1);
    assert_eq!(is_cond(&and_u[1]), c2);

    let Truth::Unknown(or_u) = make_left(c1).or(|| Ok(make_right(c2))).expect("Ok branch") else {
        unreachable!("Unknown || Unknown is Unknown");
    };
    assert_eq!(or_u.len(), 2);
    assert_eq!(is_cond(&or_u[0]), c1);
    assert_eq!(is_cond(&or_u[1]), c2);

    let Truth::Unknown(not_u) = make_right(c1).not() else {
        unreachable!("!Unknown is Unknown");
    };
    assert_eq!(not_u.len(), 1);
    assert_eq!(is_cond(&not_u[0]), c1);
}
