//! `Condition::excludes` is sound over every formula of bounded shape: when
//! it says two conditions exclude each other, no run of the modeled
//! constructs satisfies both.

use effinterp_proto::Condition;

use crate::condition_model::{atom, counts, formulas, formulas_over, holds, leaves, runs};

#[test]
fn excludes_is_sound_over_every_bounded_formula() {
    // Every formula against the leaves and every group of two, in both
    // orders: all pairs of every formula would be several million.
    let formulas = formulas();
    let small = formulas_over(leaves(), false);
    let runs = runs();
    assert!(formulas.iter().all(Condition::is_valid));
    let (mut excluding, mut asymmetric, mut pairs) = (0u64, 0u64, 0u64);
    for a in &formulas {
        for b in &small {
            for (a, b) in [(a, b), (b, a)] {
                pairs += 1;
                let forward = a.excludes(b, &counts);
                if forward != b.excludes(a, &counts) {
                    asymmetric += 1;
                }
                if forward {
                    excluding += 1;
                    if let Some(run) = runs.iter().find(|run| holds(a, run) && holds(b, run)) {
                        panic!(
                            "excluded but satisfied by arms {:?}, loop {:b}:\n{a:?}\n{b:?}",
                            run.arms, run.loop_arms
                        );
                    }
                }
            }
        }
    }
    assert!(excluding > 0);
    // Information only: the relation need not be symmetric.
    eprintln!(
        "{} formulas, {pairs} pairs, {excluding} excluding, {asymmetric} asymmetric",
        formulas.len()
    );
}

#[test]
fn counted_arms_exclude_and_loop_arms_do_not() {
    assert!(atom(0, 0).excludes(&atom(0, 1), &counts));
    assert!(atom(1, 0).excludes(&atom(1, 1), &counts));
    assert!(!atom(0, 0).excludes(&atom(0, 0), &counts));
    assert!(!atom(2, 0).excludes(&atom(2, 1), &counts));
    assert!(!atom(0, 0).excludes(&atom(1, 1), &counts));
    // The same construct under another call instance is another construct.
    assert!(!atom(0, 0).excludes(&atom(3, 1), &counts));
    assert!(atom(3, 0).excludes(&atom(3, 1), &counts));
    assert!(!Condition::Widened.excludes(&atom(0, 0), &counts));
}

#[test]
fn invalid_formulas_never_exclude() {
    let empty_any = Condition::Any { conditions: vec![] };
    let empty_all = Condition::All { conditions: vec![] };
    let one_any = Condition::Any {
        conditions: vec![atom(0, 0)],
    };
    let nested = Condition::All {
        conditions: vec![atom(0, 0), Condition::Any { conditions: vec![] }],
    };
    let invalid = [empty_any, empty_all, one_any, nested];
    for bad in &invalid {
        assert!(!bad.is_valid());
        for other in formulas().iter().chain(&invalid) {
            assert!(!bad.excludes(other, &counts), "{bad:?} excluded {other:?}");
            assert!(!other.excludes(bad, &counts), "{other:?} excluded {bad:?}");
        }
    }
}
