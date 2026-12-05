//! `Condition::compose` and `Condition::disjoin` over every formula of bounded
//! shape: they never narrow what their inputs allow, keep identity keys
//! faithful, and hold no two children of one identity.

use std::collections::{BTreeMap, BTreeSet};

use effinterp_proto::{ByteSpan, Condition};

use crate::condition_model::{
    atom, atom_with, evidence_variants, formulas_over, identity_leaves, leaves, runs, satisfied,
    shape, without_evidence,
};

/// Strides over a product of formula indices, prime so a sample does not
/// align with the nesting of the formula list.
const SMALL_TRIPLE_STRIDE: usize = 1409;
const LARGE_PAIR_STRIDE: usize = 613;
const LARGE_TRIPLE_STRIDE: usize = 2_000_003;

fn combine(inputs: &[&Condition], all: bool) -> Option<Condition> {
    if all {
        Condition::compose(inputs.iter().copied())
    } else {
        Condition::disjoin(inputs.iter().copied())
    }
}

/// Every pair of the small pool (the leaves and every `Any` and `All` of two
/// of them), and a deterministic sample of its triples, of pairs of the large
/// pool (which adds three-leaf groups) and of its triples. Returns the sizes of
/// the pools and the counts of pairs and triples visited.
fn for_each_input(mut check: impl FnMut(&[&Condition])) -> (usize, usize, usize, usize) {
    let small = formulas_over(leaves(), false);
    let large = formulas_over(leaves(), true);
    let (mut pairs, mut triples) = (0, 0);
    let n = small.len();
    for a in &small {
        for b in &small {
            check(&[a, b]);
            pairs += 1;
        }
    }
    for index in (0..n * n * n).step_by(SMALL_TRIPLE_STRIDE) {
        check(&[
            &small[index / (n * n)],
            &small[index / n % n],
            &small[index % n],
        ]);
        triples += 1;
    }
    let n = large.len();
    for index in (0..n * n).step_by(LARGE_PAIR_STRIDE) {
        check(&[&large[index / n], &large[index % n]]);
        pairs += 1;
    }
    for index in (0..n * n * n).step_by(LARGE_TRIPLE_STRIDE) {
        check(&[
            &large[index / (n * n)],
            &large[index / n % n],
            &large[index % n],
        ]);
        triples += 1;
    }
    (small.len(), large.len(), pairs, triples)
}

/// Identity keys of the terms `condition` contributes to a combination: its
/// children when it is the combination's own connective, itself otherwise.
fn terms(condition: &Condition, all: bool) -> Vec<String> {
    match condition {
        Condition::All { conditions } if all => {
            conditions.iter().map(Condition::identity_key).collect()
        }
        Condition::Any { conditions } if !all => {
            conditions.iter().map(Condition::identity_key).collect()
        }
        _ => vec![condition.identity_key()],
    }
}

fn contains_widened(inputs: &[&Condition]) -> bool {
    inputs.iter().any(|c| c.is_widened())
}

#[test]
fn identity_key_names_the_identity_and_nothing_else() {
    let rich = formulas_over(identity_leaves(), false);
    assert!(rich.iter().all(Condition::is_valid));
    // Formulas whose identity keys agree, by key.
    let mut by_key: BTreeMap<String, Vec<&Condition>> = BTreeMap::new();
    for formula in &rich {
        // The projection is checked against the model's own, so a field it
        // wrongly drops or keeps shows here, not only in a key comparison.
        assert_eq!(formula.identity(), without_evidence(formula));
        by_key
            .entry(formula.identity_key())
            .or_default()
            .push(formula);
    }
    let mut evidence_only_groups = 0;
    for group in by_key.values() {
        for formula in group {
            assert_eq!(
                shape(formula),
                shape(group[0]),
                "equal keys, unequal shapes"
            );
        }
        if group.iter().any(|formula| **formula != *group[0]) {
            evidence_only_groups += 1;
        }
    }
    // Distinct keys name distinct shapes.
    let shapes: BTreeSet<_> = by_key.values().map(|group| shape(group[0])).collect();
    assert_eq!(shapes.len(), by_key.len(), "equal shapes, unequal keys");
    // Evidence-only differences do share a key; that is the point.
    assert!(evidence_only_groups > 0);
    eprintln!(
        "{} formulas, {} identity keys, {evidence_only_groups} keys shared across differing evidence",
        rich.len(),
        by_key.len()
    );
}

#[test]
fn identity_key_round_trips_to_the_identity() {
    let rich = formulas_over(identity_leaves(), false);
    let mut parsed: BTreeMap<String, Condition> = BTreeMap::new();
    for formula in &rich {
        let key = formula.identity_key();
        let value: Condition = serde_json::from_str(&key).expect("key parses");
        assert_eq!(value, without_evidence(formula), "{key}");
        parsed.insert(key, value);
    }
    // Distinct keys must not deserialize to one Condition.
    let values: Vec<_> = parsed.values().collect();
    for (i, a) in values.iter().enumerate() {
        for b in &values[i + 1..] {
            assert_ne!(a, b, "distinct keys parsed to equal conditions");
        }
    }
    eprintln!(
        "{} formulas round-tripped, {} distinct parsed values pairwise different",
        rich.len(),
        values.len()
    );
}

#[test]
fn combinations_never_narrow_their_inputs() {
    let runs = runs();
    let (mut equal, mut widened) = (0u64, 0u64);
    let counts = for_each_input(|inputs| {
        for all in [true, false] {
            let result = combine(inputs, all).expect("nonempty input");
            let masks: Vec<u64> = inputs.iter().map(|c| satisfied(c, &runs)).collect();
            let wanted = if all {
                masks.iter().fold(u64::MAX, |a, b| a & b)
            } else {
                masks.iter().fold(0, |a, b| a | b)
            };
            let got = satisfied(&result, &runs);
            // Nothing here nears a limit, so only a `Widened` input widens.
            assert_eq!(
                result.is_widened(),
                contains_widened(inputs),
                "{inputs:?}\n{result:?}"
            );
            assert_eq!(
                wanted & !got,
                0,
                "narrowed ({all}):\n{inputs:?}\n{result:?}"
            );
            if !contains_widened(inputs) && !result.is_widened() {
                assert_eq!(
                    wanted, got,
                    "changed meaning ({all}):\n{inputs:?}\n{result:?}"
                );
                equal += 1;
            } else {
                widened += 1;
            }
        }
    });
    assert!(equal > 0 && widened > 0);
    eprintln!(
        "{} small and {} large formulas; all small pairs, and sampled small triples, large pairs and large triples: {} pairs, {} triples, each composed and disjoined: {equal} exact results, {widened} widened",
        counts.0, counts.1, counts.2, counts.3
    );
}

#[test]
fn widened_or_invalid_input_widens() {
    let valid = atom(0, 0);
    let mut bad = vec![
        Condition::Widened,
        Condition::Any { conditions: vec![] },
        Condition::All { conditions: vec![] },
        Condition::Any {
            conditions: vec![atom(0, 0)],
        },
        Condition::All {
            conditions: vec![atom(0, 0), Condition::Any { conditions: vec![] }],
        },
        Condition::Any {
            conditions: vec![atom(0, 0), Condition::Widened],
        },
    ];
    let Condition::Atom {
        atom: mut out_of_range,
    } = atom(0, 0)
    else {
        unreachable!()
    };
    out_of_range.arm = out_of_range.arms;
    bad.push(Condition::Atom { atom: out_of_range });
    for bad in &bad {
        for all in [true, false] {
            for inputs in [
                vec![bad],
                vec![bad, bad],
                vec![bad, &valid],
                vec![&valid, bad],
                vec![&valid, &atom(0, 1), bad],
            ] {
                assert_eq!(
                    combine(&inputs, all),
                    Some(Condition::Widened),
                    "{inputs:?}"
                );
            }
        }
    }
}

#[test]
fn empty_input_is_none_and_one_input_is_itself() {
    assert_eq!(Condition::compose([]), None);
    assert_eq!(Condition::disjoin([]), None);
    let mut checked = 0;
    for formula in formulas_over(leaves(), true) {
        if formula.is_widened() {
            continue;
        }
        for all in [true, false] {
            let result = combine(&[&formula], all).unwrap();
            // A formula of the combination's own connective is rebuilt from
            // its distinct children, in key order.
            let own = matches!(
                (&formula, all),
                (Condition::All { .. }, true) | (Condition::Any { .. }, false)
            );
            if own {
                let distinct: BTreeSet<_> = terms(&formula, all).into_iter().collect();
                assert_eq!(
                    terms(&result, all).into_iter().collect::<BTreeSet<_>>(),
                    distinct
                );
            } else {
                assert_eq!(result, formula);
            }
            checked += 1;
        }
    }
    eprintln!("{checked} single-input combinations checked");
}

#[test]
fn nested_connectives_flatten_and_children_have_distinct_identities() {
    let (a, b, c) = (atom(0, 0), atom(0, 1), atom(1, 0));
    let and = Condition::All {
        conditions: vec![a.clone(), b.clone()],
    };
    let or = Condition::Any {
        conditions: vec![a.clone(), b.clone()],
    };
    assert_eq!(
        Condition::compose([&and, &c]),
        Condition::compose([&a, &b, &c])
    );
    assert_eq!(
        Condition::disjoin([&or, &c]),
        Condition::disjoin([&a, &b, &c])
    );
    // The other connective is one term, not flattened.
    let Some(Condition::All { conditions }) = Condition::compose([&or, &c]) else {
        panic!("expected All");
    };
    assert!(conditions.contains(&or) && conditions.len() == 2);
    let Some(Condition::Any { conditions }) = Condition::disjoin([&and, &c]) else {
        panic!("expected Any");
    };
    assert!(conditions.contains(&and) && conditions.len() == 2);

    let mut results = 0;
    let counts = for_each_input(|inputs| {
        for all in [true, false] {
            let result = combine(inputs, all).unwrap();
            if result.is_widened() {
                continue;
            }
            let wanted: BTreeSet<String> = inputs.iter().flat_map(|c| terms(c, all)).collect();
            let got = terms(&result, all);
            assert_eq!(
                got.len(),
                got.iter().collect::<BTreeSet<_>>().len(),
                "duplicate children: {result:?}"
            );
            assert_eq!(
                got.into_iter().collect::<BTreeSet<_>>(),
                wanted,
                "{inputs:?}\n{result:?}"
            );
            results += 1;
        }
    });
    eprintln!(
        "{} small and {} large formulas; all small pairs, and sampled small triples, large pairs and large triples: {} pairs, {} triples, {results} unwidened results checked",
        counts.0, counts.1, counts.2, counts.3
    );
}

/// Evidence and nothing else differs, so the copies are one term.
#[test]
fn copies_differing_in_evidence_only_combine_to_one_term() {
    let variants = evidence_variants();
    let copies: Vec<Condition> = variants
        .iter()
        .map(|evidence| atom_with(0, 0, evidence.clone()))
        .collect();
    let other = atom(1, 0);
    for all in [true, false] {
        let mut inputs: Vec<&Condition> = copies.iter().collect();
        inputs.push(&other);
        let result = combine(&inputs, all).unwrap();
        let expected = if all {
            Condition::All { conditions: vec![] }
        } else {
            Condition::Any { conditions: vec![] }
        };
        let (Condition::All { conditions } | Condition::Any { conditions }) = &result else {
            panic!("expected two terms, got {result:?}");
        };
        assert_eq!(conditions.len(), 2, "{result:?}");
        assert_eq!(
            std::mem::discriminant(&result),
            std::mem::discriminant(&expected)
        );
    }
}

/// An atom no other `distinct_atom` shares an origin with.
fn distinct_atom(index: u32) -> Condition {
    let Condition::Atom { mut atom } = atom(0, 0) else {
        unreachable!()
    };
    atom.origin.span = ByteSpan {
        start: index,
        end: index + 1,
    };
    atom.origin.ordinal = index;
    atom.arms = 1;
    atom.arm = 0;
    Condition::Atom { atom }
}

/// `depth` levels, `Any` at the top when `any_top` and alternating below,
/// each level beside one more distinct atom.
fn nested(depth: u32, any_top: bool) -> Condition {
    if depth == 1 {
        return distinct_atom(0);
    }
    let conditions = vec![nested(depth - 1, !any_top), distinct_atom(depth)];
    if any_top {
        Condition::Any { conditions }
    } else {
        Condition::All { conditions }
    }
}

fn node_count(condition: &Condition) -> usize {
    match condition {
        Condition::All { conditions } | Condition::Any { conditions } => {
            1 + conditions.iter().map(node_count).sum::<usize>()
        }
        _ => 1,
    }
}

#[test]
fn combinations_widen_exactly_past_the_node_limit() {
    // 63 children and the connective are 64 nodes; a 64th child is 65.
    let atoms: Vec<_> = (0..64).map(distinct_atom).collect();
    // Terms of three nodes each: 21 of them and the connective are 64 nodes.
    let pairs: Vec<_> = (0..22)
        .map(|i| Condition::Any {
            conditions: vec![distinct_atom(i), distinct_atom(i + 100)],
        })
        .collect();
    let ands: Vec<_> = pairs
        .iter()
        .map(|any| match any {
            Condition::Any { conditions } => Condition::All {
                conditions: conditions.clone(),
            },
            _ => unreachable!(),
        })
        .collect();
    for all in [true, false] {
        let exact = combine(&atoms[..63].iter().collect::<Vec<_>>(), all).unwrap();
        let (Condition::All { conditions } | Condition::Any { conditions }) = &exact else {
            panic!("expected a connective, got {exact:?}");
        };
        assert_eq!(conditions.len(), 63);
        assert_eq!(node_count(&exact), 64);
        assert!(exact.is_valid() && !exact.is_widened());
        assert_eq!(
            combine(&atoms.iter().collect::<Vec<_>>(), all),
            Some(Condition::Widened)
        );

        // Nested terms of the other connective, which are not flattened.
        let terms = if all { &pairs } else { &ands };
        let exact = combine(&terms[..21].iter().collect::<Vec<_>>(), all).unwrap();
        assert_eq!(node_count(&exact), 64);
        assert!(exact.is_valid() && !exact.is_widened());
        assert_eq!(
            combine(&terms.iter().collect::<Vec<_>>(), all),
            Some(Condition::Widened)
        );
    }
}

#[test]
fn combinations_widen_exactly_past_the_depth_limit() {
    for all in [true, false] {
        // A term of the other connective, so it is a child, one level down.
        let other_top = all;
        let beside = distinct_atom(1000);
        let fits = nested(15, other_top);
        let result = combine(&[&fits, &beside], all).unwrap();
        assert!(result.is_valid() && !result.is_widened(), "{result:?}");
        let too_deep = nested(16, other_top);
        assert!(too_deep.is_valid());
        assert_eq!(
            combine(&[&too_deep, &beside], all),
            Some(Condition::Widened)
        );
        assert!(!nested(17, other_top).is_valid());
    }
}
