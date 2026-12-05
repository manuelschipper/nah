//! The formula model the condition suites share: a few constructs, every
//! formula of bounded shape over their arms, and every run the formulas are
//! evaluated against.
//!
//! Construct 3 is a second call of construct 0: the same source, span, kind
//! and ordinal, told apart only by its `call_instance`, so it takes its arm
//! independently in a run. Atoms of the two share an ordinal but never an
//! origin.

use effinterp_proto::{
    ByteSpan, Condition, ConditionAtom, ConditionEvidence, ConditionKind, ConditionOrigin,
};

/// Kind, arms, ordinal (also the span start), and whether the origin carries
/// a call instance.
pub const CONSTRUCTS: [(ConditionKind, u32, u32, bool); 4] = [
    (ConditionKind::Branch, 3, 0, false),
    (ConditionKind::ShortCircuit, 2, 1, false),
    (ConditionKind::Loop, 2, 2, false),
    (ConditionKind::Branch, 2, 0, true),
];

pub fn atom(construct: usize, arm: u32) -> Condition {
    atom_with(construct, arm, evidence_variants().remove(0))
}

/// The evidence an atom may carry. Redacted evidence holds the digests
/// `Condition::is_valid` requires.
pub fn evidence_variants() -> Vec<ConditionEvidence> {
    let digest = |hex: char| format!("blake3:{}", hex.to_string().repeat(16));
    vec![
        ConditionEvidence::Source {
            path: None,
            excerpt: None,
        },
        ConditionEvidence::Source {
            path: Some("build.sh".to_string()),
            excerpt: Some("if test -f x".to_string()),
        },
        ConditionEvidence::Source {
            path: None,
            excerpt: Some("if test -f x".to_string()),
        },
        ConditionEvidence::Redacted {
            path: None,
            excerpt: None,
        },
        ConditionEvidence::Redacted {
            path: Some(digest('a')),
            excerpt: Some(digest('b')),
        },
    ]
}

pub fn atom_with(construct: usize, arm: u32, evidence: ConditionEvidence) -> Condition {
    shaped_atom(construct, arm, evidence, None, true)
}

pub fn shaped_atom(
    construct: usize,
    arm: u32,
    evidence: ConditionEvidence,
    polarity: Option<bool>,
    exhaustive: bool,
) -> Condition {
    let (kind, arms, ordinal, called) = CONSTRUCTS[construct];
    Condition::Atom {
        atom: ConditionAtom {
            origin: ConditionOrigin {
                source_digest: format!("blake3:{}", "0".repeat(64)),
                span: ByteSpan {
                    start: ordinal,
                    end: ordinal + 1,
                },
                kind,
                ordinal,
                call_instance: called.then(|| format!("blake3:{}", "1".repeat(64))),
            },
            arm,
            arms,
            exhaustive,
            polarity,
            evidence,
        },
    }
}

pub fn counts(atom: &ConditionAtom) -> bool {
    atom.origin.kind != ConditionKind::Loop
}

/// `Widened`, then every arm of every construct once per evidence.
pub fn leaves_with(evidence: &[ConditionEvidence]) -> Vec<Condition> {
    let mut leaves = vec![Condition::Widened];
    for (construct, (_, arms, _, _)) in CONSTRUCTS.iter().enumerate() {
        for arm in 0..*arms {
            leaves.extend(
                evidence
                    .iter()
                    .map(|evidence| atom_with(construct, arm, evidence.clone())),
            );
        }
    }
    leaves
}

pub fn leaves() -> Vec<Condition> {
    leaves_with(&evidence_variants()[..1])
}

/// Every evidence, plus atoms with a polarity (two-arm constructs, where
/// `Condition::is_valid` allows one) and atoms that are not exhaustive.
pub fn identity_leaves() -> Vec<Condition> {
    let evidence = evidence_variants();
    let mut leaves = leaves_with(&evidence);
    for (construct, (_, arms, _, _)) in CONSTRUCTS.iter().enumerate() {
        for arm in 0..*arms {
            if *arms == 2 {
                leaves.push(shaped_atom(
                    construct,
                    arm,
                    evidence[0].clone(),
                    Some(arm == 0),
                    true,
                ));
            }
            leaves.push(shaped_atom(
                construct,
                arm,
                evidence[0].clone(),
                None,
                false,
            ));
        }
    }
    leaves
}

/// Every leaf, plus every `Any` and `All` of two or three leaves.
pub fn formulas() -> Vec<Condition> {
    formulas_over(leaves(), true)
}

/// Every leaf, plus every `Any` and `All` of two leaves, and of three when
/// `triples`.
pub fn formulas_over(leaves: Vec<Condition>, triples: bool) -> Vec<Condition> {
    let mut formulas = leaves.clone();
    let mut groups: Vec<Vec<Condition>> = Vec::new();
    for a in &leaves {
        for b in &leaves {
            groups.push(vec![a.clone(), b.clone()]);
            if triples {
                for c in &leaves {
                    groups.push(vec![a.clone(), b.clone(), c.clone()]);
                }
            }
        }
    }
    for conditions in groups {
        formulas.push(Condition::Any {
            conditions: conditions.clone(),
        });
        formulas.push(Condition::All { conditions });
    }
    formulas
}

/// `condition` with every atom's evidence cleared, by this model's own walk
/// rather than `Condition::identity`.
pub fn without_evidence(condition: &Condition) -> Condition {
    match condition {
        Condition::Widened => Condition::Widened,
        Condition::Atom { atom } => Condition::Atom {
            atom: ConditionAtom {
                evidence: evidence_variants().remove(0),
                ..atom.clone()
            },
        },
        Condition::All { conditions } => Condition::All {
            conditions: conditions.iter().map(without_evidence).collect(),
        },
        Condition::Any { conditions } => Condition::Any {
            conditions: conditions.iter().map(without_evidence).collect(),
        },
    }
}

/// Every field of every atom but its evidence, as text: two formulas have one
/// shape exactly when they differ in evidence only.
pub fn shape(condition: &Condition) -> String {
    match condition {
        Condition::Widened => "widened".to_string(),
        Condition::Atom { atom } => format!(
            "atom({:?},{},{},{},{:?})",
            atom.origin, atom.arm, atom.arms, atom.exhaustive, atom.polarity
        ),
        Condition::All { conditions } | Condition::Any { conditions } => {
            let connective = if matches!(condition, Condition::All { .. }) {
                "all"
            } else {
                "any"
            };
            let parts: Vec<_> = conditions.iter().map(shape).collect();
            format!("{connective}({})", parts.join(","))
        }
    }
}

/// One arm per counted construct (0, 1 and 3); any nonempty arm set for the
/// loop, as a bitmask. A `Widened` may evaluate either way, and no formula
/// negates, so evaluating it true finds every satisfying choice.
pub struct Run {
    pub arms: [u32; 3],
    pub loop_arms: u32,
}

pub fn runs() -> Vec<Run> {
    let mut runs = Vec::new();
    for branch in 0..3 {
        for short_circuit in 0..2 {
            for called_branch in 0..2 {
                for loop_arms in 1..4 {
                    runs.push(Run {
                        arms: [branch, short_circuit, called_branch],
                        loop_arms,
                    });
                }
            }
        }
    }
    runs
}

/// Decides an atom by its whole origin: the source digest, the call instance
/// and the ordinal.
pub fn holds(condition: &Condition, run: &Run) -> bool {
    match condition {
        Condition::Widened => true,
        Condition::Any { conditions } => conditions.iter().any(|c| holds(c, run)),
        Condition::All { conditions } => conditions.iter().all(|c| holds(c, run)),
        Condition::Atom { atom } => {
            let origin = &atom.origin;
            assert_eq!(origin.source_digest, format!("blake3:{}", "0".repeat(64)));
            match (origin.call_instance.is_some(), origin.ordinal) {
                (false, 0) => run.arms[0] == atom.arm,
                (false, 1) => run.arms[1] == atom.arm,
                (false, 2) => run.loop_arms & (1 << atom.arm) != 0,
                (true, 0) => run.arms[2] == atom.arm,
                other => panic!("unmodeled origin {other:?}"),
            }
        }
    }
}

/// The runs of `runs` that satisfy `condition`, as a bit mask.
pub fn satisfied(condition: &Condition, runs: &[Run]) -> u64 {
    assert!(runs.len() <= 64);
    runs.iter()
        .enumerate()
        .filter(|(_, run)| holds(condition, run))
        .fold(0, |mask, (index, _)| mask | 1 << index)
}
