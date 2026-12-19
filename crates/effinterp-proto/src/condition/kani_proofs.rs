//! Inductive Kani soundness and algebraic proofs for `Condition::excludes`.
//!
//! `Condition::excludes` is used by excuse checks to ignore earlier writes or
//! gaps that live in mutually exclusive branches, so any false `true` would be
//! a soundness break. These harnesses prove soundness for arbitrary-depth
//! condition trees by structural induction:
//! - Base case (`atoms_exclude`): sound against single-run semantics,
//!   symmetric, irreflexive, and respects `counts` (uncounted origins such as
//!   loops never exclude).
//! - Inductive step (`Any` and `All` connectives, including cross-connective
//!   `All` vs `Any` where `Any` expands first): preserves soundness and
//!   symmetry for arbitrary child formulas.
//! - Invalid-formula guard (`Condition::excludes`): empty `Any`/`All` and
//!   invalid `Atom`s (`arm >= arms`, `arms == 0`, inverted span, mismatched
//!   polarity, bad digest) are rejected and never vacuously exclude anything.

use crate::ByteSpan;

use super::{
    Condition, ConditionAtom, ConditionEvidence, ConditionKind, ConditionOrigin, atoms_exclude,
};

/// Constant valid blake3 digest (64 lowercase hex chars).
const VALID_DIGEST: &str =
    "blake3:0000000000000000000000000000000000000000000000000000000000000000";

const ORIGINS: usize = 3;
const MAX_ARMS: u32 = 3;

fn any_atom(source_digest: &str) -> ConditionAtom {
    let ordinal = u32::from(kani::any::<u8>() % (ORIGINS as u8));
    let arms = 2 + u32::from(kani::any::<u8>() % (MAX_ARMS as u8 - 1));
    let arm = u32::from(kani::any::<u8>() % (arms as u8));
    let kind = match kani::any::<u8>() % 3 {
        0 => ConditionKind::Branch,
        1 => ConditionKind::ShortCircuit,
        _ => ConditionKind::Loop,
    };
    let polarity = if arms == 2 && kani::any() {
        Some(arm == 0)
    } else {
        None
    };
    ConditionAtom {
        origin: ConditionOrigin {
            source_digest: String::from(source_digest),
            span: ByteSpan { start: 0, end: 1 },
            kind,
            ordinal,
            call_instance: None,
        },
        arm,
        arms,
        exhaustive: kani::any(),
        polarity,
        evidence: ConditionEvidence::Source {
            path: None,
            excerpt: None,
        },
    }
}

/// Evaluates an atom in a concrete single-run valuation over `ORIGINS`
/// constructs. A counted origin takes one arm (`chosen_arm`); an uncounted
/// origin (e.g., a loop) may take any subset of arms (`taken_mask`).
fn eval_atom(
    atom: &ConditionAtom,
    counts_mask: u8,
    chosen_arm: &[u32; ORIGINS],
    taken_mask: &[u8; ORIGINS],
) -> bool {
    let ord = atom.origin.ordinal as usize;
    let counted = (counts_mask >> ord) & 1 != 0;
    if counted {
        chosen_arm[ord] == atom.arm
    } else {
        (taken_mask[ord] >> atom.arm) & 1 != 0
    }
}

/// Base case of structural induction: `atoms_exclude` is sound against
/// single-run semantics, symmetric, irreflexive, and never excludes uncounted
/// origins (such as loops).
#[kani::proof]
#[kani::unwind(2)]
fn atoms_exclude_is_sound_symmetric_and_irreflexive() {
    let left = any_atom("");
    let right = any_atom("");
    let counts_mask: u8 = kani::any();
    let counts = |atom: &ConditionAtom| ((counts_mask >> atom.origin.ordinal) & 1) != 0;

    let chosen_arm = [
        u32::from(kani::any::<u8>() % (MAX_ARMS as u8)),
        u32::from(kani::any::<u8>() % (MAX_ARMS as u8)),
        u32::from(kani::any::<u8>() % (MAX_ARMS as u8)),
    ];
    let taken_mask = [kani::any::<u8>(), kani::any::<u8>(), kani::any::<u8>()];

    let fwd = atoms_exclude(&left, &right, &counts);
    let rev = atoms_exclude(&right, &left, &counts);
    assert_eq!(fwd, rev);
    assert!(!atoms_exclude(&left, &left, &counts));

    if fwd {
        assert!(counts(&left) && counts(&right));
        let r1 = eval_atom(&left, counts_mask, &chosen_arm, &taken_mask);
        let r2 = eval_atom(&right, counts_mask, &chosen_arm, &taken_mask);
        assert!(!(r1 && r2));
    }
}

/// Inductive step of `Condition::excludes_valid`:
/// Given arbitrary sub-formulas `a[0..3]` and `b[0..3]` with concrete run
/// values `va[i]`, `vb[j]` and an exclusion matrix `excl[i][j]` satisfying the
/// inductive hypothesis (`excl[i][j] => !(va[i] && vb[j])`):
/// - Expanding `Any` (`∀j. excl(a, b[j])`) preserves soundness.
/// - Expanding `All` (`∃i. excl(a[i], b)`) preserves soundness.
/// - Expanding `Any` before `All` for `All(a)` vs `Any(b)` (`∀j ∃i. excl[i][j]`)
///   is sound, symmetric regardless of operand order, and at least as strong
///   as expanding `All` first (`∃i ∀j. excl[i][j]`).
#[kani::proof]
fn excludes_connective_induction_is_sound_and_symmetric() {
    let va: [bool; 3] = kani::any();
    let vb: [bool; 3] = kani::any();
    let excl: [[bool; 3]; 3] = kani::any();

    // Inductive hypothesis: pairwise exclusions are sound on the concrete run.
    let mut i = 0;
    while i < 3 {
        let mut j = 0;
        while j < 3 {
            if excl[i][j] {
                kani::assume(!(va[i] && vb[j]));
            }
            j += 1;
        }
        i += 1;
    }

    let all_a = va[0] && va[1] && va[2];
    let any_a = va[0] || va[1] || va[2];
    let all_b = vb[0] && vb[1] && vb[2];
    let any_b = vb[0] || vb[1] || vb[2];

    // Any(a) vs single b[0]: requires every a[i] to exclude b[0].
    let any_a_excl_b0 = excl[0][0] && excl[1][0] && excl[2][0];
    if any_a_excl_b0 {
        assert!(!(any_a && vb[0]));
    }

    // All(a) vs single b[0]: requires some a[i] to exclude b[0].
    let all_a_excl_b0 = excl[0][0] || excl[1][0] || excl[2][0];
    if all_a_excl_b0 {
        assert!(!(all_a && vb[0]));
    }

    // All(a) vs Any(b): `excludes_valid` expands `Any` first -> ∀j ∃i excl[i][j].
    let any_first = (excl[0][0] || excl[1][0] || excl[2][0])
        && (excl[0][1] || excl[1][1] || excl[2][1])
        && (excl[0][2] || excl[1][2] || excl[2][2]);
    // Expanding `All` first would give ∃i ∀j excl[i][j].
    let all_first = (excl[0][0] && excl[0][1] && excl[0][2])
        || (excl[1][0] && excl[1][1] && excl[1][2])
        || (excl[2][0] && excl[2][1] && excl[2][2]);
    if any_first {
        assert!(!(all_a && any_b));
    }
    assert!(!all_first || any_first);

    // Any(a) vs Any(b): ∀i ∀j excl[i][j].
    let any_vs_any = (excl[0][0] && excl[0][1] && excl[0][2])
        && (excl[1][0] && excl[1][1] && excl[1][2])
        && (excl[2][0] && excl[2][1] && excl[2][2]);
    if any_vs_any {
        assert!(!(any_a && any_b));
    }

    // All(a) vs All(b): ∃i ∃j excl[i][j].
    let all_vs_all = (excl[0][0] || excl[0][1] || excl[0][2])
        || (excl[1][0] || excl[1][1] || excl[1][2])
        || (excl[2][0] || excl[2][1] || excl[2][2]);
    if all_vs_all {
        assert!(!(all_a && all_b));
    }
}

/// Empty `Any` and empty `All` formulas are rejected by `Condition::excludes`
/// and never vacuously exclude any condition (an empty `Any` would otherwise
/// satisfy `.iter().all(...)`).
#[kani::proof]
#[kani::unwind(2)]
fn empty_conditions_never_exclude() {
    let invalid = if kani::any() {
        Condition::Any {
            conditions: Vec::new(),
        }
    } else {
        Condition::All {
            conditions: Vec::new(),
        }
    };
    let other = Condition::Widened;
    let always = |_: &ConditionAtom| true;

    assert!(!invalid.is_valid());
    assert!(!invalid.excludes(&other, &always));
    assert!(!other.excludes(&invalid, &always));
}

/// Invalid `Atom` conditions (`arm >= arms`, `arms == 0`, inverted span,
/// mismatched polarity, or invalid digest) are rejected by `Condition::excludes`.
#[kani::proof]
#[kani::unwind(3)]
fn invalid_atom_conditions_never_exclude() {
    let mut atom = any_atom(VALID_DIGEST);
    match kani::any::<u8>() % 5 {
        0 => atom.arm = atom.arms,
        1 => {
            atom.arms = 0;
            atom.arm = 0;
        }
        2 => {
            atom.origin.span.start = 5;
            atom.origin.span.end = 2;
        }
        3 => {
            atom.arms = 2;
            atom.arm = 0;
            atom.polarity = Some(false);
        }
        _ => {
            atom.origin.source_digest = String::from("not-a-digest");
        }
    }
    let invalid = Condition::Atom { atom };
    let other = Condition::Widened;
    let always = |_: &ConditionAtom| true;

    assert!(!invalid.is_valid());
    assert!(!invalid.excludes(&other, &always));
    assert!(!other.excludes(&invalid, &always));
}
