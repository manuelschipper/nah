//! Kani proofs for `execution_owner`:
//! - Atom eligibility for once-run exclusion (`Branch`/`ShortCircuit` only,
//!   entry script only, no call instance).
//! - Pairwise lineage exclusion symmetry, unowned fail-closedness, missing
//!   `once_digest` fail-closedness, and lineage-extension monotonicity.
//! - Multi-owner boundary exclusion (`boundary_owners_exclude`): unowned
//!   boundaries never exclude, and multi-owner boundaries exclude only when
//!   EVERY owner excludes.

use effinterp_proto::ConditionKind;

use super::{atom_eligible_for_once_exclusion, boundary_owners_exclude, lineages_exclusive};

fn any_condition_kind() -> ConditionKind {
    let v: u8 = kani::any();
    kani::assume(v < 5);
    match v {
        0 => ConditionKind::Branch,
        1 => ConditionKind::ShortCircuit,
        2 => ConditionKind::Loop,
        3 => ConditionKind::Dispatch,
        _ => ConditionKind::UnresolvedExecution,
    }
}

/// Only `Branch` and `ShortCircuit` atoms from the entry script itself (no
/// `call_instance` and matching `once_digest`) are eligible for mutual
/// exclusion. Loops, dispatches, unresolved executions, and called functions
/// NEVER qualify.
#[kani::proof]
fn once_exclusion_atom_eligibility_invariants() {
    let kind = any_condition_kind();
    let has_call_instance: bool = kani::any();
    let digest_matches: bool = kani::any();

    let eligible = atom_eligible_for_once_exclusion(kind, has_call_instance, digest_matches);

    assert_eq!(
        eligible,
        matches!(kind, ConditionKind::Branch | ConditionKind::ShortCircuit)
            && !has_call_instance
            && digest_matches
    );
    if matches!(
        kind,
        ConditionKind::Loop | ConditionKind::Dispatch | ConditionKind::UnresolvedExecution
    ) {
        assert!(!eligible);
    }
    if has_call_instance || !digest_matches {
        assert!(!eligible);
    }
}

/// Execution-owner exclusion and boundary-owner invariants over arbitrary
/// symmetric, irreflexive condition-exclusion matrices on 4 abstract conditions:
/// - Missing `once_digest` ALWAYS disables exclusion (`false`).
/// - Unowned records (empty lineage) NEVER exclude anything (count in every
///   alternative).
/// - `lineages_exclusive` is symmetric and monotone under adding ancestor
///   launch conditions.
/// - `boundary_owners_exclude` ALWAYS returns `false` for unowned boundaries
///   and requires EVERY owning execution to exclude the effect.
#[kani::proof]
#[kani::unwind(5)]
fn execution_owner_exclusion_and_boundary_invariants() {
    // Arbitrary symmetric, irreflexive exclusion relation over 4 condition IDs.
    let raw: [[bool; 4]; 4] = kani::any();
    let mut excl = [[false; 4]; 4];
    let mut i = 0;
    while i < 4 {
        let mut j = i + 1;
        while j < 4 {
            excl[i][j] = raw[i][j];
            excl[j][i] = raw[i][j];
            j += 1;
        }
        i += 1;
    }

    let has_once_digest: bool = kani::any();
    let left_len: usize = {
        let n: u8 = kani::any();
        kani::assume(n <= 3);
        n as usize
    };
    let right_len: usize = {
        let n: u8 = kani::any();
        kani::assume(n <= 3);
        n as usize
    };
    let mut left = [0usize; 3];
    let mut right = [0usize; 3];
    let mut k = 0;
    while k < 3 {
        let l: u8 = kani::any();
        kani::assume(l < 4);
        left[k] = l as usize;
        let r: u8 = kani::any();
        kani::assume(r < 4);
        right[k] = r as usize;
        k += 1;
    }

    let l_slice = &left[..left_len];
    let r_slice = &right[..right_len];
    let lr = lineages_exclusive(has_once_digest, l_slice, r_slice, |a, b| excl[*a][*b]);
    let rl = lineages_exclusive(has_once_digest, r_slice, l_slice, |a, b| excl[*a][*b]);

    // Symmetry.
    assert_eq!(lr, rl);

    // Fail-closed when entry script cannot be proven once-run, or when either
    // record has no owner.
    if !has_once_digest || left_len == 0 || right_len == 0 {
        assert!(!lr);
    }

    // Monotonicity when extending a lineage with an ancestor launch condition.
    let extra: usize = {
        let e: u8 = kani::any();
        kani::assume(e < 4);
        e as usize
    };
    let mut ext = [0usize; 4];
    let mut m = 0;
    while m < left_len {
        ext[m] = left[m];
        m += 1;
    }
    ext[left_len] = extra;
    let ext_lr = lineages_exclusive(has_once_digest, &ext[..left_len + 1], r_slice, |a, b| {
        excl[*a][*b]
    });
    if lr {
        assert!(ext_lr);
    }

    // Boundary owner rules: empty owners NEVER exclude; multi-owner requires
    // ALL owners to exclude.
    let n_owners: usize = {
        let n: u8 = kani::any();
        kani::assume(n <= 3);
        n as usize
    };
    let owner_excludes: [bool; 3] = kani::any();
    let b_excl = boundary_owners_exclude(&owner_excludes[..n_owners], |&ex| ex);
    if n_owners == 0 {
        assert!(!b_excl);
    } else {
        let all_true = (n_owners < 1 || owner_excludes[0])
            && (n_owners < 2 || owner_excludes[1])
            && (n_owners < 3 || owner_excludes[2]);
        assert_eq!(b_excl, all_true);
    }
}
