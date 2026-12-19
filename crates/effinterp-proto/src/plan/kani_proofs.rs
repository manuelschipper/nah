//! Kani proofs for `Plan::boundary_doubts_execution`:
//! - Half-open byte-span overlap and fail-closed spanless boundary rules.
//! - Launch-chain reachability (ignoring cycle backedges), reflexivity,
//!   transitivity, ancestor/descendant symmetry, and sibling non-interference.

use super::{boundary_spans_doubt_launch_spans, spans_overlap};
use crate::ByteSpan;

const NODES: usize = 4;

fn any_span() -> ByteSpan {
    ByteSpan {
        start: kani::any(),
        end: kani::any(),
    }
}

/// Half-open span overlap and fail-closed boundary-span rules:
/// - `spans_overlap` is symmetric, reflexive iff `start < end`, and false for
///   adjacent spans `[a, b)` and `[b, c)`.
/// - A boundary with no spans ALWAYS doubts (`true`, fail-closed), even if the
///   execution has no launch-chain spans.
/// - Adding a boundary span or launch span can only move `false -> true`
///   (monotone).
/// - Disjoint non-empty spans never doubt.
#[kani::proof]
#[kani::unwind(4)]
fn span_overlap_and_boundary_span_doubt_invariants() {
    let a = any_span();
    let b = any_span();

    assert_eq!(spans_overlap(a, b), spans_overlap(b, a));
    assert_eq!(spans_overlap(a, a), a.start < a.end);
    if a.end <= b.start || b.end <= a.start {
        assert!(!spans_overlap(a, b));
    }

    // Spanless boundary fails closed regardless of launch spans.
    let launch_arr = [a, b];
    let n_launch: usize = {
        let n: u8 = kani::any();
        kani::assume(n <= 2);
        n as usize
    };
    assert!(boundary_spans_doubt_launch_spans(
        &[],
        &launch_arr[..n_launch]
    ));

    // Monotonicity when adding a second boundary span or second launch span.
    let b1 = any_span();
    let b2 = any_span();
    let l1 = any_span();
    let l2 = any_span();
    let single = boundary_spans_doubt_launch_spans(&[b1], &[l1]);
    let extra_boundary = boundary_spans_doubt_launch_spans(&[b1, b2], &[l1]);
    let extra_launch = boundary_spans_doubt_launch_spans(&[b1], &[l1, l2]);
    if single {
        assert!(extra_boundary);
        assert!(extra_launch);
    }

    // Disjoint boundary spans outside every launch span never doubt.
    if (b1.end <= l1.start || l1.end <= b1.start)
        && (b2.end <= l1.start || l1.end <= b2.start)
        && (b1.end <= l2.start || l2.end <= b1.start)
        && (b2.end <= l2.start || l2.end <= b2.start)
    {
        assert!(!boundary_spans_doubt_launch_spans(&[b1, b2], &[l1, l2]));
    }
}

/// Bitmask mirror of `Plan::launch_chain` over arbitrary 4-node execution
/// graphs: returns a bitmask of `node` and every execution that launches it
/// via non-cycle edges (`edge.to == current && !edge.cycle`).
fn launch_chain_mask(
    edges: &[[bool; NODES]; NODES],
    cycle: &[[bool; NODES]; NODES],
    node: usize,
) -> u8 {
    let mut chain: u8 = 1u8 << node;
    let mut step = 0;
    while step < NODES {
        let mut cur = 0;
        while cur < NODES {
            if chain & (1u8 << cur) != 0 {
                let mut from = 0;
                while from < NODES {
                    if edges[from][cur] && !cycle[from][cur] {
                        chain |= 1u8 << from;
                    }
                    from += 1;
                }
            }
            cur += 1;
        }
        step += 1;
    }
    chain
}

fn launches(
    edges: &[[bool; NODES]; NODES],
    cycle: &[[bool; NODES]; NODES],
    ancestor: usize,
    node: usize,
) -> bool {
    launch_chain_mask(edges, cycle, node) & (1u8 << ancestor) != 0
}

fn owner_doubts_execution(
    edges: &[[bool; NODES]; NODES],
    cycle: &[[bool; NODES]; NODES],
    owner: usize,
    execution: usize,
) -> bool {
    launches(edges, cycle, owner, execution) || launches(edges, cycle, execution, owner)
}

/// Launch-chain algebra & sibling non-interference over every 4-node execution
/// graph:
/// - `launches` is reflexive and transitive.
/// - Marking any edge `cycle = true` behaves identically to removing it.
/// - `owner_doubts_execution` is reflexive and symmetric.
/// - Sibling non-interference: two sibling commands launched by a common root
///   (with no launch path between them) NEVER doubt each other, whereas their
///   launching parent doubts both and both doubt their launching parent.
#[kani::proof]
#[kani::unwind(6)]
fn execution_launch_chain_and_boundary_doubt_invariants() {
    let edges: [[bool; NODES]; NODES] = kani::any();
    let cycle: [[bool; NODES]; NODES] = kani::any();

    let a = {
        let v: u8 = kani::any();
        kani::assume((v as usize) < NODES);
        v as usize
    };
    let b = {
        let v: u8 = kani::any();
        kani::assume((v as usize) < NODES);
        v as usize
    };
    let c = {
        let v: u8 = kani::any();
        kani::assume((v as usize) < NODES);
        v as usize
    };

    // Reflexivity and symmetry.
    assert!(launches(&edges, &cycle, a, a));
    assert!(owner_doubts_execution(&edges, &cycle, a, a));
    assert_eq!(
        owner_doubts_execution(&edges, &cycle, a, b),
        owner_doubts_execution(&edges, &cycle, b, a)
    );

    // Transitivity of `launches`.
    if launches(&edges, &cycle, a, b) && launches(&edges, &cycle, b, c) {
        assert!(launches(&edges, &cycle, a, c));
    }

    // Cycle edges add no launchers: stripping cycle-marked edges yields identical
    // launch chains.
    let mut non_cycle_edges = [[false; NODES]; NODES];
    let mut i = 0;
    while i < NODES {
        let mut j = 0;
        while j < NODES {
            non_cycle_edges[i][j] = edges[i][j] && !cycle[i][j];
            j += 1;
        }
        i += 1;
    }
    let no_cycles = [[false; NODES]; NODES];
    assert_eq!(
        launch_chain_mask(&edges, &cycle, a),
        launch_chain_mask(&non_cycle_edges, &no_cycles, a)
    );

    // Sibling non-interference: in any graph where root `0` launches siblings
    // `1` and `2` (possibly through child `3` or directly) with no non-cycle
    // path between `1` and `2`, neither sibling doubts the other, while root `0`
    // doubts both.
    let mut sib_edges = [[false; NODES]; NODES];
    sib_edges[0][1] = true;
    sib_edges[0][2] = true;
    // Allow optional child `3` under either sibling (but not bridging them).
    let child_of_1: bool = kani::any();
    if child_of_1 {
        sib_edges[1][3] = true;
    } else {
        sib_edges[2][3] = true;
    }
    // Allow arbitrary cycle backedges anywhere — they must not bridge siblings.
    let mut with_backedges = sib_edges;
    let mut sib_cycle = [[false; NODES]; NODES];
    let add_cycle: bool = kani::any();
    if add_cycle {
        with_backedges[1][2] = true;
        sib_cycle[1][2] = true;
        with_backedges[2][1] = true;
        sib_cycle[2][1] = true;
    }

    assert!(owner_doubts_execution(&with_backedges, &sib_cycle, 0, 1));
    assert!(owner_doubts_execution(&with_backedges, &sib_cycle, 0, 2));
    assert!(owner_doubts_execution(&with_backedges, &sib_cycle, 0, 3));
    assert!(!owner_doubts_execution(&with_backedges, &sib_cycle, 1, 2));
    assert!(!owner_doubts_execution(&with_backedges, &sib_cycle, 2, 1));
    if child_of_1 {
        assert!(owner_doubts_execution(&with_backedges, &sib_cycle, 1, 3));
        assert!(!owner_doubts_execution(&with_backedges, &sib_cycle, 2, 3));
    } else {
        assert!(owner_doubts_execution(&with_backedges, &sib_cycle, 2, 3));
        assert!(!owner_doubts_execution(&with_backedges, &sib_cycle, 1, 3));
    }
}
