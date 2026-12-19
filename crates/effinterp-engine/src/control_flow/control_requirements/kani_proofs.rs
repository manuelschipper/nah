//! Kani soundness proofs for `control_flow`'s forward must-set fixpoint
//! (`Modality::MustOnSuccess`), edge/exit reachability classification, and
//! fail-safe widening on saturated or malformed graphs.

use super::{EdgeKind, ExitReach, Requirements, classify_exit_reach, classify_normal_edge};
use crate::control_flow::{Exn, shape_must_widen};

const NODES: usize = 4;

#[derive(Clone, Copy, Eq, PartialEq)]
enum ExitTag {
    None,
    Success,
    Failure,
    Unknown,
}

fn any_exit_tag() -> ExitTag {
    let v: u8 = kani::any();
    kani::assume(v < 4);
    match v {
        0 => ExitTag::None,
        1 => ExitTag::Success,
        2 => ExitTag::Failure,
        _ => ExitTag::Unknown,
    }
}

struct SolveResult {
    converged: bool,
    on_success: bool,
    on_completion: bool,
    has_success_exit: bool,
}

/// Forward must-set fixpoint over one arbitrary fact `f` (`has_fact[u]` means
/// `f ∈ facts[u]`). Because `solve_control_requirements` updates reachability
/// (`states[u].is_some()`) independently of facts and combines fact membership
/// bitwise-independently via set union (`|`) on outgoing edges and set
/// intersection (`&`) at merges and exits, soundness for one arbitrary boolean
/// fact `f` is mathematically equivalent to soundness for arbitrary-cardinality
/// `BTreeSet<ControlFact>` fact sets.
///
/// Lattice per node: `None` (unreached / top) > `Some(true)` > `Some(false)`.
/// Node `0` transitions to `Some(false)` on round 0; the remaining 3 nodes can
/// each descend at most twice, so at most 8 rounds suffice (including the final
/// fixpoint-detection round).
fn solve_must_set(
    edges: &[[bool; NODES]; NODES],
    has_fact: &[bool; NODES],
    blocks: &[bool; NODES],
    exits: &[ExitTag; NODES],
) -> SolveResult {
    let mut states: [Option<bool>; NODES] = [None; NODES];
    let mut converged = false;

    let mut round = 0;
    while round < 8 {
        let mut changed = false;
        let mut u = 0;
        while u < NODES {
            let mut next: Option<bool> = if u == 0 { Some(false) } else { None };
            let mut p = 0;
            while p < NODES {
                if edges[p][u] && !blocks[p] {
                    if let Some(incoming) = states[p] {
                        let edge_has = incoming || has_fact[p];
                        next = Some(match next {
                            None => edge_has,
                            Some(cur) => cur && edge_has,
                        });
                    }
                }
                p += 1;
            }
            if next != states[u] {
                states[u] = next;
                changed = true;
            }
            u += 1;
        }
        if !changed {
            converged = true;
            break;
        }
        round += 1;
    }

    let mut success: Option<bool> = None;
    let mut completion: Option<bool> = None;
    let mut u = 0;
    while u < NODES {
        if let Some(st) = states[u] {
            let exit_has = st || has_fact[u];
            match exits[u] {
                ExitTag::None => {}
                ExitTag::Success | ExitTag::Unknown => {
                    success = Some(match success {
                        None => exit_has,
                        Some(cur) => cur && exit_has,
                    });
                    completion = Some(match completion {
                        None => exit_has,
                        Some(cur) => cur && exit_has,
                    });
                }
                ExitTag::Failure => {
                    completion = Some(match completion {
                        None => exit_has,
                        Some(cur) => cur && exit_has,
                    });
                }
            }
        }
        u += 1;
    }

    SolveResult {
        converged,
        on_success: success.unwrap_or(false),
        on_completion: completion.unwrap_or(false),
        has_success_exit: success.is_some(),
    }
}

/// Must-set soundness theorem over EVERY arbitrary 4-node directed graph
/// (including cycles/loops, diamonds, dead nodes, blocking nodes, and multiple
/// exits):
/// - The fixpoint always converges.
/// - For EVERY concrete path from entry `0` to a `Success`/`Unknown` exit,
///   if `on_success` claims fact `f` is required, `f` is visited on that path.
/// - For EVERY concrete path to any normal exit (`Success`/`Failure`/`Unknown`),
///   if `on_completion` claims `f` is required, `f` is visited on that path.
/// - Whenever a successful exit is reachable, `on_completion ⇒ on_success`.
#[kani::proof]
#[kani::unwind(10)]
fn must_set_fixpoint_sound_over_all_4node_graphs() {
    let edges: [[bool; NODES]; NODES] = kani::any();
    let has_fact: [bool; NODES] = kani::any();
    let blocks: [bool; NODES] = kani::any();
    let exits = [
        any_exit_tag(),
        any_exit_tag(),
        any_exit_tag(),
        any_exit_tag(),
    ];

    let res = solve_must_set(&edges, &has_fact, &blocks, &exits);
    assert!(res.converged);
    if res.has_success_exit && res.on_completion {
        assert!(res.on_success);
    }

    // Pick an arbitrary concrete path of length 0..=4 starting at node 0.
    let steps: usize = {
        let s: u8 = kani::any();
        kani::assume(s <= 4);
        s as usize
    };
    let mut cur: usize = 0;
    let mut visited_fact = false;
    let mut step = 0;
    while step < steps {
        // A blocking node cannot continue along a normal outgoing edge.
        kani::assume(!blocks[cur]);
        let next: usize = {
            let n: u8 = kani::any();
            kani::assume((n as usize) < NODES);
            n as usize
        };
        kani::assume(edges[cur][next]);
        visited_fact |= has_fact[cur];
        cur = next;
        step += 1;
    }
    visited_fact |= has_fact[cur];

    match exits[cur] {
        ExitTag::Success | ExitTag::Unknown => {
            if res.on_success {
                assert!(visited_fact);
            }
            if res.on_completion {
                assert!(visited_fact);
            }
        }
        ExitTag::Failure => {
            if res.on_completion {
                assert!(visited_fact);
            }
        }
        ExitTag::None => {}
    }
}

/// Adding an opaque `Unknown` exit at any node can only weaken (never
/// strengthen) `on_success` when a successful exit already existed — an
/// unregistered or opaque site can never create a false necessity proof.
#[kani::proof]
#[kani::unwind(10)]
fn opaque_exit_only_weakens_must_set() {
    let edges: [[bool; NODES]; NODES] = kani::any();
    let has_fact: [bool; NODES] = kani::any();
    let blocks: [bool; NODES] = kani::any();
    let exits = [
        any_exit_tag(),
        any_exit_tag(),
        any_exit_tag(),
        any_exit_tag(),
    ];

    let base = solve_must_set(&edges, &has_fact, &blocks, &exits);
    let opaque_node = {
        let n: u8 = kani::any();
        kani::assume((n as usize) < NODES);
        n as usize
    };
    kani::assume(exits[opaque_node] == ExitTag::None);

    let mut with_opaque_exits = exits;
    with_opaque_exits[opaque_node] = ExitTag::Unknown;
    let with_opaque = solve_must_set(&edges, &has_fact, &blocks, &with_opaque_exits);

    if base.has_success_exit {
        assert!(with_opaque.has_success_exit);
        if with_opaque.on_success {
            assert!(base.on_success);
        }
    }
}

/// Production edge and exit reachability classification invariants:
/// - Blocking or non-returning predecessors never continue normally.
/// - Non-succeeding calls never produce `Proven` edges or `Proven` exits.
/// - `ExitReach::Proven` holds iff `proven && call_succeeds`.
#[kani::proof]
fn edge_and_exit_classification_invariants() {
    let from_blocks: bool = kani::any();
    let call_returns: bool = kani::any();
    let pred_proven: bool = kani::any();
    let pred_maybe: bool = kani::any();
    let call_succeeds: bool = kani::any();

    let edge = classify_normal_edge(
        from_blocks,
        call_returns,
        pred_proven,
        pred_maybe,
        call_succeeds,
    );
    if from_blocks || !call_returns {
        assert_eq!(edge, None);
    } else {
        assert!(edge.is_some());
        if !call_succeeds {
            assert_eq!(edge, Some(EdgeKind::Maybe));
        }
        if pred_proven && call_succeeds {
            assert_eq!(edge, Some(EdgeKind::Proven));
        }
    }

    let exit = classify_exit_reach(pred_proven, pred_maybe, call_succeeds);
    assert_eq!(exit == ExitReach::Proven, pred_proven && call_succeeds);
    assert_eq!(exit == ExitReach::Unreachable, !pred_proven && !pred_maybe);
    if !call_succeeds {
        assert_ne!(exit, ExitReach::Proven);
    }
}

/// Fail-safe widening guard (`shape_must_widen`) and widened result
/// (`Requirements::unknown`) invariants:
/// - Saturated graphs, empty graphs, graphs whose node count exceeds `u32::MAX`,
///   graphs with any out-of-bounds predecessor, and graphs with any
///   out-of-bounds exit MUST trigger widening.
/// - `Requirements::unknown()` has empty must-sets and keeps every continuation
///   possible (`throws`, `succeeds`, `fails`, `may_exit`, `may_return`,
///   `Exn::Unknown`).
#[kani::proof]
#[kani::unwind(4)]
fn saturated_or_malformed_control_flow_proves_nothing() {
    let saturated: bool = kani::any();
    let node_count: usize = kani::any();
    let n_preds: usize = {
        let n: u8 = kani::any();
        kani::assume(n <= 2);
        n as usize
    };
    let n_exits: usize = {
        let n: u8 = kani::any();
        kani::assume(n <= 2);
        n as usize
    };
    let preds: [u32; 2] = kani::any();
    let exits: [u32; 2] = kani::any();

    let widened = shape_must_widen(
        saturated,
        node_count,
        preds.into_iter().take(n_preds),
        exits.into_iter().take(n_exits),
    );

    let overflow = u32::try_from(node_count).is_err();
    let bad_pred = (n_preds >= 1 && (preds[0] as usize) >= node_count)
        || (n_preds >= 2 && (preds[1] as usize) >= node_count);
    let bad_exit = (n_exits >= 1 && (exits[0] as usize) >= node_count)
        || (n_exits >= 2 && (exits[1] as usize) >= node_count);
    assert_eq!(
        widened,
        saturated || node_count == 0 || overflow || bad_pred || bad_exit
    );

    let req = Requirements::unknown();
    assert!(req.on_success.is_empty());
    assert!(req.on_completion.is_empty());
    assert!(req.on_throw.is_empty());
    assert!(req.throws);
    assert!(req.succeeds);
    assert!(req.fails);
    assert!(req.may_exit);
    assert!(req.may_return);
    assert!(matches!(req.escaping, Exn::Unknown));
    // Empty `BTreeSet` owns no heap allocation; avoid CBMC unwinding
    // `BTreeMap::drop` internals after proving the unknown invariants.
    std::mem::forget(req);
}
