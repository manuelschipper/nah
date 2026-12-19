//! Kani proofs for `effinterp-matcher`'s flow absence, byte-flow realm/edge
//! soundness, and `success_path` condition evaluation.

use effinterp_proto::{CausalAssurance, CausalReason, ConditionKind, CoverageLevel};

use super::{byte_edge_kind_core, byte_occurrence_realm_allowed};
use crate::evaluate::conditions::atom_on_success_path;
use crate::evaluate::flow::{
    FlowOutcomeKind, apply_flow_absence_kind, flow_absence_is_indeterminate,
};
use crate::query::{ByteFlowAssurance, ByteFlowEdgeKind, FlowAbsence};

fn any_coverage() -> CoverageLevel {
    let v: u8 = kani::any();
    kani::assume(v < 3);
    match v {
        0 => CoverageLevel::Full,
        1 => CoverageLevel::Partial,
        _ => CoverageLevel::None,
    }
}

fn any_causal_reason() -> CausalReason {
    let v: u8 = kani::any();
    kani::assume(v < 7);
    match v {
        0 => CausalReason::ValueDependency,
        1 => CausalReason::ResourceTransfer,
        2 => CausalReason::Alias,
        3 => CausalReason::ResourceTransition,
        4 => CausalReason::ControlDependency,
        5 => CausalReason::Launch,
        _ => CausalReason::Containment,
    }
}

fn any_causal_assurance() -> CausalAssurance {
    if kani::any() {
        CausalAssurance::Exact
    } else {
        CausalAssurance::Conservative
    }
}

fn any_condition_kind() -> ConditionKind {
    let v: u8 = kani::any();
    kani::assume(v < 5);
    match v {
        0 => ConditionKind::Branch,
        1 => ConditionKind::Loop,
        2 => ConditionKind::ShortCircuit,
        3 => ConditionKind::Dispatch,
        _ => ConditionKind::UnresolvedExecution,
    }
}

fn any_polarity() -> Option<bool> {
    let v: u8 = kani::any();
    kani::assume(v < 3);
    match v {
        0 => None,
        1 => Some(false),
        _ => Some(true),
    }
}

/// Flow absence soundness:
/// - `NoMatch` (proving absence of a route) is ONLY allowed when the plan has
///   a causal graph, all endpoints are available, zero unknown witnesses arose,
///   causal coverage is `Full`, and all source traversals are complete.
/// - `apply_flow_absence` NEVER alters `Match` or `NoMatch`, and only collapses
///   `Indeterminate` to `NoMatch` under `FlowAbsence::Conclusive`.
#[kani::proof]
fn flow_absence_is_indeterminate_unless_fully_proven() {
    let has_graph: bool = kani::any();
    let any_endpoint_unavailable: bool = kani::any();
    let has_unknowns: bool = kani::any();
    let coverage = any_coverage();
    let has_incomplete_sources: bool = kani::any();

    let indet = flow_absence_is_indeterminate(
        has_graph,
        any_endpoint_unavailable,
        has_unknowns,
        coverage,
        has_incomplete_sources,
    );
    let can_prove_no_match = has_graph
        && !any_endpoint_unavailable
        && !has_unknowns
        && coverage == CoverageLevel::Full
        && !has_incomplete_sources;
    assert_eq!(!indet, can_prove_no_match);

    let absence = if kani::any() {
        FlowAbsence::CausalCoverage
    } else {
        FlowAbsence::Conclusive
    };
    let outcome_tag: u8 = kani::any();
    kani::assume(outcome_tag < 3);
    let outcome = match outcome_tag {
        0 => FlowOutcomeKind::Match,
        1 => FlowOutcomeKind::NoMatch,
        _ => FlowOutcomeKind::Indeterminate,
    };
    let after = apply_flow_absence_kind(absence, outcome);
    match (absence, outcome) {
        (_, FlowOutcomeKind::Match) => {
            assert_eq!(after, FlowOutcomeKind::Match);
        }
        (_, FlowOutcomeKind::NoMatch) => {
            assert_eq!(after, FlowOutcomeKind::NoMatch);
        }
        (FlowAbsence::Conclusive, FlowOutcomeKind::Indeterminate) => {
            assert_eq!(after, FlowOutcomeKind::NoMatch);
        }
        (FlowAbsence::CausalCoverage, FlowOutcomeKind::Indeterminate) => {
            assert_eq!(after, FlowOutcomeKind::Indeterminate);
        }
    }
}

/// Byte-flow edge gating & realm-crossing invariants over every combination of
/// `CausalReason`, `CausalAssurance`, `ByteFlowAssurance`, edge-kind subsets,
/// and realm-crossing flags:
/// - Cross-realm edges without a proven launch argument or stdin bridge are
///   NEVER followed.
/// - Control, launch, and containment edges NEVER carry bytes.
/// - Empty edge-kind sets NEVER follow any edge.
/// - `Alias` ALWAYS requires `CausalAssurance::Exact` even under `Conservative`.
/// - `ByteFlowAssurance::Exact => ByteFlowAssurance::Conservative` (monotone).
/// - `ResourceTransition` requires `transition_carries_state`.
#[kani::proof]
#[kani::unwind(6)]
fn byte_edge_kind_realm_and_assurance_invariants() {
    let same_realm: bool = kani::any();
    let launch_argument: bool = kani::any();
    let launch_stdin: bool = kani::any();
    let reason = any_causal_reason();
    let edge_assurance = any_causal_assurance();
    let transition_carries_state: bool = kani::any();

    // Build any of the 16 subsets of the 4 `ByteFlowEdgeKind` variants in a
    // fixed stack array without heap allocation.
    let mut buf = [ByteFlowEdgeKind::ValueDependency; 4];
    let mut len = 0usize;
    let has_val: bool = kani::any();
    let has_xfer: bool = kani::any();
    let has_alias: bool = kani::any();
    let has_state: bool = kani::any();
    if has_val {
        buf[len] = ByteFlowEdgeKind::ValueDependency;
        len += 1;
    }
    if has_xfer {
        buf[len] = ByteFlowEdgeKind::ContentPreservingTransfer;
        len += 1;
    }
    if has_alias {
        buf[len] = ByteFlowEdgeKind::Alias;
        len += 1;
    }
    if has_state {
        buf[len] = ByteFlowEdgeKind::StateTransition;
        len += 1;
    }
    let edges = &buf[..len];

    let exact = byte_edge_kind_core(
        same_realm,
        launch_argument,
        launch_stdin,
        reason,
        edge_assurance,
        ByteFlowAssurance::Exact,
        edges,
        transition_carries_state,
    );
    let conservative = byte_edge_kind_core(
        same_realm,
        launch_argument,
        launch_stdin,
        reason,
        edge_assurance,
        ByteFlowAssurance::Conservative,
        edges,
        transition_carries_state,
    );

    if exact {
        assert!(conservative);
    }
    if !same_realm && !launch_argument && !launch_stdin {
        assert!(!exact);
        assert!(!conservative);
    }
    if len == 0 {
        assert!(!exact);
        assert!(!conservative);
    }
    if matches!(
        reason,
        CausalReason::ControlDependency | CausalReason::Launch | CausalReason::Containment
    ) {
        assert!(!exact);
        assert!(!conservative);
    }
    if reason == CausalReason::Alias && edge_assurance != CausalAssurance::Exact {
        assert!(!exact);
        assert!(!conservative);
    }
    if reason == CausalReason::ValueDependency && edge_assurance != CausalAssurance::Exact {
        assert!(!exact);
    }
    if reason == CausalReason::ResourceTransition && !transition_carries_state {
        assert!(!exact);
        assert!(!conservative);
    }
}

/// Occurrence realm isolation along byte-flow routes:
/// - Source-realm nodes and the destination itself are allowed.
/// - Any intermediate node in a foreign realm is ONLY allowed when it is in
///   the destination's realm and both node and destination are stdin-code
///   occurrences (so remote non-code reads like `ssh host 'cat > f'` never
///   traverse remote intermediate nodes).
#[kani::proof]
fn byte_occurrence_realm_isolation_invariants() {
    let same_as_source: bool = kani::any();
    let is_destination: bool = kani::any();
    let same_as_dest: bool = kani::any();
    let node_stdin_code: bool = kani::any();
    let dest_stdin_code: bool = kani::any();

    let allowed = byte_occurrence_realm_allowed(
        same_as_source,
        is_destination,
        same_as_dest,
        node_stdin_code,
        dest_stdin_code,
    );

    if same_as_source || is_destination {
        assert!(allowed);
    } else {
        assert_eq!(allowed, same_as_dest && node_stdin_code && dest_stdin_code);
        if !dest_stdin_code {
            assert!(!allowed);
        }
    }
}

/// `atom_on_success_path` soundness across every `ConditionKind` and polarity:
/// - Only a positive `ShortCircuit` (`a && b`) is on the success path.
/// - Negative short-circuits (`a || b`), branches, loops, dispatches,
///   unresolved executions, and unknown polarities are NEVER on the success
///   path.
#[kani::proof]
fn success_path_atom_invariants() {
    let kind = any_condition_kind();
    let polarity = any_polarity();
    let on_path = atom_on_success_path(kind, polarity);

    assert_eq!(
        on_path,
        kind == ConditionKind::ShortCircuit && polarity == Some(true)
    );
    if kind != ConditionKind::ShortCircuit || polarity != Some(true) {
        assert!(!on_path);
    }
}
