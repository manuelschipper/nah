//! Kani proofs for `nah-policy`'s shipped guard evaluation seam:
//! - `Qualification` 3-valued composition semilattice.
//! - Per-effect matcher + host-rule + qualifier narrowing & refusal preservation.
//! - Guard part disposition (match dominance, indeterminate/gap propagation)
//!   and 2.0 extension isolation from 1.x legacy guards.
//! - Git discard & history rewrite qualifier invariants.

use nah_proto::guard_host::DiscardLoss;

use super::git_loss::{git_discard_loss_qualifies_core, git_history_loss_qualifies_core};
use super::query_qualifiers::{Qualification, combine_qualification};
use super::{
    EffectClauseStep, EffectQueryOutcome, legacy_match_guard_core, resolve_part_disposition,
    step_effect_clause,
};

fn any_qualification() -> Qualification {
    let v: u8 = kani::any();
    kani::assume(v < 3);
    match v {
        0 => Qualification::Match,
        1 => Qualification::NoMatch,
        _ => Qualification::Indeterminate,
    }
}

fn any_effect_query_outcome() -> EffectQueryOutcome {
    let v: u8 = kani::any();
    kani::assume(v < 5);
    match v {
        0 => EffectQueryOutcome::Match,
        1 => EffectQueryOutcome::Indeterminate,
        2 => EffectQueryOutcome::NoMatch,
        3 => EffectQueryOutcome::WorkLimit,
        _ => EffectQueryOutcome::InvalidQuery,
    }
}

fn any_discard_loss() -> DiscardLoss {
    let v: u8 = kani::any();
    kani::assume(v < 3);
    match v {
        0 => DiscardLoss::Nothing,
        1 => DiscardLoss::Established,
        _ => DiscardLoss::Unknown,
    }
}

/// `combine_qualification` forms a bounded commutative, associative, idempotent
/// semilattice with `Match` as identity, `NoMatch` as annihilator, and
/// `Indeterminate` strictly between them.
#[kani::proof]
fn qualification_semilattice_laws() {
    let a = any_qualification();
    let b = any_qualification();
    let c = any_qualification();

    assert_eq!(combine_qualification(a, b), combine_qualification(b, a));
    assert_eq!(
        combine_qualification(combine_qualification(a, b), c),
        combine_qualification(a, combine_qualification(b, c))
    );
    assert_eq!(combine_qualification(a, a), a);
    assert_eq!(combine_qualification(Qualification::Match, a), a);
    assert_eq!(
        combine_qualification(Qualification::NoMatch, a),
        Qualification::NoMatch
    );
    if a == Qualification::Indeterminate {
        assert_ne!(combine_qualification(a, b), Qualification::Match);
    }
}

/// Per-effect clause composition (`step_effect_clause`):
/// - Host rules and qualifiers can only narrow a matcher `Match` to `NoMatch`
///   or defer it to `UnknownCall` — they NEVER fabricate `Match` out of
///   `NoMatch`, `Indeterminate`, or any refusal.
/// - Matcher `Indeterminate` always propagates as `UnknownCall`.
/// - `WorkLimit` and `InvalidQuery` refusals always propagate unchanged.
#[kani::proof]
fn step_effect_clause_never_fabricates_match_and_preserves_refusals() {
    let query = any_effect_query_outcome();
    let host_allows: bool = kani::any();
    let qual = any_qualification();

    let step = step_effect_clause(query, host_allows, qual);

    assert_eq!(
        step == EffectClauseStep::Match,
        query == EffectQueryOutcome::Match && host_allows && qual == Qualification::Match
    );
    match query {
        EffectQueryOutcome::Indeterminate => {
            assert_eq!(step, EffectClauseStep::UnknownCall);
        }
        EffectQueryOutcome::NoMatch => {
            assert_eq!(step, EffectClauseStep::NoMatch);
        }
        EffectQueryOutcome::WorkLimit => {
            assert_eq!(step, EffectClauseStep::WorkLimit);
        }
        EffectQueryOutcome::InvalidQuery => {
            assert_eq!(step, EffectClauseStep::InvalidQuery);
        }
        EffectQueryOutcome::Match => {
            if !host_allows {
                assert_eq!(step, EffectClauseStep::NoMatch);
            } else if qual == Qualification::Indeterminate {
                assert_eq!(step, EffectClauseStep::UnknownCall);
            } else if qual == Qualification::NoMatch {
                assert_eq!(step, EffectClauseStep::NoMatch);
            }
        }
    }
}

/// Guard part disposition and 2.0 extension isolation:
/// - A matched part wins and suppresses `exceeded`, `indeterminate`, and `gaps`.
/// - An unmatched part with any indeterminate clause or unknown call ALWAYS
///   records `indeterminate` (never silently collapses to clean no-match).
/// - Gaps are emitted iff unmatched, `has_unknown_calls`, and `has_gap_code`.
/// - A 2.0 extension (`is_extension == true`) NEVER maps to a 1.x legacy guard.
#[kani::proof]
fn part_disposition_and_legacy_extension_invariants() {
    let matched: bool = kani::any();
    let exceeded: bool = kani::any();
    let indeterminate: bool = kani::any();
    let has_unknown_calls: bool = kani::any();
    let has_gap_code: bool = kani::any();

    let disp = resolve_part_disposition(
        matched,
        exceeded,
        indeterminate,
        has_unknown_calls,
        has_gap_code,
    );

    assert_eq!(disp.record_match, matched);
    if matched {
        assert!(!disp.record_exceeded);
        assert!(!disp.record_indeterminate);
        assert!(!disp.emit_gaps);
    } else {
        assert_eq!(disp.record_exceeded, exceeded);
        assert_eq!(
            disp.record_indeterminate,
            indeterminate || has_unknown_calls
        );
        assert_eq!(disp.emit_gaps, has_unknown_calls && has_gap_code);
        if disp.emit_gaps {
            assert!(disp.record_indeterminate);
        }
    }

    let is_extension: bool = kani::any();
    let id: u8 = kani::any();
    let replaces: Option<u8> = if kani::any() { Some(id) } else { None };
    let legacy = legacy_match_guard_core(is_extension, replaces);
    if is_extension {
        assert!(legacy.is_none());
    } else {
        assert_eq!(legacy, replaces);
    }
}

/// Git discard and history rewrite qualifier invariants:
/// - Proven `loses_nothing` always yields `NoMatch`.
/// - Unknown options yield `NoMatch` for history rewrites unconditionally, and
///   for discards unless `DiscardLoss::Established`.
/// - Without `loses_nothing` or `options_unknown`, both qualify as `Match`.
#[kani::proof]
fn git_loss_qualifier_invariants() {
    let loses_nothing: bool = kani::any();
    let options_unknown: bool = kani::any();
    let loss = any_discard_loss();

    let discard = git_discard_loss_qualifies_core(loses_nothing, options_unknown, loss);
    let history = git_history_loss_qualifies_core(loses_nothing, options_unknown);

    assert_ne!(discard, Qualification::Indeterminate);
    assert_ne!(history, Qualification::Indeterminate);

    if loses_nothing {
        assert_eq!(discard, Qualification::NoMatch);
        assert_eq!(history, Qualification::NoMatch);
    }
    if options_unknown {
        assert_eq!(history, Qualification::NoMatch);
        if loss != DiscardLoss::Established {
            assert_eq!(discard, Qualification::NoMatch);
        }
    }
    if !loses_nothing && !options_unknown {
        assert_eq!(discard, Qualification::Match);
        assert_eq!(history, Qualification::Match);
    }
}
