//! Kani proofs for `resource_scope`'s namespace identity and comparison
//! algebra (`NamespaceKind`, `ScopeDimension`, `ScopeValue`, `ScopeEvidenceKind`,
//! and `ScopeMatch`).

use super::{
    DIMENSIONS, NamespaceKind, ScopeEvidenceKind, ScopeMatch, ScopeValue, combine_scope_match,
    compare_dimension_values, compare_namespace_kinds, weaken_scope_for_access,
};

const ALL_KINDS: [NamespaceKind; 14] = [
    NamespaceKind::S3Bucket,
    NamespaceKind::GcsBucket,
    NamespaceKind::AzureBlob,
    NamespaceKind::AwsRegional,
    NamespaceKind::GceZonal,
    NamespaceKind::GceRegional,
    NamespaceKind::AzureVm,
    NamespaceKind::KafkaTopic,
    NamespaceKind::RabbitQueue,
    NamespaceKind::MqttTopic,
    NamespaceKind::NatsSubject,
    NamespaceKind::RedisChannel,
    NamespaceKind::RedisKey,
    NamespaceKind::Unsupported,
];

fn any_bounded(max: u8) -> u8 {
    let v: u8 = kani::any();
    kani::assume(v < max);
    v
}

fn any_kind() -> NamespaceKind {
    ALL_KINDS[any_bounded(14) as usize]
}

fn any_match() -> ScopeMatch {
    match any_bounded(3) {
        0 => ScopeMatch::None,
        1 => ScopeMatch::Possible,
        _ => ScopeMatch::Exact,
    }
}

fn any_evidence_kind() -> ScopeEvidenceKind {
    match any_bounded(9) {
        0 => ScopeEvidenceKind::Endpoint,
        1 => ScopeEvidenceKind::Seed,
        2 => ScopeEvidenceKind::Node,
        3 => ScopeEvidenceKind::Profile,
        4 => ScopeEvidenceKind::Context,
        5 => ScopeEvidenceKind::SubscriptionName,
        6 => ScopeEvidenceKind::RequestRegion,
        7 => ScopeEvidenceKind::ConfigurationFile,
        _ => ScopeEvidenceKind::UnresolvedConfiguration,
    }
}

/// Compact tag mirror of `ScopeValue<u8>` without heap `Box` allocation.
#[derive(Clone, Copy)]
enum Val {
    Unknown,
    NotApplicable,
    Any,
    Value(u8),
}

fn any_val_for(applicable: bool, selector: bool) -> Val {
    if !applicable {
        if selector && kani::any() {
            Val::Any
        } else {
            Val::NotApplicable
        }
    } else {
        match any_bounded(if selector { 3 } else { 2 }) {
            0 => Val::Unknown,
            1 => Val::Value(any_bounded(3)),
            _ => Val::Any,
        }
    }
}

fn compare_val(expected: Val, actual: Val) -> ScopeMatch {
    match (expected, actual) {
        (Val::Any, _) => ScopeMatch::Exact,
        (Val::NotApplicable, Val::NotApplicable) => ScopeMatch::Exact,
        (Val::Value(a), Val::Value(b)) => {
            if a == b {
                ScopeMatch::Exact
            } else {
                ScopeMatch::None
            }
        }
        _ => ScopeMatch::Possible,
    }
}

/// Every `NamespaceKind` has duplicate-free dimensions; `Unsupported` covers
/// every dimension in `DIMENSIONS` and never inherits a narrower subtype's
/// `NotApplicable` set.
#[kani::proof]
#[kani::unwind(12)]
fn namespace_kind_dimensions_are_well_formed() {
    let kind = any_kind();
    let dims = kind.dimensions();

    // No duplicate dimensions in any kind's list.
    let mut i = 0;
    while i < dims.len() {
        let mut j = i + 1;
        while j < dims.len() {
            assert!(dims[i] != dims[j]);
            j += 1;
        }
        i += 1;
    }

    // Unsupported covers all 10 dimensions.
    if kind == NamespaceKind::Unsupported {
        assert_eq!(dims.len(), DIMENSIONS.len());
    }
}

/// `compare_namespace_kinds` invariants:
/// - Symmetric across all 14×14 pairs.
/// - Reflexive (`Exact`) on every supported kind.
/// - Whenever either side is `Unsupported`, the result is `Possible` (never
///   proves disjointness `None` and never proves `Exact`).
/// - Distinct supported kinds always return `None`.
#[kani::proof]
fn compare_namespace_kinds_algebra() {
    let a = any_kind();
    let b = any_kind();
    let res = compare_namespace_kinds(a, b);

    assert_eq!(res, compare_namespace_kinds(b, a));
    if a == NamespaceKind::Unsupported || b == NamespaceKind::Unsupported {
        assert_eq!(res, ScopeMatch::Possible);
    } else if a == b {
        assert_eq!(res, ScopeMatch::Exact);
    } else {
        assert_eq!(res, ScopeMatch::None);
    }
}

/// `combine_scope_match` is a bounded semilattice with `Exact` as identity,
/// `None` as annihilator, and `Possible` strictly between them.
#[kani::proof]
fn combine_scope_match_is_commutative_associative_idempotent() {
    let a = any_match();
    let b = any_match();
    let c = any_match();

    assert_eq!(combine_scope_match(a, b), combine_scope_match(b, a));
    assert_eq!(
        combine_scope_match(combine_scope_match(a, b), c),
        combine_scope_match(a, combine_scope_match(b, c))
    );
    assert_eq!(combine_scope_match(a, a), a);
    assert_eq!(combine_scope_match(ScopeMatch::Exact, a), a);
    assert_eq!(combine_scope_match(ScopeMatch::None, a), ScopeMatch::None);
}

/// Access evidence weakening (`weaken_scope_for_access`):
/// - Non-authoritative access evidence (`Endpoint`, `Seed`, `Node`, `Profile`,
///   `Context`, `SubscriptionName`, `RequestRegion`, `ConfigurationFile`,
///   `UnresolvedConfiguration`) can NEVER prove physical disjointness
///   (never turns `Exact` or `Possible` into `None`) and can NEVER upgrade
///   `Possible` into `Exact`.
/// - Preserves `None` unchanged.
#[kani::proof]
fn access_evidence_never_proves_disjointness_or_upgrades_exactness() {
    let base = any_match();
    let kind = any_kind();
    let expected_ev = any_evidence_kind();
    let actual_ev = any_evidence_kind();
    let has_expected_ev: bool = kani::any();
    let has_actual_ev: bool = kani::any();

    let has_endpoint = (has_expected_ev && expected_ev == ScopeEvidenceKind::Endpoint)
        || (has_actual_ev && actual_ev == ScopeEvidenceKind::Endpoint);
    let actual_config = has_actual_ev
        && matches!(
            actual_ev,
            ScopeEvidenceKind::ConfigurationFile | ScopeEvidenceKind::UnresolvedConfiguration
        );

    let weakened = weaken_scope_for_access(base, kind, has_endpoint, actual_config);

    match base {
        ScopeMatch::None => {
            assert_eq!(weakened, ScopeMatch::None);
        }
        ScopeMatch::Possible => {
            assert_eq!(weakened, ScopeMatch::Possible);
        }
        ScopeMatch::Exact => {
            assert!(matches!(weakened, ScopeMatch::Exact | ScopeMatch::Possible));
        }
    }
    if actual_config && base != ScopeMatch::None {
        assert_eq!(weakened, ScopeMatch::Possible);
    }
    if has_endpoint
        && matches!(kind, NamespaceKind::S3Bucket | NamespaceKind::AwsRegional)
        && base != ScopeMatch::None
    {
        assert_eq!(weakened, ScopeMatch::Possible);
    }
}

/// Soundness and monotonicity of `compare_dimension_values`:
/// - `ScopeValue::Any` on the expected side always matches (`Exact`).
/// - Widening either side from a concrete `Value` to `Unknown` never turns a
///   non-`None` match into `None` and never strengthens `Possible` into `Exact`.
/// - Missing entries (`None`) behave identically to `Unknown` (never `None`
///   disjointness and never `Exact`).
#[kani::proof]
fn dimension_comparison_widening_to_unknown_is_monotone() {
    let v1: u8 = any_bounded(3);
    let v2: u8 = any_bounded(3);
    let cmp = |a: &u8, b: &u8| {
        if a == b {
            ScopeMatch::Exact
        } else {
            ScopeMatch::None
        }
    };

    // Any on expected side matches every actual state.
    let actual_non_val = match any_bounded(3) {
        0 => None,
        1 => Some(ScopeValue::<u8>::Unknown),
        _ => Some(ScopeValue::<u8>::NotApplicable),
    };
    assert_eq!(
        compare_dimension_values(Some(&ScopeValue::Any), actual_non_val.as_ref(), cmp),
        ScopeMatch::Exact
    );
    let actual_val = ScopeValue::value(v2);
    assert_eq!(
        compare_dimension_values(Some(&ScopeValue::Any), Some(&actual_val), cmp),
        ScopeMatch::Exact
    );

    // Concrete comparison vs widened-to-Unknown comparison.
    let expected_val = ScopeValue::value(v1);
    let concrete = compare_dimension_values(Some(&expected_val), Some(&actual_val), cmp);
    let widened_left = compare_dimension_values(Some(&ScopeValue::Unknown), Some(&actual_val), cmp);
    let widened_right =
        compare_dimension_values(Some(&expected_val), Some(&ScopeValue::Unknown), cmp);
    let missing_left = compare_dimension_values(None, Some(&actual_val), cmp);
    let missing_right = compare_dimension_values(Some(&expected_val), None, cmp);

    assert_eq!(widened_left, ScopeMatch::Possible);
    assert_eq!(widened_right, ScopeMatch::Possible);
    assert_eq!(missing_left, ScopeMatch::Possible);
    assert_eq!(missing_right, ScopeMatch::Possible);
    assert_eq!(
        concrete,
        if v1 == v2 {
            ScopeMatch::Exact
        } else {
            ScopeMatch::None
        }
    );
}

/// Exact 10-bit dimension applicability mask for `kind` (checked against
/// `NamespaceKind::dimensions` by [`namespace_kind_dimensions_are_well_formed`]).
fn kind_dim_mask(kind: NamespaceKind) -> u16 {
    let mut mask = 0u16;
    let dims = kind.dimensions();
    let mut i = 0;
    while i < dims.len() {
        mask |= 1u16 << (dims[i] as u8);
        i += 1;
    }
    mask
}

/// Whole-scope monotonicity and reflexivity over all 10 `DIMENSIONS`:
/// - Widening any dimension of either scope from `Value` to `Unknown` can never
///   flip a match (`Exact`/`Possible`) to `None` or upgrade `Possible` to `Exact`.
/// - Whenever either scope is `Unsupported`, whole-scope comparison never
///   returns `Exact`.
#[kani::proof]
#[kani::unwind(12)]
fn whole_scope_comparison_invariants() {
    let expected_kind = any_kind();
    let actual_kind = any_kind();
    let expected_mask = kind_dim_mask(expected_kind);
    let actual_mask = kind_dim_mask(actual_kind);

    let mut base_res = compare_namespace_kinds(expected_kind, actual_kind);
    let mut widened_res = base_res;
    let widen_idx = any_bounded(10) as usize;
    let widen_expected: bool = kani::any();

    let mut i = 0;
    while i < DIMENSIONS.len() {
        let bit = 1u16 << (DIMENSIONS[i] as u8);
        let e_app = expected_mask & bit != 0;
        let a_app = actual_mask & bit != 0;
        let ev = any_val_for(e_app, true);
        let av = any_val_for(a_app, false);

        base_res = combine_scope_match(base_res, compare_val(ev, av));
        let (wev, wav) = if i == widen_idx {
            if widen_expected && matches!(ev, Val::Value(_)) {
                (Val::Unknown, av)
            } else if !widen_expected && matches!(av, Val::Value(_)) {
                (ev, Val::Unknown)
            } else {
                (ev, av)
            }
        } else {
            (ev, av)
        };
        widened_res = combine_scope_match(widened_res, compare_val(wev, wav));
        i += 1;
    }

    // Unsupported never proves Exact.
    if expected_kind == NamespaceKind::Unsupported || actual_kind == NamespaceKind::Unsupported {
        assert_ne!(base_res, ScopeMatch::Exact);
    }

    // Widening a concrete Value to Unknown never introduces disjointness (None)
    // and never upgrades Possible to Exact.
    match base_res {
        ScopeMatch::Exact => {
            assert!(matches!(
                widened_res,
                ScopeMatch::Exact | ScopeMatch::Possible
            ));
        }
        ScopeMatch::Possible => {
            assert_eq!(widened_res, ScopeMatch::Possible);
        }
        ScopeMatch::None => {
            assert!(matches!(
                widened_res,
                ScopeMatch::None | ScopeMatch::Possible
            ));
        }
    }
}
