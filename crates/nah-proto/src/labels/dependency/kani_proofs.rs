//! Kani proofs for `dependency`'s package name normalization (PEP 503 / npm),
//! Damerau-Levenshtein distance-1 detector (`one_edit_apart_slice`), and
//! lookalike exemption guards.

use super::{
    Ecosystem, MIN_SEGMENT_CHARS, lookalike_core, lookalike_segment_pair_exempt,
    normalize_name_char, one_edit_apart_slice,
};

fn any_ecosystem() -> Ecosystem {
    if kani::any() {
        Ecosystem::Python
    } else {
        Ecosystem::Node
    }
}

fn any_pkg_char() -> char {
    let v: u8 = kani::any();
    kani::assume(v < 7);
    match v {
        0 => 'a',
        1 => 'A',
        2 => 'b',
        3 => '-',
        4 => '_',
        5 => '.',
        _ => '0',
    }
}

fn normalize_stack(ecosystem: Ecosystem, input: &[char]) -> ([char; 6], usize) {
    let mut out = ['\0'; 6];
    let mut len = 0usize;
    let mut i = 0;
    while i < input.len() {
        let last_is_hyphen = len > 0 && out[len - 1] == '-';
        if let Some(ch) = normalize_name_char(ecosystem, input[i], last_is_hyphen) {
            out[len] = ch;
            len += 1;
        }
        i += 1;
    }
    (out, len)
}

/// Package name normalization invariants across both PyPI (PEP 503) and npm
/// for all 6-character package names over `{a, A, b, -, _, ., 0}`:
/// - Exact idempotence: `normalize(e, normalize(e, s)) == normalize(e, s)`.
/// - Output never contains uppercase ASCII letters.
/// - For `Ecosystem::Python`: output never contains `_`, `.`, or adjacent `--`,
///   and swapping any `-`/`_`/`.` separator produces the exact same output.
#[kani::proof]
#[kani::unwind(8)]
fn normalized_name_is_idempotent_and_pep503_canonical() {
    let eco = any_ecosystem();
    let len: usize = {
        let n: u8 = kani::any();
        kani::assume(n <= 6);
        n as usize
    };
    let input = [
        any_pkg_char(),
        any_pkg_char(),
        any_pkg_char(),
        any_pkg_char(),
        any_pkg_char(),
        any_pkg_char(),
    ];

    let (first, first_len) = normalize_stack(eco, &input[..len]);
    let (second, second_len) = normalize_stack(eco, &first[..first_len]);

    // Exact idempotence.
    assert_eq!(first_len, second_len);
    let mut i = 0;
    while i < first_len {
        assert_eq!(first[i], second[i]);
        assert!(!first[i].is_ascii_uppercase());
        if eco == Ecosystem::Python {
            assert_ne!(first[i], '_');
            assert_ne!(first[i], '.');
            if i > 0 {
                assert!(!(first[i - 1] == '-' && first[i] == '-'));
            }
        }
        i += 1;
    }

    // PEP 503 separator invariance: replacing any `-`, `_`, or `.` at any
    // position with another of those three produces an identical normalized
    // Python name.
    if eco == Ecosystem::Python && len > 0 {
        let pos: usize = {
            let p: u8 = kani::any();
            kani::assume((p as usize) < len);
            p as usize
        };
        if matches!(input[pos], '-' | '_' | '.') {
            let mut alt = input;
            let sep_choice: u8 = kani::any();
            kani::assume(sep_choice < 3);
            alt[pos] = match sep_choice {
                0 => '-',
                1 => '_',
                _ => '.',
            };
            let (alt_norm, alt_len) = normalize_stack(eco, &alt[..len]);
            assert_eq!(first_len, alt_len);
            let mut j = 0;
            while j < first_len {
                assert_eq!(first[j], alt_norm[j]);
                j += 1;
            }
        }
    }
}

/// Independent constructive specification of Damerau-Levenshtein distance == 1
/// over bounded slices: `true` iff `a` and `b` are distinct and differ by a
/// single substitution, insertion, deletion, or adjacent transposition.
fn spec_damerau_levenshtein_is_one(a: &[u8], b: &[u8]) -> bool {
    if a.len() == b.len() {
        // Count mismatches and track their positions.
        let mut diffs = 0usize;
        let mut first = 0usize;
        let mut second = 0usize;
        let mut i = 0;
        while i < a.len() {
            if a[i] != b[i] {
                if diffs == 0 {
                    first = i;
                } else if diffs == 1 {
                    second = i;
                }
                diffs += 1;
            }
            i += 1;
        }
        if diffs == 1 {
            return true;
        }
        if diffs == 2 && second == first + 1 && a[first] == b[second] && a[second] == b[first] {
            return true;
        }
        false
    } else if a.len() + 1 == b.len() {
        // Removing one element from `b` yields `a`.
        let mut skip = 0;
        while skip < b.len() {
            let mut ok = true;
            let mut i = 0;
            while i < a.len() {
                let bi = if i < skip { i } else { i + 1 };
                if a[i] != b[bi] {
                    ok = false;
                    break;
                }
                i += 1;
            }
            if ok {
                return true;
            }
            skip += 1;
        }
        false
    } else if b.len() + 1 == a.len() {
        // Removing one element from `a` yields `b`.
        let mut skip = 0;
        while skip < a.len() {
            let mut ok = true;
            let mut i = 0;
            while i < b.len() {
                let ai = if i < skip { i } else { i + 1 };
                if a[ai] != b[i] {
                    ok = false;
                    break;
                }
                i += 1;
            }
            if ok {
                return true;
            }
            skip += 1;
        }
        false
    } else {
        false
    }
}

/// `one_edit_apart_slice` soundness over all arbitrary 5-element slices:
/// - Exact equivalence to the independent Damerau-Levenshtein distance == 1
///   specification.
/// - Irreflexive (`one_edit_apart_slice(a, a) == false`).
/// - Symmetric (`one_edit_apart_slice(a, b) == one_edit_apart_slice(b, a)`).
/// - Length bound (`|a.len() - b.len()| > 1 => false`).
#[kani::proof]
#[kani::unwind(7)]
fn one_edit_apart_is_irreflexive_symmetric_and_exact_dl1() {
    let alen: usize = {
        let n: u8 = kani::any();
        kani::assume(n <= 5);
        n as usize
    };
    let blen: usize = {
        let n: u8 = kani::any();
        kani::assume(n <= 5);
        n as usize
    };
    let mut a_buf = [0u8; 5];
    let mut b_buf = [0u8; 5];
    let mut i = 0;
    while i < 5 {
        let av: u8 = kani::any();
        kani::assume(av < 4);
        a_buf[i] = av;
        let bv: u8 = kani::any();
        kani::assume(bv < 4);
        b_buf[i] = bv;
        i += 1;
    }
    let a = &a_buf[..alen];
    let b = &b_buf[..blen];

    let ab = one_edit_apart_slice(a, b);
    let ba = one_edit_apart_slice(b, a);

    assert!(!one_edit_apart_slice(a, a));
    assert_eq!(ab, ba);
    if alen.abs_diff(blen) > 1 {
        assert!(!ab);
    }
    assert_eq!(ab, spec_damerau_levenshtein_is_one(a, b));
}

/// Lookalike exemption invariants (`lookalike_core` &
/// `lookalike_segment_pair_exempt`):
/// - Exact matches, non-one-edit pairs, same-npm-scope pairs, short segments
///   (`< MIN_SEGMENT_CHARS`), and trailing-digit-only segment pairs are NEVER
///   flagged as lookalikes.
/// - Segment exemption is symmetric in `(x_chars, y_chars)`.
#[kani::proof]
fn lookalike_exemption_guards_are_symmetric_and_complete() {
    let x_chars: usize = kani::any();
    let y_chars: usize = kani::any();
    let same_digitless: bool = kani::any();

    let ex_xy = lookalike_segment_pair_exempt(x_chars, y_chars, same_digitless);
    let ex_yx = lookalike_segment_pair_exempt(y_chars, x_chars, same_digitless);
    assert_eq!(ex_xy, ex_yx);
    if x_chars < MIN_SEGMENT_CHARS || y_chars < MIN_SEGMENT_CHARS || same_digitless {
        assert!(ex_xy);
    }

    let same_name: bool = kani::any();
    let one_edit: bool = kani::any();
    let same_npm_scope: bool = kani::any();
    let flagged = lookalike_core(same_name, one_edit, same_npm_scope, ex_xy);

    if same_name || !one_edit || same_npm_scope || ex_xy {
        assert!(!flagged);
    } else {
        assert!(flagged);
    }
}
