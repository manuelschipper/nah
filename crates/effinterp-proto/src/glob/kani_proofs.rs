//! Kani equivalence proof for `glob`'s linear-time star-backtracking fast path
//! (`wildcard_match`) against the textbook O(N×M) dynamic program, including
//! exact work-budget charging and limit refusal.

use super::{GlobError, Token, step, wildcard_match};

/// Small alphabet with an uppercase/lowercase pair (`a`, `A`) and a distinct
/// letter (`b`) so both exact and ASCII case-folded comparisons are exercised.
fn any_small_char() -> char {
    let v: u8 = kani::any();
    kani::assume(v < 3);
    match v {
        0 => 'a',
        1 => 'A',
        _ => 'b',
    }
}

fn any_wildcard_token() -> Token {
    let kind: u8 = kani::any();
    kani::assume(kind < 3);
    match kind {
        0 => Token::Star,
        1 => Token::Any,
        _ => Token::Literal(any_small_char()),
    }
}

/// Textbook O(N×M) dynamic program matching `segment_program` for
/// class-free wildcard tokens (`Literal`, `Star`, `Any`) with `hidden = false`.
fn reference_wildcard_dp(
    tokens: &[Token],
    chars: &[char],
    fold_case: bool,
    work: &mut usize,
) -> Result<bool, GlobError> {
    let mut row = [false; 4];
    row[0] = true;
    let mut t = 0;
    while t < tokens.len() {
        step(work)?;
        let mut diagonal = row[0];
        row[0] = matches!(tokens[t], Token::Star) && diagonal;
        let mut i = 0;
        while i < chars.len() {
            step(work)?;
            let matched = match tokens[t] {
                Token::Literal(expected) => {
                    diagonal
                        && if fold_case {
                            expected.eq_ignore_ascii_case(&chars[i])
                        } else {
                            expected == chars[i]
                        }
                }
                Token::Star => row[i + 1] || row[i],
                Token::Any => diagonal,
                Token::Class { .. } => unreachable!(),
            };
            diagonal = row[i + 1];
            row[i + 1] = matched;
            i += 1;
        }
        t += 1;
    }
    Ok(row[chars.len()])
}

/// Exact functional and work-budget equivalence between the production
/// linear-time backtracking fast path (`wildcard_match`) and the reference
/// O(N×M) dynamic program over EVERY arbitrary token sequence of length `0..=3`
/// and EVERY arbitrary character sequence of length `0..=3`, under both
/// case-sensitive and ASCII case-folded matching.
#[kani::proof]
#[kani::unwind(10)]
fn wildcard_match_fast_path_equals_reference_dp_and_budget() {
    let fold_case: bool = kani::any();
    let t_len: usize = {
        let n: u8 = kani::any();
        kani::assume(n <= 3);
        n as usize
    };
    let c_len: usize = {
        let n: u8 = kani::any();
        kani::assume(n <= 3);
        n as usize
    };

    let tokens = [
        any_wildcard_token(),
        any_wildcard_token(),
        any_wildcard_token(),
    ];
    let chars = [any_small_char(), any_small_char(), any_small_char()];

    let tok_slice = &tokens[..t_len];
    let chr_slice = &chars[..c_len];

    // Exercise both normal budget (starting at 0) and exact limit boundary
    // near `RELATION_WORK_LIMIT`.
    let start_work: usize = if kani::any() {
        0
    } else {
        let offset: usize = {
            let n: u8 = kani::any();
            kani::assume(n <= 15);
            n as usize
        };
        crate::RELATION_WORK_LIMIT - offset
    };

    let mut w_fast = start_work;
    let mut w_dp = start_work;
    let fast = wildcard_match(tok_slice, chr_slice, fold_case, &mut w_fast);
    let dp = reference_wildcard_dp(tok_slice, chr_slice, fold_case, &mut w_dp);

    assert_eq!(fast, dp);
    if fast.is_ok() {
        assert_eq!(w_fast, w_dp);
        assert!(w_fast >= start_work);
        assert!(w_fast <= crate::RELATION_WORK_LIMIT);
    } else {
        assert_eq!(fast, Err(GlobError::Limit));
    }

    // No `Token::Class` was constructed, so `tokens` owns no heap memory;
    // skip CBMC unwinding of `Token::Class`'s `Vec` drop glue.
    std::mem::forget(tokens);
}
