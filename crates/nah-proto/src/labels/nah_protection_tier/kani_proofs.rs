//! Kani proofs for `nah_protection_tier`'s command-tier parser and partial
//! literal prefix classifier.

use super::{
    NahProtectionTier, NahWord, combine_tier, nah_command_tier_tokens,
    nah_prefix_protection_tier_tokens, tokens_have_terminal_info,
};

fn any_tier() -> Option<NahProtectionTier> {
    let v: u8 = kani::any();
    kani::assume(v < 3);
    match v {
        0 => None,
        1 => Some(NahProtectionTier::Critical),
        _ => Some(NahProtectionTier::Permanent),
    }
}

fn any_word() -> NahWord {
    let v: u8 = kani::any();
    kani::assume(v < 18);
    match v {
        0 => NahWord::InfoFlag,
        1 => NahWord::DoubleDash,
        2 => NahWord::BareOption,
        3 => NahWord::EqOption,
        4 => NahWord::Nap,
        5 => NahWord::Tui,
        6 => NahWord::GuardOrRule,
        7 => NahWord::Guards,
        8 => NahWord::TamperEvidence,
        9 => NahWord::Hook,
        10 => NahWord::On,
        11 => NahWord::Off,
        12 => NahWord::StrictOrReset,
        13 => NahWord::HookRuntime,
        14 => NahWord::InstallOrUninstall,
        15 => NahWord::Advice,
        16 => NahWord::SetOrClear,
        _ => NahWord::Other,
    }
}

/// `combine_tier` is a bounded commutative, associative, idempotent semilattice
/// where `None` is identity and `Some(Permanent)` is the annihilator (always
/// dominating `Critical` and `None`).
#[kani::proof]
fn combine_tier_permanent_dominates_and_semilattice_laws() {
    let a = any_tier();
    let b = any_tier();
    let c = any_tier();

    assert_eq!(combine_tier(a, b), combine_tier(b, a));
    assert_eq!(
        combine_tier(combine_tier(a, b), c),
        combine_tier(a, combine_tier(b, c))
    );
    assert_eq!(combine_tier(a, a), a);
    assert_eq!(combine_tier(None, a), a);
    assert_eq!(
        combine_tier(Some(NahProtectionTier::Permanent), a),
        Some(NahProtectionTier::Permanent)
    );
}

/// Command-tier parser invariants over all arbitrary 5-token argument vectors:
/// - Terminal info (`-h`/`--help`/`-V`/`--version`) before `--` ALWAYS vetoes
///   to `None`.
/// - Terminal info AFTER `--` NEVER vetoes `nah nap -- --help`.
/// - Unknown leading options (`nah --foo nap`, `nah --foo=bar nap`,
///   `nah -x arg nap`, `nah -x tui nap`) NEVER evade `Permanent` protection.
#[kani::proof]
#[kani::unwind(7)]
fn nah_command_tier_smuggling_and_info_veto_invariants() {
    let len: usize = {
        let n: u8 = kani::any();
        kani::assume(n <= 5);
        n as usize
    };
    let words = [any_word(), any_word(), any_word(), any_word(), any_word()];
    let slice = &words[..len];
    let tier = nah_command_tier_tokens(slice);

    if tokens_have_terminal_info(slice) {
        assert_eq!(tier, None);
    }

    // `--help` after `--` does not veto `nah nap`.
    assert_eq!(
        nah_command_tier_tokens(&[NahWord::Nap, NahWord::DoubleDash, NahWord::InfoFlag]),
        Some(NahProtectionTier::Permanent)
    );

    // Leading option smuggling cannot bypass `nah nap`:
    // 1. `[BareOption | EqOption, Nap, tail]` (without InfoFlag before `--`).
    let opt = if kani::any() {
        NahWord::BareOption
    } else {
        NahWord::EqOption
    };
    let tail = any_word();
    kani::assume(tail != NahWord::InfoFlag);
    assert_eq!(
        nah_command_tier_tokens(&[opt, NahWord::Nap, tail]),
        Some(NahProtectionTier::Permanent)
    );

    // 2. `[BareOption, non-option value, Nap]` (including `nah -x tui nap`).
    let val = any_word();
    kani::assume(!val.is_option());
    assert_eq!(
        nah_command_tier_tokens(&[NahWord::BareOption, val, NahWord::Nap]),
        Some(NahProtectionTier::Permanent)
    );
}

/// Partial-literal prefix classifier (`nah_prefix_protection_tier_tokens`)
/// soundness over all 4-word sequences with symbolic known/unknown holes:
/// - Unknown arguments can NEVER conjure a tier when the literal prefix has none.
/// - Returned tier is ALWAYS either `None` or identical to the literal prefix's
///   tier (later literal words may veto via `--help`, never alter the tier).
/// - With no unknown arguments (`prefix == known`), prefix classification
///   equals full classification.
#[kani::proof]
#[kani::unwind(6)]
fn nah_prefix_protection_tier_soundness() {
    let len: usize = {
        let n: u8 = kani::any();
        kani::assume(n <= 4);
        n as usize
    };
    let present: [bool; 4] = kani::any();
    let raw = [any_word(), any_word(), any_word(), any_word()];

    let mut prefix_buf = [NahWord::Other; 4];
    let mut prefix_len = 0usize;
    let mut known_buf = [NahWord::Other; 4];
    let mut known_len = 0usize;
    let mut seen_hole = false;
    let mut i = 0;
    while i < len {
        if present[i] {
            if !seen_hole {
                prefix_buf[prefix_len] = raw[i];
                prefix_len += 1;
            }
            known_buf[known_len] = raw[i];
            known_len += 1;
        } else {
            seen_hole = true;
        }
        i += 1;
    }

    let prefix = &prefix_buf[..prefix_len];
    let known = &known_buf[..known_len];
    let prefix_tier = nah_command_tier_tokens(prefix);
    let result = nah_prefix_protection_tier_tokens(prefix, known);

    if prefix_tier.is_none() {
        assert_eq!(result, None);
    }
    if let Some(t) = result {
        assert_eq!(Some(t), prefix_tier);
        assert_eq!(Some(t), nah_command_tier_tokens(known));
    }
    if !seen_hole {
        assert_eq!(result, prefix_tier);
    }
}
