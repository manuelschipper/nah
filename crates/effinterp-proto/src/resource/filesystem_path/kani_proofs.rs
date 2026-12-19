//! Kani proofs for lexical path normalization (`segment_action`):
//! - Exact idempotence across POSIX absolute, Windows drive, UNC share, and
//!   relative paths.
//! - Root-escape impossibility (`..` never escapes `/`, `C:\`, or
//!   `\\server\share`).
//! - Canonical form: no `Empty` or `Dot` in output; relative `DotDot`s stay
//!   strictly in a leading prefix.

use super::{SegmentAction, SegmentKind, segment_action};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Seg {
    kind: SegmentKind,
    name: u8,
}

fn any_seg() -> Seg {
    let tag: u8 = kani::any();
    kani::assume(tag < 4);
    let kind = match tag {
        0 => SegmentKind::Empty,
        1 => SegmentKind::Dot,
        2 => SegmentKind::DotDot,
        _ => SegmentKind::Name,
    };
    Seg {
        kind,
        name: if kind == SegmentKind::Name {
            kani::any()
        } else {
            0
        },
    }
}

fn normalize_stack<const N: usize>(
    input: &[Seg],
    absolute: bool,
    root_depth: usize,
) -> ([Seg; N], usize) {
    let mut out = [Seg {
        kind: SegmentKind::Empty,
        name: 0,
    }; N];
    let mut len = 0usize;
    let mut i = 0;
    while i < input.len() {
        let last_is_dotdot = len > 0 && out[len - 1].kind == SegmentKind::DotDot;
        match segment_action(input[i].kind, len, last_is_dotdot, absolute, root_depth) {
            SegmentAction::Ignore => {}
            SegmentAction::Pop => {
                len -= 1;
            }
            SegmentAction::Push => {
                out[len] = input[i];
                len += 1;
            }
        }
        i += 1;
    }
    (out, len)
}

/// Idempotence and canonical invariants of `segment_action` across POSIX
/// absolute (`absolute=true, root_depth=0`), Windows drive absolute
/// (`absolute=true, root_depth=0`), UNC share (`absolute=true, root_depth=2`),
/// and relative (`absolute=false, root_depth=0`) 5-segment paths.
#[kani::proof]
#[kani::unwind(7)]
fn lexical_path_normalization_is_idempotent_and_cannot_escape_root() {
    let mode: u8 = kani::any();
    kani::assume(mode < 3);
    let (absolute, root_depth) = match mode {
        0 => (true, 0usize),  // POSIX `/` or Windows `C:/`
        1 => (true, 2usize),  // UNC `//server/share`
        _ => (false, 0usize), // relative
    };

    let len: usize = {
        let n: u8 = kani::any();
        kani::assume(n <= 5);
        n as usize
    };
    let raw = [any_seg(), any_seg(), any_seg(), any_seg(), any_seg()];
    let (first, first_len) = normalize_stack::<5>(&raw[..len], absolute, root_depth);
    let (second, second_len) = normalize_stack::<5>(&first[..first_len], absolute, root_depth);

    // Exact idempotence: normalize(normalize(p)) == normalize(p).
    assert_eq!(first_len, second_len);
    let mut i = 0;
    while i < first_len {
        assert_eq!(first[i], second[i]);
        i += 1;
    }

    // Output never contains `Empty` or `Dot`, and `DotDot` never appears in
    // absolute paths or after a `Name` segment in relative paths.
    let mut seen_name = false;
    let mut j = 0;
    while j < first_len {
        match first[j].kind {
            SegmentKind::Empty | SegmentKind::Dot => {
                assert!(false);
            }
            SegmentKind::DotDot => {
                assert!(!absolute);
                assert!(!seen_name);
            }
            SegmentKind::Name => {
                seen_name = true;
            }
        }
        j += 1;
    }
}

/// UNC share root-escape impossibility: once `//server/share` establishes its
/// two root components (`root_depth == 2`), NO sequence of arbitrary trailing
/// segments (including arbitrary `..`) can ever pop, erase, or overwrite
/// `server` or `share`.
#[kani::proof]
#[kani::unwind(8)]
fn unc_share_root_cannot_be_escaped_by_parent_segments() {
    let server: u8 = kani::any();
    let share: u8 = kani::any();
    let tail_len: usize = {
        let n: u8 = kani::any();
        kani::assume(n <= 4);
        n as usize
    };
    let seq = [
        Seg {
            kind: SegmentKind::Name,
            name: server,
        },
        Seg {
            kind: SegmentKind::Name,
            name: share,
        },
        any_seg(),
        any_seg(),
        any_seg(),
        any_seg(),
    ];
    let (out, out_len) = normalize_stack::<6>(&seq[..2 + tail_len], true, 2);

    assert!(out_len >= 2);
    assert_eq!(out[0].kind, SegmentKind::Name);
    assert_eq!(out[0].name, server);
    assert_eq!(out[1].kind, SegmentKind::Name);
    assert_eq!(out[1].name, share);

    // Also check idempotence on the UNC output.
    let (out2, out2_len) = normalize_stack::<6>(&out[..out_len], true, 2);
    assert_eq!(out_len, out2_len);
    let mut i = 0;
    while i < out_len {
        assert_eq!(out[i], out2[i]);
        i += 1;
    }
}
