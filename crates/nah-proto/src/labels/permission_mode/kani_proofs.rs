//! Inductive Kani soundness proofs for `permission_mode`'s abstract
//! interpreters against concrete POSIX/GNU `chmod` bitmask semantics over all
//! initial modes and umasks.
//!
//! Each abstract step preserves the concretization relation `represents` (or
//! `has_owner_access`), so soundness holds for arbitrary-length comma-separated
//! and chained `chmod` specs, not only bounded clause counts.

use super::{
    apply_octal_permission_step, apply_symbolic_permission_step, grants_executable_privilege,
    grants_owner_access, mode_has_execute_bits, octal_action_keeps, symbolic_action_keeps,
};

#[derive(Clone, Copy)]
enum Class {
    U,
    G,
    O,
}

#[derive(Clone, Copy)]
enum Rhs {
    Perms {
        r: bool,
        w: bool,
        x: bool,
        cap_x: bool,
    },
    Copy(Class),
}

fn any_operator() -> u8 {
    match kani::any::<u8>() % 3 {
        0 => b'+',
        1 => b'-',
        _ => b'=',
    }
}

fn any_opt_bool() -> Option<bool> {
    match kani::any::<u8>() % 3 {
        0 => None,
        1 => Some(false),
        _ => Some(true),
    }
}

fn any_class() -> Class {
    match kani::any::<u8>() % 3 {
        0 => Class::U,
        1 => Class::G,
        _ => Class::O,
    }
}

fn any_rhs() -> Rhs {
    if kani::any() {
        Rhs::Perms {
            r: kani::any(),
            w: kani::any(),
            x: kani::any(),
            cap_x: kani::any(),
        }
    } else {
        Rhs::Copy(any_class())
    }
}

/// Concrete POSIX symbolic `chmod` step on the `rwx` permission bits (`0o777`).
fn apply_concrete_symbolic(
    mode: u16,
    umask: u16,
    is_dir: bool,
    who_empty: bool,
    named: [bool; 3],
    operator: u8,
    rhs: Rhs,
) -> u16 {
    let class_mask: u16 = if who_empty {
        0o777 & !umask
    } else {
        (if named[0] { 0o700 } else { 0 })
            | (if named[1] { 0o070 } else { 0 })
            | (if named[2] { 0o007 } else { 0 })
    };
    let perm_rwx: u16 = match rhs {
        Rhs::Copy(class) => {
            let shift = match class {
                Class::U => 6,
                Class::G => 3,
                Class::O => 0,
            };
            let bits = (mode >> shift) & 0o7;
            (bits << 6) | (bits << 3) | bits
        }
        Rhs::Perms { r, w, x, cap_x } => {
            let eff_x = x || (cap_x && (is_dir || (mode & 0o111 != 0)));
            (if r { 0o444 } else { 0 })
                | (if w { 0o222 } else { 0 })
                | (if eff_x { 0o111 } else { 0 })
        }
    };
    match operator {
        b'+' => mode | (perm_rwx & class_mask),
        b'-' => mode & !(perm_rwx & class_mask),
        b'=' => {
            // With no class specified, POSIX `=` clears all rwx bits (including
            // bits set in umask) before setting `perm_rwx & !umask`.
            let clear_mask = if who_empty { 0o777 } else { class_mask };
            (mode & !clear_mask) | (perm_rwx & class_mask)
        }
        _ => unreachable!(),
    }
}

/// Concrete GNU chmod operator-octal step (`+mode`, `-mode`, `=mode`).
fn apply_concrete_octal(mode: u16, operator: u8, operand: u16) -> u16 {
    match operator {
        b'+' => (mode | operand) & 0o7777,
        b'-' => (mode & !operand) & 0o7777,
        b'=' => operand & 0o7777,
        _ => unreachable!(),
    }
}

/// Concretization relation for `symbolic_permission`: every known abstract bit
/// agrees with the concrete mode's corresponding mask bit.
fn represents(abs: [Option<bool>; 3], mode: u16, masks: [u32; 3]) -> bool {
    let mut i = 0;
    while i < 3 {
        if let Some(expected) = abs[i]
            && ((u32::from(mode) & masks[i]) != 0) != expected
        {
            return false;
        }
        i += 1;
    }
    true
}

fn has_owner_access(mode: u16, directories: bool) -> bool {
    mode & 0o600 == 0o600 && (!directories || mode & 0o100 != 0)
}

/// Inductive soundness of `apply_symbolic_permission_step` for read tracking
/// (`chmod_grants_read_to_others`, masks `[0o400, 0o040, 0o004]`):
/// any abstract state representing `mode` transitions to an abstract state
/// representing the concrete POSIX post-mode under every umask.
#[kani::proof]
fn symbolic_read_step_preserves_abstraction() {
    let masks = [0o400, 0o040, 0o004];
    let abs = [any_opt_bool(), any_opt_bool(), any_opt_bool()];
    let mode: u16 = kani::any();
    let umask: u16 = kani::any();
    let is_dir: bool = kani::any();
    kani::assume(mode <= 0o7777);
    kani::assume(umask <= 0o777);
    kani::assume(represents(abs, mode, masks));

    let who_empty: bool = kani::any();
    let named = if who_empty {
        [false; 3]
    } else {
        let n = [kani::any(), kani::any(), kani::any()];
        kani::assume(n[0] || n[1] || n[2]);
        n
    };
    let operator = any_operator();
    let rhs = any_rhs();

    let given = match rhs {
        Rhs::Copy(Class::U) => abs[0],
        Rhs::Copy(Class::G) => abs[1],
        Rhs::Copy(Class::O) => abs[2],
        Rhs::Perms { r, .. } => Some(r),
    };

    let next_abs = apply_symbolic_permission_step(abs, who_empty, named, operator, given);
    let next_mode = apply_concrete_symbolic(mode, umask, is_dir, who_empty, named, operator, rhs);

    assert!(represents(next_abs, next_mode, masks));
    // Corollary: whenever `chmod_grants_read_to_others` returns true, group or
    // other read is concretely set.
    if next_abs[1] == Some(true) || next_abs[2] == Some(true) {
        assert!(next_mode & 0o044 != 0);
    }
}

/// Inductive soundness of `apply_symbolic_permission_step` for directory
/// search tracking (`chmod_removes_directory_search` and macOS
/// `install_removes_directory_search`, masks `[0o100, 0o010, 0o001]`):
/// on directories (`is_dir = true`), `x` and `X` both select the execute bit,
/// and the abstract step preserves `represents` under every umask.
#[kani::proof]
fn symbolic_directory_search_step_preserves_abstraction() {
    let masks = [0o100, 0o010, 0o001];
    let abs = [any_opt_bool(), any_opt_bool(), any_opt_bool()];
    let mode: u16 = kani::any();
    let umask: u16 = kani::any();
    kani::assume(mode <= 0o7777);
    kani::assume(umask <= 0o777);
    kani::assume(represents(abs, mode, masks));

    let who_empty: bool = kani::any();
    let named = if who_empty {
        [false; 3]
    } else {
        let n = [kani::any(), kani::any(), kani::any()];
        kani::assume(n[0] || n[1] || n[2]);
        n
    };
    let operator = any_operator();
    let rhs = any_rhs();

    let given = match rhs {
        Rhs::Copy(Class::U) => abs[0],
        Rhs::Copy(Class::G) => abs[1],
        Rhs::Copy(Class::O) => abs[2],
        Rhs::Perms { x, cap_x, .. } => Some(x || cap_x),
    };

    let next_abs = apply_symbolic_permission_step(abs, who_empty, named, operator, given);
    let next_mode = apply_concrete_symbolic(mode, umask, true, who_empty, named, operator, rhs);

    assert!(represents(next_abs, next_mode, masks));
    // Corollary: whenever `chmod_removes_directory_search` / macOS
    // `install_removes_directory_search` returns false (`next_abs[0] == Some(true)`),
    // the owner search bit `0o100` is concretely set.
    if next_abs[0] == Some(true) {
        assert!(next_mode & 0o100 != 0);
    }
}

/// Base cases for `symbolic_permission`: the initial abstract vectors match
/// every concrete starting state of the three callers.
#[kani::proof]
fn symbolic_permission_base_cases_sound() {
    let mode: u16 = kani::any();
    kani::assume(mode <= 0o7777);

    // `chmod_grants_read_to_others`: any initial mode.
    assert!(represents([None; 3], mode, [0o400, 0o040, 0o004]));
    // `chmod_removes_directory_search`: any directory with owner search set.
    if mode & 0o100 != 0 {
        assert!(represents(
            [Some(true), None, None],
            mode,
            [0o100, 0o010, 0o001]
        ));
    }
    // macOS `install_removes_directory_search`: starts from mode 0.
    assert!(represents([Some(false); 3], 0, [0o100, 0o010, 0o001]));
}

/// Inductive soundness of `apply_octal_permission_step` (GNU `+mode`, `-mode`,
/// `=mode`) for both read masks and directory search masks.
#[kani::proof]
fn octal_permission_step_preserves_abstraction() {
    let masks = if kani::any() {
        [0o400, 0o040, 0o004]
    } else {
        [0o100, 0o010, 0o001]
    };
    let abs = [any_opt_bool(), any_opt_bool(), any_opt_bool()];
    let mode: u16 = kani::any();
    let operand: u16 = kani::any();
    kani::assume(mode <= 0o7777);
    kani::assume(operand <= 0o7777);
    kani::assume(represents(abs, mode, masks));

    let operator = any_operator();
    let next_abs = apply_octal_permission_step(abs, masks, operator, u32::from(operand));
    let next_mode = apply_concrete_octal(mode, operator, operand);

    assert!(represents(next_abs, next_mode, masks));
}

/// Inductive soundness of `symbolic_action_keeps` (`chmod_keeps_owner_access`):
/// whenever it returns `true`, applying the symbolic action to ANY mode with
/// owner access under ANY umask preserves owner access.
#[kani::proof]
fn symbolic_action_keeps_owner_access_is_sound() {
    let mode: u16 = kani::any();
    let umask: u16 = kani::any();
    let directories: bool = kani::any();
    kani::assume(mode <= 0o7777);
    kani::assume(umask <= 0o777);
    kani::assume(has_owner_access(mode, directories));

    let who_empty: bool = kani::any();
    let named = if who_empty {
        [false; 3]
    } else {
        let n = [kani::any(), kani::any(), kani::any()];
        kani::assume(n[0] || n[1] || n[2]);
        n
    };
    let owner = who_empty || named[0];
    let operator = any_operator();
    let rhs = any_rhs();

    let (copied, has_r, has_w, has_search) = match rhs {
        Rhs::Copy(_) => (true, false, false, false),
        Rhs::Perms { r, w, x, cap_x } => (false, r, w, x || cap_x),
    };

    if symbolic_action_keeps(
        who_empty,
        owner,
        operator,
        copied,
        has_r,
        has_w,
        has_search,
        directories,
    ) {
        let next_mode =
            apply_concrete_symbolic(mode, umask, directories, who_empty, named, operator, rhs);
        assert!(has_owner_access(next_mode, directories));
    }
}

/// Inductive soundness of `octal_action_keeps` (GNU `+mode`, `-mode`, `=mode`
/// in `chmod_keeps_owner_access`): whenever it returns `true`, owner access is
/// preserved.
#[kani::proof]
fn octal_action_keeps_owner_access_is_sound() {
    let mode: u16 = kani::any();
    let operand: u16 = kani::any();
    let directories: bool = kani::any();
    kani::assume(mode <= 0o7777);
    kani::assume(operand <= 0o7777);
    kani::assume(has_owner_access(mode, directories));

    let operator = any_operator();
    if octal_action_keeps(operator, u32::from(operand), directories) {
        let next_mode = apply_concrete_octal(mode, operator, operand);
        assert!(has_owner_access(next_mode, directories));
    }
}

/// Exactness of numeric helpers (`grants_owner_access`, `mode_has_execute_bits`,
/// `grants_executable_privilege`) across all valid modes.
#[kani::proof]
fn numeric_mode_helpers_match_bitmasks() {
    let mode: u32 = kani::any();
    let directories: bool = kani::any();

    assert_eq!(
        grants_owner_access(mode, directories),
        (mode & 0o400 != 0) && (mode & 0o200 != 0) && (!directories || (mode & 0o100 != 0))
    );
    let any_exec = (mode & 0o100 != 0) || (mode & 0o010 != 0) || (mode & 0o001 != 0);
    assert_eq!(mode_has_execute_bits(mode), any_exec);
    let setuid_or_setgid = (mode & 0o4000 != 0) || (mode & 0o2000 != 0);
    assert_eq!(
        grants_executable_privilege(mode),
        setuid_or_setgid && any_exec
    );
}
