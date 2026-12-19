//! Reads what a `chmod` mode or a `chown` owner leaves the owner of a file.

/// Whether applying the chmod mode `spec` leaves the owner able to read and
/// write every entry it is applied to and, when `directories` may be among
/// them, to search each one. A mode that keeps this locks nobody out of what
/// they own; one that may take it away, or that cannot be read, does not
/// qualify.
///
/// A numeric mode is applied as written and read by its value (`00755` is
/// `755`). A symbolic mode is read clause by
/// clause without the mode it starts from: adding never takes access away,
/// removing `r`, `w` or (for directories) `x` from the owner does, and `=`
/// must itself grant what the owner needs. A clause with no class (`-w`,
/// `=rw`) applies to every class as far as the umask allows, so it is read
/// as reaching the owner, and `=` without a class is not read at all. A
/// permission copied from another class (`u=g`) is unknown.
pub fn chmod_keeps_owner_access(spec: &str, directories: bool) -> bool {
    if let Some(mode) = octal_mode(spec) {
        return grants_owner_access(mode, directories);
    }
    !spec.is_empty()
        && spec
            .split(',')
            .all(|clause| clause_keeps(clause, directories))
}

/// Whether a chmod can take search permission from the directory's owner.
pub fn chmod_removes_directory_search(spec: &str) -> bool {
    if let Some(mode) = octal_mode(spec) {
        return mode & 0o100 == 0;
    }
    symbolic_permission(
        spec,
        [Some(true), None, None],
        [0o100, 0o010, 0o001],
        |permissions| permissions.contains(['x', 'X']),
    )
    .is_some_and(|search| search[0] != Some(true))
}

/// Directory install applies its mode to an existing directory too. Apple
/// install sets the entire mode it computes from zero permissions. GNU
/// install preserves the bits a symbolic mode does not name.
pub fn install_removes_directory_search(spec: &str, macos: bool) -> bool {
    if !macos {
        return chmod_removes_directory_search(spec);
    }
    if let Some(mode) = octal_mode(spec) {
        return mode & 0o100 == 0;
    }
    symbolic_permission(
        spec,
        [Some(false); 3],
        [0o100, 0o010, 0o001],
        |permissions| permissions.contains(['x', 'X']),
    )
    .is_some_and(|search| search[0] != Some(true))
}

/// The value of an octal mode, however many leading zeros it is written
/// with. `None` for anything else, and for a value with bits no mode has.
fn octal_mode(text: &str) -> Option<u32> {
    (!text.is_empty() && text.bytes().all(|byte| matches!(byte, b'0'..=b'7')))
        .then(|| u32::from_str_radix(text, 8).ok())
        .flatten()
        .filter(|mode| *mode <= 0o7777)
}

/// An absolute numeric mode with no execute bits cannot make a file executable.
pub fn chmod_clears_all_execute_bits(spec: &str) -> bool {
    octal_mode(spec.strip_prefix('=').unwrap_or(spec))
        .is_some_and(|mode| !mode_has_execute_bits(mode))
}

/// Whether an absolute file mode sets a special privilege bit and an execute bit.
pub fn grants_executable_privilege(mode: u32) -> bool {
    mode & 0o6000 != 0 && mode_has_execute_bits(mode)
}

fn mode_has_execute_bits(mode: u32) -> bool {
    mode & 0o111 != 0
}

fn grants_owner_access(mode: u32, directories: bool) -> bool {
    mode & 0o600 == 0o600 && (!directories || mode & 0o100 != 0)
}

fn octal_action_keeps(operator: u8, mode: u32, directories: bool) -> bool {
    match operator {
        b'+' => true,
        b'-' => mode & 0o600 == 0 && (!directories || mode & 0o100 == 0),
        b'=' => grants_owner_access(mode, directories),
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn symbolic_action_keeps(
    who_empty: bool,
    owner: bool,
    operator: u8,
    copied: bool,
    has_r: bool,
    has_w: bool,
    has_search: bool,
    directories: bool,
) -> bool {
    match operator {
        b'+' => true,
        _ if !owner => true,
        b'-' => !(copied || has_r || has_w || (directories && has_search)),
        b'=' => !copied && !who_empty && has_r && has_w && (!directories || has_search),
        _ => false,
    }
}

fn clause_keeps(clause: &str, directories: bool) -> bool {
    let classes = clause.len() - clause.trim_start_matches(['u', 'g', 'o', 'a']).len();
    let (who, mut actions) = clause.split_at(classes);
    let owner = who.is_empty() || who.contains(['u', 'a']);
    if actions.is_empty() {
        return false;
    }
    while !actions.is_empty() {
        let operator = actions.as_bytes()[0];
        let rest = &actions[1..];
        let end = rest.find(['+', '-', '=']).unwrap_or(rest.len());
        let (permissions, next) = rest.split_at(end);
        actions = next;
        // GNU chmod also takes an octal value after an operator, without a
        // class: `=755` sets it, `+111` adds its bits, `-022` removes them.
        if who.is_empty()
            && let Some(mode) = octal_mode(permissions)
        {
            if !octal_action_keeps(operator, mode, directories) {
                return false;
            }
            continue;
        }
        let copied = matches!(permissions, "u" | "g" | "o");
        if !copied && !permissions.chars().all(|c| "rwxXst".contains(c)) {
            return false;
        }
        if !symbolic_action_keeps(
            who.is_empty(),
            owner,
            operator,
            copied,
            permissions.contains('r'),
            permissions.contains('w'),
            permissions.contains(['x', 'X']),
            directories,
        ) {
            return false;
        }
    }
    true
}

/// Whether applying the chmod mode `spec` provably leaves its group or other
/// users able to read what it is applied to. A numeric mode is read by its
/// value. Symbolic clauses are applied left to right to read bits the mode
/// does not know, the owner's included: a clause that names a class sets or
/// clears its read, and one that copies another class's permissions
/// (`g=u`) copies the read an earlier clause fixed (`u=rw,g=u`). A clause with
/// no class, which the umask may mask, or a copy of an unknown read leaves a
/// bit unknown unless it cannot change it. A mode that cannot be read grants
/// nothing.
pub fn chmod_grants_read_to_others(spec: &str) -> bool {
    if let Some(mode) = octal_mode(spec) {
        return mode & 0o044 != 0;
    }
    symbolic_permission(spec, [None; 3], [0o400, 0o040, 0o004], |permissions| {
        permissions.contains('r')
    })
    .is_some_and(|read| read[1] == Some(true) || read[2] == Some(true))
}

fn apply_octal_permission_step(
    mut bits: [Option<bool>; 3],
    masks: [u32; 3],
    operator: u8,
    mode: u32,
) -> [Option<bool>; 3] {
    for (state, bit) in bits.iter_mut().zip(masks) {
        let set = mode & bit != 0;
        match operator {
            b'+' if set => *state = Some(true),
            b'-' if set => *state = Some(false),
            b'=' => *state = Some(set),
            _ => {}
        }
    }
    bits
}

fn apply_symbolic_permission_step(
    mut bits: [Option<bool>; 3],
    who_empty: bool,
    named: [bool; 3],
    operator: u8,
    given: Option<bool>,
) -> [Option<bool>; 3] {
    for (state, named) in bits.iter_mut().zip(named) {
        *state = match (operator, given) {
            // A clause that names other classes leaves this one.
            _ if !who_empty && !named => *state,
            (b'+', Some(false)) | (b'-', Some(false)) => *state,
            (b'+', _) if *state == Some(true) => *state,
            (b'-', _) if *state == Some(false) => *state,
            _ if who_empty => None,
            (b'+', Some(true)) => Some(true),
            (b'-', Some(true)) => Some(false),
            (b'=', given) => given,
            _ => None,
        };
    }
    bits
}

/// The tracked permission bit in owner, group and other order after each action.
/// `None` for a bit whose resulting value depends on the initial mode or umask.
fn symbolic_permission(
    spec: &str,
    mut bits: [Option<bool>; 3],
    masks: [u32; 3],
    spelled: impl Fn(&str) -> bool,
) -> Option<[Option<bool>; 3]> {
    for clause in spec.split(',') {
        let classes = clause.len() - clause.trim_start_matches(['u', 'g', 'o', 'a']).len();
        let (who, mut actions) = clause.split_at(classes);
        let named = ['u', 'g', 'o'].map(|class| who.contains([class, 'a']));
        if actions.is_empty() {
            return None;
        }
        while !actions.is_empty() {
            let operator = actions.as_bytes()[0];
            if !matches!(operator, b'+' | b'-' | b'=') {
                return None;
            }
            let rest = &actions[1..];
            let end = rest.find(['+', '-', '=']).unwrap_or(rest.len());
            let (permissions, next) = rest.split_at(end);
            actions = next;
            // GNU chmod's octal value after an operator, without a class.
            if who.is_empty()
                && let Some(mode) = octal_mode(permissions)
            {
                bits = apply_octal_permission_step(bits, masks, operator, mode);
                continue;
            }
            let given = match permissions {
                "u" => bits[0],
                "g" => bits[1],
                "o" => bits[2],
                _ if permissions.chars().all(|c| "rwxXst".contains(c)) => {
                    Some(spelled(permissions))
                }
                _ => return None,
            };
            bits = apply_symbolic_permission_step(bits, who.is_empty(), named, operator, given);
        }
    }
    Some(bits)
}

/// The user a `chown` owner operand names (`user`, `user:group`, `user:`),
/// or `None` when it names only a group or nothing.
pub fn chown_user(spec: &str) -> Option<&str> {
    let user = spec.split(':').next().unwrap_or_default();
    (!user.is_empty()).then_some(user)
}

#[cfg(kani)]
mod kani_proofs;

#[cfg(test)]
mod tests {
    use super::{
        chmod_grants_read_to_others, chmod_keeps_owner_access, chmod_removes_directory_search,
    };

    #[test]
    fn a_directory_mode_is_judged_by_the_final_owner_search_bit() {
        for (spec, removes) in [
            ("077", true),
            ("u-x", true),
            ("u-rwx", true),
            ("-x", true),
            ("ugo-x", true),
            ("a-rwx", true),
            ("a=", true),
            ("u=g", true),
            ("700", false),
            ("755", false),
            ("711", false),
            ("go-rwx", false),
            ("u-x,u+x", false),
            ("a=u,u-x+x", false),
            ("go=,u=go", false), // Invalid copy operand.
        ] {
            assert_eq!(chmod_removes_directory_search(spec), removes, "{spec}");
        }
    }

    #[test]
    fn a_mode_grants_others_read_only_when_it_provably_sets_the_bit() {
        for (spec, grants) in [
            ("644", true),
            ("0640", true),
            ("604", true),
            ("666", true),
            ("755", true),
            ("600", false),
            ("700", false),
            ("400", false),
            ("go+r", true),
            ("g+r", true),
            ("a+r", true),
            ("o=r", true),
            ("u=rw,go=r", true),
            ("go+rX", true),
            ("=644", true),
            ("+044", true),
            ("go-r", false),
            ("go=", false),
            ("u+r", false),
            ("go+w", false),
            ("go+r,go-r", false),
            ("go-r,u+x", false),
            ("go+r,u+r", true),
            // A copy of a read an earlier clause fixed is known.
            ("u=rw,g=u,o=", true),
            ("u=w,g=u,o=u", false),
            ("go=,o+u", false),
            ("u+x,o+r", true),
            ("ux", false),
            // The umask may mask a clause with no class.
            ("+r", false),
            ("=r", false),
            // A copied class's permissions are unknown.
            ("go=u", false),
            ("g+u", false),
            ("u=rw", false),
            ("", false),
            ("x755", false),
        ] {
            assert_eq!(chmod_grants_read_to_others(spec), grants, "{spec}");
        }
    }

    #[test]
    fn a_mode_keeps_owner_access_only_when_it_cannot_take_it_away() {
        for (spec, files, directories) in [
            ("755", true, true),
            ("0755", true, true),
            ("700", true, true),
            ("644", true, false),
            ("600", true, false),
            ("000", false, false),
            ("444", false, false),
            ("u+w", true, true),
            ("u+rwX", true, true),
            ("go-rwx", true, true),
            ("u+w,go-w", true, true),
            ("+x", true, true),
            ("g+s", true, true),
            ("u=rwx,go=rx", true, true),
            ("u=rw,go=r", true, false),
            ("a=rwX", true, true),
            ("u-w", false, false),
            ("a-w", false, false),
            ("-w", false, false),
            ("u-x", true, false),
            ("a-x", true, false),
            ("a=", false, false),
            ("u=", false, false),
            ("=rwx", false, false),
            ("u=r", false, false),
            ("u=g", false, false),
            ("u-g", false, false),
            ("a=rX", false, false),
            ("", false, false),
            ("u", false, false),
            ("77777", false, false),
            ("00755", true, true),
            ("000755", true, true),
            ("00644", true, false),
            ("=755", true, true),
            ("=644", true, false),
            ("=000", false, false),
            ("+111", true, true),
            ("-022", true, true),
            ("-200", false, false),
            ("-100", true, false),
            ("=77777", false, false),
            ("u=755", false, false),
            ("x755", false, false),
            ("+a", false, false),
            ("u+w,", false, false),
        ] {
            assert_eq!(
                chmod_keeps_owner_access(spec, false),
                files,
                "{spec} on files"
            );
            assert_eq!(
                chmod_keeps_owner_access(spec, true),
                directories,
                "{spec} on directories"
            );
        }
    }
}
