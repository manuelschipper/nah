//! Lexical path normalization: idempotence and root containment.
//!
//! `trim_windows_segments` keeps the trailing dots of a middle segment that
//! ends in `..` and the trailing spaces of any middle segment, on the
//! assumption that Win32 only trims the final segment that far. A trailing separator or a later `.`
//! or `..` can then make that segment the last one after the other segments
//! collapse, so a second pass trims it. Whether real Windows
//! (`GetFullPathNameW`) agrees with either pass is unconfirmed.
//!
//! Open question: Win32 may skip trimming when the path ends in a separator, in
//! which case `Documents..\` stays as written and the divergence is the first
//! pass dropping that separator.
//!
//! The exhaustive alphabet cannot reach device prefixes (`\\?\`, `\\.\`),
//! `\\localhost\C$`, `UNC\`, or any UNC path with `..`: those appear only in
//! the hand-written tables. `#[ignore]` here marks known failures; elsewhere
//! in the repo it marks tools and KPIs.

use effinterp_proto::{PathPlatform, normalize_path};

/// Every string over `alphabet` of length 0..=`max_len`.
fn all_paths(alphabet: &[char], max_len: usize) -> Vec<String> {
    let mut all = vec![String::new()];
    let mut frontier = vec![String::new()];
    for _ in 0..max_len {
        let mut next = Vec::with_capacity(frontier.len() * alphabet.len());
        for prefix in &frontier {
            for &symbol in alphabet {
                let mut path = prefix.clone();
                path.push(symbol);
                next.push(path);
            }
        }
        all.extend(next.iter().cloned());
        frontier = next;
    }
    all
}

fn windows(path: &str) -> String {
    normalize_path(path, PathPlatform::Windows)
}

fn windows_paths() -> Vec<String> {
    all_paths(&['a', '.', ' ', '/', '\\', ':', 'C'], 6)
}

/// The trailing-segment family: the first pass left a final segment that ends
/// in a period or space (kept while the segment was in the middle), and the
/// second pass trims exactly that segment and changes nothing else.
///
/// Returns `Some(true)` for a trailing-dots segment (`Documents..`), and
/// `Some(false)` when it ends in a space only; `None` outside the family.
fn trailing_segment_family(once: &str, twice: &str) -> Option<bool> {
    let (head, last) = once.rsplit_once('/').unwrap_or(("", once));
    if !last.ends_with(['.', ' ']) || matches!(last, "." | "..") || last.ends_with(':') {
        return None;
    }
    let trimmed = last.trim_end_matches(['.', ' ']);
    let repaired = if once.contains('/') {
        format!("{head}/{trimmed}")
    } else {
        trimmed.to_owned()
    };
    if trimmed.is_empty() || twice != repaired {
        return None;
    }
    Some(last.ends_with('.'))
}

#[test]
fn posix_normalization_is_idempotent() {
    let paths = all_paths(&['a', '.', '/', ' '], 7);
    let mut failures = Vec::new();
    for path in &paths {
        let once = normalize_path(path, PathPlatform::Posix);
        if normalize_path(&once, PathPlatform::Posix) != once {
            failures.push(path.as_str());
        }
    }
    eprintln!(
        "posix: checked {}, non-idempotent {}",
        paths.len(),
        failures.len()
    );
    assert!(
        failures.is_empty(),
        "first failures: {:?}",
        &failures[..failures.len().min(20)]
    );
}

#[test]
fn windows_non_idempotence_is_confined_to_trailing_segment_family() {
    let paths = windows_paths();
    let (mut dots, mut spaces) = (Vec::new(), Vec::new());
    let mut outside = Vec::new();
    for path in &paths {
        let once = windows(path);
        let twice = windows(&once);
        if once == twice {
            continue;
        }
        match trailing_segment_family(&once, &twice) {
            Some(true) => dots.push(path.as_str()),
            Some(false) => spaces.push(path.as_str()),
            None => outside.push(format!("{path:?} -> {once:?} -> {twice:?}")),
        }
    }
    let family = dots.len() + spaces.len();
    eprintln!(
        "windows: checked {}, in family {} (trailing dots {}, trailing space only {}), outside {}",
        paths.len(),
        family,
        dots.len(),
        spaces.len(),
        outside.len()
    );
    let first: Vec<_> = dots.iter().chain(&spaces).take(20).collect();
    eprintln!("first 20 in family: {first:?}");
    assert!(
        outside.is_empty(),
        "outside the family: {:?}",
        &outside[..outside.len().min(20)]
    );
    // Pinned so the family cannot grow unnoticed. Whoever changes
    // normalization must recount, and review every new member, before
    // updating these numbers.
    assert_eq!(dots.len(), 460, "trailing-dots family size changed");
    assert_eq!(spaces.len(), 4008, "trailing-space family size changed");
}

#[test]
#[ignore = "known family: trailing dots or spaces on a segment that becomes last (e.g. `Documents..\\` and `a \\`) normalize differently on a second pass; real behaviour needs a GetFullPathNameW check on Windows"]
fn windows_normalization_is_fully_idempotent() {
    let paths = windows_paths();
    let failures: Vec<_> = paths
        .iter()
        .filter(|path| {
            let once = windows(path);
            windows(&once) != once
        })
        .collect();
    assert!(
        failures.is_empty(),
        "{} of {} paths are not idempotent, first 20: {:?}",
        failures.len(),
        paths.len(),
        &failures[..failures.len().min(20)]
    );
}

#[test]
fn tricky_windows_paths_are_idempotent_or_known() {
    // (input, first pass); a known case's second pass is the repair.
    let known = [
        (
            r"C:\Users\me\Documents..\",
            "C:/Users/me/Documents..",
            "C:/Users/me/Documents",
        ),
        (r".ssh..\", ".ssh..", ".ssh"),
        (r"System32..\", "System32..", "System32"),
    ];
    for (input, once, twice) in known {
        assert_eq!(windows(input), once, "{input:?}");
        assert_eq!(windows(once), twice, "known family: {input:?}");
        assert_eq!(windows(twice), twice, "{input:?}");
    }
    let stable = [
        (r"C:.", "C:"),
        (r"C:..\x", "C:../x"),
        (r"C:.\..\x", "C:../x"),
        (r"\\?\C:\x", "C:/x"),
        (r"\\.\C:\x", "C:/x"),
        (r"\\localhost\C$\x", "C:/x"),
        (r"\\?\UNC\localhost\C$\x", "C:/x"),
        (r"\\srv\share", "//srv/share"),
        (r"\\srv\share\a\..\b", "//srv/share/b"),
        (r"\\?\UNC\srv\share\x", "//srv/share/x"),
        (r"C:/a\b/../..\c", "C:/c"),
        (r"c:\A\.\B\\C", "C:/A/B/C"),
        ("C:/x/", "C:/x"),
        (r"C:\Users\me\.ssh.\id_rsa", "C:/Users/me/.ssh/id_rsa"),
    ];
    for (input, expected) in stable {
        let once = windows(input);
        assert_eq!(once, expected, "{input:?}");
        assert_eq!(windows(&once), once, "idempotent: {input:?}");
    }
}

#[test]
fn parent_segments_stop_at_a_drive_root() {
    let roots = [
        (r"C:\", "C:/"),
        ("C:/", "C:/"),
        (r"c:\", "C:/"),
        (r"\\?\C:\", "C:/"),
        (r"\\.\C:\", "C:/"),
        (r"\\localhost\C$\", "C:/"),
        (r"\\?\UNC\localhost\C$\", "C:/"),
    ];
    for (root, expected) in roots {
        assert_eq!(windows(root), expected, "{root:?}");
        for depth in 1..=4 {
            let climbing = format!("{root}{}", r"..\".repeat(depth));
            assert_eq!(windows(&climbing), expected, "{climbing:?}");
            let below = format!("{climbing}x");
            assert_eq!(windows(&below), format!("{expected}x"), "{below:?}");
        }
    }
    for depth in 1..=4 {
        assert_eq!(windows(&format!("/{}", "../".repeat(depth))), "/");
        assert_eq!(
            normalize_path(&format!("/{}", "../".repeat(depth)), PathPlatform::Posix),
            "/"
        );
    }
}

/// Win32 is expected to resolve `\\srv\share\..` to `\\srv\share\` (unconfirmed):
/// the server and share together are the root. Nah's normalizer treats only `//` as the root, so
/// `..` removes the share and then the server.
#[test]
#[ignore = "unc `..` climbs above the share root (`\\\\srv\\share\\..` becomes `//srv`); Win32 keeps `\\\\srv\\share\\`, to confirm with GetFullPathNameW on Windows"]
fn parent_segments_stop_at_a_share_root() {
    for (input, expected) in [
        (r"\\srv\share\..", "//srv/share"),
        (r"\\srv\share\..\..\x", "//srv/share/x"),
    ] {
        assert_eq!(windows(input), expected, "{input:?}");
    }
}
