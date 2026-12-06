//! Lexical path normalization: idempotence and root containment.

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
    assert!(
        failures.is_empty(),
        "first failures: {:?}",
        &failures[..failures.len().min(20)]
    );
}

#[test]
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
fn tricky_windows_paths_are_idempotent() {
    let stable = [
        (r"C:\Users\me\Documents..", "C:/Users/me/Documents"),
        (r"C:\Users\me\Documents..\", "C:/Users/me/Documents../"),
        (r".ssh..\", ".ssh../"),
        (r"System32..\", "System32../"),
        (r"C:\folder. . \file", "C:/folder. . /file"),
        (r"C:\folder \file", "C:/folder /file"),
        (r"C:\folder.\file", "C:/folder/file"),
        (r"C:\folder.\", "C:/folder"),
        (r"C:\folder..\file", "C:/folder../file"),
        (r"C:\folder...\file", "C:/folder.../file"),
        (r"C:\...\file", "C:/.../file"),
        (r"C:\...", "C:/..."),
        (r"C:\folder .\file", "C:/folder /file"),
        (r"C:\folder .\", "C:/folder /"),
        (r"C:\folder\file", "C:/folder/file"),
        (r"C:\folder\file. . ", "C:/folder/file"),
        (r"C:folder..\file", "C:folder../file"),
        (r"C:\folder.. \.", "C:/folder.. /"),
        (r"C:\folder.. \file\..", "C:/folder.. /"),
        (r"C:folder \file\..", "C:folder /"),
        (r"\\srv\share\folder.. \file", "//srv/share/folder.. /file"),
        (r"\\srv\share\folder.. \file\..", "//srv/share/folder.. /"),
        (r"C:.", "C:"),
        (r"C:..\x", "C:../x"),
        (r"C:.\..\x", "C:../x"),
        (r"\\?\C:\x", "C:/x"),
        (r"\\.\C:\x", "C:/x"),
        (r"\\localhost\C$\x", "C:/x"),
        (r"\\localhost.\C$ \x", "//localhost/C$ /x"),
        (r"\\localhost\C$ ", "C:/"),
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

/// The server and share together are the UNC root.
#[test]
fn parent_segments_stop_at_a_share_root() {
    for (input, expected) in [
        (r"\\srv\share\..", "//srv/share"),
        (r"\\srv\share\..\..\x", "//srv/share/x"),
        (r"\\srv\share\a\..\..\x", "//srv/share/x"),
        (r"\\?\UNC\srv\share\..\..\x", "//srv/share/x"),
        (r"\\srv\share.\..", "//srv/share"),
        (r"\\srv\share..\..", "//srv/share../"),
    ] {
        assert_eq!(windows(input), expected, "{input:?}");
        assert_eq!(windows(expected), expected, "idempotent: {input:?}");
    }
}
