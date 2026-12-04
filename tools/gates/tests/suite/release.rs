//! Prerelease packaging commitments that must remain explicit.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::process::Command;

use gates::workspace_root;

#[test]
fn every_workspace_package_is_private_and_mit_licensed() {
    let root = workspace_root();
    let output = Command::new("cargo")
        .args(["metadata", "--locked", "--no-deps", "--format-version", "1"])
        .current_dir(&root)
        .output()
        .expect("run cargo metadata");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse cargo metadata");
    for package in metadata["packages"].as_array().expect("packages") {
        let name = package["name"].as_str().expect("package name");
        assert_eq!(
            package["publish"],
            serde_json::json!([]),
            "{name} is publishable"
        );
        assert_eq!(package["license"], "MIT", "{name} license metadata");
    }

    let license = std::fs::read_to_string(root.join("LICENSE")).expect("read LICENSE");
    assert!(license.starts_with("MIT License\n"));
    assert!(license.contains("Permission is hereby granted"));
    let security = std::fs::read_to_string(root.join("SECURITY.md")).expect("read SECURITY.md");
    assert!(security.contains("/security/advisories/new"));
}

/// A plain build of the workspace (no dev-dependencies, as `cargo build
/// --release -p nah-cli` in `release.yml`) must read the real managed
/// install: `test-unmanaged-host` hides it (`managed_install_directory` in
/// `crates/nah-cli/src/managed_mode.rs`), and a release binary that had it
/// would let an agent account run outside managed mode. Only test
/// dev-dependencies may enable it.
#[test]
fn release_build_reads_the_real_managed_install() {
    let output = Command::new("cargo")
        .args([
            "tree",
            "--locked",
            "--workspace",
            "--target",
            "all",
            "--edges",
            "features,normal,build",
            "--invert",
            "nah-cli",
        ])
        .current_dir(workspace_root())
        .output()
        .expect("run cargo tree");
    assert!(
        output.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let tree = String::from_utf8(output.stdout).expect("cargo tree prints UTF-8");
    assert!(
        tree.contains("nah-cli v"),
        "cargo tree did not resolve nah-cli:\n{tree}"
    );
    assert!(
        !tree.contains("test-unmanaged-host"),
        "a plain build enables nah-cli's test-unmanaged-host:\n{tree}"
    );
}
