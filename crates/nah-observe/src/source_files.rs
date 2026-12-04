//! Observes the current bytes of demanded source files.

use crate::io_paths::{
    absolute_from_path, dataless, has_reparse_ancestor, host_platform, map_io_error,
};
use crate::path_facts::has_multiple_links;
use nah_proto::ctx::{AbsolutePath, Platform};
use nah_proto::labels::autorun::{home_runtime_hook_config, runtime_hook_config};
use nah_proto::observation::ObservationFailure;
use std::fs;
use std::io;
use std::path::Path;

/// One demanded source file: the canonical identity the bytes came from, and
/// exactly the bytes present at that identity when it was read.
pub struct ObservedSourceFile {
    pub path: AbsolutePath,
    pub bytes: Vec<u8>,
}

/// Why a demanded source file yielded no bytes. Each reason is host evidence,
/// never a policy verdict.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceFileUnavailable {
    Missing,
    NotAFile,
    /// The bytes live outside the admitted root, directly or through a link.
    Escaped,
    /// The requested path does not identify the bytes on its own: the file has
    /// more than one link, or an ancestor reparse point redirects the path.
    Ambiguous,
    Denied,
    TooLarge,
    Unavailable,
}

/// Cargo's own record of which binaries each installed package owns, written
/// and rewritten by `cargo install` and `cargo uninstall` in the install root
/// they act on. It describes Cargo's own bookkeeping, not a user's content.
pub const CARGO_INSTALL_REGISTRY: &str = ".crates2.json";

/// Named runtime records admitted outside the source root: Cargo installation
/// ownership, Git global configuration and Go's environment configuration
/// (`go/env` in the user configuration folder, what `go env -w` writes). This
/// admits files, never a directory.
pub fn source_file_admitted_beside_root(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|name| name == CARGO_INSTALL_REGISTRY || name == ".gitconfig")
        || path.ends_with("git/config")
        || path.ends_with("go/env")
}

/// A normal repository admits source from its work tree even when the
/// invocation starts in a subdirectory. Linked worktrees keep the cwd boundary.
pub fn source_repository_root(root: &AbsolutePath) -> Option<AbsolutePath> {
    let marker = crate::roots::find_git_marker(Path::new(root.as_str())).ok()??;
    if !marker.join(".git").is_dir() {
        return None;
    }
    absolute_from_path(&fs::canonicalize(marker).ok()?).ok()
}

/// Where a source file must live to be served. The bridge maps the engine's
/// `SourcePurpose` to this, and the bench's `FixtureResolver`
/// (`crates/effinterp-bench/src/nah/corpus.rs`) mirrors the same rule for
/// fixtures, so a change here changes there too.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SourceAdmission {
    /// Inside the admitted root, or a named runtime record beside it.
    WithinRoot,
    /// A direct invocation input may also be a named runtime hook or settings
    /// file at its exact location in the session home, so edits can be judged
    /// on their resulting bytes.
    /// Missing, unreadable or oversized hook configurations stay unobserved:
    /// edits retain the verdict possible from the request alone.
    InvocationInput { home: AbsolutePath },
    /// Wherever its canonical identity lives: the script a launch runs, by an
    /// interpreter or by its own path, decides what the launch does whether
    /// or not it is inside the root.
    LaunchedScript,
}

impl SourceAdmission {
    /// Whether the file at canonical `path` is admitted under `root`.
    pub fn admits(&self, root: &Path, path: &Path) -> bool {
        if *self == Self::LaunchedScript
            || path.starts_with(root)
            || source_file_admitted_beside_root(path)
        {
            return true;
        }
        let Self::InvocationInput { home } = self else {
            return false;
        };
        let platform = host_platform();
        let Ok(path) = absolute_from_path(path) else {
            return false;
        };
        if runtime_hook_config(path.as_str(), platform).is_none() {
            return false;
        }
        let Ok(home) = crate::io_paths::canonical_absolute(Path::new(home.as_str())) else {
            return false;
        };
        // Canonical prefixes must agree even on a case-sensitive macOS volume.
        Path::new(path.as_str()).starts_with(home.as_str())
            && home_runtime_hook_config(path.as_str(), home.as_str(), platform)
    }

    /// Apply source admission in the replay's path syntax. The hook-file
    /// exception requires its declared canonical identity, not just an alias.
    pub fn admits_declared(
        &self,
        root: &str,
        path: &str,
        canonical: Option<&str>,
        canonical_home: Option<&str>,
        platform: Platform,
    ) -> bool {
        let contains = |root: &str, path: &str| {
            if platform == Platform::Windows {
                nah_proto::labels::lexically_contains(root, path, platform)
            } else {
                Path::new(path).starts_with(root)
            }
        };
        *self == Self::LaunchedScript
            || contains(root, path)
            || source_file_admitted_beside_root(Path::new(path))
            || matches!(self, Self::InvocationInput { .. })
                && canonical.zip(canonical_home).is_some_and(|(path, home)| {
                    contains(home, path) && home_runtime_hook_config(path, home, platform)
                })
    }
}

/// Read the current bytes of `requested`, resolved against `root` and admitted
/// when `admission` admits its canonical identity. Every other check refuses
/// it whatever the admission: an ancestor reparse point, more than one link,
/// a size past `max_bytes`, or a path that is not a regular file. The read is
/// demand-driven: it opens exactly one file and never lists a directory,
/// walks a tree, or executes anything.
///
/// The observer checks `max_bytes` against the file's size before opening it
/// and reads at most one extra byte to detect a file that grows before the read.
pub fn observe_source_file(
    root: &AbsolutePath,
    requested: &str,
    max_bytes: u64,
    admission: SourceAdmission,
) -> Result<ObservedSourceFile, SourceFileUnavailable> {
    let canonical_root =
        fs::canonicalize(root.as_str()).map_err(|error| unavailable(map_io_error(&error)))?;
    let requested = Path::new(requested);
    let resolved = if requested.is_absolute() {
        requested.to_path_buf()
    } else {
        Path::new(root.as_str()).join(requested)
    };
    match has_reparse_ancestor(&resolved) {
        Ok(true) => return Err(SourceFileUnavailable::Ambiguous),
        Ok(false) => {}
        Err(error) => return Err(unavailable(error)),
    }
    let path = fs::canonicalize(&resolved).map_err(|error| unavailable(map_io_error(&error)))?;
    if !admission.admits(&canonical_root, &path) {
        return Err(SourceFileUnavailable::Escaped);
    }
    let metadata = fs::metadata(&path).map_err(|error| unavailable(map_io_error(&error)))?;
    if !metadata.file_type().is_file() {
        return Err(SourceFileUnavailable::NotAFile);
    }
    if dataless(&path, &metadata) {
        return Err(SourceFileUnavailable::Unavailable);
    }
    match has_multiple_links(&path, &metadata) {
        Ok(false) => {}
        Ok(true) => return Err(SourceFileUnavailable::Ambiguous),
        Err(error) => return Err(unavailable(error)),
    }
    if metadata.len() > max_bytes {
        return Err(SourceFileUnavailable::TooLarge);
    }
    let path = absolute_from_path(&path).map_err(unavailable)?;
    use std::io::Read;
    let mut bytes = Vec::new();
    fs::File::open(path.as_str())
        .and_then(|file| {
            file.take(max_bytes.saturating_add(1))
                .read_to_end(&mut bytes)
        })
        .map_err(|error| unavailable(map_io_error(&error)))?;
    // A file can grow between the size check and the read.
    if bytes.len() as u64 > max_bytes {
        return Err(SourceFileUnavailable::TooLarge);
    }
    Ok(ObservedSourceFile { path, bytes })
}

/// List the entries directly inside the directory `requested` names, resolved
/// against `root` and admitted only when its canonical identity stays inside
/// `root`.
///
/// It observes exactly that one directory: entry names only, never their bytes,
/// never a nested directory, and no link followed beyond the canonicalization a
/// byte read already performs. The Cargo install registry `observe_source_file`
/// admits beside the root opens one named file rather than a second root, so no
/// directory outside `root` is listed. An error or a directory wider than the
/// bound leaves the listing unproven instead of partial.
pub fn observe_source_directory(
    root: &AbsolutePath,
    requested: &str,
) -> Result<Vec<AbsolutePath>, SourceFileUnavailable> {
    let canonical_root =
        fs::canonicalize(root.as_str()).map_err(|error| unavailable(map_io_error(&error)))?;
    let requested = Path::new(requested);
    let resolved = if requested.is_absolute() {
        requested.to_path_buf()
    } else {
        Path::new(root.as_str()).join(requested)
    };
    match has_reparse_ancestor(&resolved) {
        Ok(true) => return Err(SourceFileUnavailable::Ambiguous),
        Ok(false) => {}
        Err(error) => return Err(unavailable(error)),
    }
    let directory =
        fs::canonicalize(&resolved).map_err(|error| unavailable(map_io_error(&error)))?;
    if !directory.starts_with(&canonical_root) {
        return Err(SourceFileUnavailable::Escaped);
    }
    let metadata = fs::metadata(&directory).map_err(|error| unavailable(map_io_error(&error)))?;
    // A listing needs a directory, exactly as a byte read needs a regular file.
    if !metadata.file_type().is_dir() {
        return Err(SourceFileUnavailable::NotAFile);
    }
    if dataless(&directory, &metadata) {
        return Err(SourceFileUnavailable::Unavailable);
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(&directory).map_err(|error| unavailable(map_io_error(&error)))? {
        if entries.len() >= DIRECTORY_ENTRY_LIMIT {
            return Err(SourceFileUnavailable::TooLarge);
        }
        let entry = entry.map_err(|error| unavailable(map_io_error(&error)))?;
        entries.push(absolute_from_path(&directory.join(entry.file_name())).map_err(unavailable)?);
    }
    // Directory order is not stable across hosts; one identity needs one answer.
    entries.sort_by(|left, right| left.as_str().cmp(right.as_str()));
    Ok(entries)
}

/// Bounded directory entries one demand may observe before the answer is unproven.
const DIRECTORY_ENTRY_LIMIT: usize = 256;

/// Whether the directory holding `requested` demonstrably contains no native
/// extension that could be imported in place of that module stem.
///
/// It observes exactly that one directory, never a tree, and answers false
/// whenever the observation is incomplete: a missing observation is not proof
/// that a native extension is absent. `is_candidate(name, stem)` is the
/// engine protocol's naming rule, supplied by the caller because this crate
/// does not link the engine.
pub fn native_extension_candidates_absent(
    root: &AbsolutePath,
    requested: &str,
    is_candidate: fn(&str, &str) -> bool,
) -> bool {
    let requested = Path::new(requested);
    let Some(stem) = requested.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let Ok(canonical_root) = fs::canonicalize(root.as_str()) else {
        return false;
    };
    let parent = if requested.is_absolute() {
        requested.parent().map(Path::to_path_buf)
    } else {
        Some(Path::new(root.as_str()).join(requested.parent().unwrap_or(Path::new(""))))
    };
    let Some(parent) = parent else {
        return false;
    };
    let directory = match fs::canonicalize(&parent) {
        Ok(directory) => directory,
        // A directory that does not exist holds no candidate.
        Err(error) if error.kind() == io::ErrorKind::NotFound => return true,
        Err(_) => return false,
    };
    if !directory.starts_with(&canonical_root) {
        return false;
    }
    if !fs::metadata(&directory).is_ok_and(|metadata| !dataless(&directory, &metadata)) {
        return false;
    }
    let Ok(entries) = fs::read_dir(&directory) else {
        return false;
    };
    for (index, entry) in entries.enumerate() {
        if index >= DIRECTORY_ENTRY_LIMIT {
            return false;
        }
        let Ok(entry) = entry else {
            return false;
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return false;
        };
        if is_candidate(name, stem) {
            return false;
        }
    }
    true
}

/// Whether changing the path `written` names, by a write, delete, move or
/// mount, demonstrably cannot reach the path `source` names or a directory
/// holding it, as the host has them now. Both spellings resolve against
/// `root` as a source read resolves them.
///
/// The host answers, not the spellings. Each path is placed at its nearest
/// existing entry, every link on the way followed, plus the names beneath it
/// that do not exist yet. A missing name is a new entry of the directory it
/// would be created in, so it can only meet a path that also creates an
/// entry there: on a case-insensitive volume two such names may be one.
/// File identity catches a hard link or a second spelling of one directory.
/// A dangling link, an unreadable entry, or a host without file identity is
/// never proof. Links an earlier step of the same invocation creates are the
/// caller's to account for.
pub fn source_mutation_disjoint(root: &AbsolutePath, written: &str, source: &str) -> bool {
    let (Some((written, written_missing)), Some((source, source_missing))) =
        (placed(root, written), placed(root, source))
    else {
        return false;
    };
    if let Some(written_suffix) = written_missing {
        // A new entry of `written` meets only a source created there too.
        // Distinct ASCII suffixes stay distinct on a case-folding filesystem;
        // case-only differences and non-ASCII names remain unproven.
        return source_missing.is_none_or(|source_suffix| {
            !same_entry(&written, &source)
                || cfg!(unix)
                    && written_suffix.to_str().is_some_and(str::is_ascii)
                    && source_suffix.to_str().is_some_and(str::is_ascii)
                    && !Path::new(&source_suffix.to_str().unwrap().to_ascii_lowercase())
                        .starts_with(written_suffix.to_str().unwrap().to_ascii_lowercase())
        });
    }
    !source.starts_with(&written)
        && source
            .ancestors()
            .all(|ancestor| !same_entry(&written, ancestor))
}

/// The canonical identity of the nearest existing entry on `requested`, and
/// the names beneath it that do not exist yet. A `..` beneath a missing name
/// is never placed: it resolves only once that name exists.
fn placed(
    root: &AbsolutePath,
    requested: &str,
) -> Option<(std::path::PathBuf, Option<std::path::PathBuf>)> {
    let requested = Path::new(requested);
    let requested = if requested.is_absolute() {
        requested.to_path_buf()
    } else {
        Path::new(root.as_str()).join(requested)
    };
    let mut existing = requested.as_path();
    loop {
        match fs::canonicalize(existing) {
            Ok(canonical) => {
                let missing = requested.strip_prefix(existing).ok()?;
                if missing
                    .components()
                    .any(|part| !matches!(part, std::path::Component::Normal(_)))
                {
                    return None;
                }
                return Some((
                    canonical,
                    (!missing.as_os_str().is_empty()).then(|| missing.to_path_buf()),
                ));
            }
            // A dangling link names a target this placement cannot see.
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    && fs::symlink_metadata(existing).is_err() =>
            {
                existing = existing.parent()?;
            }
            Err(_) => return None,
        }
    }
}

/// Whether two existing paths are one entry, by file identity.
#[cfg(unix)]
fn same_entry(left: &Path, right: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (fs::metadata(left), fs::metadata(right)) {
        (Ok(left), Ok(right)) => left.dev() == right.dev() && left.ino() == right.ino(),
        _ => true,
    }
}

/// Without file identity no two paths are proven distinct.
#[cfg(not(unix))]
fn same_entry(_left: &Path, _right: &Path) -> bool {
    true
}

fn unavailable(error: ObservationFailure) -> SourceFileUnavailable {
    match error {
        ObservationFailure::NotFound => SourceFileUnavailable::Missing,
        ObservationFailure::PermissionDenied => SourceFileUnavailable::Denied,
        ObservationFailure::InvalidPath | ObservationFailure::NonUnicode => {
            SourceFileUnavailable::Ambiguous
        }
        ObservationFailure::Timeout | ObservationFailure::Unavailable => {
            SourceFileUnavailable::Unavailable
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cwd(dir: &std::path::Path) -> AbsolutePath {
        absolute_from_path(&fs::canonicalize(dir).unwrap()).unwrap()
    }

    #[test]
    fn a_demanded_file_reads_its_current_bytes_and_a_missing_one_stays_explicit() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("cleanup.py"), b"import shutil\n").unwrap();
        let root = cwd(dir.path());
        let observed =
            observe_source_file(&root, "cleanup.py", 1024, SourceAdmission::WithinRoot).unwrap();
        assert_eq!(observed.bytes, b"import shutil\n");
        assert!(observed.path.as_str().ends_with("cleanup.py"));
        assert_eq!(
            observe_source_file(&root, "absent.py", 1024, SourceAdmission::WithinRoot)
                .err()
                .unwrap(),
            SourceFileUnavailable::Missing
        );
        assert_eq!(
            observe_source_file(&root, ".", 1024, SourceAdmission::WithinRoot)
                .err()
                .unwrap(),
            SourceFileUnavailable::NotAFile
        );
        fs::write(dir.path().join("big.py"), b"0123456789").unwrap();
        assert_eq!(
            observe_source_file(&root, "big.py", 4, SourceAdmission::WithinRoot)
                .err()
                .unwrap(),
            SourceFileUnavailable::TooLarge
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_source_reports_its_canonical_identity_and_extra_links_stay_ambiguous() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("helper.py"), b"import os\n").unwrap();
        std::os::unix::fs::symlink(dir.path().join("helper.py"), dir.path().join("link.py"))
            .unwrap();
        let root = cwd(dir.path());
        let observed =
            observe_source_file(&root, "link.py", 1024, SourceAdmission::WithinRoot).unwrap();
        assert_eq!(observed.bytes, b"import os\n");
        assert!(observed.path.as_str().ends_with("helper.py"));
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret.py"), b"token\n").unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("secret.py"),
            dir.path().join("escape.py"),
        )
        .unwrap();
        assert_eq!(
            observe_source_file(&root, "escape.py", 1024, SourceAdmission::WithinRoot)
                .err()
                .unwrap(),
            SourceFileUnavailable::Escaped
        );
        // A launched script is read wherever it lives, under every other check.
        let launched =
            observe_source_file(&root, "escape.py", 1024, SourceAdmission::LaunchedScript).unwrap();
        assert_eq!(launched.bytes, b"token\n");
        assert!(launched.path.as_str().ends_with("secret.py"));
        assert_eq!(
            observe_source_file(&root, "escape.py", 4, SourceAdmission::LaunchedScript)
                .err()
                .unwrap(),
            SourceFileUnavailable::TooLarge
        );
        fs::hard_link(dir.path().join("helper.py"), dir.path().join("hard.py")).unwrap();
        assert_eq!(
            observe_source_file(&root, "helper.py", 1024, SourceAdmission::WithinRoot)
                .err()
                .unwrap(),
            SourceFileUnavailable::Ambiguous
        );
        assert_eq!(
            observe_source_file(&root, "helper.py", 1024, SourceAdmission::LaunchedScript)
                .err()
                .unwrap(),
            SourceFileUnavailable::Ambiguous
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_listed_directory_serves_sorted_entry_names_only_inside_the_root() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("variables.tf"), b"variable \"a\" {}\n").unwrap();
        fs::write(dir.path().join("main.tf"), b"resource \"t\" \"n\" {}\n").unwrap();
        fs::create_dir(dir.path().join("modules")).unwrap();
        fs::write(dir.path().join("modules/nested.tf"), b"# nested\n").unwrap();
        let root = cwd(dir.path());
        let entries = observe_source_directory(&root, ".").unwrap();
        let names = entries
            .iter()
            .map(|entry| {
                entry
                    .as_str()
                    .strip_prefix(root.as_str())
                    .unwrap()
                    .to_owned()
            })
            .collect::<Vec<_>>();
        // Sorted direct entries, with the nested file left to its own demand.
        assert_eq!(names, ["/main.tf", "/modules", "/variables.tf"]);
        assert_eq!(
            observe_source_directory(&root, "main.tf").err().unwrap(),
            SourceFileUnavailable::NotAFile
        );
        assert_eq!(
            observe_source_directory(&root, "absent").err().unwrap(),
            SourceFileUnavailable::Missing
        );
        // A link out of the root lists nothing, and neither does the install
        // root the one admitted registry file sits in.
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join(CARGO_INSTALL_REGISTRY), b"{}").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("escape")).unwrap();
        for path in [dir.path().join("escape"), outside.path().to_path_buf()] {
            assert_eq!(
                observe_source_directory(&root, path.to_str().unwrap())
                    .err()
                    .unwrap(),
                SourceFileUnavailable::Escaped
            );
        }
    }

    #[test]
    fn a_directory_wider_than_the_bound_stays_unproven() {
        let dir = tempfile::tempdir().unwrap();
        for index in 0..=DIRECTORY_ENTRY_LIMIT {
            fs::write(dir.path().join(format!("f{index}.tf")), b"").unwrap();
        }
        assert_eq!(
            observe_source_directory(&cwd(dir.path()), ".")
                .err()
                .unwrap(),
            SourceFileUnavailable::TooLarge
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_change_is_disjoint_from_a_source_only_when_the_host_proves_it() {
        let dir = tempfile::tempdir().unwrap();
        let root = cwd(dir.path());
        let base = Path::new(root.as_str());
        fs::create_dir_all(base.join("cargo/bin")).unwrap();
        fs::write(base.join(format!("cargo/{CARGO_INSTALL_REGISTRY}")), b"{}").unwrap();
        fs::write(base.join("launcher"), b"").unwrap();
        std::os::unix::fs::symlink(base.join("cargo"), base.join("alias")).unwrap();
        std::os::unix::fs::symlink(base.join("absent"), base.join("dangling")).unwrap();
        let registry = format!("{}/cargo/{CARGO_INSTALL_REGISTRY}", root.as_str());
        let disjoint = |written: &str| source_mutation_disjoint(&root, written, &registry);

        // An unrelated file, existing or not, cannot reach the registry.
        assert!(disjoint("launcher"));
        assert!(disjoint("tmp/never-created"));
        assert!(disjoint("cargo/bin"));
        // The registry itself, a directory holding it, or either reached
        // through a link, can.
        assert!(!disjoint(&registry));
        assert!(!disjoint("cargo"));
        assert!(!disjoint("alias"));
        assert!(!disjoint(&format!("alias/{CARGO_INSTALL_REGISTRY}")));
        // A dangling link, or `..` beneath a missing name, places nothing.
        assert!(!disjoint("dangling/file"));
        assert!(!disjoint("absent/../cargo"));
        // Two names created in one directory may be one name on a
        // case-insensitive volume, so neither is proven apart.
        assert!(!source_mutation_disjoint(&root, "new.sh", "NEW.sh"));
        assert!(source_mutation_disjoint(&root, "new.sh", "other.sh"));
        assert!(source_mutation_disjoint(
            &root,
            "first/run.sh",
            "second/run.sh"
        ));
        assert!(!source_mutation_disjoint(&root, "first", "first/run.sh"));
        assert!(source_mutation_disjoint(&root, "new.sh", "cargo/new.sh"));
    }

    #[test]
    fn named_runtime_records_are_admitted_outside_the_root() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("in.py"), b"import os\n").unwrap();
        let root = cwd(dir.path());
        let install_root = tempfile::tempdir().unwrap();
        fs::write(
            install_root.path().join(CARGO_INSTALL_REGISTRY),
            b"{\"installs\":{}}",
        )
        .unwrap();
        fs::write(install_root.path().join("credentials.toml"), b"token\n").unwrap();
        let registry = install_root.path().join(CARGO_INSTALL_REGISTRY);
        let observed = observe_source_file(
            &root,
            registry.to_str().unwrap(),
            1024,
            SourceAdmission::WithinRoot,
        )
        .unwrap();
        assert_eq!(observed.bytes, b"{\"installs\":{}}");
        for name in [".gitconfig", "git/config", "go/env"] {
            let path = install_root.path().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, b"[alias]\n x = !echo ok\n").unwrap();
            assert!(
                observe_source_file(
                    &root,
                    path.to_str().unwrap(),
                    1024,
                    SourceAdmission::WithinRoot
                )
                .is_ok()
            );
        }
        let neighbour = install_root.path().join("credentials.toml");
        assert_eq!(
            observe_source_file(
                &root,
                neighbour.to_str().unwrap(),
                1024,
                SourceAdmission::WithinRoot
            )
            .err()
            .unwrap(),
            SourceFileUnavailable::Escaped
        );
    }
}
