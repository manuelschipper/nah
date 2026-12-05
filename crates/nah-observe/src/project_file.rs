//! Finds a `.nah/project.toml`, the file earlier nah releases read to turn on
//! rules for one project. Its contents are read only to explain the upgrade,
//! never to decide a call.

use std::path::{Path, PathBuf};

/// The project file under `project_root`, where one exists.
pub fn ignored_project_file(project_root: &Path) -> Option<PathBuf> {
    let path = project_root.join(".nah").join("project.toml");
    std::fs::symlink_metadata(&path).is_ok().then_some(path)
}

/// Reads a legacy project declaration for the one-time upgrade notice only.
/// Apply the same 16 KiB limit and regular-file requirement as Nah 1.x.
/// The caller runs this within an observation deadline.
pub fn read_ignored_project_file(path: &Path) -> Option<Vec<u8>> {
    if crate::io_paths::has_reparse_ancestor(path).ok()?
        || !std::fs::symlink_metadata(path).ok()?.file_type().is_file()
    {
        return None;
    }
    crate::io_paths::read_regular_file(path, 16 * 1024).ok()
}
