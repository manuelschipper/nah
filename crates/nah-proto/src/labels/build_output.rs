//! Names the directories and files build tools regenerate.

/// Whether a directory path's last component is one a build tool, package
/// manager or test runner creates and refills: dependencies, compiled output
/// and caches. Such a directory is taken to hold nothing its tool cannot
/// produce again; any other name says nothing about what it holds.
pub fn build_output_directory(path: &str) -> bool {
    const NAMES: &[&str] = &[
        ".angular",
        ".build",
        ".cache",
        ".eggs",
        ".gradle",
        ".mypy_cache",
        ".next",
        ".nuxt",
        ".nyc_output",
        ".parcel-cache",
        ".pytest_cache",
        ".ruff_cache",
        ".svelte-kit",
        ".tox",
        ".turbo",
        ".venv",
        "__pycache__",
        "build",
        "coverage",
        "dist",
        "htmlcov",
        "node_modules",
        "out",
        "target",
        "venv",
    ];
    let name = path
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default();
    NAMES.contains(&name) || name.ends_with(".egg-info")
}

/// The nearest folder at or above `path` whose last component
/// [`build_output_directory`] recognizes: the folder whose tool rebuilds
/// everything at or below `path`. None when no component of the path names
/// build output.
pub fn build_output_ancestor(path: &str, platform: crate::ctx::Platform) -> Option<&str> {
    std::iter::successors(Some(path), |path| {
        path.rsplit_once(|c| c == '/' || c == '\\' && platform == crate::ctx::Platform::Windows)
            .map(|(parent, _)| parent)
    })
    .find(|path| build_output_directory(path))
}

const REBUILDABLE_FOLDERS: &[&str] = &[
    "node_modules",
    ".venv",
    "venv",
    "target",
    "build",
    "dist",
    ".next",
    "__pycache__",
    ".gradle",
    ".tox",
    "coverage",
    ".cache",
];

/// Whether a Git work tree directory's last component names build output.
pub fn git_build_output_directory(path: &str) -> bool {
    let name = path
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default();
    REBUILDABLE_FOLDERS.contains(&name) || matches!(name, "out" | "Pods" | "DerivedData")
}

/// Whether the resolved directory has a rebuildable name recognized by the
/// outside-project delete rule.
pub fn rebuildable_delete_directory(path: &str, platform: crate::ctx::Platform) -> bool {
    let name = path
        .rsplit(|c| c == '/' || c == '\\' && platform == crate::ctx::Platform::Windows)
        .next()
        .unwrap_or_default();
    REBUILDABLE_FOLDERS.contains(&name) || name == ".nuxt"
}

/// Whether a path's last component is `__pycache__`, the folder in which
/// Python keeps the bytecode it compiles from the sources beside it (PEP
/// 3147). The interpreter writes it again on the next import and ignores a
/// cached file whose source is gone, so deleting it loses nothing. A pattern
/// qualifies only when its last component is that literal name, so it selects
/// nothing else.
pub fn bytecode_cache_directory(path: &str) -> bool {
    path.rsplit(['/', '\\']).next() == Some("__pycache__")
}

/// Whether a file path's name is one a tool writes as a by-product and
/// writes again when it next runs: compiled objects, logs, caches and desktop
/// metadata. Any other ignored file may be local state nothing regenerates,
/// such as configuration, a development database, or what an editor or
/// `patch` leaves to recover work from (a swap file, `.orig`, `.rej`).
pub fn build_output_file(path: &str) -> bool {
    const NAMES: &[&str] = &[
        ".DS_Store",
        ".coverage",
        ".eslintcache",
        ".stylelintcache",
        "Thumbs.db",
        "npm-debug.log",
        "yarn-error.log",
    ];
    const EXTENSIONS: &[&str] = &[
        "a",
        "class",
        "d",
        "dylib",
        "log",
        "o",
        "obj",
        "pyc",
        "pyo",
        "rlib",
        "so",
        "tsbuildinfo",
    ];
    let name = path.rsplit(['/', '\\']).next().unwrap_or_default();
    NAMES.contains(&name)
        || name
            .rsplit_once('.')
            .is_some_and(|(stem, extension)| !stem.is_empty() && EXTENSIONS.contains(&extension))
}
