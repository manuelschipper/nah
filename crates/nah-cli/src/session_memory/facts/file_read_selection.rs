use nah_proto::effinterp_proto::{
    AttrValue, Effect, FsNarrowing, ResourceExpr, ResourceIdentity, ResourcePattern,
};
use serde::Serialize;

use super::World;

/// A read of the content of every file a folder walk or a glob selects,
/// rather than of one named file: `grep -r`, `tar`, `zip -r`, `cat dir/*`.
#[derive(Serialize)]
pub(in crate::session_memory) struct FileReadSelection {
    pub(in crate::session_memory) effect: usize,
    pub(in crate::session_memory) what: FileReadScope,
    /// Ripgrep-style `--glob` filters over each file's path below the folder;
    /// one starting with `!` leaves its matches out.
    pub(in crate::session_memory) search_globs: Vec<String>,
    /// Entries whose name starts with `.` are skipped.
    pub(in crate::session_memory) hidden_skipped: bool,
    /// Files git ignores are skipped.
    pub(in crate::session_memory) ignores_honoured: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::session_memory) enum FileReadScope {
    /// Every file below this folder.
    Below(String),
    /// Every file this glob matches, less what the producer left out.
    Glob(String, FsNarrowing),
}

/// The folder or glob a read takes the content of every selected file from;
/// `None` for a read of one file, a listing, or a search that prints only
/// names or counts.
pub(super) fn file_read_selection(
    index: usize,
    effect: &Effect,
    world: &dyn World,
) -> Option<FileReadSelection> {
    let attribute = |name: &str| effect.attributes.get(name);
    let flag = |name: &str| attribute(name) == Some(&AttrValue::Bool(true));
    let names_only = matches!(
        attribute("output_mode"),
        Some(AttrValue::String(mode)) if mode != "content"
    );
    if flag("metadata") || names_only {
        return None;
    }
    let what = match &effect.resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } if flag("recursive") => FileReadScope::Below(world.canonical(path)),
        ResourceExpr::Pattern {
            pattern: ResourcePattern::FsPath { glob, narrowing },
        } => FileReadScope::Glob(glob.clone(), narrowing.clone()),
        _ => return None,
    };
    let search_globs = match attribute("search_globs") {
        Some(AttrValue::List(globs)) => globs
            .iter()
            .filter_map(|glob| match glob {
                AttrValue::String(glob) => Some(glob.clone()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    Some(FileReadSelection {
        effect: index,
        what,
        search_globs,
        hidden_skipped: flag("hidden_entries_skipped"),
        ignores_honoured: flag("ignore_files_honoured"),
    })
}
