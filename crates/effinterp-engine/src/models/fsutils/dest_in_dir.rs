use effinterp_proto::{PathPlatform, ResourceExpr};

use crate::models::args::basename;
use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};

/// Destination for an operand placed *into* a directory: `dir/basename(op)`
/// when both are literal, `dir/basename(pattern)` when the operand is a glob,
/// a symbolic join otherwise.
///
/// A glob operand is a selection, and each member lands in the directory under
/// its own basename, so the member-wise destination is the directory joined
/// with the glob's last component: `mv /* /tmp` writes `/tmp/*`, which keeps
/// the selection a pattern instead of naming a literal `*` entry.
pub(crate) fn dest_in_dir(
    dir: &Word,
    operand: &Word,
    cwd: Option<ResourceExpr>,
    platform: PathPlatform,
) -> ResourceExpr {
    match (dir.as_literal(), operand.as_literal()) {
        (Some(dir_text), Some(op_text)) => {
            let joined = format!(
                "{}/{}",
                dir_text.trim_end_matches('/'),
                // These operands copy directory contents into the destination.
                if op_text.ends_with('/') || matches!(basename(op_text), "." | "..") {
                    ""
                } else {
                    basename(op_text)
                }
            );
            crate::paths::resolve_fs_word_with_cwd_on_platform(
                &Word::literal(joined),
                cwd,
                platform,
            )
        }
        (Some(dir_text), None) => match operand.parts.as_slice() {
            [WordPart::Glob(pattern)] => {
                let pattern = crate::paths::shell_glob_path(pattern, platform);
                resolve_fs_pattern_in_directory(dir_text, basename(&pattern), cwd, platform)
            }
            _ => unresolved_dest_in_dir(dir, cwd, platform),
        },
        _ => unresolved_dest_in_dir(dir, cwd, platform),
    }
}

/// Resolve a pattern created inside a literal directory.
///
/// The directory is literal shell data, while `pattern` already carries glob
/// syntax. Escaping the directory before joining keeps metacharacters literal
/// and lets the shared Windows glob lowering turn its path separators into the
/// plan's forward-slash spelling.
pub(crate) fn resolve_fs_pattern_in_directory(
    directory: &str,
    pattern: &str,
    cwd: Option<ResourceExpr>,
    platform: PathPlatform,
) -> ResourceExpr {
    let directory = if platform == PathPlatform::Windows {
        crate::paths::escape_fs_glob_path(directory.trim_end_matches(['/', '\\']))
    } else {
        directory.trim_end_matches('/').to_owned()
    };
    let pattern = crate::paths::shell_glob_path(pattern, platform);
    crate::paths::resolve_fs_word_with_cwd_on_platform(
        &Word::new(vec![WordPart::Glob(format!("{directory}/{pattern}"))]),
        cwd,
        platform,
    )
}

fn unresolved_dest_in_dir(
    dir: &Word,
    cwd: Option<ResourceExpr>,
    platform: PathPlatform,
) -> ResourceExpr {
    ResourceExpr::Join {
        parts: vec![
            crate::paths::resolve_fs_word_with_cwd_on_platform(dir, cwd, platform),
            unresolved_resource("filesystem"),
        ],
    }
}
