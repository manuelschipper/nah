//! `git ls-files`: the paths it prints, for a reader such as `xargs` that
//! takes them as operands.

use effinterp_proto::{ResourceExpr, ResourceIdentity};

use crate::builder::PlanBuilder;
use crate::word::{Word, WordPart};

use super::SubCtx;

/// Records what `git ls-files` prints when it runs in the shell's own
/// directory with no pathspec: paths of files below that directory, one per
/// line (NUL-terminated under `-z`), relative to it, never `..` nor inside
/// `.git`. Only the listing modes and filters are taken; an option that adds
/// a prefix or prints from the repository root (`-s`, `-t`, `--full-name`)
/// leaves the output unknown. Without `-z`, Git may quote a name and xargs
/// cuts one at a blank, so the host must list no such name below the
/// directory.
pub(super) fn record_ls_files_printed_paths(builder: &mut PlanBuilder, s: &SubCtx) {
    let Some(options) = s
        .rest
        .iter()
        .map(Word::as_literal)
        .collect::<Option<Vec<_>>>()
    else {
        return;
    };
    if s.sub_index != 1
        || !options.iter().all(|option| {
            matches!(
                *option,
                "-c" | "--cached"
                    | "-o"
                    | "--others"
                    | "-m"
                    | "--modified"
                    | "-d"
                    | "--deleted"
                    | "-i"
                    | "--ignored"
                    | "--exclude-standard"
                    | "--directory"
                    | "--no-empty-directory"
                    | "-z"
            )
        })
    {
        return;
    }
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = s.ctx.resolve_fs_word(&Word::literal("."))
    else {
        return;
    };
    let nul = options.contains(&"-z");
    if !nul
        && !crate::models::listed_names_survive_splitting(
            builder,
            s.model_node,
            &path,
            None,
            false,
            true,
        )
    {
        return;
    }
    builder.record_stdout_paths(crate::models::PrintedPaths {
        paths: paths_below_outside_git_dir(),
        delimiter: if nul {
            crate::models::PrintedPathDelimiter::Nul
        } else {
            crate::models::PrintedPathDelimiter::Newline
        },
        condition: None,
        under: None,
        filtered: false,
    });
}

/// One operand that may be any path below a directory but its `.git` and
/// what that holds: each entry other than `.git` (`*` and the dot entries
/// `.[!.g]*`, `..?*`, `.[g]`, `.g[!i]*`, `.g[i]`, `.gi[!t]*`, `.git?*`) and
/// everything below it.
fn paths_below_outside_git_dir() -> Vec<Word> {
    vec![Word::new(vec![WordPart::Union(
        [
            "*", ".[!.g]*", "..?*", ".[g]", ".g[!i]*", ".g[i]", ".gi[!t]*", ".git?*",
        ]
        .into_iter()
        .flat_map(|entry| [entry.to_owned(), format!("{entry}/**")])
        .map(|glob| Word::new(vec![WordPart::Glob(glob)]))
        .collect(),
    )])]
}
