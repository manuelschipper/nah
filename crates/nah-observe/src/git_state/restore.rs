use super::git_subprocess::RepositoryGit;
use super::working_copies::{unproven_by_index, working_copies_match, working_copy_groups_match};
use super::{GIT_STATE_OUTPUT_MAX_BYTES, GitRun, INDEX_MAX_BYTES};
use crate::io_paths::{absolute_from_path, canonical_absolute, dataless, host_platform};
use crate::roots::GitWait;
use nah_proto::observation::{
    GitRestoreSource, GitUnmergedSpaces, ObservationFailure, Observed, PathKind,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// A printed name becomes a checkout pathspec. Prove that Git prints and
/// the consumer passes it as one ordinary word, and that no merged entry
/// overlaps it even on a case-insensitive filesystem. Read the full index
/// so a directory/file conflict cannot hide an ordinary ancestor or child.
pub(super) fn unmerged_listing_selects_conflicts(
    listed: &[u8],
    directory: &str,
    top: &str,
    relative: bool,
    spaces: GitUnmergedSpaces,
    may_name_tree: bool,
) -> Result<bool, ObservationFailure> {
    let directory =
        canonical_absolute(Path::new(directory)).map_err(|_| ObservationFailure::Unavailable)?;
    let prefix = Path::new(directory.as_str())
        .strip_prefix(top)
        .map_err(|_| ObservationFailure::Unavailable)?;
    let prefix = prefix.to_str().ok_or(ObservationFailure::Unavailable)?;
    if !prefix.is_empty() && !relative {
        return Ok(false);
    }
    let mut ordinary = BTreeSet::new();
    let mut unmerged = BTreeSet::new();
    if !listed.is_empty() && listed.last() != Some(&0) {
        return Err(ObservationFailure::Unavailable);
    }
    for entry in listed
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        let Some(tab) = entry.iter().position(|byte| *byte == b'\t') else {
            return Err(ObservationFailure::Unavailable);
        };
        let path = &entry[tab + 1..];
        if !path.is_ascii() {
            return Ok(false);
        }
        let path = String::from_utf8_lossy(path);
        let stage = entry[..tab].rsplit(|byte| *byte == b' ').next();
        match stage {
            Some(b"0") => {
                ordinary.insert(path.to_ascii_lowercase());
            }
            Some(b"1" | b"2" | b"3") => {
                let Ok(name) = Path::new(path.as_ref()).strip_prefix(prefix) else {
                    continue;
                };
                let name = name.to_str().ok_or(ObservationFailure::Unavailable)?;
                if name.is_empty()
                    || name.starts_with('-')
                    || spaces == GitUnmergedSpaces::Joined && name.contains("  ")
                    || cfg!(windows) && name.contains('~')
                    || !name.bytes().all(|byte| {
                        // Git quotes double quotes, backslashes and control
                        // bytes in line output. xargs can also eat single
                        // quotes. Git reads wildcards and colon magic again
                        // as pathspec syntax at the checkout.
                        byte.is_ascii_graphic()
                            && !matches!(byte, b'"' | b'\'' | b'\\' | b'*' | b'?' | b'[' | b':')
                            || spaces != GitUnmergedSpaces::Split && byte == b' '
                    })
                    || name.split('/').any(|part| {
                        matches!(part, "" | "." | "..")
                            || part.trim() != part
                            || cfg!(windows) && part.ends_with('.')
                    })
                {
                    return Ok(false);
                }
                // With no `--`, a first name that resolves to a tree can
                // become the source. Git rejects this ambiguity when the
                // name also exists in the working tree.
                if may_name_tree
                    && fs::symlink_metadata(Path::new(top).join(path.as_ref())).is_err()
                {
                    return Ok(false);
                }
                unmerged.insert(path.to_ascii_lowercase());
            }
            _ => return Err(ObservationFailure::Unavailable),
        }
    }
    Ok(unmerged.iter().all(|path| {
        let child_prefix = format!("{path}/");
        let mut parents = path.match_indices('/').map(|(index, _)| &path[..index]);
        !ordinary.contains(path)
            && !ordinary
                .range(child_prefix.clone()..)
                .next()
                .is_some_and(|entry| entry.starts_with(&child_prefix))
            && !parents.any(|parent| ordinary.contains(parent))
    }))
}

/// The index entries a restore can compare without ambiguity in their names or modes.
fn restore_entries(
    listed: &[u8],
    source: &GitRestoreSource,
) -> Result<Option<Vec<super::working_copies::WorkingCopyEntry>>, ObservationFailure> {
    // Each name a path takes on a filesystem that folds case, and the
    // spelling it has there: a file and the folders above it.
    let mut spellings = std::collections::BTreeMap::<String, String>::new();
    let mut entries = Vec::new();
    for entry in listed
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        // `H <mode> <object> <stage>\t<path>`.
        let Some(tab) = entry.iter().position(|byte| *byte == b'\t') else {
            return Err(ObservationFailure::Unavailable);
        };
        let (fields, path) = (&entry[..tab], &entry[tab + 1..]);
        let fields = fields.split(|byte| *byte == b' ').collect::<Vec<_>>();
        let ordinary = matches!(
            &fields[..],
            [b"H", b"100644" | b"100755" | b"120000", _, b"0"]
        );
        let conflict = *source == GitRestoreSource::IndexWithConflictSide
            && matches!(&fields[..], [_, _, _, b"1" | b"2" | b"3"]);
        if !(ordinary || conflict) || !path.is_ascii() {
            return Ok(None);
        }
        let spelling = String::from_utf8_lossy(path);
        let mut prefix = spelling.as_ref();
        loop {
            if spellings
                .insert(prefix.to_ascii_lowercase(), prefix.to_owned())
                .is_some_and(|seen| seen != prefix)
            {
                return Ok(None);
            }
            match prefix.rsplit_once('/') {
                Some((parent, _)) => prefix = parent,
                None => break,
            }
        }
        if conflict {
            continue;
        }
        entries.push((
            fields[1] == b"120000",
            fields[1] == b"100755",
            String::from_utf8_lossy(fields[2]).into_owned(),
            spelling.into_owned(),
        ));
    }
    Ok(Some(entries))
}

/// The paths whose attributes can convert bytes on the way to the working tree.
fn converting_paths(
    paths: &[u8],
    global: &[&str],
    git: &RepositoryGit<'_>,
    top: &str,
    wait: GitWait,
    include_diff: bool,
) -> Result<BTreeSet<Vec<u8>>, ObservationFailure> {
    let mut args = global.to_vec();
    args.extend([
        "check-attr",
        "-z",
        "--stdin",
        "text",
        "eol",
        "crlf",
        "working-tree-encoding",
        "filter",
        "ident",
    ]);
    if include_diff {
        args.push("diff");
    }
    let (Some(0), reported) = git.run(top, &args, INDEX_MAX_BYTES, wait, paths)? else {
        return Err(ObservationFailure::Unavailable);
    };
    // `<path>\0<attribute>\0<value>\0` for each path and attribute.
    let fields = reported.split(|byte| *byte == 0).collect::<Vec<_>>();
    Ok(fields
        .chunks_exact(3)
        .filter(|triple| !matches!(triple[2], b"unspecified" | b"unset"))
        .map(|triple| triple[0].to_vec())
        .collect())
}

/// Even without attributes, core.autocrlf can convert bytes.
fn autocrlf_disabled(
    git: &RepositoryGit<'_>,
    directory: &str,
    wait: GitWait,
) -> Result<bool, ObservationFailure> {
    Ok(
        match git.run(
            directory,
            &["config", "--type=bool", "--get", "core.autocrlf"],
            GIT_STATE_OUTPUT_MAX_BYTES,
            wait,
            &[],
        )? {
            (Some(1), _) => true,
            (Some(0), value) => value.trim_ascii() == b"false",
            _ => false,
        },
    )
}

/// Judge the working-tree part of several independent HEAD restores with one
/// attribute listing and one ordinary-file hash run. Each selection keeps its
/// own index spelling, mode and content checks.
pub(super) fn head_working_copies_match(
    listings: &[Vec<u8>],
    global: &[&str],
    git: &RepositoryGit<'_>,
    top: &str,
    wait: GitWait,
) -> Result<Vec<bool>, ObservationFailure> {
    let source = GitRestoreSource::Tree("HEAD".into());
    let mut groups = listings
        .iter()
        .map(|listed| restore_entries(listed, &source))
        .collect::<Result<Vec<_>, _>>()?;
    let paths = groups
        .iter()
        .flatten()
        .flatten()
        .flat_map(|(_, _, _, path)| path.bytes().chain([0]))
        .collect::<Vec<_>>();
    if !paths.is_empty() {
        let converting = converting_paths(&paths, global, git, top, wait, false)?;
        let autocrlf_disabled = autocrlf_disabled(git, top, wait)?;
        for group in &mut groups {
            if group.as_ref().is_some_and(|entries| {
                !entries.is_empty()
                    && (!autocrlf_disabled
                        || entries
                            .iter()
                            .any(|(_, _, _, path)| converting.contains(path.as_bytes())))
            }) {
                *group = None;
            }
        }
    }
    let entries = groups
        .iter()
        .map(|group| group.as_deref().unwrap_or_default())
        .collect::<Vec<_>>();
    let matches = working_copy_groups_match(&entries, global, git, top, wait)?;
    Ok(groups
        .iter()
        .zip(matches)
        .map(|(group, matches)| group.is_some() && matches)
        .collect())
}

/// Resolve the tree a revision names before using it in a comparison.
pub(super) fn tree_revision(
    git: &RepositoryGit<'_>,
    directory: &str,
    revision: &str,
    wait: GitWait,
) -> Result<String, ObservationFailure> {
    let spec = format!("{revision}^{{tree}}");
    match git.run(
        directory,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            &spec,
        ],
        GIT_STATE_OUTPUT_MAX_BYTES,
        wait,
        &[],
    )? {
        (Some(0), output) => String::from_utf8(output)
            .ok()
            .map(|tree| tree.trim_end().to_owned())
            .filter(|tree| !tree.is_empty() && tree.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .ok_or(ObservationFailure::Unavailable),
        _ => Err(ObservationFailure::Unavailable),
    }
}

/// Whether a copy from `source` into what `run` limits Git to changes
/// nothing: every ordinary index entry there is a plain file or symlink that
/// the index does not hide from comparison (assume-unchanged, skip-worktree)
/// and whose path no other entry could share on a case-folding or
/// normalizing filesystem, Git converts no bytes of it on the way to the
/// working tree, its working copy holds its bytes (`working_copies_match`),
/// and, for a tree, the index equals that tree, or equals `HEAD` while no
/// file the tree adds lands on an untracked one. Unmerged entries count only
/// when the command does not explicitly choose a side. Any doubt answers `false`.
/// `global` holds the options
/// `run` gives Git before its command, in `directory`; `top` is the top
/// level, from which the listed paths are named and their files read.
#[allow(clippy::too_many_arguments)]
pub(super) fn restores_nothing(
    listed: &[u8],
    run: &GitRun<'_>,
    global: &[&str],
    source: &GitRestoreSource,
    git: &RepositoryGit<'_>,
    directory: &str,
    top: &str,
    wait: GitWait,
    after_stash_clean: bool,
) -> Result<bool, ObservationFailure> {
    let Some(entries) = restore_entries(listed, source)? else {
        return Ok(false);
    };
    let mut paths = entries
        .iter()
        .flat_map(|(_, _, _, path)| path.bytes().chain([0]))
        .collect::<Vec<_>>();
    let saving = matches!(
        source,
        GitRestoreSource::StashContents { .. } | GitRestoreSource::IndexAfterPatch { .. }
    );
    let mut patch = None;
    if let GitRestoreSource::IndexAfterPatch { destination, .. } = source {
        let top_path = Path::new(top);
        let cwd = absolute_from_path(top_path)?;
        let Observed::Ok { value } = crate::path_facts::observe_path(&cwd, destination) else {
            return Ok(false);
        };
        let Some(real) = value.realpath() else {
            return Ok(false);
        };
        if value.kind() != PathKind::Missing {
            return Ok(false);
        }
        if let Ok(relative) = Path::new(real.as_str()).strip_prefix(top_path) {
            let relative = relative.to_str().ok_or(ObservationFailure::NonUnicode)?;
            if overlaps(relative, ".git")
                || entries
                    .iter()
                    .any(|(_, _, _, name)| overlaps(name, relative))
            {
                return Ok(false);
            }
            patch = Some(relative.replace(std::path::MAIN_SEPARATOR, "/"));
        } else if overlaps(top, real.as_str()) {
            return Ok(false);
        }
    }
    let mut saved_untracked = BTreeSet::new();
    if let GitRestoreSource::StashContents {
        include_untracked: true,
        landing,
        ..
    } = source
        && (landing.is_some() || after_stash_clean)
    {
        let (Some(0), untracked) = run(
            &["ls-files", "--others", "--exclude-standard", "-z"],
            INDEX_MAX_BYTES,
        )?
        else {
            return Err(ObservationFailure::Unavailable);
        };
        let untracked =
            std::str::from_utf8(&untracked).map_err(|_| ObservationFailure::NonUnicode)?;
        for path in untracked.split_terminator('\0') {
            let entry = Path::new(top).join(path);
            if fs::symlink_metadata(&entry)
                .is_ok_and(|meta| !dataless(&entry, &meta) && (meta.is_file() || meta.is_symlink()))
            {
                paths.extend(path.bytes().chain([0]));
                saved_untracked.insert(path.to_owned());
            } else if after_stash_clean {
                return Ok(false);
            }
        }
    }
    if !paths.is_empty()
        && (!converting_paths(
            &paths,
            global,
            git,
            top,
            wait,
            matches!(source, GitRestoreSource::IndexAfterPatch { .. }),
        )?
        .is_empty()
            || !autocrlf_disabled(git, directory, wait)?)
    {
        return Ok(false);
    }
    if saving {
        if !tracked_changes_visible(run, source, git, top, wait)? {
            return Ok(false);
        }
    } else if !working_copies_match(&entries, global, git, top, wait)? {
        return Ok(false);
    }
    // `--quiet` exits 1 on a difference.
    let differs = |words: &[&str]| match run(words, GIT_STATE_OUTPUT_MAX_BYTES)? {
        (Some(0), _) => Ok(false),
        (Some(1), _) => Ok(true),
        _ => Err(ObservationFailure::Unavailable),
    };
    let (revision, transition_landings) = match source {
        GitRestoreSource::Tree(revision) => (revision.as_str(), None),
        GitRestoreSource::InvocationOutput => ("HEAD", None),
        GitRestoreSource::CleanHead { landings } => ("HEAD", Some(landings.as_slice())),
        GitRestoreSource::StashContents { landing, .. } => ("HEAD", Some(landing.as_slice())),
        GitRestoreSource::IndexAfterPatch {
            reset_target: Some(target),
            ..
        } => ("HEAD", Some(std::slice::from_ref(target))),
        _ => return Ok(true),
    };
    let tree = |revision: &str| tree_revision(git, directory, revision, wait);
    let stash_saves_index = matches!(source, GitRestoreSource::StashContents { .. });
    let source = tree(revision)?;
    let index_differs = |tree: &str| {
        differs(&[
            "diff-index",
            "--cached",
            "--quiet",
            "--ignore-submodules=none",
            tree,
        ])
    };
    if let Some(landings) = transition_landings {
        if !stash_saves_index && index_differs(&source)? {
            return Ok(false);
        }
        // The starting tree is clean or a successful stash restores it to
        // HEAD. Only paths the landing tree adds can cover other data.
        for landing in landings
            .iter()
            .filter(|landing| !matches!(landing.as_str(), "HEAD" | "@"))
        {
            let landing = tree(landing)?;
            let (Some(0), added) = run(
                &[
                    "diff-tree",
                    "-r",
                    "--name-only",
                    "-z",
                    "--diff-filter=A",
                    "--no-renames",
                    &source,
                    &landing,
                ],
                INDEX_MAX_BYTES,
            )?
            else {
                return Err(ObservationFailure::Unavailable);
            };
            if !no_new_path_collides(top, &added, &saved_untracked, patch.as_deref()) {
                return Ok(false);
            }
        }
        return Ok(true);
    }
    if !index_differs(&source)? {
        return Ok(true);
    }
    // A copy from another tree, such as a reset to an earlier commit, still
    // loses nothing where the index and working copies hold what `HEAD`
    // does, which its commit keeps, and no file the tree adds would land on
    // an untracked one: `diff-index` names an entry the tree has and the
    // index lacks as deleted.
    if index_differs(&tree("HEAD")?)? {
        return Ok(false);
    }
    let added = match run(
        &[
            "diff-index",
            "--cached",
            "--name-only",
            "-z",
            "--diff-filter=D",
            "--ignore-submodules=none",
            &source,
        ],
        INDEX_MAX_BYTES,
    )? {
        (Some(0), added) => added,
        _ => return Err(ObservationFailure::Unavailable),
    };
    Ok(added
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
        .all(|path| {
            fs::symlink_metadata(Path::new(top).join(String::from_utf8_lossy(path).as_ref()))
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        }))
}

pub(super) fn overlaps(first: &str, second: &str) -> bool {
    let platform = host_platform();
    // A case-only spelling can name the same entry on Unix as well.
    let first = first.to_lowercase();
    let second = second.to_lowercase();
    nah_proto::labels::lexically_contains(&first, &second, platform)
        || nah_proto::labels::lexically_contains(&second, &first, platform)
}

fn no_new_path_collides(
    top: &str,
    added: &[u8],
    saved_untracked: &BTreeSet<String>,
    patch: Option<&str>,
) -> bool {
    added
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
        .all(|path| {
            let Ok(path) = std::str::from_utf8(path) else {
                return false;
            };
            if patch.is_some_and(|patch| overlaps(path, patch)) {
                return false;
            }
            let entry = Path::new(top).join(path);
            (saved_untracked.contains(path)
                || fs::symlink_metadata(&entry)
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound))
                && entry
                    .ancestors()
                    .skip(1)
                    .take_while(|path| *path != Path::new(top))
                    .all(|parent| match fs::symlink_metadata(parent) {
                        Ok(metadata) => metadata.is_dir() && !dataless(parent, &metadata),
                        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
                    })
        })
}

/// Git's own comparison must see every working copy whose bytes or mode
/// differ from the index. A plain patch must also contain the changed bytes.
fn tracked_changes_visible(
    run: &GitRun<'_>,
    source: &GitRestoreSource,
    git: &RepositoryGit<'_>,
    top: &str,
    wait: GitWait,
) -> Result<bool, ObservationFailure> {
    let (Some(0), stats) = run(
        &[
            "diff-files",
            "--numstat",
            "-z",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
        ],
        INDEX_MAX_BYTES,
    )?
    else {
        return Err(ObservationFailure::Unavailable);
    };
    let mut names = BTreeSet::new();
    for stat in stats
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        let stat = std::str::from_utf8(stat).map_err(|_| ObservationFailure::NonUnicode)?;
        let mut fields = stat.splitn(3, '\t');
        let (Some(insertions), Some(deletions), Some(path)) =
            (fields.next(), fields.next(), fields.next())
        else {
            return Err(ObservationFailure::Unavailable);
        };
        if matches!(
            source,
            GitRestoreSource::IndexAfterPatch { binary: false, .. }
        ) && (insertions == "-" || deletions == "-")
        {
            return Ok(false);
        }
        let entry = Path::new(top).join(path);
        if !fs::symlink_metadata(&entry).map_or_else(
            |error| error.kind() == std::io::ErrorKind::NotFound,
            |meta| !dataless(&entry, &meta) && (meta.is_file() || meta.is_symlink()),
        ) {
            return Ok(false);
        }
        names.insert(path);
    }
    Ok(unproven_by_index(git, top, top, &[], &["--"], wait)?
        .iter()
        .all(|path| names.contains(path.as_str())))
}

/// Checks spelling for absolute literal restore pathspecs. A filesystem can
/// resolve a spelling that Git's byte-based comparison would miss.
pub(super) fn restore_pathspecs_spelled_as_listed(pathspecs: &[String], top_level: &Path) -> bool {
    pathspecs.iter().all(|pathspec| {
        match pathspec
            .strip_prefix(":(")
            .and_then(|magic| magic.split_once(')'))
        {
            Some((magic, path))
                if magic.split(',').any(|word| word == "literal")
                    && Path::new(path).is_absolute() =>
            {
                spelled_as_listed(top_level, Path::new(path))
            }
            _ => true,
        }
    })
}

/// Whether the absolute `path` lies in the work tree `top_level` with every
/// name below it spelled byte for byte as its folder lists it, up to the
/// first one that is missing. A path a filesystem reaches only through a
/// case-folded or Unicode-normalised spelling is not, nor one outside
/// `top_level`, nor one whose folders cannot be read.
pub fn spelled_as_listed(top_level: &Path, path: &Path) -> bool {
    let mut folder = std::path::PathBuf::new();
    for component in path.components() {
        let std::path::Component::Normal(name) = component else {
            folder.push(component);
            continue;
        };
        let inside = folder.starts_with(top_level);
        let entry = folder.join(name);
        match fs::symlink_metadata(&entry) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return inside,
            Err(_) => return false,
            Ok(_) => {}
        }
        if inside {
            let listed = fs::symlink_metadata(&folder)
                .ok()
                .filter(|metadata| !dataless(&folder, metadata))
                .and_then(|_| fs::read_dir(&folder).ok())
                .is_some_and(|entries| {
                    entries
                        .filter_map(Result::ok)
                        .any(|listed| listed.file_name() == name)
                });
            if !listed {
                return false;
            }
        }
        // Each folder is read as resolved, so a link above or inside the
        // work tree leads where the filesystem takes it.
        folder = match canonical_absolute(&entry) {
            Ok(resolved) => resolved.as_str().into(),
            Err(_) => return false,
        };
    }
    folder.starts_with(top_level)
}
