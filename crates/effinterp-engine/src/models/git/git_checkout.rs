//! `git checkout`, `git switch` and `git restore`: which options and pathspecs
//! were spelled, and the worktree paths they discard.

use effinterp_proto::AttrValue;

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::{FlagSpec, Scanned};
use crate::models::common::{Attrs, arg_node, attrs};
use crate::word::{Word, WordPart};

use super::git_options::{
    git_controls_known, git_effect_options, git_effective_flag, git_help_requested,
    git_operands_are_not_options, git_options_known, parsed_effective_flag,
};
use super::git_pathspec::{
    foreach_whole_tree, git_request_path, insert_selection, is_worktree_root_pathspec,
    matches_everything,
};
use super::git_repository::{discovers_from_worktree, root_uses_invocation_cwd, top_discovered};
use super::{SubCtx, git_argument_boundary, git_argument_rejection, request_attrs};

fn checkout_stage(option: &str) -> Option<&'static str> {
    match option {
        "--ours" | "-2" => Some("ours"),
        "--theirs" | "-3" => Some("theirs"),
        _ => None,
    }
}

fn insert_checkout_selection(
    request: &mut Attrs,
    stage: Option<&str>,
    selection: Option<(bool, Vec<String>)>,
    unmerged_listing: Option<(bool, String, u32)>,
) {
    if let Some(stage) = stage {
        request.insert("checkout_stage".into(), AttrValue::String(stage.into()));
        // An index stage and a source tree are incompatible. Keep both
        // selectors without treating the combination as a resolved source.
        if request.get("from_tree") == Some(&AttrValue::Bool(true)) {
            request.insert("options_unknown".into(), AttrValue::Bool(true));
        }
    }
    request.insert(
        "selection_complete".into(),
        AttrValue::Bool(selection.is_some()),
    );
    if let Some((whole_tree, paths)) = selection {
        insert_selection(request, whole_tree, &paths);
    } else {
        request.insert("scope".into(), AttrValue::String("selected".into()));
    }
    if let Some((relative, spaces, producer)) = unmerged_listing {
        request.insert(
            "unmerged_listing_relative".into(),
            AttrValue::Bool(relative),
        );
        request.insert("unmerged_listing_spaces".into(), AttrValue::String(spaces));
        request.insert(
            "unmerged_listing_start".into(),
            AttrValue::Int(producer.into()),
        );
    }
}

/// A complete restore or checkout selection that names the discovered top.
fn insert_selects_top(request: &mut Attrs, s: &SubCtx<'_>, paths: &[(u32, &Word)]) {
    if top_discovered(s)
        && paths
            .iter()
            .any(|(_, path)| is_worktree_root_pathspec(s, path))
    {
        request.insert("selects_top".into(), AttrValue::Bool(true));
    }
}

/// The path a checkout or restore pathspec discards. `find P … -exec git
/// checkout -- {} +` hands git P itself or entries below it, and a pathspec
/// naming P already discards everything below it, so P bounds what each
/// found path discards. P stands for the found paths only when it is a
/// relative path below the cwd, so that no found path can be the top of the
/// working tree: whether `find .` selects the root itself depends on its
/// predicates (`-type f` does not), which this bound cannot tell.
fn git_discard_selection_path(
    builder: &mut PlanBuilder,
    s: &SubCtx<'_>,
    path: &Word,
) -> Option<String> {
    if let [WordPart::Union(alternatives)] = path.parts.as_slice()
        && let [root, descendants] = alternatives.as_slice()
        && let [WordPart::Glob(pattern)] = descendants.parts.as_slice()
    {
        let below_cwd = root.as_literal().is_some_and(|text| {
            !text.starts_with('/')
                && text.split('/').all(|part| part != "..")
                && text.split('/').any(|part| !matches!(part, "" | "."))
        });
        if !below_cwd {
            return None;
        }
        let root = git_request_path(s, root)?;
        return (*pattern == format!("{}/**", crate::paths::escape_fs_glob_path(&root)))
            .then_some(root);
    }
    // find also hands the entries its tests select as one glob per shape,
    // below the directory before the glob's first wildcard. That directory
    // bounds them when it lies below the cwd, for the same reason.
    if let [WordPart::Glob(pattern)] = path.parts.as_slice() {
        let first = pattern.find(['*', '?', '[', '\\'])?;
        let bound = &pattern[..pattern[..first].rfind('/')?];
        let cwd = s.cwd.as_deref()?;
        let below_cwd = bound
            .strip_prefix(cwd.trim_end_matches('/'))
            .is_some_and(|rest| rest.len() > 1 && rest.starts_with('/'));
        return below_cwd.then(|| bound.to_owned());
    }
    match matches_everything(s, path) {
        Some(true) => return git_request_path(s, &Word::literal(".")),
        None => {
            // A pathspec mode the model cannot read may leave the pattern
            // matching everything, so the whole selection is planned.
            git_argument_boundary(builder, s, "git pathspec mode is not statically known");
            return git_request_path(s, &Word::literal("."));
        }
        Some(false) => {}
    }
    git_request_path(s, path)
}

/// The options that create a branch and take its name as their value:
/// `-b`/`-B` for checkout, `-c`/`-C` for switch, `--orphan` for both.
fn branch_creation_flags(sub: &str) -> &'static [&'static str] {
    if sub == "switch" {
        &["-c", "-C", "--create", "--force-create", "--orphan"]
    } else {
        &["-b", "-B", "--orphan"]
    }
}

/// A branch change that safely carries local edits leaves a clean tree clean.
/// Creating a branch at HEAD needs no update to the tracked files.
fn branch_change(s: &SubCtx<'_>, sub: &str, targets: &CheckoutTargets, force: bool) -> Attrs {
    let mut write = Attrs::new();
    if !force
        && targets.bounded
        && s.discard_controls_known()
        && s.rest.iter().all(|word| {
            word.as_literal().is_some_and(|arg| {
                !arg.starts_with('-')
                    || matches!(
                        arg,
                        "-" | "--"
                            | "-q"
                            | "--quiet"
                            | "-b"
                            | "-c"
                            | "--create"
                            | "--detach"
                            | "--guess"
                            | "--no-guess"
                            | "--no-track"
                            | "--no-recurse-submodules"
                            | "--no-overwrite-ignore"
                    )
            })
        })
    {
        let transition = if targets.creates_branch
            && targets
                .start_point
                .as_deref()
                .is_none_or(|target| matches!(target, "HEAD" | "@"))
        {
            Some("branch-at-head")
        } else if sub == "switch" {
            Some("switch")
        } else {
            None
        };
        if let Some(transition) = transition {
            s.worktree_transition(&mut write, transition);
            if transition == "switch"
                && !write.is_empty()
                && !targets.creates_branch
                && !git_effective_flag(s, &["--detach"], &["--no-detach"])
                && let Some(target) = &targets.target
            {
                write.insert(
                    "worktree_switch_target".into(),
                    AttrValue::String(target.clone()),
                );
            }
        }
    }
    write
}

/// The refs a checkout or switch lands on.
struct CheckoutTargets {
    /// The ref the command ends on: the created branch, or the operand.
    target: Option<String>,
    /// The revision a branch creation branches from.
    start_point: Option<String>,
    /// A branch creation, whose operands are refs: without an explicit `--`
    /// no operand of such a form is a pathspec.
    creates_branch: bool,
    /// git reads no further operand; more is a form it rejects.
    bounded: bool,
}

/// Read the operands of a checkout or switch under git's grammar. A branch
/// creation takes the new name as its flag value, inline or as the next
/// word; git then reads at most one more operand, the start point the branch
/// is created from — a revision, never a pathspec. Without a branch creation
/// that single operand is the ref itself.
fn checkout_targets(s: &SubCtx<'_>, sub: &str, operands: &[(u32, &Word)]) -> CheckoutTargets {
    let parsed = s.parsed().expect("checkout has an option table").args;
    let created = parsed
        .flags
        .iter()
        .rev()
        .find(|flag| branch_creation_flags(sub).contains(&flag.name));
    let tracks = parsed_effective_flag(&parsed, &["-t", "--track"], &["--no-track"]);
    let first = operands
        .first()
        .and_then(|(_, word)| word.as_literal().map(str::to_string));
    let creates_branch = created.is_some() || tracks;
    CheckoutTargets {
        target: if let Some(flag) = created {
            flag.value
                .as_ref()
                .and_then(Word::as_literal)
                .map(str::to_string)
        } else if tracks {
            None
        } else {
            first.clone()
        },
        start_point: if creates_branch { first } else { None },
        creates_branch,
        bounded: operands.len() <= 1,
    }
}

/// checkout/restore/switch: pathspec forms discard local changes; branch
/// switches write the worktree. `git checkout -f` with no target discards
/// the whole tree.
/// A forced checkout or switch replaces the whole worktree; the operands are
/// the refs it lands on, not a selection, so the request carries them as the
/// target and, for a branch creation, its start point.
fn whole_worktree_discard_request(
    builder: &mut PlanBuilder,
    sub: &str,
    s: &SubCtx,
    operands: &[(u32, &Word)],
    targets: &CheckoutTargets,
) {
    // A `--` introduces pathspecs, which scope the discard to those paths.
    // Only the pathspec branch above can certify that shape.
    if s.parsed()
        .is_some_and(|parsed| parsed.args.dashdash.is_some())
        || (sub != "switch" && !targets.bounded)
        || !operands.iter().all(|(_, w)| w.as_literal().is_some())
        || !git_operands_are_not_options(s, operands)
    {
        return;
    }
    let mut request = request_attrs(&[
        ("force", true),
        ("selection_complete", true),
        (
            "root_uses_invocation_cwd",
            root_uses_invocation_cwd(s.globals, s.ctx),
        ),
        (
            "discovers_from_worktree",
            discovers_from_worktree(s.globals, s.ctx),
        ),
    ]);
    request.insert("discard_mode".into(), AttrValue::String(sub.into()));
    request.insert("scope".into(), AttrValue::String("whole".into()));
    request.insert("broad".into(), AttrValue::Bool(true));
    request.insert("target_complete".into(), AttrValue::Bool(true));
    if let Some(start_point) = targets.start_point.clone() {
        request.insert("start_point".into(), AttrValue::String(start_point));
    }
    if let Some(target) = targets.target.clone() {
        request.insert("target".into(), AttrValue::String(target));
    }
    s.request_effect(builder, "git.worktree_discard_request", request);
}

/// The tree `git restore --source=<tree>` copies from: `Some(None)` for one
/// spelled only at run time, `None` for the index. The last one counts.
fn restore_source(s: &SubCtx<'_>) -> Option<Option<String>> {
    let parsed = s.parsed()?.args;
    let source = parsed
        .flags
        .iter()
        .rev()
        .find(|flag| matches!(flag.name, "-s" | "--source" | "--no-source"))?;
    match source.name {
        "--no-source" => None,
        _ => Some(source.value.as_ref()?.as_literal().map(str::to_owned)),
    }
}

/// Marks a pathspec checkout or restore that copies from a tree rather than
/// the index (`from_tree`), naming the tree when it is literal (`source`):
/// unlike the index, a tree can write over an untracked or ignored file.
fn insert_source(request: &mut Attrs, source: Option<Option<String>>) {
    request.insert("from_tree".into(), AttrValue::Bool(source.is_some()));
    match source {
        Some(Some(source)) => {
            request.insert("source".into(), AttrValue::String(source));
        }
        None => {
            request.insert("from_index".into(), AttrValue::Bool(true));
        }
        Some(None) => {}
    }
}

/// Every long option of `git checkout` and `git switch`, for resolving an
/// abbreviation the way git's parse-options does: against all of them.
/// Patch checkout returns from the interactive picker before running the hook.
pub(super) fn checkout_in_patch_mode(s: &SubCtx<'_>) -> bool {
    let parsed = s.parsed().expect("checkout has an option table").args;
    parsed_effective_flag(&parsed, &["-p", "--patch"], &["--no-patch"])
}

fn restore_destinations(parsed: &Scanned<'_>) -> (bool, bool) {
    let staged = parsed.flags.iter().rev().find_map(|flag| match flag.name {
        "-S" | "--staged" => Some(true),
        "--no-staged" => Some(false),
        _ => None,
    });
    let worktree = parsed
        .flags
        .iter()
        .rev()
        .find_map(|flag| match flag.name {
            "-W" | "--worktree" => Some(true),
            "--no-worktree" => Some(false),
            _ => None,
        })
        .unwrap_or(staged.is_none());
    (staged.unwrap_or(false), worktree)
}

enum PathspecFile {
    Absent,
    Read(Vec<(usize, Word)>),
    Unknown,
}

/// `--pathspec-from-file=<file>` hands checkout and restore their pathspecs
/// one per line, or NUL-separated with `--pathspec-file-nul`. From a literal
/// stdin (`-`), this spells them as operands after `--`, each carrying the
/// option word's index; any other file, or a line git would unquote, is
/// Unknown.
fn pathspec_file_operands(builder: &mut PlanBuilder, s: &SubCtx<'_>) -> PathspecFile {
    let parsed = s.parsed().expect("checkout has an option table").args;
    let Some(file) = parsed.flags.iter().rev().find(|flag| {
        matches!(
            flag.name,
            "--pathspec-from-file" | "--no-pathspec-from-file"
        )
    }) else {
        return PathspecFile::Absent;
    };
    let Some(value) = &file.value else {
        return PathspecFile::Absent;
    };
    let index = file.index as usize - 1;
    let nul = parsed_effective_flag(
        &parsed,
        &["--pathspec-file-nul"],
        &["--no-pathspec-file-nul"],
    );
    let removed: Vec<_> = parsed
        .flags
        .iter()
        .filter(|flag| {
            matches!(
                flag.name,
                "--pathspec-from-file"
                    | "--no-pathspec-from-file"
                    | "--pathspec-file-nul"
                    | "--no-pathspec-file-nul"
            )
        })
        .flat_map(|flag| {
            [
                Some(flag.index - 1),
                flag.value_index.map(|index| index - 1),
            ]
        })
        .flatten()
        .collect();
    let mut kept: Vec<_> = s
        .rest
        .iter()
        .enumerate()
        .filter(|(index, _)| !removed.contains(&(*index as u32)))
        .map(|(index, word)| (index, word.clone()))
        .collect();
    if value.as_literal() != Some("-") {
        if value.as_literal() == Some("") {
            git_argument_rejection(builder, "Git pathspec file option has no file");
        } else if let Some(at) = file.value_index {
            s.filesystem_path_effect(
                builder,
                s.sub_index + at,
                value,
                "filesystem.read",
                Attrs::new(),
            );
        }
        return PathspecFile::Unknown;
    }
    let Some(input) = s.ctx.stdin_literal() else {
        return PathspecFile::Unknown;
    };
    let separator = if nul { '\0' } else { '\n' };
    let input = input.strip_suffix(separator).unwrap_or(input);
    let pathspecs = input
        .split(separator)
        .map(|line| {
            if nul {
                line
            } else {
                line.strip_suffix('\r').unwrap_or(line)
            }
        })
        .collect::<Vec<_>>();
    if pathspecs
        .iter()
        .any(|line| line.is_empty() || !nul && line.starts_with('"'))
    {
        return PathspecFile::Unknown;
    }
    if !kept.iter().any(|(_, word)| word.as_literal() == Some("--")) {
        kept.push((index, Word::literal("--")));
    }
    kept.extend(
        pathspecs
            .into_iter()
            .map(|line| (index, Word::literal(line))),
    );
    PathspecFile::Read(kept)
}

pub(super) fn checkout(builder: &mut PlanBuilder, sub: &str, s: &SubCtx) {
    let parsed = s.parsed().expect("checkout has an option table").args;
    let (staged_selected, worktree_selected) = restore_destinations(&parsed);
    let spelled = if sub == "switch" {
        None
    } else {
        match pathspec_file_operands(builder, s) {
            PathspecFile::Absent => None,
            PathspecFile::Read(spelled) => Some(spelled),
            PathspecFile::Unknown => {
                if sub != "restore" || worktree_selected {
                    let mut discard = Attrs::new();
                    discard.insert("discard_mode".into(), AttrValue::String(sub.into()));
                    s.repo_effect(builder, "git.worktree_discard", discard);
                    let mut request = request_attrs(&[
                        ("force", false),
                        ("selection_complete", true),
                        (
                            "root_uses_invocation_cwd",
                            root_uses_invocation_cwd(s.globals, s.ctx),
                        ),
                        (
                            "discovers_from_worktree",
                            discovers_from_worktree(s.globals, s.ctx),
                        ),
                        ("options_unknown", true),
                    ]);
                    request.insert("discard_mode".into(), AttrValue::String(sub.into()));
                    insert_selection(&mut request, true, &[]);
                    s.request_effect(builder, "git.worktree_discard_request", request);
                }
                return;
            }
        }
    };
    if let Some(spelled) = spelled {
        let offset = s.rest_offset as usize;
        let mut argv = s.ctx.argv[..offset].to_vec();
        let mut provenance = (0..offset)
            .map(|index| vec![arg_node(builder, s.ctx, index as u32)])
            .collect::<Vec<_>>();
        for (index, word) in spelled {
            argv.push(word);
            provenance.push(vec![arg_node(builder, s.ctx, (offset + index) as u32)]);
        }
        let ctx = InvocationCtx {
            argv: &argv,
            stdin: s.ctx.stdin,
            argv_provenance: Some(&provenance),
            cwd: s.ctx.cwd,
            cwd_resource: s.ctx.cwd_resource.clone(),
            runtime_cwd: s.ctx.runtime_cwd,
            scope: s.ctx.scope,
            cwd_node: s.ctx.cwd_node,
            nest: s.ctx.nest,
            depth: s.ctx.depth,
            model_stack: s.ctx.model_stack.clone(),
        };
        let spelled = SubCtx {
            command: s.command,
            globals: s.globals,
            ctx: &ctx,
            model_node: s.model_node,
            repo: s.repo.clone(),
            cwd: s.cwd.clone(),
            rest: &argv[offset..],
            rest_offset: s.rest_offset,
            sub_index: s.sub_index,
            unmodeled_option: s.unmodeled_option,
        };
        checkout(builder, sub, &spelled);
        return;
    }
    let force = git_effective_flag(
        s,
        &["-f", "--force", "--discard-changes"],
        &["--no-force", "--no-discard-changes"],
    );
    let dd_paths = s.operands(true);
    let all_operands = s.operands(false);
    let mut discard = attrs(&[("force", force)]);
    discard.insert("discard_mode".into(), AttrValue::String(sub.into()));
    let stage = (sub != "switch")
        .then(|| {
            parsed
                .flags
                .iter()
                .filter_map(|flag| checkout_stage(flag.name))
                .next_back()
        })
        .flatten();
    if let Some(stage) = stage {
        discard.insert("checkout_stage".into(), AttrValue::String(stage.into()));
    }
    // A stage selected through an unresolved pathspec can reach the root.
    // Keep that reach even when every option is known.
    let unknown_selection_can_reach_root = stage.is_some() || !s.discard_controls_known();
    let stage_options_known = stage.is_some()
        && git_options_known(&parsed)
        && parsed.flags.iter().all(|flag| {
            checkout_stage(flag.name).is_some()
                || matches!(flag.name, "-q" | "--quiet" | "--progress" | "--no-progress")
                || sub == "restore" && matches!(flag.name, "-W" | "--worktree")
        });
    // Provenance belongs to the request. A path effect still has no filename.
    let unknown_path = Word::new(vec![WordPart::Unknown]);

    // A stage selector on one unresolved pathspec still states a path
    // selection. Its operand stays on the path effect and the request marks
    // the selection incomplete, so loss is not inferred from an empty list.
    let unresolved_stage_path = |paths: &[(u32, &Word)]| {
        stage_options_known
            && all_operands.len() == 1
            && matches!(paths, [(_, path)] if matches!(path.parts.as_slice(), [WordPart::Unknown])
                || path.unmerged_git_path_source().is_some())
    };
    let unmerged_listing = |builder: &PlanBuilder, paths: &[(u32, &Word)]| {
        let [(_, path)] = paths else {
            return None;
        };
        let (cwd, relative, spaces, producer) = path.unmerged_git_path_source()?;
        (unresolved_stage_path(paths)
            && s.cwd.as_deref() == Some(cwd)
            && super::git_repository::selects_by_discovery(builder, s.ctx, s.globals))
        .then(|| (relative, spaces.to_owned(), producer))
    };

    if sub == "restore" {
        // With `--staged`, the default source is HEAD, not the index.
        let source = restore_source(s).or_else(|| staged_selected.then(|| Some("HEAD".to_owned())));
        insert_source(&mut discard, source.clone());
        if staged_selected && !all_operands.is_empty() {
            s.repo_effect(builder, "git.index_write", Attrs::new());
        }
        if worktree_selected {
            for (index, path) in &all_operands {
                let path = if path.unmerged_git_path_source().is_some() {
                    &unknown_path
                } else {
                    path
                };
                s.git_path_effect(
                    builder,
                    *index,
                    path,
                    "git.worktree_discard",
                    discard.clone(),
                );
                // Restoring the working tree overwrites the entry the
                // pathspec names, the way `git rm` deletes and `git mv`
                // writes the entries their operands name.
                s.filesystem_path_effect(builder, *index, path, "filesystem.write", Attrs::new());
            }
        }
        let whole_tree = foreach_whole_tree(builder, s, &all_operands);
        let selection_paths = if whole_tree {
            Some(Vec::new())
        } else {
            all_operands
                .iter()
                .map(|(_, path)| git_discard_selection_path(builder, s, path))
                .collect::<Option<Vec<_>>>()
        };
        // The pathspec selects what the worktree restore overwrites. With
        // only the index selected there is no worktree path to widen.
        if worktree_selected && !all_operands.is_empty() && selection_paths.is_none() {
            git_argument_boundary(
                builder,
                s,
                "git restore pathspec selection is not a known plain path",
            );
        }
        let unresolved = unresolved_stage_path(&all_operands);
        let selection = selection_paths
            .filter(|_| git_operands_are_not_options(s, &all_operands))
            .map(|paths| (whole_tree, paths))
            .or((unknown_selection_can_reach_root && !unresolved).then(|| (true, Vec::new())));
        if worktree_selected && !all_operands.is_empty() && (selection.is_some() || unresolved) {
            let mut request = request_attrs(&[
                ("force", false),
                (
                    "root_uses_invocation_cwd",
                    root_uses_invocation_cwd(s.globals, s.ctx),
                ),
                (
                    "discovers_from_worktree",
                    discovers_from_worktree(s.globals, s.ctx),
                ),
            ]);
            request.insert("discard_mode".into(), AttrValue::String("restore".into()));
            insert_source(&mut request, source);
            insert_checkout_selection(
                &mut request,
                stage,
                selection,
                unmerged_listing(builder, &all_operands),
            );
            insert_selects_top(&mut request, s, &all_operands);
            s.request_effect(builder, "git.worktree_discard_request", request);
        }
        return;
    }
    // Git rejects force with effective merge before changing the worktree,
    // for a branch switch and a pathspec checkout alike.
    if force && git_effective_flag(s, &["--merge", "-m"], &["--no-merge"]) {
        git_argument_rejection(builder, "Git rejects force combined with merge");
    }
    let targets = checkout_targets(s, sub, &all_operands);
    if sub == "switch" {
        if !targets.bounded && s.discard_controls_known() {
            git_argument_rejection(builder, "Git switch accepts at most one start point");
        }
        if force {
            s.repo_effect(builder, "git.worktree_discard", discard.clone());
            whole_worktree_discard_request(builder, sub, s, &all_operands, &targets);
        }
        s.repo_effect(
            builder,
            "git.worktree_write",
            branch_change(s, sub, &targets, force),
        );
        if targets.creates_branch && s.discard_controls_known() {
            let force_create = s.rest.iter().any(|word| {
                matches!(word.as_literal(), Some("-C" | "--force-create"))
                    || word
                        .as_literal()
                        .is_some_and(|value| value.starts_with("-C") && value.len() > 2)
            });
            s.repo_effect(builder, "git.ref_update", attrs(&[("force", force_create)]));
        }
        return;
    }

    let extra_trees = !dd_paths.is_empty()
        && s.discard_controls_known()
        && all_operands.len() > dd_paths.len() + 1;
    let mut ambiguous_tree = false;
    if extra_trees {
        git_argument_rejection(
            builder,
            "Git checkout accepts at most one tree before pathspecs",
        );
        let trees = &all_operands[..all_operands.len() - dd_paths.len()];
        let first = trees[0].1.as_literal();
        ambiguous_tree =
            first.is_none() || trees.iter().any(|(_, word)| word.as_literal() != first);
        if ambiguous_tree {
            git_argument_boundary(builder, s, "git checkout source tree is ambiguous");
        }
    }

    // checkout: pathspecs after `--`. Without it Git tells a ref from a path
    // by what the repository holds, not by the spelling, so every operand
    // that cannot be a path is a candidate one: a branch matches no path and
    // loses nothing.
    let dashdash = parsed.dashdash.is_some();
    // git-check-ref-format(1) forbids `*`, `?` and `[` in a ref, so an
    // operand spelling one, or a path form, is a pathspec for certain.
    let spelled_path = |word: &Word| {
        word.as_literal().is_none_or(|t| {
            t == "." || t.starts_with("./") || t.contains('/') || t.contains(['*', '?', '['])
        })
    };
    let head_source = all_operands
        .first()
        .is_some_and(|(_, word)| word.as_literal() == Some("HEAD"))
        && all_operands.len() > 1;
    // A lone operand spelled like a ref may be the branch a switch lands on.
    // A slash does not rule one out (`feature/foo`), so a forced checkout
    // also states the forced switch it may be, whatever its operands.
    let may_switch = !dashdash
        && !targets.creates_branch
        && (force || matches!(all_operands.as_slice(), [(_, word)] if !spelled_path(word)));
    let paths: Vec<(u32, &Word)> = if dashdash {
        dd_paths
    } else if targets.creates_branch {
        // The operands of a branch creation are the new name and the start
        // point it branches from; a pathspec needs an explicit `--`.
        Vec::new()
    } else if head_source {
        all_operands.iter().skip(1).copied().collect()
    } else if git_effective_flag(s, &["--detach"], &["--no-detach"]) {
        // `--detach` takes a commit and refuses a path.
        Vec::new()
    } else {
        // A bare `-` is the previous branch.
        all_operands
            .iter()
            .filter(|(_, w)| w.as_literal() != Some("-"))
            .copied()
            .collect()
    };
    // With more than one operand and no `--`, Git copies from the first when
    // it names a tree; it stays a candidate path too, in case it does not.
    let maybe_tree = !dashdash
        && all_operands.len() > 1
        && all_operands
            .iter()
            .all(|(index, _)| paths.iter().any(|(path, _)| path == index));
    if !paths.is_empty() {
        let source = all_operands
            .iter()
            .find(|(index, _)| maybe_tree || paths.iter().all(|(path, _)| path != index))
            .map(|(_, word)| {
                if ambiguous_tree {
                    None
                } else {
                    word.as_literal().map(str::to_owned)
                }
            });
        let mut path_discard = discard.clone();
        insert_source(&mut path_discard, source.clone());
        for (index, path) in &paths {
            let path = if path.unmerged_git_path_source().is_some() {
                &unknown_path
            } else {
                path
            };
            s.git_path_effect(
                builder,
                *index,
                path,
                "git.worktree_discard",
                path_discard.clone(),
            );
            // A pathspec checkout overwrites the working-tree entries it
            // names, exactly as `git restore` does. An operand spelled like
            // a ref states no write, which it may be a branch or a tree for.
            if dashdash || head_source || spelled_path(path) {
                s.filesystem_path_effect(builder, *index, path, "filesystem.write", Attrs::new());
            }
        }
        let whole_tree = foreach_whole_tree(builder, s, &paths);
        let selection_paths = if whole_tree {
            Some(Vec::new())
        } else {
            paths
                .iter()
                .map(|(_, path)| git_discard_selection_path(builder, s, path))
                .collect::<Option<Vec<_>>>()
        };
        if selection_paths.is_none() {
            git_argument_boundary(
                builder,
                s,
                "git checkout pathspec selection is not a known plain path",
            );
        }
        let unresolved = unresolved_stage_path(&paths);
        let selection = selection_paths
            .filter(|_| git_operands_are_not_options(s, &paths))
            .map(|selection_paths| (whole_tree, selection_paths))
            .or((unknown_selection_can_reach_root && !unresolved).then(|| (true, Vec::new())));
        if selection.is_some() || unresolved {
            let mut request = request_attrs(&[
                ("force", force),
                (
                    "root_uses_invocation_cwd",
                    root_uses_invocation_cwd(s.globals, s.ctx),
                ),
                (
                    "discovers_from_worktree",
                    discovers_from_worktree(s.globals, s.ctx),
                ),
            ]);
            request.insert("discard_mode".into(), AttrValue::String("checkout".into()));
            insert_source(&mut request, source);
            // A lone operand spelled like a ref is the commit an unforced
            // switch lands on wherever it names one, which never overwrites
            // edits: only the repository says which, so the request names
            // the candidate. With `--no-guess` a name only a remote-tracking
            // ref holds is a path, which the repository's answer does not
            // tell apart, so no candidate is named.
            if may_switch
                && !force
                && !git_effective_flag(s, &["--no-guess"], &["--guess"])
                && let [(_, word)] = all_operands.as_slice()
                && let Some(name) = word.as_literal()
            {
                request.insert(
                    "revision_candidate".into(),
                    AttrValue::String(name.to_owned()),
                );
            }
            insert_checkout_selection(
                &mut request,
                stage,
                selection,
                unmerged_listing(builder, &paths),
            );
            if !dashdash && request.contains_key("unmerged_listing_relative") {
                request.insert(
                    "unmerged_listing_may_name_tree".into(),
                    AttrValue::Bool(true),
                );
            }
            insert_selects_top(&mut request, s, &paths);
            s.request_effect(builder, "git.worktree_discard_request", request);
        }
        if !may_switch {
            return;
        }
    }
    let branchish = all_operands
        .iter()
        .any(|(_, w)| w.as_literal().is_some_and(|t| t != "HEAD"));
    let creates_branch = parsed.has(&["-b", "-B"]);
    if force {
        s.repo_effect(builder, "git.worktree_discard", discard.clone());
        whole_worktree_discard_request(builder, sub, s, &all_operands, &targets);
    }
    if branchish || creates_branch {
        s.repo_effect(
            builder,
            "git.worktree_write",
            branch_change(s, sub, &targets, force),
        );
        if creates_branch {
            s.repo_effect(builder, "git.ref_update", Attrs::new());
        }
    } else if !force {
        s.repo_effect(builder, "git.read", Attrs::new());
    }
}

/// git-checkout-index(1) writes index entries over the working tree: `-a`
/// every entry below the cwd (checkout-index.c `checkout_all` skips entries
/// outside the prefix), as `checkout -- .` selects, or the named files. It
/// replaces an existing file only with `-f`. `--temp`, `--prefix` and
/// `--stdin` write elsewhere or read their paths elsewhere and are not
/// modeled. Returns false for a form the model does not read.
pub(super) fn checkout_index(builder: &mut PlanBuilder, s: &SubCtx) -> bool {
    let mut parsed = git_effect_options(
        s,
        &FlagSpec {
            value_flags: &["--stage"],
            known_flags: &[
                "-a",
                "--all",
                "-f",
                "--force",
                "-u",
                "--index",
                "-q",
                "--quiet",
                "-n",
                "--no-create",
                "--ignore-skip-worktree-bits",
            ],
            allow_abbreviation: true,
        },
    );
    if git_help_requested(&parsed) {
        return true;
    }
    let missing_stage = parsed.flags.iter().find(|flag| {
        flag.name == "--stage"
            && flag.value.is_none()
            && s.rest[flag.index as usize - 1].as_literal().is_some()
    });
    if let Some(flag) = missing_stage {
        // The source stage is unknown, but the destination is independent
        // of the stage. Keep any named files or the requested whole selection.
        parsed
            .unknown_flags
            .retain(|(index, _)| *index != flag.index);
        git_argument_rejection(builder, "Git checkout-index requires a value for --stage");
        git_argument_boundary(builder, s, "git checkout-index source stage is unknown");
    }
    if !git_controls_known(&parsed) {
        return false;
    }
    let all = parsed.has(&["-a", "--all"]);
    let operands = s.operands(false);
    // git dies on `--all` beside file names before writing anything.
    if all && !operands.is_empty() {
        git_argument_rejection(builder, "Git checkout-index rejects --all with named files");
    }
    if !parsed.has(&["-f", "--force"]) {
        s.repo_effect(builder, "git.worktree_write", Attrs::new());
        return true;
    }
    let default_path = Word::literal(".");
    let paths = if all {
        vec![(s.sub_index, &default_path)]
    } else {
        operands
    };
    let mut discard = attrs(&[("force", true)]);
    discard.insert("discard_mode".into(), AttrValue::String("checkout".into()));
    for (index, path) in &paths {
        s.git_path_effect(
            builder,
            *index,
            path,
            "git.worktree_discard",
            discard.clone(),
        );
        s.filesystem_path_effect(builder, *index, path, "filesystem.write", Attrs::new());
    }
    // Named operands are file names, not pathspecs: one spelled like
    // pathspec magic is not read as a selection.
    let whole_tree = all && foreach_whole_tree(builder, s, &paths);
    let selection_paths = if whole_tree {
        Some(Vec::new())
    } else {
        paths
            .iter()
            .map(|(_, path)| {
                path.as_literal()
                    .filter(|text| all || !text.starts_with(':'))
                    .and_then(|_| git_request_path(s, path))
            })
            .collect::<Option<Vec<_>>>()
    };
    let Some(selection_paths) = selection_paths.filter(|_| !paths.is_empty()) else {
        git_argument_boundary(
            builder,
            s,
            "git checkout-index file selection is not a known plain path",
        );
        return true;
    };
    let mut request = request_attrs(&[
        ("force", true),
        ("selection_complete", true),
        (
            "root_uses_invocation_cwd",
            root_uses_invocation_cwd(s.globals, s.ctx),
        ),
        (
            "discovers_from_worktree",
            discovers_from_worktree(s.globals, s.ctx),
        ),
    ]);
    request.insert("discard_mode".into(), AttrValue::String("checkout".into()));
    insert_selection(&mut request, whole_tree, &selection_paths);
    s.request_effect(builder, "git.worktree_discard_request", request);
    true
}
