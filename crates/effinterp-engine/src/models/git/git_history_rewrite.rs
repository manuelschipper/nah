//! git history rewrites: `git rebase`, `git filter-branch` and
//! `git filter-repo`, with the commands and filter code they run.

use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain, ProvenanceRef,
    ResourceExpr,
};

use crate::builder::PlanBuilder;
use crate::models::args::Scanned;
use crate::models::common::{Attrs, arg_node, attrs, fs_arg_effect, opaque_source};
use crate::models::{CommandModel, InvocationCtx};
use crate::paths::resolve_fs_path_with_cwd;
use crate::word::Word;

use super::git_option_table::options;
use super::git_options::{
    git_operands_known, git_option_values_known, git_options_known, parsed_effective_flag,
};
use super::git_parser::Arity;
use super::git_repository::git_dir_resource;
use super::{
    ALL_DOMAINS, Git, Globals, SubCtx, dispatch_invocation, git_argument_boundary,
    git_argument_rejection, git_option_boundary, git_runs_through_shell, request_attrs,
};

/// The one external `git-<name>` program this model dispatches.
pub(super) const GIT_FILTER_REPO: &str = "filter-repo";

/// `git filter-repo` execs the `git-filter-repo` program found on PATH, so
/// running that program directly is the same rewrite of the repository at the
/// working directory.
pub(super) struct GitFilterRepo;

impl CommandModel for GitFilterRepo {
    fn domains(&self) -> &'static [&'static str] {
        Git.domains()
    }

    fn id(&self) -> &'static str {
        "git/git-filter-repo@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["git-filter-repo"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let globals = Globals::default();
        dispatch_invocation(builder, ctx, &globals, model_node, 0, "filter-repo", false);
    }
}

/// `git rebase`, `git filter-branch` and `git filter-repo` rewrite the
/// history of the current branch. Keep the rewrite request when the
/// recognized arguments describe one, even if Git rejects the combination.
pub(super) fn history_rewrite(builder: &mut PlanBuilder, sub: &str, s: &SubCtx) {
    let scan = s.parsed().expect("history command has an option table");
    let invalid = !scan.invalid_values.is_empty();
    let parsed = scan.args;
    let actions = [
        "--abort",
        "--quit",
        "--edit-todo",
        "--show-current-patch",
        "--continue",
        "--skip",
    ];
    if sub == "rebase" {
        // git-rebase(1) states the in-progress actions as
        // alternatives to starting a rewrite. `--abort` puts the
        // original branch and worktree back; `--quit`, `--edit-todo`,
        // and `--show-current-patch` leave HEAD, the index, and the
        // worktree as they are. Only `--continue` and `--skip` go on
        // replaying commits.
        if parsed.has(&actions) && s.rest.len() != 1 {
            git_argument_rejection(builder, "Git rebase actions must stand alone");
        }
        let abort = parsed.has(&["--abort"]);
        let reads = parsed.has(&["--quit", "--edit-todo", "--show-current-patch"]);
        if abort {
            s.repo_effect(builder, "git.worktree_write", Attrs::new());
            s.repo_effect(builder, "git.ref_update", Attrs::new());
        }
        if reads {
            s.repo_effect(builder, "git.read", Attrs::new());
        }
        if (abort || reads) && !parsed.has(&["--continue", "--skip"]) {
            if abort {
                s.hooks_boundary(builder);
            }
            return;
        }
    }
    let mut force = match sub {
        "rebase" => parsed_effective_flag(
            &parsed,
            &["-f", "--force-rebase", "--no-ff"],
            &["--no-force-rebase", "--ff"],
        ),
        _ => parsed.has(&["-f", "--force"]),
    };
    if sub == "filter-repo" {
        if parsed.has(&["--version"]) {
            return;
        }
        filter_repo_file_inputs(builder, s, &parsed);
        if filter_repo_preview(builder, s, &parsed, force) {
            return;
        }
    }
    // The backup namespace `--original` names, `Some(None)` for one Nah
    // cannot read, or `None` for refs/original/.
    let mut backups: Option<Option<String>> = None;
    let mut filter_branch_uncertain = false;
    if sub == "filter-branch" {
        // git-filter-branch walks its options by exact spelling until
        // the first operand or `--`. Keep a value a rejected joined
        // spelling or unique prefix still names.
        force = false;
        let mut rejected = false;
        let mut prune_empty = false;
        let mut commit_filter = false;
        let mut tempdir = None;
        let mut original = None;
        let mut code = Vec::new();
        let mut words = s.rest.iter().zip(s.rest_offset..);
        while let Some((word, index)) = words.next() {
            let Some(text) = word.as_literal() else {
                git_argument_boundary(builder, s, "git filter-branch option position is unknown");
                filter_branch_uncertain = true;
                break;
            };
            match text {
                "--" => break,
                "-f" | "--force" => force = true,
                "--prune-empty" => prune_empty = true,
                "--remap-to-ancestor" => {}
                option if option.starts_with('-') => {
                    let (name, attached) = option
                        .split_once('=')
                        .map_or((option, None), |(name, value)| (name, Some(value)));
                    let mut matches = options("filter-branch")
                        .expect("filter-branch has an option table")
                        .iter()
                        .filter(|option| option.arity == Arity::Required)
                        .flat_map(|option| [option.short, option.long])
                        .filter(|flag| {
                            *flag == name || name.starts_with("--") && flag.starts_with(name)
                        });
                    let Some(flag) = matches.next().filter(|_| matches.next().is_none()) else {
                        rejected = true;
                        continue;
                    };
                    rejected |= attached.is_some() || flag != name;
                    let value = attached
                        .map(|value| (Word::literal(value), index))
                        .or_else(|| words.next().map(|(word, index)| (word.clone(), index)));
                    let Some((value, value_index)) = value else {
                        rejected = true;
                        break;
                    };
                    if FILTER_BRANCH_CODE_FLAGS.contains(&flag) {
                        code.push((index, flag, value.clone(), value_index));
                    }
                    match flag {
                        "-d" => tempdir = Some((value, value_index)),
                        "--original" => original = Some(value),
                        "--commit-filter" => commit_filter = true,
                        _ => {}
                    }
                }
                _ => break,
            }
        }
        if rejected || prune_empty && commit_filter {
            git_argument_rejection(builder, "Git rejects the filter-branch arguments");
        }
        // `--original` moves the backup namespace, whose refs a forced run
        // deletes first; git-filter-branch reads it with one `/` at its end.
        backups = original.map(|value| {
            value
                .as_literal()
                .map(|value| format!("{}/", value.trim_end_matches('/')))
        });
        for (index, option, value, value_index) in code {
            filter_code_boundary(builder, s, index, option);
            filter_code_launch(builder, s, &value, value_index);
        }
        // The last `-d` names the scratch directory. Without `--force`
        // an existing one stops the rewrite, and the directory it then
        // creates is all it removes on exit; `--force` first removes
        // whatever already exists there with `rm -rf`.
        if force && let Some((value, index)) = tempdir {
            s.filesystem_path_effect(
                builder,
                index,
                &value,
                "filesystem.delete",
                attrs(&[("recursive", true)]),
            );
        }
    }
    s.repo_effect(
        builder,
        "git.history_rewrite",
        attrs(&[
            ("force", force),
            ("no_verify", sub == "rebase" && parsed.has(&["--no-verify"])),
        ]),
    );
    // A dynamic option value (`--path "$DIR"`, `--onto "$BASE"`)
    // selects what is rewritten, never whether: the rewrite and its
    // force stay exact, and only the target is incomplete. An empty
    // revision, rebase's empty base or exec command, filter-repo's
    // empty `--path-rename` (it needs `OLD:NEW`) stop the command before it
    // rewrites anything; filter-repo and filter-branch take an empty
    // path or filter as given, and `-C ''` stays in the cwd. rebase
    // reads only its last `--onto`, so an empty one before it is
    // never used.
    let last_onto = parsed.flags.iter().rposition(|flag| flag.name == "--onto");
    let empty_argument = parsed
        .operands
        .iter()
        .any(|(_, word)| word.as_literal() == Some(""))
        || parsed.flags.iter().enumerate().any(|(position, flag)| {
            (sub == "rebase" && (flag.name != "--onto" || Some(position) == last_onto)
                || flag.name == "--path-rename" && flag.value_index != Some(flag.index))
                && flag.value.as_ref().and_then(Word::as_literal) == Some("")
        });
    // git-rebase refuses `--keep-base` beside `--onto` or `--root`,
    // and an exec command with a newline or only whitespace
    // (`check_exec_cmd`), before replaying or running anything.
    let rebase_rejected = sub == "rebase"
        && (parsed.has(&["--keep-base"]) && parsed.has(&["--onto", "--root"])
            || parsed.flags.iter().any(|flag| {
                matches!(flag.name, "-x" | "--exec")
                    && flag
                        .value
                        .as_ref()
                        .and_then(Word::as_literal)
                        .is_some_and(rebase_exec_rejected)
            }));
    let replace_refs_rejected = parsed
        .values_of(&["--replace-refs"])
        .iter()
        .any(|(_, value)| {
            value.as_literal().is_some_and(|mode| {
                !matches!(
                    mode,
                    "delete-no-add"
                        | "delete-and-add"
                        | "update-no-add"
                        | "update-or-add"
                        | "update-and-add"
                        | "old-default"
                )
            })
        });
    let argument_rejected = invalid || empty_argument || rebase_rejected || replace_refs_rejected;
    // An unresolved control, including a malformed value for a recognized
    // option, leaves the rewrite request marked as incomplete.
    if argument_rejected {
        git_argument_rejection(builder, "Git rejects the history rewrite arguments");
    }
    let options_unknown = if sub == "filter-branch" {
        filter_branch_uncertain
    } else {
        !git_options_known(&parsed)
    };
    let mut request = request_attrs(&[("force", force)]);
    request.insert("rewrite".into(), AttrValue::String(sub.into()));
    request.insert("history_operation".into(), AttrValue::String(sub.into()));
    request.insert("scope".into(), AttrValue::String("targeted".into()));
    request.insert("broad".into(), AttrValue::Bool(false));
    request.insert(
        "target_complete".into(),
        AttrValue::Bool(
            !argument_rejected
                && !options_unknown
                && git_operands_known(&parsed)
                && git_option_values_known(&parsed),
        ),
    );
    if options_unknown {
        request.insert("options_unknown".into(), AttrValue::Bool(true));
    }
    match backups {
        Some(Some(namespace)) => {
            request.insert("backups".into(), AttrValue::String(namespace));
        }
        Some(None) => {
            request.insert("backups_unknown".into(), AttrValue::Bool(true));
        }
        None => {}
    }
    s.request_effect(builder, "git.history_rewrite_request", request);
    if sub == "rebase" {
        rebase_exec_commands(builder, s, &parsed);
    }
    s.hooks_boundary(builder);
}

/// git-filter-branch evaluates these values as shell code.
const FILTER_BRANCH_CODE_FLAGS: &[&str] = &[
    "--setup",
    "--env-filter",
    "--tree-filter",
    "--index-filter",
    "--parent-filter",
    "--msg-filter",
    "--commit-filter",
    "--tag-name-filter",
];

/// The path-list action reads each occurrence during argument parsing.
/// The remaining paths are read after argparse has selected their last
/// values. Both mailmap spellings set the same destination.
fn filter_repo_file_inputs(builder: &mut PlanBuilder, s: &SubCtx, parsed: &Scanned<'_>) {
    let read = |builder: &mut PlanBuilder, index, file: &Word| {
        if file.as_literal() != Some("") {
            s.filesystem_path_effect(
                builder,
                s.sub_index + index,
                file,
                "filesystem.read",
                Attrs::new(),
            );
        }
    };
    for flag in &parsed.flags {
        if flag.name == "--paths-from-file"
            && let (Some(index), Some(value)) = (flag.value_index, &flag.value)
        {
            read(builder, index, value);
        }
    }
    for name in [
        "--replace-text",
        "--replace-message",
        "--strip-blobs-with-ids",
    ] {
        if let Some(flag) = parsed.flags.iter().rfind(|flag| flag.name == name)
            && let (Some(index), Some(value)) = (flag.value_index, &flag.value)
        {
            read(builder, index, value);
        }
    }
    if let Some(flag) = parsed
        .flags
        .iter()
        .rfind(|flag| matches!(flag.name, "--mailmap" | "--use-mailmap"))
    {
        if flag.name == "--use-mailmap" {
            read(builder, flag.index, &Word::literal(".mailmap"));
        } else if let (Some(index), Some(value)) = (flag.value_index, &flag.value) {
            read(builder, index, value);
        }
    }
}

/// Both reporting modes suppress the ref rewrite. Analysis creates its
/// report directory and a dry run saves the fast-export streams.
fn filter_repo_preview(
    builder: &mut PlanBuilder,
    s: &SubCtx,
    parsed: &Scanned<'_>,
    force: bool,
) -> bool {
    let analyze = parsed.has(&["--analyze"]);
    if !analyze && !parsed.has(&["--dry-run"]) {
        return false;
    }
    s.repo_effect(builder, "git.read", Attrs::new());
    if analyze
        && let Some(flag) = parsed
            .flags
            .iter()
            .rfind(|flag| flag.name == "--report-dir")
        && let (Some(index), Some(directory)) = (flag.value_index, &flag.value)
        && directory.as_literal() != Some("")
    {
        let index = s.sub_index + index;
        if force {
            s.filesystem_path_effect(
                builder,
                index,
                directory,
                "filesystem.delete",
                attrs(&[("recursive", true)]),
            );
        }
        s.filesystem_path_effect(builder, index, directory, "filesystem.write", Attrs::new());
        return true;
    }

    // The default outputs live under the Git directory, which can be a
    // bare directory or the admin area of a linked worktree.
    let Some(git_dir) = git_dir_resource(&s.repo).filter(|path| {
        (analyze || !parsed.has(&["--target"]))
            && crate::models::common::concrete_fs_path(path).is_some()
    }) else {
        git_option_boundary(
            builder,
            s.model_node,
            GIT_FILTER_REPO,
            if analyze { "--analyze" } else { "--dry-run" },
        );
        return true;
    };
    let mut write = |name: &str| {
        fs_arg_effect(
            builder,
            s.ctx,
            s.model_node,
            s.sub_index,
            &s.ctx.argv[s.sub_index as usize],
            "filesystem.write",
            resolve_fs_path_with_cwd(name, Some(git_dir.clone())),
            Attrs::new(),
        );
    };
    if analyze {
        write("filter-repo/analysis");
    } else {
        if !parsed.has(&["--stdin"]) {
            write("filter-repo/fast-export.original");
        }
        write("filter-repo/fast-export.filtered");
    }
    true
}

fn rebase_exec_rejected(command: &str) -> bool {
    command.contains('\n')
        || command
            .trim_matches([' ', '\t', '\r', '\x0c', '\x0b'])
            .is_empty()
}

/// Each `--exec` command runs after replaying a commit, from the top of the
/// working tree. Git's run-command execs a command without shell syntax
/// directly and hands any other to its compiled-in `/bin/sh -c`.
fn rebase_exec_commands(builder: &mut PlanBuilder, s: &SubCtx, parsed: &Scanned<'_>) {
    for flag in &parsed.flags {
        if !matches!(flag.name, "-x" | "--exec") {
            continue;
        }
        let (Some(index), Some(source)) = (
            flag.value_index,
            flag.value.as_ref().and_then(Word::as_literal),
        ) else {
            opaque_source(
                builder,
                s.model_node,
                "git rebase --exec command is dynamic",
            );
            continue;
        };
        // A pasted command can have blank lines around it. Recover the
        // single command without interpreting an interior line break as
        // either a separator or a continuation that Git would schedule.
        let source = if rebase_exec_rejected(source) {
            source.trim_matches([' ', '\t', '\n', '\r', '\x0c', '\x0b'])
        } else {
            source
        };
        if source.is_empty() {
            continue;
        }
        let index = s.sub_index + index;
        let command_node = arg_node(builder, s.ctx, index);
        if source.contains('\n') {
            builder.boundary(Boundary {
                reason: BoundaryReason::UNRECOVERABLE_SOURCE,
                class: BoundaryClass::Unresolved,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: ALL_DOMAINS.iter().map(|d| Domain::new(*d)).collect(),
                provenance: vec![s.model_node, command_node],
                limit: None,
                detail: Some("git rebase --exec contains an interior line break".into()),
            });
            continue;
        }
        let invokes_shell = git_runs_through_shell(source);
        let argv = if invokes_shell {
            vec![
                Word::literal("/bin/sh"),
                Word::literal("-c"),
                Word::literal(source),
            ]
        } else {
            vec![Word::literal(source)]
        };
        let provenance = vec![vec![s.model_node, command_node]; argv.len()];
        s.ctx.nest.nest(
            builder,
            crate::nest::Transition::exec(
                argv.iter().map(crate::nest::word_resource).collect(),
                argv,
            )
            .cwd(
                ResourceExpr::Parameter {
                    name: "git_toplevel".into(),
                },
                None,
            )
            .runtime_cwd(None)
            .argv_provenance(Some(&provenance)),
            &[s.model_node, command_node],
            s.ctx.depth,
        );
    }
}

/// A filter-branch filter runs as shell code in a scratch checkout, with
/// the helper functions and variables git-filter-branch defines, once per
/// rewritten commit; the rewrite model plans none of that.
/// git-filter-branch evaluates a filter in its own `/bin/sh`, from its
/// scratch checkout under the work tree. Plan that shell's reading of the
/// code; `filter_code_boundary` keeps what it runs with.
fn filter_code_launch(builder: &mut PlanBuilder, s: &SubCtx, code: &Word, index: u32) {
    let command_node = arg_node(builder, s.ctx, index);
    let argv = vec![Word::literal("/bin/sh"), Word::literal("-c"), code.clone()];
    let provenance = vec![vec![s.model_node, command_node]; argv.len()];
    s.ctx.nest.nest(
        builder,
        crate::nest::Transition::exec(argv.iter().map(crate::nest::word_resource).collect(), argv)
            .cwd(
                ResourceExpr::Parameter {
                    name: "git_filter_branch_checkout".into(),
                },
                None,
            )
            .runtime_cwd(None)
            .argv_provenance(Some(&provenance)),
        &[s.model_node, command_node],
        s.ctx.depth,
    );
}

/// Whether `git rebase` opens the sequence editor on its todo list: an
/// interactive rebase, or `--edit-todo` during one.
pub(super) fn rebase_edits_todo(parsed: &Scanned<'_>) -> bool {
    parsed.has(&["-i", "--interactive", "--edit-todo"])
}

fn filter_code_boundary(builder: &mut PlanBuilder, s: &SubCtx, index: u32, flag: &str) {
    builder.boundary(Boundary {
        reason: BoundaryReason::UNMODELED_INLINE_CODE,
        class: BoundaryClass::Unmodeled,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: ALL_DOMAINS.iter().map(|d| Domain::new(*d)).collect(),
        provenance: vec![s.model_node],
        limit: None,
        detail: Some(format!(
            "git filter-branch {flag} at argument {index} runs shell code"
        )),
    });
}
