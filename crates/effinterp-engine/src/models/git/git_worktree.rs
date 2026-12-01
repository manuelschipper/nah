//! `git worktree`: the linked worktrees `remove` and `prune` discard.

use effinterp_proto::AttrValue;

use crate::builder::PlanBuilder;
use crate::models::common::{Attrs, attrs};
use crate::word::Word;

use super::git_options::{
    git_controls_known, git_help_requested, git_operands_are_not_options, parsed_effective_flag,
};
use super::git_pathspec::git_request_path;
use super::git_repository::{discovers_from_worktree, root_uses_invocation_cwd};
use super::{SubCtx, git_argument_boundary, git_argument_rejection, request_attrs, string_list};

/// `git worktree remove <worktree>` discards one linked worktree and
/// `git worktree prune` every stale one; the other actions write.
pub(super) fn worktree(builder: &mut PlanBuilder, s: &SubCtx) {
    let rejected_prefix;
    let s = if let [separator, action, ..] = s.rest
        && separator.as_literal() == Some("--")
        && matches!(action.as_literal(), Some("remove" | "prune"))
    {
        git_argument_rejection(builder, "Git worktree rejects -- before the action");
        rejected_prefix = SubCtx {
            rest: &s.rest[1..],
            rest_offset: s.rest_offset + 1,
            cwd: s.cwd.clone(),
            repo: s.repo.clone(),
            ..*s
        };
        &rejected_prefix
    } else {
        s
    };
    let remove = s.rest.first().and_then(Word::as_literal) == Some("remove");
    let parsed = s
        .parsed()
        .expect("worktree has an option table")
        .effect_arguments();
    if git_help_requested(&parsed) {
        return;
    }
    if remove {
        if !git_controls_known(&parsed) {
            git_argument_boundary(
                builder,
                s,
                "git worktree remove arguments are not fully known",
            );
        }
        if parsed.operands.len() != 2 {
            git_argument_rejection(builder, "Git worktree remove takes one path");
        }
    }
    let dry_run = parsed_effective_flag(&parsed, &["-n", "--dry-run"], &["--no-dry-run"]);
    let force = parsed_effective_flag(&parsed, &["-f", "--force"], &["--no-force"]);
    let operands = s.operands(false);
    match operands.first().and_then(|(_, w)| w.as_literal()) {
        Some("remove") => {
            let Some(&(i, w)) = operands.get(1) else {
                return;
            };
            let mut a = attrs(&[("worktree_remove", true), ("force", force)]);
            a.insert(
                "discard_mode".into(),
                AttrValue::String("worktree_remove".into()),
            );
            let path = w
                .as_literal()
                .zip(s.cwd.as_deref().or(s.ctx.runtime_cwd))
                .map(|(path, cwd)| Word::literal(crate::paths::join_cwd(cwd, path)));
            let word = path.as_ref().unwrap_or(w);
            s.git_path_effect(builder, i, word, "git.worktree_discard", a);
            if git_controls_known(&parsed)
                && git_operands_are_not_options(s, &operands)
                && let Some(selection) = git_request_path(s, word)
            {
                let mut request = request_attrs(&[
                    ("force", force),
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
                request.insert(
                    "discard_mode".into(),
                    AttrValue::String("worktree_remove".into()),
                );
                request.insert("scope".into(), AttrValue::String("selected".into()));
                request.insert("broad".into(), AttrValue::Bool(false));
                request.insert("selections".into(), string_list(&[selection]));
                s.request_effect(builder, "git.worktree_discard_request", request);
            }
        }
        // A pruning dry run only reports the stale worktrees.
        Some("prune") if dry_run => s.repo_effect(builder, "git.read", Attrs::new()),
        Some("prune") => {
            s.repo_effect(
                builder,
                "git.worktree_discard",
                attrs(&[("worktree_prune", true)]),
            );
            // The literal scan cannot tell `--expire <time>` from an
            // extra operand; the option scan consumes the value.
            if git_controls_known(&parsed) && parsed.operands.len() == 1 {
                let mut request = request_attrs(&[
                    ("force", force),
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
                request.insert(
                    "discard_mode".into(),
                    AttrValue::String("worktree_prune".into()),
                );
                request.insert("scope".into(), AttrValue::String("whole".into()));
                request.insert("broad".into(), AttrValue::Bool(true));
                s.request_effect(builder, "git.worktree_discard_request", request);
            }
        }
        _ => s.repo_effect(builder, "git.worktree_write", Attrs::new()),
    }
}
