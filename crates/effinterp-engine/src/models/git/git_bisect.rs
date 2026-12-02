//! `git bisect`: the command `git bisect run` starts at every commit it
//! checks out. The checkouts and the `refs/bisect` updates of every bisect
//! form stay unmodeled.

use crate::builder::PlanBuilder;
use crate::models::common::arg_node;

use super::git_config::shell_alias_cwd;
use super::git_configured_programs::{GitLaunch, launch_at_top_level};
use super::{SubCtx, unmodeled_subcommand_boundary};

/// Plans `git bisect`. `run` hands its arguments, quoted, to the shell
/// (builtin/bisect.c `bisect_run`), which runs them as the argv they
/// spell, from the work tree's top level.
pub(super) fn bisect(builder: &mut PlanBuilder, s: &SubCtx) {
    unmodeled_subcommand_boundary(builder, s, "git subcommand \"bisect\" (possibly an alias)");
    let Some(("run", command)) = s
        .rest
        .split_first()
        .and_then(|(action, command)| Some((action.as_literal()?, command)))
    else {
        return;
    };
    if command.is_empty() {
        return;
    }
    let first = s.rest_offset + 1;
    let provenance = (0..command.len())
        .map(|offset| vec![arg_node(builder, s.ctx, first + offset as u32)])
        .collect();
    let top = shell_alias_cwd(builder, s.ctx, s.globals, s.sub_index);
    let launch = GitLaunch::shown(top.as_deref(), command.to_vec(), provenance);
    launch_at_top_level(builder, s, launch);
}
