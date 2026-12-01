use effinterp_proto::ProvenanceRef;

use super::PkgMgr;
use super::package_scripts::is_package_manager_builtin;
use crate::builder::PlanBuilder;
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

/// Bun 1.4 runs a script or file shorthand (`bun --cwd <dir> <script|file>`)
/// from `<dir>` with either `--cwd` spelling. Only the joined `--cwd=<dir>`
/// applies to `run`; the separated one leaves `run` without its script and
/// makes `x` a script name. `bun --cwd=<dir> x ...` still launches the package
/// from the original cwd. Other built-in subcommands keep the manager's
/// option boundary.
pub(super) fn bun_cwd_dispatch(
    model: &PkgMgr,
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
) -> bool {
    let word = |index: usize| ctx.argv.get(index).and_then(Word::as_literal);
    let mut index = 1;
    while matches!(word(index), Some("--bun" | "--silent")) {
        index += 1;
    }
    let (directory, next) = match word(index) {
        Some("--cwd") if ctx.argv.len() > index + 1 => (ctx.argv[index + 1].clone(), index + 2),
        Some(option) if option.starts_with("--cwd=") => {
            (Word::literal(&option["--cwd=".len()..]), index + 1)
        }
        _ => return false,
    };
    let joined = next == index + 1;
    let moves = match word(next) {
        Some("run") if joined => true,
        Some("x") if joined => false,
        Some(shorthand)
            if !shorthand.starts_with('-') && !is_package_manager_builtin("bun", shorthand) =>
        {
            true
        }
        _ => return false,
    };
    let kept = (0..index).chain(next..ctx.argv.len());
    let argv = kept
        .clone()
        .map(|index| ctx.argv[index].clone())
        .collect::<Vec<_>>();
    let provenance = kept
        .map(|index| ctx.argv_provenance_at(builder, index))
        .collect::<Vec<_>>();
    let (cwd, cwd_resource, runtime_cwd, cwd_node) = if moves {
        ctx.command_cwd(builder, Some(((next - 1) as u32, &directory)))
    } else {
        (
            ctx.cwd.map(str::to_string),
            ctx.cwd_resource.clone(),
            ctx.runtime_cwd.map(str::to_string),
            ctx.cwd_node,
        )
    };
    let ctx = InvocationCtx {
        argv: &argv,
        stdin: ctx.stdin,
        argv_provenance: Some(&provenance),
        cwd: cwd.as_deref(),
        cwd_resource,
        runtime_cwd: runtime_cwd.as_deref(),
        scope: ctx.scope,
        cwd_node,
        nest: ctx.nest,
        depth: ctx.depth,
        model_stack: ctx.model_stack.clone(),
    };
    model.apply(builder, &ctx, model_node);
    true
}
