use effinterp_proto::{
    BoundaryClass, BoundaryReason, ExecutionEdgeKind, OsDialect, PathFact, ProvenanceRef,
    ResourceExpr, ResourceIdentity,
};

use super::find_action_matches::{find_action_matches, find_root_matches};
use super::find_command_wrappers::{
    find_command_discards, find_omit_unmatched_operands, find_rm_recurses,
};
use super::{FindAction, FindDepths, FindTraversal};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{arg_node, boundary};
use crate::nest::{Transition, word_resource};
use crate::word::{Word, WordPart};

pub(super) struct FindExecAction {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) tests: Vec<Word>,
    pub(super) confirm: bool,
    pub(super) local: bool,
}

impl FindExecAction {
    pub(super) fn batched(&self, ctx: &InvocationCtx, dialect: OsDialect) -> bool {
        ctx.argv
            .get(self.end)
            .and_then(Word::as_literal)
            .is_some_and(|word| word == "+" || dialect == OsDialect::Macos && word.starts_with('+'))
    }
}

#[derive(Clone, Copy)]
pub(super) struct FindStart<'a> {
    pub(super) index: u32,
    pub(super) root: &'a Word,
    pub(super) fact: Option<&'a PathFact>,
    pub(super) missing: bool,
}

/// Plan the action with its match in place of `{}`. With a start-point list
/// whose members are unknown, keep the child and its independent operands.
#[allow(clippy::too_many_arguments)]
pub(super) fn plan_find_exec_action(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    exec: &FindExecAction,
    start_point: Option<FindStart<'_>>,
    depths: FindDepths,
    traversal: FindTraversal,
    dialect: OsDialect,
    only_child: bool,
    unmodeled_tests: &mut bool,
) {
    let FindExecAction {
        start, end, tests, ..
    } = exec;
    let command = &ctx.argv[*start..*end];
    let matches = if let Some(FindStart {
        index,
        root,
        fact,
        missing,
    }) = start_point
    {
        let rm = find_rm_recurses(builder, ctx, command);
        let action = if only_child && rm == Some(false) {
            FindAction::RmEntries
        } else if find_command_discards(command, dialect) {
            FindAction::Discard
        } else {
            FindAction::Other
        };
        let mut matches = if missing {
            Vec::new()
        } else {
            let (matches, unmodeled) = find_action_matches(
                builder,
                ctx,
                Some(model_node),
                tests,
                (index, root),
                fact,
                depths,
                traversal,
                action,
            );
            *unmodeled_tests |= unmodeled;
            matches
        };
        if matches.is_empty()
            && command.iter().any(|word| word.as_literal() == Some("{}"))
            && rm.is_none()
            && !find_omit_unmatched_operands(builder, ctx, command)
        {
            // Even a missing match can affect the roles of the child's
            // other operands. Preserve those roles with the expression's
            // bound on what could have matched here.
            matches = find_action_matches(
                builder,
                ctx,
                None,
                tests,
                (index, root),
                None,
                depths,
                traversal,
                action,
            )
            .0;
            if matches.is_empty() {
                matches.push(find_root_matches(
                    ctx,
                    root,
                    depths.max == Some(0),
                    &Default::default(),
                ));
            }
        }
        matches
    } else {
        vec![Word::new(vec![WordPart::Unknown])]
    };
    let local = exec.local;
    let prompt = exec.confirm;
    let batches = exec.batched(ctx, dialect);
    let mut unknown_directory = false;
    let root_provenance = start_point.map_or_else(
        || vec![model_node],
        |point| ctx.argv_provenance_at(builder, point.index as usize),
    );
    let unmatched = matches.is_empty();
    for matched in matches
        .into_iter()
        .map(Some)
        .chain(unmatched.then_some(None))
    {
        let directory_match = matched
            .as_ref()
            .filter(|_| local)
            .and_then(Word::as_literal)
            .and_then(|path| {
                let (parent, file) = path.rsplit_once('/').unwrap_or((".", path));
                if file.is_empty() || parent.split('/').any(|part| part == "..") {
                    return None;
                }
                let parent = if parent.is_empty() { "/" } else { parent };
                let ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } = ctx.resolve_fs_word(&Word::literal(parent))
                else {
                    return None;
                };
                let file = if dialect == OsDialect::Macos {
                    Word::literal(file)
                } else {
                    Word::literal(format!("./{file}"))
                };
                Some((path, file))
            });
        unknown_directory |= local && directory_match.is_none();
        let replacement = if local {
            directory_match
                .as_ref()
                .map(|(_, file)| file)
                .or(matched.as_ref())
        } else {
            matched.as_ref()
        };
        let mut cmd = Vec::new();
        let mut argv_provenance = Vec::new();
        for index in *start..*end {
            let word = &ctx.argv[index];
            if word.as_literal() == Some("{}") {
                if let Some(matched) = replacement {
                    cmd.push(matched.clone());
                    argv_provenance.push(root_provenance.clone());
                }
            } else if !batches
                && let Some(spelled) = word.as_literal().filter(|word| word.contains("{}"))
            {
                let parts = spelled
                    .split("{}")
                    .enumerate()
                    .flat_map(|(index, part)| {
                        let mut parts = Vec::new();
                        if index != 0 {
                            if let Some(replacement) =
                                replacement.filter(|_| !local || directory_match.is_some())
                            {
                                parts.extend(replacement.parts.iter().cloned());
                            } else {
                                parts.push(WordPart::Unknown);
                            }
                        }
                        parts.push(WordPart::Literal(part.into()));
                        parts
                    })
                    .collect();
                cmd.push(Word::new(parts));
                argv_provenance.push(ctx.argv_provenance_at(builder, index));
            } else {
                cmd.push(word.clone());
                argv_provenance.push(ctx.argv_provenance_at(builder, index));
            }
        }
        if cmd.is_empty() {
            continue;
        }
        let arg = arg_node(builder, ctx, *start as u32);
        let (cwd, cwd_resource) = if local {
            let cwd = directory_match.as_ref().map(|(path, _)| path.as_str());
            (cwd, cwd.map(crate::value::fs_path_resource))
        } else {
            (ctx.cwd, ctx.cwd_resource.clone())
        };
        ctx.nest.nest(
            builder,
            Transition::exec(cmd.iter().map(word_resource).collect(), cmd)
                .exec_cwd(cwd)
                .cwd(cwd_resource, ctx.cwd_node)
                .runtime_cwd(if local { cwd } else { ctx.runtime_cwd })
                .stdin(ctx.stdin.filter(|_| !prompt || dialect != OsDialect::Linux))
                .argv_provenance(Some(&argv_provenance))
                .kind(ExecutionEdgeKind::ToolModel),
            &[model_node, arg],
            ctx.depth,
        );
    }
    if unknown_directory {
        let primary = ctx.argv[start - 1].as_literal().unwrap();
        boundary(
            builder,
            model_node,
            BoundaryReason::MODEL_COVERAGE,
            BoundaryClass::Unresolved,
            &["filesystem", "process"],
            &format!(
                "find {primary} runs in the directory of each match, which is not fully known"
            ),
        );
    }
}
