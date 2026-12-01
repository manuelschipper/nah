use effinterp_proto::{PathFact, PathKind, ProvenanceRef, ResourceExpr, ResourceIdentity};

use super::find_action_matches::{find_action_matches, find_root_matches};
use super::find_arguments::{
    FindOperator::{Close, Comma, Not, Open, Or},
    find_operator,
};
use super::find_expression::{
    find_conjunction, find_expression, find_narrowing, find_selects_every_file,
};
use super::find_patterns::find_path_selects_every_entry;
use super::{FindAction, FindDepths, FindTraversal};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{Attrs, attrs, fs_arg_effect};
use crate::word::Word;

/// Records a find delete for one start path. An earlier action's exit
/// status may narrow the selection even when the tests reach the whole tree.
#[allow(clippy::too_many_arguments)]
pub(super) fn emit_find_delete(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    root: &Word,
    root_fact: Option<&PathFact>,
    depths: FindDepths,
    traversal: FindTraversal,
    trailing_slash: bool,
    delete_tests: Option<&(Vec<Word>, bool)>,
    branch_tests: Option<&[Word]>,
    ends_at_delete: bool,
    only_delete: bool,
    later_delete: bool,
    selector: Option<(&str, &Word)>,
    unmodeled_tests: &mut bool,
) {
    if delete_tests.is_none() || depths.max.is_some_and(|max| max < depths.min) {
        return;
    }
    let emit_selection = |builder: &mut PlanBuilder, resource, attributes| {
        let arg = crate::models::common::fs_arg_node(builder, ctx, index, root);
        builder.effect(effinterp_proto::Effect {
            request_assurance: effinterp_proto::RequestAssurance::Exact,
            id: Default::default(),
            operation: effinterp_proto::Operation::new("filesystem.delete"),
            resource,
            attributes,
            modality: effinterp_proto::Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance: vec![arg, model_node],
        });
    };
    let roots_only = depths.max == Some(0);
    // `-delete` removes the entries its tests select, as an
    // `-exec rm {} +` there would be passed them. Tests that select
    // every entry, or may select the start path, keep the model of
    // its whole tree. Where a test the model does not apply, or a
    // depth bound, may leave part of that tree in place, the whole
    // tree is not established and the boundary says so.
    // Whether the tests select every entry, or every regular file,
    // below the start path, so no test is a selector of some of them.
    let mut whole = false;
    // Whether an earlier action leaves the tests unapplied, so that only a
    // name selection, not the whole tree, says what the delete can reach.
    let mut narrowed_by_action = false;
    let named = delete_tests.and_then(|(tests, after_action)| {
        let conjunction = find_conjunction(tests);
        // A name or path that every entry matches narrows nothing,
        // nor does a negated one that only the start path matches.
        let selects_all = find_expression(tests)
            .and_then(|expression| find_narrowing(&expression, traversal, Some(root.as_literal()?)))
            .is_some_and(|(narrowing, exact)| exact && narrowing.is_none())
            || conjunction.as_ref().is_some_and(|conjunction| {
                conjunction.types.is_empty()
                    && !conjunction.filtered
                    && !conjunction
                        .names
                        .iter()
                        .any(|(name, _)| name.chars().any(|character| character != '*'))
                    && root.as_literal().is_some_and(|spelled| {
                        conjunction
                            .paths
                            .iter()
                            .all(|(path, _)| find_path_selects_every_entry(path, spelled))
                    })
            });
        if selects_all && !after_action {
            *unmodeled_tests |= depths.max.is_some_and(|max| max > 0);
            whole = true;
            return None;
        }
        // Every regular file below the start path is the whole of
        // what the tree holds, so the delete stays one of the tree. So it
        // does where the delete's own branch selects every file, beside
        // the earlier branch's action, which takes some of them first.
        let branch_selects_every_file = branch_tests
            .is_some_and(|branch| find_selects_every_file(branch, depths, root.as_literal()));
        if branch_selects_every_file || find_selects_every_file(tests, depths, root.as_literal()) {
            // These predicates can only narrow what is visited. On an
            // observed missing root there is no difference to leave open.
            *unmodeled_tests |= branch_selects_every_file
                || !ends_at_delete
                || root_fact.is_none_or(|fact| fact.kind != PathKind::Missing);
            whole = true;
            return None;
        }
        // The name globs do not spell a case-insensitive test here.
        if conjunction.is_some_and(|conjunction| {
            conjunction
                .names
                .iter()
                .chain(&conjunction.paths)
                .any(|(_, fold)| *fold)
        }) {
            *unmodeled_tests = true;
            return None;
        }
        let action = if only_delete {
            FindAction::DeleteEntries
        } else {
            FindAction::Discard
        };
        let (matches, unmodeled) = find_action_matches(
            builder,
            ctx,
            Some(model_node),
            tests,
            (index, root),
            root_fact,
            depths,
            traversal,
            action,
        );
        // Whether `matches` is the start path's whole tree, narrowed only
        // by the entry kinds and names `tests` leave out.
        let reaches_whole_root = |tests: &[Word], matches: &[Word]| {
            let narrowing = find_expression(tests)
                .and_then(|expression| find_narrowing(&expression, traversal, None))
                .unwrap_or_default()
                .0;
            let whole = find_root_matches(ctx, root, roots_only, &narrowing);
            (
                matches
                    .iter()
                    .any(|matched| matched == root || *matched == whole),
                narrowing,
            )
        };
        let (whole_root, narrowing) = reaches_whole_root(tests, &matches);
        // The delete of the whole tree below does not say which
        // entries a narrowed selection leaves in place.
        if whole_root {
            let unmodeled = unmodeled || !narrowing.is_none();
            if !*after_action {
                *unmodeled_tests |= unmodeled;
                return None;
            }
            // After an earlier action, the delete's own branch may select
            // less than the whole tree, as its tests would before a lone
            // `-delete`; the earlier branch only takes some of those.
            if let Some(branch) = branch_tests {
                let (matches, _) = find_action_matches(
                    builder,
                    ctx,
                    Some(model_node),
                    branch,
                    (index, root),
                    root_fact,
                    depths,
                    traversal,
                    action,
                );
                if !reaches_whole_root(branch, &matches).0 {
                    return Some((matches, true));
                }
            }
            // A name selection of the last branch still holds every entry
            // the delete can reach.
            narrowed_by_action = true;
            return None;
        }
        Some((matches, unmodeled || *after_action))
    });
    if let Some((matches, unmodeled)) = named {
        *unmodeled_tests |= unmodeled;
        for matched in matches {
            for resource in crate::paths::separate_word_path_union(
                ctx.resolve_fs_word(&matched),
                &matched,
                true,
            ) {
                emit_selection(builder, resource, Attrs::new());
            }
        }
    } else {
        let selector = selector.filter(|_| !whole);
        let name_selection = selector.and_then(|(predicate, value)| {
            find_name_selection(ctx, root, predicate, value, roots_only)
        });
        // A later `-delete` reaches what the expression before it leaves
        // unselected, which the model does not compute: every entry of the
        // start path's tree is one it may delete, and the boundary says the
        // selection may be narrower. A name selection is already a
        // may-delete of every entry the action could reach.
        *unmodeled_tests |=
            (narrowed_by_action || later_delete && !whole) && name_selection.is_none();
        let mut resource = name_selection.unwrap_or_else(|| {
            if selector.is_some() {
                ctx.resolve_fs_word(&find_root_matches(
                    ctx,
                    root,
                    roots_only,
                    &Default::default(),
                ))
            } else {
                ctx.resolve_fs_word(root)
            }
        });
        // `find link/ -delete` starts in the directory the link points
        // at and deletes everything below it.
        if selector.is_none() && trailing_slash {
            crate::models::common::follow_final_link(builder, &mut resource, &[model_node]);
        }
        // `find link/.. -delete` starts in the parent of the link's
        // target, as its read does; a start path that cannot be
        // traversed deletes nothing. When the host leaves that parent
        // unresolved, the lexical collapse stays, beside the boundary.
        if selector.is_none() {
            let lexical = resource.clone();
            if !crate::models::common::follow_parent_links(
                builder,
                ctx,
                root,
                &mut resource,
                &[model_node],
            ) {
                return;
            }
            if matches!(resource, ResourceExpr::Unresolved { .. }) {
                resource = lexical;
            }
        }
        if index != 0
            && depths.min > 0
            && traversal == FindTraversal::Physical
            && selector.is_none()
            && let ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } = &resource
        {
            // Child patterns preserve the tree loss at positive depth
            // when find has an explicit start operand.
            let base = crate::paths::escape_fs_glob_path(path.trim_end_matches('/'));
            for name in ["*", ".*"] {
                emit_selection(
                    builder,
                    ResourceExpr::Pattern {
                        pattern: effinterp_proto::ResourcePattern::FsPath {
                            glob: format!("{base}/{name}"),
                            narrowing: Default::default(),
                        },
                    },
                    attrs(&[("recursive", true)]),
                );
            }
            return;
        }
        fs_arg_effect(
            builder,
            ctx,
            model_node,
            index,
            root,
            "filesystem.delete",
            resource,
            if roots_only || selector.is_some() {
                Attrs::new()
            } else {
                attrs(&[("recursive", true)])
            },
        );
    }
}

/// A positive selector before `-delete` limits which visited entries reach the
/// action. Disjunction and negation can instead make deletion run when the
/// selector is false, so those expressions retain the whole-root model.
pub(super) fn find_positive_delete_selector(expression: &[Word]) -> Option<(&str, &Word)> {
    let operator = |word: &Word| word.as_literal().and_then(find_operator);
    let or = |word: &Word| operator(word) == Some(Or);
    if expression
        .iter()
        .any(|word| matches!(operator(word), Some(Not | Comma)))
        || expression.iter().any(or)
            && expression
                .iter()
                .any(|word| matches!(operator(word), Some(Open | Close)))
    {
        return None;
    }
    // `-a` binds tighter than `-o`, so every entry the action reaches
    // satisfies the last `-o` branch before it.
    let branch = expression.rsplit(or).next()?;
    branch.windows(2).find_map(|pair| {
        let predicate = pair[0].as_literal()?;
        if matches!(predicate, "-name" | "-path") && pair[1].as_literal() == Some("*") {
            return None;
        }
        matches!(predicate, "-name" | "-path" | "-newer").then_some((predicate, &pair[1]))
    })
}

fn find_name_selection(
    ctx: &InvocationCtx,
    root: &Word,
    predicate: &str,
    value: &Word,
    roots_only: bool,
) -> Option<ResourceExpr> {
    if predicate != "-name" || roots_only {
        return None;
    }
    let name = value.as_literal()?;
    if name == "*" || name.contains('/') {
        return None;
    }
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = ctx.resolve_fs_word(root)
    else {
        return None;
    };
    let descendants = ResourceExpr::Pattern {
        pattern: effinterp_proto::ResourcePattern::FsPath {
            glob: format!(
                "{}/**/{name}",
                crate::paths::escape_fs_glob_path(path.trim_end_matches('/'))
            ),
            narrowing: Default::default(),
        },
    };
    let root_name = root.as_literal().map(crate::models::args::basename);
    if root_name.is_some_and(|root_name| effinterp_proto::glob_match(name, root_name) == Ok(true)) {
        Some(ResourceExpr::Union {
            alternatives: vec![ctx.resolve_fs_word(root), descendants],
        })
    } else {
        Some(descendants)
    }
}
