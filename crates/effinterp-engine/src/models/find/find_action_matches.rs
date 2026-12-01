use effinterp_proto::{PathFact, PathKind, ProvenanceRef, ResourceExpr, ResourceIdentity};

use super::find_expression::{
    find_conjunction, find_expression, find_narrowing, find_selects_every_file,
};
use super::find_listed_matches::find_listed_matches;
use super::find_path_observation::{find_observe, find_type_letter};
use super::find_patterns::{
    find_entry_name, find_fnmatch, find_name_globs, find_path_glob, find_path_selects_every_entry,
    find_pattern_names, find_pattern_tokens,
};
use super::{FIND_MAX_DEPTH_GLOBS, FindAction, FindDepths, FindTraversal};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::word::{Word, WordPart};

/// The paths an action guarded by `tests` receives from the start path
/// `root`, each passed on its own, and whether some test the model cannot
/// apply may narrow them (the caller then raises a boundary).
///
/// A start path the tests may select keeps the whole-tree word, since the
/// action then reaches it and everything below; that word states the entry
/// kinds and names the tests leave out (`find_narrowing`), so a reader can
/// tell `find DIR -type d` from `find DIR`. A start path selected by its
/// name is passed as itself, beside the entries of that name below it.
/// A listed partial leaf cleanup also keeps the entries separate.
/// Otherwise only entries below
/// it can match. An entry whose exact name the tests spell is looked up, and
/// passed as that path when it exists and passes every test; deeper entries
/// are selected by the name's glob within the depth bounds. A glob cannot
/// carry `-type`, a `-path` or another filter. An entry type, negation or
/// alternatives are applied to the entries the host lists
/// (`find_listed_matches`); without a listing, a selection those narrow keeps
/// the name's globs and is reported as possibly narrower. Without a name, a
/// selection of every entry is spelled as the start path's children, as is
/// a listing whose every top-level entry a removing command is passed.
#[allow(clippy::too_many_arguments)]
pub(super) fn find_action_matches(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    observation_site: Option<ProvenanceRef>,
    tests: &[Word],
    (index, root): (u32, &Word),
    root_fact: Option<&PathFact>,
    depths: FindDepths,
    traversal: FindTraversal,
    action: FindAction,
) -> (Vec<Word>, bool) {
    let removes = action.discards();
    let spelled_depths = depths;
    let depths = depths.at_start(ctx, root, root_fact, traversal);
    if depths.max.is_some_and(|max| max < depths.min) {
        return (Vec::new(), false);
    }
    let roots_only = depths.max == Some(0);
    let conjunction = find_conjunction(tests);
    // What the tests say of every entry the action runs for, which the
    // root-wide selection below carries instead of losing.
    let (narrowing, exact) = match find_expression(tests) {
        Some(expression) => match find_narrowing(&expression, traversal, None) {
            Some(narrowing) => narrowing,
            None => return (Vec::new(), false),
        },
        None => Default::default(),
    };
    let resolved = match (root.as_literal(), ctx.resolve_fs_word(root)) {
        (
            Some(spelled),
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            },
        ) => Some((spelled, path)),
        _ => None,
    };
    // A glob carries a name. An entry type, a path test, or an expression
    // with negation or alternatives, is applied to the entries the host
    // lists, and so are a name's tests for a command that removes what it is
    // passed: the entries the listing names are what it deletes, where the
    // globs would name only the start path as the folder they delete under.
    // A command that removes every regular file below the start path
    // empties the tree however few entries it holds now, so it is passed the
    // tree below rather than a list of files.
    if let Some((spelled, path)) = &resolved
        && let Some(model_node) = observation_site
        && !(removes && find_selects_every_file(tests, depths, Some(spelled)))
        && conjunction.as_ref().is_none_or(|tests| {
            removes && !tests.names.is_empty()
                || !tests.types.is_empty()
                // A path test that every entry passes narrows nothing, and
                // the action then works through the whole tree.
                || tests
                    .paths
                    .iter()
                    .any(|(pattern, _)| !find_path_selects_every_entry(pattern, spelled))
        })
        && let Some(listed) = find_listed_matches(
            builder, ctx, model_node, tests, root, spelled, path, root_fact, depths, traversal,
            action,
        )
        // Listed only for its names, an entry whose name the model cannot
        // test, as against `[[=s=]]`, is kept as a match, which the globs
        // bound more closely.
        && !(listed.narrower
            && conjunction.as_ref().is_some_and(|tests| {
                tests.types.is_empty() && !tests.filtered && !tests.names.is_empty()
            }))
    {
        if !listed.before_unread_step {
            return (listed.matches, listed.narrower);
        }
        // Beside the entries the listing names, the selection an unlisted
        // start path gets covers those an unread step may have added.
        let (unlisted, narrower) = find_action_matches(
            builder,
            ctx,
            None,
            tests,
            (index, root),
            root_fact,
            spelled_depths,
            traversal,
            action,
        );
        return (
            [listed.matches, unlisted].concat(),
            listed.narrower || narrower,
        );
    }
    // -P tests a linked start path as the link itself and does not descend
    // through it; -H and -L follow it.
    let unfollowed_link = traversal == FindTraversal::Physical
        && root_fact.is_some_and(|fact| fact.kind == PathKind::Symlink);
    // Removing every regular file below a directory is the loss of its tree,
    // so the command is passed the tree, narrowed to the kinds the tests
    // admit, rather than a glob of the entries below it. The start path
    // itself stays, which the boundary reports.
    if removes
        && resolved.is_some()
        && !roots_only
        && !unfollowed_link
        && root_fact.is_none_or(|fact| {
            find_type_letter(fact, traversal != FindTraversal::Physical) == Some('d')
        })
        && find_selects_every_file(
            tests,
            depths,
            resolved.as_ref().map(|(spelled, _)| *spelled),
        )
    {
        return (
            vec![find_root_matches(ctx, root, roots_only, &narrowing)],
            true,
        );
    }
    // The selection names the start path whatever the tests say of it, so it
    // is exact only where the narrowing admits that path too.
    let start_admitted = resolved.as_ref().is_some_and(|(spelled, _)| {
        root_fact
            .and_then(|fact| find_type_letter(fact, traversal != FindTraversal::Physical))
            .and_then(|kind| match kind {
                'd' => Some(effinterp_proto::FsEntryKind::Directory),
                'f' => Some(effinterp_proto::FsEntryKind::File),
                'l' => Some(effinterp_proto::FsEntryKind::Symlink),
                _ => None,
            })
            .is_some_and(|kind| narrowing.admits(kind, find_entry_name(spelled)))
    });
    let (Some(tests), Some((spelled, path))) = (conjunction, resolved.as_ref()) else {
        // Synthesize child patterns only from a concrete start operand.
        // The implicit cwd can result from an empty shell expansion.
        if index != 0
            && traversal == FindTraversal::Physical
            && depths.min > 0
            && let Some((_, path)) = &resolved
        {
            let base = crate::paths::escape_fs_glob_path(path.trim_end_matches('/'));
            let globs = find_depth_globs(builder, &base, depths.min, depths.max, None)
                .unwrap_or_else(|| vec![format!("{base}/*/**"), format!("{base}/.*/**")]);
            return (
                globs
                    .into_iter()
                    .map(|glob| find_match_word(glob, &narrowing))
                    .collect(),
                true,
            );
        }
        return (
            vec![find_root_matches(ctx, root, roots_only, &narrowing)],
            !(exact && depths.min == 0 && start_admitted),
        );
    };
    let spelled = *spelled;
    // A pattern this matcher does not read leaves every test answer open.
    let unread = tests
        .names
        .iter()
        .chain(&tests.paths)
        .any(|(pattern, _)| find_pattern_tokens(pattern).is_none());
    let root_kind = match root_fact {
        Some(fact) => find_type_letter(fact, traversal != FindTraversal::Physical),
        None => (matches!(spelled, "." | ".." | "/") || spelled.ends_with('/')).then_some('d'),
    };
    let start_selected = tests.matches_find_entry(spelled, root_kind);
    let mut matches = Vec::new();
    // A name test the start path passes selects it and the entries of that
    // name below it, not everything it holds: the start path is passed as
    // itself, and the name's globs below select the rest.
    if depths.min == 0
        && start_selected == Some(true)
        && !roots_only
        && !unfollowed_link
        && !tests.required_find_name_patterns().is_empty()
    {
        matches.push(root.clone());
    } else if depths.min == 0 && start_selected != Some(false) {
        let matches = if unfollowed_link {
            root.clone()
        } else {
            find_root_matches(ctx, root, roots_only, &narrowing)
        };
        // The subtree carries entry kinds and excluded names. Any other
        // filter, or a start path the tests are not known to select, keeps
        // its conservative reach behind the selection boundary.
        return (
            vec![matches],
            !(exact && start_selected == Some(true))
                && (unread || !tests.types.is_empty() || tests.filtered),
        );
    }
    if roots_only || unfollowed_link || root_kind.is_some_and(|kind| kind != 'd') {
        return (matches, unread);
    }

    let base = crate::paths::escape_fs_glob_path(path.trim_end_matches('/'));
    let glob = |pattern: String| Word::new(vec![WordPart::Glob(pattern)]);
    let names = tests.required_find_name_patterns();
    // Tests a name glob cannot carry. A `-path '*/NAME'` only restates a name.
    let narrowed = !tests.types.is_empty()
        || tests.filtered
        || tests.paths.iter().any(|(pattern, _)| {
            !pattern
                .strip_prefix("*/")
                .is_some_and(|name| names.iter().any(|(named, _)| named == name))
        });
    let mut unmodeled = unread || narrowed;
    // A `-path '*/DIR/*'` passes only entries below a `DIR` directory. Unless
    // the start path already passes through one, that directory lies below
    // it, between the start path and the entry.
    let through = tests.paths.iter().find_map(|(pattern, fold)| {
        let dir = pattern.strip_prefix("*/")?.strip_suffix("/*")?;
        (!*fold
            && !dir.is_empty()
            && !dir.contains(['*', '?', '[', '\\', '/'])
            && !format!("{spelled}/").contains(&format!("/{dir}/")))
        .then(|| crate::paths::escape_fs_glob_path(dir))
    });
    // Every entry below the start path, when no narrower selection is spelled.
    let descendants = || vec![glob(format!("{base}/*/**")), glob(format!("{base}/.*/**"))];
    let chosen = names
        .iter()
        .find(|(pattern, fold)| find_pattern_names(pattern, *fold).is_some())
        .or(names.first());
    let Some((pattern, fold)) = chosen else {
        if depths.min <= 1
            && tests.types.is_empty()
            && !tests.filtered
            && tests
                .paths
                .iter()
                .all(|(pattern, _)| find_path_selects_every_entry(pattern, spelled))
        {
            let mut matches = vec![glob(format!("{base}/*")), glob(format!("{base}/.*"))];
            if depths.max.is_none_or(|max| max >= 2) {
                matches.push(glob(format!("{base}/*/**")));
                matches.push(glob(format!("{base}/.*/**")));
            }
            return (matches, unmodeled);
        }
        // Tests no glob carries exactly, with no listing to apply them to
        // (the host refused one, or they selected more entries than are
        // passed one by one): the action receives some of the entries below
        // the start path, possibly none, and the selection says so rather
        // than naming them all.
        let subset = |pattern: String, subset: effinterp_proto::FsSubset| {
            Word::new(vec![WordPart::Value(ResourceExpr::Pattern {
                pattern: effinterp_proto::ResourcePattern::FsPath {
                    glob: pattern,
                    narrowing: effinterp_proto::FsNarrowing {
                        subset,
                        ..narrowing.clone()
                    },
                },
            })])
        };
        // A path test names the directories its entries lie under, which the
        // glob keeps. One whose pattern no glob spells keeps every entry
        // below the start path, as the whole selection.
        let paths = tests
            .paths
            .iter()
            .filter(|(pattern, _)| !find_path_selects_every_entry(pattern, spelled))
            .collect::<Vec<_>>();
        if let Some(named) = paths
            .iter()
            .find_map(|(pattern, fold)| find_path_glob(pattern, *fold, spelled, &base))
        {
            return (
                vec![subset(named, effinterp_proto::FsSubset::Named)],
                unmodeled,
            );
        }
        let below = |pattern: String| {
            if narrowed && paths.is_empty() {
                subset(pattern, effinterp_proto::FsSubset::Unnamed)
            } else {
                glob(pattern)
            }
        };
        let min = depths.min.max(1);
        if narrowed && min == 1 && depths.max.is_none() {
            return (vec![below(format!("{base}/**"))], unmodeled);
        }
        return match find_depth_globs(builder, &base, min, depths.max, None) {
            Some(globs) => (globs.into_iter().map(below).collect(), unmodeled),
            None => (
                vec![
                    below(format!("{base}/*/**")),
                    below(format!("{base}/.*/**")),
                ],
                true,
            ),
        };
    };
    let globs = find_name_globs(pattern, *fold);
    // The name globs from depth `min`. A test they cannot carry keeps them,
    // and the caller's boundary says they may select less. A name they cannot
    // spell keeps every entry, and more levels than the globs are allowed to
    // spell keep every depth.
    let mut select = |builder: &mut PlanBuilder, min: usize, matches: &mut Vec<Word>| {
        if depths.max.is_some_and(|max| max < min) {
            return;
        }
        let Some(globs) = &globs else {
            unmodeled = true;
            matches.extend(
                find_depth_globs(builder, &base, min, depths.max, None)
                    .map_or_else(descendants, |globs| globs.into_iter().map(glob).collect()),
            );
            return;
        };
        for name in globs {
            if let Some(dir) = &through
                && depths.max.is_none()
                && min <= 2
            {
                matches.push(glob(format!("{base}/**/{dir}/**/{name}")));
                continue;
            }
            match find_depth_globs(builder, &base, min, depths.max, Some(name)) {
                Some(selected) => matches.extend(selected.into_iter().map(glob)),
                None => {
                    unmodeled = true;
                    matches.push(glob(format!("{base}/**/{name}")));
                }
            }
        }
    };
    if let Some(literals) = find_pattern_names(pattern, *fold) {
        let literals: Vec<String> = literals
            .into_iter()
            .filter(|name| {
                names
                    .iter()
                    .all(|(pattern, fold)| find_fnmatch(pattern, name, *fold) != Some(false))
            })
            .collect();
        if literals.is_empty() {
            return (matches, unread);
        }
        if depths.min <= 1 {
            for name in &literals {
                let entry = format!("{}/{name}", path.trim_end_matches('/'));
                let entry_spelling = if spelled.ends_with('/') {
                    format!("{spelled}{name}")
                } else {
                    format!("{spelled}/{name}")
                };
                let fact = observation_site.and_then(|site| find_observe(builder, &entry, site));
                if fact
                    .as_ref()
                    .is_some_and(|fact| fact.kind == PathKind::Missing)
                {
                    continue;
                }
                let kind = fact
                    .as_ref()
                    .and_then(|fact| find_type_letter(fact, traversal == FindTraversal::Logical));
                if tests.matches_find_entry(&entry_spelling, kind) != Some(false) {
                    matches.push(Word::literal(entry));
                }
            }
        }
        select(builder, depths.min.max(2), &mut matches);
    } else {
        select(builder, depths.min.max(1), &mut matches);
    }
    (matches, unmodeled)
}

/// Globs for the entries from depth `min` (at least 1) to `max` below `base`
/// whose name glob `name` matches, or every entry for `None`. A glob's `*`
/// skips hidden entries, so each level is spelled both as `*` and `.*`.
/// `None` once that would take more than sixteen globs, checked before each
/// level doubles them, or when the plan's step budget runs out.
fn find_depth_globs(
    builder: &mut PlanBuilder,
    base: &str,
    min: usize,
    max: Option<usize>,
    name: Option<&str>,
) -> Option<Vec<String>> {
    // The levels spelled before the glob's end: a name sits one level below
    // them, and an unbounded glob ends in `**`.
    let (first, last) = match (max, name) {
        (Some(max), Some(_)) => (min - 1, max - 1),
        (Some(max), None) => (min, max),
        (None, Some(_)) => (min - 1, min - 1),
        (None, None) => (min, min),
    };
    let mut prefixes = vec![String::new()];
    let mut globs = Vec::new();
    for depth in 0..=last {
        if depth >= first {
            if globs.len() + prefixes.len() > FIND_MAX_DEPTH_GLOBS {
                return None;
            }
            if !builder.budget().try_charge_steps(prefixes.len() as u64) {
                builder.note_saturated("max_analysis_steps");
                return None;
            }
            globs.extend(prefixes.iter().map(|prefix| match (max, name) {
                (Some(_), Some(name)) => format!("{base}{prefix}/{name}"),
                (Some(_), None) => format!("{base}{prefix}"),
                (None, Some(name)) => format!("{base}{prefix}/**/{name}"),
                (None, None) => format!("{base}{prefix}/**"),
            }));
        }
        if depth < last {
            if globs.len() + prefixes.len() * 2 > FIND_MAX_DEPTH_GLOBS {
                return None;
            }
            prefixes = prefixes
                .iter()
                .flat_map(|prefix| [format!("{prefix}/*"), format!("{prefix}/.*")])
                .collect();
        }
    }
    Some(globs)
}

/// The start path and everything below it: the root-wide selection of an
/// action that works through the whole tree. `narrowing` states which of the
/// entries below the start path the tests leave out.
pub(super) fn find_root_matches(
    ctx: &InvocationCtx,
    root: &Word,
    roots_only: bool,
    narrowing: &effinterp_proto::FsNarrowing,
) -> Word {
    if roots_only {
        return root.clone();
    }
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = ctx.resolve_fs_word(root)
    else {
        return Word::new(vec![WordPart::Unknown]);
    };
    let base = crate::paths::escape_fs_glob_path(path.trim_end_matches('/'));
    let descendants = find_match_word(format!("{base}/**"), narrowing);
    Word::new(vec![WordPart::Union(vec![root.clone(), descendants])])
}

fn find_match_word(glob: String, narrowing: &effinterp_proto::FsNarrowing) -> Word {
    // A glob word carries only its text, so a narrowed selection is passed as
    // the resource it resolves to.
    Word::new(vec![if narrowing.is_none() {
        WordPart::Glob(glob)
    } else {
        WordPart::Value(ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath {
                glob,
                narrowing: narrowing.clone(),
            },
        })
    }])
}
