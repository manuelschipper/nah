use effinterp_proto::{
    ObservationOutcome, ObservationQuery, OsDialect, PathFact, PathKind, ProvenanceKind,
    ProvenanceRef, ResourceExpr, ResourceIdentity,
};

use super::find_action_matches::{find_action_matches, find_root_matches};
use super::find_arguments::find_fixed_value_test;
use super::find_command_wrappers::find_command_discards;
use super::find_expression::{find_expression, find_narrowing};
use super::find_listed_matches::find_listed_matches;
use super::{FindAction, FindDepths, FindTraversal};
use crate::builder::{PlanBuilder, WrittenSource};
use crate::models::subprocess::xargs::{xargs_input_items, xargs_replacement_lines};
use crate::models::{InvocationCtx, PrintedPathConsumer, PrintedPathDelimiter, PrintedPaths};
use crate::word::Word;

/// Records the path operands a single-root find listing hands to its reader.
/// Returns whether xargs may cut a printed name into other operands.
#[allow(clippy::too_many_arguments)]
pub(super) fn record_find_printed_paths(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    roots: &[(u32, Word)],
    root_facts: &[Option<PathFact>],
    expression: &[Word],
    tests: &[Word],
    depths: FindDepths,
    traversal: FindTraversal,
    dialect: OsDialect,
    unmodeled_tests: &mut bool,
) -> bool {
    if matches!(
        builder.stdout_paths_consumer,
        Some(PrintedPathConsumer::Tar)
    ) {
        if traversal == FindTraversal::Physical
            && let [(_, root)] = roots
        {
            record_tar_paths(
                builder,
                ctx,
                model_node,
                root,
                root_facts[0].as_ref(),
                expression,
                tests,
                depths,
            );
        }
        return false;
    }
    let mut cut_names = false;
    // Only a single-root listing whose tests are a conjunction of depth
    // bounds and name, path and type tests can supply path operands, and
    // only where the model applies every one of them; a remover is also
    // passed them where further tests that only filter, as `-newer`, may
    // leave it fewer. Other predicates,
    // operators and actions keep xargs input unknown, as do indirect
    // consumers and other delimiter modes. `-P` is the default traversal;
    // under `-H` and `-L` only a remover is passed a selection, the one
    // `-exec` would pass it, and other commands keep their input unknown.
    let consumer = match builder.stdout_paths_consumer.clone() {
        Some(PrintedPathConsumer::Xargs(consumer)) => Some(PathItemReader {
            removes: find_command_discards(&consumer.command, dialect),
            nul: consumer.nul,
            lines: consumer.lines,
            batched: consumer.batched,
            keeps_item_effects: false,
        }),
        // A loop is judged only by what it deletes or empties of each item.
        Some(PrintedPathConsumer::LoopItems { nul, lines, .. }) => Some(PathItemReader {
            removes: true,
            nul,
            lines,
            batched: false,
            keeps_item_effects: true,
        }),
        Some(PrintedPathConsumer::Tar) | None => None,
    };
    if let Some(consumer) = consumer
        && (traversal == FindTraversal::Physical || consumer.removes)
        && roots.len() == 1
        && expression
            .iter()
            .map(Word::as_literal)
            .collect::<Option<Vec<_>>>()
            .and_then(|expression| {
                find_tested_print(&expression, consumer.removes)
            })
            == Some(consumer.nul)
        // A missing start point prints nothing. The conservative action
        // bound below must not certify it as an xargs operand.
        && root_facts[0]
            .as_ref()
            .is_none_or(|fact| fact.kind != PathKind::Missing)
        && (consumer.nul || consumer.removes)
    {
        let (index, root) = &roots[0];
        let fact = root_facts[0].as_ref();
        let output_depths = FindDepths {
            min: depths.min,
            max: if fact.is_some_and(|fact| fact.kind == PathKind::File) {
                Some(0)
            } else {
                depths.max
            },
        };
        // A command that removes or empties its operands is passed what
        // `-exec` would pass it: the start path's tree where the tests
        // select every file in it.
        let removes = consumer.removes;
        let (matches, unmodeled) = find_action_matches(
            builder,
            ctx,
            Some(model_node),
            tests,
            (*index, root),
            fact,
            output_depths,
            traversal,
            if removes {
                FindAction::Discard
            } else {
                FindAction::Other
            },
        );
        let narrowing = find_expression(tests)
            .and_then(|expression| find_narrowing(&expression, traversal, None))
            .unwrap_or_default()
            .0;
        let whole_tree = removes && matches == [find_root_matches(ctx, root, false, &narrowing)];
        // The items xargs reads from the paths the host listed: under
        // `-0` each name, otherwise what it cuts from the lines find
        // prints for them.
        let items = if consumer.nul {
            Some(matches.clone())
        } else {
            find_printed_items(ctx, root, &matches, consumer.lines)
        };
        // An earlier program Nah has no model for may have added a name
        // that xargs without `-0` cuts apart.
        let unread_names = !consumer.nul && builder.budget().unread_steps() > 0;
        if whole_tree {
            // Batches of names are together every name, so a remover
            // still takes the whole tree it is passed, where a list of
            // entries would not say which batch holds which. Without
            // `-0` that holds only where no name is cut apart, or for a
            // loop, which keeps its own effects on each cut piece.
            if consumer.nul
                || consumer.keeps_item_effects
                || !unread_names
                    && find_names_survive_splitting(
                        builder, ctx, model_node, root, traversal, false,
                    )
            {
                *unmodeled_tests |= unmodeled;
                builder.record_stdout_paths(crate::models::PrintedPaths {
                    paths: matches,
                    delimiter: if consumer.nul {
                        PrintedPathDelimiter::Nul
                    } else {
                        PrintedPathDelimiter::Newline
                    },
                    condition: None,
                    under: None,
                    filtered: false,
                });
            } else if unread_names
                && find_names_survive_splitting(builder, ctx, model_node, root, traversal, true)
            {
                // Each name the listing holds stays whole; a name the step
                // added may reach xargs as pieces that name any path.
                *unmodeled_tests |= unmodeled;
                cut_names = true;
                builder.record_stdout_paths(crate::models::PrintedPaths {
                    paths: [
                        matches,
                        vec![Word::new(vec![crate::word::WordPart::Unknown])],
                    ]
                    .concat(),
                    delimiter: PrintedPathDelimiter::Newline,
                    condition: None,
                    under: None,
                    filtered: false,
                });
            }
        } else if let Some(items) = items.filter(|items| {
            // Batches xargs cuts from patterns hold their entries in an
            // order the model does not know, which only a remover, to
            // whom every operand means the same, may ignore.
            !consumer.batched || removes || items.iter().all(|item| item.as_literal().is_some())
        }) {
            // Tests the model cannot apply leave a remover these matches
            // or fewer.
            *unmodeled_tests |= unmodeled;
            if !unmodeled || removes {
                builder.record_stdout_paths(crate::models::PrintedPaths {
                    paths: items,
                    delimiter: if consumer.nul {
                        PrintedPathDelimiter::Nul
                    } else {
                        PrintedPathDelimiter::Newline
                    },
                    condition: None,
                    under: None,
                    filtered: false,
                });
            }
        } else {
            // Patterns for entries the host did not list, passed without
            // `-0`, and so to a remover: a name below the start path
            // that holds a blank or a quote may reach it cut into other
            // operands.
            *unmodeled_tests |= unmodeled;
            cut_names |=
                !find_names_survive_splitting(builder, ctx, model_node, root, traversal, false);
            builder.record_stdout_paths(crate::models::PrintedPaths {
                paths: matches,
                delimiter: PrintedPathDelimiter::Newline,
                condition: None,
                under: None,
                filtered: false,
            });
        }
    }
    cut_names
}

/// How the reader of a find listing takes its printed names: whether it
/// removes or empties each one, and how it cuts them into items.
struct PathItemReader {
    removes: bool,
    nul: bool,
    lines: bool,
    batched: bool,
    /// A loop states what it deletes of the printed names beside its own
    /// effects on each item, which a name cut into pieces leaves
    /// unresolved, so the names need not survive splitting.
    keeps_item_effects: bool,
}

#[allow(clippy::too_many_arguments)]
fn record_tar_paths(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    root: &Word,
    root_fact: Option<&PathFact>,
    expression: &[Word],
    tests: &[Word],
    depths: FindDepths,
) {
    // A basename model alone does not establish a producer's output.
    let executable = builder
        .certified_executable
        .as_deref()
        .or_else(|| ctx.argv.first().and_then(Word::as_literal));
    if !executable.is_some_and(|path| super::archive_find_executable(path, ctx.os_dialect(builder)))
    {
        return;
    }
    let Some(nul) = expression
        .iter()
        .map(Word::as_literal)
        .collect::<Option<Vec<_>>>()
        .and_then(|expression| find_tested_print(&expression, false))
    else {
        return;
    };
    let (
        Some(spelled),
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        },
    ) = (root.as_literal(), ctx.resolve_fs_word(root))
    else {
        return;
    };
    let Some(super::find_listed_matches::FindListedMatches {
        matches,
        narrower: false,
        before_unread_step: false,
    }) = find_listed_matches(
        builder,
        ctx,
        model_node,
        tests,
        root,
        spelled,
        &path,
        root_fact,
        depths,
        FindTraversal::Physical,
        FindAction::Print,
    )
    else {
        return;
    };
    if let Some(paths) = matches
        .iter()
        .map(|found| find_printed_name(ctx, spelled, &path, found).map(Word::literal))
        .collect()
    {
        builder.record_stdout_paths(PrintedPaths {
            paths,
            delimiter: if nul {
                PrintedPathDelimiter::Nul
            } else {
                PrintedPathDelimiter::Newline
            },
            condition: None,
            under: None,
            filtered: false,
        });
    }
}

/// The items an `xargs` without `-0` reads from the lines find prints for
/// `matches`, each a path the host listed below the start path `root`:
/// blanks and quotes cut a line into items, or, under `-I` (`lines`), each
/// line is one item. A line xargs reads as printed keeps its match. `None`
/// when a match is a pattern, or xargs would refuse a line.
fn find_printed_items(
    ctx: &InvocationCtx,
    root: &Word,
    matches: &[Word],
    lines: bool,
) -> Option<Vec<Word>> {
    let spelled = root.as_literal()?;
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path: start },
    } = ctx.resolve_fs_word(root)
    else {
        return None;
    };
    let mut items = Vec::new();
    for found in matches {
        let printed = find_printed_name(ctx, spelled, &start, found)?;
        if name_survives_splitting(&printed) {
            items.push(found.clone());
            continue;
        }
        let cut = if lines {
            xargs_replacement_lines(&printed)?
        } else {
            xargs_input_items(&printed)?
        };
        items.extend(cut.into_iter().map(Word::literal));
    }
    Some(items)
}

fn find_printed_name(
    ctx: &InvocationCtx,
    spelled: &str,
    start: &str,
    found: &Word,
) -> Option<String> {
    // A pattern is no one line; a listed entry is absolute, but find
    // prints it with the spelling of its start path.
    found.as_literal()?;
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = ctx.resolve_fs_word(found)
    else {
        return None;
    };
    if path == start {
        return Some(spelled.to_owned());
    }
    let below = path
        .strip_prefix(start.trim_end_matches('/'))?
        .strip_prefix('/')?;
    let separator = if spelled.ends_with('/') { "" } else { "/" };
    Some(format!("{spelled}{separator}{below}"))
}

/// Whether every path find prints from the directory `root` reaches an
/// `xargs` without `-0` as one item: neither the start path as spelled nor
/// any entry the host lists below it holds a blank, a quote or a backslash
/// (`listed_names_survive_splitting`).
fn find_names_survive_splitting(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    root: &Word,
    traversal: FindTraversal,
    before_unread_steps: bool,
) -> bool {
    let (
        Some(spelled),
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        },
    ) = (root.as_literal(), ctx.resolve_fs_word(root))
    else {
        return false;
    };
    name_survives_splitting(spelled)
        && listed_names_survive_splitting(
            builder,
            model_node,
            &path,
            None,
            traversal == FindTraversal::Logical,
            before_unread_steps,
        )
}

/// Whether `xargs` without `-0` reads `name` as one item: it holds no
/// blank, quote or backslash.
fn name_survives_splitting(name: &str) -> bool {
    !name
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '\'' | '"' | '\\'))
}

/// Whether every entry the host lists below the directory `path`, to `depth`
/// levels (`None`: the whole tree), reaches an `xargs` without `-0` as one
/// item, so a listing's printed names are not cut into other operands. With
/// `through_links`, a link fails it, since the reader descends into what the
/// listing does not hold. A listing the host does not give establishes
/// nothing.
///
/// The listing is of the tree before the pipeline runs. What the command
/// xargs runs removes meanwhile only leaves that listing, so it still names
/// every path printed; the shell measures a pipeline before walking it, and
/// the answer read then is kept for the walk (`unsplit_listings`). With
/// `before_unread_steps`, the listing is read as it stood before the
/// earlier steps Nah could not model, which tells only of the names it holds.
pub(crate) fn listed_names_survive_splitting(
    builder: &mut PlanBuilder,
    model_node: ProvenanceRef,
    path: &str,
    depth: Option<u32>,
    through_links: bool,
    before_unread_steps: bool,
) -> bool {
    if !builder.is_host_realm() {
        return false;
    }
    let budget = builder.budget();
    let unmodeled_before = if before_unread_steps {
        0
    } else {
        budget.unmodeled_steps()
    };
    let outcome = budget.observe_listing_through_removals(path, depth, unmodeled_before);
    builder.node(
        ProvenanceKind::HostObservation {
            query: ObservationQuery::Listing {
                path: path.to_owned(),
                depth,
            },
            outcome: outcome.clone(),
        },
        &[model_node],
    );
    let listed = matches!(
        builder.written_source(path, |_, _| false),
        WrittenSource::Host
    ) && match outcome {
        ObservationOutcome::Listing(listing) => listing.entries.iter().all(|entry| {
            name_survives_splitting(&entry.path)
                && (!through_links || entry.kind != PathKind::Symlink)
        }),
        _ => false,
    };
    let key = (path.to_owned(), depth);
    if budget.measuring() {
        if listed {
            builder.unsplit_listings.insert(key.clone());
        }
        listed || builder.unsplit_listings.contains(&key)
    } else {
        builder.unsplit_listings.remove(&key) || listed
    }
}

/// Whether find only prints: nothing but numeric `-mindepth`/`-maxdepth`
/// options and name, path and type tests, then `-print0`, `-print` or no
/// action. It prints every path in the depth range that passes them all,
/// NUL-terminated for `-print0` (`Some(true)`) and one per line otherwise.
/// Where `filters`, a test that takes one value and only filters entries,
/// as `-newer FILE` or `-mtime N`, may stand among them: what find prints
/// then is some of those paths.
fn find_tested_print(expression: &[&str], filters: bool) -> Option<bool> {
    let (nul, mut tests) = match expression.split_last() {
        Some((&"-print0", tests)) => (true, tests),
        Some((&"-print", tests)) => (false, tests),
        _ => (false, expression),
    };
    loop {
        tests = match tests {
            [] => return Some(nul),
            ["-mindepth" | "-maxdepth", depth, rest @ ..]
                if !depth.is_empty() && depth.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                rest
            }
            [
                "-name" | "-iname" | "-path" | "-ipath" | "-wholename" | "-iwholename" | "-type",
                _,
                rest @ ..,
            ] => rest,
            [test, _, rest @ ..]
                if filters
                    && !matches!(*test, "-printf" | "-mindepth" | "-maxdepth")
                    && find_fixed_value_test(test) =>
            {
                rest
            }
            _ => return None,
        };
    }
}
