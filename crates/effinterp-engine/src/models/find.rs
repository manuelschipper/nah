//! The `find` command model. The submodules own argument rejection,
//! expression tests, path observations, action matches, and the actions
//! those matches feed. Plan coverage and effect order are set here.

use effinterp_proto::{
    AttrValue, BoundaryClass, BoundaryReason, ByteSpan, ConditionKind, Domain, ExecutionNodeRef,
    PathFact, PathKind, ProvenanceRef, ResourceExpr, ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::models::common::{
    attrs, boundary, fs_full_no_spawn, operand_effect, program_input_attrs,
};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

mod find_action_matches;
mod find_arguments;
mod find_command_wrappers;
mod find_delete;
mod find_exec;
mod find_expression;
mod find_listed_matches;
mod find_path_observation;
mod find_patterns;
mod find_printed_paths;
mod find_regex;
mod find_xargs_paths;

use find_arguments::{
    FIND_DELIMITER, FindGrammar, FindOperator, find_exec_primary, find_information, find_operator,
    find_output_arity, find_punctuation, find_root_glob, find_side_effecting_primary,
};
use find_command_wrappers::find_rm_recurses;
pub(crate) use find_command_wrappers::{find_command_discards, find_listing_program};
use find_delete::{emit_find_delete, find_positive_delete_selector};
use find_exec::{FindExecAction, FindStart, plan_find_exec_action};
use find_expression::{FindExpression, find_expression};
pub(super) use find_path_observation::find_observe;
use find_path_observation::find_type_letter;
pub(super) use find_patterns::{
    anchored_exclusion_drops, find_fnmatch_with_slash, find_name_globs, unanchored_exclusion_drops,
};
pub use find_printed_paths::FindPrintedPaths;
pub(crate) use find_xargs_paths::listed_names_survive_splitting;
use find_xargs_paths::record_find_printed_paths;

pub(crate) fn archive_find_executable(path: &str, os: effinterp_proto::OsDialect) -> bool {
    matches!(path, "/bin/find" | "/usr/bin/find")
        || os == effinterp_proto::OsDialect::Macos
            && matches!(
                path,
                "/opt/homebrew/opt/findutils/libexec/gnubin/find"
                    | "/usr/local/opt/findutils/libexec/gnubin/find"
            )
}

/// The most names a finite pattern enumerates for exact path lookups.
const FIND_MAX_PATTERN_NAMES: usize = 16;
/// The most globs a find depth range can expand to.
const FIND_MAX_DEPTH_GLOBS: usize = 16;
/// The most entries a listing passes to an action one by one. Larger
/// partial cleanups can pass finite batches.
const FIND_MAX_LISTED_MATCHES: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FindAction {
    Other,
    Print,
    Discard,
    DeleteEntries,
    RmEntries,
}

impl FindAction {
    fn discards(self) -> bool {
        !matches!(self, Self::Other | Self::Print)
    }

    fn removes_entries_only(self) -> bool {
        matches!(self, Self::DeleteEntries | Self::RmEntries)
    }
}

/// How find treats symbolic links: -P never follows one, -H follows only the
/// start paths, and -L follows every link it meets.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FindTraversal {
    Physical,
    StartPaths,
    Logical,
}

/// The depths an action applies at: 0 is a start path, 1 an entry directly
/// below it. `max` is unbounded when absent.
#[derive(Clone, Copy)]
struct FindDepths {
    min: usize,
    max: Option<usize>,
}

enum FindRuntimeAction {
    Exec(FindExecAction),
    Delete {
        tests: (Vec<Word>, bool),
        /// The tests of the delete's own `-o` branch, after an action in an
        /// earlier branch: every entry the delete reaches passes them.
        branch_tests: Option<Vec<Word>>,
        position: usize,
    },
}

/// `find [roots...] [expression]`: leading non-flag operands are search roots
/// (a traversal read); `-delete` deletes them recursively; `-exec CMD {} ;`
/// runs a command per match, nested with the match path scoped to the roots.
pub(super) struct Find;

impl CommandModel for Find {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "findutils/find@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["find"]
    }

    fn keeps_unanswered_path_candidate(&self, ctx: &InvocationCtx) -> bool {
        ctx.argv[0].as_literal() == Some("find")
            && ctx
                .nest
                .context
                .and_then(|context| FindGrammar::for_platform(context.os_dialect))
                .is_some_and(|grammar| {
                    grammar.rejected(ctx.argv).is_some() || grammar.needs_path_lookup(ctx.argv)
                })
    }

    fn keeps_catalog_effects_under_unresolved_identity(&self) -> bool {
        true
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let mut dialect = ctx.utility_dialect(builder);
        if builder.certified_executable.as_deref().is_some_and(|path| {
            path.ends_with("/gfind")
                || path.ends_with("/libexec/gnubin/find")
                    && path.split('/').any(|part| part == "findutils")
        }) {
            dialect = effinterp_proto::OsDialect::Linux;
        }
        let grammar = FindGrammar::for_platform(dialect);
        let established_apple = matches!(grammar, Some(FindGrammar::Bsd))
            && crate::models::common::system_directory_program(builder, &ctx.argv[0]);
        let foreign_grammar = grammar
            .filter(|dialect| established_apple || matches!(dialect, FindGrammar::Gnu))
            .map(|dialect| match dialect {
                FindGrammar::Bsd => (dialect, FindGrammar::Gnu),
                FindGrammar::Gnu => (dialect, FindGrammar::Bsd),
            });
        let rejection = grammar.and_then(|grammar| grammar.rejected(ctx.argv));
        let mut output_files = Vec::new();
        if let Some(rejection) = &rejection
            && let Some((index, process)) = find_process(builder, ctx.argv, rejection.checked)
        {
            let selected_find = builder
                .certified_executable
                .as_deref()
                .or_else(|| ctx.argv[0].as_literal())
                .is_some_and(|path| {
                    use std::path::Path;
                    path.ends_with("/find")
                        && !path.contains('\\')
                        && ["/usr/bin/find", "/bin/find"]
                            .iter()
                            .any(|system| Path::new(path) == Path::new(system))
                });
            if selected_find {
                builder.set_effect_string_attribute(index, "find_arguments", "rejected");
                output_files.extend(
                    rejection
                        .output_files
                        .iter()
                        .map(|&index| (index as u32, &ctx.argv[index])),
                );
            } else if ctx.argv[0].as_literal() == Some("find")
                && builder.certified_executable.is_none()
                && ctx.environment_value("PATH").is_none()
            {
                // Keep the launch and traversal for an unknown PATH. The
                // rejection describes only the system find alternative.
                let mut rejection = process.clone();
                let path = "/usr/bin/find";
                if let ResourceExpr::Concrete {
                    identity: ResourceIdentity::Process { path: selected, .. },
                } = &mut rejection.resource
                {
                    *selected = Some(path.into());
                }
                rejection.attributes.insert(
                    "find_arguments".into(),
                    AttrValue::String("rejected".into()),
                );
                rejection.provenance.push(model_node);
                rejection.condition = Some(builder.source_condition(
                    path,
                    ByteSpan {
                        start: 0,
                        end: path.len() as u32,
                    },
                    ConditionKind::UnresolvedExecution,
                    0,
                    2,
                    false,
                    false,
                ));
                builder.effect(rejection);
            }
        }
        if ctx.argv[0].as_literal() == Some("find")
            && builder.certified_executable.is_none()
            && ctx.environment_value("PATH").is_none()
            && grammar.is_some_and(|grammar| grammar.needs_path_lookup(ctx.argv))
        {
            // A different executable may accept this macOS argument layout.
            // Observe PATH so the next analysis round can inspect its source.
            builder.effect(effinterp_proto::Effect {
                id: Default::default(),
                operation: effinterp_proto::Operation::new("environment.read"),
                resource: ResourceExpr::Concrete {
                    identity: ResourceIdentity::EnvironmentVariable {
                        name: "PATH".into(),
                    },
                },
                attributes: Default::default(),
                modality: effinterp_proto::Modality::May,
                request_assurance: effinterp_proto::RequestAssurance::Conservative,
                realm: effinterp_proto::ExecutionRealm::Host,
                condition: None,
                execution: effinterp_proto::ExecutionNodeRef(0),
                provenance: vec![model_node],
            });
        }
        // Rejection is evidence for consumers. Guards still judge the
        // traversal and actions the arguments could request if accepted.
        // Leading options come before the start paths: -H, -L and -P choose
        // how symbolic links are treated (the last one wins), -D takes a
        // debug option list and -O an attached optimisation level.
        let prefix_grammar = grammar.unwrap_or(FindGrammar::Gnu);
        let prefix = prefix_grammar.leading_options(ctx.argv, true);
        if prefix.ending && matches!(grammar, Some(FindGrammar::Gnu)) {
            fs_full_no_spawn(builder);
            return;
        }
        let mut traversal = prefix.traversal;
        let mut rejected = prefix.rejected;
        let mut i = prefix.next;
        // Roots: leading operands before the first predicate (`-...`).
        let mut explicit_root = !prefix.roots.is_empty();
        let mut roots: Vec<(u32, Word)> = prefix.roots;
        roots.retain(|(_, word)| word.nonempty().is_some());
        while i < ctx.argv.len() {
            match ctx.argv[i].as_literal() {
                Some(word)
                    if rejected_long_primary(word)
                        || established_apple && find_information(word) =>
                {
                    rejected.push(i);
                }
                Some(t) if prefix_grammar.expression_start(t) => break,
                _ => {
                    explicit_root = true;
                    // An explicitly empty start path cannot be traversed.
                    if let Some(root) = ctx.argv[i].nonempty() {
                        roots.push((i as u32, root.into_owned()));
                    }
                }
            }
            i += 1;
        }
        if !explicit_root && (!established_apple || i < ctx.argv.len()) {
            // Index zero marks the implicit current directory, which has
            // no start operand in argv.
            roots.push((0, Word::literal(".")));
        }

        // Each complete action keeps the tests that precede it, which
        // decide whether it runs for a visited path.
        let mut actions = Vec::new();
        let mut tests: Vec<Word> = Vec::new();
        if prefix.stay_on_device {
            tests.push(Word::literal("-xdev"));
        }
        if prefix.depth_first {
            tests.push(Word::literal("-depth"));
        }
        let mut depths = FindDepths { min: 0, max: None };
        let mut unresolved_selector = roots.iter().any(|(_, root)| root.as_literal().is_none());
        let mut ending = false;
        let mut reference_files = Vec::new();
        let mut files_from = None;
        let mut confirms = false;
        let mut saw_quit = false;
        let mut depth_first = prefix.depth_first;
        let mut group_depth = 0usize;
        let mut sequence_start = 0;
        let mut earlier_action = false;
        // Where the tests after the last top-level `-o` start, and whether
        // an action runs among them. `-a` binds tighter than `-o`, so an
        // entry reaches a `-delete` only by passing its own branch; an
        // earlier branch's action leaves the delete fewer entries, never
        // others.
        let mut branch_start = 0;
        let mut branch_action = false;
        let mut saw_prune = false;
        let mut named_boundaries = prefix.named_boundaries;
        if prefix.stay_on_device {
            named_boundaries.push(("-x", "skips descendants on another file system"));
        }
        let mut j = i;
        while j < ctx.argv.len() {
            if ctx.argv[j].as_literal().is_some_and(rejected_long_primary) {
                rejected.push(j);
                j += 1;
                continue;
            }
            if ctx.argv[j].as_literal().is_some_and(find_information) {
                if matches!(grammar, Some(FindGrammar::Gnu)) {
                    ending = true;
                    break;
                }
                if established_apple {
                    rejected.push(j);
                }
                j += 1;
                continue;
            }
            if let Some(primary) = ctx.argv[j].as_literal()
                && let Some((accepted, foreign)) = foreign_grammar
                && !accepted.knows_primary(primary)
                && foreign.knows_primary(primary)
            {
                rejected.push(j);
                let arity = foreign.recovery_arity(primary);
                j += 1;
                for _ in 0..arity {
                    if ctx.argv.get(j).is_none_or(find_action_word) {
                        break;
                    }
                    j += 1;
                }
                continue;
            }
            if let Some(primary) = ctx.argv[j].as_literal()
                && grammar.is_some()
                && primary.starts_with('-')
                && !FindGrammar::Gnu.knows_primary(primary)
                && !FindGrammar::Bsd.knows_primary(primary)
            {
                rejected.push(j);
                j += 1;
                continue;
            }
            if ctx.argv[j].as_literal() == Some("-files0-from") {
                if let Some(file) = ctx.argv.get(j + 1) {
                    files_from = Some(((j + 1) as u32, file));
                    j += 1;
                }
                j += 1;
                continue;
            }
            if rejection.is_some()
                && let Some(grammar) = grammar
                && let Some(primary) = ctx.argv[j].as_literal()
                && let Some(value) = ctx.argv.get(j + 1).and_then(Word::as_literal)
            {
                let spells_action = find_action_word(&ctx.argv[j + 1]);
                let accepted = grammar.accepts_primary_value(primary, value);
                if accepted == Some(false)
                    || accepted.is_none() && spells_action && find_primary_takes_value(primary)
                {
                    // The predicate cannot establish a selection. Keep it
                    // undecided so negation and grouping still apply. An
                    // action token can begin an action when the grammar
                    // rejects it as a value or has no arity for this test.
                    tests.push(Word::literal(primary.trim_start_matches('-')));
                    j += if spells_action { 1 } else { 2 };
                    continue;
                }
            }
            if let Some(primary) = ctx.argv[j]
                .as_literal()
                .filter(|word| find_primary_takes_value(word))
            {
                // Record the global depth bounds while scanning find primaries.
                let depth = || ctx.argv.get(j + 1)?.as_literal()?.parse::<usize>().ok();
                match primary {
                    "-mindepth" => depths.min = depth().unwrap_or(0),
                    "-maxdepth" => depths.max = depth(),
                    "-regextype" => named_boundaries.push((
                        "-regextype",
                        "changes the syntax of subsequent regular-expression tests",
                    )),
                    "-xtype" => {
                        named_boundaries.push(("-xtype", "tests the alternate symlink type"))
                    }
                    _ => {}
                }
                let value = ctx.argv.get(j + 1).cloned();
                use crate::locale_match::{
                    LocaleCategory, bracket_locale_categories, record_invocation_locale_match,
                };
                if let Some(value) = &value {
                    if matches!(primary, "-iname" | "-ipath" | "-iwholename" | "-iregex") {
                        record_invocation_locale_match(
                            builder,
                            ctx,
                            model_node,
                            j as u32,
                            "find_ignore_case",
                            LocaleCategory::CharacterType,
                        );
                    }
                    if matches!(
                        primary,
                        "-name"
                            | "-iname"
                            | "-path"
                            | "-ipath"
                            | "-wholename"
                            | "-iwholename"
                            | "-regex"
                            | "-iregex"
                            | "-lname"
                            | "-ilname"
                    ) {
                        if primary == "-ilname" {
                            record_invocation_locale_match(
                                builder,
                                ctx,
                                model_node,
                                j as u32,
                                "find_ignore_case",
                                LocaleCategory::CharacterType,
                            );
                        }
                        if let Some(pattern) = value.as_literal() {
                            for category in bracket_locale_categories(pattern) {
                                record_invocation_locale_match(
                                    builder,
                                    ctx,
                                    model_node,
                                    (j + 1) as u32,
                                    category.bracket_match_kind(),
                                    category,
                                );
                            }
                        }
                    }
                }
                if FindGrammar::reference_file(primary)
                    && let Some(value) = value.as_ref().and_then(Word::nonempty)
                {
                    reference_files.push(((j + 1) as u32, value.into_owned(), traversal));
                }
                tests.push(ctx.argv[j].clone());
                if let Some(value) = value {
                    let value = if established_apple && primary == "-type" {
                        value
                            .as_literal()
                            .and_then(|value| value.chars().next())
                            .map_or(value.clone(), |kind| Word::literal(kind.to_string()))
                    } else {
                        value
                    };
                    tests.push(value);
                }
                j += 2;
                continue;
            }
            if let Some(primary) = ctx.argv[j].as_literal()
                && let Some(value) = ctx.argv.get(j + 1).and_then(Word::as_literal)
                && matches!(grammar, Some(FindGrammar::Bsd))
                && FindGrammar::Bsd.depth_test(primary, value)
            {
                tests.extend([Word::literal("-depth-test"), ctx.argv[j + 1].clone()]);
                named_boundaries.push(("-depth", "tests the depth of each visited entry"));
                j += 2;
                continue;
            }
            // `-fprint`, `-fprint0` and `-fls` create or truncate the file
            // they name, and `-fprintf` takes a format after it. find opens
            // the file while it parses the expression, whatever the tests
            // later select.
            if let Some(action) = ctx.argv[j].as_literal()
                && let Some(arity) = find_output_arity(action)
            {
                if j + arity < ctx.argv.len() {
                    output_files.push(((j + 1) as u32, &ctx.argv[j + 1]));
                }
                tests.push(Word::literal(action));
                j += arity + 1;
                continue;
            }
            unresolved_selector |= ctx.argv[j].as_literal().is_none();
            if let Some(action) = ctx.argv[j].as_literal()
                && let Some((confirm, local)) = find_exec_primary(action)
            {
                let start = j + 1;
                confirms |= confirm;
                let end = ctx.argv[start..]
                    .iter()
                    .enumerate()
                    .find_map(|(offset, word)| {
                        let previous = offset
                            .checked_sub(1)
                            .and_then(|before| ctx.argv[start + before].as_literal());
                        let argument = word.as_literal()?;
                        let terminates = |grammar: FindGrammar| {
                            grammar
                                .action_terminator(previous, argument, confirm)
                                .is_some()
                        };
                        grammar
                            .map_or_else(
                                || terminates(FindGrammar::Gnu) || terminates(FindGrammar::Bsd),
                                terminates,
                            )
                            .then_some(start + offset)
                    })
                    .or_else(|| grammar.is_some().then_some(ctx.argv.len()));
                // A missing visible terminator leaves the known child and
                // its operands in the recovered plan, even if a computed
                // word prevents proving a parse error.
                let Some(end) = end else {
                    break;
                };
                let exec = FindExecAction {
                    start,
                    end,
                    tests: tests[sequence_start..].to_vec(),
                    confirm,
                    local,
                };
                let batched = !confirm && exec.batched(ctx, dialect);
                if start < end && find_reaches_action(&tests, saw_quit) {
                    actions.push(FindRuntimeAction::Exec(exec));
                    earlier_action = true;
                    branch_action = true;
                }
                tests.push(Word::literal(if batched { "-exec-batch" } else { action }));
                j = end + 1;
            } else {
                let word = &ctx.argv[j];
                let primary = word.as_literal().map(|word| {
                    if matches!(grammar, Some(FindGrammar::Gnu)) {
                        find_punctuation(word)
                    } else {
                        word
                    }
                });
                match primary {
                    Some("-delete") => {
                        depth_first = true;
                        if find_reaches_action(&tests, saw_quit) {
                            let branch_tests = (earlier_action && !branch_action)
                                .then(|| tests[branch_start..].to_vec());
                            actions.push(FindRuntimeAction::Delete {
                                tests: (tests[sequence_start..].to_vec(), earlier_action),
                                branch_tests,
                                position: j,
                            });
                            earlier_action = true;
                            branch_action = true;
                        }
                    }
                    Some("-depth" | "-d") => depth_first = true,
                    Some("(") => group_depth += 1,
                    Some(")") => group_depth = group_depth.saturating_sub(1),
                    Some("-prune") => saw_prune = true,
                    Some(",") if group_depth == 0 && !saw_prune => {
                        // A comma doesn't test the previous action's result.
                        sequence_start = tests.len() + 1;
                        earlier_action = false;
                        branch_start = sequence_start;
                        branch_action = false;
                    }
                    Some("-follow") => traversal = FindTraversal::Logical,
                    Some("-mount" | "-xdev") => named_boundaries
                        .push(("-xdev/-mount", "skips descendants on another file system")),
                    Some("-daystart") => named_boundaries.push((
                        "-daystart",
                        "changes the time origin of subsequent age tests",
                    )),
                    Some("-quit") => saw_quit = true,
                    Some(operator)
                        if group_depth == 0
                            && find_operator(operator) == Some(FindOperator::Or) =>
                    {
                        branch_start = tests.len() + 1;
                        branch_action = false;
                    }
                    _ => {}
                }
                tests.push(primary.map_or_else(|| word.clone(), Word::literal));
                j += 1;
            }
        }
        if !rejected.is_empty() {
            builder
                .argument_rejection(model_node, "find rejects an unknown long option or primary");
            for index in &rejected {
                let word = ctx.argv[*index].render_raw();
                // A known foreign primary has its own arity. Dropping just
                // its marker could turn an action operand into a start path.
                if find_information(&word)
                    || !FindGrammar::Gnu.knows_primary(&word)
                        && !FindGrammar::Bsd.knows_primary(&word)
                {
                    builder.reject_argument(model_node, *index as u32);
                }
                // The expression already skipped a foreign primary and
                // its operands. Its rejection cannot stale the listing
                // used by the remaining traversal.
                let observed_state = foreign_grammar
                    .is_some_and(|(accepted, foreign)| {
                        !accepted.knows_primary(&word) && foreign.knows_primary(&word)
                    })
                    .then(|| builder.budget().filesystem_snapshot());
                boundary(
                    builder,
                    model_node,
                    BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                    BoundaryClass::Unmodeled,
                    self.domains(),
                    &format!("unrecognized flags: {word}"),
                );
                if let Some(state) = observed_state {
                    builder.budget().restore_filesystem(&state);
                }
            }
        }
        let has_output_files = !output_files.is_empty();
        let mut parse_effects = output_files
            .into_iter()
            .map(|(index, file)| (index, file.clone(), None))
            .chain(
                reference_files
                    .into_iter()
                    .map(|(index, file, traversal)| (index, file, Some(traversal))),
            )
            .collect::<Vec<_>>();
        parse_effects.sort_by_key(|(index, _, _)| *index);
        parse_effects.dedup_by_key(|(index, _, _)| *index);
        for (index, file, follows) in parse_effects {
            if matches!(file.as_literal(), Some(""))
                || follows.is_none()
                    && matches!(file.as_literal(), Some("/dev/stdout" | "/dev/stderr"))
            {
                continue;
            }
            let mut read_attrs = Default::default();
            if let Some(mode) = follows {
                read_attrs = attrs(&[
                    ("metadata", true),
                    (
                        "follow_links",
                        mode != FindTraversal::Physical || established_apple,
                    ),
                ]);
            }
            operand_effect(
                builder,
                ctx,
                model_node,
                index,
                &file,
                if follows.is_some() {
                    "filesystem.read"
                } else {
                    "filesystem.write"
                },
                read_attrs,
            );
        }
        if ending {
            fs_full_no_spawn(builder);
            return;
        }

        let mut roots_from_file = false;
        if let Some((index, file)) = files_from
            && !explicit_root
            && !(confirms && file.as_literal() == Some("-"))
        {
            roots.clear();
            roots_from_file = file.nonempty().is_some();
            if file.as_literal() == Some("-") {
                builder.note_stdin_consumed();
            } else if roots_from_file {
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    file,
                    "filesystem.read",
                    attrs(&[("follow_links", true)]),
                );
            }
            boundary(
                builder,
                model_node,
                BoundaryReason::MODEL_COVERAGE,
                BoundaryClass::Unresolved,
                &["filesystem", "process"],
                "find -files0-from traversal starts come from a NUL-separated input list",
            );
        }
        let quit_expression = saw_quit.then(|| find_expression(&tests)).flatten();
        if saw_quit
            && !quit_expression
                .as_ref()
                .is_some_and(|expression| expression.always_quits(None))
        {
            named_boundaries.push(("-quit", "can stop visiting entries after the first match"));
        }
        let skip_delimiter_paths = named_boundaries.iter().any(|(name, _)| *name == "-X");
        named_boundaries.sort_unstable();
        named_boundaries.dedup();
        for (option, detail) in named_boundaries {
            boundary(
                builder,
                model_node,
                BoundaryReason::MODEL_COVERAGE,
                BoundaryClass::Unresolved,
                &["filesystem"],
                &format!("find {option} {detail}"),
            );
        }

        fs_full_no_spawn(builder);
        let mut unmodeled_tests = false;
        let first_delete = actions
            .iter()
            .position(|action| matches!(action, FindRuntimeAction::Delete { .. }));
        let child_may_create = actions.iter().any(|action| {
            matches!(action, FindRuntimeAction::Exec(exec)
                if find_rm_recurses(builder, ctx, &ctx.argv[exec.start..exec.end]).is_none())
        });
        let mut root_facts = Vec::new();
        let mut missing_roots = Vec::new();
        let mut start_may_create = false;
        for (index, root) in &roots {
            let fact = match ctx.resolve_fs_word(root) {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } => builder
                    .budget()
                    .through_removals(|| find_observe(builder, &path, model_node)),
                _ => None,
            };
            let trailing_slash = find_start_follows_final_link(root);
            let unfollowed_link = traversal == FindTraversal::Physical
                && !trailing_slash
                && fact
                    .as_ref()
                    .is_some_and(|fact| fact.kind == PathKind::Symlink);
            if !unfollowed_link {
                // A plain listing reads names and metadata. A logical walk
                // also reads what the links below the root name.
                let mut read_attrs =
                    if builder.stdout_unconsumed && actions.is_empty() && !has_output_files {
                        attrs(&[("metadata", true)])
                    } else {
                        program_input_attrs()
                    };
                if traversal == FindTraversal::Logical {
                    read_attrs.insert("follow_links".into(), AttrValue::Bool(true));
                }
                if !builder.stdout_unconsumed {
                    FindPrintedPaths::new(ctx, root, &tests, depths).add_to(&mut read_attrs);
                }
                builder.budget().through_removals(|| {
                    operand_effect(
                        builder,
                        ctx,
                        model_node,
                        *index,
                        root,
                        "filesystem.read",
                        read_attrs,
                    )
                });
            }
            // An earlier child may have created a root the invocation's
            // observations show missing.
            let missing =
                !start_may_create && find_start_is_missing(builder, root, fact.as_ref(), traversal);
            let start = FindStart {
                index: *index,
                root,
                fact: fact.as_ref(),
                missing,
            };
            let quits = (root_facts.is_empty() || actions.is_empty())
                && quit_expression
                    .as_ref()
                    .zip(start.fact)
                    .is_some_and(|(expression, fact)| {
                        find_quits_at_start(
                            expression,
                            root,
                            fact,
                            depths,
                            traversal,
                            depth_first,
                            skip_delimiter_paths,
                        )
                    });
            for (offset, action) in actions.iter().enumerate() {
                match action {
                    FindRuntimeAction::Exec(exec) if !exec.batched(ctx, dialect) => {
                        plan_find_exec_action(
                            builder,
                            ctx,
                            model_node,
                            exec,
                            Some(start),
                            depths,
                            traversal,
                            dialect,
                            actions.len() == 1,
                            &mut unmodeled_tests,
                        );
                    }
                    FindRuntimeAction::Delete {
                        tests,
                        branch_tests,
                        position,
                    } if !missing => {
                        emit_find_delete(
                            builder,
                            ctx,
                            model_node,
                            *index,
                            root,
                            start.fact,
                            depths.at_start(ctx, root, start.fact, traversal),
                            traversal,
                            trailing_slash,
                            Some(tests),
                            branch_tests.as_deref(),
                            position + 1 == ctx.argv.len(),
                            actions.len() == 1,
                            first_delete != Some(offset),
                            find_positive_delete_selector(&tests.0),
                            &mut unmodeled_tests,
                        );
                    }
                    _ => {}
                }
            }
            start_may_create |= child_may_create && !missing;
            root_facts.push(fact);
            missing_roots.push(missing);
            if quits {
                break;
            }
        }
        let roots = &roots[..root_facts.len()];
        // A batched action can run when its queue fills, at a directory
        // boundary, or on exit. Keep its effects even when -quit ends the
        // traversal, and leave the exact dispatch order open.
        for action in &actions {
            let FindRuntimeAction::Exec(exec) = action else {
                continue;
            };
            if roots_from_file {
                plan_find_exec_action(
                    builder,
                    ctx,
                    model_node,
                    exec,
                    None,
                    depths,
                    traversal,
                    dialect,
                    actions.len() == 1,
                    &mut unmodeled_tests,
                );
            } else if exec.batched(ctx, dialect) {
                if actions.len() > 1 {
                    boundary(
                        builder,
                        model_node,
                        BoundaryReason::MODEL_COVERAGE,
                        BoundaryClass::Unresolved,
                        &["process", "filesystem"],
                        "find -exec/-execdir with + may dispatch its batch before other actions or at exit",
                    );
                }
                for (((index, root), fact), missing) in
                    roots.iter().zip(&root_facts).zip(&missing_roots)
                {
                    let start = FindStart {
                        index: *index,
                        root,
                        fact: fact.as_ref(),
                        missing: *missing,
                    };
                    plan_find_exec_action(
                        builder,
                        ctx,
                        model_node,
                        exec,
                        Some(start),
                        depths,
                        traversal,
                        dialect,
                        actions.len() == 1,
                        &mut unmodeled_tests,
                    );
                }
            }
        }
        let cut_names = record_find_printed_paths(
            builder,
            ctx,
            model_node,
            roots,
            &root_facts,
            &tests,
            &tests,
            depths,
            traversal,
            dialect,
            &mut unmodeled_tests,
        );
        // -L descends through symbolic links, so a match spelled below a start
        // path may be a file of another tree.
        if traversal == FindTraversal::Logical {
            builder.boundary(effinterp_proto::Boundary {
                reason: effinterp_proto::BoundaryReason::OBSERVATION_UNAVAILABLE,
                class: effinterp_proto::BoundaryClass::Unresolved,
                scope: effinterp_proto::BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: vec![Domain::new("filesystem")],
                provenance: vec![model_node],
                limit: None,
                detail: Some("find -L follows symbolic links out of its start paths".into()),
            });
        }
        if cut_names {
            builder.boundary(effinterp_proto::Boundary {
                reason: effinterp_proto::BoundaryReason::MODEL_COVERAGE,
                class: effinterp_proto::BoundaryClass::Unresolved,
                scope: effinterp_proto::BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: vec![Domain::new("filesystem"), Domain::new("process")],
                provenance: vec![model_node],
                limit: None,
                detail: Some(
                    "xargs may cut a name find prints at a blank or quote into other operands"
                        .into(),
                ),
            });
        }
        if unmodeled_tests {
            builder.boundary(effinterp_proto::Boundary {
                reason: effinterp_proto::BoundaryReason::MODEL_COVERAGE,
                class: effinterp_proto::BoundaryClass::Unresolved,
                scope: effinterp_proto::BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: crate::builder::KNOWN_DOMAINS
                    .iter()
                    .map(|domain| Domain::new(*domain))
                    .collect(),
                provenance: vec![model_node],
                limit: None,
                detail: Some("find tests the model cannot apply may narrow its matches".into()),
            });
        }
        if unresolved_selector {
            builder.boundary(effinterp_proto::Boundary {
                reason: effinterp_proto::BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                class: effinterp_proto::BoundaryClass::Unresolved,
                scope: effinterp_proto::BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: crate::builder::KNOWN_DOMAINS
                    .iter()
                    .map(|domain| Domain::new(*domain))
                    .collect(),
                provenance: vec![model_node],
                limit: None,
                detail: Some("find expression may select deletion or nested execution".into()),
            });
        }
    }
}

fn rejected_long_primary(word: &str) -> bool {
    word.starts_with("--") && word != FIND_DELIMITER && !find_information(word)
}

fn find_reaches_action(tests: &[Word], saw_quit: bool) -> bool {
    !saw_quit || find_expression(tests).is_none_or(|expression| expression.reaches_action())
}

fn find_quits_at_start(
    expression: &FindExpression,
    root: &Word,
    fact: &PathFact,
    depths: FindDepths,
    traversal: FindTraversal,
    depth_first: bool,
    skip_delimiter_paths: bool,
) -> bool {
    let Some(spelled) = root.as_literal() else {
        return false;
    };
    let follows = traversal != FindTraversal::Physical || find_start_follows_final_link(root);
    let kind = if follows && fact.kind == PathKind::Symlink {
        fact.followed
            .known()
            .and_then(|target| target.kind.known())
            .copied()
    } else {
        Some(fact.kind)
    };
    let Some(kind) = kind.filter(|kind| *kind != PathKind::Missing) else {
        return false;
    };
    if depths.min != 0
        || skip_delimiter_paths && spelled.contains([' ', '\t', '\n', '\\', '\'', '"'])
    {
        return false;
    }
    // A post-order walk may visit a descendant before this known directory.
    let first = (kind != PathKind::Directory || !depth_first || depths.max == Some(0))
        .then(|| (spelled, find_type_letter(fact, follows)));
    expression.always_quits(first)
}

fn find_action_word(word: &Word) -> bool {
    word.as_literal().is_some_and(find_side_effecting_primary)
}

fn find_primary_takes_value(word: &str) -> bool {
    FindGrammar::Bsd.primary_takes_value(word) || FindGrammar::Gnu.primary_takes_value(word)
}

fn find_start_is_missing(
    builder: &PlanBuilder,
    root: &Word,
    fact: Option<&PathFact>,
    traversal: FindTraversal,
) -> bool {
    // A shell's cd can take find outside the invocation's directory. Only
    // narrow absent starts under the original directory, using the observed
    // entry so absolute and relative spellings get the same bound.
    let Some(ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path: cwd },
    }) = builder
        .execution_at(ExecutionNodeRef(0))
        .and_then(|execution| execution.cwd.as_ref())
    else {
        return false;
    };
    // The filesystem root bounds every path, including system directories.
    !cwd.trim_end_matches('/').is_empty()
        && find_local_start(Some(cwd), root, fact, traversal)
            .is_some_and(|fact| fact.kind == PathKind::Missing)
}

/// A physical start observed below the working directory can be narrowed.
/// Starts elsewhere retain their reach for policy. A cancelled parent
/// component can hide a link the walk would have followed before `..`.
fn find_local_start<'a>(
    cwd: Option<&str>,
    root: &Word,
    fact: Option<&'a PathFact>,
    traversal: FindTraversal,
) -> Option<&'a PathFact> {
    let fact = fact?;
    let relative = fact.entry.strip_prefix(cwd?.trim_end_matches('/'))?;
    (traversal == FindTraversal::Physical
        && relative.starts_with('/')
        && !root
            .as_literal()?
            .split('/')
            .any(|component| component == ".."))
    .then_some(fact)
}

fn find_start_follows_final_link(root: &Word) -> bool {
    root.as_literal().is_some_and(|root| {
        crate::models::common::trailing_slash_follows_link(root)
            || root
                .trim_end_matches('/')
                .strip_suffix('.')
                .is_some_and(crate::models::common::trailing_slash_follows_link)
    })
}

impl FindDepths {
    fn at_start(
        self,
        ctx: &InvocationCtx,
        root: &Word,
        fact: Option<&PathFact>,
        traversal: FindTraversal,
    ) -> Self {
        if !find_start_follows_final_link(root)
            && find_local_start(ctx.cwd, root, fact, traversal)
                .is_some_and(|fact| !matches!(fact.kind, PathKind::Directory | PathKind::Missing))
        {
            Self {
                max: Some(0),
                ..self
            }
        } else {
            self
        }
    }
}

/// Argument alternatives can be walked separately by the model. The launch
/// must state the arguments that prove rejection. A suffix after a parse
/// error can still contain effects of its own, such as a shell substitution.
fn find_process<'a>(
    builder: &'a PlanBuilder,
    argv: &[Word],
    checked: usize,
) -> Option<(usize, &'a effinterp_proto::Effect)> {
    let index = (0..builder.effects_len()).rev().find(|&index| {
        builder.effect_execution(index) == Some(builder.current_execution())
            && builder.effect_operation(index) == Some("process.exec")
    })?;
    let process = builder.effect_at(index)?;
    let ResourceExpr::Concrete {
        identity:
            ResourceIdentity::Process {
                executable,
                argv: stated,
                ..
            },
    } = &process.resource
    else {
        return None;
    };
    (executable == "find"
        && stated.len() + 1 == argv.len()
        && stated.iter().zip(&argv[1..checked]).all(|(stated, word)| {
            matches!(stated, ResourceExpr::Literal { value } if word.as_literal() == Some(value))
                || matches!(stated, ResourceExpr::Pattern { .. }) && find_root_glob(word)
        }))
    .then_some((index, process))
}
