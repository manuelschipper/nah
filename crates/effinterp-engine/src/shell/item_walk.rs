//! Item walk: the statement-level walker. `walk_items` visits a list of
//! parsed shell items in order (pipelines, groups, subshells, loops,
//! alternatives, function definitions) and dispatches each to the walk that
//! owns its construct, carrying the environment from one item to the next.

use effinterp_proto::{
    AttrValue, BoundaryClass, BoundaryReason, ByteSpan, CommandWalkCut, Condition, Effect,
    ExecutionNodeRef, Modality, Operation, ResourceExpr,
};
use std::rc::Rc;

use crate::builder::PlanBuilder;
use crate::paths::process_identity_with_cwd;
use crate::word::Word;

use super::lex::ShellSpan;
use super::loop_values::ForLoopWalk;
use super::observed_producers::{ChainOperand, NextIteration, next_iteration};
use super::parse::{ShellGroupKind, ShellItem};
use super::shell_env::ShellEnv;
use super::working_directory::{DirectoryOutcomes, WorkingDirectory};
use super::{
    MAX_SATURATED_FUNCTION_STEPS, MAX_WALK_DEPTH, Shell, Termination, jobs, literal_word_text,
    parse,
};

struct SkippedDirectory {
    status: bool,
    cwd: WorkingDirectory,
    conditions: [Condition; 2],
}

impl Shell<'_> {
    /// A cutoff of the real request walk, unlike loss of later evidence,
    /// leaves commands that never entered the effect walker.
    fn note_unwalked_items(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        items: &[ShellItem],
        walk_depth: u32,
    ) {
        if let Some(execution) = self.command_walk_source
            && !self.nest.budget.walking_startup_files()
            && !self.nest.budget.measuring()
        {
            let cut = |span: ShellSpan| CommandWalkCut {
                execution,
                span: ByteSpan {
                    start: span.start,
                    end: span.end,
                },
            };
            let repeated = walk_depth > 0 || !env.active.is_empty();
            if repeated {
                let memos = env.saturation_memos.borrow();
                for item in items {
                    if let Some(span) = parse::shell_items_span(std::slice::from_ref(item))
                        && !memos
                            .walked_request_items
                            .contains(&(cut(span), walk_depth))
                    {
                        builder.note_command_walk_cut(cut(span));
                    }
                }
            } else if let Some(span) = parse::shell_items_span(items) {
                builder.note_command_walk_cut(cut(span));
            }
        }
    }

    /// Walk a list of parsed items, collecting each command's effects.
    /// `force_conditional` widens assignments to unknown inside constructs
    /// whose commands run on some paths only.
    pub(super) fn walk(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        items: &[ShellItem],
        force_conditional: bool,
        walk_depth: u32,
    ) -> Option<(Termination, u32)> {
        let depth = builder.condition_depth();
        let chain = (env.chain_held.clone(), env.chain_alias.clone());
        let following = Rc::clone(&env.background_followup);
        env.directory_outcomes = None;
        let termination = self.walk_items(builder, env, items, force_conditional, walk_depth);
        env.background_followup = following;
        (env.chain_held, env.chain_alias) = chain;
        while builder.condition_depth() > depth {
            builder.pop_condition();
        }
        termination
    }

    fn walk_items(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        items: &[ShellItem],
        force_conditional: bool,
        walk_depth: u32,
    ) -> Option<(Termination, u32)> {
        if walk_depth >= MAX_WALK_DEPTH {
            // The frame bound is the same kind of stop as a nest the parser
            // would not enter: the unread interior must not look like a
            // finished plan. The default policy blocks on this refusal.
            builder.note_nesting_limit();
            if let Some(span) = parse::shell_items_span(items) {
                self.opaque_boundary(
                    builder,
                    BoundaryReason::PARTIAL_ANALYSIS,
                    BoundaryClass::Limit,
                    "shell walk depth bound reached",
                    span,
                );
            }
            return None;
        }
        let mut saturated_region_recorded = false;
        // Boxed: `walk_items` recurses once per nested group, so its frame
        // bounds nesting depth.
        let mut chain = Box::new(ChainOperand::within(
            env.chain_held.clone(),
            env.chain_alias.clone(),
        ));
        // Writes after the first background job, probed once for this list.
        let mut later_writes = None;
        let enclosing_writes = Rc::clone(&env.background_followup);
        for (index, item) in items.iter().enumerate() {
            env.background_followup = Rc::clone(&enclosing_writes);
            if self.nest.budget.timed_out() {
                self.note_unwalked_items(builder, env, &items[index..], walk_depth);
                builder.note_deadline();
                return None;
            }
            // Each list item gets its own allowance, so what an earlier item
            // spent cannot starve it, however deeply both are nested. The
            // first item of a nested shell's own source continues the segment
            // of the command that started that shell. Once this scope has
            // no room for another process, no later item can add one, so
            // none is granted more.
            if !self.nest.budget.measuring()
                && !builder.execution_saturated()
                && (self.depth == 0 || walk_depth > 0 || index > 0)
                && let Some(span) = parse::shell_items_span(std::slice::from_ref(item))
            {
                self.nest.budget.begin_segment(
                    (self.source_digest.clone(), span.start),
                    (span.end - span.start) as usize,
                    self.depth > 0 || walk_depth > 0 || !env.active.is_empty(),
                );
            }
            let mut previous = index.checked_sub(1).and_then(|index| items.get(index));
            for _ in 0..effinterp_proto::MAX_CONDITION_DEPTH {
                if let Some(ShellItem::Group {
                    kind:
                        ShellGroupKind::Brace | ShellGroupKind::Case { .. } | ShellGroupKind::Redirected,
                    items,
                }) = previous
                {
                    previous = items.last();
                } else {
                    break;
                }
            }
            if let Some(ShellItem::Alternatives {
                group, end, arms, ..
            }) = previous
            {
                // An arm stops the list when it ends in an `exit` the shell
                // itself runs, or a `return` from a function or sourced file,
                // as `eval_simple_command` terminates them, with at most one
                // operand. A pipeline stage runs in a subshell, a second
                // operand is an error the shell goes on from, a `return`
                // elsewhere only reports an error, and `break` and `continue`
                // are not followed: outside a loop they too go on.
                let returns = env.sourced || !env.active.is_empty();
                let stops = |arm: &Vec<ShellItem>| match arm.last() {
                    Some(ShellItem::Pipeline {
                        cmds,
                        conditional: false,
                        ..
                    }) => match cmds.as_slice() {
                        [cmd] if cmd.words.len() <= 2 => cmd.words.first().is_some_and(|word| {
                            self.source
                                .get(word.span.start as usize..word.span.end as usize)
                                .is_some_and(|name| name == "exit" || name == "return" && returns)
                        }),
                        _ => false,
                    },
                    _ => false,
                };
                if arms.iter().any(stops) {
                    let survivors: Vec<_> = arms
                        .iter()
                        .enumerate()
                        .filter(|(_, arm)| !stops(arm))
                        .map(|(arm, _)| {
                            self.source_condition(
                                builder,
                                effinterp_proto::ByteSpan {
                                    start: *group,
                                    end: *end,
                                },
                                effinterp_proto::ConditionKind::Branch,
                                arm as u32,
                                arms.len() as u32,
                                true,
                                arms.len() == 2
                                    && !self.source[*group as usize..].starts_with("case"),
                            )
                        })
                        .collect();
                    builder.push_condition(
                        effinterp_proto::Condition::disjoin(&survivors)
                            .unwrap_or(effinterp_proto::Condition::Widened),
                    );
                }
            }

            if let Some(span) = parse::shell_items_span(std::slice::from_ref(item))
                && !self.charge(builder, 1, 0, span)
            {
                // Preserve the hard step refusal for unread functions and
                // nested constructs. The command-walk marker below separately
                // records any new request syntax that was not entered.
                if self.nest.budget.steps_saturated()
                    && (!env.active.is_empty()
                        || items[index..].iter().any(|item| {
                            matches!(
                                item,
                                ShellItem::Group { .. }
                                    | ShellItem::For { .. }
                                    | ShellItem::Alternatives { .. }
                                    | ShellItem::Function { .. }
                            ) && parse::shell_items_span(std::slice::from_ref(item)).is_some_and(
                                |span| {
                                    !env.saturation_memos.borrow().walked_constructs.contains(&(
                                        Rc::clone(&self.source_digest),
                                        span.start,
                                        span.end,
                                    ))
                                },
                            )
                        }))
                {
                    builder.note_step_limit();
                }
                self.note_unwalked_items(builder, env, &items[index..], walk_depth);
                return None;
            }
            if matches!(
                item,
                ShellItem::Group { .. }
                    | ShellItem::For { .. }
                    | ShellItem::Alternatives { .. }
                    | ShellItem::Function { .. }
            ) && let Some(span) = parse::shell_items_span(std::slice::from_ref(item))
            {
                env.saturation_memos.borrow_mut().walked_constructs.insert((
                    Rc::clone(&self.source_digest),
                    span.start,
                    span.end,
                ));
            }
            // Head recovery cannot add evidence after the effect builder has
            // refused an effect and recorded max_effects saturation.
            if self.structural_saturated(builder, env) && builder.effects_saturated() {
                self.note_unwalked_items(builder, env, &items[index..], walk_depth);
                return None;
            }
            if env.function_heads_only {
                let mut memos = env.saturation_memos.borrow_mut();
                if memos.function_steps >= MAX_SATURATED_FUNCTION_STEPS {
                    drop(memos);
                    self.note_unwalked_items(builder, env, &items[index..], walk_depth);
                    return None;
                }
                memos.function_steps += 1;
            }
            if !saturated_region_recorded && self.nest.budget.exhausted() {
                if self.nest.budget.note_starved_region()
                    && let Some(span) = parse::shell_items_span(&items[index..])
                {
                    self.opaque_boundary(
                        builder,
                        BoundaryReason::BRANCH_STARVED,
                        BoundaryClass::Limit,
                        "invocation budget exhausted before this region",
                        span,
                    );
                }
                saturated_region_recorded = true;
            }
            let selection = match item {
                ShellItem::Pipeline { short_circuit, .. } => *short_circuit,
                ShellItem::Group {
                    kind: ShellGroupKind::ShortCircuit(selection),
                    ..
                } => *selection,
                _ => None,
            };
            let prior_directories = env.directory_outcomes.take();
            let status = env
                .status
                .or_else(|| prior_directories.as_deref()?.status());
            let selected = selection.and_then(|(_, polarity)| {
                // A destination known to be a directory establishes the
                // cwd without removing the operand's effect condition.
                env.status
                    .map(|status| status == polarity)
                    .or_else(|| status.filter(|status| *status != polarity).map(|_| false))
            });
            let then_held = match item {
                ShellItem::Alternatives { group, .. }
                    if self.source.get(*group as usize..).is_some_and(|source| {
                        source.starts_with("if") || source.starts_with("elif")
                    }) =>
                {
                    self.chain_success_conditions(builder, &chain)
                }
                _ => Vec::new(),
            };
            self.enter_chain_operand(builder, env, &mut chain, item, selection, selected);
            if selected == Some(false) {
                env.directory_outcomes = prior_directories;
                continue;
            }
            let skipped_directory = self.select_operand_directory(
                builder,
                env,
                prior_directories.as_deref(),
                selection,
            );
            let background = matches!(
                item,
                ShellItem::Group {
                    kind: ShellGroupKind::Background,
                    ..
                }
            );
            let scoped_filesystem = background && !self.nest.budget.measuring();
            if scoped_filesystem {
                self.nest.budget.enter_background_filesystem();
            }
            // Held until this item's walk ends.
            let (hazard_depth, background_mutations, entry_filesystem, _pipeline_lanes) = self
                .probe_racing_writes(
                    builder,
                    env,
                    items,
                    index,
                    force_conditional,
                    walk_depth,
                    &mut later_writes,
                    &enclosing_writes,
                );
            if self.nest.budget.timed_out() {
                if scoped_filesystem {
                    self.nest.budget.leave_background_filesystem(false);
                }
                self.note_unwalked_items(builder, env, &items[index..], walk_depth);
                builder.note_deadline();
                return None;
            }
            if let Some(execution) = self.command_walk_source
                && !self.nest.budget.measuring()
                && (walk_depth > 0 || !env.active.is_empty())
                && let Some(span) = parse::shell_items_span(std::slice::from_ref(item))
            {
                let cut = CommandWalkCut {
                    execution,
                    span: ByteSpan {
                        start: span.start,
                        end: span.end,
                    },
                };
                builder.note_command_walk_entered(cut);
                env.saturation_memos
                    .borrow_mut()
                    .walked_request_items
                    .insert((cut, walk_depth));
            }
            // A `while` or `until` loop runs its body again for as long as
            // its condition holds, and a loop that sleeps waits between its
            // passes, so what it runs, and what follows it, may start long
            // after the call. A `while read` loop reads its input through
            // once, and a body that always ends the loop runs once.
            let repeats = match item {
                ShellItem::Group {
                    kind: ShellGroupKind::Conditional { read_condition, .. },
                    items: body,
                } => {
                    !read_condition && next_iteration(body, env) != NextIteration::Never
                        || runs_sleep(body)
                }
                ShellItem::For { items: body, .. } => runs_sleep(body),
                _ => false,
            };
            if repeats {
                builder.set_waited(true);
            }
            match item {
                ShellItem::UnwalkedExpansion { span } => {
                    env.status = None;
                    env.pid_output.disable();
                    self.unwalked_expansion_boundary(
                        builder,
                        *span,
                        "command-capable expansion in shell header is not analyzed",
                    );
                }
                ShellItem::Unsupported { construct, span } => {
                    env.status = None;
                    env.jobs.launch(None, None);
                    env.pid_output.disable();
                    if *construct == "nesting limit" {
                        builder.note_nesting_limit();
                    }
                    self.opaque_boundary(
                        builder,
                        BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                        BoundaryClass::Unsupported,
                        construct,
                        *span,
                    );
                }
                ShellItem::ParseError { message, span } => {
                    env.status = None;
                    env.jobs.launch(None, None);
                    env.pid_output.disable();
                    self.opaque_boundary(
                        builder,
                        BoundaryReason::PARSE_ERROR,
                        BoundaryClass::ParseFailure,
                        message,
                        *span,
                    );
                }
                // The loop itself runs the processes: each iteration starts a
                // job the shell never reaps, and the loop never ends.
                ShellItem::UnboundedSpawn { condition, span } => {
                    // A function of the condition's name shadows the builtin
                    // the loop's repetition was read from; its body decides
                    // whether the loop ends, so nothing here is established.
                    if condition
                        .as_ref()
                        .is_some_and(|name| env.functions.contains_key(name))
                    {
                        continue;
                    }
                    let node = self.span_node(builder, *span);
                    builder.effect(Effect {
                        request_assurance: effinterp_proto::RequestAssurance::Conservative,
                        id: Default::default(),
                        operation: Operation::new("process.code_execution"),
                        resource: ResourceExpr::Concrete {
                            identity: process_identity_with_cwd(
                                &[Word::literal("sh")],
                                env.cwd_resource.clone(),
                            ),
                        },
                        attributes: [("source".to_string(), AttrValue::String("loop".to_string()))]
                            .into_iter()
                            .collect(),
                        modality: Modality::May,
                        realm: effinterp_proto::ExecutionRealm::Host,
                        condition: None,
                        execution: ExecutionNodeRef(0),
                        provenance: vec![node],
                    });
                }
                item @ ShellItem::Function { .. } => self.define_function(env, item),
                ShellItem::CaseMatch { name, value, span } => {
                    self.narrow_variable_on_match(
                        builder,
                        env,
                        name,
                        value,
                        *span,
                        force_conditional,
                    );
                }
                ShellItem::Pipeline { cmds, .. } => {
                    // A lone command just before an `if`'s arms is its test.
                    env.if_condition = match items.get(index + 1) {
                        Some(ShellItem::Alternatives {
                            group, end, arms, ..
                        }) if cmds.len() == 1
                            && arms.len() == 2
                            && self.source.get(*group as usize..).is_some_and(|source| {
                                source.starts_with("if") || source.starts_with("elif")
                            }) =>
                        {
                            Some((*group, *end))
                        }
                        _ => None,
                    };
                    // A pipeline that runs only after the `test` before its
                    // `&&` found a variable equal to a literal sees the
                    // variable hold it, and only this pipeline does.
                    let narrowed = matches!(selection, Some((_, true)))
                        .then(|| index.checked_sub(1))
                        .flatten()
                        .and_then(|previous| tested_equality(&items[previous], env, self.source))
                        .and_then(|(name, value, span)| {
                            let before = env.vars.get(&name).cloned()?;
                            self.narrow_variable_on_match(builder, env, &name, &value, span, false);
                            let narrowed = env.vars.get(&name).map(|entry| entry.binding_key());
                            (narrowed != Some(before.binding_key()))
                                .then_some((name, before, narrowed))
                        });
                    let termination = self.walk_pipeline(
                        builder,
                        env,
                        item,
                        items.get(index + 1),
                        selected,
                        force_conditional,
                    );
                    // The pipeline's own assignment to the variable stays.
                    if let Some((name, before, narrowed)) = narrowed
                        && env.vars.get(&name).map(|entry| entry.binding_key()) == narrowed
                    {
                        env.vars.insert(name, before);
                    }
                    env.if_condition = None;
                    if let Some(termination) = termination {
                        if skipped_directory.is_some() {
                            if termination.0 == Termination::Return {
                                env.record_directory_return(self.nest.limits);
                            }
                            env.directory_outcomes = Some(Box::default());
                        } else if selection.is_none() {
                            return Some(termination);
                        }
                    }
                }
                ShellItem::Group { kind, items } => match kind {
                    ShellGroupKind::Coprocess { name, span } => {
                        self.coprocess(builder, env, name.as_deref(), *span, force_conditional);
                    }
                    // The redirections open before the body runs and are
                    // undone after it, like a function's definition-time
                    // redirections around its call.
                    ShellGroupKind::Redirected => {
                        if let Some(termination) =
                            self.walk_redirected(builder, env, items, force_conditional, walk_depth)
                        {
                            return Some(termination);
                        }
                    }
                    // A brace group runs in the current shell.
                    ShellGroupKind::Brace | ShellGroupKind::Case { .. } => {
                        if let ShellGroupKind::Case { patterns } = kind {
                            self.record_case_pattern_locales(builder, env, patterns);
                        }
                        if let Some(termination) =
                            self.walk(builder, env, items, force_conditional, walk_depth + 1)
                        {
                            return Some(termination);
                        }
                    }
                    // Construct bodies run only on some paths.
                    // A loop whose constant condition enters a body that
                    // always reaches its end certainly runs that body once.
                    ShellGroupKind::Conditional {
                        entry: Some(head), ..
                    } if !head
                        .as_ref()
                        .is_some_and(|name| env.functions.contains_key(name)) =>
                    {
                        if let Some(termination) = self.walk_loop(
                            builder,
                            env,
                            items,
                            entry_filesystem.as_deref(),
                            |builder, env, again| {
                                if again {
                                    self.walk_may_region(builder, env, items, walk_depth + 1);
                                    return None;
                                }
                                self.walk(builder, env, items, force_conditional, walk_depth + 1)
                            },
                        ) {
                            if let Some(depth) = hazard_depth {
                                builder.truncate_source_hazards(depth);
                            }
                            return Some(termination);
                        }
                        env.status = None;
                        env.directory_outcomes = None;
                    }
                    ShellGroupKind::Conditional { read_condition, .. } => {
                        // A `while read` over input the request spells
                        // runs its body once per line.
                        if let Some(read) = read_condition
                            .then(|| self.read_loop(builder, env, &items[0]))
                            .flatten()
                        {
                            let termination = self.walk_read_loop(
                                builder,
                                env,
                                items,
                                read,
                                force_conditional,
                                walk_depth,
                                hazard_depth,
                                entry_filesystem.as_deref(),
                            );
                            if termination.is_some() {
                                return termination;
                            }
                        } else {
                            self.walk_unspelled_loop(
                                builder,
                                env,
                                items,
                                *read_condition,
                                walk_depth,
                                entry_filesystem.as_deref(),
                            );
                        }
                        env.status = None;
                        env.directory_outcomes = None;
                    }
                    // Nothing reaches these commands unless the command that
                    // decided so is redefined.
                    ShellGroupKind::Unreachable { head } => {
                        if head.as_ref().is_some_and(|name| env.may_redefine(name)) {
                            self.walk_may_region(builder, env, items, walk_depth + 1);
                            env.status = None;
                        }
                    }
                    ShellGroupKind::ShortCircuit(selection) => {
                        if selected == Some(true) {
                            if let Some(termination) =
                                self.walk(builder, env, items, force_conditional, walk_depth + 1)
                            {
                                return Some(termination);
                            }
                        } else if let Some((kind, _)) =
                            self.walk_short_circuit(builder, env, items, *selection, walk_depth + 1)
                            && skipped_directory.is_some()
                        {
                            if kind == Termination::Return {
                                env.record_directory_return(self.nest.limits);
                            }
                            env.directory_outcomes = Some(Box::default());
                        }
                    }
                    // The parser runs a compound-first pipeline in a subshell;
                    // with `lastpipe` its final stage runs in this shell, and
                    // the redirected group isolates the stages before it.
                    ShellGroupKind::Subshell
                        if env.keeps_last_pipeline_stage()
                            && matches!(items.as_slice(), [ShellItem::Group {
                                kind: ShellGroupKind::Redirected,
                                items,
                            }] if items.len() > 2) =>
                    {
                        if let Some(termination) =
                            self.walk(builder, env, items, force_conditional, walk_depth + 1)
                        {
                            return Some(termination);
                        }
                    }
                    // A subshell's state changes do not escape.
                    ShellGroupKind::Subshell
                    | ShellGroupKind::Background
                    | ShellGroupKind::CompoundPipeline => {
                        let mut child = self.boxed_child_env(env);
                        child.close_coprocess_descriptors();
                        // The call does not wait for a background job, so
                        // the job's own waits delay only what it runs.
                        let waited = builder.waited();
                        let first_execution = builder.next_execution();
                        if matches!(kind, ShellGroupKind::Background) {
                            child.background_depth += 1;
                        } else {
                            // A subshell reads the stdin its parent was given.
                            child.stdin = env.stdin.take();
                        }
                        if matches!(kind, ShellGroupKind::CompoundPipeline) {
                            self.walk_compound_pipeline(
                                builder,
                                &mut child,
                                items,
                                force_conditional,
                                walk_depth + 1,
                            );
                        } else {
                            // An enclosing arm controls whether a subshell starts.
                            // Its own commands run with the state left inside that arm.
                            self.walk(
                                builder,
                                &mut child,
                                items,
                                force_conditional && !matches!(kind, ShellGroupKind::Subshell),
                                walk_depth + 1,
                            );
                        }
                        self.finish_deferred(builder, &mut child);
                        if matches!(kind, ShellGroupKind::Background) {
                            builder.set_waited(waited);
                            env.record_background_job(builder, first_execution, items);
                        } else {
                            env.pid_output.disable();
                        }
                        env.status = match kind {
                            ShellGroupKind::Background => Some(true),
                            // `(( N ))` is a doubled subshell around N.
                            ShellGroupKind::Subshell => {
                                jobs::constant_status(std::slice::from_ref(item)).or(child.status)
                            }
                            _ => None,
                        };
                    }
                },
                ShellItem::Alternatives {
                    group,
                    end,
                    arms,
                    case_patterns,
                } if !arms.is_empty() => {
                    self.record_case_pattern_locales(builder, env, case_patterns);
                    let tests = arms.len() == 2
                        && self.source.get(*group as usize..).is_some_and(|source| {
                            source.starts_with("if") || source.starts_with("elif")
                        });
                    // An `if` whose test found a variable equal to a literal
                    // runs its `then` arm with the variable holding it, as a
                    // `case` arm of that literal does.
                    let narrowed = tests
                        .then(|| index.checked_sub(1))
                        .flatten()
                        .and_then(|previous| tested_equality(&items[previous], env, self.source))
                        .map(|(name, value, span)| {
                            let mut arms = arms.clone();
                            arms[0].insert(0, ShellItem::CaseMatch { name, value, span });
                            arms
                        });
                    let arms = narrowed.as_ref().unwrap_or(arms);
                    if tests && let Some(status) = status {
                        let arm = &arms[usize::from(!status)];
                        if arm.is_empty() {
                            env.status = Some(true);
                        }
                        if let Some(termination) =
                            self.walk(builder, env, arm, force_conditional, walk_depth + 1)
                        {
                            return Some(termination);
                        }
                    } else {
                        env.status = None;
                        let test_directories = prior_directories.as_deref().filter(|_| tests);
                        self.walk_alternatives(
                            builder,
                            env,
                            *group,
                            *end,
                            arms,
                            walk_depth,
                            &then_held,
                            test_directories,
                        );
                    }
                }
                ShellItem::Alternatives { .. } => {}
                ShellItem::For { .. } => match self.walk_for_loop(
                    builder,
                    env,
                    item,
                    force_conditional,
                    walk_depth,
                    hazard_depth,
                    entry_filesystem.as_deref(),
                ) {
                    ForLoopWalk::Terminated(termination) => return Some(termination),
                    ForLoopWalk::HazardsSettled => {
                        env.directory_outcomes = None;
                        self.settle_directory_outcomes(env, skipped_directory);
                        continue;
                    }
                    ForLoopWalk::Walked => {}
                },
            }
            self.settle_directory_outcomes(env, skipped_directory);
            if scoped_filesystem {
                self.nest.budget.leave_background_filesystem(true);
            }
            match hazard_depth {
                Some(depth) if background && self.nest.resolver.is_some() => {
                    builder.truncate_background_read_hazards(depth)
                }
                Some(_) if background => {}
                Some(depth) => builder.truncate_source_hazards(depth),
                None => {}
            }
            if let Some(mutations) = background_mutations {
                builder.push_source_hazards(mutations, Vec::new(), None, true);
            }
        }
        None
    }

    // A nested group needs only the pointer. Keep the snapshots and their
    // construction out of the recursive list frame.
    #[inline(never)]
    fn select_operand_directory(
        &self,
        builder: &PlanBuilder,
        env: &mut ShellEnv,
        prior: Option<&DirectoryOutcomes>,
        selection: Option<(ShellSpan, bool)>,
    ) -> Option<Box<SkippedDirectory>> {
        let step @ (_, polarity) = selection?;
        let prior = prior?;
        prior.on_status(polarity)?.clone().restore(env);
        Some(Box::new(SkippedDirectory {
            status: !polarity,
            cwd: prior.on_status(!polarity)?.clone(),
            conditions: [true, false].map(|runs| self.chain_condition(builder, step, runs)),
        }))
    }

    fn settle_directory_outcomes(
        &self,
        env: &mut ShellEnv,
        skipped: Option<Box<SkippedDirectory>>,
    ) {
        let limits = self.nest.limits;
        let mut outcomes = env
            .directory_outcomes
            .take()
            .unwrap_or_else(|| Box::new(DirectoryOutcomes::from_env(env)));
        if let Some(skipped) = skipped {
            let SkippedDirectory {
                status,
                cwd,
                conditions: [ran, skipped],
            } = *skipped;
            *outcomes = std::mem::take(&mut *outcomes).under(&ran);
            outcomes.add(status, cwd.under(&skipped), limits);
            if let Some(joined) = outcomes.join(limits) {
                joined.restore(env);
            }
            env.status = outcomes.status();
        }
        env.directory_outcomes = Some(outcomes);
    }
}

/// Whether `cmd` is a `sleep` command.
fn is_sleep(cmd: &super::parse::ShellSimpleCommand) -> bool {
    cmd.words
        .first()
        .and_then(super::parse::unquoted_literal_text)
        .as_deref()
        == Some("sleep")
}

/// Whether `items` run a `sleep` anywhere, on any path.
fn runs_sleep(items: &[ShellItem]) -> bool {
    items.iter().any(|item| match item {
        ShellItem::Pipeline { cmds, .. } => cmds.iter().any(is_sleep),
        ShellItem::Group { items, .. } | ShellItem::For { items, .. } => runs_sleep(items),
        ShellItem::Alternatives { arms, .. } => arms.iter().any(|arm| runs_sleep(arm)),
        _ => false,
    })
}

/// The variable and literal a lone `test`, `[` or `[[` pipeline `item`
/// compares for string equality, with the variable's span, when the command
/// after its `&&`, or the `then` arm of the `if` it tests, runs only if that
/// comparison held: the test is the chain's first command or follows an
/// `&&`, so no `||` before it can skip it, and no `!` negates it (the parser
/// keeps no word of a `!`, so `source` before the test's head is read). The
/// variable is a lone quoted `$NAME`, or unquoted only in `[[`, which splits
/// no word; the literal has no glob, brace or tilde syntax that would make it
/// a pattern or several words. A function, alias or disabled builtin of the
/// test's name may decide otherwise.
fn tested_equality(
    item: &ShellItem,
    env: &ShellEnv,
    source: &str,
) -> Option<(String, String, super::lex::ShellSpan)> {
    use super::lex::{Seg, WordTok};
    let ShellItem::Pipeline {
        cmds,
        conditional,
        short_circuit,
    } = item
    else {
        return None;
    };
    let [cmd] = cmds.as_slice() else {
        return None;
    };
    if *conditional && !matches!(short_circuit, Some((_, true))) || !cmd.assignments.is_empty() {
        return None;
    }
    let head_word = cmd.words.first()?;
    let head = literal_word_text(head_word)?;
    let before = source.get(..head_word.span.start as usize)?;
    let command_start = before
        .rfind([';', '\n', '&', '|', '(', ')', '{', '}'])
        .map_or(0, |index| index + 1);
    if env.may_redefine(&head) || before[command_start..].contains('!') {
        return None;
    }
    let operands = match (head.as_str(), &cmd.words[1..]) {
        ("test" | "[[", operands) => operands,
        ("[", [operands @ .., closer]) if literal_word_text(closer).as_deref() == Some("]") => {
            operands
        }
        _ => return None,
    };
    let [left, operator, right] = operands else {
        return None;
    };
    if !matches!(literal_word_text(operator).as_deref(), Some("=" | "==")) {
        return None;
    }
    let variable = |word: &WordTok| match word.segs.as_slice() {
        [Seg::Env { name, quoted }] if *quoted || head == "[[" => Some((name.clone(), word.span)),
        _ => None,
    };
    let literal = |word: &WordTok| {
        literal_word_text(word).filter(|text| {
            !text.starts_with('~')
                && !text
                    .chars()
                    .any(|c| matches!(c, '*' | '?' | '[' | ']' | '{' | '}' | '(' | ')' | '\\'))
        })
    };
    // `[[` matches its right side as a pattern, so only a variable on the
    // left compares with a literal there.
    match (variable(left), literal(right)) {
        (Some((name, span)), Some(value)) => Some((name, value, span)),
        _ if head == "[[" => None,
        _ => variable(right)
            .zip(literal(left))
            .map(|((name, span), value)| (name, value, span)),
    }
}
