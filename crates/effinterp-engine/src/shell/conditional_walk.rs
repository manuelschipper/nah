//! Conditional walk: regions that run on some paths only. `if`/`case` arms
//! (alternatives) and `&&`/`||` operands (short circuit) are each walked under
//! the condition selecting them, share the analysis budget between arms, and
//! leave their assignments and name tables joined for what follows.

use crate::builder::PlanBuilder;

use super::eval::variable_binding::variable_narrowing::inherited_previous_directory;
use super::lex::ShellSpan;
use super::name_tables::merge_name_tables;
use super::parse::ShellItem;
use super::shell_env::{ShellEnv, VarEntry, downgrade_script_set, script_set_names};
use super::working_directory::{DirectoryOutcomes, WorkingDirectory};
use super::{Shell, Termination, literal_word_text, parse};

impl Shell<'_> {
    /// Walk the arms of an `if`/`case` whose selection is unknown. Kept out
    /// of line: `walk_items` recurses once per nested group, so its frame
    /// size bounds nesting.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn walk_alternatives(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        group: u32,
        end: u32,
        arms: &[Vec<ShellItem>],
        walk_depth: u32,
        then_held: &[effinterp_proto::Condition],
        test_directories: Option<&DirectoryOutcomes>,
    ) {
        let budget = self.nest.budget;
        // Each arm starts from the tables before the construct.
        let initial = env.name_tables();
        let directory = WorkingDirectory::read(env);
        let arm_directory = |index| {
            test_directories
                .and_then(|test| test.on_status(index == 0))
                .unwrap_or(&directory)
                .clone()
        };
        let inherited = env
            .vars
            .get("OLDPWD")
            .filter(|entry| inherited_previous_directory("OLDPWD", entry))
            .cloned();
        let mut paths = Vec::with_capacity(arms.len());
        // A sibling cannot consume an arm's share. Nested measurements and
        // structurally saturated walks already account for the whole region.
        let allocations =
            (!budget.measuring() && !self.structural_saturated(builder, env)).then(|| {
                let mut demands = Vec::with_capacity(arms.len());
                for (arm_index, arm) in arms.iter().enumerate() {
                    let cp = builder.checkpoint();
                    let snap = budget.snapshot();
                    budget.set_measuring(true);
                    let mut probe = env.clone();
                    probe.detach_probe_state();
                    arm_directory(arm_index).restore(&mut probe);
                    if arm_index == 0 {
                        probe.chain_held.extend_from_slice(then_held);
                    }
                    self.walk_conditional_region(builder, &mut probe, arm, walk_depth + 1);
                    budget.set_measuring(false);
                    demands.push(budget.consumed_since(&snap));
                    // Speculative mutations in one arm cannot invalidate another.
                    budget.restore(snap, true);
                    builder.rollback(cp);
                }
                water_fill(&demands, budget.remaining())
            });
        let mut directories = DirectoryOutcomes::default();
        for (arm_index, arm) in arms.iter().enumerate() {
            let condition = self.arm_condition(builder, group, end, arm_index, arms.len());
            env.restore_name_tables(initial.clone());
            arm_directory(arm_index).restore(env);
            env.status = arm.is_empty().then_some(true);
            let window = allocations
                .as_ref()
                .map(|alloc| budget.push_window(alloc[arm_index]));
            let termination = self.walk_branch_region(
                builder,
                env,
                group,
                end,
                arm_index,
                arms.len(),
                arm,
                walk_depth + 1,
                then_held,
            );
            if let Some(window) = window {
                budget.pop_window(window);
            }
            if termination.is_none() {
                let arm_directories = env
                    .directory_outcomes
                    .take()
                    .map_or_else(|| DirectoryOutcomes::from_env(env), |outcomes| *outcomes);
                directories.merge(arm_directories.under(&condition), self.nest.limits);
            } else if matches!(termination, Some((Termination::Return, _))) {
                env.record_directory_return(self.nest.limits);
            }
            keep_inherited_previous_directory(env, arm, inherited.as_ref());
            paths.push((env.name_tables(), Some(condition)));
        }
        merge_name_tables(env, paths);
        directories
            .join(self.nest.limits)
            .unwrap_or(directory)
            .restore(env);
        env.directory_outcomes = Some(Box::new(directories));
        env.status = None;
    }

    /// Walk `items` as a region that runs only on some paths. Inside it, a
    /// name the region assigns suppresses environment reads (the assignment
    /// precedes the read on every path through the region); afterwards the
    /// region may have been skipped, so the environment's value may still
    /// show through and the suppression is dropped.
    pub(super) fn walk_may_region(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        items: &[ShellItem],
        walk_depth: u32,
    ) {
        let before = script_set_names(env);
        let jobs_before = env.jobs.clone();
        let directory = WorkingDirectory::read(env);
        let condition = parse::shell_items_span(items).map(|span| {
            self.source_condition(
                builder,
                effinterp_proto::ByteSpan {
                    start: span.start,
                    end: span.end,
                },
                effinterp_proto::ConditionKind::Loop,
                0,
                2,
                false,
                false,
            )
        });
        // The parser appends the unbounded-spawn statement to the loop it
        // describes. It is a fact *about* the loop -- the shape already
        // established the loop never ends -- not an effect the loop's own
        // repetition conditions, so it is walked outside that condition.
        let (region, spawn) = match items {
            [region @ .., item @ ShellItem::UnboundedSpawn { .. }] => {
                (region, std::slice::from_ref(item))
            }
            _ => (items, &[][..]),
        };
        if let Some(condition) = condition {
            builder.push_condition(condition);
        }
        let termination = self.walk_conditional_region(builder, env, region, walk_depth);
        if matches!(termination, Some((Termination::Return, _))) {
            env.record_directory_return(self.nest.limits);
        }
        if parse::shell_items_span(items).is_some() {
            builder.pop_condition();
        }
        self.walk_conditional_region(builder, env, spawn, walk_depth);
        env.jobs.join(&jobs_before);
        let directory = if termination.is_none() {
            directory.join(WorkingDirectory::read(env), self.nest.limits)
        } else {
            directory
        };
        directory.restore(env);
        env.directory_outcomes = None;
        downgrade_script_set(env, &before);
    }

    /// Walk `items` as conditional, as a region that runs on some paths
    /// only, counted in `ShellEnv::conditional_regions`.
    fn walk_conditional_region(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        items: &[ShellItem],
        walk_depth: u32,
    ) -> Option<(Termination, u32)> {
        env.conditional_regions += 1;
        let termination = self.walk(builder, env, items, true, walk_depth);
        env.conditional_regions -= 1;
        termination
    }

    /// Walk one alternative. The condition names the construct's nesting
    /// depth, the arm, and how many arms the construct has, so a consumer can
    /// recover the branch nesting and tell that the arms together cover every
    /// path through the construct.
    #[allow(clippy::too_many_arguments)]
    fn walk_branch_region(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        group: u32,
        end: u32,
        arm: usize,
        arms: usize,
        items: &[ShellItem],
        walk_depth: u32,
        then_held: &[effinterp_proto::Condition],
    ) -> Option<(Termination, u32)> {
        builder.push_condition(self.arm_condition(builder, group, end, arm, arms));
        let held_depth = env.chain_held.len();
        if arm == 0 {
            env.chain_held.extend_from_slice(then_held);
        }
        let exhaustive_branch_writes = env.exhaustive_branch_writes;
        env.exhaustive_branch_writes &= !arm_may_leave_scope(items);
        let before = script_set_names(env);
        let exported_before = env.exported.clone();
        let termination = self.walk_conditional_region(builder, env, items, walk_depth);
        env.chain_held.truncate(held_depth);
        for name in exported_before.symmetric_difference(&env.exported) {
            if let Some(entry) = env.vars.get_mut(name) {
                entry.branches.clear();
            }
        }
        downgrade_script_set(env, &before);
        env.exhaustive_branch_writes = exhaustive_branch_writes;
        builder.pop_condition();
        termination
    }

    /// The condition selecting one arm of an `if`/`case`.
    pub(in crate::shell) fn arm_condition(
        &self,
        builder: &PlanBuilder,
        group: u32,
        end: u32,
        arm: usize,
        arms: usize,
    ) -> effinterp_proto::Condition {
        let boolean = !self
            .source
            .get(group as usize..)
            .is_some_and(|s| s.starts_with("case"));
        self.source_condition(
            builder,
            effinterp_proto::ByteSpan { start: group, end },
            effinterp_proto::ConditionKind::Branch,
            arm as u32,
            arms as u32,
            true,
            boolean,
        )
    }

    /// Walk a `&&`/`||` operand whose selection is unknown: it runs on some
    /// paths only, so the name tables join the path that skips it.
    #[inline(never)]
    pub(super) fn walk_short_circuit(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        items: &[ShellItem],
        selection: Option<(ShellSpan, bool)>,
        walk_depth: u32,
    ) -> Option<(Termination, u32)> {
        let [condition, skipped] = [true, false].map(|runs| {
            selection
                .map(|(span, positive)| {
                    self.source_condition(
                        builder,
                        effinterp_proto::ByteSpan {
                            start: span.start,
                            end: span.end,
                        },
                        effinterp_proto::ConditionKind::ShortCircuit,
                        u32::from(positive != runs),
                        2,
                        true,
                        true,
                    )
                })
                .unwrap_or(effinterp_proto::Condition::Widened)
        });
        let initial = env.name_tables();
        builder.push_condition(condition.clone());
        let before = script_set_names(env);
        let termination = self.walk_conditional_region(builder, env, items, walk_depth);
        downgrade_script_set(env, &before);
        builder.pop_condition();
        let ran = env.name_tables();
        merge_name_tables(env, vec![(initial, Some(skipped)), (ran, Some(condition))]);
        termination
    }
}

/// A `case` arm narrows the OLDPWD the shell started with only for its own
/// commands (`ShellItem::CaseMatch`): where the arm leaves the binding the
/// narrowing made, whose span is the `case` subject's, in place, it is the
/// unknown `inherited` value again after the arm, so a delete through it
/// after the `case`, or a later arm's narrowing, still meets that value.
fn keep_inherited_previous_directory(
    env: &mut ShellEnv,
    arm: &[ShellItem],
    inherited: Option<&VarEntry>,
) {
    if let (Some(inherited), Some(ShellItem::CaseMatch { name, span, .. })) =
        (inherited, arm.first())
        && name == "OLDPWD"
        && env.vars.get(name).is_some_and(|entry| entry.span == *span)
    {
        env.vars.insert(name.clone(), inherited.clone());
    }
}

/// A scope exit may leave the incoming value visible after this function or
/// loop. Look through builtin/command wrappers; eval and computed heads may
/// exit too. An exit of the whole script has no such surviving path.
fn arm_may_leave_scope(items: &[ShellItem]) -> bool {
    items.iter().any(|item| match item {
        ShellItem::Pipeline { cmds, .. } => cmds.iter().any(|cmd| {
            let mut words = cmd.words.iter();
            while let Some(word) = words.next() {
                let Some(name) = literal_word_text(word) else {
                    return true;
                };
                if !matches!(name.as_str(), "builtin" | "command") {
                    return matches!(name.as_str(), "return" | "break" | "continue" | "eval");
                }
                while words
                    .as_slice()
                    .first()
                    .and_then(literal_word_text)
                    .is_some_and(|option| option.starts_with('-'))
                {
                    words.next();
                }
            }
            false
        }),
        ShellItem::Group { items, .. } | ShellItem::For { items, .. } => arm_may_leave_scope(items),
        ShellItem::Alternatives { arms, .. } => arms.iter().any(|arm| arm_may_leave_scope(arm)),
        ShellItem::Function { .. }
        | ShellItem::UnboundedSpawn { .. }
        | ShellItem::CaseMatch { .. } => false,
        ShellItem::Unsupported { .. }
        | ShellItem::UnwalkedExpansion { .. }
        | ShellItem::ParseError { .. } => true,
    })
}

/// Water-fill `budget` over per-arm invocation demands: every arm is capped
/// at a common fill level, chosen as the largest level whose total cost fits
/// the budget. Fully order-symmetric — the result depends only on each arm's
/// own demand and the demand multiset — so reordering arms cannot change
/// which of them complete. When measured demands fit outright, remaining
/// capacity is distributed in proportion to demand so nested branches can
/// consume work that the speculative walk underestimated. Otherwise an
/// integer remainder smaller than the number of unsatisfied arms stays
/// unallocated (splitting it would break symmetry).
fn water_fill(demands: &[u64], budget: u64) -> Vec<u64> {
    let total: u64 = demands.iter().sum();
    if total == 0 {
        return demands.to_vec();
    }
    if total <= budget {
        let slack = budget - total;
        return demands
            .iter()
            .map(|d| d + slack.saturating_mul(*d) / total)
            .collect();
    }
    let mut sorted = demands.to_vec();
    sorted.sort_unstable();
    // Cost of level L is sum(min(d, L)). Walk demands ascending: arms below
    // the level are satisfied in full, the rest each pay the level.
    let mut satisfied = 0u64;
    let mut level = 0u64;
    for (i, d) in sorted.iter().enumerate() {
        let above = (sorted.len() - i) as u64;
        if satisfied + d.saturating_mul(above) <= budget {
            satisfied += d;
            level = *d;
        } else {
            level = (budget - satisfied) / above;
            break;
        }
    }
    demands.iter().map(|d| (*d).min(level)).collect()
}
