//! Conditional shell state: the variable bindings and working directory a
//! sourced file or conditionally bound function body shares with the shell
//! that runs it. Each possible body starts from the same state, and a value
//! the bodies leave different is widened afterwards.

use std::collections::{BTreeSet, HashMap};

use effinterp_proto::Condition;

use crate::builder::PlanBuilder;
use crate::limits::AnalysisLimits;
use crate::shell::saturation_memos::variable_saturation_key;
use crate::shell::shell_env::{ShellEnv, VarEntry};
use crate::shell::working_directory::WorkingDirectory;
use crate::word::{Word, WordPart};

// Sources and conditional function calls share the shell's bindings and cwd.
// Evaluate each possible body from the same state, then widen changed values.
pub(in crate::shell) struct ConditionalShellState {
    initial_vars: HashMap<String, VarEntry>,
    /// The names exported on every path before the bodies.
    initial_exported: BTreeSet<String>,
    initial_cwd: WorkingDirectory,
    uncertain_vars: HashMap<String, VarEntry>,
    directories: Option<WorkingDirectory>,
}

impl ConditionalShellState {
    pub(in crate::shell) fn new(env: &ShellEnv) -> Self {
        Self {
            initial_vars: env.vars.clone(),
            initial_exported: env
                .exported
                .iter()
                .filter(|name| !env.export_conditions.contains_key(*name))
                .cloned()
                .collect(),
            initial_cwd: WorkingDirectory::read(env),
            uncertain_vars: HashMap::new(),
            directories: None,
        }
    }

    pub(in crate::shell) fn reset(&self, env: &mut ShellEnv) {
        env.vars = self.initial_vars.clone();
        self.initial_cwd.clone().restore(env);
        env.directory_outcomes = None;
    }

    pub(in crate::shell) fn observe(&mut self, env: &ShellEnv, limits: &AnalysisLimits) {
        for (name, entry) in self.initial_vars.iter().chain(env.vars.iter()) {
            if self.initial_vars.get(name).map(VarEntry::binding_key)
                != env.vars.get(name).map(VarEntry::binding_key)
            {
                let script_set = self
                    .initial_vars
                    .get(name)
                    .is_some_and(|entry| entry.script_set)
                    && env.vars.get(name).is_some_and(|entry| entry.script_set)
                    && self
                        .uncertain_vars
                        .get(name)
                        .is_none_or(|entry| entry.script_set);
                // Only a value every body spells is spelled after them.
                let spelled_by_call = [
                    self.initial_vars.get(name),
                    env.vars.get(name),
                    self.uncertain_vars.get(name),
                ]
                .into_iter()
                .flatten()
                .all(|entry| entry.spelled_by_call)
                    && env.vars.contains_key(name);
                let mut entry = entry.clone();
                entry.script_set = script_set;
                entry.spelled_by_call = spelled_by_call;
                // A name the body removed holds no value it left.
                if !env.vars.contains_key(name) {
                    entry.value = None;
                }
                // The value may be the one an earlier body left.
                if let Some(earlier) = self.uncertain_vars.get(name) {
                    entry.producers.extend(earlier.producers.iter().cloned());
                }
                self.uncertain_vars.insert(name.clone(), entry);
            }
        }
        let directory = WorkingDirectory::read(env);
        self.directories = Some(match self.directories.take() {
            Some(previous) => previous.join(directory, limits),
            None => directory,
        });
    }

    pub(in crate::shell) fn include_skipped_directory(&mut self, limits: &AnalysisLimits) {
        if let Some(directory) = self.directories.take() {
            self.directories = Some(directory.join(self.initial_cwd.clone(), limits));
        }
    }

    /// Join a completed optional body with the incoming state. Retain the
    /// finite values and their producers from both paths for later uses.
    pub(in crate::shell) fn merge_optional_run(
        mut self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        ran_under: Condition,
        limits: &AnalysisLimits,
    ) {
        self.observe(env, limits);
        self.include_skipped_directory(limits);
        let ran = env.vars.clone();
        let joined = self.joined_values(builder, env, &[&self.initial_vars, &ran], limits);
        self.merge(env, true, Some(ran_under));
        apply_joined_values(env, joined);
    }

    /// Join the states several alternative runs ended with, each of which
    /// began from this state and one of which runs: the programs a command
    /// head that names a choice of them can run. Each value a run left
    /// different is the choice of the values the runs left, with their
    /// producers; the working directory is any the runs left. `runs` are
    /// the variables each run ended with, each observed (`observe`) as it
    /// ended.
    pub(in crate::shell) fn merge_alternative_runs(
        self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        runs: &[HashMap<String, VarEntry>],
        limits: &AnalysisLimits,
    ) {
        let runs = runs.iter().collect::<Vec<_>>();
        let joined = self.joined_values(builder, env, &runs, limits);
        self.merge(env, true, None);
        apply_joined_values(env, joined);
    }

    /// The finite choice of values each name a body changed holds across
    /// the variable states `runs`, with every run's producers. A choice
    /// wider than the value cardinality limit is left widened.
    fn joined_values(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        runs: &[&HashMap<String, VarEntry>],
        limits: &AnalysisLimits,
    ) -> JoinedValues {
        let mut alternatives = HashMap::new();
        for name in self.uncertain_vars.keys() {
            if let Some(choice) =
                joined_choice(builder, env, runs.iter().map(|run| run.get(name)), limits)
            {
                alternatives.insert(name.clone(), choice);
            }
        }
        alternatives
    }

    /// Widen every value the bodies left different. `keep_producers` leaves
    /// a widened value the pending flow values the bodies bound it with, for
    /// bodies whose bindings must stay tied to what they read. `ran_under`
    /// is the condition the one body walked ran under: a literal it left
    /// definite stays the value of the uses that run under that condition,
    /// as an `&&` operand after `cd DIR && . ./config.sh` does.
    pub(in crate::shell) fn merge(
        self,
        env: &mut ShellEnv,
        keep_producers: bool,
        ran_under: Option<effinterp_proto::Condition>,
    ) {
        env.vars = self.initial_vars;
        // A name a body exported is exported only where that body ran.
        for name in env.exported.clone() {
            if !self.initial_exported.contains(&name) && !env.export_conditions.contains_key(&name)
            {
                env.export_conditions.insert(
                    name,
                    ran_under
                        .clone()
                        .unwrap_or(effinterp_proto::Condition::Widened),
                );
            }
        }
        for (name, mut entry) in self.uncertain_vars {
            entry.conditional_literal = entry.value.take().filter(|_| ran_under.is_some());
            entry.branches.clear();
            entry.transparent_writes.clear();
            entry.may.clear();
            entry.word = Some(Word::new(vec![WordPart::Unknown]));
            entry.word_condition = None;
            entry.conditional_word = None;
            if !keep_producers {
                entry.producers.clear();
            }
            entry.producers_condition = entry.conditional_literal.as_ref().and(ran_under.clone());
            entry.earlier_producers.clear();
            entry.script_may_set = true;
            entry.saturation_key = variable_saturation_key(
                None,
                &entry.may,
                entry.word.as_ref(),
                true,
                entry.unresolved_default_override,
            );
            env.vars.insert(name, entry);
        }
        if let Some(directory) = self.directories {
            directory.restore(env);
            env.directory_outcomes = None;
        }
    }
}

/// One joined value: its word, possible literals, producers, and whether one
/// alternative leaves the parameter unset.
type JoinedChoice = (Word, BTreeSet<String>, Vec<crate::flow::FlowRef>, bool);

/// Per name, the joined value word, its possible names and its producers.
type JoinedValues = HashMap<String, JoinedChoice>;

/// The finite choice of the values `entries` hold (`None` for a name a
/// state does not bind, which reads as unknown), with every one's
/// producers. `None` where the choice is wider than the value cardinality
/// limit.
fn joined_choice<'a>(
    builder: &mut PlanBuilder,
    env: &ShellEnv,
    entries: impl Iterator<Item = Option<&'a VarEntry>>,
    limits: &AnalysisLimits,
) -> Option<JoinedChoice> {
    let mut words = Vec::new();
    let mut may = BTreeSet::new();
    let mut producers = Vec::new();
    let mut may_be_unset = false;
    for entry in entries {
        may_be_unset |= entry.is_none_or(|entry| entry.may_be_unset);
        let word = entry
            .and_then(|entry| {
                entry
                    .value
                    .as_deref()
                    .map(Word::literal)
                    .or_else(|| entry.observed_word(builder, &env.chain_held).cloned())
            })
            .unwrap_or_else(|| Word::new(vec![WordPart::Unknown]));
        let candidates = match word.parts.as_slice() {
            [WordPart::Union(candidates)] => candidates.as_slice(),
            _ => std::slice::from_ref(&word),
        };
        for candidate in candidates {
            Word::push_alternative(&mut words, candidate.clone());
        }
        if let Some(entry) = entry {
            may.extend(entry.may.iter().cloned());
            producers.extend(entry.producers.iter().cloned());
            producers.extend(
                entry
                    .earlier_producers
                    .iter()
                    .flat_map(|(_, p)| p.iter().cloned()),
            );
        }
    }
    if words.len().max(may.len()) as u64 > limits.max_value_cardinality {
        builder.note_saturated("max_value_cardinality");
        return None;
    }
    let word = if words.len() == 1 {
        words.pop().unwrap()
    } else {
        Word::new(vec![WordPart::Union(words)])
    };
    producers.sort();
    producers.dedup();
    Some((word, may, producers, may_be_unset))
}

/// The binding a name holds where either of two states may be the one in
/// force, as on return from a call whose `local` of the name may not have
/// run: the caller's binding or the one the body left. `None` where
/// neither binds the name. A choice past the value cardinality limit is
/// unknown.
pub(in crate::shell) fn join_two_bindings(
    builder: &mut PlanBuilder,
    env: &ShellEnv,
    first: Option<&VarEntry>,
    second: Option<&VarEntry>,
    limits: &AnalysisLimits,
) -> Option<VarEntry> {
    let mut entry = second.or(first)?.clone();
    if first.map(VarEntry::binding_key) == second.map(VarEntry::binding_key) {
        return Some(entry);
    }
    let choice = joined_choice(builder, env, [first, second].into_iter(), limits);
    entry.script_set =
        first.is_some_and(|entry| entry.script_set) && second.is_some_and(|entry| entry.script_set);
    entry.spelled_by_call = first.is_some_and(|entry| entry.spelled_by_call)
        && second.is_some_and(|entry| entry.spelled_by_call);
    entry.script_may_set = true;
    entry.value = None;
    entry.conditional_literal = None;
    entry.branches.clear();
    entry.transparent_writes.clear();
    entry.word_condition = None;
    entry.conditional_word = None;
    entry.producers_condition = None;
    entry.earlier_producers.clear();
    match choice {
        Some((word, may, producers, may_be_unset)) => {
            entry.word = Some(word);
            entry.may = may;
            entry.producers = producers;
            entry.may_be_unset = may_be_unset;
        }
        None => {
            entry.word = Some(Word::new(vec![WordPart::Unknown]));
            entry.may.clear();
        }
    }
    entry.saturation_key = variable_saturation_key(
        None,
        &entry.may,
        entry.word.as_ref(),
        entry.script_may_set,
        entry.unresolved_default_override,
    );
    Some(entry)
}

/// Give each joined name its finite choice of values in place of the
/// widened value `merge` left.
fn apply_joined_values(env: &mut ShellEnv, joined: JoinedValues) {
    for (name, (word, may, producers, may_be_unset)) in joined {
        let entry = env.vars.get_mut(&name).unwrap();
        entry.word = Some(word);
        entry.may = may;
        entry.producers = producers;
        entry.may_be_unset = may_be_unset;
        entry.producers_condition = None;
        entry.conditional_literal = None;
        entry.saturation_key = variable_saturation_key(
            None,
            &entry.may,
            entry.word.as_ref(),
            entry.script_may_set,
            entry.unresolved_default_override,
        );
    }
}
