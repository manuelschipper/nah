//! Whether one recorded effect can have taken effect when a later use runs,
//! as the shell's alternatives decide: the other arm of an `if` or `case`
//! never runs with this one, and the `||` side of a list runs only when its
//! left side failed, so a lone command that ends that left side made no
//! change (`[ -e m ] && ln -s ~ h || ln -s ~ h`: the second `ln` never meets
//! the first one's link).
//!
//! An effect and a later use are compared where their launch lines meet: at
//! the execution both descend from, through the record at it that leads to
//! each. A separate run of the same text is a separate execution (each
//! `sh -c` that `find -exec` starts over an observed listing), so two runs
//! meet above the construct and exclude nothing there. Where one execution
//! may stand for several runs, the alternatives exclude nothing: a loop holds
//! the line, or a model launched the script the lines meet in, as `find
//! -exec` does once for every match of a listing it could not read.

use effinterp_proto::{Condition, ConditionKind, ExecutionEdgeKind, ExecutionNodeRef, Subject};

use super::PlanBuilder;
use crate::shell::ShellCommandOrder;

/// One execution of a launch line, with the condition of the record at it
/// that leads to the effect or use the line starts from.
#[derive(Clone, Copy)]
struct LaunchStep<'a> {
    execution: ExecutionNodeRef,
    condition: Option<&'a Condition>,
}

/// Where two launch lines meet: the execution they share, and the record
/// at it that leads to each side.
struct LaunchMeeting<'a> {
    execution: ExecutionNodeRef,
    left: LaunchStep<'a>,
    right: LaunchStep<'a>,
    /// The position of the shared execution on the left line: 1 where the
    /// left side's own execution was launched by it.
    left_at: usize,
}

/// A use later than a recorded change: another recorded effect, or the
/// command being modeled now, which has recorded nothing yet.
#[derive(Clone, Copy)]
enum LaterUse {
    Effect(usize),
    Current,
}

impl PlanBuilder {
    /// Whether the change at slot `change` may have taken effect when the
    /// effect at slot `later` runs, as far as the alternatives of the
    /// script that runs both decide: not when the two lie in arms that
    /// exclude each other ([`Self::effects_in_exclusive_arms`]), nor when
    /// `later` runs only after the command that made the change failed
    /// ([`Self::runs_only_after_failure_of`]).
    pub(super) fn change_may_precede(&self, change: usize, later: usize) -> bool {
        !self.effects_in_exclusive_arms(change, later)
            && !self.runs_only_after_failure_of(change, LaterUse::Effect(later))
    }

    /// Whether the recorded change at `change` may have taken effect when
    /// the command being modeled now runs. Their launch lines, rather than
    /// only their immediate executions, decide whether they occupy
    /// exclusive arms of one script.
    pub(super) fn change_may_precede_current_use(&self, change: usize) -> bool {
        !self.effect_and_current_use_in_exclusive_arms(change)
            && !self.runs_only_after_failure_of(change, LaterUse::Current)
    }

    /// Whether the command being modeled now runs only when the command
    /// that made the change at slot `change` failed or did not run
    /// ([`Self::runs_only_after_failure_of`]), so it never meets that
    /// change.
    pub(crate) fn current_use_runs_only_after_failure_of(&self, change: usize) -> bool {
        self.runs_only_after_failure_of(change, LaterUse::Current)
    }

    /// Whether the recorded effects at slots `left` and `right` lie in
    /// different arms of one branch or short-circuit construct of one run
    /// of one script, so they never both run.
    fn effects_in_exclusive_arms(&self, left: usize, right: usize) -> bool {
        // Most effects carry no condition; composing launch lines is costly.
        let (Some(left_condition), Some(right_condition)) = (
            self.effects[left].condition.as_ref(),
            self.effects[right].condition.as_ref(),
        ) else {
            return false;
        };
        let left_line = self.launch_line(self.effects[left].execution, Some(left_condition));
        let right_line = self.launch_line(self.effects[right].execution, Some(right_condition));
        let Some(meeting) = self.launch_lines_meeting(&left_line, &right_line) else {
            return false;
        };
        let (Some(left), Some(right)) = (meeting.left.condition, meeting.right.condition) else {
            return false;
        };
        conditions_in_exclusive_arms(left, right)
    }

    fn effect_and_current_use_in_exclusive_arms(&self, left: usize) -> bool {
        let current = self.current_condition();
        let (Some(left_condition), Some(right_condition)) =
            (self.effects[left].condition.as_ref(), current.as_ref())
        else {
            return false;
        };
        let left_line = self.launch_line(self.effects[left].execution, Some(left_condition));
        let right_line = self.launch_line(self.current_execution(), Some(right_condition));
        let Some(meeting) = self.launch_lines_meeting(&left_line, &right_line) else {
            return false;
        };
        let (Some(left), Some(right)) = (meeting.left.condition, meeting.right.condition) else {
            return false;
        };
        conditions_in_exclusive_arms(left, right)
    }

    /// Whether the use `later` runs only when the command that made the
    /// change at slot `change` failed or did not run, so that change never
    /// stands when `later` runs: `later` is on the `||` side of a list
    /// whose left side ends with that command, as in
    /// `a && ln -s x h || ln -s y h`.
    ///
    /// The command must make no change but this one (a command that makes
    /// several may fail after making one), and the shell script that
    /// launches it must run `later` too, where its syntax alone shows that
    /// no path to `later` passes through the command's success
    /// ([`ShellCommandOrder::success_excludes`]). That reading needs a
    /// script whose commands each run at most once and in place: the two
    /// launch lines meet where one run is one execution
    /// ([`Self::launch_lines_meeting`]), the script itself repeats, defers
    /// or backgrounds no work and defines no function, and no command sits
    /// in a pipeline, whose status `pipefail` can take from an earlier
    /// stage. Sourced and `eval` text runs as an execution of its own, but
    /// a function a sourced file defined runs its body under this script
    /// with spans in that file's text, so the command's span must spell its
    /// program here.
    fn runs_only_after_failure_of(&self, change: usize, later: LaterUse) -> bool {
        let made = &self.effects[change];
        if made.operation.as_str() != "filesystem.create"
            || self
                .effects
                .iter()
                .filter(|effect| {
                    effect.execution == made.execution
                        && crate::resource_transfer::changes_stored_identity(effect)
                })
                .count()
                != 1
        {
            return false;
        }
        let Some([script]) = self
            .execution_launchers
            .get(&made.execution)
            .map(Vec::as_slice)
        else {
            return false;
        };
        let current_condition;
        let (later_execution, later_condition) = match later {
            LaterUse::Effect(slot) => (
                self.effects[slot].execution,
                self.effects[slot].condition.as_ref(),
            ),
            LaterUse::Current => {
                current_condition = self.current_condition();
                (self.current_execution(), current_condition.as_ref())
            }
        };
        if later_execution == made.execution || !self.execution_is_within(*script, later_execution)
        {
            return false;
        }
        let made_line = self.launch_line(made.execution, made.condition.as_ref());
        let later_line = self.launch_line(later_execution, later_condition);
        if !self
            .launch_lines_meeting(&made_line, &later_line)
            .is_some_and(|meeting| meeting.execution == *script && meeting.left_at == 1)
        {
            return false;
        }
        let Some(Subject::Shell { source, .. }) = self
            .execution_nodes
            .get(script.0 as usize)
            .map(|node| &node.subject)
        else {
            return false;
        };
        let Some(command) = self.execution_nodes.get(made.execution.0 as usize) else {
            return false;
        };
        let then = match later {
            LaterUse::Effect(slot) => self.effect_source_span_in_execution(slot, *script),
            LaterUse::Current => self.launched_source_span_in_execution(later_execution, *script),
        };
        let (Some(first), Some(then), Subject::Exec { argv, .. }) =
            (command.source_span, then, &command.subject)
        else {
            return false;
        };
        let spelled_here = source
            .get(first.start as usize..first.end as usize)
            .is_some_and(|text| {
                text.split_whitespace()
                    .any(|word| Some(word) == argv.first().map(String::as_str))
            });
        spelled_here
            && self.script_runs_each_command_once(source)
            && self.script_success_excludes(source, first, then)
    }

    /// Whether `source` runs each of its commands at most once and in
    /// place: it repeats, defers or backgrounds no work, defines no
    /// function and has no pipeline. Read once per script text: a name
    /// reading asks it for every link creation before the use.
    fn script_runs_each_command_once(&self, source: &str) -> bool {
        if let Some(&known) = self.script_order_answers.borrow().runs_once.get(source) {
            return known;
        }
        let answer = ShellCommandOrder::parse(source).is_some_and(|order| {
            !order.may_repeat_or_defer()
                && !order.has_background_job
                && !order.defines_functions
                && order.pipes.is_empty()
        });
        self.script_order_answers
            .borrow_mut()
            .runs_once
            .insert(source.to_owned(), answer);
        answer
    }

    /// [`ShellCommandOrder::success_excludes`], read once per script text
    /// and pair of commands.
    fn script_success_excludes(
        &self,
        source: &str,
        first: effinterp_proto::ByteSpan,
        then: effinterp_proto::ByteSpan,
    ) -> bool {
        let spans = (first.start, first.end, then.start, then.end);
        if let Some(&known) = self
            .script_order_answers
            .borrow()
            .success_excludes
            .get(source)
            .and_then(|answers| answers.get(&spans))
        {
            return known;
        }
        let answer = ShellCommandOrder::success_excludes(source, first, then);
        self.script_order_answers
            .borrow_mut()
            .success_excludes
            .entry(source.to_owned())
            .or_default()
            .insert(spans, answer);
        answer
    }

    /// Where the launch lines `left` and `right` meet. `None` where they
    /// share no execution, or where the shared execution may stand for
    /// several runs, whose alternatives can all take place in one call: a
    /// loop holds either line, or a model launched the shared execution or
    /// one above it ([`Self::launched_by_model`]).
    fn launch_lines_meeting<'a>(
        &self,
        left: &[LaunchStep<'a>],
        right: &[LaunchStep<'a>],
    ) -> Option<LaunchMeeting<'a>> {
        let repeats = |line: &[LaunchStep<'_>]| {
            line.iter()
                .any(|step| step.condition.is_some_and(condition_repeats))
        };
        if repeats(left) || repeats(right) {
            return None;
        }
        let (left_at, right_at) = left.iter().enumerate().find_map(|(left_at, step)| {
            right
                .iter()
                .position(|other| other.execution == step.execution)
                .map(|right_at| (left_at, right_at))
        })?;
        let execution = left[left_at].execution;
        (!self.launched_by_model(execution)).then(|| LaunchMeeting {
            execution,
            left: left[left_at],
            right: right[right_at],
            left_at,
        })
    }

    /// Whether a model launched `execution` or one it runs beneath, as
    /// `find -exec`, `xargs` and wrappers such as `sudo` launch their
    /// command. A model that runs its command once per input it could not
    /// read holds every run in one execution, and the plan does not say
    /// which models repeat, so a construct beneath any of them may take
    /// each of its arms in one call.
    pub(super) fn launched_by_model(&self, execution: ExecutionNodeRef) -> bool {
        let mut node = execution;
        for _ in 0..self.execution_edges.len() {
            let Some(edge) = self
                .execution_edges
                .iter()
                .find(|edge| edge.to == node && !edge.cycle)
            else {
                return false;
            };
            if edge.kind == ExecutionEdgeKind::ToolModel {
                return true;
            }
            node = edge.from;
        }
        false
    }

    /// The executions `execution` runs within, innermost first: its own,
    /// with `condition`, then each execution's sole launcher, with the
    /// condition of the `process.exec` that launched it (none where no
    /// single launch is recorded). The line stops at an execution with no
    /// sole launcher.
    fn launch_line<'a>(
        &'a self,
        execution: ExecutionNodeRef,
        condition: Option<&'a Condition>,
    ) -> Vec<LaunchStep<'a>> {
        let mut line = vec![LaunchStep {
            execution,
            condition,
        }];
        let mut node = execution;
        while let Some([launcher]) = self.execution_launchers.get(&node).map(Vec::as_slice) {
            if line.iter().any(|step| step.execution == *launcher) {
                break;
            }
            let mut launches = self.effects.iter().filter(|effect| {
                effect.execution == node && effect.operation.as_str() == "process.exec"
            });
            let condition = match (launches.next(), launches.next()) {
                (Some(launch), None) => launch.condition.as_ref(),
                _ => None,
            };
            line.push(LaunchStep {
                execution: *launcher,
                condition,
            });
            node = *launcher;
        }
        line
    }
}

/// Whether `condition` holds inside a loop, whose body can take both arms
/// of a construct in one call.
pub(super) fn condition_repeats(condition: &Condition) -> bool {
    condition
        .atoms()
        .iter()
        .any(|atom| atom.origin.kind == ConditionKind::Loop)
}

/// Whether `left` and `right` hold in different arms of one branch or
/// short-circuit construct. The caller establishes that both come from the
/// same run of it, outside any loop ([`condition_repeats`]).
pub(super) fn conditions_in_exclusive_arms(left: &Condition, right: &Condition) -> bool {
    left.excludes(right, &|atom| {
        matches!(
            atom.origin.kind,
            ConditionKind::Branch | ConditionKind::ShortCircuit
        )
    })
}

/// What a script's text says about its command order, kept per text: both
/// answers lex and parse the whole script, and depend on nothing else.
#[derive(Default)]
pub(crate) struct ScriptOrderAnswers {
    /// [`PlanBuilder::script_runs_each_command_once`] per script text.
    runs_once: std::collections::HashMap<String, bool>,
    /// [`ShellCommandOrder::success_excludes`] per script text.
    success_excludes: std::collections::HashMap<String, SuccessExcludesAnswers>,
}

/// [`ShellCommandOrder::success_excludes`] answers for one script text, keyed
/// by the byte start and end of the first command and of the later one.
type SuccessExcludesAnswers = std::collections::HashMap<(u32, u32, u32, u32), bool>;
