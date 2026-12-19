//! What a batch file adds to a command line: its own arguments (`%0` names
//! the batch file as it was started), its labels and `goto`, and the process
//! growth three of its forms certify. A batch file that runs itself as a
//! stage of a pipeline (`%0|%0`) starts a child cmd running it again on every
//! level, all of them alive at once; one that starts two copies of itself
//! without waiting (`start "" %0` twice) doubles them on every level; and a
//! label that an unconditional `goto` returns to after `start` launched a
//! program never stops launching. `exit` and `goto :eof` end the walk where
//! they run on every pass (`CmdWalk::ended`).

use effinterp_proto::ResourceExpr;

use crate::builder::PlanBuilder;
use crate::lang::process_growth::{
    ProcessGrowth, ProcessGrowthSource, interpreter_process, state_process_growth,
};
use crate::nest::Nest;

use super::command_line::{CmdConnector, CmdPipeline, CmdSequence, CmdStage};
use super::{CmdWalk, CmdWord, StageInput};

/// The batch file a walk runs.
pub(super) struct BatchFile {
    /// The file's resolved path.
    path: String,
    /// The words it was started with, `%0` first; None for a word the walk
    /// cannot know. None when the launch's words are not known as a whole.
    arguments: Option<Vec<Option<String>>>,
    /// Copies of itself the batch file starts without waiting, on every run.
    background_self_launches: usize,
    /// Its process growth was already stated.
    growth_stated: bool,
}

impl BatchFile {
    /// The batch file the current execution runs, when it runs one read from
    /// a file rather than an inline command line. A script launch's words
    /// start with its interpreter, then the batch file as it was named.
    pub(super) fn running(builder: &PlanBuilder, nest: &Nest) -> Option<Self> {
        let path = nest.script_origins.borrow().last().cloned().flatten()?;
        let arguments = match builder.current_execution_argv() {
            [ResourceExpr::Literal { value: interpreter }, arguments @ ..]
                if interpreter == "cmd" && !arguments.is_empty() =>
            {
                Some(
                    arguments
                        .iter()
                        .map(|argument| match argument {
                            ResourceExpr::Literal { value } => Some(value.clone()),
                            _ => None,
                        })
                        .collect(),
                )
            }
            _ => None,
        };
        Some(BatchFile {
            path,
            arguments,
            background_self_launches: 0,
            growth_stated: false,
        })
    }

    /// The batch argument `%index`. `%0` falls back to the file's path; an
    /// argument past the last one given expands to nothing.
    pub(super) fn argument(&self, index: usize) -> Option<String> {
        match self
            .arguments
            .as_ref()
            .map(|arguments| arguments.get(index))
        {
            Some(Some(argument)) => argument.clone(),
            _ if index == 0 => Some(self.path.replace('/', "\\")),
            Some(None) => Some(String::new()),
            None => None,
        }
    }
}

impl CmdWalk<'_> {
    /// Walk a batch file's command list, following each `goto` to the label
    /// it names. A jump to a label the walk has not passed continues there,
    /// in either direction; a jump back to one it has passed repeats what it
    /// already walked, so the walk ends there, stating the loop's process
    /// growth when every pass launches a program in the background.
    pub(super) fn batch_items(&mut self, builder: &mut PlanBuilder, sequence: &CmdSequence) {
        let mut visited = vec![false; sequence.items.len()];
        // The background launches made before each label was passed.
        let mut launches_at = std::collections::BTreeMap::new();
        let mut index = 0;
        while let Some((connector, pipeline)) = sequence.items.get(index) {
            if self.ended {
                return;
            }
            visited[index] = true;
            let conditional = *connector != CmdConnector::Always;
            if conditional {
                self.every_run_reaches = false;
            }
            let Some(text) = goto_command(pipeline) else {
                if let [CmdStage::Label(_)] = pipeline.stages.as_slice() {
                    launches_at.insert(index, self.background_launches);
                }
                self.conditional += usize::from(conditional);
                self.pipeline(builder, pipeline, StageInput::default());
                self.conditional -= usize::from(conditional);
                index += 1;
                continue;
            };
            let Some(label) = self.goto_label(builder, text) else {
                return;
            };
            if conditional {
                // The batch may continue here or where the jump leads.
                self.boundary(builder, "cmd batch jump after `&&` or `||` is not followed");
                index += 1;
                continue;
            }
            if label.eq_ignore_ascii_case("eof") {
                self.ended = true;
                return;
            }
            let Some(target) = label_index(sequence, &label) else {
                return self.boundary(builder, format!("cmd goto names no label {label:?}"));
            };
            if !visited[target] {
                index = target;
                continue;
            }
            if self.every_run_reaches
                && launches_at
                    .get(&target)
                    .is_some_and(|launches| self.background_launches > *launches)
            {
                state_process_growth(
                    builder,
                    ProcessGrowth {
                        process: interpreter_process("cmd"),
                        realm: effinterp_proto::ExecutionRealm::Host,
                        source: ProcessGrowthSource::Loop,
                        grows: false,
                    },
                    vec![self.node],
                );
            }
            return;
        }
    }

    /// The label a `goto` command jumps to. cmd opens the command's
    /// redirections and expands its references before it jumps; None when
    /// the command cannot be read, after its boundary.
    fn goto_label(&mut self, builder: &mut PlanBuilder, text: &str) -> Option<String> {
        let line = match self.words(text) {
            Ok(line) => line,
            Err(detail) => {
                self.boundary(builder, detail);
                return None;
            }
        };
        if let Err(detail) = self.redirect(builder, &line.redirects, None) {
            self.boundary(builder, detail);
            return None;
        }
        let words = line
            .words
            .iter()
            .map(CmdWord::text)
            .collect::<Option<Vec<_>>>();
        let label = words.as_deref().and_then(|words| {
            let (_, attached) = words.first()?.split_once(':').unwrap_or((&words[0], ""));
            if !attached.is_empty() {
                return Some(attached.to_string());
            }
            words
                .get(1)
                .map(|label| label.trim_start_matches(':').to_string())
        });
        if label.is_none() {
            self.boundary(builder, "cmd goto label is not a recoverable string");
        }
        label
    }

    /// Whether `head` names the batch file this walk runs.
    pub(super) fn launches_running_batch(&self, head: &CmdWord) -> bool {
        let (Some(batch), Some(path)) = (&self.batch, self.concrete_path(head)) else {
            return false;
        };
        // cmd finds `boom` as `boom.bat` through PATHEXT.
        [String::new(), ".bat".into(), ".cmd".into()]
            .iter()
            .any(|extension| format!("{path}{extension}").eq_ignore_ascii_case(&batch.path))
    }

    /// Count a copy of the batch file that `start` launches without waiting.
    /// Two on every run double the copies on every level.
    pub(super) fn note_background_self_launch(&mut self, builder: &mut PlanBuilder) {
        let reached = self.every_run_reaches && self.conditional == 0;
        let Some(batch) = self.batch.as_mut().filter(|_| reached) else {
            return;
        };
        batch.background_self_launches += 1;
        if batch.background_self_launches >= 2 {
            self.state_batch_self_recursion(builder);
        }
    }

    /// State that the batch file runs itself again in a new process that
    /// stays beside it, on every run, so its copies grow without end.
    pub(super) fn state_batch_self_recursion(&mut self, builder: &mut PlanBuilder) {
        let reached = self.every_run_reaches;
        let Some(batch) = self
            .batch
            .as_mut()
            .filter(|batch| reached && !batch.growth_stated)
        else {
            return;
        };
        batch.growth_stated = true;
        state_process_growth(
            builder,
            ProcessGrowth {
                process: interpreter_process("cmd"),
                realm: effinterp_proto::ExecutionRealm::Host,
                source: ProcessGrowthSource::Function,
                grows: true,
            },
            vec![self.node],
        );
    }
}

/// The text of a lone `goto LABEL` or `goto:LABEL` command.
fn goto_command<'s>(pipeline: &CmdPipeline<'s>) -> Option<&'s str> {
    let [CmdStage::Command { text, .. }] = pipeline.stages.as_slice() else {
        return None;
    };
    let head = text.split_whitespace().next()?;
    let verb = head.split_once(':').map_or(head, |(verb, _)| verb);
    verb.eq_ignore_ascii_case("goto").then_some(*text)
}

/// The position of the label line `:label` in the batch's command list.
/// cmd compares labels without regard to case.
fn label_index(sequence: &CmdSequence, label: &str) -> Option<usize> {
    sequence.items.iter().position(|(_, pipeline)| {
        matches!(pipeline.stages.as_slice(), [CmdStage::Label(text)]
            if text[1..].split_whitespace().next().is_some_and(|name| name.eq_ignore_ascii_case(label)))
    })
}
