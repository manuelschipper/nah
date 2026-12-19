//! The Windows command interpreter's literal command line, and the batch
//! files it runs. The line splits at its unquoted `&`, `&&`, `||` and `|`
//! into commands, pipelines and parenthesized groups (`command_line`), and
//! each command's words must be recoverable after `^` escaping, quoting, and
//! `%` expansion from the supplied environment (`percent_expansion`); an
//! environment variable the supplied environment does not carry is an
//! unresolved operand. Built-in file commands are modeled here, `set`
//! prints or assigns the environment later programs inherit
//! (`set_command`), a `powershell`/`pwsh` head with `-Command` nests its
//! source as PowerShell, and any other program is handed to the command
//! models as a nested invocation, with what an earlier stage of its pipeline
//! prints (`echo_output`, `type`) as its standard input. A pipeline stage that
//! launches a program, or whose built-in `type` read supplies stdout, is wired
//! to the next stage's standard input. A batch file also reads
//! its own arguments, labels and `goto` (`batch_control`). cmd's other
//! internal commands and foreign grammars end that command's walk in a
//! boundary, as do delayed expansion and blocks inside a command, each
//! naming the construct.

mod batch_control;
mod command_line;
mod echo_output;
mod percent_expansion;
mod set_command;
mod start_command;

use crate::program_roles::{ProgramCapability, ProgramMode, interpreter_mode};
use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    Effect, Modality, Operation, PathPlatform, ProvenanceKind, ProvenanceRef, RequestAssurance,
    ResourceExpr, ResourceIdentity, Subject, filesystem_path, windows_local_path,
};

use crate::builder::{KNOWN_DOMAINS, PlanBuilder};
use crate::flow::{Descriptor, RedirRole, Redirection};
use crate::models::common::filesystem_read_stdout_binding;
use crate::models::{StdinFile, StdinValue};
use crate::nest::{Nest, Transition, word_resource};
use crate::word::{Word, WordPart};

use batch_control::BatchFile;
use command_line::{CmdConnector, CmdPipeline, CmdSequence, CmdStage, parse_cmd_command_line};
use echo_output::{echo_output, names_echo};
use percent_expansion::{DeferredValue, PercentExpansionRead};
use set_command::AssignedVariable;

/// Domains this frontend models. Anything outside them stays unclaimed.
const DOMAINS: [&str; 3] = ["environment", "filesystem", "process"];

/// Switches each deletion command accepts. `/s` is the recursive selector.
const DEL_SWITCHES: [&str; 5] = ["p", "f", "s", "q", "a"];
const RD_SWITCHES: [&str; 2] = ["s", "q"];
const COPY_SWITCHES: [&str; 6] = ["a", "b", "d", "v", "y", "z"];

/// Command lines nested through an interpreter this line starts.
const MAX_NESTED_SOURCE_DEPTH: u32 = 4;

/// The interpreter's own commands that this grammar does not model. cmd runs
/// each of them itself instead of searching PATH, so their effects are not a
/// program the command models can own.
const INTERNAL: [&str; 24] = [
    "assoc", "break", "call", "cls", "color", "date", "dir", "endlocal", "for", "ftype", "goto",
    "if", "path", "pause", "popd", "prompt", "pushd", "setlocal", "shift", "time", "title", "ver",
    "verify", "vol",
];

/// Programs in Microsoft's Windows Commands reference that share a name with a
/// modeled tool but not its option grammar — Windows `sort` writes with `/O`,
/// `find` takes a search string rather than a root, `timeout` counts with `/T`.
/// Reading their lines with the other tool's grammar would misname operands,
/// so they keep the boundary the rest of the unmodeled surface gets.
/// Windows `shutdown` is not among them: the shutdown model reads
/// `shutdown.exe`'s own grammar on a Windows host.
const FOREIGN_GRAMMAR: [&str; 9] = [
    "at", "find", "ftp", "mount", "netstat", "print", "sort", "timeout", "whoami",
];

pub(super) fn analyze(
    builder: &mut PlanBuilder,
    nest: &Nest,
    source: &str,
    cwd: Option<&str>,
    scope: Option<ProvenanceRef>,
) {
    let node = builder.node(
        ProvenanceKind::SourceSpan {
            start: 0,
            end: source.len() as u32,
        },
        scope.as_slice(),
    );
    if source.len() as u64 > nest.limits.max_source_bytes {
        builder.boundary(Boundary {
            reason: BoundaryReason::LIMIT_SATURATED,
            class: BoundaryClass::Limit,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: KNOWN_DOMAINS.iter().map(|d| Domain::new(*d)).collect(),
            provenance: vec![node],
            limit: Some("max_source_bytes".into()),
            detail: None,
        });
        return;
    }
    if nest.budget.timed_out() {
        builder.note_deadline();
        return;
    }
    let batch = BatchFile::running(builder, nest);
    let mut walk = CmdWalk::new(nest, cwd, node, 0, batch);
    let start = builder.effects_len();
    walk.source(builder, source);
    builder.route_program_environment_output(start, true);
    if walk.understood {
        for domain in DOMAINS {
            builder.declare_coverage(Domain::new(domain), CoverageLevel::Full);
        }
    }
}

/// Analyze a command line reached from another frontend. Returns whether the
/// line was understood; the caller that nests it declares the coverage.
pub(super) fn nested(
    builder: &mut PlanBuilder,
    nest: &Nest,
    source: &str,
    cwd: Option<&str>,
    node: ProvenanceRef,
    depth: u32,
) -> bool {
    let mut walk = CmdWalk::new(nest, cwd, node, depth, None);
    walk.source(builder, source);
    walk.understood
}

struct CmdWalk<'a> {
    nest: &'a Nest<'a>,
    cwd: Option<String>,
    node: ProvenanceRef,
    depth: u32,
    understood: bool,
    /// The batch file this walk runs, or None for a command line.
    batch: Option<BatchFile>,
    /// Programs `start` launched without waiting for them.
    background_launches: usize,
    /// Every run of the batch file reaches the command being walked: nothing
    /// before it could end the run, skip ahead, or was left unread.
    every_run_reaches: bool,
    /// How many enclosing constructs may skip the command being walked, or
    /// run it in a child cmd: a connector `&&` or `||`, `if`, a pipe.
    conditional: usize,
    /// An `exit` (or a batch file's `goto :eof`) that runs whenever the walk
    /// reaches it has run, so no later command runs.
    ended: bool,
    /// The values phase one deferred, in the order of the reserved
    /// characters that stand for them (`expand_percent_references`).
    deferred: Vec<DeferredValue>,
    /// Environment reads ordered by where their values entered the expanded line.
    expansion_reads: Vec<PercentExpansionRead>,
    /// Variables `set` assigned or removed earlier on the line, in the
    /// order assigned, which every program launched after them inherits.
    assigned: Vec<AssignedVariable>,
    /// The next program the stage being walked launches is one stage of a
    /// pipeline the walk wires itself (`stage_launch`).
    collect_stage_launch: bool,
    /// The flow stage of the program the current pipeline stage launched,
    /// with its launch scope.
    stage_launch: Option<Box<(crate::flow::StageSpec, ProvenanceRef)>>,
}

/// Where one command stands in its pipeline.
#[derive(Clone, Copy, Default)]
struct StageInput<'v> {
    /// What the stage before it prints, or a file redirected to it.
    stdin: Option<&'v StdinValue>,
    /// The command is one stage of a pipeline of several, so cmd runs it in
    /// a child cmd of its own, beside the other stages.
    piped: bool,
    /// A following stage or an enclosing group's redirection takes stdout.
    stdout_diverted: bool,
}

impl<'a> CmdWalk<'a> {
    fn new(
        nest: &'a Nest<'a>,
        cwd: Option<&str>,
        node: ProvenanceRef,
        depth: u32,
        batch: Option<BatchFile>,
    ) -> Self {
        CmdWalk {
            nest,
            cwd: cwd.map(str::to_string),
            node,
            depth,
            understood: true,
            every_run_reaches: batch.is_some(),
            batch,
            background_launches: 0,
            conditional: 0,
            ended: false,
            deferred: Vec::new(),
            expansion_reads: Vec::new(),
            assigned: Vec::new(),
            collect_stage_launch: false,
            stage_launch: None,
        }
    }

    fn source(&mut self, builder: &mut PlanBuilder, source: &str) {
        let inherited_values = self.nest.current_source_value_producers();
        let (source, inherited_values) =
            match self.expand_percent_references(builder, source, &inherited_values) {
                Ok(expanded) => expanded,
                Err(detail) => return self.boundary(builder, detail),
            };
        self.expansion_reads
            .extend(inherited_values.into_iter().flat_map(|value| {
                builder
                    .pending_flow_stage_effects(value.producer.stage)
                    .iter()
                    .copied()
                    .filter(|effect| {
                        builder.effect_operation(*effect as usize) == Some("environment.read")
                    })
                    .map(move |effect| PercentExpansionRead {
                        bytes: value.bytes.clone(),
                        effect,
                    })
            }));
        self.expansion_reads
            .sort_by_key(|read| (read.bytes.end, read.bytes.start, read.effect));
        let sequence = match parse_cmd_command_line(&source, self.batch.is_some()) {
            Ok(sequence) => sequence,
            Err(detail) => return self.boundary(builder, detail),
        };
        if sequence.decides_at_runtime() {
            self.understood = false;
            builder.boundary(Boundary {
                reason: BoundaryReason::MODEL_COVERAGE,
                class: BoundaryClass::Unmodeled,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: DOMAINS.iter().map(|d| Domain::new(*d)).collect(),
                provenance: vec![self.node],
                limit: None,
                detail: Some(
                    "cmd `&&`, `||` or `|` decides at runtime which commands run, and where".into(),
                ),
            });
        }
        if self.batch.is_some() {
            self.batch_items(builder, &sequence);
        } else {
            self.sequence(builder, &sequence, StageInput::default());
        }
    }

    /// Walk a command list in order, each pipeline taking `input` as the
    /// list does. A pipeline after `&&` or `||` may not run, so no later
    /// command is reached on every run, and nothing after an `exit` runs.
    fn sequence(&mut self, builder: &mut PlanBuilder, sequence: &CmdSequence, input: StageInput) {
        for (connector, pipeline) in &sequence.items {
            if self.ended {
                return;
            }
            let conditional = *connector != CmdConnector::Always;
            if conditional {
                self.every_run_reaches = false;
            }
            self.conditional += usize::from(conditional);
            self.pipeline(builder, pipeline, input);
            self.conditional -= usize::from(conditional);
        }
    }

    /// Walk each stage of a pipeline, handing each the bytes the stage
    /// before it prints, where the walk knows them, as its standard input.
    /// The first stage reads what the pipeline itself reads.
    ///
    /// A pipeline of several stages with one flow stage per command is wired
    /// as the shell wires one (`flow::build_pipeline`), with each stage's
    /// redirections deciding which pipe connections survive. A program launch
    /// supplies its own stage; built-in `type` supplies one for its file read.
    /// Any other pipeline keeps each launch's own stage, and only what the
    /// walk knows a stage prints reaches the next.
    fn pipeline(&mut self, builder: &mut PlanBuilder, pipeline: &CmdPipeline, input: StageInput) {
        let piped = input.piped || pipeline.stages.len() > 1;
        let wired = pipeline.stages.len() > 1;
        let mut launches = Vec::new();
        let mut fed = None;
        for (index, stage) in pipeline.stages.iter().enumerate() {
            let has_successor = index + 1 < pipeline.stages.len();
            let printed = has_successor.then(|| self.stage_output(stage)).flatten();
            let stdin = if index == 0 {
                input.stdin
            } else {
                fed.as_ref()
            };
            let (collecting, launched) = (self.collect_stage_launch, self.stage_launch.take());
            self.collect_stage_launch = wired && matches!(stage, CmdStage::Command { .. });
            self.stage(
                builder,
                stage,
                StageInput {
                    stdin,
                    piped,
                    stdout_diverted: input.stdout_diverted || has_successor,
                },
            );
            launches.push(self.stage_launch.take());
            (self.collect_stage_launch, self.stage_launch) = (collecting, launched);
            fed = printed;
        }
        if launches.iter().all(Option::is_some) && wired {
            let specs = launches.into_iter().flatten().map(|launch| launch.0);
            crate::flow::build_pipeline(builder, specs.collect());
            return;
        }
        for (spec, scope) in launches.into_iter().flatten().map(|launch| *launch) {
            if crate::flow::needs_single_stage(builder, &spec) {
                crate::flow::build_root_exec_stage(builder, spec, vec![scope]);
            }
        }
    }

    fn stage(&mut self, builder: &mut PlanBuilder, stage: &CmdStage, input: StageInput) {
        match stage {
            // Only a batch file reads labels; `batch_items` follows them.
            CmdStage::Label(_) => {}
            CmdStage::Command { text, offset } => {
                let line = match self.words(text) {
                    Ok(line) => line,
                    Err(detail) => return self.boundary(builder, detail),
                };
                let input = StageInput {
                    stdout_diverted: input.stdout_diverted || line.redirects_stdout(),
                    ..input
                };
                // A redirected single command still needs its launch stage so
                // the redirect can bind the program's stdout to its file.
                let collect_redirected_launch =
                    !self.collect_stage_launch && !line.redirects.is_empty();
                self.collect_stage_launch |= collect_redirected_launch;
                let start = builder.effects_len();
                let applied = self.apply(
                    builder,
                    &line,
                    input,
                    Some(CmdSource {
                        text,
                        offset: *offset,
                    }),
                );
                if input.stdout_diverted {
                    builder.route_program_environment_output(start, false);
                }
                if collect_redirected_launch {
                    self.collect_stage_launch = false;
                    if let Some((spec, scope)) = self.stage_launch.take().map(|launch| *launch)
                        && crate::flow::needs_single_stage(builder, &spec)
                    {
                        crate::flow::build_root_exec_stage(builder, spec, vec![scope]);
                    }
                }
                if let Err(detail) = applied {
                    self.boundary(builder, detail);
                }
            }
            CmdStage::Group { body, redirection } => {
                let line = match self.words(redirection) {
                    Ok(line) if line.words.is_empty() => line,
                    Ok(_) => return self.boundary(builder, "cmd block is followed by a command"),
                    Err(detail) => return self.boundary(builder, detail),
                };
                // cmd opens the group's redirections before it runs the group.
                let printed = self.sequence_text(body);
                if let Err(detail) = self.redirect(builder, &line.redirects, printed.as_deref()) {
                    return self.boundary(builder, detail);
                }
                let redirected = self.redirected_stdin(&line.redirects);
                let input = StageInput {
                    stdin: redirected.as_ref().or(input.stdin),
                    stdout_diverted: input.stdout_diverted || line.redirects_stdout(),
                    ..input
                };
                self.sequence(builder, body, input);
            }
        }
    }

    /// What a stage prints to the next stage of its pipeline, where the walk
    /// knows it: the text `echo` prints, or the bytes of the file `type`
    /// prints.
    fn stage_output(&self, stage: &CmdStage) -> Option<StdinValue> {
        let printed = |text: String| StdinValue {
            spelled: false,
            captured_file: None,
            piped: true,
            file: None,
            unpacked_from_files: false,
            word: Word::literal(text),
            paths: None,
            provenance: vec![self.node],
        };
        match stage {
            CmdStage::Label(_) => None,
            CmdStage::Group { body, redirection } => redirection
                .trim()
                .is_empty()
                .then(|| self.sequence_text(body))
                .flatten()
                .map(printed),
            CmdStage::Command { text, .. } => {
                if let Some(text) = self.echoed_to_stdout(text) {
                    return Some(printed(text));
                }
                let path = self.typed_file(text)?;
                Some(StdinValue {
                    spelled: false,
                    captured_file: None,
                    piped: true,
                    file: Some(StdinFile::new(Box::new(Word::literal(path)), None)),
                    unpacked_from_files: false,
                    word: Word::new(vec![WordPart::Unknown]),
                    paths: None,
                    provenance: vec![self.node],
                })
            }
        }
    }

    /// What a group of `echo` commands prints, in order; None when any
    /// command of it prints something else, prints elsewhere, or may not run.
    fn sequence_text(&self, sequence: &CmdSequence) -> Option<String> {
        let mut printed = String::new();
        for (connector, pipeline) in &sequence.items {
            let [stage] = pipeline.stages.as_slice() else {
                return None;
            };
            if *connector == CmdConnector::OnFailure {
                return None;
            }
            match stage {
                CmdStage::Command { text, .. } => printed.push_str(&self.echoed_to_stdout(text)?),
                CmdStage::Group { body, redirection } if redirection.trim().is_empty() => {
                    printed.push_str(&self.sequence_text(body)?)
                }
                _ => return None,
            }
        }
        Some(printed)
    }

    /// The text an `echo` command prints to its standard output: None when
    /// the command redirects anything, so its output may go elsewhere.
    fn echoed_to_stdout(&self, command: &str) -> Option<String> {
        let mut quoted = false;
        let mut escaped = false;
        for character in command.chars() {
            match character {
                _ if escaped => escaped = false,
                '^' if !quoted => escaped = true,
                '"' => quoted = !quoted,
                '<' | '>' if !quoted => return None,
                _ => {}
            }
        }
        self.echo_text(command)
    }

    /// The text `echo` in `command` prints, with its redirections cut out.
    fn echo_text(&self, command: &str) -> Option<String> {
        echo_output(command, |character| self.deferred_text(character), |_| None)?.text
    }

    /// The file a lone `type FILE` prints, as a resolved path. The operand
    /// may be quoted and spelled with `%` references the walk expanded.
    fn typed_file(&self, command: &str) -> Option<String> {
        let command = command.trim();
        let (head, operand) = command.split_once(char::is_whitespace)?;
        if !head.eq_ignore_ascii_case("type") {
            return None;
        }
        let operand = operand.trim();
        let operand = match operand.strip_prefix('"') {
            Some(quoted) => quoted
                .strip_suffix('"')
                .filter(|inner| !inner.contains('"'))?,
            None if operand.contains(char::is_whitespace) => return None,
            None => operand,
        };
        if operand.is_empty()
            || operand.starts_with('/')
            || operand.contains(['^', '"', '<', '>', '*', '?', '&', '|'])
        {
            return None;
        }
        let mut path = String::new();
        for character in operand.chars() {
            match self.deferred_text(character) {
                Some(text) => path.push_str(&text?),
                None => path.push(character),
            }
        }
        self.concrete_path(&CmdWord::literal(&path))
    }

    /// Run one command. `source` holds the whole stage for `set`, and the
    /// head word points to where an `echo` starts, including under `call` or `if`.
    fn apply(
        &mut self,
        builder: &mut PlanBuilder,
        line: &Line,
        input: StageInput,
        source: Option<CmdSource<'_>>,
    ) -> Result<(), String> {
        let effect_start = builder.effects_len() as u32;
        let echo = source.zip(line.words.first()).and_then(|(source, head)| {
            echo_output(
                &source.text[head.source_offset..],
                |character| self.deferred_text(character),
                |position| self.expansion_read_at(source.offset + head.source_offset + position),
            )
        });
        let printed = echo.as_ref().and_then(|output| output.text.as_deref());
        let redirs = self.redirect(builder, &line.redirects, printed)?;
        if let Some(output) = echo {
            if !input.stdout_diverted {
                for read in output.reads {
                    builder.note_program_environment_output(read);
                }
            }
            return Ok(());
        }
        // A file redirected to standard input replaces what a pipe feeds.
        let redirected = self.redirected_stdin(&line.redirects);
        let input = StageInput {
            stdin: redirected.as_ref().or(input.stdin),
            ..input
        };
        let Some((head, operands)) = line.words.split_first() else {
            // A line that only redirects still creates its target.
            return Ok(());
        };
        let Some(head) = head.text() else {
            if head
                .parts
                .iter()
                .any(|part| matches!(part, CmdWordPart::Text(text) if text.contains(['/', '\\'])))
            {
                return self.external(builder, line, input, source);
            }
            return Err("cmd command name is not a recoverable string".into());
        };
        let head = head.to_ascii_lowercase();
        // cmd appends the PATHEXT extensions when it searches, so a program
        // named with one is the same command as the bare name.
        let program = head
            .strip_suffix(".exe")
            .or_else(|| head.strip_suffix(".com"))
            .unwrap_or(&head);
        let result = match head.as_str() {
            "del" | "erase" => {
                let (recursive, operands) = switches(operands, &DEL_SWITCHES)?;
                self.each(builder, &operands, "filesystem.delete", recursive)
            }
            "rd" | "rmdir" => {
                let (recursive, operands) = switches(operands, &RD_SWITCHES)?;
                self.each(builder, &operands, "filesystem.delete", recursive)
            }
            "md" | "mkdir" => {
                let (_, operands) = switches(operands, &[])?;
                self.each(builder, &operands, "filesystem.create", false)
            }
            // `type` prints each file it opens, following a link to its
            // target, as `cat` does.
            "type" => {
                let (_, operands) = switches(operands, &[])?;
                self.each(builder, &operands, "filesystem.read", false)
            }
            "set" => self.set_command(builder, line, input, source.map(|source| source.text)),
            "copy" => {
                let (_, operands) = switches(operands, &COPY_SWITCHES)?;
                let [source, target] = operands.as_slice() else {
                    return Err("cmd copy does not name one source and one target".into());
                };
                let source = self.effect(builder, "filesystem.read", source, &[])?;
                let target = self.effect(builder, "filesystem.write", target, &[])?;
                if let (Some(source), Some(target)) = (source, target) {
                    builder.transfer_binding(crate::TransferBinding::exact(source, target));
                }
                Ok(())
            }
            "move" | "ren" | "rename" => {
                let (_, operands) = switches(operands, &["y"])?;
                let [source, target] = operands.as_slice() else {
                    return Err("cmd move does not name one source and one target".into());
                };
                self.effect(builder, "filesystem.move", source, &[])?;
                self.effect(builder, "filesystem.delete", source, &[])?;
                // `ren` names the new entry inside the source's directory.
                let target = if head.eq_ignore_ascii_case("move") {
                    target.clone()
                } else {
                    sibling(source, target)?
                };
                self.effect(builder, "filesystem.write", &target, &[])?;
                Ok(())
            }
            "mklink" => self.mklink(builder, operands),
            name if interpreter_mode(
                name.strip_suffix(".exe").unwrap_or(name),
                ProgramCapability::InlineCommandString,
            ) == Some(ProgramMode::Powershell) =>
            {
                match self.nested_powershell(builder, &head, operands, source)? {
                    true => Ok(()),
                    false => self.external(builder, line, input, source),
                }
            }
            "cd" | "chdir" | "pushd" => self.change_directory(operands, head != "pushd"),
            // `call` runs the command that follows it. A label it names is
            // a subroutine of the batch file, which this walk does not follow.
            "call"
                if operands
                    .first()
                    .and_then(CmdWord::text)
                    .is_some_and(|label| label.starts_with(':')) =>
            {
                self.every_run_reaches = false;
                Err("cmd call of a batch label is not followed".into())
            }
            "call" if !operands.is_empty() => self.apply(
                builder,
                &Line {
                    words: operands.to_vec(),
                    redirects: Vec::new(),
                },
                input,
                source,
            ),
            "start" => self.start_command(builder, operands),
            // `if [not] exist PATH COMMAND` may run the command.
            "if" => {
                self.every_run_reaches = false;
                let negated = operands
                    .first()
                    .and_then(CmdWord::text)
                    .is_some_and(|word| word.eq_ignore_ascii_case("not"));
                match &operands[usize::from(negated)..] {
                    [exist, _, command @ ..]
                        if !command.is_empty()
                            && exist
                                .text()
                                .is_some_and(|word| word.eq_ignore_ascii_case("exist")) =>
                    {
                        self.conditional += 1;
                        let applied = self.apply(
                            builder,
                            &Line {
                                words: command.to_vec(),
                                redirects: Vec::new(),
                            },
                            input,
                            source,
                        );
                        self.conditional -= 1;
                        applied
                    }
                    _ => Err("cmd if condition is outside the literal built-in grammar".into()),
                }
            }
            // `exit` ends cmd, or a batch file's run, where it runs whenever
            // the walk reaches it; in a pipe stage it ends only that stage's
            // child cmd.
            "exit" => {
                self.ended |= self.conditional == 0 && !input.piped;
                Ok(())
            }
            "rem" => Ok(()),
            name if names_echo(name) => Ok(()),
            _ if INTERNAL.contains(&program) || FOREIGN_GRAMMAR.contains(&program) => Err(format!(
                "cmd command {program:?} is outside the literal built-in grammar"
            )),
            _ => self.external(builder, line, input, source),
        };
        if result.is_ok() && head == "type" && std::mem::take(&mut self.collect_stage_launch) {
            self.stage_launch = Some(Box::new((
                crate::flow::StageSpec {
                    name: Some("type".into()),
                    words: line
                        .words
                        .iter()
                        .map(|word| cmd_word(builder, self.nest, word))
                        .collect(),
                    argument_producers: Vec::new(),
                    unquoted_substitutions: Vec::new(),
                    execution: Some(builder.current_execution()),
                    stdin_value: false,
                    effect_start,
                    effect_end: builder.effects_len() as u32,
                    redirs: Vec::new(),
                    inherited_redirs: Vec::new(),
                    descriptor_operands: Vec::new(),
                    span_node: Some(self.node),
                    model_bindings: vec![filesystem_read_stdout_binding()],
                    reading: None,
                    stdout_selections: Vec::new(),
                    launches: Vec::new(),
                },
                self.node,
            )));
        }
        if let Some(launch) = &mut self.stage_launch {
            // A redirection on `call` or `if` also changes the streams of
            // the program the command starts.
            launch.0.redirs.splice(..0, redirs);
        }
        result
    }

    /// Open a command's redirections: `<` reads its target, `>` and `>>`
    /// write theirs. A redirection of standard output writes what the
    /// command prints, where the walk knows it. Preserve the open effects
    /// so the pipeline builder can apply the descriptor changes in order.
    fn redirect(
        &mut self,
        builder: &mut PlanBuilder,
        redirects: &[Redirect],
        printed: Option<&str>,
    ) -> Result<Vec<Redirection>, String> {
        let mut redirs = Vec::with_capacity(redirects.len());
        for redirect in redirects {
            let (role, operation) = match redirect.operation {
                CmdRedirection::Read => (RedirRole::In, "filesystem.read"),
                CmdRedirection::Write => (RedirRole::Out, "filesystem.write"),
                CmdRedirection::Append => (RedirRole::Append, "filesystem.write"),
            };
            let append = matches!(role, RedirRole::Append);
            let attributes = if append {
                vec![("append", AttrValue::Bool(true))]
            } else {
                Vec::new()
            };
            let slot = self.effect(builder, operation, &redirect.target, &attributes)?;
            if let (Some(slot), Some(printed), "filesystem.write", 1) =
                (slot, printed, operation, redirect.descriptor)
            {
                builder.predict_written_content(slot, printed.as_bytes(), append, false, {
                    let nest = self.nest;
                    move |resource, path| nest.source_mutation_may_alias(resource, path)
                });
            }
            let (read_effect, write_effect) = if matches!(role, RedirRole::In) {
                (slot, None)
            } else {
                (None, slot)
            };
            redirs.push(Redirection {
                role,
                fd: Descriptor::Number(u32::from(redirect.descriptor)),
                dup: None,
                both: false,
                read_effect,
                write_effect,
                alternative_reads: (0, 0),
                alternative_writes: (0, 0),
            });
        }
        Ok(redirs)
    }

    /// The file a `<` redirection feeds to standard input, as a stream a
    /// program that runs its input as a script reads like a script file.
    fn redirected_stdin(&self, redirects: &[Redirect]) -> Option<StdinValue> {
        let redirect = redirects.iter().rev().find(|redirect| {
            matches!(redirect.operation, CmdRedirection::Read) && redirect.descriptor == 0
        })?;
        let path = self.concrete_path(&redirect.target)?;
        Some(StdinValue {
            spelled: false,
            captured_file: None,
            piped: false,
            file: Some(StdinFile::new(Box::new(Word::literal(path)), None)),
            unpacked_from_files: false,
            word: Word::new(vec![WordPart::Unknown]),
            paths: None,
            provenance: vec![self.node],
        })
    }

    /// The concrete path an operand names, when it names one.
    fn concrete_path(&self, word: &CmdWord) -> Option<String> {
        match self.resource(word).ok()? {
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } => Some(path),
            _ => None,
        }
    }

    /// `cd`, `chdir` and `pushd` move the directory later operands resolve
    /// against. `cd` without `/d` stays on the current drive, so naming a
    /// directory of another drive moves nothing; `pushd` always moves.
    fn change_directory(&mut self, operands: &[CmdWord], keeps_drive: bool) -> Result<(), String> {
        let change_drive = operands.iter().any(|word| {
            word.text()
                .is_some_and(|text| text.eq_ignore_ascii_case("/d"))
        });
        let (_, operands) = switches(operands, &["d"])?;
        // Without a directory the command only prints the current one.
        let Some(target) = operands.first() else {
            return Ok(());
        };
        let target = target.text().filter(|_| operands.len() == 1);
        let moved = target
            .as_deref()
            .map(windows_local_path)
            .and_then(|target| {
                let cwd = self.cwd.as_deref()?;
                let drive = |path: &str| path.get(..2).map(str::to_ascii_lowercase);
                if windows_provider(&target)
                    && keeps_drive
                    && !change_drive
                    && drive(&target) != drive(cwd)
                {
                    return Some(cwd.to_string());
                }
                let platform = if windows_provider(&target) || windows_provider(cwd) {
                    PathPlatform::Windows
                } else {
                    PathPlatform::Posix
                };
                match filesystem_path(
                    target.as_ref(),
                    Some(filesystem_path(cwd, None, platform)),
                    platform,
                ) {
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path },
                    } => Some(path),
                    _ => None,
                }
            });
        self.cwd = moved;
        match self.cwd {
            Some(_) => Ok(()),
            None => Err("cmd working directory is not a recoverable path".into()),
        }
    }

    /// A head outside the built-in grammar names a program cmd launches with
    /// the operands parsed here. The command models own what that program
    /// does, so the nested invocation declares its own coverage; an unmodeled
    /// program keeps the boundary the registry raises for it.
    fn external(
        &mut self,
        builder: &mut PlanBuilder,
        line: &Line,
        input: StageInput,
        source: Option<CmdSource<'_>>,
    ) -> Result<(), String> {
        if input.piped && self.launches_running_batch(&line.words[0]) {
            self.state_batch_self_recursion(builder);
        }
        let words = line
            .words
            .iter()
            .map(|word| cmd_word(builder, self.nest, word))
            .collect::<Vec<_>>();
        let runtime_cwd = self.nest.current_runtime_cwd();
        let runtime_cwd = if self.nest.path_platform == PathPlatform::Windows {
            self.cwd.as_deref()
        } else {
            runtime_cwd.as_deref()
        };
        let argv_provenance = self.argv_value_provenance(builder, &line.words, source);
        let mut transition = Transition::exec(words.iter().map(word_resource).collect(), words)
            .windows_search_shell(crate::exec::WindowsSearchShell::Cmd)
            .windows_path_assurance()
            .exec_cwd(self.cwd.as_deref())
            .runtime_cwd(runtime_cwd)
            .stdin(input.stdin)
            .argv_provenance(Some(&argv_provenance));
        if !self.assigned.is_empty() {
            transition = self.inherit_assigned_environment(transition);
        }
        if std::mem::take(&mut self.collect_stage_launch) {
            self.stage_launch = self.nest.nest_pipeline_stage(
                builder,
                transition,
                &[self.node],
                builder.execution_depth(),
            );
            let windows_more = line.words[0]
                .text()
                .map(|name| name.to_ascii_lowercase())
                .is_some_and(|name| {
                    name.strip_suffix(".exe")
                        .or_else(|| name.strip_suffix(".com"))
                        .unwrap_or(&name)
                        == "more"
                });
            if windows_more && let Some(launch) = &mut self.stage_launch {
                launch.0.model_bindings =
                    crate::models::coreutils::windows_more_causal_bindings(&launch.0.words);
            }
        } else {
            self.nest
                .nest(builder, transition, &[self.node], builder.execution_depth());
        }
        Ok(())
    }

    /// The launch inherits what `set` assigned and removed earlier on the
    /// line; an assigned `PATH` is where cmd searches for the program.
    fn inherit_assigned_environment(&self, transition: Transition) -> Transition {
        let mut values = std::collections::BTreeMap::new();
        let mut nodes = std::collections::BTreeMap::new();
        let mut unsets = std::collections::BTreeSet::new();
        let mut search_path = None;
        for variable in &self.assigned {
            nodes.insert(variable.name.clone(), variable.node);
            match &variable.value {
                Some(value) => {
                    values.insert(variable.name.clone(), Some(value.clone()));
                }
                None => {
                    unsets.insert(variable.name.clone());
                }
            }
            if variable.name.eq_ignore_ascii_case("path") {
                // Without PATH cmd searches only the working directory,
                // which this walk does not state as a search path.
                search_path = Some(
                    variable
                        .value
                        .clone()
                        .unwrap_or_else(|| crate::value::unresolved_resource("value")),
                );
            }
        }
        let transition = transition.environment(values, nodes, unsets);
        match search_path {
            Some(path) => transition.command_search_path(path),
            None => transition,
        }
    }

    /// `powershell -Command SOURCE` runs the rest of the line as PowerShell.
    /// Returns false unless the arguments spell inline source. The program's
    /// own model reads symbolic arguments, encoded commands, files and stdin
    /// as it does for a launch from any other shell.
    fn nested_powershell(
        &mut self,
        builder: &mut PlanBuilder,
        executable: &str,
        operands: &[CmdWord],
        outer_source: Option<CmdSource<'_>>,
    ) -> Result<bool, String> {
        let Some(arguments) = operands
            .iter()
            .map(CmdWord::text)
            .collect::<Option<Vec<_>>>()
        else {
            return Ok(false);
        };
        // PowerShell's own command-line parameters accept an unambiguous
        // prefix; -Command takes the whole remaining command line as source.
        let Some(command) = arguments.iter().position(|argument| {
            argument.len() > 1
                && argument.starts_with('-')
                && "command".starts_with(&argument[1..].to_ascii_lowercase())
        }) else {
            return Ok(false);
        };
        if arguments
            .get(command + 1)
            .is_none_or(|source| source == "-")
        {
            return Ok(false);
        }
        super::powershell::interpreter_exec(builder, self.node, executable);
        if self.depth >= MAX_NESTED_SOURCE_DEPTH {
            self.understood = false;
            builder.note_executed_input_limit();
            builder.boundary(Boundary {
                reason: BoundaryReason::LIMIT_SATURATED,
                class: BoundaryClass::Limit,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: KNOWN_DOMAINS.iter().map(|d| Domain::new(*d)).collect(),
                provenance: vec![self.node],
                limit: Some("max_execution_depth".into()),
                detail: None,
            });
            return Ok(true);
        }
        let source = arguments[command + 1..].join(" ");
        let source_value_producers =
            self.source_value_producers(builder, &operands[command + 1..], outer_source);
        let inherited_cwd = self.nest.current_runtime_cwd();
        let cwd_node = (inherited_cwd.as_deref() == self.cwd.as_deref())
            .then(|| self.nest.current_cwd_node())
            .flatten();
        let transition = self.inherit_assigned_environment(
            Transition::file(Subject::Source {
                dialect: None,
                language: "powershell".into(),
                source,
                cwd: self.cwd.clone(),
                context: Default::default(),
            })
            .runtime_cwd(self.cwd.as_deref())
            .cwd(self.cwd_resource(), cwd_node)
            .source_value_producers(source_value_producers),
        );
        self.nest
            .nest(builder, transition, &[self.node], builder.execution_depth());
        Ok(true)
    }

    /// Provenance for values cmd expanded into argv words before it launched
    /// another program. Each word keeps only reads whose expanded byte range
    /// intersects that word in the command line.
    fn argv_value_provenance(
        &self,
        builder: &mut PlanBuilder,
        words: &[CmdWord],
        source: Option<CmdSource<'_>>,
    ) -> Vec<Vec<ProvenanceRef>> {
        words
            .iter()
            .enumerate()
            .map(|(index, word)| {
                let Some(source) = source else {
                    return Vec::new();
                };
                let end = words
                    .get(index + 1)
                    .map_or(source.text.len(), |next| next.source_offset);
                let start = source.offset + word.source_offset;
                let end = source.offset + end;
                let reads = self
                    .expansion_reads
                    .iter()
                    .filter(|read| read.bytes.start < end && start < read.bytes.end)
                    .map(|read| read.effect)
                    .collect::<std::collections::BTreeSet<_>>();
                if reads.is_empty() {
                    return Vec::new();
                }
                let node = builder.node(
                    ProvenanceKind::Argument {
                        index: index as u32,
                    },
                    &[self.node],
                );
                let producers = reads
                    .into_iter()
                    .map(|read| (read, builder.environment_read_value_producer(read, node)))
                    .collect::<Vec<_>>();
                builder.register_environment_value_producers(
                    node,
                    &producers
                        .iter()
                        .map(|(_, producer)| producer.clone())
                        .collect::<Vec<_>>(),
                );
                let source_values = self
                    .expansion_reads
                    .iter()
                    .filter(|read| read.bytes.start < end && start < read.bytes.end)
                    .filter_map(|read| {
                        let producer = producers
                            .iter()
                            .find(|(effect, _)| *effect == read.effect)?
                            .1
                            .clone();
                        Some(crate::nest::SourceValueProducer {
                            bytes: read.bytes.start.max(start) - start
                                ..read.bytes.end.min(end) - start,
                            producer,
                        })
                    })
                    .collect::<Vec<_>>();
                builder.register_argument_source_values(node, &source_values);
                vec![node]
            })
            .collect()
    }

    /// Values expanded into the subset of cmd words used as nested source.
    fn source_value_producers(
        &self,
        builder: &mut PlanBuilder,
        words: &[CmdWord],
        source: Option<CmdSource<'_>>,
    ) -> Vec<crate::nest::SourceValueProducer> {
        let provenance = self.argv_value_provenance(builder, words, source);
        builder.nested_source_value_producers(&provenance.into_iter().flatten().collect::<Vec<_>>())
    }

    /// `mklink /h LINK TARGET` gives the target's file a second name, so it
    /// keeps the same metadata source and exact relation as `ln`. The symbolic
    /// link and junction forms stay outside the grammar.
    fn mklink(&mut self, builder: &mut PlanBuilder, operands: &[CmdWord]) -> Result<(), String> {
        let (link, target) = match operands {
            [switch, link, target]
                if switch
                    .text()
                    .is_some_and(|switch| switch.eq_ignore_ascii_case("/h")) =>
            {
                (link, target)
            }
            _ => return Err("cmd mklink creates a link other than a hard link".into()),
        };
        let created = self.effect(
            builder,
            "filesystem.create",
            link,
            &[("symlink", AttrValue::Bool(false))],
        )?;
        let source = self.effect(
            builder,
            "filesystem.read",
            target,
            &[("metadata", AttrValue::Bool(true))],
        )?;
        if let (Some(source), Some(created)) = (source, created) {
            builder.transfer_binding(crate::TransferBinding::exact(source, created));
        }
        Ok(())
    }

    fn each(
        &mut self,
        builder: &mut PlanBuilder,
        operands: &[CmdWord],
        operation: &str,
        recursive: bool,
    ) -> Result<(), String> {
        if operands.is_empty() {
            return Err("cmd command has no literal operand".into());
        }
        // `md` creates directories, as POSIX `mkdir` does, and says so;
        // `type` prints what it reads, through any link, as `cat` does.
        let attributes = match operation {
            "filesystem.delete" => vec![("recursive", AttrValue::Bool(recursive))],
            "filesystem.create" => vec![("directory", AttrValue::Bool(true))],
            "filesystem.read" => vec![
                ("access_purpose", AttrValue::String("program_input".into())),
                ("follow_links", AttrValue::Bool(true)),
            ],
            _ => Vec::new(),
        };
        for operand in operands {
            self.effect(builder, operation, operand, &attributes)?;
        }
        Ok(())
    }

    fn effect(
        &mut self,
        builder: &mut PlanBuilder,
        operation: &str,
        word: &CmdWord,
        attributes: &[(&str, AttrValue)],
    ) -> Result<Option<u32>, String> {
        let resource = match operation {
            "filesystem.read" | "filesystem.write" | "filesystem.move" => {
                self.resource_with_environment(builder, word)?
            }
            _ => self.resource(word)?,
        };
        let mut provenance = vec![self.node];
        // A variable the supplied environment does not carry names a value
        // the host holds, which the operand's provenance keeps.
        for part in &word.parts {
            if let CmdWordPart::Env(name) = part {
                provenance
                    .push(builder.node(ProvenanceKind::HostContext { name: name.clone() }, &[]));
            }
        }
        if operation == "filesystem.delete" {
            provenance.push(builder.node(
                ProvenanceKind::ModelApplication {
                    model: "windows/cmd-delete@v1".into(),
                },
                &[self.node],
            ));
        }
        Ok(builder.effect(Effect {
            id: Default::default(),
            operation: Operation::new(operation),
            resource,
            attributes: attributes
                .iter()
                .map(|(name, value)| ((*name).to_string(), value.clone()))
                .collect(),
            modality: Modality::May,
            request_assurance: RequestAssurance::Exact,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: Default::default(),
            provenance,
        }))
    }

    /// The text that names the operand's provider: the operand itself when it
    /// is rooted, otherwise the working directory it resolves against.
    fn provider(&self, word: &CmdWord) -> Option<String> {
        match word.text().as_deref().map(windows_local_path) {
            Some(text) if text.starts_with('/') || windows_provider(&text) => Some(text.into()),
            _ => self.cwd.clone(),
        }
    }

    fn resource(&self, word: &CmdWord) -> Result<ResourceExpr, String> {
        self.resource_with(word, |_| crate::value::unresolved_resource("filesystem"))
    }

    fn resource_with_environment(
        &self,
        builder: &PlanBuilder,
        word: &CmdWord,
    ) -> Result<ResourceExpr, String> {
        let expanded = cmd_word(builder, self.nest, word);
        let cwd = self.cwd_resource();
        if let Some(bound) = crate::paths::bound_shell_path(&expanded, cwd.as_ref()) {
            return Ok(bound);
        }
        if expanded
            .parts
            .iter()
            .any(|part| matches!(part, WordPart::Value(ResourceExpr::Union { .. })))
        {
            return Ok(crate::paths::resolve_fs_word_with_cwd(&expanded, cwd));
        }
        self.resource_with(word, |name| cmd_environment_value(builder, self.nest, name))
    }

    fn resource_with(
        &self,
        word: &CmdWord,
        environment: impl Fn(&str) -> ResourceExpr,
    ) -> Result<ResourceExpr, String> {
        let provider = self.provider(word);
        // A UNC operand names a share on another host, and the canonical path
        // form keeps no host of its own, so that provider stays open.
        if provider
            .as_deref()
            .is_some_and(|provider| provider.starts_with("\\\\"))
        {
            return Err("cmd UNC path operands are not resolved".into());
        }
        // A drive letter selects the Windows dialect; anything else resolves
        // in the working directory's own.
        let platform = if provider.as_deref().is_some_and(windows_provider) {
            PathPlatform::Windows
        } else {
            PathPlatform::Posix
        };
        match word.text().as_deref().map(windows_local_path) {
            Some(path) if !path.is_empty() => {
                let resolved = filesystem_path(
                    path.as_ref(),
                    self.cwd
                        .as_deref()
                        .map(|cwd| filesystem_path(cwd, None, platform)),
                    platform,
                );
                // cmd expands wildcards itself, so the operand selects a set.
                match (&resolved, path.contains(['*', '?'])) {
                    (
                        ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { path },
                        },
                        true,
                    ) => Ok(ResourceExpr::Pattern {
                        pattern: effinterp_proto::ResourcePattern::FsPath {
                            glob: path.clone(),
                            narrowing: Default::default(),
                        },
                    }),
                    _ => Ok(resolved),
                }
            }
            Some(_) => Err("cmd operand is not a recoverable path".into()),
            // A value the walk cannot know leaves the path unresolved, joined
            // with the text around it.
            None => {
                let mut parts = word
                    .parts
                    .iter()
                    .map(|part| match part {
                        CmdWordPart::Text(text) => ResourceExpr::Literal {
                            value: text.clone(),
                        },
                        CmdWordPart::Env(name) => environment(name),
                        CmdWordPart::Unresolved => crate::value::unresolved_resource("filesystem"),
                    })
                    .collect::<Vec<_>>();
                Ok(match parts.len() {
                    1 => parts.remove(0),
                    _ => ResourceExpr::Join { parts },
                })
            }
        }
    }

    fn cwd_resource(&self) -> Option<ResourceExpr> {
        self.cwd.as_deref().map(|cwd| {
            let platform = if windows_provider(cwd) {
                PathPlatform::Windows
            } else {
                PathPlatform::Posix
            };
            filesystem_path(cwd, None, platform)
        })
    }

    /// Tokenize one command of a line phase one expanded, putting each
    /// deferred value back in the word it stands in.
    fn words(&self, source: &str) -> Result<Line, String> {
        let mut line = Line::default();
        let mut current = CmdWord::default();
        let mut started = false;
        let mut quoted = false;
        let mut pending: Option<(CmdRedirection, u8)> = None;
        let mut descriptor = None;
        let mut rest = source;
        while let Some(character) = rest.chars().next() {
            if !started {
                current.source_offset = source.len() - rest.len();
            }
            rest = &rest[character.len_utf8()..];
            if let Some(part) = self.deferred_part(character) {
                current.push_part(part);
                started = true;
                continue;
            }
            if quoted {
                if character == '"' {
                    quoted = false;
                } else {
                    current.push(character);
                }
                continue;
            }
            match character {
                '"' => {
                    current.opens_quoted |= !started;
                    quoted = true;
                    started = true;
                }
                '^' => {
                    let escaped = rest.chars().next().ok_or("cmd escape is truncated")?;
                    rest = &rest[escaped.len_utf8()..];
                    // A caret before the line terminator continues the line:
                    // the terminator is removed rather than becoming text.
                    if escaped == '\r' || escaped == '\n' {
                        if escaped == '\r' {
                            rest = rest.strip_prefix('\n').unwrap_or(rest);
                        }
                        continue;
                    }
                    current.push(escaped);
                    started = true;
                }
                '(' | ')' if started => {
                    current.push(character);
                }
                '(' | ')' | '!' => {
                    return Err("cmd command line opens a block or delays expansion".to_string());
                }
                '<' | '>' => {
                    let append = character == '>' && rest.starts_with('>');
                    if append {
                        rest = &rest[1..];
                    }
                    if started {
                        push_word(&mut line, &mut current, &mut started, &mut pending);
                    }
                    // `>&N` and `<&N` point the stream at another handle.
                    if let Some(handle) = rest.strip_prefix('&') {
                        rest = handle.trim_start_matches(|c: char| c.is_ascii_digit());
                        descriptor = None;
                        continue;
                    }
                    let operation = match (character, append) {
                        ('<', _) => CmdRedirection::Read,
                        (_, true) => CmdRedirection::Append,
                        _ => CmdRedirection::Write,
                    };
                    let default = u8::from(character == '>');
                    pending = Some((operation, descriptor.take().unwrap_or(default)));
                }
                character if character.is_whitespace() => {
                    if started {
                        push_word(&mut line, &mut current, &mut started, &mut pending);
                    }
                }
                character => {
                    // A digit right before the operator names the stream.
                    if let Some(digit) = character.to_digit(10)
                        && rest.starts_with(['<', '>'])
                        && !started
                    {
                        descriptor = Some(digit as u8);
                        continue;
                    }
                    current.push(character);
                    started = true;
                }
            }
        }
        if quoted {
            return Err("cmd quoted argument is unterminated".into());
        }
        if started {
            push_word(&mut line, &mut current, &mut started, &mut pending);
        }
        if pending.is_some() {
            return Err("cmd redirection has no target".into());
        }
        Ok(line)
    }

    fn boundary(&mut self, builder: &mut PlanBuilder, detail: impl Into<String>) {
        self.understood = false;
        // An unread command may end the run or jump elsewhere.
        self.every_run_reaches = false;
        builder.boundary(Boundary {
            reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
            class: BoundaryClass::Unsupported,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: KNOWN_DOMAINS.iter().map(|d| Domain::new(*d)).collect(),
            provenance: vec![self.node],
            limit: None,
            detail: Some(detail.into()),
        });
    }
}

/// The opaque value one unresolved cmd `%NAME%` expansion supplies. Repeated
/// references in one cmd process name the same value, so file writes and
/// launches through that expression can retain one identity.
fn cmd_environment_expansion(builder: &PlanBuilder, name: &str) -> ResourceExpr {
    ResourceExpr::Property {
        base: Box::new(ResourceExpr::Parameter {
            name: effinterp_proto::stable_hash(
                "effinterp/cmd-environment-expansion/v1",
                &(builder.current_execution(), name.to_ascii_lowercase()),
            ),
        }),
        name: "shell.expansion".into(),
    }
}

/// The value a deferred `%NAME%` carries after phase-one expansion. A supplied
/// union keeps each possible path or operand; a wholly unknown value retains a
/// stable identity so writes and later launches through it can still match.
fn cmd_environment_value(builder: &PlanBuilder, nest: &Nest<'_>, name: &str) -> ResourceExpr {
    match nest.environment_value(name) {
        Some(value) if !matches!(value, ResourceExpr::Unresolved { .. }) => value,
        _ => cmd_environment_expansion(builder, name),
    }
}

fn cmd_word(builder: &PlanBuilder, nest: &Nest<'_>, word: &CmdWord) -> Word {
    Word::new(
        word.parts
            .iter()
            .map(|part| match part {
                CmdWordPart::Text(text) => WordPart::Literal(text.clone()),
                CmdWordPart::Env(name) => {
                    WordPart::Value(cmd_environment_value(builder, nest, name))
                }
                CmdWordPart::Unresolved => WordPart::Unknown,
            })
            .collect(),
    )
}

fn push_word(
    line: &mut Line,
    word: &mut CmdWord,
    started: &mut bool,
    pending: &mut Option<(CmdRedirection, u8)>,
) {
    let word = std::mem::take(word);
    *started = false;
    match pending.take() {
        Some((operation, descriptor)) => line.redirects.push(Redirect {
            operation,
            descriptor,
            target: word,
        }),
        None => line.words.push(word),
    }
}

/// Split switches from operands. A `/` word is a switch only when it names one
/// letter, optionally with a `:value`; any other `/` word is a path operand.
fn switches(words: &[CmdWord], accepted: &[&str]) -> Result<(bool, Vec<CmdWord>), String> {
    let mut recursive = false;
    let mut operands = Vec::new();
    for word in words {
        let switch = word
            .text()
            .and_then(|text| text.strip_prefix('/').map(str::to_string))
            .map(|switch| {
                switch
                    .split_once(':')
                    .map_or(switch.clone(), |(name, _)| name.to_string())
            })
            .filter(|switch| switch.len() == 1 && switch.starts_with(char::is_alphabetic));
        let Some(switch) = switch else {
            operands.push(word.clone());
            continue;
        };
        let switch = switch.to_ascii_lowercase();
        if !accepted.contains(&switch.as_str()) {
            return Err(format!("cmd switch /{switch} is not modeled here"));
        }
        recursive |= switch == "s";
    }
    Ok((recursive, operands))
}

/// `ren` names its target inside the source entry's directory.
fn sibling(source: &CmdWord, target: &CmdWord) -> Result<CmdWord, String> {
    let (source, target) = match (source.text(), target.text()) {
        (Some(source), Some(target)) => (source, target),
        _ => return Err("cmd rename operands are not recoverable strings".into()),
    };
    if target.contains(['/', '\\']) {
        return Err("cmd rename target is a path, not a name".into());
    }
    let parent = source
        .rfind(['/', '\\'])
        .ok_or("cmd rename source has no directory")?;
    Ok(CmdWord::literal(&format!(
        "{}{target}",
        &source[..parent + 1]
    )))
}

/// Whether the text names a Windows drive or UNC provider.
fn windows_provider(text: &str) -> bool {
    text.starts_with("\\\\")
        || (text.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            && (text.get(1..3) == Some(":\\") || text.get(1..3) == Some(":/")))
}

#[derive(Default)]
struct Line {
    words: Vec<CmdWord>,
    redirects: Vec<Redirect>,
}

#[derive(Clone, Copy)]
struct CmdSource<'s> {
    text: &'s str,
    /// Byte offset of the stage in the expanded command line.
    offset: usize,
}

impl Line {
    fn redirects_stdout(&self) -> bool {
        self.redirects
            .iter()
            .any(|redirect| redirect.descriptor == 1)
    }
}

struct Redirect {
    operation: CmdRedirection,
    /// The stream redirected: 0 for standard input, 1 for standard output.
    descriptor: u8,
    target: CmdWord,
}

enum CmdRedirection {
    Read,
    Write,
    Append,
}

#[derive(Default, Clone)]
struct CmdWord {
    parts: Vec<CmdWordPart>,
    /// Byte offset of a parsed word in its stage text.
    source_offset: usize,
    /// The word starts with a double quote, as `start` reads a title.
    opens_quoted: bool,
}

#[derive(Clone)]
enum CmdWordPart {
    Text(String),
    /// An environment variable the supplied environment does not carry.
    Env(String),
    /// A batch argument the walk cannot know.
    Unresolved,
}

impl CmdWord {
    fn literal(text: &str) -> Self {
        CmdWord {
            parts: vec![CmdWordPart::Text(text.to_string())],
            ..Default::default()
        }
    }

    /// Append a part, merging text into the text before it.
    fn push_part(&mut self, part: CmdWordPart) {
        match part {
            CmdWordPart::Text(text) => text.chars().for_each(|character| self.push(character)),
            part => self.parts.push(part),
        }
    }

    fn push(&mut self, character: char) {
        match self.parts.last_mut() {
            Some(CmdWordPart::Text(text)) => text.push(character),
            _ => self.parts.push(CmdWordPart::Text(character.to_string())),
        }
    }

    fn text(&self) -> Option<String> {
        self.parts
            .iter()
            .map(|part| match part {
                CmdWordPart::Text(text) => Some(text.as_str()),
                CmdWordPart::Env(_) | CmdWordPart::Unresolved => None,
            })
            .collect()
    }
}
