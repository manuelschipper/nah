use std::collections::{BTreeMap, BTreeSet};

use effinterp_proto::{
    BoundaryRef, ExecutionAssurance, ExecutionEdge, ExecutionEdgeKind, ExecutionNode,
    ExecutionNodeRef, ExecutionStreams, ProvenanceKind, ProvenanceRef, ResourceExpr, Subject,
};

use super::{PlanBuilder, SourceAuthorship};
use crate::limits::execution_node_retained_bytes;
use crate::program_roles::{ProgramCapability, shell_has_capability, wrapper_has_capability};

impl PlanBuilder {
    pub(crate) fn current_execution_component(&self) -> String {
        if let Some(input) = &self.execution_nodes[self.current_execution().0 as usize].input {
            return input.requester_component.clone();
        }
        match &self.execution_nodes[self.current_execution().0 as usize].subject {
            Subject::Exec { argv, .. } => argv[0].clone(),
            Subject::Shell { .. } => "shell".to_string(),
            Subject::Source { language, .. } => language.clone(),
            Subject::Sql { .. } => "sql".to_string(),
            Subject::ToolCall { call, .. } => call.name().to_string(),
        }
    }

    /// The basename of the command whose process runs the current execution:
    /// the nearest enclosing exec, skipping the interpreter source nodes that
    /// inline code and the modules it loads run as inside that process.
    pub(crate) fn launching_command(&self) -> Option<&str> {
        self.execution_stack
            .iter()
            .rev()
            .map(|node| &self.execution_nodes[node.0 as usize].subject)
            .find(|subject| !matches!(subject, Subject::Source { .. }))
            .and_then(|subject| match subject {
                Subject::Exec { argv, .. } => argv.first()?.rsplit('/').next(),
                _ => None,
            })
    }

    /// Whether the current execution is source the analyzed subject's own
    /// process runs: every execution on the stack is a source subject, so no
    /// program was launched for it.
    pub(crate) fn runs_in_root_process(&self) -> bool {
        self.execution_stack.iter().all(|node| {
            matches!(
                self.execution_nodes[node.0 as usize].subject,
                Subject::Source { .. }
            )
        })
    }

    /// An explicit shell invocation may load startup files before running
    /// its requested command. A shell subject or an in-process substitution
    /// does not introduce a second shell startup.
    pub(crate) fn enclosed_by_launched_shell(&self) -> bool {
        self.execution_stack.iter().rev().skip(1).any(|node| {
            matches!(&self.execution_nodes[node.0 as usize].subject, Subject::Exec { argv, .. }
                if argv.first().is_some_and(|name| crate::program_roles::program_role(
                    name.rsplit('/').next().unwrap(), crate::program_roles::ProgramRoleKind::Shell
                ).is_some()))
        })
    }

    pub(crate) fn current_execution_argv(&self) -> &[ResourceExpr] {
        &self.execution_nodes[self.current_execution().0 as usize].argv
    }

    pub(crate) fn prints_completion(&self) -> bool {
        self.execution_nodes[self.current_execution().0 as usize].prints_completion
    }

    /// Keep the invoking account only through executables known to preserve
    /// it. An unlisted wrapper may change accounts before its child expands
    /// a substitution; substitutions in the wrapper's caller expand first.
    /// A model can exclude its own execution to check its caller's account.
    pub(crate) fn preserves_invoking_identity(&self, excluding: Option<ExecutionNodeRef>) -> bool {
        let stack = self.execution_stack.as_slice();
        let stack = stack.strip_suffix(excluding.as_slice()).unwrap_or(stack);
        self.is_host_realm()
            && stack.iter().all(
                |node| match &self.execution_nodes[node.0 as usize].subject {
                    Subject::Exec { argv, .. } => argv.first().is_some_and(|name| {
                        let name = name.rsplit('/').next().unwrap();
                        shell_has_capability(name, ProgramCapability::PreservesIdentity)
                            || wrapper_has_capability(name, ProgramCapability::PreservesIdentity)
                    }),
                    _ => true,
                },
            )
    }

    pub(crate) fn current_execution_evidence(&self) -> &[ProvenanceRef] {
        &self.execution_nodes[self.current_execution().0 as usize].evidence
    }

    pub(crate) fn is_shell_launch(&self) -> bool {
        let execution = self.current_execution();
        self.execution_edges.iter().rev().any(|edge| {
            edge.to == execution
                && edge.kind == ExecutionEdgeKind::Launch
                && matches!(
                    self.execution_nodes[edge.from.0 as usize].subject,
                    Subject::Shell { .. }
                )
        })
    }

    /// Whether a program that launched `execution`, or one above it, read
    /// startup code (a `BASH_ENV` file, a login profile) before its script:
    /// that code is walked on its own, so functions and aliases it defines
    /// are not among the script's.
    pub(crate) fn startup_code_ran_above(&self, execution: ExecutionNodeRef) -> bool {
        let mut node = execution;
        for _ in 0..self.execution_edges.len() {
            let Some(edge) = self
                .execution_edges
                .iter()
                .find(|edge| edge.to == node && !edge.cycle)
            else {
                return false;
            };
            if self
                .execution_edges
                .iter()
                .any(|other| other.from == edge.from && other.kind == ExecutionEdgeKind::Startup)
            {
                return true;
            }
            node = edge.from;
        }
        false
    }

    pub(crate) fn current_execution(&self) -> ExecutionNodeRef {
        self.execution_stack.last().copied().unwrap_or_default()
    }

    /// The process table the current execution draws on.
    pub(crate) fn current_process_table(&self) -> effinterp_proto::ProcessTable {
        self.execution_nodes[self.current_execution().0 as usize].process_table
    }

    /// Charge for the execution node before assigning a reference into the graph.
    pub(crate) fn execution_node(&mut self, node: ExecutionNode) -> Option<ExecutionNodeRef> {
        let span = self.first_source_span(&node.evidence);
        if !self
            .budget
            .try_charge_bytes(execution_node_retained_bytes(&node))
        {
            self.note_saturated_at("max_analysis_bytes", span);
            return None;
        }
        let reference = ExecutionNodeRef(self.execution_nodes.len() as u32);
        self.execution_nodes.push(node);
        self.execution_source_authorship
            .push(SourceAuthorship::External);
        Some(reference)
    }

    /// The next execution node's reference: a launch nested after this call
    /// takes it unless the launch re-enters an active execution.
    pub(crate) fn next_execution(&self) -> ExecutionNodeRef {
        ExecutionNodeRef(self.execution_nodes.len() as u32)
    }

    pub(crate) fn execution_is_exact(&self, node: ExecutionNodeRef) -> bool {
        self.execution_nodes[node.0 as usize].assurance == ExecutionAssurance::Exact
    }

    /// Whether a request proof crosses this execution's selection
    /// ([`ExecutionAssurance::names_program`]).
    pub(crate) fn execution_names_program(&self, node: ExecutionNodeRef) -> bool {
        self.execution_nodes[node.0 as usize]
            .assurance
            .names_program()
    }

    pub(crate) fn execution_environment(
        &self,
        node: ExecutionNodeRef,
    ) -> BTreeMap<String, Option<ResourceExpr>> {
        self.execution_nodes[node.0 as usize].environment.clone()
    }

    pub(crate) fn current_execution_cwd(&self) -> Option<ResourceExpr> {
        self.execution_nodes[self.current_execution().0 as usize]
            .cwd
            .clone()
    }

    pub(crate) fn attach_boundary_to_uncertain_execution(&mut self, boundary: BoundaryRef) {
        let current = self.current_execution().0 as usize;
        if self.execution_nodes[current].assurance != ExecutionAssurance::Exact {
            self.execution_nodes[current].boundary = Some(boundary);
        }
    }

    pub(crate) fn inherited_execution_streams(&self) -> ExecutionStreams {
        let current = self.current_execution();
        let inherited = &self.execution_nodes[current.0 as usize].streams;
        ExecutionStreams {
            stdin: inherited
                .stdin
                .clone()
                .or_else(|| Some(stream_ref(current, effinterp_proto::ExecutionStream::Stdin))),
            stdin_value: None,
            stdout: inherited.stdout.clone().or_else(|| {
                Some(stream_ref(
                    current,
                    effinterp_proto::ExecutionStream::Stdout,
                ))
            }),
            stderr: inherited.stderr.clone().or_else(|| {
                Some(stream_ref(
                    current,
                    effinterp_proto::ExecutionStream::Stderr,
                ))
            }),
        }
    }

    pub(crate) fn active_execution(&self, candidate: &ExecutionNode) -> Option<ExecutionNodeRef> {
        let streams = self.stream_origins(&candidate.streams);
        self.execution_stack.iter().copied().find(|reference| {
            let node = &self.execution_nodes[reference.0 as usize];
            node.subject == candidate.subject
                && node.argv == candidate.argv
                && node.cwd == candidate.cwd
                && node.environment == candidate.environment
                && node.prints_completion == candidate.prints_completion
                && self.stream_origins(&node.streams) == streams
                && node.mounts == candidate.mounts
                && node.realm == candidate.realm
                && node.process_table == candidate.process_table
        })
    }

    /// Inherited stdio, resolved to the execution each stream comes from. A
    /// nested execution names its immediate parent, so a script that runs
    /// itself again reaches the same context under a longer chain of
    /// references; comparing the origins keeps that re-entry recognizable.
    fn stream_origins(&self, streams: &ExecutionStreams) -> ExecutionStreams {
        ExecutionStreams {
            stdin: streams
                .stdin
                .clone()
                .map(|stream| self.stream_origin(stream)),
            stdin_value: streams.stdin_value.clone(),
            stdout: streams
                .stdout
                .clone()
                .map(|stream| self.stream_origin(stream)),
            stderr: streams
                .stderr
                .clone()
                .map(|stream| self.stream_origin(stream)),
        }
    }

    fn stream_origin(
        &self,
        mut reference: effinterp_proto::ExecutionStreamRef,
    ) -> effinterp_proto::ExecutionStreamRef {
        for _ in 0..self.execution_nodes.len() {
            let streams = &self.execution_nodes[reference.node.0 as usize].streams;
            let next = match reference.stream {
                effinterp_proto::ExecutionStream::Stdin => streams.stdin.clone(),
                effinterp_proto::ExecutionStream::Stdout => streams.stdout.clone(),
                effinterp_proto::ExecutionStream::Stderr => streams.stderr.clone(),
            };
            match next {
                Some(next) => reference = next,
                None => break,
            }
        }
        reference
    }

    pub(crate) fn execution_edge(
        &mut self,
        to: ExecutionNodeRef,
        kind: ExecutionEdgeKind,
        cycle: bool,
        evidence: &[ProvenanceRef],
    ) {
        let from = self.current_execution();
        if !cycle {
            self.execution_launchers.entry(to).or_default().push(from);
        }
        self.execution_edges.push(ExecutionEdge {
            from,
            to,
            kind,
            cycle,
            evidence: evidence.to_vec(),
        });
    }

    pub(crate) fn current_execution_is_source(&self) -> bool {
        matches!(
            self.execution_nodes[self.current_execution().0 as usize].subject,
            Subject::Source { .. }
        )
    }

    pub(crate) fn record_runtime_shell(&mut self, node: ExecutionNodeRef, shell: RuntimeShell) {
        self.runtime_shells.insert(node, shell);
    }

    pub(crate) fn record_file_stdin(&mut self, node: ExecutionNodeRef) {
        self.file_stdin.insert(node);
    }

    pub(crate) fn push_execution(&mut self, node: ExecutionNodeRef) {
        self.execution_stack.push(node);
    }

    pub(crate) fn pop_execution(&mut self) {
        self.execution_stack.pop();
    }

    pub(crate) fn execution_depth(&self) -> u64 {
        self.execution_stack.len() as u64
    }

    pub(crate) fn execution_fanout(&self) -> u64 {
        let current = self.current_execution();
        self.execution_edges
            .iter()
            .filter(|edge| edge.from == current)
            .count() as u64
    }

    pub(crate) fn execution_saturated(&self) -> bool {
        self.execution_saturated.contains(&self.current_execution())
    }

    pub(crate) fn note_execution_saturated(&mut self) -> bool {
        self.execution_saturated.insert(self.current_execution())
    }

    /// Record that `execution`'s stdout carries a shell function's output
    /// the analysis could not establish (`function_output_unestablished`).
    pub(crate) fn mark_function_output_unestablished(&mut self, execution: ExecutionNodeRef) {
        self.execution_nodes[execution.0 as usize].function_output_unestablished = true;
    }

    pub(crate) fn execution_function_output_unestablished(
        &self,
        execution: ExecutionNodeRef,
    ) -> bool {
        self.execution_nodes[execution.0 as usize].function_output_unestablished
    }

    pub(crate) fn redirect_execution_stdout(&mut self, execution: ExecutionNodeRef) {
        self.execution_nodes[execution.0 as usize].streams.stdout = None;
    }

    pub(crate) fn set_execution_stdout(
        &mut self,
        execution: ExecutionNodeRef,
        stdout: Option<effinterp_proto::ExecutionStreamRef>,
    ) {
        self.execution_nodes[execution.0 as usize].streams.stdout = stdout;
    }

    /// Point the execution's stdout and stderr at the inherited stream its
    /// descriptor now copies (1 for stdout, 2 for stderr), or disconnect it.
    pub(crate) fn route_execution_outputs(
        &mut self,
        execution: ExecutionNodeRef,
        stdout: Option<u32>,
        stderr: Option<u32>,
    ) {
        let streams = &mut self.execution_nodes[execution.0 as usize].streams;
        let inherited = [streams.stdout.clone(), streams.stderr.clone()];
        let copy =
            |number: Option<u32>| number.and_then(|number| inherited[number as usize - 1].clone());
        streams.stdout = copy(stdout);
        streams.stderr = copy(stderr);
    }

    pub(crate) fn execution_pipe(
        &mut self,
        from: ExecutionNodeRef,
        stream: effinterp_proto::ExecutionStream,
        to: ExecutionNodeRef,
    ) {
        let destination = effinterp_proto::ExecutionStreamRef {
            node: to,
            stream: effinterp_proto::ExecutionStream::Stdin,
        };
        match stream {
            effinterp_proto::ExecutionStream::Stdout => {
                self.execution_nodes[from.0 as usize].streams.stdout = Some(destination)
            }
            effinterp_proto::ExecutionStream::Stderr => {
                self.execution_nodes[from.0 as usize].streams.stderr = Some(destination)
            }
            effinterp_proto::ExecutionStream::Stdin => return,
        }
        self.execution_nodes[to.0 as usize].streams.stdin =
            Some(effinterp_proto::ExecutionStreamRef { node: from, stream });
    }

    /// The launch of a single asynchronous command. Its body can also
    /// contain command substitutions and interpreter edges.
    pub(crate) fn background_launch_since(
        &self,
        since: ExecutionNodeRef,
        span: effinterp_proto::ByteSpan,
    ) -> Option<ExecutionNodeRef> {
        let mut launches = self
            .execution_edges
            .iter()
            .rev()
            .take_while(|edge| edge.to >= since || edge.cycle)
            .filter(|edge| {
                edge.from == self.current_execution()
                    && edge.kind == ExecutionEdgeKind::Launch
                    && self.execution_at(edge.to).is_some_and(|node| {
                        node.source_span == Some(span)
                            && node.assurance == ExecutionAssurance::Exact
                    })
            });
        let launch = launches.next()?.to;
        launches.next().is_none().then_some(launch)
    }

    pub(crate) fn record_background_wait(
        &mut self,
        source_span: effinterp_proto::ByteSpan,
        target: ResourceExpr,
    ) {
        if self.background_waits.len() < 64 {
            self.background_waits.push(effinterp_proto::BackgroundWait {
                execution: self.current_execution(),
                source_span,
                target,
            });
        }
    }

    /// How many execution nodes the plan holds; the next one takes this index.
    pub(crate) fn execution_count(&self) -> usize {
        self.execution_nodes.len()
    }

    pub(crate) fn execution_at(&self, execution: ExecutionNodeRef) -> Option<&ExecutionNode> {
        self.execution_nodes.get(execution.0 as usize)
    }

    /// Record that the current execution launches a program named `name`,
    /// the name its word fixes wherever its directory points
    /// (`crate::exec::fixed_program_name`, the one reader of that name).
    pub(crate) fn record_launch_name(&mut self, name: &str) {
        let execution = self.current_execution();
        self.launch_names.push((execution, name.to_string()));
    }

    /// The program name `execution`'s word fixes, if it fixes one: the key a
    /// catalog model is found by, and the name a danger binding reads.
    pub(crate) fn launch_name(&self, execution: ExecutionNodeRef) -> Option<&str> {
        self.launch_names
            .iter()
            .rev()
            .find(|(launch, _)| *launch == execution)
            .map(|(_, name)| name.as_str())
    }

    /// Whether `execution` reads the standard input of the child launched as
    /// `root`: each execution from it up to `root` inherits its standard
    /// input from the one that launched it. A pipe, a supplied value or a
    /// file a `<` redirection opened (`record_file_stdin`) ends that.
    pub(crate) fn reads_launch_stdin(
        &self,
        root: ExecutionNodeRef,
        mut execution: ExecutionNodeRef,
    ) -> bool {
        loop {
            let Some(node) = self.execution_at(execution) else {
                return false;
            };
            if self.file_stdin.contains(&execution) {
                return false;
            }
            if execution == root {
                return true;
            }
            match &node.streams.stdin {
                // A launcher is recorded before what it launches.
                Some(stream)
                    if stream.stream == effinterp_proto::ExecutionStream::Stdin
                        && stream.node.0 < execution.0 =>
                {
                    execution = stream.node
                }
                _ => return false,
            }
        }
    }

    /// The argv of a spawned execution, for reading a nested command a wrapper
    /// launched rather than trusting the outer argv words.
    pub(crate) fn execution_argv(&self, execution: ExecutionNodeRef) -> Option<&[String]> {
        match &self.execution_nodes.get(execution.0 as usize)?.subject {
            Subject::Exec { argv, .. } => Some(argv),
            _ => None,
        }
    }

    pub(crate) fn execution_inherits_output(
        &self,
        root: ExecutionNodeRef,
        mut execution: ExecutionNodeRef,
        stream: effinterp_proto::ExecutionStream,
    ) -> bool {
        while execution != root {
            let Some(inherited) = self.execution_at(execution).and_then(|node| match stream {
                effinterp_proto::ExecutionStream::Stdout => node.streams.stdout.as_ref(),
                effinterp_proto::ExecutionStream::Stderr => node.streams.stderr.as_ref(),
                effinterp_proto::ExecutionStream::Stdin => None,
            }) else {
                return false;
            };
            if inherited.stream != stream || inherited.node.0 >= execution.0 {
                return false;
            }
            execution = inherited.node;
        }
        true
    }

    /// Whether the analyzed argv still contains a symbolic argument.
    pub(crate) fn execution_has_symbolic_arguments(&self, execution: ExecutionNodeRef) -> bool {
        self.execution_nodes[execution.0 as usize]
            .argv
            .iter()
            .any(|arg| !matches!(arg, ResourceExpr::Literal { .. }))
    }

    /// What interprets the shell source being evaluated: the nearest program
    /// the current script runs under.
    pub(crate) fn script_interpreter(&self) -> ScriptInterpreter<'_> {
        for (depth, execution) in self.execution_stack.iter().enumerate().rev() {
            match &self.execution_nodes[execution.0 as usize].subject {
                Subject::Exec { argv, .. } => {
                    return argv
                        .first()
                        .and_then(|program| program.rsplit('/').next())
                        .map_or(ScriptInterpreter::Unknown, ScriptInterpreter::Program);
                }
                // The runtime names its shell; an unestablished one may
                // read the source with other rules.
                Subject::Shell { context, .. } if depth == 0 => {
                    return match context.shell {
                        effinterp_proto::CommandShell::Bash => ScriptInterpreter::Root,
                        effinterp_proto::CommandShell::Zsh => ScriptInterpreter::Program("zsh"),
                        effinterp_proto::CommandShell::Unknown => ScriptInterpreter::Unresolved,
                    };
                }
                // A shell a language runtime started carries the shell it
                // selected; any other nested shell runs under its parent.
                Subject::Shell { .. } => match self.runtime_shells.get(execution) {
                    Some(RuntimeShell::Program(program)) => {
                        return ScriptInterpreter::Program(
                            program.rsplit('/').next().unwrap_or(program),
                        );
                    }
                    Some(RuntimeShell::Unresolved) => return ScriptInterpreter::Unresolved,
                    None => {}
                },
                _ => return ScriptInterpreter::Unknown,
            }
        }
        ScriptInterpreter::Unknown
    }

    pub(crate) fn effect_execution_command(&self, index: usize) -> Option<&str> {
        let execution = self.effects.get(index)?.execution;
        let Subject::Exec { argv, .. } = &self.execution_nodes.get(execution.0 as usize)?.subject
        else {
            return None;
        };
        argv.first()?.rsplit('/').next()
    }

    /// Locate an effect in the source parsed by `root`, even when a wrapper
    /// or nested substitution owns the effect's immediate execution.
    pub(crate) fn effect_source_span_in_execution(
        &self,
        index: usize,
        root: ExecutionNodeRef,
    ) -> Option<effinterp_proto::ByteSpan> {
        let effect = self.effects.get(index)?;
        if effect.execution == root {
            return self.source_span(&effect.provenance);
        }
        self.launched_source_span_in_execution(effect.execution, root)
    }

    /// The span, in the source parsed by `root`, of the command `root`
    /// launched that `execution` is or runs beneath. `None` for `root`
    /// itself, whose own records carry their spans.
    pub(crate) fn launched_source_span_in_execution(
        &self,
        execution: ExecutionNodeRef,
        root: ExecutionNodeRef,
    ) -> Option<effinterp_proto::ByteSpan> {
        self.execution_edges
            .iter()
            .filter(|edge| edge.from == root && !edge.cycle)
            .find(|edge| self.execution_is_within(edge.to, execution))
            .and_then(|edge| self.execution_nodes.get(edge.to.0 as usize)?.source_span)
    }

    /// Whether `candidate` is `root` or was launched beneath it. The search
    /// climbs from `candidate` through its launchers, which are few, rather
    /// than down from `root`, which may have launched thousands: a pipeline
    /// stage asks this of every effect it holds.
    pub(crate) fn execution_is_within(
        &self,
        root: ExecutionNodeRef,
        candidate: ExecutionNodeRef,
    ) -> bool {
        let mut pending = vec![candidate];
        let mut seen = BTreeSet::new();
        while let Some(node) = pending.pop() {
            if node == root {
                return true;
            }
            if !seen.insert(node) {
                continue;
            }
            let launchers = self
                .execution_launchers
                .get(&node)
                .map_or(&[][..], Vec::as_slice);
            self.budget
                .note_execution_edges_examined(launchers.len() as u64);
            pending.extend(launchers);
        }
        false
    }

    /// Kept for the rest of the subject: the variable may reach any later
    /// command, and a rolled-back probe only makes this more cautious.
    pub(crate) fn note_unknown_environment_name(&mut self) {
        self.unknown_environment_names = true;
    }

    pub(crate) fn environment_names_unknown(&self) -> bool {
        self.unknown_environment_names
    }

    /// Whether what the walk runs now may start long after the call
    /// (`waited`). A launch then applies through `delayed_launch`.
    pub(crate) fn waited(&self) -> bool {
        self.waited
    }

    /// Record a wait, or a loop that runs again, before what the walk runs
    /// next; `set_waited` restores the state a background job started from.
    pub(crate) fn set_waited(&mut self, waited: bool) {
        self.waited = waited;
    }

    /// The deferred-launch marker (`crate::DEFERRED_LAUNCH_MODEL`) a command
    /// the shell runs after a wait, or in a loop that repeats, applies
    /// through. It is made once, so marking every such command costs the
    /// walk no step of its own and moves no analysis limit.
    pub(crate) fn delayed_launch(&mut self) -> ProvenanceRef {
        if let Some(marker) = self.delayed_launch {
            return marker;
        }
        let marker = self.node(
            ProvenanceKind::ModelApplication {
                model: crate::DEFERRED_LAUNCH_MODEL.to_string(),
            },
            &[],
        );
        self.delayed_launch = Some(marker);
        marker
    }
}

fn stream_ref(
    node: ExecutionNodeRef,
    stream: effinterp_proto::ExecutionStream,
) -> effinterp_proto::ExecutionStreamRef {
    effinterp_proto::ExecutionStreamRef { node, stream }
}

/// The shell that interprets a script, as far as the execution graph shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScriptInterpreter<'a> {
    /// The analyzed subject itself, which the runtime runs in bash.
    Root,
    /// A program by basename.
    Program(&'a str),
    /// A nested script with no evidence of its interpreter.
    Unknown,
    /// A language runtime's shell selected by a value Nah cannot recover,
    /// or the analyzed subject's when its runtime may run another than bash.
    Unresolved,
}

/// The shell a language runtime selected to run a command string, or the
/// interpreter a launched script's first line names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RuntimeShell {
    /// A literal program: the default `/bin/sh`, or an override such as
    /// Node's `{shell: '/bin/bash'}` or Python's `executable='/bin/bash'`,
    /// or a script's `#!/bin/zsh`.
    Program(String),
    /// An override whose value is not a literal.
    Unresolved,
}
