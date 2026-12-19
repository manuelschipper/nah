//! A nested execution frame owns the context pushed for an admitted
//! transition. Ending it restores the enclosing execution’s context.

use std::collections::{BTreeMap, BTreeSet};

use effinterp_proto::{
    ContainerStorage, ExecutionAssurance, ExecutionEdgeKind, ExecutionNodeRef, ExecutionRealm,
    ExecutionStreamValue, ExecutionStreams, ProcessTable, ProvenanceRef, ResourceExpr, Subject,
};

use super::launch_operands::execution_assurance;
use super::{Nest, subject_cwd, word_resource};
use crate::builder::{PlanBuilder, RuntimeShell, SourceAuthorship};
use crate::models::StdinValue;
use crate::word::Word;

mod conditional_sources;
pub(super) mod execution_environment;
pub(super) mod execution_graph;

use execution_environment::EnvironmentInheritance;
use execution_graph::NestedTransitionGuard;

#[derive(Clone)]
struct ResolvedTransition {
    subject: Subject,
    kind: ExecutionEdgeKind,
    argv: Vec<ResourceExpr>,
    cwd: Option<ResourceExpr>,
    cwd_node: Option<ProvenanceRef>,
    environment: BTreeMap<String, Option<ResourceExpr>>,
    streams: ExecutionStreams,
    prints_completion: bool,
    mounts: Vec<ContainerStorage>,
    realm: ExecutionRealm,
    process_table: ProcessTable,
    assurance: ExecutionAssurance,
    origin: Option<String>,
    source_authorship: Option<SourceAuthorship>,
}

/// A nested execution request. Unspecified attributes inherit their current scope.
#[derive(Clone)]
pub(crate) struct Transition {
    pub(super) subject: Subject,
    pub(super) words: Option<Vec<Word>>,
    argv: Vec<ResourceExpr>,
    kind: ExecutionEdgeKind,
    origin: Option<String>,
    source_authorship: Option<SourceAuthorship>,
    pub(super) source_cwd: Option<Option<String>>,
    pub(super) runtime_cwd: Option<Option<String>>,
    pub(super) cwd: Option<ResourceExpr>,
    pub(super) cwd_node: Option<ProvenanceRef>,
    environment: BTreeMap<String, Option<ResourceExpr>>,
    environment_nodes: BTreeMap<String, ProvenanceRef>,
    environment_unsets: BTreeSet<String>,
    environment_concealed: BTreeSet<String>,
    inherit_environment: EnvironmentInheritance,
    pub(super) command_search_path: Option<ResourceExpr>,
    realm: Option<ExecutionRealm>,
    process_table: Option<ProcessTable>,
    mounts: Option<Vec<ContainerStorage>>,
    streams: Option<ExecutionStreams>,
    prints_completion: bool,
    assurance: ExecutionAssurance,
    pub(super) source_span_offset: Option<usize>,
    pub(super) stdin: Option<StdinValue>,
    pub(super) argv_provenance: Option<Vec<Vec<ProvenanceRef>>>,
    pub(super) source_value_producers: Vec<crate::nest::SourceValueProducer>,
    runtime_shell: Option<RuntimeShell>,
    pub(super) shell_text_executable: bool,
    pub(super) windows_search_shell: crate::exec::WindowsSearchShell,
    pub(super) ignores_execute_bit: bool,
    executable_source: Option<bool>,
    execute_umask_uncertain: Option<bool>,
    js_eval_require_shadowed: Option<bool>,
}

impl Transition {
    pub(crate) fn file(subject: Subject) -> Self {
        let argv = match &subject {
            Subject::Exec { argv, .. } => argv
                .iter()
                .map(|value| ResourceExpr::Literal {
                    value: value.clone(),
                })
                .collect(),
            _ => Vec::new(),
        };
        Self {
            kind: inferred_kind(&subject),
            subject,
            argv,
            words: None,
            origin: None,
            source_authorship: None,
            source_cwd: None,
            runtime_cwd: None,
            cwd: None,
            cwd_node: None,
            environment: BTreeMap::new(),
            environment_nodes: BTreeMap::new(),
            environment_unsets: BTreeSet::new(),
            environment_concealed: BTreeSet::new(),
            inherit_environment: EnvironmentInheritance::Inherit,
            command_search_path: None,
            realm: None,
            process_table: None,
            mounts: None,
            streams: None,
            prints_completion: false,
            assurance: ExecutionAssurance::Exact,
            source_span_offset: None,
            stdin: None,
            argv_provenance: None,
            source_value_producers: Vec::new(),
            runtime_shell: None,
            shell_text_executable: false,
            windows_search_shell: crate::exec::WindowsSearchShell::Direct,
            ignores_execute_bit: false,
            executable_source: None,
            execute_umask_uncertain: None,
            js_eval_require_shadowed: None,
        }
    }

    pub(crate) fn direct_js_eval(mut self, require_shadowed: bool) -> Self {
        self.js_eval_require_shadowed = Some(require_shadowed);
        self
    }

    /// The shell a language runtime selected for this shell subject, when it
    /// overrides the runtime's default `/bin/sh`, or the shell a launched
    /// script's first line names.
    pub(crate) fn runtime_shell(mut self, shell: Option<RuntimeShell>) -> Self {
        self.runtime_shell = shell;
        self
    }

    /// execvp, like a shell launch, interprets executable text on ENOEXEC.
    pub(crate) fn shell_text_executable(mut self) -> Self {
        self.shell_text_executable = true;
        self.windows_search_shell = crate::exec::WindowsSearchShell::Bash;
        self
    }

    /// Identify the Windows shell that selects the program before it launches.
    pub(crate) fn windows_search_shell(mut self, shell: crate::exec::WindowsSearchShell) -> Self {
        self.windows_search_shell = shell;
        self
    }

    /// A Windows launcher treats both slash spellings as program-name
    /// separators, so a symbolic directory can still name one model.
    pub(crate) fn windows_path_assurance(mut self) -> Self {
        if let Some(head) = self.words.as_ref().and_then(|words| words.first()) {
            self.assurance = execution_assurance(head, &['/', '\\']);
        }
        self
    }

    /// The launcher reads the file named by argv[0] and runs it itself, as
    /// sbatch does a job script, so a missing execute bit does not stop it.
    pub(crate) fn ignores_execute_bit(mut self) -> Self {
        self.ignores_execute_bit = true;
        self
    }

    pub(crate) fn argv(mut self, argv: Vec<ResourceExpr>) -> Self {
        self.argv = argv;
        self
    }

    pub(crate) fn prints_completion(mut self, prints: bool) -> Self {
        self.prints_completion = prints;
        self
    }

    pub(crate) fn exec(argv: Vec<ResourceExpr>, display_argv: Vec<Word>) -> Self {
        let mut transition = Self::file(Subject::Exec {
            argv: display_argv.iter().map(Word::render_raw).collect(),
            cwd: None,
            context: Default::default(),
        });
        transition = transition.assurance(
            display_argv
                .first()
                .map(|word| execution_assurance(word, &['/']))
                .unwrap_or(ExecutionAssurance::Exact),
        );
        transition.argv = argv;
        transition.words = Some(display_argv);
        transition
    }

    /// One launch per program an exec request's head word can name, when
    /// that word is a finite choice (`Word::finite_alternatives`), as a
    /// wrapper's `sudo "$d/rm"` is after a branch chose `d`. Each keeps the
    /// rest of the request and takes the assurance its own head word gives.
    /// An empty alternative names no program and launches nothing. `None`
    /// when the head is no choice, so the request launches as it is.
    pub(crate) fn program_alternatives(&self, max: usize) -> Option<Vec<Self>> {
        let head = self.words.as_ref()?.first()?;
        if head.as_literal().is_some() {
            return None;
        }
        let alternatives = head.finite_alternatives(max)?;
        let derived_assurance = self.assurance == execution_assurance(head, &['/']);
        Some(
            alternatives
                .into_iter()
                .filter(|alternative| alternative.as_literal() != Some(""))
                .map(|alternative| {
                    let mut launch = self.clone();
                    if let Some(first) = launch.argv.first_mut() {
                        *first = word_resource(&alternative);
                    }
                    if let Subject::Exec { argv, .. } = &mut launch.subject
                        && let Some(first) = argv.first_mut()
                    {
                        *first = alternative.render_raw();
                    }
                    if derived_assurance {
                        launch.assurance = execution_assurance(&alternative, &['/']);
                    }
                    if let Some(first) = launch.words.as_mut().and_then(|words| words.first_mut()) {
                        *first = alternative;
                    }
                    launch
                })
                .collect(),
        )
    }

    pub(crate) fn kind(mut self, kind: ExecutionEdgeKind) -> Self {
        self.kind = kind;
        self
    }

    pub(crate) fn origin(mut self, origin: String) -> Self {
        self.origin = Some(origin);
        self
    }

    /// Retain the origin of a recovered value instead of inheriting the launcher's source.
    pub(crate) fn source_authorship(mut self, authorship: SourceAuthorship) -> Self {
        self.source_authorship = Some(authorship);
        self
    }

    pub(crate) fn executable_source(mut self, shell_text: Option<bool>) -> Self {
        self.executable_source = shell_text;
        self
    }

    pub(crate) fn execute_umask_uncertain(mut self, value: bool) -> Self {
        self.execute_umask_uncertain = Some(value);
        self
    }

    pub(crate) fn source_cwd(mut self, cwd: Option<&str>) -> Self {
        self.source_cwd = Some(cwd.map(str::to_string));
        self
    }

    pub(crate) fn runtime_cwd(mut self, cwd: Option<&str>) -> Self {
        self.runtime_cwd = Some(cwd.map(str::to_string));
        self
    }

    pub(crate) fn cwd(
        mut self,
        cwd: impl Into<Option<ResourceExpr>>,
        node: Option<ProvenanceRef>,
    ) -> Self {
        self.cwd = cwd.into();
        self.cwd_node = node;
        self
    }

    pub(crate) fn environment(
        mut self,
        values: BTreeMap<String, Option<ResourceExpr>>,
        nodes: BTreeMap<String, ProvenanceRef>,
        unsets: BTreeSet<String>,
    ) -> Self {
        self.environment = values;
        self.environment_nodes = nodes;
        self.environment_unsets = unsets;
        self
    }

    pub(crate) fn environment_concealed(mut self, concealed: BTreeSet<String>) -> Self {
        self.environment_concealed = concealed;
        self
    }

    pub(crate) fn inherit_environment(mut self, inherit: bool) -> Self {
        self.inherit_environment = if inherit {
            EnvironmentInheritance::Inherit
        } else {
            EnvironmentInheritance::Reset
        };
        self
    }

    pub(crate) fn independent_environment(mut self) -> Self {
        self.inherit_environment = EnvironmentInheritance::Independent;
        self
    }

    pub(crate) fn command_search_path(mut self, path: ResourceExpr) -> Self {
        self.command_search_path = Some(path);
        self
    }

    pub(crate) fn realm(mut self, realm: ExecutionRealm) -> Self {
        self.realm = Some(realm);
        self
    }

    /// The process table the entered execution draws on, as the model that
    /// enters a container states it. Unstated, a launch in the same realm
    /// keeps its parent's and one entering another realm takes
    /// `ProcessTable::entering`.
    pub(crate) fn process_table(mut self, process_table: ProcessTable) -> Self {
        self.process_table = Some(process_table);
        self
    }

    pub(crate) fn mounts(mut self, mounts: Vec<ContainerStorage>) -> Self {
        self.mounts = Some(mounts);
        self
    }

    pub(crate) fn streams(mut self, streams: ExecutionStreams) -> Self {
        self.streams = Some(streams);
        self
    }

    pub(crate) fn assurance(mut self, assurance: ExecutionAssurance) -> Self {
        self.assurance = assurance;
        self
    }

    pub(crate) fn source_span_offset(mut self, offset: usize) -> Self {
        self.source_span_offset = Some(offset);
        self
    }

    // Exec subjects keep their display cwd separate from the repository runtime namespace.
    pub(crate) fn exec_cwd(mut self, cwd: Option<&str>) -> Self {
        if let Subject::Exec {
            cwd: subject_cwd, ..
        } = &mut self.subject
        {
            *subject_cwd = cwd.map(str::to_string);
        }
        self
    }

    pub(crate) fn stdin(mut self, stdin: Option<&StdinValue>) -> Self {
        self.stdin = stdin.cloned();
        self
    }

    pub(crate) fn argv_provenance(mut self, provenance: Option<&[Vec<ProvenanceRef>]>) -> Self {
        self.argv_provenance = provenance.map(<[_]>::to_vec);
        self
    }

    /// Values expanded into an inline subject's source text.
    pub(crate) fn source_value_producers(
        mut self,
        producers: Vec<crate::nest::SourceValueProducer>,
    ) -> Self {
        self.source_value_producers = producers;
        self
    }

    pub(crate) fn display_argv(mut self, argv: &[String]) -> Self {
        if let Subject::Exec { argv: display, .. } = &mut self.subject {
            *display = argv.to_vec();
        }
        self
    }

    fn resolve(
        self,
        nest: &Nest,
        builder: &PlanBuilder,
        environment: BTreeMap<String, Option<ResourceExpr>>,
    ) -> ResolvedTransition {
        let mut streams = self.streams.unwrap_or_else(|| {
            let node = builder.current_execution();
            ExecutionStreams {
                stdin: Some(effinterp_proto::ExecutionStreamRef {
                    node,
                    stream: effinterp_proto::ExecutionStream::Stdin,
                }),
                stdout: Some(effinterp_proto::ExecutionStreamRef {
                    node,
                    stream: effinterp_proto::ExecutionStream::Stdout,
                }),
                stderr: Some(effinterp_proto::ExecutionStreamRef {
                    node,
                    stream: effinterp_proto::ExecutionStream::Stderr,
                }),
                stdin_value: None,
            }
        });
        if let Some(stdin) = &self.stdin
            && !stdin.piped
            && stdin.file.is_none()
        {
            streams.stdin = None;
            streams.stdin_value = Some(ExecutionStreamValue {
                value: word_resource(&stdin.word),
                provenance: stdin.provenance.clone(),
            });
        }
        ResolvedTransition {
            cwd: self.cwd.or_else(|| {
                // A Windows cwd such as `C:\work` is absolute on its own
                // platform rather than relative to an unknown POSIX one.
                subject_cwd(&self.subject).map(|cwd| {
                    if crate::paths::path_platform(Some(cwd))
                        == effinterp_proto::PathPlatform::Windows
                    {
                        ResourceExpr::Concrete {
                            identity: effinterp_proto::ResourceIdentity::FsPath {
                                path: crate::paths::normalize_cwd(cwd),
                            },
                        }
                    } else {
                        crate::paths::resolve_fs_path(cwd, None)
                    }
                })
            }),
            subject: self.subject,
            kind: self.kind,
            argv: self.argv,
            cwd_node: self.cwd_node,
            environment,
            streams,
            prints_completion: self.prints_completion,
            mounts: self
                .mounts
                .unwrap_or_else(|| nest.mounts.borrow().last().cloned().unwrap_or_default()),
            process_table: self.process_table.unwrap_or_else(|| {
                let parent = builder.current_process_table();
                match &self.realm {
                    Some(realm) if *realm != builder.current_realm() => {
                        ProcessTable::entering(realm, parent)
                    }
                    _ => parent,
                }
            }),
            realm: self.realm.unwrap_or_else(|| builder.current_realm()),
            assurance: self.assurance,
            origin: self.origin,
            source_authorship: self.source_authorship,
        }
    }
}

/// Owns the stack entries of one admitted transition; callers must end it after analysis.
#[must_use]
pub(crate) struct NestedFrame<'a> {
    nest: &'a Nest<'a>,
    pub(crate) scope: ProvenanceRef,
    pub(crate) execution: ExecutionNodeRef,
    depths: [usize; 11],
    builder_depths: [usize; 3],
    source_condition: bool,
    source_read_conditions: Option<Vec<effinterp_proto::Condition>>,
    execute_umask_before: bool,
    independent_environment_before: bool,
}

impl NestedFrame<'_> {
    pub(crate) fn end(self, builder: &mut PlanBuilder) {
        self.nest
            .execute_umask_uncertain
            .set(self.execute_umask_before);
        self.nest
            .independent_environment
            .set(self.independent_environment_before);
        if self.source_condition {
            builder.pop_condition();
        }
        if let Some(previous) = self.source_read_conditions {
            builder.leave_source_read_conditions(previous);
        }
        debug_assert_eq!(self.nest.stack_depths(), self.depths.map(|depth| depth + 1));
        debug_assert_eq!(
            builder.nested_stack_depths(),
            self.builder_depths.map(|depth| depth + 1)
        );
        builder.pop_source_span_offset();
        self.nest.source_value_producers.borrow_mut().pop();
        self.nest.script_origins.borrow_mut().pop();
        self.nest.cwd_nodes.borrow_mut().pop();
        self.nest.runtime_cwds.borrow_mut().pop();
        self.nest.source_cwds.borrow_mut().pop();
        self.nest.environment_unsets.borrow_mut().pop();
        self.nest.environment_concealed.borrow_mut().pop();
        self.nest.environment_closed.borrow_mut().pop();
        self.nest.environment_nodes.borrow_mut().pop();
        self.nest.environments.borrow_mut().pop();
        self.nest.mounts.borrow_mut().pop();
        builder.pop_realm();
        builder.pop_execution();
        debug_assert_eq!(self.nest.stack_depths(), self.depths);
        debug_assert_eq!(builder.nested_stack_depths(), self.builder_depths);
    }
}

impl Nest<'_> {
    fn stack_depths(&self) -> [usize; 11] {
        [
            self.source_value_producers.borrow().len(),
            self.script_origins.borrow().len(),
            self.mounts.borrow().len(),
            self.environments.borrow().len(),
            self.environment_nodes.borrow().len(),
            self.environment_unsets.borrow().len(),
            self.environment_concealed.borrow().len(),
            self.environment_closed.borrow().len(),
            self.source_cwds.borrow().len(),
            self.runtime_cwds.borrow().len(),
            self.cwd_nodes.borrow().len(),
        ]
    }

    /// Refusals return before any stack is pushed. The frame owns every admitted push.
    pub(crate) fn begin(
        &self,
        builder: &mut PlanBuilder,
        mut transition: Transition,
        provenance: &[ProvenanceRef],
        depth: u64,
    ) -> Option<NestedFrame<'_>> {
        if transition.words.as_ref().is_some_and(Vec::is_empty) {
            return None;
        }
        let source_condition =
            self.conditional_source_alternatives(builder, &transition, provenance, depth);
        let enters_foreign_realm = builder.is_host_realm()
            && transition
                .realm
                .as_ref()
                .is_some_and(|realm| !realm.is_host());
        if enters_foreign_realm && transition.inherit_environment == EnvironmentInheritance::Inherit
        {
            transition.inherit_environment = EnvironmentInheritance::Isolated;
        }
        let (environment, environment_nodes, environment_unsets, environment_concealed) =
            self.inherited_environment(&transition);
        let source_cwd = transition
            .source_cwd
            .take()
            .unwrap_or_else(|| self.current_source_cwd());
        let runtime_cwd = transition
            .runtime_cwd
            .take()
            .unwrap_or_else(|| self.current_runtime_cwd());
        let cwd_node = if transition.words.is_some() {
            self.current_cwd_node()
        } else {
            transition.cwd_node
        };
        let source_value_producers = std::mem::take(&mut transition.source_value_producers);
        let source_value_source = match &transition.subject {
            Subject::Shell { source, .. } | Subject::Source { source, .. } => source.clone(),
            _ => String::new(),
        };
        let source_span_offset = transition
            .source_span_offset
            .unwrap_or(builder.current_source_span_offset() as usize);
        let additional_evidence = environment_nodes
            .values()
            .copied()
            .chain(
                transition
                    .argv_provenance
                    .iter()
                    .flatten()
                    .flatten()
                    .copied(),
            )
            .collect::<Vec<_>>();
        let environment_closed = match transition.inherit_environment {
            EnvironmentInheritance::Inherit => self.environment_is_closed(),
            EnvironmentInheritance::Reset => true,
            EnvironmentInheritance::Independent | EnvironmentInheritance::Isolated => false,
        };
        let independent_environment =
            transition.inherit_environment == EnvironmentInheritance::Independent;
        // A shell a language runtime starts is `/bin/sh` unless the call
        // selected another.
        let runtime_shell = transition.runtime_shell.take().or_else(|| {
            (matches!(transition.subject, Subject::Shell { .. })
                && builder.current_execution_is_source())
            .then(|| RuntimeShell::Program("/bin/sh".to_string()))
        });
        let execute_umask = transition.execute_umask_uncertain;
        let js_eval_require_shadowed = transition.js_eval_require_shadowed;
        let file_stdin = transition
            .stdin
            .as_ref()
            .is_some_and(|stdin| !stdin.piped && stdin.file.is_some());
        let resolved = transition.resolve(self, builder, environment);
        if self.record_cycle(builder, &resolved, provenance) {
            return None;
        }
        if let NestedTransitionGuard::Refused = self.guard(builder, &resolved, provenance, depth) {
            return None;
        }
        let origin = resolved.origin.clone();
        let target_realm = resolved.realm.clone();
        let target_mounts = resolved.mounts.clone();
        let (execution, scope) =
            self.record_analyzed(builder, resolved, provenance, &additional_evidence)?;
        if let Some(require_shadowed) = js_eval_require_shadowed {
            builder.record_js_evaluation(execution, require_shadowed);
        }
        if let Some(shell) = runtime_shell {
            builder.record_runtime_shell(execution, shell);
        }
        if file_stdin {
            builder.record_file_stdin(execution);
        }
        let source_read_conditions = source_condition.as_ref().map(|(assumptions, _)| {
            builder.enter_source_read_conditions(std::slice::from_ref(assumptions))
        });
        let frame = NestedFrame {
            nest: self,
            scope,
            execution,
            depths: self.stack_depths(),
            builder_depths: builder.nested_stack_depths(),
            source_condition: source_condition.is_some(),
            source_read_conditions,
            execute_umask_before: self.execute_umask_uncertain.get(),
            independent_environment_before: self.independent_environment.get(),
        };
        if independent_environment {
            self.independent_environment.set(true);
        }
        if let Some(value) = execute_umask {
            self.execute_umask_uncertain.set(value);
        }
        if let Some((_, condition)) = source_condition {
            builder.push_condition(condition);
        }
        builder.push_execution(execution);
        builder.push_realm(target_realm);
        self.mounts.borrow_mut().push(target_mounts);
        self.environments
            .borrow_mut()
            .push(builder.execution_environment(execution));
        self.environment_nodes.borrow_mut().push(environment_nodes);
        self.environment_closed
            .borrow_mut()
            .push(environment_closed);
        self.environment_unsets
            .borrow_mut()
            .push(environment_unsets);
        self.environment_concealed
            .borrow_mut()
            .push(environment_concealed);
        self.source_value_producers
            .borrow_mut()
            .push(crate::nest::SourceValueFrame {
                source: source_value_source,
                values: source_value_producers,
            });
        self.script_origins.borrow_mut().push(origin);
        self.source_cwds.borrow_mut().push(source_cwd);
        self.runtime_cwds.borrow_mut().push(runtime_cwd);
        self.cwd_nodes.borrow_mut().push(cwd_node);
        builder.push_source_span_offset(
            source_span_offset
                .try_into()
                .expect("source span offset fits u32"),
        );
        Some(frame)
    }
}

fn inferred_kind(subject: &Subject) -> ExecutionEdgeKind {
    match subject {
        Subject::Exec { .. } => ExecutionEdgeKind::Launch,
        Subject::Sql { .. } => ExecutionEdgeKind::DatabaseClient,
        Subject::Shell { .. } => ExecutionEdgeKind::Script,
        Subject::Source { .. } => ExecutionEdgeKind::Interpreter,
        Subject::ToolCall { .. } => ExecutionEdgeKind::ToolModel,
    }
}
