//! Invocation context, input values and bindings supplied to command models.

use std::{cell::RefCell, ops::Deref};

use effinterp_model_schema::EffectSelection;
use effinterp_proto::{AttrValue, ExecutionEdgeKind, Port, ProvenanceRef, ResourceExpr, Subject};

use super::{XargsConsumer, common, utility_dialect};
use crate::builder::{PlanBuilder, SourceAuthorship};
use crate::nest::{Nest, SourceResolution, Transition, word_resource};
use crate::shell::captured_file::CapturedFile;
use crate::word::Word;
use crate::{SourcePurpose, SourceRefusal};

/// A consumer whose operands can be recovered from a producer's printed path names.
#[derive(Clone)]
pub(crate) enum PrintedPathConsumer {
    Xargs(XargsConsumer),
    Tar,
    /// A `while read` loop or a `for` list over a capture that binds each
    /// printed path to its variable in turn. Its body is judged by the
    /// deletes and emptying writes it makes of that item
    /// (`shell::loop_values::state_printed_item_deletes`), so it is passed
    /// what a remover xargs runs is passed. `nul`: `read -d ''` reads names
    /// ended by a NUL. `lines`: each line is one item, as `read -r` takes
    /// it; otherwise blanks cut it, as an unquoted capture's fields are.
    LoopItems {
        nul: bool,
        lines: bool,
        /// `true` for a `while read` loop reading one line or NUL-delimited
        /// record per iteration; `false` for a `for` list over a capture.
        from_read: bool,
    },
}

/// One end of a model's causal binding: a command port or effects selected within the invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelBindingEnd {
    Port(Port),
    Effect {
        operation: String,
        selection: EffectSelection,
    },
}

/// A model-declared causal binding resolved against the effects and ports of one invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelCausalBinding {
    /// Strength of the model's claim about the flow between the binding ends.
    pub assurance: effinterp_proto::CausalAssurance,
    /// Source port or effect selection within the invocation.
    pub from: ModelBindingEnd,
    /// Destination port or effect selection within the invocation.
    pub to: ModelBindingEnd,
}

/// How a producer separates the path names it prints on stdout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrintedPathDelimiter {
    /// One path per line (`\n`-separated: `find -print`, `ls`, `git ls-files`,
    /// `printf '%s\n'`).
    Newline,
    /// NUL-separated (`\0`-separated: `find -print0`, `git diff -z`,
    /// `printf '%s\0'`).
    Nul,
    /// Whitespace-separated on one or more lines (`echo`, `printf '%s '`,
    /// `printf '%s\t'`). Splits under default `xargs` or default shell IFS,
    /// not under line-oriented `-I`, `-d '\n'`, or `while read`.
    Whitespace,
}

/// Printed path names, not bytes read from the named files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PrintedPaths {
    /// Printed names, possibly containing unknown word parts.
    pub paths: Vec<Word>,
    /// How the producer separates printed names.
    pub delimiter: PrintedPathDelimiter,
    /// A possible producer's launch condition. Other output is unknown.
    pub condition: Option<effinterp_proto::Condition>,
    /// The directory whose entry names `paths` are, printed without it, as
    /// `ls DIR` prints them; a consumer names an entry only by joining it
    /// under this directory.
    pub under: Option<String>,
    /// A filter such as `grep` passed on some of the names, possibly none,
    /// so only a command that removes or empties its operands, to which no
    /// operand means nothing done, may take them as its operands.
    pub filtered: bool,
}

/// Stdin value for an invocation, retaining stream origin even with recovered literal bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StdinValue {
    /// Recovered pipe bytes retain the upstream execution as their stream source.
    pub(crate) piped: bool,
    /// The file that supplies stdin, such as a `<` redirection or a `cat` pipe.
    pub(crate) file: Option<StdinFile>,
    /// A pipe whose producer only unpacks files on disk: every transform it
    /// states is a decompression or archive-member extraction of them
    /// (`stream_decode::DECOMPRESSED_FROM`), as `ar p tool.deb data.tar.gz`
    /// is. An unpacking of these bytes reveals what those files hold.
    pub(crate) unpacked_from_files: bool,
    /// The file whose text a here-string's lone `"$(cat FILE)"` supplies.
    /// The stream's bytes stay the here-string's value; only a model that
    /// runs stdin as a script demands FILE's bytes.
    pub(crate) captured_file: Option<Box<CapturedFile>>,
    /// Recovered stream value, which may still contain unknown parts.
    pub word: Word,
    /// Every byte of `word` is literal text of the analyzed subject: a
    /// here-document or here-string it spells out (`Shell::spells_subject`).
    pub(crate) spelled: bool,
    /// Selection of printed path names with their output framing.
    pub(crate) paths: Option<PrintedPaths>,
    /// Provenance nodes for the source of the stdin value.
    pub provenance: Vec<ProvenanceRef>,
}

/// File supplying stdin, with a relative redirect target retained until directory selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StdinFile {
    word: Box<Word>,
    relative_target: Option<String>,
    /// The existing stdin read to which model-derived evidence is added.
    pub(crate) read: Option<StdinFileRead>,
}

impl StdinFile {
    /// Retain the file word and any read evidence before directory selection.
    pub(crate) fn new(word: Box<Word>, read: Option<StdinFileRead>) -> Self {
        Self {
            word,
            relative_target: None,
            read,
        }
    }

    /// Retain a static redirect target until its joined cwd is selected.
    pub(crate) fn with_relative_target(mut self, target: Option<String>) -> Self {
        self.relative_target = target;
        self
    }

    /// Resolve the redirect using the same directory as the process that reads it.
    pub(crate) fn select_directory(&mut self, directory: &ResourceExpr) {
        if let Some(target) = self.relative_target.take()
            && let ResourceExpr::Concrete {
                identity: effinterp_proto::ResourceIdentity::FsPath { path },
            } = crate::paths::resolve_fs_path_with_cwd(&target, Some(directory.clone()))
        {
            *self.word = Word::literal(path);
        }
    }
}

impl Deref for StdinFile {
    type Target = Word;

    fn deref(&self) -> &Word {
        &self.word
    }
}

/// Evidence a program derives from the single file that supplies its stdin.
/// The shell adds it to the existing read, after applying its redirections.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct StdinFileRead {
    /// Index of the upstream file read when stdin comes from a pipe.
    pub(crate) pipe_source: Option<u32>,
    /// Effect attributes collected by the model for the existing read.
    pub(crate) evidence: RefCell<Vec<(String, AttrValue)>>,
}

impl StdinValue {
    /// Construct piped stdin with a known path selection but unknown raw bytes.
    pub(crate) fn piped_paths(paths: PrintedPaths, provenance: ProvenanceRef) -> Self {
        Self {
            spelled: false,
            captured_file: None,
            piped: true,
            file: None,
            unpacked_from_files: false,
            word: Word::new(vec![crate::word::WordPart::Unknown]),
            paths: Some(paths),
            provenance: vec![provenance],
        }
    }

    /// The script bytes this stream supplies to a client that runs stdin as
    /// a script, recovered in one order for every such client: the stream's
    /// literal value, then a here-string's captured file, then the file
    /// redirected to stdin, which `open_file` reads as that client resolves a
    /// script path (`InvocationCtx::stdin_source` for a model,
    /// `source /dev/stdin` for the shell).
    pub(crate) fn script_text(
        &self,
        nest: &Nest,
        builder: &mut PlanBuilder,
        open_file: impl FnOnce(&mut PlanBuilder, &Word) -> Option<(String, SourceAuthorship)>,
    ) -> Option<(String, SourceAuthorship)> {
        if let Some(source) = self.word.as_literal() {
            return Some((source.to_string(), self.spelled.into()));
        }
        if let Some(captured) = &self.captured_file {
            return captured.script_text(nest, builder);
        }
        open_file(builder, self.file.as_ref()?)
    }
}

/// Invocation context a model sees when applied to a command. `scope` is the
/// provenance node establishing where this invocation came from (a nested
/// invocation node), or None at the top level; argument nodes must carry it
/// as an antecedent so argv indices stay attributable to their subject.
pub struct InvocationCtx<'a> {
    /// Expanded argv, with the executable in its first position.
    pub argv: &'a [Word],
    /// Stdin supplied by the caller, including any source evidence.
    pub stdin: Option<&'a StdinValue>,
    /// Sources for each shell-expanded argv position. Nested wrappers retain
    /// the matching slice so one operand never inherits a sibling's source.
    pub(crate) argv_provenance: Option<&'a [Vec<ProvenanceRef>]>,
    /// Concrete process working directory, when known.
    pub cwd: Option<&'a str>,
    /// Working directory resource, including unresolved directory identities.
    pub(crate) cwd_resource: Option<ResourceExpr>,
    /// Repository-relative base for resolving a launched source. The empty
    /// string is the repository root; None means the cwd is unknown.
    pub runtime_cwd: Option<&'a str>,
    /// Nested invocation provenance; absent at the top level.
    pub scope: Option<ProvenanceRef>,
    /// Provenance of the selected working directory.
    pub(crate) cwd_node: Option<ProvenanceRef>,
    /// Shared source resolution and execution budget.
    pub(crate) nest: &'a Nest<'a>,
    /// Current execution nesting depth against the shared limit.
    pub(crate) depth: u64,
    /// Model IDs active in this execution, outermost first.
    pub(crate) model_stack: Vec<&'static str>,
}

/// Parent prefix of a slash-separated source path, empty when there is no prefix.
pub(crate) fn source_parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

impl<'a> InvocationCtx<'a> {
    /// Whether the argument's value provenance establishes a request-supplied computation.
    pub(crate) fn literal_request_argument(&self, builder: &PlanBuilder, index: u32) -> bool {
        self.argv_provenance
            .and_then(|arguments| arguments.get(index as usize))
            .is_some_and(|nodes| builder.request_computation(nodes).is_some())
    }

    /// Known literal stdin bytes without resolving any backing file.
    pub fn stdin_literal(&self) -> Option<&str> {
        self.stdin?.word.as_literal()
    }

    /// The script bytes stdin supplies (`StdinValue::script_text`), with a
    /// redirected file resolved as a script operand.
    pub(crate) fn stdin_source(&self, builder: &mut PlanBuilder) -> Option<String> {
        self.stdin_source_with_origin(builder)
            .map(|(source, _)| source)
    }

    /// Script bytes from stdin paired with their source authorship.
    pub(crate) fn stdin_source_with_origin(
        &self,
        builder: &mut PlanBuilder,
    ) -> Option<(String, SourceAuthorship)> {
        self.stdin?
            .script_text(self.nest, builder, |builder, file| {
                let path = self.script_operand_path(file)?;
                match self.resolve_source_operand(builder, &path, SourcePurpose::InvocationInput) {
                    SourceResolution::Source { source, origin } => {
                        Some((source, self.nest.source_authorship(&origin)))
                    }
                    _ => None,
                }
            })
    }

    /// What the launching shell holds open on the descriptor a `/dev/fd/N`
    /// operand names: a here-string's text, or what a `<(...)` operand's
    /// command writes, with text the shell supplies as unknown parts.
    pub(crate) fn descriptor_content(&self, operand: &Word) -> Option<Word> {
        self.nest.budget.descriptor_content(operand)
    }

    /// The text of the operand at `index` when the launching shell spelled it
    /// as a lone quoted `"$(cat FILE)"`: FILE's bytes when the shell expanded
    /// the operand, demanded only by a model that runs the operand as code or
    /// opens it as a script.
    pub(crate) fn captured_operand_text(
        &self,
        builder: &mut PlanBuilder,
        index: usize,
    ) -> Option<String> {
        self.nest
            .budget
            .captured_operand(self.argv, index)?
            .text(self.nest, builder)
    }

    /// The path a script operand names: its literal text, or the spelling of
    /// an allocated descriptor (`<(...)`) whose bytes the shell supplied.
    pub(crate) fn script_operand_path(&self, operand: &Word) -> Option<String> {
        operand
            .as_literal()
            .map(str::to_owned)
            .or_else(|| self.nest.budget.descriptor_operand_path(operand))
    }

    /// The same invocation context without stdin supplied to the model.
    pub(crate) fn without_stdin(&self) -> InvocationCtx<'a> {
        InvocationCtx {
            argv: self.argv,
            stdin: None,
            argv_provenance: self.argv_provenance,
            cwd: self.cwd,
            cwd_resource: self.cwd_resource.clone(),
            runtime_cwd: self.runtime_cwd,
            scope: self.scope,
            cwd_node: self.cwd_node,
            nest: self.nest,
            depth: self.depth,
            model_stack: self.model_stack.clone(),
        }
    }

    /// The tool dialect this invocation runs under (`Nest::os_dialect`).
    pub(crate) fn os_dialect(&self, builder: &PlanBuilder) -> effinterp_proto::OsDialect {
        self.nest.os_dialect(builder)
    }

    /// Whether this invocation runs the Windows tool whose program file is
    /// `program_file` (such as `shutdown.exe`) rather than a Unix namesake:
    /// on a Windows host every shell, Git Bash included, finds the System32
    /// tool, and with no host context a Windows working directory or a launch
    /// resolved to that file says the same. A Linux or macOS host runs its own.
    pub(crate) fn runs_windows_tool(&self, builder: &PlanBuilder, program_file: &str) -> bool {
        match self.os_dialect(builder) {
            effinterp_proto::OsDialect::Windows => true,
            effinterp_proto::OsDialect::Unknown => {
                self.nest.path_platform == effinterp_proto::PathPlatform::Windows
                    || builder.certified_executable.as_deref().is_some_and(|path| {
                        let path = path.to_ascii_lowercase();
                        path.rsplit(['\\', '/']).next() == Some(program_file)
                    })
            }
            effinterp_proto::OsDialect::Linux | effinterp_proto::OsDialect::Macos => false,
        }
    }

    /// Homebrew's explicit GNU names select a utility parser independently
    /// of the host's filesystem and process conventions.
    pub(crate) fn utility_dialect(&self, builder: &PlanBuilder) -> effinterp_proto::OsDialect {
        utility_dialect(self.argv, self.os_dialect(builder))
    }

    /// Whether nested shells must preserve overrides of supplied host environment values.
    pub(crate) fn tracks_host_context_environment(&self) -> bool {
        self.nest.tracks_host_context_environment()
    }

    /// Resolve an effective environment value before consulting host context.
    pub(crate) fn host_env(&self, name: &str) -> Option<ResourceExpr> {
        self.environment_value(name)
    }

    /// The exact effective environment value visible to this invocation.
    pub(crate) fn environment_value(&self, name: &str) -> Option<ResourceExpr> {
        self.nest.environment_value(name)
    }

    /// Invocation scope followed by this argument's recorded provenance.
    pub(crate) fn arg_antecedents(&self, index: u32) -> Vec<ProvenanceRef> {
        let mut antecedents = self.scope.iter().copied().collect::<Vec<_>>();
        if let Some(provenance) = self
            .argv_provenance
            .and_then(|provenance| provenance.get(index as usize))
        {
            antecedents.extend(provenance);
        }
        antecedents
    }

    /// The provenance a wrapper hands the command it runs, one entry per
    /// forwarded argument in `range`. See `argv_provenance_at`.
    pub(crate) fn argv_provenance_range(
        &self,
        builder: &mut PlanBuilder,
        range: std::ops::Range<usize>,
    ) -> Vec<Vec<ProvenanceRef>> {
        range
            .map(|index| self.argv_provenance_at(builder, index))
            .collect()
    }

    /// The provenance of a word this invocation forwards to a command it
    /// runs: the word's own antecedents and this invocation's argument node.
    /// The argument node lets the shell trace a word it supplied (`timeout 5
    /// sh -c "$(...)"`) to the wrapped command's use of it.
    pub(crate) fn argv_provenance_at(
        &self,
        builder: &mut PlanBuilder,
        index: usize,
    ) -> Vec<ProvenanceRef> {
        let mut provenance = self
            .argv_provenance
            .and_then(|provenance| provenance.get(index))
            .cloned()
            .unwrap_or_default();
        provenance.push(common::arg_node(builder, self, index as u32));
        provenance.extend(self.nest.budget.argv_request_computation(self.argv, index));
        provenance
    }

    /// Resolve a filesystem word against the invocation's cwd resource and path platform.
    pub fn resolve_fs_word(&self, word: &Word) -> ResourceExpr {
        crate::paths::resolve_fs_word_with_cwd_on_platform(
            word,
            self.cwd_resource.clone(),
            self.nest.path_platform,
        )
    }

    /// The invocation's working directory as a possibly unresolved resource.
    pub fn cwd_resource(&self) -> Option<ResourceExpr> {
        self.cwd_resource.clone()
    }

    /// Resolve a filesystem content path, retaining a bound shell path identity if available.
    pub(crate) fn resolve_fs_content_word(&self, word: &Word) -> ResourceExpr {
        crate::paths::bound_shell_path(word, self.cwd_resource.as_ref())
            .unwrap_or_else(|| self.resolve_fs_word(word))
    }

    /// Request source bytes for a path already selected for this invocation.
    pub(crate) fn resolve_source_file(
        &self,
        builder: &mut PlanBuilder,
        path: &str,
        purpose: SourcePurpose,
    ) -> SourceResolution {
        self.nest.resolve_source_file(
            builder,
            path,
            purpose,
            self.argv[0]
                .as_literal()
                .expect("modeled invocation has a literal executable"),
        )
    }

    /// Sibling paths supplied by the source resolver while source observation is available.
    pub(crate) fn source_siblings(&self, path: &str) -> Option<Vec<String>> {
        self.nest.source_siblings(path)
    }

    /// The host or repository path from which an executable can be observed.
    pub(crate) fn executable_source_location(
        &self,
        builder: &PlanBuilder,
        spec: &str,
    ) -> Option<(crate::SourceNamespace, String)> {
        let location = crate::paths::join_source_path(self.executable_cwd(builder), spec)?;
        if builder.is_host_realm() {
            Some(location)
        } else {
            self.nest.mounted_source_location(builder, &location.1)
        }
    }

    fn executable_cwd(&self, builder: &PlanBuilder) -> Option<&str> {
        if builder.is_host_realm() {
            self.runtime_cwd
        } else {
            // The source stack may carry the caller's cwd into this realm.
            // Only a known directory in the launched process anchors a path.
            self.cwd.filter(|cwd| cwd.starts_with('/'))
        }
    }

    /// Analyze each known file an interpreter's script operand can select.
    /// The caller retains the operand's spelling for argv and flow evidence.
    pub(crate) fn for_launched_script_source(
        &self,
        builder: &mut PlanBuilder,
        path: Option<&str>,
        mut analyze: impl FnMut(&mut PlanBuilder, SourceResolution),
    ) {
        let Some(path) = path else {
            analyze(builder, SourceResolution::Unavailable);
            return;
        };
        let mut visit = |builder: &mut PlanBuilder, target: &str| {
            let resolution =
                self.resolve_source_operand(builder, target, SourcePurpose::LaunchedScript);
            analyze(builder, resolution);
        };
        if let Some((crate::SourceNamespace::Host, absolute)) =
            crate::paths::join_source_path(self.runtime_cwd, path)
            && let Some(alternatives) = builder.created_source_alternatives(&absolute)
        {
            builder.for_created_source_target(&absolute, &alternatives, |builder, target| {
                visit(builder, target.unwrap_or(path));
            });
        } else {
            visit(builder, path);
        }
    }

    /// Select a source operand in the invocation's source namespace before requesting its bytes.
    pub(crate) fn resolve_source_operand(
        &self,
        builder: &mut PlanBuilder,
        path: &str,
        purpose: SourcePurpose,
    ) -> SourceResolution {
        if let Some((origin, source)) = self.nest.current_script.borrow().as_ref()
            && path == origin
            && builder.is_host_realm()
        {
            return SourceResolution::Source {
                origin: origin.clone(),
                source: source.clone(),
            };
        }
        if self.nest.source_resolution_disabled.get() {
            return SourceResolution::Unavailable;
        }
        let base = if purpose == SourcePurpose::LaunchedExecutable {
            self.executable_cwd(builder)
        } else {
            self.runtime_cwd
        };
        let Some((namespace, path)) = crate::paths::join_source_path(base, path) else {
            let mut input = self.nest.source_input(
                builder,
                path,
                purpose,
                effinterp_proto::ExecutionContent::Unobserved {
                    reason: effinterp_proto::ExecutionInputReason::NamespaceDenied,
                },
                self.argv[0]
                    .as_literal()
                    .expect("modeled invocation has a literal executable"),
            );
            input.selected = None;
            input.assurance = effinterp_proto::ExecutionAssurance::Widened;
            self.nest.record_input_boundary(builder, path, input);
            return SourceResolution::Unavailable;
        };
        if !builder.is_host_realm() {
            return self.nest.resolve_source_file(
                builder,
                &path,
                purpose,
                self.argv[0]
                    .as_literal()
                    .expect("modeled invocation has a literal executable"),
            );
        }
        self.nest.resolve_source_selection(
            builder,
            path,
            namespace,
            purpose,
            self.argv[0]
                .as_literal()
                .expect("modeled invocation has a literal executable"),
        )
    }

    /// Load a program operand through the same admission as other invocation
    /// inputs, using an earlier write only when its bytes are established.
    pub(crate) fn resolve_program_file(
        &self,
        builder: &mut PlanBuilder,
        operand: &Word,
        model: ProvenanceRef,
    ) -> Option<(String, bool)> {
        let Some(path) = operand
            .as_literal()
            .filter(|path| !matches!(*path, "" | "-"))
        else {
            unknown_program_file(
                builder,
                model,
                "program file is not a statically recoverable path",
            );
            return None;
        };
        match self.resolve_source_operand(builder, path, SourcePurpose::InvocationInput) {
            SourceResolution::Source { source, origin }
                if !self.nest.source_is_widened(&origin) =>
            {
                Some((source, self.nest.source_authorship(&origin).is_subject()))
            }
            SourceResolution::Unavailable if self.nest.source_resolution_disabled.get() => {
                unknown_program_file(builder, model, "program file observation is unavailable");
                None
            }
            _ => None,
        }
    }

    /// Analyze a nested source subject this invocation spawns — a `sh -c`
    /// script, `python -c` source, `psql -c` SQL, and so on. Bounded by the
    /// shared budget; on saturation the transition becomes an opaque boundary.
    /// `provenance` should explain the transition (typically the model node
    /// and the argument carrying the nested source).
    pub fn nest_subject(
        &self,
        builder: &mut PlanBuilder,
        subject: Subject,
        provenance: &[ProvenanceRef],
    ) {
        self.nest_subject_with_origin(builder, subject, provenance, None);
    }

    /// Nest a source subject at the invocation cwd, optionally recording its authorship.
    pub(crate) fn nest_subject_with_origin(
        &self,
        builder: &mut PlanBuilder,
        subject: Subject,
        provenance: &[ProvenanceRef],
        authorship: Option<SourceAuthorship>,
    ) {
        let source_value_producers = builder.nested_source_value_producers(provenance);
        let transition = Transition::file(subject)
            .source_cwd(self.runtime_cwd)
            .runtime_cwd(self.runtime_cwd)
            .cwd(builder.current_execution_cwd(), self.cwd_node)
            .source_value_producers(source_value_producers);
        self.nest.nest(
            builder,
            if let Some(authorship) = authorship {
                transition.source_authorship(authorship)
            } else {
                transition
            },
            provenance,
            self.depth,
        );
    }

    /// [`Self::nest_subject`] for a subject whose source was resolved from a
    /// file (`php script.php`): the file is recorded as the nested
    /// invocation's origin so effects inside it attribute to that file.
    pub fn nest_file_subject(
        &self,
        builder: &mut PlanBuilder,
        subject: Subject,
        provenance: &[ProvenanceRef],
        origin: String,
    ) {
        let source_cwd = source_parent(&origin).to_string();
        self.nest.nest(
            builder,
            Transition::file(subject)
                .origin(origin)
                .source_cwd(Some(&source_cwd))
                .runtime_cwd(self.runtime_cwd)
                .cwd(builder.current_execution_cwd(), self.cwd_node),
            provenance,
            self.depth,
        );
    }

    /// Nest a script with interpreter flags removed from its launch argv.
    pub(crate) fn nest_script_subject(
        &self,
        builder: &mut PlanBuilder,
        subject: Subject,
        provenance: &[ProvenanceRef],
        origin: String,
        script_index: usize,
    ) {
        let indices = std::iter::once(0).chain(script_index..self.argv.len());
        let argv = indices
            .clone()
            .map(|index| word_resource(&self.argv[index]))
            .collect();
        let mut provenance = provenance.to_vec();
        for index in indices {
            let argument = common::arg_node(builder, self, index as u32);
            if !provenance.contains(&argument) {
                provenance.push(argument);
            }
        }
        let source_cwd = source_parent(&origin).to_string();
        self.nest.nest(
            builder,
            Transition::file(subject)
                .argv(argv)
                .origin(origin)
                .source_cwd(Some(&source_cwd))
                .runtime_cwd(self.runtime_cwd)
                .cwd(builder.current_execution_cwd(), self.cwd_node),
            &provenance,
            self.depth,
        );
    }

    /// Resolve a command's cwd override and the evidence for its runtime namespace.
    pub(crate) fn command_cwd(
        &self,
        builder: &mut PlanBuilder,
        cwd: Option<(u32, &Word)>,
    ) -> (
        Option<String>,
        Option<ResourceExpr>,
        Option<String>,
        Option<ProvenanceRef>,
    ) {
        match cwd {
            Some((index, word)) => {
                let cwd_resource = self.resolve_fs_word(word);
                let cwd = match &cwd_resource {
                    ResourceExpr::Concrete {
                        identity: effinterp_proto::ResourceIdentity::FsPath { path },
                    } => Some(path.clone()),
                    _ => None,
                };
                let runtime_cwd = word.as_literal().and_then(|directory| {
                    (!directory.starts_with('/'))
                        .then(|| {
                            self.runtime_cwd
                                .map(|cwd| crate::paths::join_cwd(cwd, directory))
                        })
                        .flatten()
                });
                let cwd_node = self
                    .tracks_host_context_environment()
                    .then(|| crate::models::common::fs_arg_node(builder, self, index, word));
                (cwd, Some(cwd_resource), runtime_cwd, cwd_node)
            }
            None => (
                self.cwd.map(str::to_string),
                self.cwd_resource.clone(),
                self.runtime_cwd.map(str::to_string),
                self.cwd_node,
            ),
        }
    }

    /// Analyze an argv launch as a nested tool-model execution, forwarding stdin and provenance.
    pub(crate) fn nest_exec(
        &self,
        builder: &mut PlanBuilder,
        words: &[Word],
        cwd: Option<&str>,
        argv_provenance: Option<&[Vec<ProvenanceRef>]>,
        provenance: &[ProvenanceRef],
    ) {
        self.nest.nest(
            builder,
            Transition::exec(words.iter().map(word_resource).collect(), words.to_vec())
                .exec_cwd(cwd)
                .cwd(self.cwd_resource.clone(), self.cwd_node)
                .runtime_cwd(self.runtime_cwd)
                .stdin(self.stdin)
                .argv_provenance(argv_provenance)
                .kind(ExecutionEdgeKind::ToolModel),
            provenance,
            self.depth,
        );
    }

    /// Apply a rewritten command through the catalog without representing it
    /// as another OS process. Delegation still spends the shared execution
    /// budget and is bounded by the active model stack.
    pub(crate) fn delegate_command_model(
        &self,
        builder: &mut PlanBuilder,
        argv: &[Word],
        argv_provenance: Option<&[Vec<ProvenanceRef>]>,
        provenance: &[ProvenanceRef],
    ) {
        self.nest
            .catalog
            .apply_delegated_model(builder, self, argv, argv_provenance, provenance);
    }
}

/// Record an unresolved invocation boundary when a program file cannot be recovered.
pub(crate) fn unknown_program_file(builder: &mut PlanBuilder, model: ProvenanceRef, detail: &str) {
    use effinterp_proto::{Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain};
    builder.boundary(Boundary {
        reason: BoundaryReason::UNRECOVERABLE_SOURCE,
        class: BoundaryClass::Unresolved,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: ["filesystem", "process"].map(Domain::new).into(),
        provenance: vec![model],
        limit: None,
        detail: Some(detail.into()),
    });
}

/// Runs `argv` through its command model inside the current execution, as a
/// language runtime's in-process call to a command dispatcher does. `node` is
/// the call that runs it.
pub(crate) fn apply_in_process_command(
    builder: &mut PlanBuilder,
    nest: &Nest,
    argv: &[Word],
    cwd: Option<&str>,
    runtime_cwd: Option<&str>,
    node: ProvenanceRef,
    depth: u64,
) {
    let ctx = InvocationCtx {
        argv,
        stdin: None,
        argv_provenance: None,
        cwd,
        cwd_resource: builder.current_execution_cwd(),
        runtime_cwd,
        scope: Some(node),
        cwd_node: None,
        nest,
        depth,
        model_stack: Vec::new(),
    };
    ctx.delegate_command_model(builder, argv, None, &[node]);
}

/// Add a typed resolver refusal to the detail of the caller's existing
/// domain boundary. A source limit instead records the engine-wide limit
/// boundary and suppresses the domain boundary for that use site.
pub(crate) fn source_refusal_detail(
    builder: &mut PlanBuilder,
    refusal: SourceRefusal,
    detail: &str,
) -> Option<String> {
    match refusal {
        SourceRefusal::Unavailable(reason) => Some(format!("{detail}: {}", reason.as_str())),
        SourceRefusal::Limit { limit } => {
            builder.note_saturated(limit);
            None
        }
    }
}
