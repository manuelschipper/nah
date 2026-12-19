//! Shell environment state: everything one shell process carries between
//! commands while its script is walked. `ShellEnv` holds the variables,
//! arrays, working directory, descriptors, options and name tables; `VarEntry`
//! and `ArrayValue` are what a variable and an array are known to hold.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

use effinterp_proto::{
    AttrValue, Condition, ConditionAtom, ConditionKind, ConditionOrigin, ProvenanceRef,
    ResourceExpr,
};

use crate::builder::PlanBuilder;
use crate::flow::{Descriptor, FlowRef};
use crate::models::StdinValue;
use crate::shell::lex::{Seg, WordTok};
use crate::word::Word;

use super::eval::variable_binding::variable_declaration::DeclaredValueAttributes;
use super::function_definition::FnEntry;
use super::lex::ShellSpan;
use super::name_tables::{AliasDefinition, FunctionBinding, PathBindings};
use super::observed_producers::{LoopReads, condition_holds, condition_implies};
use super::parse::ShellItem;
use super::positional_arguments::PositionalArguments;
use super::saturation_memos::SaturationMemos;
use super::working_directory::{
    DirectoryChoice, DirectoryOutcomes, DirectoryStack, WorkingDirectory,
};
use super::{CapturedName, Converted, MAX_WALK_DEPTH, Redirects};

#[derive(Clone)]
pub(super) struct BranchValue {
    /// The text a plain expansion reads where this write ran: the assigned
    /// literal, or empty for an `unset`.
    pub(super) value: String,
    /// The write is `unset NAME`: where it ran the name holds no value, so
    /// a set test (`${NAME+...}`, `[ -v NAME ]`) finds it unset.
    pub(super) unset: bool,
    pub(super) condition: Condition,
    /// The branch that selects this local write within its call. The full
    /// condition still controls when the write can reach an execution.
    pub(super) local_branch: Option<Box<ConditionOrigin>>,
    /// Earlier command-chain operands established before this assignment.
    pub(super) held_conditions: Vec<effinterp_proto::Condition>,
    pub(super) span: ShellSpan,
    pub(super) antecedents: Vec<ProvenanceRef>,
    pub(super) producers: Vec<FlowRef>,
}

impl BranchValue {
    /// The single exhaustive branch this write can help cover.
    pub(super) fn exhaustive_arm(&self) -> Option<&ConditionAtom> {
        match &self.condition {
            Condition::Atom { atom }
                if atom.exhaustive && atom.origin.kind == ConditionKind::Branch =>
            {
                Some(atom)
            }
            condition => {
                let origin = self.local_branch.as_deref()?;
                condition
                    .atoms()
                    .into_iter()
                    .find(|atom| &atom.origin == origin)
            }
        }
    }
}

#[derive(Clone)]
pub(super) struct VarEntry {
    /// The scalar value names the variable this binding references.
    pub(super) nameref: bool,
    /// Exact scalar writes under the conditions selecting each value.
    pub(super) branches: Vec<BranchValue>,
    /// Definite literal value; None for symbolic values or assignments that
    /// only run on some paths.
    pub(super) value: Option<String>,
    /// The literal the latest write stored when that write ran only on some
    /// paths, under `producers_condition`. A use where that write certainly
    /// ran reads it (`literal_in_condition`).
    pub(super) conditional_literal: Option<String>,
    /// Literal values this name may hold, including from conditional writes.
    /// Empty when no literal has been seen. An unknown write (env, command
    /// substitution) does not clear this set: the name may still be one of
    /// the known literals on another path.
    pub(super) may: BTreeSet<String>,
    /// A default leaves an unknown runtime override alongside its literal candidates.
    pub(super) unresolved_default_override: bool,
    /// A definite non-literal word, including captured stdout resources
    /// and bounded `for` lists of globs or finite unions.
    pub(super) word: Option<Word>,
    /// A captured value assigned inside a branch is definite only within it.
    pub(super) word_condition: Option<effinterp_proto::Condition>,
    /// The latest symbolic assignment's condition, word, and capture origin.
    /// The joined word above still serves paths that skip the assignment.
    pub(super) conditional_word: Option<Box<(effinterp_proto::Condition, Word, CapturedName)>>,
    /// Fixed-size identity for the value state used by saturated function
    /// memo keys. Compute it on writes so repeated calls do not copy values.
    pub(super) saturation_key: blake3::Hash,
    pub(super) span: ShellSpan,
    /// Lazily created provenance node for the assignment's source span.
    pub(super) node: Option<ProvenanceRef>,
    /// Assignments whose values flowed into this assignment.
    pub(super) antecedents: Vec<ProvenanceRef>,
    /// Pending flow values this binding carries, such as captured output or an
    /// inherited environment value. Any rebinding drops them.
    pub(super) producers: Vec<FlowRef>,
    /// The condition the latest write ran under, when its region runs only
    /// on some paths. A use under that condition observes `producers` alone;
    /// elsewhere the write may not have run, so the use also observes
    /// `earlier_producers`.
    pub(super) producers_condition: Option<effinterp_proto::Condition>,
    /// Producers of the writes before the latest that a path skipping it
    /// still observes, oldest first, each under the condition its write ran
    /// (`None` for a write that certainly ran).
    pub(super) earlier_producers: Vec<(Option<effinterp_proto::Condition>, Vec<FlowRef>)>,
    /// The script assigned this name on every path to here (any write kind),
    /// so an expansion reads the script's value, not the environment's.
    pub(super) script_set: bool,
    /// The script may have assigned this name on at least one path.
    pub(super) script_may_set: bool,
    /// At least one reachable path leaves this parameter unset. This differs
    /// from an empty value for the non-colon parameter-default operators.
    pub(super) may_be_unset: bool,
    /// The value is text the call itself spells, written on every path to
    /// here: an unconditional assignment of a literal word or an
    /// unconditional `unset`. Only such a value establishes that a list
    /// expands to no field (`for x in $X` running no iteration). A value
    /// seeded from the host, a capture, an expansion or any write that may
    /// not have run does not: the agent's shell may hold another one.
    pub(super) spelled_by_call: bool,
    /// How a command substitution established the value it printed.
    pub(super) captured_name: CapturedName,
    /// Conditional writes of a source-visible literal since the last concealed
    /// value on this path, each with the branch condition it ran under. When
    /// these conditions cover every path and expansion recovers their values,
    /// a prior concealed value is unreachable and its concealment no longer applies,
    /// including across nested/`elif` branches and `export` assignments that
    /// `branches` cannot represent. A conditional concealing write empties this,
    /// since the concealed value is reachable again on that path.
    pub(super) transparent_writes: Vec<(effinterp_proto::Condition, String)>,
}

impl VarEntry {
    /// A name the script certainly set to `value` at `span`, with nothing
    /// else known about the write: what an assignment a captured command
    /// makes holds while the capture's value is read.
    pub(super) fn assigned_literal(value: String, span: ShellSpan) -> VarEntry {
        let may = BTreeSet::from([value.clone()]);
        VarEntry {
            nameref: false,
            branches: Vec::new(),
            saturation_key: super::saturation_memos::variable_saturation_key(
                Some(&value),
                &may,
                None,
                false,
                false,
            ),
            value: Some(value),
            may,
            unresolved_default_override: false,
            word: None,
            word_condition: None,
            conditional_word: None,
            conditional_literal: None,
            span,
            node: None,
            antecedents: Vec::new(),
            producers: Vec::new(),
            producers_condition: None,
            earlier_producers: Vec::new(),
            script_set: true,
            script_may_set: true,
            may_be_unset: false,
            spelled_by_call: false,
            captured_name: CapturedName::Visible,
            transparent_writes: Vec::new(),
        }
    }

    /// The literal this name holds where a use runs: its definite value, or
    /// the latest write's literal where that write certainly ran before the
    /// use. `held` names what an `&&` chain established beyond the builder's
    /// condition (`ShellEnv::chain_held`), so `cd DIR && X=1 && use "$X"`
    /// reads `1`.
    pub(super) fn literal_in_condition(
        &self,
        builder: &PlanBuilder,
        held: &[effinterp_proto::Condition],
    ) -> Option<&str> {
        if let Some(value) = &self.value {
            return Some(value);
        }
        let literal = self.conditional_literal.as_deref()?;
        let required = self.producers_condition.as_ref()?;
        condition_holds(builder, held, required).then_some(literal)
    }

    /// What a use of this binding can read: `saturation_key`, whether it may
    /// be unset, and the value its latest write leaves under its condition.
    pub(super) fn binding_key(&self) -> blake3::Hash {
        if self.conditional_literal.is_none()
            && self.conditional_word.is_none()
            && !self.may_be_unset
        {
            return self.saturation_key;
        }
        let mut hash = blake3::Hasher::new();
        hash.update(self.saturation_key.as_bytes());
        hash.update(&[u8::from(self.may_be_unset)]);
        if let Some(literal) = &self.conditional_literal {
            hash.update(&(literal.len() as u64).to_le_bytes());
            hash.update(literal.as_bytes());
            if let Some(condition) = &self.producers_condition {
                hash.update(condition.identity_key().as_bytes());
            }
        }
        if let Some((condition, word, capture)) = self.conditional_word.as_deref() {
            hash.update(condition.identity_key().as_bytes());
            super::saturation_memos::hash_word(&mut hash, word);
            hash.update(&[*capture as u8]);
        }
        hash.finalize()
    }

    pub(super) fn observed_word(
        &self,
        builder: &PlanBuilder,
        held: &[effinterp_proto::Condition],
    ) -> Option<&Word> {
        self.assigned_word(builder, held)
            .map(|(word, _)| word)
            .or_else(|| self.word_in_condition(builder))
    }

    pub(super) fn assigned_word(
        &self,
        builder: &PlanBuilder,
        held: &[effinterp_proto::Condition],
    ) -> Option<(&Word, CapturedName)> {
        let (required, word, capture) = self.conditional_word.as_deref()?;
        condition_holds(builder, held, required).then_some((word, *capture))
    }

    pub(super) fn word_in_condition(&self, builder: &PlanBuilder) -> Option<&Word> {
        if let Some(required) = &self.word_condition
            && !condition_holds(builder, &[], required)
        {
            return None;
        }
        self.word.as_ref()
    }
}

#[derive(Clone)]
pub(super) struct DeferredProcess {
    pub(super) source: String,
    pub(super) span: ShellSpan,
    pub(super) stage: u32,
    pub(super) child: Box<ShellEnv>,
    pub(super) condition: Option<effinterp_proto::Condition>,
    /// The code reads recorded when the body started: every later read runs
    /// beside it (`PlanBuilder::code_reads_rewritten`).
    pub(super) code_reads_from: usize,
    /// The position of the pipeline stage the body is, when it is the
    /// producer of a compound pipeline: it is walked as that stage, so it
    /// meets its own changes in order and only its peers' as racing.
    pub(super) pipeline_stage: Option<usize>,
}

/// A shell array variable's statically-tracked element lists.
#[derive(Clone, PartialEq, Eq)]
pub(super) enum ArrayValue {
    /// The elements are unknown. Their bytes come from these pending flow
    /// values (`read`) when the array was read from one, as `mapfile -u`
    /// reads a process substitution. `file_lines` marks the lines of a file
    /// the command names, as `mapfile < FILE` stores them, which the walk
    /// could not take one by one: a loop over them that runs one as code
    /// fails closed, as one over `$(cat FILE)` does.
    Unknown {
        read: Vec<FlowRef>,
        file_lines: bool,
        /// The zsh prompt registrations appended to an unknown list.
        precmd_tail: Vec<Converted>,
    },
    Definite(Vec<Converted>),
    Alternatives(Vec<Vec<Converted>>),
    /// Element lists the walk knows by value, not by position: an
    /// associative array's entries under their keys, or the elements of an
    /// indexed array a `([i]=v ...)` literal placed. Each list is one
    /// alternative, as in `Alternatives`. A position-based reading (a splice,
    /// a count) finds no candidates here; an element read takes the values
    /// a key may name (`array_expansion.rs`).
    Keyed {
        lists: Vec<Vec<KeyedElement>>,
        /// An associative array, whose subscripts are keys. An indexed
        /// array's entries keep no key.
        associative: bool,
    },
}

/// One entry of an `ArrayValue::Keyed` list, in assignment order: a later
/// entry under the same key replaces an earlier one. `key` is `None` where
/// the walk cannot name the key, and for every element of an indexed array,
/// whose subscripts are arithmetic.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct KeyedElement {
    pub(super) key: Option<String>,
    pub(super) value: Converted,
}

impl ArrayValue {
    pub(super) fn candidates(&self) -> &[Vec<Converted>] {
        match self {
            Self::Unknown { .. } | Self::Keyed { .. } => &[],
            Self::Definite(value) => std::slice::from_ref(value),
            Self::Alternatives(values) => values,
        }
    }

    pub(super) fn definite(&self) -> Option<&Vec<Converted>> {
        match self {
            Self::Definite(value) => Some(value),
            Self::Unknown { .. } | Self::Alternatives(_) | Self::Keyed { .. } => None,
        }
    }

    pub(super) fn into_candidates(self) -> Vec<Vec<Converted>> {
        match self {
            Self::Unknown { .. } | Self::Keyed { .. } => Vec::new(),
            Self::Definite(value) => vec![value],
            Self::Alternatives(values) => values,
        }
    }

    /// The pending flow values any element's bytes may come from.
    pub(super) fn producers(&self) -> Vec<FlowRef> {
        match self {
            Self::Unknown { read, .. } => read.clone(),
            Self::Definite(_) | Self::Alternatives(_) | Self::Keyed { .. } => self
                .element_values()
                .flat_map(|element| element.producers.iter().cloned())
                .collect(),
        }
    }

    /// Every element value any of the array's lists holds, in no
    /// established order; none for an unknown array.
    pub(super) fn element_values(&self) -> Box<dyn Iterator<Item = &Converted> + '_> {
        match self {
            Self::Keyed { lists, .. } => Box::new(lists.iter().flatten().map(|entry| &entry.value)),
            _ => Box::new(self.candidates().iter().flatten()),
        }
    }
}

/// A socket bound to a descriptor: its resource, request attributes, and provenance.
type SocketFd = (
    ResourceExpr,
    BTreeMap<String, AttrValue>,
    Vec<ProvenanceRef>,
);

/// Values written into a file, and the conditions under which those bytes
/// were replaced. Modeled outputs require a modeled reader to expose them.
pub(super) struct FiledValue {
    pub(super) write: u32,
    pub(super) values: Vec<FlowRef>,
    pub(super) replaced_when: Vec<Vec<effinterp_proto::Condition>>,
    pub(super) modeled: bool,
}

/// One function call's scope: the caller bindings of the names it declared
/// local, and where the call itself may not run.
#[derive(Clone, Default)]
pub(super) struct LocalFrame {
    pub(super) bindings: HashMap<String, CallerBinding>,
    /// Conditions before the call do not select between its local writes.
    pub(super) condition_depth: usize,
    /// For a call that may not run, the `ShellEnv::conditional_regions` its
    /// body starts in (`None` for a call that runs where it is reached).
    /// Such a body is walked as conditional throughout, so only a region
    /// entered past this count means a declaration in it may not run once
    /// the call does (`ShellEnv::may_skip_in_call`).
    pub(super) conditional_call_regions: Option<u32>,
}

/// What a name held in the caller before a function call declared it local:
/// its scalar, its array, and whether it was readonly (zsh lets a local
/// shadow a readonly name; bash refuses the declaration). The call's return
/// puts all three back (`Shell::restore_caller_bindings`).
#[derive(Clone)]
pub(super) struct CallerBinding {
    pub(super) scalar: Option<VarEntry>,
    pub(super) array: Option<ArrayValue>,
    pub(super) readonly: ReadonlyState,
    /// The declaration certainly ran. Where it may not have, the body's
    /// writes may have gone to the caller's variable, so the return joins
    /// them with this binding instead of replacing them.
    pub(super) certain: bool,
}

/// Whether the shell refuses an assignment to a name: never, always
/// (`ShellEnv::readonly`), or on some paths (`ShellEnv::readonly_unsure`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ReadonlyState {
    Writable,
    MaybeReadonly,
    Readonly,
}

/// The bytes written to each channel so far, and whether the subject spells
/// out every one of them (`StdinValue::spelled`); `None` once they are unknown.
type ChannelBytes = Rc<RefCell<BTreeMap<u32, Option<(Word, bool)>>>>;

#[derive(Clone)]
pub(super) struct ShellEnv {
    pub(super) execute_umask_uncertain: bool,
    pub(super) stdout_consumed: bool,
    /// The producers each name's uses observed during a pass over a loop
    /// body, shared with the child shells the body starts. `walk_loop` reads
    /// it to tell whether a value the body stored reaches an earlier use on
    /// the next iteration.
    pub(super) loop_reads: Option<LoopReads>,
    /// Walking a further pass over a loop body, where a nested loop gets no
    /// further pass of its own.
    pub(super) loop_carry_pass: bool,
    /// What each enclosing loop's next iteration starts with where a
    /// `continue` begins it: the producers each name holds at the `continue`
    /// commands walked so far. `walk_loop` collects them for a body whose
    /// every other path leaves the loop.
    pub(super) loop_continues: Vec<LoopReads>,
    /// An arm that can return, break or continue may skip its assignments,
    /// so its literals cannot prove an exhaustive overwrite.
    pub(super) exhaustive_branch_writes: bool,
    /// The run conditions of the earlier `&&` operands that certainly ran and
    /// succeeded before the operand being walked.
    pub(super) chain_held: Vec<effinterp_proto::Condition>,
    /// The condition the operand being walked runs under, and the simpler one
    /// its writes are stated under: after `A && B`, an `||` operand runs at
    /// least whenever `A` failed.
    pub(super) chain_alias: Option<Box<(effinterp_proto::Condition, effinterp_proto::Condition)>>,
    /// The output values the stages of a command substitution pass into its
    /// capture, collected for the word the substitution expands to.
    pub(super) captured_values: Option<Rc<RefCell<Vec<FlowRef>>>>,
    /// Values staged commands wrote to files, shared with child shells.
    pub(super) filed_values: Rc<RefCell<Vec<FiledValue>>>,
    /// The operand values a builtin wrote into a command substitution, which
    /// the captured word now carries (`t=$(echo "$TOKEN")`).
    pub(super) captured_operands: Rc<RefCell<BTreeSet<FlowRef>>>,
    pub(super) vars: HashMap<String, VarEntry>,
    pub(super) arrays: HashMap<String, ArrayValue>,
    /// Names inherited by launched commands while host context is supplied.
    /// Host-context and transition entries begin exported; shell assignments
    /// preserve the current flag.
    pub(super) exported: BTreeSet<String>,
    /// Exported names whose export attribute holds only under a condition:
    /// an `export` that may not have run. A launch where the condition holds
    /// inherits the value; elsewhere the name may be absent. A name exported
    /// on every path has no entry.
    pub(super) export_conditions: HashMap<String, effinterp_proto::Condition>,
    /// Names removed from the inherited environment. They must shadow the
    /// root host context when another host shell is launched.
    pub(super) unexported: BTreeSet<String>,
    /// Names `readonly` (or a declaration's `-r`) fixed: a later scalar,
    /// element or whole-array assignment, or `unset`, leaves them as they
    /// are. A function-scoped `-r` holds until the call returns
    /// (`CallerBinding::readonly`).
    pub(super) readonly: BTreeSet<String>,
    /// Names a `readonly` or `-r` that may not have run fixed, and readonly
    /// names a zsh local that may not have run shadows: the shell may refuse
    /// a later assignment, so one joins the value the name held instead of
    /// replacing it. Never also in `readonly`.
    pub(super) readonly_unsure: BTreeSet<String>,
    /// The attributes other than export a declaration gave each name, by
    /// option letter (`readonly NAME` and `declare -r NAME` give `r`, `local
    /// -i NAME` gives `i`). A listing filtered by attribute (`declare -r`,
    /// `readonly -p`) prints the names bearing one it asks for and no other:
    /// a shell inherits no such attribute, so a variable from its
    /// environment has none.
    pub(super) attributed: BTreeMap<String, BTreeSet<char>>,
    /// Attributes `declare` gave a variable, which later assignments apply.
    pub(super) value_attributes: HashMap<String, DeclaredValueAttributes>,
    /// Per active function call, the caller's attributes of each name the
    /// call declared function-scoped, restored when the call returns.
    pub(super) attribute_frames: Vec<HashMap<String, Option<DeclaredValueAttributes>>>,
    /// Functions `readonly -f` or `declare -fr` fixed: a later definition of
    /// the name fails and leaves the fixed body in place.
    pub(super) readonly_functions: BTreeSet<String>,
    /// `hash -p PATH NAME` bindings. Assigning PATH clears them, and a
    /// builtin of the same name still runs first unless it is disabled.
    pub(super) hashed: HashMap<String, String>,
    /// Names whose latest `hash -p` or `alias` binding ran under a guard or
    /// condition, so it may not have been made.
    pub(super) uncertain_bindings: BTreeSet<String>,
    /// Builtins turned off with `enable -n`, so their name resolves to an
    /// external command instead.
    pub(super) disabled_builtins: BTreeSet<String>,
    /// `alias NAME=TEXT` definitions, with the offset each definition ends
    /// at: bash expands an alias only in source it reads afterwards.
    pub(super) aliases: HashMap<String, AliasDefinition>,
    /// Names `alias` bound to text Nah could not read, and whether a
    /// definition's name was itself unreadable, so it may bind any name.
    pub(super) unread_aliases: BTreeSet<String>,
    pub(super) unread_alias_names: bool,
    /// The shell evaluated unread code, which may have changed its bindings.
    /// Names the call never assigned can no longer use their initial values.
    pub(super) unread_source: bool,
    /// Functions defined when unread code ran, which that code may have
    /// redefined; a later definition of the name takes it out again.
    pub(super) functions_unread_code_may_redefine: BTreeSet<String>,
    /// A word the current command expands holds `${NAME:?}` or `${NAME?}`
    /// of a name established unset (`Shell::expansion_established_to_fail`),
    /// so bash reports the error and runs nothing of the command.
    pub(super) failed_expansion: bool,
    /// Whether this shell expands aliases: POSIX shells always do, bash only
    /// in POSIX mode or after `shopt -s expand_aliases`.
    pub(super) expand_aliases: bool,
    /// The shell is established to be bash, the only one whose `shopt` can
    /// turn alias expansion off.
    pub(super) bash: bool,
    /// Names whose alias, `hash -p` or function binding differs between the
    /// paths of an earlier branch. A command of such a name runs once per
    /// path; the plain tables hold the last path's binding.
    pub(super) alias_alternatives: HashMap<String, PathBindings<Option<AliasDefinition>>>,
    pub(super) hash_alternatives: HashMap<String, PathBindings<Option<String>>>,
    pub(super) function_alternatives: HashMap<String, PathBindings<FunctionBinding>>,
    /// `nocaseglob` and `dotglob` may be on: set by `shopt -s`, by the
    /// launching shell, or by an option Nah cannot read. Pathname expansion
    /// then also matches other-case and hidden names
    /// (`Shell::glob_under_options`).
    pub(super) nocaseglob: bool,
    /// Established ASCII-only glob ranges; an unknown Bash build or option
    /// state leaves locale-dependent ranges possible.
    pub(super) glob_ascii_ranges: bool,
    pub(super) dotglob: bool,
    /// `nocasematch` may be on: `case` and `[[` then match a pattern or
    /// string without case, so a literal one no longer pins what its subject
    /// holds (`narrow_variable_on_match`).
    pub(super) nocasematch: bool,
    /// `nullglob` and `failglob` may be on. A pattern that matches nothing
    /// then does not stay the word as written: it is removed, or the
    /// command fails.
    pub(super) nullglob: bool,
    pub(super) failglob: bool,
    /// The shell reading shared by nested lists inside one dialect arm.
    pub(super) for_list_shell: effinterp_proto::CommandShell,
    /// Options that change how zsh expands parameters in a loop list.
    /// `None` means a conditional or computed setting left both readings possible.
    pub(super) zsh_word_split: Option<bool>,
    pub(super) zsh_glob_subst: Option<bool>,
    /// The states bash's `source NAME` search may be in: POSIX mode and
    /// `sourcepath`, from the launching bash's options or `SHELLOPTS` and
    /// the script's `set -o posix` and `shopt sourcepath`.
    pub(super) bash_source_search: crate::shell::eval::source_search::BashSourceSearch,
    /// `shopt -s lastpipe`, which runs a pipeline's final stage in the
    /// current shell instead of a subshell, so what it binds persists.
    pub(super) lastpipe: bool,
    /// Job control keeps the last pipeline stage in a subshell.
    pub(super) job_control: bool,
    pub(super) noclobber: bool,
    /// Names unset in this shell. Unlike unexported names, these cannot
    /// provide the current shell's tilde expansion.
    pub(super) unset: BTreeSet<String>,
    /// Unset names the shell may have set at startup from values it could not
    /// read: they still expand as unset, but a test of whether they are set
    /// (`${NAME:+word}`) has no known answer.
    pub(super) startup_may_set: BTreeSet<String>,
    /// The shell operation that removed each name from the process environment.
    pub(super) unexported_nodes: BTreeMap<String, ProvenanceRef>,
    /// Whether the script ran a builtin that may leave a runtime home
    /// selector with a value this walk does not model
    /// (`eval::may_change_runtime_home`, or an array assignment to one).
    /// Every later launch states every selector unresolved.
    pub(super) runtime_homes_unknown: bool,
    /// Positional arguments of the shell or function being walked. None when
    /// the launch supplied no argument facts or a symbolic `set` lost them.
    pub(super) positional: Option<PositionalArguments>,
    /// `set` changes this shell-wide flag; function and source calls reset it.
    /// None means a conditional call may have reset it.
    pub(super) positional_set_changed: Option<bool>,
    /// Nested source discards restore different argument stacks across Bash versions.
    pub(super) positional_discard_revision: usize,
    /// `$0` of a `sh -c CODE ARG0 ...` shell; None when unknown.
    pub(super) argv0: Option<Rc<Converted>>,
    pub(super) script_source: Option<String>,
    pub(super) source_condition: Option<effinterp_proto::Condition>,
    /// Environment variables already reported read and the value producer for
    /// later expansions of each name.
    pub(super) reads: BTreeMap<String, FlowRef>,
    pub(super) cwd: Option<String>,
    pub(super) cwd_resource: Option<ResourceExpr>,
    /// The cwd carries a captured stdout resource through directory changes.
    pub(super) captured_cwd: bool,
    /// `set -P` (`set -o physical`) makes every `cd` resolve symlinks.
    pub(super) physical_cd: bool,
    /// Where the last walked list left the current shell on each exit status.
    pub(super) directory_outcomes: Option<Box<DirectoryOutcomes>>,
    /// The control paths that selected each directory in a joined cwd.
    pub(super) directory_choices: Option<Rc<[DirectoryChoice]>>,
    /// Directories carried out by conditional returns to this function's caller.
    pub(super) returned_directory: Option<Box<WorkingDirectory>>,
    /// The `cd` just walked fails: the host shows its target is no
    /// directory, so the command's status is failure.
    pub(super) cd_failed: bool,
    /// Bash may be in POSIX mode: started with `--posix` or `-o posix`, or
    /// `posix` in the inherited `SHELLOPTS`, or `set -o posix` (or an option
    /// word Nah cannot read) since. `POSIXLY_CORRECT` in the environment
    /// turns it on as well; readers check that variable themselves.
    pub(super) posix_mode: bool,
    /// Saved working directories below the current directory, with `~1` first.
    pub(super) dir_stack: DirectoryStack,
    /// `set -a` (`set -o allexport`) exports every variable bound from then
    /// on, as `set -a; . ./.env; set +a` loads a file for the programs that
    /// follow.
    pub(super) allexport: bool,
    /// `set -x` traces expanded commands and assignments to standard error.
    pub(super) xtrace: bool,
    /// Something set earlier may read back a variable bound later: `set -x`
    /// or `set -v` reports each command the shell runs, or each line it
    /// reads, on standard error; a trap's action runs after later commands,
    /// with their variables; and `PS4` is expanded before each traced
    /// command. Turning any of them off again is not followed.
    pub(super) observes_later_bindings: bool,
    /// A `cd` set `PWD` to the directory it entered, so `$PWD` expands to the
    /// tracked cwd rather than the inherited value.
    pub(super) pwd_is_cwd: bool,
    /// How many components the cwd lies below the last directory a `cd`
    /// entered physically; `None` when no such entry bounds it. A `..` above
    /// that point climbs from the resolved directory, not the lexical parent.
    pub(super) physical_depth: Option<usize>,
    pub(super) cwd_node: Option<ProvenanceRef>,
    pub(super) socket_fds: HashMap<Descriptor, SocketFd>,
    /// Here-document and here-string bytes `exec` keeps open on a descriptor.
    /// Reading that descriptor back reads exactly these bytes.
    pub(super) descriptors: HashMap<Descriptor, Word>,
    pub(super) descriptor_values: Vec<(Word, Descriptor)>,
    /// Original coprocess endpoints close in explicit subshells; saved copies survive.
    pub(super) coprocess_fds: Vec<Descriptor>,
    /// The `if` (its group and end) whose condition the command being walked
    /// is, alone: the `then` arm runs only where that command succeeded.
    pub(super) if_condition: Option<(u32, u32)>,
    pub(super) redirections: Vec<crate::flow::Redirection>,
    pub(super) deferred: Vec<DeferredProcess>,
    pub(super) channel_bytes: ChannelBytes,
    /// The exact resource selection written to each channel so far: `None`
    /// once a second writer, or a writer printing no exact selection, used it.
    pub(super) channel_selections: Rc<RefCell<BTreeMap<u32, Option<u32>>>>,
    /// The `while read` loop that reads each channel's printed paths one by
    /// one, judged by what its body deletes of them once the deferred
    /// process writing the channel is walked (`Shell::finish_deferred`).
    pub(super) channel_item_loops: Rc<RefCell<BTreeMap<u32, super::loop_values::PrintedItemLoop>>>,
    /// The channel this shell's stdout is, when it runs as a deferred process.
    pub(super) stdout_channel: Option<u32>,
    pub(super) stdin: Option<StdinValue>,
    /// The here-document or here-string a compound command's redirections
    /// feed to its body's stdin, with the producers of its bytes.
    pub(super) compound_stdin: Option<(StdinValue, Vec<FlowRef>)>,
    /// The stdin the simple command being dispatched gets from its own
    /// redirections. Boxed: every nested group keeps a `ShellEnv` on the stack, so its size
    /// bounds nesting.
    pub(super) dispatch_stdin: Box<DispatchStdin>,
    /// Repository namespace used to resolve source/include operands.
    pub(super) source_cwd: Option<String>,
    /// Launched shells resolve sources in the runtime namespace. Sourced files
    /// keep their caller's resolution mode even though they are invocation inputs.
    pub(super) source_uses_runtime_cwd: bool,
    /// Repository namespace for the process cwd. The empty string is
    /// repository root; None means the caller cwd has no bounded repo identity.
    pub(super) runtime_cwd: Option<String>,
    /// Whether cwd changes remain statically trackable; the caller base may
    /// still be symbolic.
    pub(super) cwd_known: bool,
    /// Functions defined earlier in this shell. A later call to the name
    /// walks the recorded body; a defined-but-never-called function is silent.
    pub(super) functions: HashMap<String, Rc<FnEntry>>,
    /// Functions whose definitions are inherited by launched Bash processes.
    pub(super) exported_functions: BTreeSet<String>,
    /// The export or inherited environment node for each exported function.
    pub(super) exported_function_nodes: BTreeMap<String, ProvenanceRef>,
    /// Functions explicitly removed from the exported function environment.
    pub(super) unexported_function_nodes: BTreeMap<String, ProvenanceRef>,
    /// Function names currently being walked. Re-entering one is a cycle
    /// and stops so a self-calling wrapper cannot recurse forever.
    pub(super) active: Vec<(String, u32, Rc<Vec<ShellItem>>)>,
    /// Background launches crossed since entering the current shell.
    pub(super) background_depth: u32,
    pub(super) jobs: super::job_values::JobValues,
    pub(super) pid_output: super::job_values::PidOutput,
    /// Writes after the current enclosing construct, seen only by jobs that
    /// can outlive it. Foreground commands still read their ordered inputs.
    pub(super) background_followup: Rc<super::race_probe::LaterWrites>,
    /// A function call's own redirections, opened around its body before it
    /// runs, keyed by the calling command's source and span; the command
    /// takes them back instead of opening them again.
    pub(super) call_redirects: Option<(Rc<str>, ShellSpan, Redirects)>,
    /// The descriptors redirected by the command whose words (or later
    /// redirection targets) are being expanded, which change only that
    /// command's descriptor table; `None` for a `{name}` descriptor the shell
    /// picks at run time.
    pub(super) command_redirects: Vec<Option<u32>>,
    /// `$$` is this shell's own process ID. A subshell keeps its parent's
    /// `$$`, so `/proc/$$/fd/N` there names the parent's descriptor table.
    pub(super) pid_is_own: bool,
    /// Exact status of the most recently evaluated command list.
    pub(super) status: Option<bool>,
    /// A return can end a sourced file, but not an executed entry script.
    pub(super) sourced: bool,
    /// While a sourced file that only assigns variables is walked, the
    /// pending flow value carrying that file's read. Each variable the file
    /// binds takes it as a producer, so a later use of the variable is a use
    /// of the file's bytes.
    pub(super) sourced_assignments: Option<FlowRef>,
    /// One frame per active function call: caller bindings of names declared
    /// local, restored when the call returns.
    pub(super) local_frames: Vec<LocalFrame>,
    /// How many regions that run on some paths only the walk is inside: an
    /// `if` or `case` arm, an `&&`/`||` operand group, or a loop body that
    /// may not run (`Shell::walk_conditional_region`). A statement after a
    /// guard whose arm returns or exits is in none: it runs whenever the
    /// walk goes on past the guard.
    pub(super) conditional_regions: u32,
    /// Function composition after structural saturation retains command
    /// heads without running downstream command models.
    pub(super) function_heads_only: bool,
    /// The current shell environment has already reported one substitution
    /// site reached after execution saturation.
    pub(super) saturated_substitution_recorded: bool,
    /// Shared exact-input memos and work counters for process-head-only
    /// continuation after structural saturation.
    pub(super) saturation_memos: Rc<RefCell<SaturationMemos>>,
    /// Source of this analysis, cloned into each newly recorded function.
    pub(super) script: Rc<str>,
}

/// The stdin a simple command gets from its own redirections, set as it is
/// dispatched.
#[derive(Clone, Default)]
pub(super) struct DispatchStdin {
    /// The producers of the bytes its here-document, here-string or process
    /// substitution feeds; `read` and `mapfile` store them.
    pub(super) producers: Vec<FlowRef>,
    /// Redirection targets converted before dispatch, by target span, which
    /// the command's redirections reuse rather than expand again.
    pub(super) converted_targets: HashMap<(u32, u32), Converted>,
}

impl ShellEnv {
    /// A function body is running: a call this walk entered, including one
    /// walked in a child copy of the shell that keeps no local frame.
    pub(super) fn in_function(&self) -> bool {
        !self.active.is_empty() || !self.local_frames.is_empty()
    }

    /// Whether a command the walk reaches as `conditional` may be skipped
    /// where the running call runs. A call that may not run walks its whole
    /// body as conditional, but a `local` at the top of that body, or after
    /// a guard that returns, still runs whenever the call goes on to it, so
    /// its scope holds the caller's binding on every return.
    pub(super) fn may_skip_in_call(&self, conditional: bool) -> bool {
        conditional
            && self
                .local_frames
                .last()
                .and_then(|frame| frame.conditional_call_regions)
                .is_none_or(|entry| self.conditional_regions > entry)
    }

    /// Whether the shell refuses an assignment to `name`.
    pub(super) fn readonly_state(&self, name: &str) -> ReadonlyState {
        if self.readonly.contains(name) {
            ReadonlyState::Readonly
        } else if self.readonly_unsure.contains(name) {
            ReadonlyState::MaybeReadonly
        } else {
            ReadonlyState::Writable
        }
    }

    /// Records whether the shell refuses an assignment to `name`.
    pub(super) fn set_readonly_state(&mut self, name: &str, state: ReadonlyState) {
        self.readonly.remove(name);
        self.readonly_unsure.remove(name);
        match state {
            ReadonlyState::Writable => {}
            ReadonlyState::MaybeReadonly => {
                self.readonly_unsure.insert(name.to_string());
            }
            ReadonlyState::Readonly => {
                self.readonly.insert(name.to_string());
            }
        }
    }

    /// An unmodeled array mutation loses the element order but can retain
    /// producers of values it may have left in the array.
    pub(super) fn forget_array_elements(&mut self, name: Option<&str>) {
        let forget = |array: &mut ArrayValue| {
            *array = ArrayValue::Unknown {
                read: array.producers(),
                file_lines: matches!(
                    array,
                    ArrayValue::Unknown {
                        file_lines: true,
                        ..
                    }
                ),
                precmd_tail: Vec::new(),
            };
        };
        if let Some(name) = name {
            if let Some(array) = self.arrays.get_mut(name) {
                forget(array);
            }
        } else {
            self.arrays.values_mut().for_each(forget);
        }
    }

    pub(super) fn keeps_last_pipeline_stage(&self) -> bool {
        self.lastpipe && !self.job_control
    }

    /// Record that `name` is exported: on every path when `condition` is
    /// `None`, otherwise only where it holds. A name already exported on
    /// every path stays so, and a second condition widens the first.
    pub(super) fn mark_exported(
        &mut self,
        name: &str,
        condition: Option<effinterp_proto::Condition>,
    ) {
        let everywhere = self.exported.contains(name) && !self.export_conditions.contains_key(name);
        self.exported.insert(name.to_string());
        match condition {
            None => {
                self.export_conditions.remove(name);
            }
            Some(_) if everywhere => {}
            Some(condition) => {
                let held = self
                    .export_conditions
                    .entry(name.to_string())
                    .or_insert_with(|| condition.clone());
                if *held != condition {
                    *held = effinterp_proto::Condition::Widened;
                }
            }
        }
    }

    /// Whether `name`, which the shell exports, is certainly in the
    /// environment of a launch here.
    pub(super) fn export_holds(&self, builder: &PlanBuilder, name: &str) -> bool {
        let Some(required) = self.export_conditions.get(name) else {
            return true;
        };
        effinterp_proto::Condition::compose(
            builder.current_condition().iter().chain(&self.chain_held),
        )
        .is_some_and(|current| condition_implies(&current, required))
    }

    /// A directory change went where the walk cannot name.
    pub(super) fn forget_cwd(&mut self) {
        self.dir_stack = DirectoryStack::unknown();
        self.directory_choices = None;
        self.captured_cwd = false;
        self.cwd_known = false;
        self.cwd = None;
        self.cwd_resource = Some(crate::value::unresolved_resource("filesystem"));
        self.cwd_node = None;
        self.source_cwd = None;
        self.runtime_cwd = None;
        self.physical_depth = None;
    }

    /// Whether `name` may run something other than its builtin on some path:
    /// a function or alias defines it here or on one branch already walked,
    /// or the builtin may be disabled.
    pub(super) fn may_redefine(&self, name: &str) -> bool {
        self.functions.contains_key(name)
            || self.function_alternatives.contains_key(name)
            || self.aliases.contains_key(name)
            || self.alias_alternatives.contains_key(name)
            || self.disabled_builtins.contains(name)
    }

    /// Aliases a nested read (`source`, `eval`, an alias's own text) defined
    /// ended in that read's buffer. The caller's source continues after the
    /// command that started the read, so they take effect from its end.
    pub(super) fn anchor_new_aliases(
        &mut self,
        before: &HashMap<String, AliasDefinition>,
        end: u32,
    ) {
        for (name, definition) in &mut self.aliases {
            if before.get(name) != Some(definition) {
                definition.end = end;
            }
        }
    }

    /// Whether `name` (through namerefs) holds a value the call spelled on
    /// every path to here (`VarEntry::spelled_by_call`).
    pub(super) fn spelled_by_call(&self, name: &str) -> bool {
        self.reference_target(name)
            .and_then(|target| self.vars.get(&target))
            .is_some_and(|entry| entry.script_set && entry.spelled_by_call && entry.value.is_some())
    }

    /// Whether the call itself spells all of `word`'s text: literal parts
    /// and variables holding values it spelled. Only such a word establishes
    /// that a blank argument carries no code (`Word::blank_unestablished`).
    pub(super) fn spells_word_text(&self, word: &WordTok) -> bool {
        word.segs.iter().all(|seg| match seg {
            Seg::Literal { .. } => true,
            Seg::Env { name, .. } => self.spelled_by_call(name),
            _ => false,
        })
    }

    pub(super) fn reference_target(&self, name: &str) -> Option<String> {
        let mut target = name;
        for _ in 0..MAX_WALK_DEPTH {
            match self.vars.get(target) {
                Some(entry) if entry.nameref => target = entry.value.as_deref()?,
                _ => return Some(target.to_string()),
            }
        }
        None
    }

    pub(super) fn capture_stdout(&mut self) {
        self.stdout_consumed = true;
        self.stdout_channel = None;
        // Replay inherited descriptor copies before replacing stdout; stderr
        // and saved descriptors still point to their original destinations.
        self.socket_fds.remove(&Descriptor::Number(1));
        self.redirections.push(crate::flow::Redirection {
            role: crate::flow::RedirRole::Inherited(Descriptor::Number(1)),
            fd: Descriptor::Number(1),
            dup: None,
            both: false,
            read_effect: None,
            write_effect: None,
            alternative_reads: (0, 0),
            alternative_writes: (0, 0),
        });
    }

    pub(super) fn close_coprocess_descriptors(&mut self) {
        self.redirections.extend(
            self.coprocess_fds
                .drain(..)
                .map(|fd| crate::flow::Redirection {
                    role: crate::flow::RedirRole::Dup,
                    fd,
                    dup: Some(crate::flow::DupTarget::Close),
                    both: false,
                    read_effect: None,
                    write_effect: None,
                    alternative_reads: (0, 0),
                    alternative_writes: (0, 0),
                }),
        );
    }

    pub(super) fn detach_probe_state(&mut self) {
        let channels = self.channel_bytes.borrow().clone();
        self.channel_bytes = Rc::new(RefCell::new(channels));
        let selections = self.channel_selections.borrow().clone();
        self.channel_selections = Rc::new(RefCell::new(selections));
        let item_loops = self.channel_item_loops.borrow().clone();
        self.channel_item_loops = Rc::new(RefCell::new(item_loops));
        let memos = self.saturation_memos.borrow().clone();
        self.saturation_memos = Rc::new(RefCell::new(memos));
    }
}

/// Names currently marked script-set, snapshotted before a may-region.
pub(super) fn script_set_names(env: &ShellEnv) -> BTreeSet<String> {
    env.vars
        .iter()
        .filter(|(_, e)| e.script_set)
        .map(|(n, _)| n.clone())
        .collect()
}

/// Drop the script-set mark from names a may-region introduced it on.
pub(super) fn downgrade_script_set(env: &mut ShellEnv, before: &BTreeSet<String>) {
    for (name, entry) in env.vars.iter_mut() {
        if entry.script_set && !before.contains(name) {
            entry.script_set = false;
        }
    }
}
