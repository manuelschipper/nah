//! Shell frontend: interprets a bounded POSIX-ish subset. Each simple
//! command becomes a nested exec invocation analyzed by the shared exec
//! frontend; everything the subset excludes becomes a typed boundary.
//! A straight-line `cd` models its destination when it can enter it. A
//! status test also sees the original directory where the change fails.
//! A host fact reporting a directory alone leaves that failure possible. Effects
//! are `may` unless the script's control flow proves them reached on every
//! successful completion.
//!
//! This file owns the entry points (`analyze_shell`), the interpreter's
//! limits and the word values shared by every walk. The statement walker is
//! `item_walk`, with one module per construct it dispatches to
//! (`pipeline_walk`, `redirected_group_walk`, `conditional_walk`,
//! `loop_values`) and `eval` for one simple command. The state a
//! shell carries is `shell_env`, with `child_shell_env`, `name_tables` and
//! `function_definition`; `referenced_inputs` and `saturation_memos` serve a
//! saturated walk, `disclosed_environment_reads` marks printed environment
//! values, and `launching_shell_options` reads how the shell was started.

mod bash_variable;
mod brace;
mod capture_use;
pub(crate) mod captured_file;
mod child_shell_env;
mod command_definitions;
mod command_order;
mod conditional_walk;
mod control;
mod disclosed_environment_reads;
mod eval;
mod function_definition;
mod item_walk;
mod job_values;
mod jobs;
mod launching_shell_options;
pub(crate) mod lex;
mod locale_matches;
mod loop_values;
mod name_tables;
mod observed_producers;
mod parse;
mod pipeline_walk;
mod positional_arguments;
mod race_probe;
mod redirected_group_walk;
mod referenced_inputs;
mod saturation_memos;
mod shell_env;
mod source_places;
mod working_directory;

pub use capture_use::{ShellCaptureUse, shell_capture_use};
pub use command_definitions::{ShellLeftState, shell_command_rebindings, shell_left_state};
pub use command_order::ShellCommandOrder;
pub(crate) use eval::printed_pattern::{contains_printed_pattern, printed_pattern_script_text};
pub use jobs::{shell_disowned_commands, shell_reported_background_pid};
pub use loop_values::literal_for_body_precedes;
pub use parse::bash_initial_syntax_error;
pub(crate) use race_probe::LaterWrites;
pub use source_places::{ShellSourcePlace, shell_source_places};

/// Prove the decoded ranges are whole data words of visible commands in a
/// pipeline. Each range must belong to an argument of its own stage.
/// A shell launcher or a utility with code-bearing operands needs its own
/// argument model before a decoded value can be treated as data.
pub(crate) fn decoded_shell_arguments(source: &str, decoded: &[std::ops::Range<usize>]) -> bool {
    if decoded.is_empty()
        || !decoded.iter().all(|span| {
            let word = &source[span.clone()];
            !word.is_empty()
                && word
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._/+-,:@=".contains(&byte))
        })
    {
        return false;
    }
    let lexed = lex::lex(source);
    if lexed.error.is_some() {
        return false;
    }
    let Ok(source_end) = source.len().try_into() else {
        return false;
    };
    let items = parse::parse_shell_items(&lexed.toks, source_end);
    let [parse::ShellItem::Pipeline { cmds, .. }] = items.as_slice() else {
        return false;
    };
    let mut remaining = decoded;
    for command in cmds {
        let end = remaining.partition_point(|span| span.start < command.span.end as usize);
        let (ranges, rest) = remaining.split_at(end);
        if !ranges.is_empty() && !decoded_arguments_in_command(command, source, ranges) {
            return false;
        }
        remaining = rest;
    }
    remaining.is_empty()
}

fn decoded_arguments_in_command(
    command: &ShellSimpleCommand,
    source: &str,
    decoded: &[std::ops::Range<usize>],
) -> bool {
    let [head, args @ ..] = command.words.as_slice() else {
        return false;
    };
    if !command.assignments.is_empty() {
        return false;
    }
    let sort_operands = match parse::command_name_text(head).as_deref() {
        Some("sort") => {
            let argv = command
                .words
                .iter()
                .map(|word| {
                    fixed_literal_word_text(word, WordExpansions::COMMAND_WORD).map(Word::literal)
                })
                .collect::<Option<Vec<_>>>();
            let Some(operands) = argv
                .as_deref()
                .and_then(crate::models::coreutils::sort_file_operands)
            else {
                return false;
            };
            Some(operands)
        }
        Some(
            "basename" | "cat" | "cksum" | "cmp" | "dirname" | "du" | "echo" | "head" | "ls"
            | "printf" | "tail" | "wc",
        ) => None,
        _ => return false,
    };
    decoded.iter().all(|decoded| {
        let index = args.partition_point(|arg| arg.span.end as usize <= decoded.start);
        sort_operands
            .as_ref()
            .is_none_or(|operands| operands.binary_search(&((index + 1) as u32)).is_ok())
            && args.get(index).is_some_and(|arg| {
                let start = arg.span.start as usize;
                let end = arg.span.end as usize;
                (start..end) == *decoded
                    || (start + 1..end.saturating_sub(1)) == *decoded
                        && matches!(
                            (source.as_bytes()[start], source.as_bytes()[end - 1]),
                            (b'\'', b'\'') | (b'"', b'"')
                        )
            })
    })
}

/// Split a fully literal command line into argv words using the shell lexer.
/// Returns `None` when any word still contains an expansion or operator.
pub(crate) fn split_literal_words(src: &str) -> Option<Vec<crate::word::Word>> {
    let output = lex::lex(src);
    if output.error.is_some() {
        return None;
    }
    let mut words = Vec::new();
    for tok in output.toks {
        match tok {
            lex::Tok::Word(word) => {
                let mut text = String::new();
                for seg in word.segs {
                    match seg {
                        lex::Seg::Literal { text: piece, .. } => text.push_str(&piece),
                        _ => return None,
                    }
                }
                words.push(crate::word::Word::literal(text));
            }
            lex::Tok::Op(lex::Op::Newline | lex::Op::Semi, _) => {}
            _ => return None,
        }
    }
    Some(words)
}

/// The full span of the earlier command when two spans belong to separate
/// commands in a top-level sequential list of simple commands.
pub fn sequential_shell_command(
    source: &str,
    earlier: effinterp_proto::ByteSpan,
    later: effinterp_proto::ByteSpan,
) -> Option<effinterp_proto::ByteSpan> {
    if earlier.end > later.start {
        return None;
    }
    let lexed = lex::lex(source);
    if lexed.error.is_some() {
        return None;
    }
    let mut first = None;
    let mut second = None;
    for item in parse::parse_shell_items(&lexed.toks, source.len().try_into().ok()?) {
        let parse::ShellItem::Pipeline { cmds, .. } = item else {
            return None;
        };
        let [cmd] = cmds.as_slice() else {
            return None;
        };
        let span = effinterp_proto::ByteSpan {
            start: cmd.span.start,
            end: cmd.span.end,
        };
        let contains =
            |inner: effinterp_proto::ByteSpan| span.start <= inner.start && inner.end <= span.end;
        if contains(earlier) {
            first = Some(span);
        }
        if contains(later) {
            second = Some(span);
        }
    }
    let first = first?;
    (first.end <= second?.start).then_some(first)
}

/// Plain simple commands in the part of a request the effect walker did not
/// enter. Use the shell parser so quoted data, comments, and here-documents
/// are not mistaken for commands. Pipeline stages need their normal flow
/// analysis, not a plain-command screen.
pub fn shell_commands_in_walk_cuts<'a>(
    source: &'a str,
    cuts: &[effinterp_proto::ByteSpan],
) -> Vec<&'a str> {
    fn inside_cut(cuts: &[effinterp_proto::ByteSpan], start: u32, end: u32) -> bool {
        cuts.partition_point(|cut| cut.start <= start)
            .checked_sub(1)
            .is_some_and(|index| end <= cuts[index].end)
    }

    fn collect<'a>(
        source: &'a str,
        cuts: &[effinterp_proto::ByteSpan],
        items: &[parse::ShellItem],
        out: &mut Vec<&'a str>,
    ) {
        use parse::ShellItem;
        for item in items {
            match item {
                ShellItem::Pipeline { cmds, .. } => {
                    if let [cmd] = cmds.as_slice()
                        && inside_cut(cuts, cmd.span.start, cmd.span.end)
                        && cmd.assignments.is_empty()
                        && cmd.redirs.is_empty()
                        && let Some(text) =
                            source.get(cmd.span.start as usize..cmd.span.end as usize)
                    {
                        out.push(text);
                    }
                }
                ShellItem::Group {
                    kind: parse::ShellGroupKind::Unreachable { .. },
                    ..
                } => {}
                ShellItem::Group { items, .. } | ShellItem::For { items, .. } => {
                    collect(source, cuts, items, out);
                }
                ShellItem::Alternatives { arms, .. } => {
                    for arm in arms {
                        collect(source, cuts, arm, out);
                    }
                }
                ShellItem::Function { body, span, .. }
                    if cuts
                        .get(cuts.partition_point(|cut| cut.start <= span.start))
                        .is_some_and(|cut| cut.start < span.end) =>
                {
                    collect(source, cuts, body, out);
                }
                _ => {}
            }
        }
    }
    let mut sorted = cuts.to_vec();
    sorted.sort_unstable();
    let mut merged: Vec<effinterp_proto::ByteSpan> = Vec::new();
    for cut in sorted {
        if let Some(last) = merged.last_mut()
            && cut.start <= last.end
        {
            last.end = last.end.max(cut.end);
        } else {
            merged.push(cut);
        }
    }
    let lexed = lex::lex(source);
    let items = parse::parse_shell_items(&lexed.toks, source.len() as u32);
    let mut commands = Vec::new();
    collect(source, &merged, &items, &mut commands);
    commands
}

/// Literal RUBYLIB values attached to top-level Ruby launches; expansion remains unknown.
pub fn shell_rubylib_paths(source: &str) -> Vec<String> {
    let lexed = lex::lex(source);
    if lexed.error.is_some() {
        return Vec::new();
    }
    let items = parse::parse_shell_items(&lexed.toks, source.len() as u32);
    let mut rubylib = None;
    let mut exported = false;
    let mut paths = Vec::new();
    for item in items {
        let parse::ShellItem::Pipeline {
            cmds,
            conditional: false,
            ..
        } = item
        else {
            rubylib = None;
            continue;
        };
        for cmd in cmds {
            let assigned = cmd
                .assignments
                .iter()
                .find(|assignment| assignment.name == "RUBYLIB");
            let override_value = assigned.and_then(|assignment| {
                (!assignment.append)
                    .then(|| parse::unquoted_literal_text(&assignment.value))
                    .flatten()
            });
            if cmd.words.is_empty() {
                if assigned.is_some() {
                    rubylib = override_value;
                }
                continue;
            }
            let head = parse::command_name_text(&cmd.words[0]);
            if head.as_deref() == Some("export") {
                for word in cmd.words.iter().skip(1) {
                    if let Some(literal) = parse::unquoted_literal_text(word) {
                        if let Some(value) = literal.strip_prefix("RUBYLIB=") {
                            rubylib = Some(value.into());
                            exported = true;
                        } else if literal == "RUBYLIB" {
                            exported = true;
                        }
                    } else if source
                        .get(word.span.start as usize..word.span.end as usize)
                        .is_some_and(|text| text.starts_with("RUBYLIB="))
                    {
                        rubylib = None;
                        exported = true;
                    }
                }
                continue;
            }
            if matches!(head.as_deref(), Some("unset" | "read")) {
                rubylib = None;
                if head.as_deref() == Some("unset") {
                    exported = false;
                }
                continue;
            }
            let command = if head.as_deref() == Some("exec") {
                cmd.words.get(1).and_then(parse::unquoted_literal_text)
            } else {
                head
            };
            if command.as_deref().and_then(|head| head.rsplit('/').next()) != Some("ruby") {
                continue;
            }
            let value = if assigned.is_some() {
                override_value.as_ref()
            } else if exported {
                rubylib.as_ref()
            } else {
                None
            };
            if let Some(value) = value {
                paths.extend(
                    value
                        .split(':')
                        .filter(|path| !path.is_empty())
                        .map(str::to_string),
                );
            }
        }
    }
    paths
}

use crate::program_roles::{ProgramCapability, shell_has_capability};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, ByteSpan, CommandWalkCut,
    CoverageLevel, Domain, Effect, ExecutionNodeRef, Modality, Operation, ProvenanceKind,
    ProvenanceRef, ResourceExpr, ResourceIdentity,
};

use crate::builder::{PlanBuilder, ScriptInterpreter};
use crate::flow::{Descriptor, FlowRef};
use crate::models::StdinValue;
use crate::nest::Nest;
use crate::nesting_budget::{NESTING_BUDGET_STOP, NestingFrame};
use crate::word::{Word, WordPart};
use function_definition::{bash_function_name, defined_functions, imported_function};
use launching_shell_options::{
    inherited_alias_mode, inherited_bash_source_search, inherited_set_option, inherited_shopt,
    launching_bash_options,
};
use lex::{RedirKind, Seg, ShellDupTarget, ShellSpan, WordTok};
use parse::{ShellItem, ShellSimpleCommand};
use saturation_memos::{SaturationMemos, variable_saturation_key};
use shell_env::{ShellEnv, VarEntry};

/// Builtins with no effect outside the shell: pure-control words, string
/// helpers, and commands that only produce output (which redirections account
/// for separately). Modeled as no-effect so common scripts do not drown in
/// false unmodeled-command boundaries. `cd`, `pushd`, `popd`, `export`,
/// `exec`, `source`, and the variable/positional builtins (`local`, `declare`,
/// `unset`, `shift`, `set`) are handled explicitly (they mutate state or nest)
/// and are not listed here.
const EFFECTLESS_BUILTINS: [&str; 20] = [
    ":", "true", "false", "echo", "printf", "test", "[", "[[", "pwd", "dirname", "basename",
    "break", "continue", "type", "alias", "unalias", "wait", "which", "complete", "hash",
];

/// Names the shell runs itself. A `hash -p` binding for one of them takes
/// effect only once `enable -n` turns the builtin off.
fn shell_builtin(name: &str) -> bool {
    EFFECTLESS_BUILTINS.contains(&name)
        || matches!(
            name,
            "cd" | "pushd"
                | "popd"
                | "dirs"
                | "export"
                | "declare"
                | "typeset"
                | "local"
                | "readonly"
                | "unset"
                | "shift"
                | "set"
                | "shopt"
                | "read"
                | "mapfile"
                | "readarray"
                | "source"
                | "."
                | "eval"
                | "exec"
                | "trap"
                | "enable"
                | "builtin"
                | "command"
                | "return"
                | "exit"
                | "let"
                | "(("
                | "getopts"
                | "umask"
                | "ulimit"
                | "times"
                | "jobs"
                | "bg"
                | "fg"
                | "disown"
                | "kill"
                | "caller"
                | "help"
                | "history"
                | "fc"
                | "bind"
                | "compgen"
                | "compopt"
                | "suspend"
                | "logout"
        )
}

const OPAQUE_DOMAINS: [&str; 4] = ["environment", "filesystem", "network", "process"];
/// Bound on recursive group walks within one execution level. Across
/// levels, the walk frames share the nesting budget
/// (`crate::nesting_budget`).
const MAX_WALK_DEPTH: u32 = 256;

/// The environment variables that select where an agent runtime reads its
/// configuration, and with it its hooks, from. `HOME` is one: Cursor,
/// OpenCode, and Pi place a hook file under the account home. `BASH_ENV` and
/// `ENV` name a file the shell running a hook's command string (Codex) runs
/// first. The walk models
/// exactly only how an assignment, `export` and `unset` leave one in a
/// launched process's environment; after any other builtin that may change
/// one (`ShellEnv::runtime_homes_unknown`), a launch states every selector
/// except `HOME` unresolved. `HOME` stays as the child received it, so `~`
/// and `$HOME` still name the account home. An unresolved `HOME` value of
/// its own still reaches the relocated-home check.
pub const RUNTIME_HOME_SELECTORS: [&str; 19] = [
    "BASH_ENV",
    "CLAUDE_CONFIG_DIR",
    "CLINE_DIR",
    "CODEX_HOME",
    "COPILOT_HOME",
    "ENV",
    "HERMES_HOME",
    "HOME",
    "KIRO_HOME",
    "OPENCLAW_CONFIG_PATH",
    "OPENCLAW_HOME",
    "OPENCLAW_PROFILE",
    "OPENCLAW_STATE_DIR",
    "OPENCODE_CONFIG",
    "OPENCODE_CONFIG_CONTENT",
    "OPENCODE_CONFIG_DIR",
    "PI_CODING_AGENT_DIR",
    "PLUGINS",
    "XDG_CONFIG_HOME",
];

/// Variables the shell or OS maintains itself; reading one is not a read of
/// the caller's environment configuration.
const SHELL_INTERNAL_VARS: [&str; 30] = [
    "BASH",
    "BASHOPTS",
    "BASHPID",
    "BASH_REMATCH",
    "BASH_SOURCE",
    "BASH_SUBSHELL",
    "BASH_VERSINFO",
    "BASH_VERSION",
    "EUID",
    "FUNCNAME",
    "HOSTNAME",
    "HOSTTYPE",
    "IFS",
    "KSH_VERSION",
    "LINENO",
    "MACHTYPE",
    "OLDPWD",
    "OPTARG",
    "OPTIND",
    "OSTYPE",
    "PIPESTATUS",
    "PPID",
    "PWD",
    "RANDOM",
    "REPLY",
    "SECONDS",
    "SHELLOPTS",
    "SHLVL",
    "UID",
    "ZSH_VERSION",
];

/// Candidate argv lists one command may expand to (array splices with
/// several possible values); past this the splice stays symbolic.
const MAX_ARGV_VARIANTS: usize = 4;
const MAX_BRACE_EXPANSIONS: usize = 256;
/// Work retained after nested execution has saturated. This continuation is
/// best-effort evidence recovery, so it must not become a second unbounded
/// analysis path.
const MAX_SATURATED_FUNCTION_STEPS: usize = 16 * 1024;
/// Exact process heads retained after structural saturation. Keep head
/// recovery below the plan's independent effect cap.
const MAX_SATURATED_COMMAND_HEADS: usize = 2 * 1024;
/// Input-determined heads carry no executable identity, so one occurrence is
/// enough to preserve their symbolic result without flooding the plan.
const MAX_SATURATED_UNRESOLVED_HEADS: usize = 1;
struct Shell<'a> {
    nest: &'a Nest<'a>,
    source: &'a str,
    source_digest: Rc<str>,
    /// `source` is the root subject's own text (`Shell::spells_subject`),
    /// settled once per buffer rather than per command.
    spells_subject: bool,
    /// Execution owning this request-authored buffer, including literal nested sources.
    command_walk_source: Option<ExecutionNodeRef>,
    scope: Option<ProvenanceRef>,
    depth: u64,
}

/// A parameter default or arithmetic expansion assignment applied by its consumer.
#[derive(Clone, PartialEq, Eq)]
struct PendingAssign {
    name: String,
    /// The value stored, including a finite choice across shell alternatives.
    word: Word,
    span: ShellSpan,
}

/// Whether captured stdout spells a program name the source supplied.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CapturedName {
    Visible,
    Hidden,
    /// A single-file capture supplied exact text or proved empty output.
    ObservedFile,
    ObservedPathLookup,
}

impl CapturedName {
    fn after_assignment(self, prior: Self, conditional: bool) -> Self {
        if conditional && (self != Self::Visible || prior != Self::Visible) {
            Self::Hidden
        } else {
            self
        }
    }
}

/// A word converted to engine form, with the provenance of any assignments
/// whose values flowed into it.
#[derive(Clone, PartialEq, Eq)]
struct Converted {
    pending_assigns: Vec<PendingAssign>,
    word: Word,
    raw: String,
    span: ShellSpan,
    assign_nodes: Vec<ProvenanceRef>,
    /// When this word is a lone variable that may be one of several literals
    /// (conditional assignments) or a lone `command -v` lookup, the non-empty
    /// candidate command names. Empty unless the definite value is absent.
    alts: Vec<String>,
    unresolved_default_override: bool,
    /// Pending flow values that flowed into this word.
    producers: Vec<FlowRef>,
    /// A lone unquoted command substitution may expand to zero or more argv
    /// fields. Its exact modeled resource selection is carried by the flow,
    /// not by pretending the fields are one literal word.
    unquoted_substitution: bool,
    /// The origin of a program name captured by the word or its assignment value.
    captured_name: CapturedName,
    /// A lone double-quoted command substitution is one argv field holding
    /// the whole output.
    quoted_substitution: bool,
    /// How many host writes the plan held when this word finished expanding.
    /// A file the word captured (`"$(cat FILE)"`, `<(cat FILE)`) holds the
    /// bytes those writes left; a write recorded later, as by a later word
    /// of the same command, may have replaced them. `None` for a word not
    /// expanded from its token.
    expanded_writes: Option<usize>,
}

/// Accounted bytes retained by one converted word, on the engine's fixed
/// schedule: its literal text, its raw source rendering, and one struct node.
fn converted_bytes(converted: &Converted) -> u64 {
    crate::limits::NODE_BYTES
        + converted.word.as_literal().map_or(0, str::len) as u64
        + converted.raw.len() as u64
}

struct VariableExpansion {
    parts: Vec<WordPart>,
    shell_file_binding: Option<(String, bool)>,
    assign_nodes: Vec<ProvenanceRef>,
    alts: Vec<String>,
    unresolved_default_override: bool,
    producers: Vec<FlowRef>,
}

struct WordExpansion {
    variants: Vec<Vec<Converted>>,
    overflowed: bool,
    first_retained_token: Option<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Termination {
    Exec,
    Exit,
    Return,
}

/// What one analyzed simple command contributes to a flow stage: its control
/// flow, nested invocation, argv values, and redirection effect indices.
struct StageOutcome {
    terminates: Option<Termination>,
    execution: Option<ExecutionNodeRef>,
    words: Vec<Word>,
    argument_producers: Vec<Vec<FlowRef>>,
    /// Pending values a here-document or here-string feeds to stdin.
    stdin_producers: Vec<FlowRef>,
    /// Boundaries the command itself stated, apart from its redirections.
    command_boundaries: std::ops::Range<usize>,
    unquoted_substitutions: Vec<bool>,
    name: Option<String>,
    model_eligible: bool,
    stdin: Option<StdinValue>,
    stdout: Option<StdinValue>,
    redirs: Redirects,
}

#[derive(Clone, Default)]
struct Redirects {
    binds: Vec<(Option<u32>, Option<u32>)>,
    flows: Vec<crate::flow::Redirection>,
    /// The host writes recorded while each target word expanded, such as a
    /// command substitution's, keyed by the redirection's index. A
    /// redirection's own open of its target is not among them: it never puts
    /// code into a file.
    target_writes: Vec<(usize, std::ops::Range<usize>)>,
}

/// Initialize descriptor routing; evaluation fills allocated identities,
/// expanded duplication targets, and emitted resource effects.
fn build_redirections(redirs: &[parse::ShellRedirection]) -> Vec<crate::flow::Redirection> {
    redirs
        .iter()
        .map(|r| {
            let role = match r.kind {
                RedirKind::In | RedirKind::HereDoc | RedirKind::HereString => {
                    crate::flow::RedirRole::In
                }
                RedirKind::Out => crate::flow::RedirRole::Out,
                RedirKind::Append => crate::flow::RedirRole::Append,
                RedirKind::ReadWrite => crate::flow::RedirRole::ReadWrite,
                RedirKind::Dup => crate::flow::RedirRole::Dup,
            };
            let default_fd = match r.kind {
                RedirKind::Out | RedirKind::Append => 1,
                _ => 0,
            };
            let dup = r.dup.map(|d| match d {
                ShellDupTarget::Fd(m) => crate::flow::DupTarget::Fd(Descriptor::Number(m)),
                ShellDupTarget::Move(m) => crate::flow::DupTarget::Move(Descriptor::Number(m)),
                ShellDupTarget::Close => crate::flow::DupTarget::Close,
            });
            crate::flow::Redirection {
                role,
                fd: Descriptor::Number(r.fd.unwrap_or(default_fd)),
                dup,
                both: r.both,
                read_effect: None,
                write_effect: None,
                alternative_reads: (0, 0),
                alternative_writes: (0, 0),
            }
        })
        .collect()
}

pub(crate) fn analyze_shell(
    builder: &mut PlanBuilder,
    nest: &Nest,
    source: &str,
    cwd: Option<&str>,
    cwd_node: Option<ProvenanceRef>,
    scope: Option<ProvenanceRef>,
    depth: u64,
) {
    // Bash drops NUL bytes from the script text it reads.
    let stripped;
    let source = if source.contains('\0') {
        stripped = source.replace('\0', "");
        stripped.as_str()
    } else {
        source
    };
    let runtime_cwd = nest.current_runtime_cwd();
    let inherited_sockets = nest.budget.inherited_socket_descriptors();
    let mut socket_fds = HashMap::new();
    let mut inherited_socket_redirections = Vec::new();
    for socket in inherited_sockets {
        let descriptor = Descriptor::Number(socket.descriptor);
        let mut effects = [None, None];
        for (slot, operation) in ["network.download", "network.upload"]
            .into_iter()
            .enumerate()
        {
            effects[slot] = builder.effect(Effect {
                id: Default::default(),
                operation: Operation::new(operation),
                resource: socket.resource.clone(),
                attributes: socket.attributes.clone(),
                modality: Modality::May,
                request_assurance: effinterp_proto::RequestAssurance::Conservative,
                realm: effinterp_proto::ExecutionRealm::Host,
                condition: None,
                execution: Default::default(),
                provenance: socket.provenance.clone(),
            });
        }
        socket_fds.insert(
            descriptor,
            (socket.resource, socket.attributes, socket.provenance),
        );
        inherited_socket_redirections.push(crate::flow::Redirection {
            role: crate::flow::RedirRole::ReadWrite,
            fd: descriptor,
            dup: None,
            both: false,
            read_effect: effects[0],
            write_effect: effects[1],
            alternative_reads: (0, 0),
            alternative_writes: (0, 0),
        });
    }
    let os = nest
        .context
        .filter(|_| builder.is_host_realm())
        .map_or(effinterp_proto::OsDialect::Unknown, |context| {
            context.os_dialect
        });
    let launch_options = launching_bash_options(builder, source, os);
    let launch_options = launch_options.as_ref();
    let import_functions = launch_options.is_none_or(crate::models::BashOptions::imports_functions);
    let mut vars = HashMap::new();
    let mut functions = HashMap::new();
    let mut exported_functions = BTreeSet::new();
    let mut exported_function_nodes = BTreeMap::new();
    let mut exported = BTreeSet::new();
    let mut unexported = nest.current_environment_unsets();
    let concealed = nest.current_environment_concealed();
    let unexported_nodes = unexported
        .iter()
        .filter_map(|name| {
            nest.current_environment_node(name)
                .map(|node| (name.clone(), node))
        })
        .collect();
    let mut unset = unexported.clone();
    unset.remove("PWD");
    // Bash sets BASH itself when it starts (`bash_variable`), so the
    // environment's absence of it is no unset there.
    let bash_shell = bash_variable::bash_shell(builder);
    let inherited_bash_unset = bash_shell.is_some() && unset.remove("BASH");
    if builder.is_host_realm()
        && let Some(context) = nest.host_environment_context()
    {
        for (name, value) in &context.env {
            let node = builder.node(ProvenanceKind::HostContext { name: name.clone() }, &[]);
            if import_functions
                && let Some(function) = bash_function_name(name)
                && value.len() as u64 <= nest.limits.max_source_bytes
                && let Some(entry) = imported_function(function, value, Some(node))
            {
                functions.insert(function.to_string(), entry);
                exported_functions.insert(function.to_string());
                exported_function_nodes.insert(function.to_string(), node);
                continue;
            }
            // The shell's own OLDPWD is unknown; see below.
            if name == "OLDPWD" {
                continue;
            }
            if !unexported.contains(name) {
                exported.insert(name.clone());
            }
            // A shell sets PWD to its own cwd when it starts, set or not, so
            // `$PWD` reads the tracked cwd rather than the host's value.
            if name == "PWD" {
                continue;
            }
            let may = BTreeSet::from([value.clone()]);
            vars.insert(
                name.clone(),
                VarEntry {
                    nameref: false,
                    branches: Vec::new(),
                    value: Some(value.clone()),
                    may: may.clone(),
                    unresolved_default_override: false,
                    word: None,
                    word_condition: None,
                    conditional_word: None,
                    conditional_literal: None,
                    saturation_key: variable_saturation_key(Some(value), &may, None, false, false),
                    span: ShellSpan { start: 0, end: 0 },
                    node: Some(node),
                    antecedents: Vec::new(),
                    producers: Vec::new(),
                    producers_condition: None,
                    earlier_producers: Vec::new(),
                    script_set: false,
                    script_may_set: false,
                    may_be_unset: false,
                    spelled_by_call: false,
                    captured_name: CapturedName::Visible,
                    transparent_writes: Vec::new(),
                },
            );
        }
        // OLDPWD is the directory the shell's last `cd` left, which the shell
        // keeps from the runtime that started it: a terminal the runtime keeps
        // open between calls, or a startup file's `cd`. The host context is
        // observed beside that shell, not in it, so set or unset there, the
        // shell starts with OLDPWD unknown. A launching shell's own value
        // still reaches it through the execution environment below, and an
        // unset the call made (`env -u OLDPWD`) keeps it unset.
        if !nest.environment_is_closed() && !unset.contains("OLDPWD") {
            vars.insert(
                "OLDPWD".into(),
                VarEntry {
                    nameref: false,
                    branches: Vec::new(),
                    value: None,
                    may: BTreeSet::new(),
                    unresolved_default_override: false,
                    word: None,
                    word_condition: None,
                    conditional_word: None,
                    conditional_literal: None,
                    saturation_key: variable_saturation_key(
                        None,
                        &BTreeSet::new(),
                        None,
                        false,
                        false,
                    ),
                    span: ShellSpan { start: 0, end: 0 },
                    // A read gives it its node (`Shell::expand_variable`).
                    node: None,
                    antecedents: Vec::new(),
                    producers: Vec::new(),
                    producers_condition: None,
                    earlier_producers: Vec::new(),
                    script_set: false,
                    script_may_set: false,
                    may_be_unset: false,
                    spelled_by_call: false,
                    captured_name: CapturedName::Visible,
                    transparent_writes: Vec::new(),
                },
            );
        }
    }
    // An observed absence expands to empty, while the unset set preserves the
    // distinction needed by ${NAME-default} and nested environment inheritance.
    for name in &unset {
        let value = String::new();
        let may = BTreeSet::from([value.clone()]);
        let node = nest.current_environment_node(name).unwrap_or_else(|| {
            let node = builder.node(ProvenanceKind::HostContext { name: name.clone() }, &[]);
            builder.mark_value_from_absence(node);
            node
        });
        vars.insert(
            name.clone(),
            VarEntry {
                nameref: false,
                branches: Vec::new(),
                value: Some(value.clone()),
                may: may.clone(),
                unresolved_default_override: false,
                word: None,
                word_condition: None,
                conditional_word: None,
                conditional_literal: None,
                saturation_key: variable_saturation_key(Some(&value), &may, None, false, false),
                span: ShellSpan { start: 0, end: 0 },
                node: Some(node),
                antecedents: Vec::new(),
                producers: Vec::new(),
                producers_condition: None,
                earlier_producers: Vec::new(),
                script_set: false,
                script_may_set: false,
                may_be_unset: true,
                spelled_by_call: false,
                captured_name: CapturedName::Visible,
                transparent_writes: Vec::new(),
            },
        );
    }
    for (name, resource) in builder.execution_environment(builder.current_execution()) {
        if unset.contains(&name) {
            continue;
        }
        let node = nest.current_environment_node(&name);
        if import_functions
            && let Some(function) = bash_function_name(&name)
            && let Some(ResourceExpr::Literal { value }) = &resource
            && value.len() as u64 <= nest.limits.max_source_bytes
            && let Some(entry) = imported_function(function, value, node)
        {
            functions.insert(function.to_string(), entry);
            exported_functions.insert(function.to_string());
            if let Some(node) = node {
                exported_function_nodes.insert(function.to_string(), node);
            }
            continue;
        }
        if unexported.contains(&name) {
            exported.remove(&name);
        } else {
            exported.insert(name.clone());
        }
        // A PATH the host configures is unobserved, not a value: the shell's
        // commands search it as they would an ambient PATH never observed.
        if name == "PATH" && resource == Some(crate::exec::host_configured_search_path()) {
            vars.remove(&name);
            continue;
        }
        let shell_local_unknown = resource.is_none();
        let value = match resource {
            Some(ResourceExpr::Literal { value }) => Some(value),
            _ => None,
        };
        let may = value.iter().cloned().collect();
        let saturation_key = variable_saturation_key(value.as_deref(), &may, None, false, false);
        let captured_name = if concealed.contains(&name) {
            CapturedName::Hidden
        } else {
            CapturedName::Visible
        };
        vars.insert(
            name,
            VarEntry {
                nameref: false,
                branches: Vec::new(),
                value,
                may,
                unresolved_default_override: false,
                word: None,
                word_condition: None,
                conditional_word: None,
                conditional_literal: None,
                saturation_key,
                span: ShellSpan { start: 0, end: 0 },
                node,
                antecedents: Vec::new(),
                producers: builder
                    .environment_value_producers(&node.into_iter().collect::<Vec<_>>()),
                producers_condition: None,
                earlier_producers: Vec::new(),
                // PHP interpolation declares unknown locals without a value.
                // Valued entries still represent environment reads, including
                // symbolic host pass-through values from container launches.
                script_set: shell_local_unknown,
                script_may_set: shell_local_unknown,
                may_be_unset: false,
                spelled_by_call: false,
                captured_name,
                transparent_writes: Vec::new(),
            },
        );
    }
    // Git Bash, the POSIX shell of a Windows host, sets and exports HOME when
    // it starts without one: HOMEDRIVE followed by HOMEPATH when both are set,
    // otherwise USERPROFILE (msys2-runtime's `fetch_home_env`). A source not
    // yet observed is read, so the host answers it. Until then, and when the
    // source is unset or its value unknown, HOME keeps its observed absence,
    // so a target spelled from it is judged as it was before. Sources that
    // are all set to values not known here do set HOME, so only whether it is
    // set stops being known.
    let mut startup_may_set = BTreeSet::new();
    if unset.contains("HOME")
        && builder.is_host_realm()
        && nest
            .context
            .is_some_and(|context| context.os_dialect == effinterp_proto::OsDialect::Windows)
    {
        let absent = |name: &str| unset.contains(name);
        let sources: &[&str] = if absent("HOMEDRIVE") || absent("HOMEPATH") {
            &["USERPROFILE"]
        } else {
            &["HOMEDRIVE", "HOMEPATH"]
        };
        let unobserved = sources
            .iter()
            .filter(|name| !absent(name) && !vars.contains_key(**name))
            .collect::<Vec<_>>();
        // HOME's observed absence is why the host is asked.
        let absence = vars.get("HOME").and_then(|entry| entry.node);
        for name in &unobserved {
            builder.effect(Effect {
                id: Default::default(),
                operation: Operation::new("environment.read"),
                resource: ResourceExpr::Concrete {
                    identity: ResourceIdentity::EnvironmentVariable {
                        name: (**name).into(),
                    },
                },
                attributes: Default::default(),
                modality: Modality::May,
                request_assurance: effinterp_proto::RequestAssurance::Conservative,
                realm: effinterp_proto::ExecutionRealm::Host,
                condition: None,
                execution: ExecutionNodeRef(0),
                provenance: absence.into_iter().collect(),
            });
        }
        let sources_set = unobserved.is_empty() && !sources.iter().any(|name| absent(name));
        let value = sources_set
            .then(|| {
                sources
                    .iter()
                    .map(|name| vars.get(*name).and_then(|entry| entry.value.clone()))
                    .collect::<Option<String>>()
            })
            .flatten();
        if sources_set && value.is_none() {
            startup_may_set.insert("HOME".to_string());
        }
        if let Some(value) = value {
            let antecedents = sources
                .iter()
                .filter_map(|name| vars.get(*name).and_then(|entry| entry.node))
                .collect::<Vec<_>>();
            let node = builder.node(
                ProvenanceKind::HostContext {
                    name: "HOME".into(),
                },
                &antecedents,
            );
            unset.remove("HOME");
            unexported.remove("HOME");
            exported.insert("HOME".to_string());
            let may = BTreeSet::from([value.clone()]);
            vars.insert(
                "HOME".to_string(),
                VarEntry {
                    nameref: false,
                    branches: Vec::new(),
                    saturation_key: variable_saturation_key(Some(&value), &may, None, false, false),
                    value: Some(value),
                    may,
                    unresolved_default_override: false,
                    word: None,
                    word_condition: None,
                    conditional_word: None,
                    conditional_literal: None,
                    span: ShellSpan { start: 0, end: 0 },
                    node: Some(node),
                    antecedents: Vec::new(),
                    producers: Vec::new(),
                    producers_condition: None,
                    earlier_producers: Vec::new(),
                    script_set: false,
                    script_may_set: false,
                    may_be_unset: false,
                    spelled_by_call: false,
                    captured_name: CapturedName::Visible,
                    transparent_writes: Vec::new(),
                },
            );
        }
    }
    if let Some(shell) = bash_shell {
        let entry =
            bash_variable::startup_bash_variable(shell, inherited_bash_unset, vars.get("BASH"));
        vars.insert("BASH".into(), entry);
    }
    // Shell launches supply `$0`, `$1`, ... with their argument provenance.
    let mut arguments = nest.shell_arguments.borrow_mut().take().map(|arguments| {
        arguments.into_iter().map(|(word, node)| Converted {
            pending_assigns: Vec::new(),
            raw: word.render_raw(),
            word,
            span: ShellSpan { start: 0, end: 0 },
            assign_nodes: vec![node],
            alts: Vec::new(),
            unresolved_default_override: false,
            producers: Vec::new(),
            unquoted_substitution: false,
            captured_name: CapturedName::Visible,
            quoted_substitution: false,
            expanded_writes: None,
        })
    });
    let source_origin = builder.current_source_origin().or_else(|| {
        (depth == 0)
            .then(|| nest.source_origin.map(str::to_string))
            .flatten()
    });
    let argv0 = arguments.as_mut().and_then(Iterator::next).or_else(|| {
        source_origin.clone().map(|path| Converted {
            word: Word::literal(&path),
            raw: path,
            span: ShellSpan { start: 0, end: 0 },
            assign_nodes: scope.into_iter().collect(),
            alts: Vec::new(),
            unresolved_default_override: false,
            producers: Vec::new(),
            unquoted_substitution: false,
            captured_name: CapturedName::Visible,
            quoted_substitution: false,
            expanded_writes: None,
            pending_assigns: Vec::new(),
        })
    });
    let positional =
        arguments.map(|args| positional_arguments::PositionalArguments::new(args.collect()));
    let (expand_aliases, bash) =
        inherited_alias_mode(builder, launch_options, source, &vars, &unset, os);
    let allexport = inherited_set_option(builder, launch_options, &vars, Some('a'), "allexport");
    let nocaseglob = inherited_shopt(launch_options, &vars, "nocaseglob");
    let dotglob = inherited_shopt(launch_options, &vars, "dotglob");
    let glob_ascii_ranges = (bash || builder.script_interpreter() == ScriptInterpreter::Root)
        && match launch_options {
            Some(options) if options.uncertain => false,
            options => options
                .and_then(|options| options.shopt("globasciiranges"))
                .unwrap_or_else(|| {
                    options.is_none_or(crate::models::BashOptions::imports_bashopts)
                        && vars
                            .get("BASHOPTS")
                            .and_then(|entry| entry.value.as_deref())
                            .is_some_and(|value| {
                                value.split(':').any(|option| option == "globasciiranges")
                            })
                }),
        };
    let nocasematch = inherited_shopt(launch_options, &vars, "nocasematch");
    let nullglob = inherited_shopt(launch_options, &vars, "nullglob");
    let failglob = inherited_shopt(launch_options, &vars, "failglob");
    let bash_source_search = inherited_bash_source_search(launch_options, &vars);
    let xtrace = inherited_set_option(builder, launch_options, &vars, Some('x'), "xtrace");
    let observes_later_bindings =
        xtrace || inherited_set_option(builder, launch_options, &vars, Some('v'), "verbose");
    let posix_mode = inherited_set_option(builder, launch_options, &vars, None, "posix");
    let job_control = inherited_set_option(builder, launch_options, &vars, Some('m'), "monitor");
    let noclobber = inherited_set_option(builder, launch_options, &vars, Some('C'), "noclobber");
    let env = ShellEnv {
        execute_umask_uncertain: nest.execute_umask_uncertain.get(),
        stdout_consumed: depth != 0,
        vars,
        arrays: HashMap::new(),
        loop_reads: None,
        loop_carry_pass: false,
        loop_continues: Vec::new(),
        exhaustive_branch_writes: true,
        chain_held: Vec::new(),
        chain_alias: None,
        captured_values: None,
        filed_values: Rc::default(),
        captured_operands: Rc::default(),
        exported,
        export_conditions: HashMap::new(),
        unexported,
        readonly: BTreeSet::new(),
        readonly_unsure: BTreeSet::new(),
        attributed: BTreeMap::new(),
        value_attributes: HashMap::new(),
        attribute_frames: Vec::new(),
        readonly_functions: BTreeSet::new(),
        hashed: HashMap::new(),
        uncertain_bindings: BTreeSet::new(),
        disabled_builtins: BTreeSet::new(),
        aliases: HashMap::new(),
        unread_aliases: BTreeSet::new(),
        unread_alias_names: false,
        unread_source: false,
        functions_unread_code_may_redefine: BTreeSet::new(),
        failed_expansion: false,
        expand_aliases,
        bash,
        alias_alternatives: HashMap::new(),
        hash_alternatives: HashMap::new(),
        function_alternatives: HashMap::new(),
        nocaseglob,
        glob_ascii_ranges,
        dotglob,
        nocasematch,
        nullglob,
        failglob,
        for_list_shell: effinterp_proto::CommandShell::Unknown,
        zsh_word_split: Some(false),
        zsh_glob_subst: Some(false),
        bash_source_search,
        lastpipe: false,
        job_control,
        noclobber,
        unset,
        startup_may_set,
        unexported_nodes,
        runtime_homes_unknown: false,
        positional,
        positional_set_changed: Some(false),
        positional_discard_revision: 0,
        argv0: argv0.map(Rc::new),
        script_source: source_origin,
        source_condition: None,
        reads: BTreeMap::new(),
        cwd: cwd.map(str::to_string),
        cwd_resource: builder.current_execution_cwd(),
        captured_cwd: false,
        physical_cd: false,
        directory_outcomes: None,
        directory_choices: None,
        returned_directory: None,
        cd_failed: false,
        posix_mode,
        dir_stack: Default::default(),
        allexport,
        xtrace,
        observes_later_bindings,
        pwd_is_cwd: false,
        // A shell started in a physically entered directory inherits a PWD
        // naming that directory, not the lexical path to it.
        physical_depth: nest.physical_cwd.get().then_some(0),
        cwd_node,
        socket_fds,
        descriptors: HashMap::new(),
        descriptor_values: Vec::new(),
        coprocess_fds: Vec::new(),
        if_condition: None,
        redirections: inherited_socket_redirections,
        deferred: Vec::new(),
        channel_bytes: Rc::new(RefCell::new(BTreeMap::new())),
        channel_selections: Rc::new(RefCell::new(BTreeMap::new())),
        channel_item_loops: Rc::new(RefCell::new(BTreeMap::new())),
        stdout_channel: None,
        stdin: None,
        compound_stdin: None,
        dispatch_stdin: Box::default(),
        source_cwd: nest.current_source_cwd(),
        source_uses_runtime_cwd: builder.current_execution_is_launched_source(),
        runtime_cwd: runtime_cwd.clone(),
        cwd_known: true,
        functions,
        exported_functions,
        exported_function_nodes,
        unexported_function_nodes: BTreeMap::new(),
        active: Vec::new(),
        background_depth: 0,
        jobs: Default::default(),
        pid_output: Default::default(),
        background_followup: Rc::clone(&nest.shell_background_followup.borrow()),
        call_redirects: None,
        command_redirects: Vec::new(),
        pid_is_own: true,
        status: None,
        sourced: false,
        sourced_assignments: None,
        local_frames: Vec::new(),
        conditional_regions: 0,
        function_heads_only: false,
        saturated_substitution_recorded: false,
        saturation_memos: Rc::new(RefCell::new(SaturationMemos::default())),
        script: Rc::from(source),
    };
    analyze_shell_at(builder, nest, source, env, scope, depth);
    if depth == 0 {
        for domain in ["filesystem", "process"] {
            builder.attest_closure(Domain::new(domain));
        }
    }
}

fn analyze_shell_at(
    builder: &mut PlanBuilder,
    nest: &Nest,
    source: &str,
    mut env: ShellEnv,
    scope: Option<ProvenanceRef>,
    depth: u64,
) {
    analyze_shell_with_env(builder, nest, source, &mut env, scope, depth);
    if depth == 0 {
        builder.background_pid_output = env.pid_output.finish();
    }
}

/// The offset of an alias defined before the buffer being read began: it
/// is in effect anywhere in that buffer.
const ALIAS_IN_EFFECT: u32 = u32::MAX;

fn analyze_shell_with_env(
    builder: &mut PlanBuilder,
    nest: &Nest,
    source: &str,
    env: &mut ShellEnv,
    scope: Option<ProvenanceRef>,
    depth: u64,
) -> Option<(Termination, u32)> {
    // Alias offsets belong to the buffer that defined them, not this one.
    let inherited = env.aliases.clone();
    for definition in env.aliases.values_mut() {
        definition.end = ALIAS_IN_EFFECT;
    }
    let termination = analyze_buffer(builder, nest, source, env, scope, depth);
    for (name, definition) in &mut env.aliases {
        if definition.end == ALIAS_IN_EFFECT
            && let Some(before) = inherited.get(name)
            && before.text == definition.text
        {
            definition.end = before.end;
        }
    }
    termination
}

fn analyze_buffer(
    builder: &mut PlanBuilder,
    nest: &Nest,
    source: &str,
    env: &mut ShellEnv,
    scope: Option<ProvenanceRef>,
    depth: u64,
) -> Option<(Termination, u32)> {
    let command_walk_source = if nest.budget.walking_startup_files() {
        None
    } else {
        builder.request_shell_source_execution(scope, source)
    };
    let whole_buffer_cut = command_walk_source.map(|execution| CommandWalkCut {
        execution,
        span: ByteSpan {
            start: 0,
            end: source.len() as u32,
        },
    });
    if nest.budget.timed_out() {
        if let Some(cut) = whole_buffer_cut {
            builder.note_command_walk_cut(cut);
        }
        builder.note_deadline();
        return None;
    }
    // Spans in this parse tree are relative to `source`, so new function
    // defs recorded here must remember this string, not a parent's.
    let prior_script = std::mem::replace(&mut env.script, Rc::from(source));
    let prior_source = nest.current_script.borrow().clone();
    // Sourcing changes the parsed buffer, but `$0` still names the caller's
    // script and interpreter self re-reads must use that script's source.
    if !env.sourced {
        nest.current_script.replace(Some((
            nest.script_origins
                .borrow()
                .last()
                .cloned()
                .flatten()
                .unwrap_or_else(|| "$0".into()),
            source.to_string(),
        )));
    }
    let mut termination = None;
    let shell = Shell {
        nest,
        source,
        source_digest: Rc::from(effinterp_proto::stable_hash(
            effinterp_proto::CONDITION_SOURCE_HASH_DOMAIN,
            &source,
        )),
        spells_subject: nest.subject_source == Some(source),
        command_walk_source,
        scope,
        depth,
    };

    // This buffer's level holds its budget units until its walk returns.
    let Some(_execution_level) = nest.budget.nesting().enter(NestingFrame::ExecutionLevel) else {
        if let Some(cut) = whole_buffer_cut {
            builder.note_command_walk_cut(cut);
        }
        let whole = ShellSpan {
            start: 0,
            end: source.len() as u32,
        };
        shell.record_nesting_stop(builder, Some(whole), NESTING_BUDGET_STOP);
        env.script = prior_script;
        nest.current_script.replace(prior_source);
        return None;
    };
    if source.len() as u64 > nest.limits.max_source_bytes {
        if let Some(cut) = whole_buffer_cut {
            builder.note_command_walk_cut(cut);
        }
        for domain in OPAQUE_DOMAINS {
            builder.declare_coverage(Domain::new(domain), CoverageLevel::None);
        }
        builder.boundary(Boundary {
            reason: BoundaryReason::LIMIT_SATURATED,
            class: BoundaryClass::Limit,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: OPAQUE_DOMAINS.iter().map(|d| Domain::new(*d)).collect(),
            provenance: Vec::new(),
            limit: Some("max_source_bytes".to_string()),
            detail: Some(format!("shell source is {} bytes", source.len())),
        });
    } else {
        let lexed = lex::lex(source);
        if nest.budget.timed_out() {
            if let Some(cut) = whole_buffer_cut {
                builder.note_command_walk_cut(cut);
            }
            builder.note_deadline();
            env.script = prior_script;
            nest.current_script.replace(prior_source);
            return None;
        }
        let source_end = source.len() as u32;
        let items = match builder.script_interpreter() {
            ScriptInterpreter::Program("zsh") => {
                parse::parse_shell_items_in(&lexed.toks, source_end, parse::ShellDialect::Zsh)
            }
            ScriptInterpreter::Unresolved => {
                let (items, both_readings) =
                    parse::parse_unresolved_shell_items(&lexed.toks, source_end);
                // The readings are arms of one alternative that the status
                // left before the buffer does not select.
                if both_readings {
                    env.status = None;
                }
                items
            }
            _ => parse::parse_shell_items(&lexed.toks, source_end),
        };

        let functions = defined_functions(&items, env);
        builder.control_enter(source, false, |graph| {
            control::build(graph, source, &items, control::Callable::Script, &|name| {
                functions.contains(name)
            })
        });
        termination = shell.walk(builder, env, &items, false, 0);
        if depth == 0
            && nest.shell_prompt_hooks
            && lexed.error.is_none()
            && !matches!(
                termination,
                Some((Termination::Exit | Termination::Exec, _))
            )
        {
            shell.finish_startup_prompt(builder, env);
        }
        builder.control_leave();
        shell.finish_deferred(builder, env);

        if let Some((message, pos)) = &lexed.error
            && termination.is_none_or(|(_, end)| *pos < end)
        {
            shell.opaque_boundary(
                builder,
                BoundaryReason::PARSE_ERROR,
                BoundaryClass::ParseFailure,
                message,
                ShellSpan {
                    start: *pos,
                    end: source.len() as u32,
                },
            );
        }
    }
    env.script = prior_script;
    nest.current_script.replace(prior_source);
    termination
}

impl Shell<'_> {
    /// A condition over `span` of this source. The source digest is hashed
    /// once per source, not once per condition, so a long `&&` chain costs
    /// no more per operand than a short one.
    #[allow(clippy::too_many_arguments)]
    fn source_condition(
        &self,
        builder: &PlanBuilder,
        span: effinterp_proto::ByteSpan,
        kind: effinterp_proto::ConditionKind,
        arm: u32,
        arms: u32,
        exhaustive: bool,
        boolean: bool,
    ) -> effinterp_proto::Condition {
        builder.source_condition_path(effinterp_proto::Condition::from_source_with_digest(
            self.source,
            self.source_digest.to_string(),
            span,
            kind,
            arm,
            arms,
            exhaustive,
            boolean,
        ))
    }

    /// Whether this is the root subject's own text, so that a word it spells
    /// out is the subject's bytes, not a value, a file or another program's
    /// output. Text the shell reads any other way, such as an `eval`
    /// operand, a sourced file or a `sh -c` script, counts only when it is
    /// that same text.
    fn spells_subject(&self) -> bool {
        self.spells_subject
    }

    fn span_node(&self, builder: &mut PlanBuilder, span: ShellSpan) -> ProvenanceRef {
        builder.node(
            ProvenanceKind::SourceSpan {
                start: span.start,
                end: span.end,
            },
            self.scope.as_slice(),
        )
    }

    /// Charge shell analysis work and retained bytes against the
    /// whole-analysis budget. False means `max_analysis_steps` or
    /// `max_analysis_bytes` saturated: the boundary names which, carries
    /// `span`, and the walker stops descending. A saturation charged without a
    /// span in hand (a variable binding) surfaces at the next charge here.
    fn charge(&self, builder: &mut PlanBuilder, steps: u64, bytes: u64, span: ShellSpan) -> bool {
        let budget = self.nest.budget;
        let charged = budget.try_charge_bytes(bytes) && budget.try_charge_steps(steps);
        if budget.bytes_saturated() {
            builder.note_saturated_at("max_analysis_bytes", Some((span.start, span.end)));
        }
        if budget.steps_saturated() {
            builder.note_saturated_at("max_analysis_steps", Some((span.start, span.end)));
        }
        charged
    }

    fn structural_saturated(&self, builder: &PlanBuilder, env: &ShellEnv) -> bool {
        env.function_heads_only || self.nest.budget.exhausted() || builder.execution_saturated()
    }

    #[allow(clippy::too_many_arguments)]
    fn no_command(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        cmd: &ShellSimpleCommand,
        persist: bool,
        persist_fds: bool,
        conditional: bool,
        guarded: bool,
        here_contents: &HashMap<usize, Word>,
    ) -> StageOutcome {
        if persist {
            let retain_conditional_word = cmd.words.is_empty()
                && cmd.redirs.is_empty()
                && builder.pipeline_stage_depth() == 0
                && !self.source[cmd.span.start as usize..]
                    .trim_start()
                    .starts_with('!');
            for assign in &cmd.assignments {
                self.bind_shell_assignment(
                    builder,
                    env,
                    assign,
                    conditional,
                    guarded,
                    retain_conditional_word,
                );
            }
        }
        let redirs = if self.structural_saturated(builder, env) {
            Redirects::default()
        } else {
            let effect_start = builder.effects_len();
            self.redirects(
                builder,
                env,
                cmd,
                persist_fds,
                persist,
                conditional,
                guarded,
                here_contents,
                None,
                effect_start,
            )
        };
        self.register_control(
            builder,
            cmd,
            &redirs.binds,
            crate::control_flow::SiteFacts::known(Vec::new()),
        );
        StageOutcome {
            terminates: None,
            execution: None,
            words: Vec::new(),
            argument_producers: Vec::new(),
            stdin_producers: Vec::new(),
            command_boundaries: 0..0,
            unquoted_substitutions: Vec::new(),
            name: None,
            model_eligible: false,
            stdin: None,
            stdout: None,
            redirs,
        }
    }

    /// A walk the shell does not enter, at its own walk depth bound or at
    /// the nesting budget shared across execution levels
    /// ([`NESTING_BUDGET_STOP`]). The unread interior must not look like a
    /// finished plan: it is a nesting-limit refusal, which the default
    /// policy blocks on, with a limit boundary over what was left unread.
    fn record_nesting_stop(
        &self,
        builder: &mut PlanBuilder,
        unread: Option<ShellSpan>,
        detail: &'static str,
    ) {
        builder.note_nesting_limit();
        if let Some(span) = unread {
            self.opaque_boundary(
                builder,
                BoundaryReason::PARTIAL_ANALYSIS,
                BoundaryClass::Limit,
                detail,
                span,
            );
        }
    }

    fn opaque_boundary(
        &self,
        builder: &mut PlanBuilder,
        reason: BoundaryReason,
        class: BoundaryClass,
        detail: &str,
        span: ShellSpan,
    ) {
        self.opaque_resource_boundary(builder, reason, class, None, detail, span);
    }

    /// An opaque boundary that names the resource whose observation would
    /// resolve it, so a host can answer that question on a later analysis.
    fn opaque_resource_boundary(
        &self,
        builder: &mut PlanBuilder,
        reason: BoundaryReason,
        class: BoundaryClass,
        affected_resource: Option<ResourceExpr>,
        detail: &str,
        span: ShellSpan,
    ) {
        let node = self.span_node(builder, span);
        builder.boundary(Boundary {
            reason: reason.clone(),
            class,
            scope: BoundaryScope::Invocation,
            affected_resource,
            callee: None,
            domains: if reason == BoundaryReason::UNRESOLVED_TRAP_ACTION {
                crate::builder::KNOWN_DOMAINS
                    .iter()
                    .map(|d| Domain::new(*d))
                    .collect()
            } else {
                OPAQUE_DOMAINS
                    .iter()
                    .copied()
                    .chain(["dataflow"])
                    .map(Domain::new)
                    .collect()
            },
            provenance: vec![node],
            limit: None,
            detail: Some(detail.to_string()),
        });
    }
}

/// Where an unquoted `~` triggers bash tilde expansion at a word site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::shell) enum TildeExpansion {
    /// Tilde expansion is ignored at this site (for example, concealment
    /// checks where a leading `~` only inserts `$HOME`, which Nah resolves).
    None,
    /// Ordinary shell word: only an unquoted `~` at the start of the word
    /// expands (bash's tilde-prefix rule).
    WordStart,
    /// Variable assignment value (`NAME=VALUE`, `local NAME=VALUE`): an
    /// unquoted `~` expands at the start of the value or immediately after an
    /// unquoted `:`.
    AssignmentValue,
}

/// Unquoted literal shell expansions that apply at a word site, in bash's
/// expansion order: brace expansion (`{`), tilde expansion (`TildeExpansion`),
/// and pathname expansion (`*`, `?`, `[` when a bracket expression can form,
/// and extglob `(` — the only way an unquoted `(` enters a lexed literal word).
/// Callers name which expansions apply at their site instead of listing
/// metacharacters inline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::shell) struct WordExpansions {
    pub(in crate::shell) brace: bool,
    pub(in crate::shell) tilde: TildeExpansion,
    pub(in crate::shell) pathname: bool,
    /// When `pathname` is set and the caller has proved the word has no closing
    /// `]`, clearing this keeps an unquoted `[` (such as the `[` test builtin)
    /// as an ordinary character.
    pub(in crate::shell) bracket_expression: bool,
}

impl WordExpansions {
    /// Ordinary shell command word before brace expansion: brace, leading-tilde
    /// and pathname expansion all apply.
    pub(in crate::shell) const COMMAND_WORD: Self = Self {
        brace: true,
        tilde: TildeExpansion::WordStart,
        pathname: true,
        bracket_expression: true,
    };

    /// Shell word after brace expansion has run (or where brace expansion does
    /// not apply, such as a parameter default word): leading-tilde and pathname
    /// expansion apply.
    pub(in crate::shell) const POST_BRACE: Self = Self {
        brace: false,
        tilde: TildeExpansion::WordStart,
        pathname: true,
        bracket_expression: true,
    };

    /// Here-string word (`<<< WORD`): bash performs leading-tilde expansion
    /// (plus parameter/command/arithmetic expansion, already non-literal
    /// segments), with no brace or pathname expansion.
    pub(in crate::shell) const HERE_STRING: Self = Self {
        brace: false,
        tilde: TildeExpansion::WordStart,
        pathname: false,
        bracket_expression: false,
    };

    /// Plain variable assignment value (`NAME=VALUE`): bash performs tilde
    /// expansion at the start of the value and after unquoted `:`, with no
    /// brace or pathname expansion.
    pub(in crate::shell) const ASSIGNMENT_VALUE: Self = Self {
        brace: false,
        tilde: TildeExpansion::AssignmentValue,
        pathname: false,
        bracket_expression: false,
    };

    /// Pathname expansion only (standard globs and extglob `(`), with no brace
    /// or tilde expansion.
    pub(in crate::shell) const PATHNAME_ONLY: Self = Self {
        brace: false,
        tilde: TildeExpansion::None,
        pathname: true,
        bracket_expression: true,
    };

    /// No unquoted literal expansions apply: any `Seg::Literal` segment is
    /// fixed literal text.
    pub(in crate::shell) const NONE: Self = Self {
        brace: false,
        tilde: TildeExpansion::None,
        pathname: false,
        bracket_expression: false,
    };

    /// Returns a copy with brace expansion enabled or disabled (for example,
    /// `local NAME=VALUE` arguments undergo brace expansion before declaration
    /// assignment rules suppress pathname expansion).
    pub(in crate::shell) const fn with_brace(mut self, brace: bool) -> Self {
        self.brace = brace;
        self
    }

    /// Returns a copy with bracket-expression matching active only when
    /// `has_bracket_expression` is true and pathname expansion applies.
    pub(in crate::shell) const fn with_bracket_expression(
        mut self,
        has_bracket_expression: bool,
    ) -> Self {
        self.bracket_expression = self.pathname && has_bracket_expression;
        self
    }
}

/// Whether unquoted literal text at `(at_word_start, after_colon)` is free of
/// the shell expansion characters active under `expansions`.
pub(in crate::shell) fn is_fixed_literal_text_at(
    text: &str,
    expansions: WordExpansions,
    at_word_start: bool,
    after_colon: bool,
) -> bool {
    let has_tilde = match expansions.tilde {
        TildeExpansion::None => false,
        TildeExpansion::WordStart => at_word_start && text.starts_with('~'),
        TildeExpansion::AssignmentValue => {
            (at_word_start || after_colon) && text.starts_with('~') || text.contains(":~")
        }
    };
    !has_tilde
        && !text.chars().any(|ch| match ch {
            '{' => expansions.brace,
            '*' | '?' | '(' => expansions.pathname,
            '[' => expansions.pathname && expansions.bracket_expression,
            _ => false,
        })
}

/// Whether one segment of a shell word at `(at_word_start, after_colon)` is
/// fixed literal text that bash leaves unchanged under `expansions`: a quoted
/// literal, or an unquoted literal free of the expansion characters active at
/// that position.
pub(in crate::shell) fn is_fixed_literal_segment_at(
    seg: &Seg,
    expansions: WordExpansions,
    at_word_start: bool,
    after_colon: bool,
) -> bool {
    matches!(
        seg,
        Seg::Literal { text, quoted }
            if *quoted || is_fixed_literal_text_at(text, expansions, at_word_start, after_colon)
    )
}

/// Whether a segment ends with an unquoted `:`, which opens a tilde prefix in
/// the following unquoted segment of an assignment value.
pub(in crate::shell) fn segment_ends_unquoted_colon(seg: &Seg) -> bool {
    matches!(seg, Seg::Literal { text, quoted: false } if text.ends_with(':'))
}

/// Whether every segment of a shell word is fixed literal text under
/// `is_fixed_literal_segment_at`, tracking word-start and unquoted `:` state.
pub(in crate::shell) fn is_fixed_literal_word(word: &WordTok, expansions: WordExpansions) -> bool {
    let mut after_colon = false;
    word.segs.iter().enumerate().all(|(index, seg)| {
        let fixed = is_fixed_literal_segment_at(seg, expansions, index == 0, after_colon);
        after_colon = segment_ends_unquoted_colon(seg);
        fixed
    })
}

/// The text of a shell word when every segment satisfies
/// `is_fixed_literal_segment_at`, tracking word-start and unquoted `:` state.
pub(in crate::shell) fn fixed_literal_word_text(
    word: &WordTok,
    expansions: WordExpansions,
) -> Option<String> {
    let mut after_colon = false;
    word.segs
        .iter()
        .enumerate()
        .map(|(index, seg)| {
            let fixed = is_fixed_literal_segment_at(seg, expansions, index == 0, after_colon);
            after_colon = segment_ends_unquoted_colon(seg);
            match seg {
                Seg::Literal { text, .. } if fixed => Some(text.as_str()),
                _ => None,
            }
        })
        .collect()
}

fn literal_word_text(word: &WordTok) -> Option<String> {
    let mut value = String::new();
    for seg in &word.segs {
        let Seg::Literal { text, .. } = seg else {
            return None;
        };
        value.push_str(text);
    }
    Some(value)
}

pub(crate) fn literal_child_shell_self_launch(
    source: &str,
    origin: &str,
    cwd: Option<&str>,
) -> bool {
    let lexed = lex::lex(source);
    if lexed.error.is_some() {
        return false;
    }
    let items = parse::parse_shell_items(&lexed.toks, source.len() as u32);
    let [
        ShellItem::Pipeline {
            cmds,
            conditional: false,
            short_circuit: None,
        },
    ] = items.as_slice()
    else {
        return false;
    };
    let [cmd] = cmds.as_slice() else {
        return false;
    };
    if !cmd.assignments.is_empty() || !cmd.redirs.is_empty() {
        return false;
    }
    let words = cmd
        .words
        .iter()
        .map(parse::unquoted_literal_text)
        .collect::<Option<Vec<_>>>();
    let Some([shell, script]) = words.as_deref() else {
        return false;
    };
    if !shell_has_capability(
        shell.rsplit('/').next().unwrap(),
        ProgramCapability::BourneSource,
    ) {
        return false;
    }
    matches!(
        crate::paths::resolve_fs_path_with_cwd(
            script,
            cwd.map(|path| ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath {
                    path: path.to_string(),
                },
            }),
        ),
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } if path == origin
    )
}
