use std::cell::OnceCell;
use std::rc::Rc;

use crate::shell::lex::{HereDoc, RedirKind, ShellDupTarget, ShellSpan, WordTok};
use crate::shell::referenced_inputs::ReferencedInputs;

/// A shell item retains syntax and source spans for the effect walker.
#[derive(Debug, Clone)]
pub(in crate::shell) enum ShellItem {
    /// One pipeline; a single-command pipeline is the common case.
    /// `conditional` is true when the pipeline is the operand of a preceding
    /// `&&`/`||`, so it runs only on some paths. Assignments made by a
    /// conditional command are not statically certain and widen to unknown.
    Pipeline {
        cmds: Vec<ShellSimpleCommand>,
        conditional: bool,
        short_circuit: Option<(ShellSpan, bool)>,
    },
    /// A command group whose inner items are walked in order.
    Group {
        kind: ShellGroupKind,
        items: Vec<ShellItem>,
    },
    /// A recognized construct this frontend does not interpret.
    Unsupported {
        construct: &'static str,
        span: ShellSpan,
    },
    /// Marks the body of a loop that never ends and starts background jobs
    /// it never reaps, so the loop creates processes without bound. Carried
    /// as an item because only the parser still has the loop's header.
    /// `condition` names the header's command head, which a function defined
    /// before the loop can shadow.
    UnboundedSpawn {
        condition: Option<String>,
        span: ShellSpan,
    },
    /// A header expansion whose possible commands are not walked.
    UnwalkedExpansion { span: ShellSpan },
    /// Tokens that do not form a recognizable command.
    ParseError { message: String, span: ShellSpan },
    /// A function definition. The body is not executed here; a later call
    /// to `name` walks it at the call site.
    Function {
        name: String,
        body: Rc<Vec<ShellItem>>,
        redirs: Vec<ShellRedirection>,
        inputs: Rc<OnceCell<ReferencedInputs>>,
        saturated_inputs: Rc<OnceCell<ReferencedInputs>>,
        span: ShellSpan,
    },
    /// Mutually exclusive `if`/`case` alternatives. Arms stay separate so
    /// effects retain their branch conditions and budget allocation is fair.
    /// The arms cover every path: a construct that may match nothing carries
    /// an explicit empty arm for that path.
    Alternatives {
        group: u32,
        end: u32,
        arms: Vec<Vec<ShellItem>>,
        case_patterns: Vec<CaseLocalePattern>,
    },
    /// Opens a `case` arm that runs only when its subject, the lone variable
    /// `name`, matched the literal pattern `value`: there the variable holds
    /// that value.
    CaseMatch {
        name: String,
        value: String,
        span: ShellSpan,
    },
    /// A `for`/`select` body and its `in` list (`"$@"` when the header
    /// names none). The walker can preserve a bounded literal/glob list; all
    /// other loop variables remain unknown rather than environment reads.
    /// `arithmetic` spans the `INIT; COND; STEP` text of a `for (( ))` header.
    /// `select` runs its body for whichever members its input chooses, in
    /// any order and any number of times.
    For {
        var: Option<(String, ShellSpan)>,
        values: Option<Vec<WordTok>>,
        arithmetic: Option<ShellSpan>,
        select: bool,
        items: Vec<ShellItem>,
    },
}

/// Source syntax of a case arm's comparison, not its selected body.
#[derive(Debug, Clone)]
pub(in crate::shell) struct CaseLocalePattern {
    pub span: ShellSpan,
    pub words: Vec<WordTok>,
}

/// How a group's inner items relate to the surrounding shell state.
#[derive(Debug, Clone)]
pub(in crate::shell) enum ShellGroupKind {
    Coprocess {
        name: Option<String>,
        span: ShellSpan,
    },
    /// `{ ...; }`: runs in the current shell; state changes persist.
    Brace,
    /// A literal case whose arm selection the parser simplified. Retain the
    /// comparison headers independently of that simplification.
    Case {
        patterns: Vec<CaseLocalePattern>,
    },
    /// A compound command followed by its own redirections: `items` holds the
    /// redirections as a null command, then the compound command, then any
    /// pipeline stages the redirected command feeds. The redirections apply
    /// to the body only and are undone after it.
    Redirected,
    /// `( ... )`: runs in a subshell; state changes do not escape.
    Subshell,
    /// Runs concurrently with the following list.
    Background,
    /// Compound pipeline stages run concurrently in isolated shells.
    CompoundPipeline,
    /// if/for/while/until conditions and bodies: commands run only on some
    /// paths, so their assignments are not statically certain. `entry` is set
    /// when a constant condition runs a body that always reaches its end, so
    /// the first pass is certain; it holds the condition's command name, which
    /// a function can shadow, or None for `(( N ))`. `read_condition` marks
    /// a `while` loop whose whole condition is one `read` command, the first
    /// item, so each iteration's binding is the next line of its input.
    Conditional {
        entry: Option<Option<String>>,
        read_condition: bool,
    },
    ShortCircuit(Option<(ShellSpan, bool)>),
    /// Commands no path reaches: the body of a loop whose constant condition
    /// never enters it, or what follows an unconditional `break` or
    /// `continue` in a loop body. `head` names the command that decided it,
    /// which a function, alias or disabled builtin of that name could change.
    Unreachable {
        head: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub(in crate::shell) struct ShellSimpleCommand {
    /// Prefix assignments (VAR=value). Persist only for a bare assignment
    /// statement; before a command word they scope to that command.
    pub assignments: Vec<ShellAssignment>,
    pub words: Vec<WordTok>,
    pub redirs: Vec<ShellRedirection>,
    /// Redirections trailing a compound command that runs in the current
    /// shell (`{ ...; }`, a loop, `if`, `case`). Assignments their expansions
    /// make persist, unlike a null command's here-document.
    pub compound_redirects: bool,
    pub span: ShellSpan,
}

#[derive(Debug, Clone)]
pub(in crate::shell) struct ShellAssignment {
    pub name: String,
    pub subscript: Option<WordTok>,
    pub value: WordTok,
    /// `NAME+=value`: the value extends what NAME already holds.
    pub append: bool,
    pub span: ShellSpan,
}

#[derive(Debug, Clone)]
pub(in crate::shell) struct ShellRedirection {
    pub kind: RedirKind,
    /// The source descriptor being redirected (0 for input forms, 1 for output
    /// forms, or an explicit `n>`). Preserved so ordered fd wiring is correct.
    pub fd: Option<u32>,
    /// `{name}` allocates or closes a runtime-selected descriptor.
    pub named_fd: Option<String>,
    /// The duplication target for `Dup` (`2>&1` → Fd(1), `2>&-` → Close).
    pub dup: Option<ShellDupTarget>,
    /// `&>`/`>&file`: this redirect affects stdout and stderr together.
    pub both: bool,
    /// The output operator overrides noclobber.
    pub force: bool,
    pub target: Option<WordTok>,
    pub heredoc: Option<HereDoc>,
    pub span: ShellSpan,
}

/// Source span covering `items`, so a region the walker did not analyze can
/// be reported as an explicit boundary rather than silently dropped.
pub(crate) fn shell_items_span(items: &[ShellItem]) -> Option<ShellSpan> {
    items
        .iter()
        .filter_map(|item| match item {
            ShellItem::Pipeline { cmds, .. } => match (cmds.first(), cmds.last()) {
                (Some(first), Some(last)) => Some(ShellSpan {
                    start: first.span.start,
                    end: last.span.end,
                }),
                _ => None,
            },
            ShellItem::Group { items, .. } | ShellItem::For { items, .. } => {
                shell_items_span(items)
            }
            ShellItem::Alternatives { arms, .. } => arms
                .iter()
                .filter_map(|arm| shell_items_span(arm))
                .reduce(merge_spans),
            ShellItem::UnwalkedExpansion { span }
            | ShellItem::Unsupported { span, .. }
            | ShellItem::UnboundedSpawn { span, .. }
            | ShellItem::ParseError { span, .. }
            | ShellItem::Function { span, .. } => Some(*span),
            // Its span is the case subject, outside the arm it opens.
            ShellItem::CaseMatch { .. } => None,
        })
        .reduce(merge_spans)
}

fn merge_spans(a: ShellSpan, b: ShellSpan) -> ShellSpan {
    ShellSpan {
        start: a.start.min(b.start),
        end: a.end.max(b.end),
    }
}
