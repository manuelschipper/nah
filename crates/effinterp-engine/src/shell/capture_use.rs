//! Positive evidence for a captured stdout value. The causal graph deals
//! with modeled destinations. These shell shapes bound uses the graph
//! cannot rule out, including expansions in diagnostics and redirections.

use effinterp_proto::{ExecutionAssurance, ExecutionEdgeKind, ExecutionNodeRef, Plan, Subject};

use super::lex::{self, RedirKind, Seg, ShellSpan, WordTok};
use super::parse::{self, ShellGroupKind, ShellItem, ShellSimpleCommand};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShellCaptureUse {
    Local,
    Header,
}

pub fn shell_capture_use(plan: &Plan, capture: ExecutionNodeRef) -> Option<ShellCaptureUse> {
    let graph = &plan.execution_graph;
    let child = &graph.nodes[capture.0 as usize];
    let (Subject::Shell { source, .. }, Some(span)) = (&child.subject, child.source_span) else {
        return None;
    };
    if child.assurance != ExecutionAssurance::Exact || child.streams.stdout.is_some() {
        return None;
    }
    // A single command with ordinary arguments in the substitution has no
    // descriptor changes that can route the captured stdout elsewhere.
    let body = parse_source(source)?;
    let [ShellItem::Pipeline { cmds, .. }] = body.as_slice() else {
        return None;
    };
    let [producer] = cmds.as_slice() else {
        return None;
    };
    if !producer.assignments.is_empty()
        || !producer.redirs.is_empty()
        || producer
            .words
            .first()
            .is_none_or(|head| parse::unquoted_literal_text(head).is_none())
        || !producer
            .words
            .iter()
            .flat_map(|word| &word.segs)
            .all(|segment| matches!(segment, Seg::Literal { .. } | Seg::Env { .. }))
    {
        return None;
    }
    let edge = graph
        .edges
        .iter()
        .find(|edge| edge.to == capture && edge.kind == ExecutionEdgeKind::Script && !edge.cycle)?;
    let Subject::Shell { source, .. } = &graph.nodes[edge.from.0 as usize].subject else {
        return None;
    };
    let items = parse_source(source)?;
    let span = ShellSpan {
        start: span.start,
        end: span.end,
    };
    let is_capture =
        |segment: &Seg| matches!(segment, Seg::CommandSub { span: found, .. } if *found == span);
    let mut commands = Vec::new();
    if !commands_in(&items, &mut commands) {
        return None;
    }
    let owner = commands.iter().copied().find(|cmd| {
        cmd.assignments
            .iter()
            .any(|assign| assign.value.segs.iter().any(is_capture))
            || cmd
                .words
                .iter()
                .any(|word| word.segs.iter().any(is_capture))
    })?;
    let name = match owner.assignments.as_slice() {
        [assign]
            if !assign.append
                && owner.words.is_empty()
                && owner.redirs.is_empty()
                && matches!(assign.value.segs.as_slice(), [segment] if is_capture(segment))
                && ordinary_binding(&assign.name) =>
        {
            Some(assign.name.as_str())
        }
        [] => None,
        _ => return None,
    };
    let uses_value = |segment: &Seg| match name {
        None => matches!(segment, Seg::CommandSub { quoted: true, .. } if is_capture(segment)),
        Some(name) => matches!(segment, Seg::Env { name: used, quoted: true } if used == name),
    };
    // Inline header expansion has no surviving binding. The request model
    // separately proves that this argument is accepted by the destination.
    if name.is_none() && header_command(owner, &uses_value) {
        return Some(ShellCaptureUse::Header);
    }
    let mut use_kind = ShellCaptureUse::Local;
    for cmd in commands {
        if name.is_some() && std::ptr::eq(cmd, owner) {
            continue;
        }
        if !cmd.assignments.is_empty() {
            return None;
        }
        if name.is_some() && header_command(cmd, &uses_value) {
            use_kind = ShellCaptureUse::Header;
        } else if !cmd.redirs.is_empty()
            || !(presence_test(cmd, &uses_value)
                || !std::ptr::eq(cmd, owner) && harmless_builtin(cmd, name))
        {
            return None;
        }
    }
    Some(use_kind)
}

fn parse_source(source: &str) -> Option<Vec<ShellItem>> {
    if source.len() > 16 * 1024 {
        return None;
    }
    let lexed = lex::lex(source);
    lexed
        .error
        .is_none()
        .then(|| parse::parse_shell_items(&lexed.toks, source.len() as u32))
}

fn commands_in<'a>(items: &'a [ShellItem], commands: &mut Vec<&'a ShellSimpleCommand>) -> bool {
    items.iter().all(|item| match item {
        ShellItem::Pipeline { cmds, .. } => {
            commands.extend(cmds);
            true
        }
        ShellItem::Group {
            kind:
                ShellGroupKind::Brace
                | ShellGroupKind::Case { .. }
                | ShellGroupKind::Subshell
                | ShellGroupKind::Conditional { .. }
                | ShellGroupKind::ShortCircuit(_),
            items,
        } => commands_in(items, commands),
        ShellItem::Alternatives { arms, .. } => arms.iter().all(|arm| commands_in(arm, commands)),
        _ => false,
    })
}

fn ordinary_binding(name: &str) -> bool {
    !matches!(
        name,
        "PATH" | "HOME" | "ENV" | "IFS" | "SHELL" | "PROMPT_COMMAND" | "CDPATH"
    ) && !["BASH", "ZSH", "PS", "HIST"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

fn word_is(word: &WordTok, text: &str) -> bool {
    parse::unquoted_literal_text(word).as_deref() == Some(text)
}

fn presence_test(cmd: &ShellSimpleCommand, uses_value: &impl Fn(&Seg) -> bool) -> bool {
    let value = match cmd.words.as_slice() {
        [head, flag, value] if word_is(head, "test") && word_is(flag, "-n") => value,
        [head, flag, value, end]
            if word_is(head, "[") && word_is(flag, "-n") && word_is(end, "]") =>
        {
            value
        }
        _ => return false,
    };
    matches!(value.segs.as_slice(), [segment] if uses_value(segment))
}

fn harmless_builtin(cmd: &ShellSimpleCommand, name: Option<&str>) -> bool {
    if let [head, arguments @ ..] = cmd.words.as_slice()
        && word_is(head, "echo")
    {
        return arguments
            .iter()
            .all(|word| parse::unquoted_literal_text(word).is_some());
    }
    match cmd.words.as_slice() {
        [head] => word_is(head, "exit"),
        [head, value] => {
            word_is(head, "set") && word_is(value, "-e")
                || word_is(head, "unset") && name.is_some_and(|name| word_is(value, name))
        }
        _ => false,
    }
}

fn header_command(cmd: &ShellSimpleCommand, uses_value: &impl Fn(&Seg) -> bool) -> bool {
    if !cmd.assignments.is_empty()
        || !cmd.words.first().is_some_and(|word| word_is(word, "curl"))
        || !cmd.redirs.iter().all(|redir| {
            redir.kind == RedirKind::Out
                && redir.fd.unwrap_or(1) == 1
                && redir.named_fd.is_none()
                && !redir.both
                && redir
                    .target
                    .as_ref()
                    .is_some_and(|word| word_is(word, "/dev/null"))
        })
    {
        return false;
    }
    let mut header = false;
    for pair in cmd.words.windows(2) {
        let [option, word] = pair else { unreachable!() };
        if parse::unquoted_literal_text(word).is_some() {
            continue;
        }
        if header
            || !(word_is(option, "-H") || word_is(option, "--header"))
            || !matches!(word.segs.as_slice(), [Seg::Literal { text, quoted: true }, segment]
                if (text.eq_ignore_ascii_case("Authorization: Bearer ")
                    || text.eq_ignore_ascii_case("Authorization: token "))
                    && uses_value(segment))
        {
            return false;
        }
        header = true;
    }
    header
}
