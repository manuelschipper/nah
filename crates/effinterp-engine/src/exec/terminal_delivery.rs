use std::ops::Range;

use effinterp_proto::{
    BoundaryClass, BoundaryReason, CoverageLevel, Domain, Effect, ExecutionEdgeKind, Modality,
    Operation, ProvenanceKind, ProvenanceRef, ResourceExpr, Subject,
};

use crate::builder::{KNOWN_DOMAINS, PlanBuilder};
use crate::models::InvocationCtx;
use crate::models::common::{arg_node, code_execution, unrecognized_arguments_boundary};
use crate::nest::{Transition, word_resource};
use crate::paths::resolve_fs_path;
use crate::value::unresolved_resource;
use crate::word::Word;

use super::command_boundaries::command_boundary;
use super::path_search::host_configured_search_path;
use super::program_identity::established_program;

/// A submitted line runs in the receiver's shell. Typed text waits in its
/// line editor, and a direct argv starts without shell interpretation.
enum TerminalText {
    Submitted {
        source: String,
        trailing: Option<(usize, String)>,
    },
    Typed(String),
    Argv,
}

struct TerminalPayload<'a> {
    start: usize,
    text: TerminalText,
    inherit_environment: bool,
    cwd: Option<(&'a str, usize)>,
}

/// Analyze terminal delivery from an established carrier using the receiver's cwd and environment.
/// Text that the carrier only types supplies candidates without launching them.
pub(super) fn terminal_carrier(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    command: &str,
    arg0: ProvenanceRef,
) -> bool {
    if command != "herdr"
        || !ctx
            .argv
            .first()
            .is_some_and(|word| established_program(word, ctx.os_dialect(builder)))
    {
        return false;
    }
    let mut unknown = Vec::new();
    let Some((start, text)) = herdr_terminal_payload(ctx, &mut unknown) else {
        return false;
    };
    let model_node = builder.node(
        ProvenanceKind::ModelApplication {
            model: "terminal/carrier@v0".to_string(),
        },
        &[arg0],
    );
    unrecognized_arguments_boundary(builder, model_node, &KNOWN_DOMAINS, &unknown);
    deliver_terminal_text(
        builder,
        ctx,
        model_node,
        arg0,
        command,
        TerminalPayload {
            start,
            text,
            inherit_environment: false,
            cwd: None,
        },
    );
    true
}

fn deliver_terminal_text(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    arg0: ProvenanceRef,
    command: &str,
    payload: TerminalPayload<'_>,
) {
    let TerminalPayload {
        start,
        text,
        inherit_environment,
        cwd,
    } = payload;
    let cwd = cwd.map(|(path, index)| (path, arg_node(builder, ctx, index as u32)));
    let (transition, trailing) = match text {
        TerminalText::Typed(text) => {
            terminal_input(builder, ctx, model_node, arg0, command, start, text);
            return;
        }
        TerminalText::Submitted { source, trailing } => (
            terminal_shell(ctx, source, inherit_environment, cwd),
            trailing,
        ),
        TerminalText::Argv => {
            let words = &ctx.argv[start..];
            let transition = terminal_transition(
                ctx,
                Transition::exec(words.iter().map(word_resource).collect(), words.to_vec()),
                inherit_environment,
                cwd,
            )
            .argv_provenance(Some(
                &ctx.argv_provenance_range(builder, start..ctx.argv.len()),
            ));
            (transition, None)
        }
    };
    let end = trailing
        .as_ref()
        .map_or(ctx.argv.len(), |(index, _)| *index);
    terminal_submission(
        builder,
        ctx,
        model_node,
        arg0,
        command,
        start..end,
        transition,
    );
    if let Some((index, text)) = trailing {
        terminal_input(builder, ctx, model_node, arg0, command, index, text);
    }
}

fn terminal_shell(
    ctx: &InvocationCtx<'_>,
    source: String,
    inherit_environment: bool,
    cwd: Option<(&str, ProvenanceRef)>,
) -> Transition {
    terminal_transition(
        ctx,
        Transition::file(Subject::Shell {
            source,
            cwd: cwd.map(|(path, _)| path.to_owned()),
            context: Default::default(),
        }),
        inherit_environment,
        cwd,
    )
}

fn terminal_transition(
    ctx: &InvocationCtx<'_>,
    transition: Transition,
    inherit_environment: bool,
    cwd: Option<(&str, ProvenanceRef)>,
) -> Transition {
    let (path, cwd_node) = cwd.unzip();
    let transition = transition
        .kind(ExecutionEdgeKind::ToolModel)
        .source_cwd(path)
        .runtime_cwd(path)
        .exec_cwd(path)
        .cwd(
            Some(path.map_or_else(
                || ResourceExpr::Parameter {
                    name: "terminal_cwd".to_string(),
                },
                |path| resolve_fs_path(path, None),
            )),
            cwd_node,
        )
        .inherit_environment(inherit_environment);
    if !inherit_environment
        && ctx
            .nest
            .host_environment_context()
            .is_some_and(|context| context.env.contains_key("PATH"))
    {
        // Resetting the sender's bindings marks known names unset. The
        // receiving shell owns PATH, so its value is still unobserved.
        transition.environment(
            [("PATH".into(), Some(host_configured_search_path()))].into(),
            Default::default(),
            Default::default(),
        )
    } else {
        transition
    }
}

/// Type literal text into another terminal without submitting it. Nothing
/// runs until someone presses Enter there, so the programs the text names are
/// candidates, not launches. The text is analyzed as the receiver's shell
/// would read it only to find those programs, and that analysis is discarded;
/// each candidate is stated as code handed to the terminal, carrying the text.
fn terminal_input(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    arg0: ProvenanceRef,
    command: &str,
    start: usize,
    text: String,
) {
    builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
    let mut provenance = vec![model_node];
    provenance.extend((start..ctx.argv.len()).map(|index| arg_node(builder, ctx, index as u32)));
    let checkpoint = builder.checkpoint();
    let first_effect = builder.effects_len();
    ctx.nest.nest(
        builder,
        terminal_shell(ctx, text.clone(), false, None),
        &provenance,
        ctx.depth,
    );
    let mut candidates = Vec::new();
    for index in first_effect..builder.effects_len() {
        if builder.effect_operation(index) == Some("process.exec")
            && let Some(resource @ ResourceExpr::Concrete { .. }) = builder.effect_resource(index)
            && !candidates.contains(resource)
        {
            candidates.push(resource.clone());
        }
    }
    builder.rollback(checkpoint);
    if candidates.is_empty() {
        candidates.push(unresolved_resource("process"));
    }
    for resource in candidates {
        builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Exact,
            id: Default::default(),
            operation: Operation::new("process.code_execution"),
            resource,
            attributes: [("source", "terminal_input"), ("text", text.as_str())]
                .into_iter()
                .map(|(name, value)| {
                    (
                        name.to_string(),
                        effinterp_proto::AttrValue::String(value.to_string()),
                    )
                })
                .collect(),
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance: provenance.clone(),
        });
    }
    terminal_receiver_state(
        builder,
        arg0,
        &format!(
            "{command:?} types the literal text into the receiver terminal, but whether that terminal submits it is not statically recoverable"
        ),
    );
}

/// Analyze shell input or argv delivered to a terminal. Its cwd comes from
/// an explicit pane start directory or the receiving session.
fn terminal_submission(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    arg0: ProvenanceRef,
    command: &str,
    payload: Range<usize>,
    transition: Transition,
) {
    builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
    code_execution(
        effinterp_proto::RequestAssurance::Exact,
        builder,
        ctx,
        model_node,
        Some(payload.start as u32),
        "argument",
        Default::default(),
    );
    let mut provenance = vec![model_node];
    provenance.extend(payload.map(|index| arg_node(builder, ctx, index as u32)));
    let first_effect = builder.effects_len();
    ctx.nest.nest(builder, transition, &provenance, ctx.depth);
    if let Some(effect) = (first_effect..builder.effects_len())
        .find(|index| builder.effect_operation(*index) == Some("process.exec"))
    {
        builder.set_effect_string_attribute(effect, "delivery", "terminal");
    }
    terminal_receiver_state(
        builder,
        arg0,
        &format!(
            "{command:?} delivers the literal command, but the receiver terminal state is not statically recoverable"
        ),
    );
}

/// Herdr removes the global session selector before dispatch. At the pane
/// leaf the target precedes verbatim text or keys, including dashed words.
fn herdr_terminal_payload(
    ctx: &InvocationCtx<'_>,
    unknown: &mut Vec<(u32, String)>,
) -> Option<(usize, TerminalText)> {
    let mut words = Vec::new();
    let mut index = 1;
    let mut end_of_options = false;
    while let Some(word) = ctx.argv.get(index) {
        let text = word.as_literal();
        if !end_of_options {
            match text {
                Some("--") => end_of_options = true,
                Some("--session") => {
                    ctx.argv.get(index + 1)?;
                    index += 2;
                    continue;
                }
                Some(text) if text.starts_with("--session=") => {
                    index += 1;
                    continue;
                }
                _ => {}
            }
        }
        if words.len() < 3 {
            match text? {
                "-h"
                | "--help"
                | "-V"
                | "--version"
                | "--default-config"
                | "--skill"
                | "--remote"
                | "--machine"
                | "--remote-keybindings"
                    if !end_of_options =>
                {
                    return None;
                }
                text if !end_of_options
                    && (text.starts_with("--remote=") || text.starts_with("--machine=")) =>
                {
                    return None;
                }
                "--" if words.len() == 2 => {
                    index += 1;
                    continue;
                }
                text if !end_of_options && text.starts_with('-') && text != "-" => {
                    unknown.push((index as u32, text.to_string()));
                    index += 1;
                    continue;
                }
                _ => {}
            }
        }
        words.push((index, word));
        index += 1;
    }
    let [(_, group), (_, action), (_, _target), payload @ ..] = words.as_slice() else {
        return None;
    };
    if group.as_literal()? != "pane" {
        return None;
    }
    let start = payload.first()?.0;
    let words = payload.iter().map(|(_, word)| *word);
    let text = match action.as_literal()? {
        "run" | "send-text" => {
            let payload = words
                .map(Word::as_literal)
                .collect::<Option<Vec<_>>>()?
                .join(" ");
            if payload.is_empty() {
                return None;
            }
            if action.as_literal() == Some("run") {
                TerminalText::Submitted {
                    source: payload,
                    trailing: None,
                }
            } else {
                TerminalText::Typed(payload)
            }
        }
        "send-keys" => terminal_keys(payload.iter().copied(), false)?,
        _ => return None,
    };
    Some((start, text))
}

/// Keep submitted lines in one shell source so later lines can use state
/// established by earlier ones. A trailing line remains terminal input.
fn terminal_keys<'a>(
    keys: impl IntoIterator<Item = (usize, &'a Word)>,
    literal: bool,
) -> Option<TerminalText> {
    let mut source = String::new();
    let mut line = String::new();
    let mut line_start = None;
    for (index, word) in keys {
        let Some(key) = word.as_literal() else {
            line.clear();
            break;
        };
        if !literal {
            if matches!(key, "Enter" | "enter" | "Return" | "C-m") {
                if !line.is_empty() || !source.is_empty() {
                    source.push_str(&line);
                    source.push('\n');
                }
                line.clear();
                line_start = None;
                continue;
            }
            if key.starts_with("C-")
                || key.starts_with("M-")
                || key.starts_with("ctrl+")
                || matches!(
                    key,
                    "Escape"
                        | "esc"
                        | "BSpace"
                        | "Tab"
                        | "Space"
                        | "Up"
                        | "Down"
                        | "Left"
                        | "Right"
                )
            {
                // An editor key can change any part of the current line.
                line.clear();
                break;
            }
        }
        line_start.get_or_insert(index);
        line.push_str(key);
    }
    let trailing = line_start
        .filter(|_| !line.is_empty())
        .map(|index| (index, line));
    if source.pop().is_some() {
        Some(TerminalText::Submitted { source, trailing })
    } else {
        trailing.map(|(_, line)| TerminalText::Typed(line))
    }
}

pub(crate) fn terminal_delivery(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    arg0: ProvenanceRef,
) {
    let mut unknown = Vec::new();
    let selected = if ctx
        .argv
        .first()
        .is_some_and(|word| established_program(word, ctx.os_dialect(builder)))
    {
        tmux_terminal_payload(ctx.argv, &mut unknown)
    } else {
        Err("the executable is not the installed multiplexer")
    };
    unrecognized_arguments_boundary(builder, model_node, &KNOWN_DOMAINS, &unknown);
    match selected {
        Ok(Some(payload)) => deliver_terminal_text(builder, ctx, model_node, arg0, "tmux", payload),
        Ok(None) => {}
        Err(detail) => super::unmodeled(
            builder,
            arg0,
            &format!("no model for command \"tmux\": {detail}"),
        ),
    }
}

fn tmux_terminal_payload<'a>(
    argv: &'a [Word],
    unknown: &mut Vec<(u32, String)>,
) -> Result<Option<TerminalPayload<'a>>, &'static str> {
    let server = tmux_options(argv, 1, "fLSTc", "2CDdhlNquUvV", "hV", unknown)
        .ok_or("no literal subcommand")?;
    if server.flags.contains(['h', 'V']) {
        return Ok(None);
    }
    if server.flags.contains(['c', 'D']) {
        return Err("server options select a different invocation mode");
    }
    let subcommand = argv
        .get(server.operand)
        .and_then(Word::as_literal)
        .ok_or("no literal subcommand")?;
    let (values, booleans) = match subcommand {
        "send-keys" | "send" => ("cNt", "FHKlMRX"),
        "new-window" | "neww" => ("ceFnt", "abdkPS"),
        "new-session" | "new" => ("cefFnstxy", "AdDEPX"),
        "split-window" | "splitw" => ("celtFp", "bdfhIvPZ"),
        _ => return Err("subcommand delivers into a session selected at runtime"),
    };
    let TmuxOptions {
        operand: start,
        flags,
        cwd,
    } = tmux_options(argv, server.operand + 1, values, booleans, "?", unknown)
        .ok_or("subcommand operands are not recoverable")?;
    if flags.contains('?') {
        return Ok(None);
    }
    let inherit_environment = matches!(subcommand, "new-session" | "new");
    if inherit_environment && flags.contains('t') {
        return Err("new-session joins a target group");
    }
    let args = &argv[start..];
    let keys = matches!(subcommand, "send-keys" | "send");
    let text = if keys {
        if flags.contains(['X', 'M']) {
            return Ok(None);
        }
        if flags.contains('H') {
            let bytes = args
                .iter()
                .map(Word::as_literal)
                .collect::<Option<Vec<_>>>()
                .ok_or("hexadecimal key operands are not recoverable")?
                .into_iter()
                .filter_map(tmux_hex_byte)
                .collect::<Vec<_>>();
            if bytes.is_empty() {
                return Ok(None);
            }
            let text = String::from_utf8(bytes)
                .ok()
                .filter(|text| !text.chars().any(char::is_control))
                .ok_or("hexadecimal keys deliver control or non-text bytes")?;
            Some(TerminalText::Typed(text))
        } else {
            terminal_keys((start..).zip(args), flags.contains('l'))
        }
    } else {
        match args {
            [] => None,
            [line] => line
                .as_literal()
                .filter(|line| !line.is_empty())
                .map(|line| TerminalText::Submitted {
                    source: line.to_string(),
                    trailing: None,
                }),
            _ => Some(TerminalText::Argv),
        }
    }
    .ok_or("terminal payload is not recoverable")?;
    Ok(Some(TerminalPayload {
        start,
        text,
        inherit_environment,
        cwd: cwd.filter(|_| !keys),
    }))
}

/// tmux uses strtol in base 16 and skips operands outside the byte range.
fn tmux_hex_byte(word: &str) -> Option<u8> {
    let word = word.trim_start_matches(|ch: char| ch.is_ascii_whitespace());
    let negative = word.starts_with('-');
    let digits = word.strip_prefix(['+', '-']).unwrap_or(word);
    let digits = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
        .unwrap_or(digits);
    if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let byte = u8::from_str_radix(digits, 16).ok()?;
    (!negative || byte == 0).then_some(byte)
}

struct TmuxOptions<'a> {
    operand: usize,
    flags: String,
    cwd: Option<(&'a str, usize)>,
}

/// Both tmux option scopes stop at the first operand. A rejected flag
/// consumes only its own word, while a recognized value flag owns its value.
fn tmux_options<'a>(
    argv: &'a [Word],
    mut index: usize,
    values: &str,
    booleans: &str,
    exits: &str,
    unknown: &mut Vec<(u32, String)>,
) -> Option<TmuxOptions<'a>> {
    let mut flags = String::new();
    let mut cwd = None;
    while let Some(word) = argv.get(index) {
        let text = word.as_literal()?;
        if text == "--" {
            index += 1;
            break;
        }
        if !text.starts_with('-') || text == "-" {
            break;
        }
        let flag_index = index;
        index += 1;
        if text.starts_with("--") {
            unknown.push((flag_index as u32, text.to_string()));
            continue;
        }
        let mut characters = text[1..].chars();
        while let Some(character) = characters.next() {
            if exits.contains(character) {
                flags.push(character);
                return Some(TmuxOptions {
                    operand: index,
                    flags,
                    cwd,
                });
            }
            if booleans.contains(character) {
                flags.push(character);
            } else if values.contains(character) {
                flags.push(character);
                let (value, value_index) = if characters.as_str().is_empty() {
                    let value = argv.get(index)?.as_literal();
                    index += 1;
                    (value, index - 1)
                } else {
                    (Some(characters.as_str()), flag_index)
                };
                if character == 'c' {
                    // tmux expands formats and resolves relative paths in the session.
                    cwd = value
                        .filter(|path| path.starts_with('/') && !path.contains('#'))
                        .map(|path| (path, value_index));
                }
                break;
            } else {
                unknown.push((flag_index as u32, format!("-{character}")));
            }
        }
    }
    Some(TmuxOptions {
        operand: index,
        flags,
        cwd,
    })
}

/// The carrier is modeled and its payload analyzed; what stays outside the
/// plan is the receiving terminal session and how it handles the payload.
fn terminal_receiver_state(builder: &mut PlanBuilder, arg0: ProvenanceRef, detail: &str) {
    command_boundary(
        builder,
        arg0,
        BoundaryReason::TERMINAL_RECEIVER_STATE,
        BoundaryClass::Unmodeled,
        &KNOWN_DOMAINS,
        detail,
    );
}
