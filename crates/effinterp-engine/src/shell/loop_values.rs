//! Loop values: the members of a `for` list, the lines a `while read`
//! loop reads and the choices a `select` menu offers, each walked as one
//! iteration bound to its value, so a body that runs code from a value
//! (`node -e "$c"`, `sh "$f"`) is judged on every value rather than on one
//! unknown binding. The statement walk hands a `for` or `select` item to
//! `walk_for_loop`. A `for` list needs words, globs included, that expand
//! to known members (`finite_for_value`); the members are walked in order
//! (`walk_iterations`). A body that deletes the value a glob bound deletes
//! entries of all the pattern matched, so that delete is stated once more
//! over the pattern (`state_pattern_deletes`), as `rm -rf *` states it. A
//! list walked under one binding instead fails closed
//! where its body takes unread values as code
//! (`fail_closed_on_unread_values`). The lines of a `while read` loop over
//! literal input or a named file (`read_loop`, `walk_read_loop`) and the
//! members a `select` offers (`walk_choices`) are walked the same way
//! (`Iterations`). A `for (( ))` loop whose header evaluates is walked one
//! iteration per counter value (`walk_counted_arithmetic`). Their verdicts
//! are the `loop-values.*` corpus rows; the same fan-out through `xargs` is
//! the `Xargs` model's `XargsCut` (`models/subprocess/xargs.rs`).

use effinterp_proto::{
    AttrValue, BoundaryReason, CommandShell, Effect, ProvenanceKind, ProvenanceNode, ProvenanceRef,
    ResourceExpr, ResourceIdentity, ResourcePattern,
};

use crate::builder::{PlanBuilder, ScriptInterpreter};
use crate::flow::FlowRef;
use crate::nest::{RegionEntryFilesystem, SourceResolution};
use crate::value::{SemanticValue, SemanticValueKind, join_branches};
use crate::word::{Word, WordPart};

use super::captured_file::command_substitution_file_path;
use super::eval::command_substitution::spelled_text;
use super::eval::conditional_shell_state::ConditionalShellState;
use super::eval::redirection::redirected_file;
use super::eval::source_and_eval::note_expanded_assignments;
use super::eval::variable_binding::loop_variable_binding::{
    bind_loop_variable, captured_for_list_fields, for_list_producers,
};
use super::eval::variable_binding::read_builtin::{
    READ_OPTIONS_WITH_VALUE, ReadDialect, bind_read_array, read_ifs, read_loop_lines,
};
use super::eval::word_expansion::field_splitting::{
    effective_ifs, known_list_fields, pid_stays_one_word,
};
use super::lex::RedirKind;
use super::lex::{Seg, ShellSpan, WordTok};
use super::name_tables::merge_name_tables;
use super::parse::ShellItem;
use super::shell_env::{ArrayValue, ShellEnv};
use super::{CapturedName, Shell, Termination, eval, literal_word_text, parse};

mod printed_items;
pub(super) use printed_items::{
    PrintedItemLoop, producer_prints_to_loop, state_printed_item_deletes,
};

/// Whether `body` names the single foreground command of a nonempty
/// literal `for` list and `later` names a command of the following pipeline.
/// The caller checks that both effects were reached unconditionally.
pub fn literal_for_body_precedes(source: &str, body: (u32, u32), later: (u32, u32)) -> bool {
    let lexed = super::lex::lex(source);
    if lexed.error.is_some() {
        return false;
    }
    let items = parse::parse_shell_items(&lexed.toks, source.len() as u32);
    let [
        ShellItem::For {
            values: Some(values),
            arithmetic: None,
            select: false,
            items: body_items,
            ..
        },
        ShellItem::Pipeline {
            cmds: following,
            conditional: false,
            short_circuit: None,
        },
    ] = items.as_slice()
    else {
        return false;
    };
    let [
        ShellItem::Pipeline {
            cmds,
            conditional: false,
            short_circuit: None,
        },
    ] = body_items.as_slice()
    else {
        return false;
    };
    let [command] = cmds.as_slice() else {
        return false;
    };
    !values.is_empty()
        && values
            .iter()
            .all(|word| super::is_fixed_literal_word(word, super::WordExpansions::COMMAND_WORD))
        && (command.span.start, command.span.end) == body
        && following
            .iter()
            .any(|cmd| (cmd.span.start, cmd.span.end) == later)
}

/// Whether a loop body reaches its end on every iteration. `break`,
/// `continue`, `return` and `exit` each leave part of the body reached only
/// on some paths, and a construct this frontend does not walk could hold one,
/// so only a body free of all of them turns a fixed iteration list into a
/// fixed sequence of unconditional iterations.
pub(super) fn body_runs_every_iteration(items: &[ShellItem]) -> bool {
    body_runs_none_of(items, &["break", "continue", "return", "exit"])
}

/// Whether no command of `items`, at any depth, is one of the loop-control
/// `names`; a construct this frontend does not walk could run any of them.
fn body_runs_none_of(items: &[ShellItem], names: &[&str]) -> bool {
    items.iter().all(|item| match item {
        ShellItem::Pipeline { cmds, .. } => cmds.iter().all(|cmd| {
            !cmd.words
                .first()
                .and_then(parse::unquoted_literal_text)
                .is_some_and(|name| names.contains(&name.as_str()))
        }),
        ShellItem::Group { items, .. } | ShellItem::For { items, .. } => {
            body_runs_none_of(items, names)
        }
        ShellItem::Alternatives { arms, .. } => {
            arms.iter().all(|arm| body_runs_none_of(arm, names))
        }
        ShellItem::Function { .. }
        | ShellItem::UnboundedSpawn { .. }
        | ShellItem::CaseMatch { .. } => true,
        ShellItem::Unsupported { .. }
        | ShellItem::UnwalkedExpansion { .. }
        | ShellItem::ParseError { .. } => false,
    })
}

/// The source span from the first to the last command `item` runs in place;
/// a function definition runs none.
fn item_command_span(item: &ShellItem) -> Option<(u32, u32)> {
    let spans = |items: &[ShellItem]| {
        let spans = items
            .iter()
            .filter_map(item_command_span)
            .collect::<Vec<_>>();
        Some((spans.first()?.0, spans.last()?.1))
    };
    match item {
        ShellItem::Pipeline { cmds, .. } => Some((cmds.first()?.span.start, cmds.last()?.span.end)),
        ShellItem::Group { items, .. } | ShellItem::For { items, .. } => spans(items),
        ShellItem::Alternatives { arms, .. } => {
            let arms = arms.iter().filter_map(|arm| spans(arm)).collect::<Vec<_>>();
            Some((
                arms.iter().map(|span| span.0).min()?,
                arms.iter().map(|span| span.1).max()?,
            ))
        }
        ShellItem::Function { .. }
        | ShellItem::UnboundedSpawn { .. }
        | ShellItem::CaseMatch { .. }
        | ShellItem::Unsupported { .. }
        | ShellItem::UnwalkedExpansion { .. }
        | ShellItem::ParseError { .. } => None,
    }
}

/// The body commands that loop control lets run on every item, as source
/// spans: what a delete of the
/// bound item takes of every item (`state_pattern_deletes`,
/// `state_printed_item_deletes`, `narrow_skipped_glob_deletes`). A top-level
/// body item qualifies when neither it nor an item before it holds `break`,
/// `continue`, `return` or `exit`, and no item after it holds `break`,
/// `return` or `exit`; a `continue` after it still lets every item reach
/// it. A guard (`&&`, `||`, `if`) is no loop control: what it runs keeps the
/// guard's own condition on its effects. `rm -f "$f" || true` deletes every
/// item; `rm -f "$f"; break` deletes one.
#[derive(Clone)]
pub(super) struct EveryIterationCommands {
    spans: Vec<(u32, u32)>,
}

impl EveryIterationCommands {
    /// The commands of `body`, at the source offset the walk will record
    /// them under.
    pub(super) fn of(builder: &PlanBuilder, body: &[ShellItem]) -> Self {
        let offset = builder.current_source_span_offset();
        let spans = body
            .iter()
            .enumerate()
            .take_while(|(index, _)| body_runs_every_iteration(&body[..=*index]))
            .filter(|(index, _)| {
                body_runs_none_of(&body[*index + 1..], &["break", "return", "exit"])
            })
            .filter_map(|(_, item)| {
                let (start, end) = item_command_span(item)?;
                Some((start + offset, end + offset))
            })
            .collect();
        Self { spans }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    /// Whether effect `index` comes from one of these commands: one of the
    /// spans its execution was launched from lies inside one
    /// (`PlanBuilder::effect_launch_spans`).
    pub(super) fn ran(&self, builder: &PlanBuilder, index: usize) -> bool {
        builder.effect_launch_spans(index).iter().any(|span| {
            self.spans
                .iter()
                .any(|(start, end)| *start <= span.start && span.end <= *end)
        })
    }
}

/// Whether a loop body runs `ssh` or `scp`, read off a literal command head.
/// A loop with such a remote command in its body is not walked once per
/// member: it keeps the single walk under an unknown binding.
pub(super) fn body_has_remote_command(items: &[ShellItem]) -> bool {
    items.iter().any(|item| match item {
        ShellItem::Pipeline { cmds, .. } => cmds.iter().any(|cmd| {
            cmd.words
                .first()
                .and_then(parse::unquoted_literal_text)
                .is_some_and(|head| matches!(head.as_str(), "ssh" | "scp"))
        }),
        ShellItem::Group { items, .. } | ShellItem::For { items, .. } => {
            body_has_remote_command(items)
        }
        ShellItem::Alternatives { arms, .. } => arms.iter().any(|arm| body_has_remote_command(arm)),
        ShellItem::Function { .. }
        | ShellItem::UnboundedSpawn { .. }
        | ShellItem::CaseMatch { .. } => false,
        ShellItem::Unsupported { .. }
        | ShellItem::UnwalkedExpansion { .. }
        | ShellItem::ParseError { .. } => false,
    })
}

/// Where a loop body certainly leaves the loop on its first iteration: a
/// top-level `exit`, `return` or `break` (`break 1`) that every iteration
/// reaches, and whether it also ends the walk (`exit`, `return`) rather
/// than only the loop (`break`). A name the script may redefine as a
/// function leaves nothing certain.
fn first_iteration_leaves(items: &[ShellItem], env: &ShellEnv) -> Option<(usize, bool)> {
    items.iter().enumerate().find_map(|(stop, item)| {
        let ShellItem::Pipeline {
            cmds,
            conditional: false,
            ..
        } = item
        else {
            return None;
        };
        let [cmd] = cmds.as_slice() else {
            return None;
        };
        if !cmd.redirs.is_empty() || !cmd.assignments.is_empty() {
            return None;
        }
        let words = cmd
            .words
            .iter()
            .map(parse::unquoted_literal_text)
            .collect::<Option<Vec<_>>>()?;
        let terminates = match words.as_slice() {
            [head, ..] if head == "exit" => true,
            // Outside a function or sourced file `return` fails and the
            // iteration goes on, as the walk treats it.
            [head, ..] if head == "return" && (env.sourced || !env.active.is_empty()) => true,
            [head] if head == "break" => false,
            [head, level] if head == "break" && level == "1" => false,
            _ => return None,
        };
        (!env.may_redefine(&words[0]) && body_runs_every_iteration(&items[..stop]))
            .then_some((stop, terminates))
    })
}

/// Which iterations a list of members runs.
#[derive(Clone, Copy, PartialEq)]
enum Iterations<'a> {
    /// A `for` list: every member, in order.
    ForList,
    /// Known members and unread expansions in list order. The slice carries
    /// the producers which can supply the unread values.
    PartialForList(&'a [FlowRef]),
    /// The lines of a `while read` loop: in order, each only while no
    /// earlier iteration consumed the input that holds it.
    ReadLines,
    /// A `select` menu: whichever members its input chooses, in any order
    /// and any number of times, or an empty value for a choice that names
    /// none. They are walked in the order `walk_choices` gives.
    SelectChoices,
}

#[derive(Clone, Copy, PartialEq)]
enum ListFields {
    Bash,
    Zsh { split: bool, glob: bool },
    Unresolved,
}

/// An expanded word can be fixed even when only the launch that supplies
/// its PID is known at plan time.
fn fixed_list_word(word: &Word) -> bool {
    word.parts.iter().all(|part| match part {
        WordPart::Literal(_) => true,
        WordPart::Value(value) => value.background_launch().is_some(),
        _ => false,
    })
}

fn known_list_parameter<'a>(
    builder: &PlanBuilder,
    env: &'a ShellEnv,
    name: &str,
) -> Option<&'a str> {
    let entry = env.vars.get(&env.reference_target(name)?)?;
    if !matches!(
        entry.captured_name,
        CapturedName::Visible | CapturedName::ObservedFile
    ) || entry.unresolved_default_override
    {
        return None;
    }
    entry.literal_in_condition(builder, &env.chain_held)
}

/// Whether a list word may expand to no field without the call establishing
/// that it does. A quoted part, nonempty literal text or a number leaves a
/// field, and so does a lone variable whose known text splits into some or
/// that holds a background job's PID, or a quoted `"${A[@]}"` or `"$@"`
/// whose known members are not none. An
/// unquoted variable the call itself emptied (`VarEntry::spelled_by_call`:
/// `X=`, `unset X`) expands to none for certain. Anything else, such as a
/// variable the host shows unset or empty, `${X:-}`, `$1`, `$*`, `"$@"` or
/// `"${A[@]}"`, may expand to none here and to fields in the agent's shell,
/// which may hold other values: its list holds zero or more unknown fields,
/// never certainly none.
fn vanishes_unestablished(builder: &PlanBuilder, env: &ShellEnv, word: &WordTok) -> bool {
    let keeps_a_field = word.segs.iter().any(|seg| match seg {
        Seg::Literal { text, quoted } => *quoted || !text.is_empty(),
        Seg::Env { quoted, .. }
        | Seg::Param { quoted, .. }
        | Seg::Positional { quoted, .. }
        | Seg::ArrayIndex { quoted, .. }
        | Seg::CommandSub { quoted, .. }
        | Seg::ScriptSource { quoted, .. }
        | Seg::BackgroundPid { quoted } => *quoted,
        Seg::AllArgs { quoted, joined } => *quoted && *joined,
        Seg::Arith { .. } | Seg::ShellPid => true,
        _ => false,
    });
    if keeps_a_field {
        return false;
    }
    if word
        .segs
        .iter()
        .all(|seg| matches!(seg, Seg::Env { name, quoted: false } if env.spelled_by_call(name)))
    {
        return false;
    }
    match word.segs.as_slice() {
        [
            Seg::Env {
                name,
                quoted: false,
            },
        ] => {
            let known_fields = known_list_parameter(builder, env, name).is_some_and(|text| {
                captured_for_list_fields(env, text).is_some_and(|fields| !fields.is_empty())
            });
            // A background job's PID is one field unless IFS splits digits.
            let background_pid = pid_stays_one_word(env)
                && env
                    .reference_target(name)
                    .and_then(|target| env.vars.get(&target))
                    .and_then(|entry| entry.observed_word(builder, &env.chain_held))
                    .is_some_and(|word| {
                        word.as_literal().is_none()
                            && fixed_list_word(word)
                            && !word.parts.is_empty()
                    });
            !known_fields && !background_pid
        }
        [Seg::ArrayAll { name, quoted: true }] => !env.arrays.get(name).is_some_and(|array| {
            let candidates = array.candidates();
            !candidates.is_empty() && candidates.iter().all(|members| !members.is_empty())
        }),
        [Seg::AllArgs { quoted: true, .. }] => env
            .positional
            .as_ref()
            .is_none_or(|arguments| arguments.lists().any(<[_]>::is_empty)),
        _ => true,
    }
}

/// Whether a capture's sole command names a shell function in scope.
fn function_list_producer(env: &ShellEnv, source: &str) -> bool {
    let lexed = super::lex::lex(source);
    if lexed.error.is_some() {
        return false;
    }
    let items = parse::parse_shell_items(&lexed.toks, source.len() as u32);
    let [ShellItem::Pipeline { cmds, .. }] = items.as_slice() else {
        return false;
    };
    let [cmd] = cmds.as_slice() else {
        return false;
    };
    cmd.words
        .first()
        .and_then(literal_word_text)
        .is_some_and(|name| {
            env.functions.contains_key(&name) || env.function_alternatives.contains_key(&name)
        })
}

/// A plain list can differ by dialect where Bash splits or globs a known
/// parameter. The zsh readings walked separately must have literal fields,
/// which `GLOB_SUBST` changes only when a parameter can introduce a pattern.
fn dialect_sensitive_list(
    builder: &PlanBuilder,
    env: &ShellEnv,
    values: &[WordTok],
    zsh_glob_subst: bool,
) -> bool {
    let mut differs = false;
    values.iter().all(|value| {
        value.segs.iter().enumerate().all(|(index, seg)| match seg {
            Seg::Literal { .. } => super::is_fixed_literal_segment_at(
                seg,
                super::WordExpansions::POST_BRACE,
                index == 0,
                false,
            ),
            Seg::Env { name, quoted } => {
                known_list_parameter(builder, env, name).is_some_and(|text| {
                    if !quoted
                        && zsh_glob_subst
                        && text.contains(['*', '?', '[', '(', '|', '<', '#', '^', '~', '\\'])
                    {
                        return false;
                    }
                    differs |= !quoted
                        && captured_for_list_fields(env, text)
                            .is_none_or(|fields| fields != [text]);
                    true
                })
            }
            _ => false,
        })
    }) && differs
}

/// How the statement walk goes on after `walk_for_loop`.
pub(super) enum ForLoopWalk {
    /// The loop's body ended the walk.
    Terminated((Termination, u32)),
    /// The loop lifted its own source hazards: the walk goes on with the
    /// next item, the item's status as the loop left it.
    HazardsSettled,
    /// The walk lifts the item's source hazards, as after any other item.
    Walked,
}

/// What one iteration binds to one of the loop's variables.
#[derive(Clone)]
enum IterationValue {
    Scalar(Word, Vec<FlowRef>),
    /// A list expansion whose members cannot be enumerated.
    Unread {
        word: Option<Word>,
        optional: bool,
    },
    /// The fields `read -a` stores in its array, one element each.
    Array(Vec<String>),
}

/// Walk a `select` loop's `count` choices, each by `walk`, in an order its
/// input could give them. Every choice runs once in list order. Then every
/// choice that wrote a file runs right before each choice, after the run
/// of choices that first led it to write, so a choice's program is also
/// judged as each writer leaves it, whatever the menu's order and whatever
/// another writer would restore. A choice that writes only once another
/// has run is found the same way. Those runs stop before they would pass
/// `limit` walks; `false` then says some orders were left unwalked.
pub(super) fn walk_choices(
    builder: &mut PlanBuilder,
    count: usize,
    limit: usize,
    mut walk: impl FnMut(&mut PlanBuilder, usize),
) -> bool {
    let mut run = |builder: &mut PlanBuilder, choice: usize| {
        let writes = builder.source_write_count();
        walk(builder, choice);
        builder.source_write_count() > writes
    };
    let mut writers: Vec<(Vec<usize>, usize)> = Vec::new();
    for choice in 0..count {
        if run(builder, choice) {
            writers.push((Vec::new(), choice));
        }
    }
    let (mut next, mut walks) = (0, 0);
    while let Some((prefix, writer)) = writers.get(next).cloned() {
        next += 1;
        walks += count * (prefix.len() + 2);
        if walks > limit {
            return false;
        }
        for choice in 0..count {
            for &earlier in &prefix {
                run(builder, earlier);
            }
            run(builder, writer);
            if run(builder, choice) && writers.iter().all(|(_, known)| *known != choice) {
                let mut led = prefix.clone();
                led.push(writer);
                writers.push((led, choice));
            }
        }
    }
    true
}

/// The `read` command that is a `while` loop's whole condition, reading
/// input the request spells or a file it names.
pub(super) struct ReadLoop {
    /// The variables it stores each line in, with the words that name them:
    /// REPLY, named by the command's last word, when it names none.
    names: Vec<(String, ShellSpan)>,
    /// `-a`: the one name is an array that takes every field of a line.
    array: bool,
    /// An unquoted glob, brace or tilde may expand a word of the command
    /// into other words, so which variables it stores is not known.
    expands: bool,
    /// The `read` command itself.
    command: ShellSpan,
    /// The input file, when the read opens or inherits one by name.
    file: Option<String>,
    /// What it stores for each iteration: one value per variable, or the
    /// array's fields; `None` when the input is not cut into known lines
    /// and fields.
    lines: Option<Vec<Vec<String>>>,
    /// A whole item of a modeled stream whose bytes are unknown.
    item: Option<Word>,
}

/// Where a `read` loop condition reads from.
enum ReadInput<'a> {
    /// The loop's own standard input.
    Loop(&'a crate::models::StdinValue),
    /// The condition's own `<`, here-document or here-string, opened again
    /// by every `read`, which so reads its first line each iteration: the
    /// file it names, or the text it spells (`None` when not literal).
    Own {
        file: Option<String>,
        text: Option<String>,
    },
}

impl Shell<'_> {
    /// A `read` loop condition whose input spells some of its text (a
    /// here-document, a here-string or a printed list) or is a file the
    /// request names (`< FILE`, `cat FILE |`), whether the loop's standard
    /// input or the condition's own. Its lines are known when it takes no
    /// option but `-r`, `-a` and those that change nothing it stores from
    /// such input, which is no terminal: `-s`, `-e`, `-p PROMPT`, and `-t`
    /// with a timeout above zero where no pipe can deliver a line late. No
    /// unquoted glob, brace or tilde may expand its words, the input's text
    /// must be known, and several variables or an array split each line
    /// under the default IFS. `None`
    /// for any other condition, or one a function or alias may replace.
    pub(super) fn read_loop(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        condition: &ShellItem,
    ) -> Option<ReadLoop> {
        let ShellItem::Pipeline { cmds, .. } = condition else {
            return None;
        };
        let [cmd] = cmds.as_slice() else {
            return None;
        };
        if cmd.assignments.iter().any(|assign| assign.name != "IFS") || env.may_redefine("read") {
            return None;
        }
        let dialect = ReadDialect::from(builder.script_interpreter());
        // `read` sees its words after quote removal: `-p "> "` is a prompt.
        // An unquoted glob, brace or tilde is expanded first, into words
        // this walk does not know: `-p prompt_*` may name more than one.
        let expands = cmd.words[1..]
            .iter()
            .any(|word| !super::is_fixed_literal_word(word, super::WordExpansions::COMMAND_WORD));
        let words = cmd
            .words
            .iter()
            .map(super::literal_word_text)
            .collect::<Option<Vec<_>>>()?;
        // The variables `read` stores, from its options as bash parses
        // them, clustered or not. With `-a` the array takes every field and
        // other names are ignored.
        let (mut raw, mut cut, mut options) = (false, !expands, true);
        // A `-t` timeout above zero: one that can cut a line short only
        // where it arrives late through a pipe.
        let mut timed = false;
        let mut names = Vec::new();
        let mut array = None;
        let mut index = 1;
        while index < words.len() {
            let word = words[index].as_str();
            match word {
                "--" if options => options = false,
                "-" if options => cut = false,
                flags if options && flags.starts_with('-') => {
                    for (offset, flag) in flags.char_indices().skip(1) {
                        match flag {
                            'r' => raw = true,
                            'e' if dialect == ReadDialect::Bash => {}
                            's' => {}
                            // The loop optimization uses Bash's option
                            // grammar. Zsh's -e also skips assignment.
                            _ if dialect == ReadDialect::Zsh => return None,
                            flag if READ_OPTIONS_WITH_VALUE.contains(flag) => {
                                // Its value is the rest of the word, or the next.
                                let value = if offset + 1 < flags.len() {
                                    (flags[offset + 1..].to_owned(), cmd.words[index].span)
                                } else {
                                    index += 1;
                                    (words.get(index)?.clone(), cmd.words[index].span)
                                };
                                match flag {
                                    'a' => {
                                        cut &= array.is_none();
                                        array = Some(value);
                                    }
                                    // A prompt is printed to a terminal only.
                                    'p' => {}
                                    // `-t 0` reads nothing; an invalid
                                    // timeout ends the loop before its body.
                                    't' if value
                                        .0
                                        .parse::<f64>()
                                        .is_ok_and(|timeout| timeout > 0.0) =>
                                    {
                                        timed = true;
                                    }
                                    _ => cut = false,
                                }
                                break;
                            }
                            _ => cut = false,
                        }
                    }
                }
                name => names.push((name.to_owned(), cmd.words[index].span)),
            }
            index += 1;
        }
        if let Some(array) = &array {
            names = vec![array.clone()];
        }
        let reply = names.is_empty();
        if reply {
            names.push(("REPLY".to_owned(), cmd.words.last()?.span));
        }
        let input = match cmd.redirs.as_slice() {
            [] => ReadInput::Loop(env.stdin.as_ref()?),
            [redir] if redir.named_fd.is_none() && redir.fd.unwrap_or(0) == 0 => match redir.kind {
                RedirKind::In => ReadInput::Own {
                    file: redirected_file(redir.target.as_ref(), env.cwd_resource.clone())
                        .as_literal()
                        .map(str::to_owned),
                    text: None,
                },
                RedirKind::HereDoc => ReadInput::Own {
                    file: None,
                    text: redir
                        .heredoc
                        .as_ref()
                        .filter(|doc| doc.quoted || !doc.body.contains(['$', '`', '\\']))
                        .map(|doc| doc.body.clone()),
                },
                RedirKind::HereString => ReadInput::Own {
                    file: None,
                    text: redir
                        .target
                        .as_ref()
                        .and_then(spelled_text)
                        .map(|text| text + "\n"),
                },
                _ => return None,
            },
            _ => return None,
        };
        let item = match (&input, words.as_slice(), cmd.assignments.as_slice()) {
            (ReadInput::Loop(stdin), [_, args @ .., name], [ifs])
                if ifs.name == "IFS"
                    && !ifs.append
                    && spelled_text(&ifs.value).as_deref() == Some("")
                    && !env.readonly.contains(name)
                    && !env.value_attributes.contains_key(name)
                    && env.vars.get(name).is_none_or(|entry| !entry.nameref)
                    && name.starts_with(super::lex::is_name_start)
                    && name.chars().all(super::lex::is_name_char)
                    && !eval::shell_sets_initial_value(name) =>
            {
                stdin.paths.as_ref().and_then(|paths| {
                    let matched = match args {
                        [raw] => {
                            raw == "-r"
                                && paths.delimiter == crate::models::PrintedPathDelimiter::Newline
                        }
                        [raw, delimiter, empty] => {
                            raw == "-r"
                                && delimiter == "-d"
                                && empty.is_empty()
                                && paths.delimiter == crate::models::PrintedPathDelimiter::Nul
                        }
                        _ => false,
                    };
                    let [item] = paths.paths.as_slice() else {
                        return None;
                    };
                    (matched && !expands && item.unmerged_git_path_source().is_some())
                        .then(|| item.clone())
                })
            }
            _ => None,
        };
        let (text, file, again) = match input {
            ReadInput::Loop(stdin) => {
                let file = match stdin.file.as_deref() {
                    Some(file) => Some(file.as_literal()?),
                    None => None,
                };
                if file.is_none()
                    && item.is_none()
                    && (!stdin
                        .word
                        .parts
                        .iter()
                        .any(|part| matches!(part, WordPart::Literal(_)))
                        || stdin.word.parts.iter().any(|part| {
                            matches!(
                                part,
                                WordPart::Value(value)
                                    if super::eval::printed_pattern::contains_printed_pattern(value)
                            )
                        }))
                {
                    return None;
                }
                let text = (cut && !(timed && stdin.piped))
                    .then(|| match file {
                        Some(path) => self.value_list_file_text(builder, path),
                        None => stdin.word.as_literal().map(str::to_owned),
                    })
                    .flatten();
                (text, file.map(str::to_owned), false)
            }
            ReadInput::Own { file, text } => {
                let text = cut
                    .then(|| match &file {
                        Some(path) => self.value_list_file_text(builder, path),
                        None => text,
                    })
                    .flatten();
                (text, file, true)
            }
        };
        let lines = text
            .and_then(|text| {
                read_loop_lines(
                    read_ifs(env, cmd).as_deref(),
                    dialect,
                    raw,
                    reply,
                    array.is_some(),
                    names.len(),
                    &text,
                )
            })
            .map(|mut lines| {
                // Input the condition opens again yields its first line to
                // every `read`: twice is enough for a body that changes what
                // the next run of that line does.
                if again {
                    lines.truncate(1);
                    lines.extend(lines.clone());
                }
                lines
            })
            .filter(|lines| lines.len() as u64 <= self.nest.limits.max_value_cardinality);
        Some(ReadLoop {
            names,
            array: array.is_some(),
            expands,
            command: cmd.span,
            file,
            lines,
            item,
        })
    }

    /// The bytes of a value list file: one whose lines or fields a `while
    /// read` loop, a `for` list's `$(cat FILE)` or `mapfile` takes as
    /// values, as the host and the writes recorded so far left it. `None`
    /// when they cannot be read, or hold a NUL byte, which no shell variable
    /// can. A file it cannot read records no gap: its values fail the call
    /// closed only where the body runs one as code. xargs reads its own
    /// list file with `xargs_file_text`.
    pub(super) fn value_list_file_text(
        &self,
        builder: &mut PlanBuilder,
        path: &str,
    ) -> Option<String> {
        let purpose = crate::SourcePurpose::InvocationInput;
        if !self.nest.host_source_readable(builder, path, purpose) {
            return None;
        }
        match self
            .nest
            .resolve_source_file(builder, path, purpose, "shell")
        {
            SourceResolution::Source { source, .. } => (!source.contains('\0')).then_some(source),
            _ => None,
        }
    }

    /// Walk a `while read` loop over input the request spells or a file it
    /// names: the `read` once, as the loop's condition, then the body once
    /// per line it reads, its variables bound to that line's values, as
    /// `walk_iterations` walks a `for` list. Input not cut into lines stands
    /// for all of them at once, and fails closed where the body runs one as
    /// code. After the loop each variable holds what the condition left,
    /// which names no line outside the loop.
    /// Walk a `while` or `until` loop whose items the request does not
    /// spell, once. A `read` of the paths a deferred process prints leaves
    /// the loop with that process, which states what the body deletes of
    /// them. Kept apart from `walk_items`, whose frame every nested
    /// subshell repeats.
    pub(super) fn walk_unspelled_loop(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        items: &[ShellItem],
        read_condition: bool,
        walk_depth: u32,
        entry_filesystem: Option<&RegionEntryFilesystem>,
    ) {
        let item_loop = read_condition
            .then(|| PrintedItemLoop::channel_read(items, builder, env))
            .flatten()
            .map(|(channel, item_loop)| {
                let entry = entry_filesystem
                    .cloned()
                    .unwrap_or_else(|| self.nest.budget.region_entry_filesystem());
                (channel, item_loop.with_entry(entry))
            });
        let first_effect = builder.effects_len();
        let first_write = builder.source_write_count();
        let stage = builder.current_pipeline_stage();
        self.walk_loop(builder, env, items, entry_filesystem, |builder, env, _| {
            self.walk_may_region(builder, env, items, walk_depth + 1);
            None
        });
        if let Some((channel, item_loop)) = item_loop {
            env.channel_item_loops.borrow_mut().insert(
                channel,
                item_loop.with_body(first_effect..builder.effects_len(), first_write, stage),
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn walk_read_loop(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        items: &[ShellItem],
        read: ReadLoop,
        force_conditional: bool,
        walk_depth: u32,
        hazard_depth: Option<crate::builder::HazardDepth>,
        entry_filesystem: Option<&RegionEntryFilesystem>,
    ) -> Option<(Termination, u32)> {
        let (condition, body) = items.split_at(1);
        self.walk_may_region(builder, env, condition, walk_depth + 1);
        let held = read
            .names
            .iter()
            .map(|(name, _)| env.vars.get(name).cloned())
            .collect::<Vec<_>>();
        let held_array = read
            .array
            .then(|| env.arrays.get(&read.names[0].0).cloned())
            .flatten();
        let producers = held
            .iter()
            .map(|entry| {
                entry
                    .as_ref()
                    .map(|entry| entry.producers.clone())
                    .unwrap_or_default()
            })
            .collect::<Vec<_>>();
        let termination = match read.lines {
            Some(lines) => self.walk_iterations(
                builder,
                env,
                &read.names,
                lines
                    .into_iter()
                    .map(|values| {
                        if read.array {
                            return vec![IterationValue::Array(values)];
                        }
                        values
                            .into_iter()
                            .zip(producers.iter().cloned())
                            .map(|(value, producers)| {
                                IterationValue::Scalar(Word::literal(value), producers)
                            })
                            .collect()
                    })
                    .collect(),
                body,
                Iterations::ReadLines,
                force_conditional,
                walk_depth,
                hazard_depth,
                entry_filesystem,
            ),
            None => {
                let first_boundary = builder.boundaries_len();
                let first_effect = builder.effects_since(0).len();
                for ((name, span), producers) in read.names.iter().zip(&producers) {
                    bind_loop_variable(
                        builder,
                        env,
                        name.clone(),
                        read.item.clone(),
                        *span,
                        producers.clone(),
                    );
                }
                self.walk_loop(builder, env, body, None, |builder, env, _| {
                    self.walk_may_region(builder, env, body, walk_depth + 1);
                    None
                });
                // A write to the input lets the request itself supply
                // script selections to later iterations.
                let rewrites_list = read.file.as_deref().is_some_and(|list| {
                    builder.effects_since(first_effect).iter().any(|effect| {
                        effect.operation.as_str() == "filesystem.write"
                            && effect.attributes.contains_key("written_content")
                            && matches!(
                                &effect.resource,
                                ResourceExpr::Concrete {
                                    identity: ResourceIdentity::FsPath { path },
                                } if path == list
                            )
                    })
                });
                // An element of the array names no binding, nor does a name
                // an expansion may replace, so with `-a` or such a word any
                // code the body could not read fails closed.
                let spans = read.names.iter().map(|(_, span)| *span).collect::<Vec<_>>();
                self.fail_closed_on_unread_values(
                    builder,
                    env,
                    (!read.array && !read.expands).then_some(spans.as_slice()),
                    read.command,
                    first_boundary,
                    (!rewrites_list).then_some(first_effect),
                    None,
                );
                None
            }
        };
        if read.array {
            let name = &read.names[0].0;
            match held_array {
                Some(array) => {
                    env.arrays.insert(name.clone(), array);
                }
                None => {
                    env.arrays.remove(name);
                }
            }
        }
        for ((name, _), entry) in read.names.into_iter().zip(held) {
            match entry {
                Some(entry) => {
                    env.vars.insert(name, entry);
                }
                None => {
                    env.vars.remove(&name);
                }
            }
        }
        termination
    }

    /// Walk a `for` or `select` item: its list's members one iteration
    /// each where they are known, its body once under an unknown binding
    /// otherwise, which fails closed where the body takes unread values as
    /// code. Kept out of line: `walk_items` recurses once per nested
    /// group, so its frame size bounds nesting.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn walk_for_loop(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        item: &ShellItem,
        force_conditional: bool,
        walk_depth: u32,
        hazard_depth: Option<crate::builder::HazardDepth>,
        entry_filesystem: Option<&RegionEntryFilesystem>,
    ) -> ForLoopWalk {
        let zsh_fields = match (env.zsh_word_split, env.zsh_glob_subst) {
            (Some(split), Some(glob)) => ListFields::Zsh { split, glob },
            _ => ListFields::Unresolved,
        };
        let shell = match builder.script_interpreter() {
            ScriptInterpreter::Program("zsh") => CommandShell::Zsh,
            ScriptInterpreter::Unresolved => env.for_list_shell,
            _ => CommandShell::Bash,
        };
        let fields = match shell {
            CommandShell::Bash => ListFields::Bash,
            CommandShell::Zsh => zsh_fields,
            CommandShell::Unknown => ListFields::Unresolved,
        };
        if shell == CommandShell::Unknown
            && let ListFields::Zsh { glob, .. } = zsh_fields
            && let ShellItem::For {
                values: Some(values),
                select: false,
                items,
                ..
            } = item
            && dialect_sensitive_list(builder, env, values, glob)
            && !body_has_remote_command(items)
            && let (Some(first), Some(last)) = (values.first(), values.last())
        {
            // Walk the shell readings as separate arms. Bash's extra fields
            // are never iterations before or after the zsh field.
            let mut state = ConditionalShellState::new(env);
            let tables = env.name_tables();
            let positionals = env.positional.clone();
            let positional_set = env.positional_set_changed;
            let positional_revision = env.positional_discard_revision;
            let incoming_zsh_options = (env.zsh_word_split, env.zsh_glob_subst);
            let entry = entry_filesystem
                .is_none()
                .then(|| self.nest.budget.region_entry_filesystem());
            let entry_filesystem = entry_filesystem.or(entry.as_ref());
            let mut paths = Vec::with_capacity(2);
            let [
                (zsh_end, zsh_args, zsh_set, zsh_revision, zsh_options),
                (bash_end, bash_args, bash_set, bash_revision, _),
            ] = [
                (0, CommandShell::Zsh, zsh_fields),
                (1, CommandShell::Bash, ListFields::Bash),
            ]
            .map(|(arm, shell, fields)| {
                state.reset(env);
                env.restore_name_tables(tables.clone());
                env.positional.clone_from(&positionals);
                env.positional_set_changed = positional_set;
                env.positional_discard_revision = positional_revision;
                (env.zsh_word_split, env.zsh_glob_subst) = incoming_zsh_options;
                env.for_list_shell = shell;
                let condition =
                    self.arm_condition(builder, first.span.start, last.span.end, arm, 2);
                builder.push_condition(condition.clone());
                // The zsh list is all literal fields. Keep the probe's
                // unordered hazards available for Bash's possibly unlisted glob.
                let suspended = (fields == zsh_fields)
                    .then(|| hazard_depth.map(|depth| builder.suspend_source_hazards(depth)))
                    .flatten();
                let walked = self.walk_for_loop_with_fields(
                    builder,
                    env,
                    item,
                    true,
                    walk_depth,
                    hazard_depth.filter(|_| fields == ListFields::Bash),
                    entry_filesystem,
                    fields,
                );
                if let Some(suspended) = suspended {
                    builder.resume_source_hazards(suspended);
                }
                if matches!(walked, ForLoopWalk::Walked)
                    && fields == ListFields::Bash
                    && let Some(depth) = hazard_depth
                {
                    builder.truncate_source_hazards(depth);
                }
                state.observe(env, self.nest.limits);
                builder.pop_condition();
                paths.push((env.name_tables(), Some(condition)));
                let termination = match walked {
                    ForLoopWalk::Terminated(termination) => Some(termination),
                    _ => None,
                };
                (
                    termination,
                    env.positional.take(),
                    env.positional_set_changed,
                    env.positional_discard_revision,
                    (env.zsh_word_split, env.zsh_glob_subst),
                )
            });
            env.for_list_shell = shell;
            (env.zsh_word_split, env.zsh_glob_subst) = zsh_options;
            state.merge(env, true, None);
            merge_name_tables(env, paths);
            env.status = None;
            // Keep common values, including their producers, or the values
            // of the only arm that can still reach the following command.
            (
                env.positional,
                env.positional_set_changed,
                env.positional_discard_revision,
            ) = match (zsh_end, bash_end) {
                (None, Some(_)) => (zsh_args, zsh_set, zsh_revision),
                (Some(_), None) => (bash_args, bash_set, bash_revision),
                _ => (
                    zsh_args.filter(|args| bash_args.as_ref() == Some(args)),
                    zsh_set.filter(|set| bash_set == Some(*set)),
                    zsh_revision.max(bash_revision),
                ),
            };
            if let (Some((kind, zsh_end)), Some((bash_kind, bash_end))) = (zsh_end, bash_end)
                && kind == bash_kind
            {
                return ForLoopWalk::Terminated((kind, zsh_end.max(bash_end)));
            }
            return ForLoopWalk::HazardsSettled;
        }
        self.walk_for_loop_with_fields(
            builder,
            env,
            item,
            force_conditional,
            walk_depth,
            hazard_depth,
            entry_filesystem,
            fields,
        )
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn walk_for_loop_with_fields(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        item: &ShellItem,
        force_conditional: bool,
        walk_depth: u32,
        hazard_depth: Option<crate::builder::HazardDepth>,
        entry_filesystem: Option<&RegionEntryFilesystem>,
        fields: ListFields,
    ) -> ForLoopWalk {
        let ShellItem::For {
            var,
            values,
            arithmetic,
            select,
            items,
        } = item
        else {
            unreachable!("walk_for_loop walks a for or select item");
        };
        let iterations = if *select {
            Iterations::SelectChoices
        } else {
            Iterations::ForList
        };
        if let Some(values) = values {
            self.assign_list_defaults(builder, env, values, force_conditional);
        }
        // The loop variable and its list, when the body is
        // walked only under one binding for every value and the
        // list is longer than the walk takes one by one or
        // spells a value: text no expansion changes, or a quoted
        // variable.
        let mut single_walk_list = None;
        // The loop over the paths a capture prints, and what it printed.
        let mut printed_items = None;
        // The glob one walk binds the variable to, standing for each match.
        let mut bound_glob = None;
        let mut captured_glob_value = None;
        let mut captured_expansion = None;
        if let Some((name, span)) = var {
            let original_values = values;
            let mut list_producers = values
                .as_deref()
                .map(|values| for_list_producers(self, builder, env, values))
                .unwrap_or_default();
            // The list is expanded whatever the body does with
            // the variable, and `select` prints it as a menu.
            note_expanded_assignments(builder, &list_producers);
            // A command substitution in the list runs once, ahead
            // of the first iteration, and each iteration binds a
            // field of its output: the value is not known here,
            // but what printed it is.
            let substitutes = values.as_deref().is_some_and(|values| {
                values.iter().any(|value| {
                    value
                        .segs
                        .iter()
                        .any(|seg| matches!(seg, Seg::CommandSub { .. }))
                })
            });
            if let Some(values) = values.as_deref().filter(|_| substitutes) {
                // A lone unquoted capture binds each path it prints in turn.
                // The list expands before the first iteration, so it reads
                // the filesystem as the loop found it, with none of the
                // writes its probe noted.
                let item_loop = match values {
                    [value] if !*select => match value.segs.as_slice() {
                        [
                            Seg::CommandSub {
                                source,
                                quoted: false,
                                ..
                            },
                        ] => PrintedItemLoop::captured_list(name, source, items, builder, env),
                        _ => None,
                    },
                    _ => None,
                }
                .map(|item_loop| match entry_filesystem {
                    Some(entry) => item_loop.with_entry(entry.clone()),
                    None => item_loop,
                });
                let function_token = match values {
                    [value] if !*select => match value.segs.as_slice() {
                        [Seg::CommandSub { source, .. }] if function_list_producer(env, source) => {
                            Some(value)
                        }
                        _ => None,
                    },
                    _ => None,
                };
                let literal_lines = match values {
                    [value] if !*select && function_token.is_none() => {
                        match value.segs.as_slice() {
                            [Seg::CommandSub { source, .. }] => self.literal_lines_capture(source),
                            _ => None,
                        }
                    }
                    _ => None,
                };
                let records = builder.stdout_path_record_count();
                let previous = item_loop
                    .as_ref()
                    .map(|item_loop| builder.stdout_paths_consumer.replace(item_loop.consumer()));
                let suspended = hazard_depth
                    .filter(|_| item_loop.is_some() || literal_lines.is_some())
                    .map(|depth| builder.suspend_source_hazards(depth));
                enum ListCaptureExpansion {
                    Function(super::Converted, Option<effinterp_proto::ExecutionNodeRef>),
                    Words(super::WordExpansion, bool),
                }
                let mut expand = |builder: &mut PlanBuilder| match function_token {
                    Some(token) => {
                        let (converted, execution) =
                            self.capture_function_list_word(builder, env, token);
                        ListCaptureExpansion::Function(converted, execution)
                    }
                    None => {
                        let named_literal_lines = literal_lines.as_ref().is_some_and(|words| {
                            self.runs_literal_lines_program(
                                builder,
                                env,
                                words,
                                builder.current_execution(),
                            )
                        });
                        ListCaptureExpansion::Words(
                            self.expand_words(builder, env, values, true, false),
                            named_literal_lines,
                        )
                    }
                };
                let expansion = match &item_loop {
                    Some(item_loop) => item_loop.walk_producer(builder, self.nest.budget, expand),
                    None => {
                        if literal_lines.is_some()
                            && let Some(entry) = entry_filesystem
                        {
                            self.nest
                                .budget
                                .walk_from_region_entry(entry, || expand(builder))
                        } else {
                            expand(builder)
                        }
                    }
                };
                if let Some(suspended) = suspended {
                    builder.resume_source_hazards(suspended);
                }
                if let Some(previous) = previous {
                    builder.stdout_paths_consumer = previous;
                    printed_items =
                        item_loop.zip(builder.sole_stdout_paths_since(records).cloned());
                }
                let members = match expansion {
                    ListCaptureExpansion::Function(converted, execution) => {
                        let members = (!body_has_remote_command(items))
                            .then(|| self.function_list_members(builder, env, &converted))
                            .flatten();
                        if let Some(members) =
                            members.as_ref().filter(|members| !members.is_empty())
                        {
                            Some(members.clone())
                        } else if members.is_some() {
                            // Printing nothing does not establish that the
                            // function prints nothing in the agent's shell,
                            // where a variable it prints may hold fields.
                            list_producers.extend(converted.producers);
                            None
                        } else {
                            // The value reader may know the stdout while the loop
                            // cannot walk its fields. Preserve the unread-output
                            // contract on the capture that actually supplied them.
                            if let Some(execution) = execution
                                && printed_items.is_none()
                            {
                                builder.mark_function_output_unestablished(execution);
                            }
                            list_producers.extend(converted.producers);
                            None
                        }
                    }
                    ListCaptureExpansion::Words(expansion, named_literal_lines) => {
                        // A direct command with a modeled literal-line output
                        // supplies counted members, just like a literal for list.
                        // Use the already expanded fields, including shell splitting,
                        // rather than walking the substitution a second time.
                        if named_literal_lines
                            && !expansion.overflowed
                            && let [members] = expansion.variants.as_slice()
                            && !members.is_empty()
                            && members.len() <= self.nest.limits.value_limits().max_cardinality
                            && members
                                .iter()
                                .all(|member| member.word.as_literal().is_some())
                            && !body_has_remote_command(items)
                        {
                            Some(
                                members
                                    .iter()
                                    .map(|member| {
                                        vec![IterationValue::Scalar(
                                            member.word.clone(),
                                            member.producers.clone(),
                                        )]
                                    })
                                    .collect(),
                            )
                        } else if printed_items.is_none()
                            && !*select
                            && !expansion.overflowed
                            && let [members] = expansion.variants.as_slice()
                            && !members.is_empty()
                            && members.len() <= self.nest.limits.value_limits().max_cardinality
                            && members.iter().any(|member| {
                                matches!(member.word.parts.as_slice(), [WordPart::Glob(_)])
                            })
                            && members.iter().all(|member| {
                                member.word.as_literal().is_some()
                                    || matches!(member.word.parts.as_slice(), [WordPart::Glob(_)])
                            })
                            && !body_has_remote_command(items)
                        {
                            // An unquoted capture whose printed words expanded to
                            // glob(s) (e.g. `for f in $(echo ~/*)`) binds each glob
                            // directly, matching `for f in ~/*`.
                            if let [only] = members.as_slice()
                                && matches!(only.word.parts.as_slice(), [WordPart::Glob(_)])
                            {
                                list_producers.extend(only.producers.iter().cloned());
                                captured_glob_value = Some(only.word.clone());
                            } else {
                                captured_expansion = Some(expansion);
                            }
                            None
                        } else {
                            list_producers.extend(
                                expansion
                                    .variants
                                    .into_iter()
                                    .flatten()
                                    .flat_map(|value| value.producers),
                            );
                            None
                        }
                    }
                };
                if let Some(members) = members {
                    let termination = self.walk_iterations(
                        builder,
                        env,
                        &[(name.clone(), *span)],
                        members,
                        items,
                        iterations,
                        force_conditional,
                        walk_depth,
                        hazard_depth,
                        entry_filesystem,
                    );
                    return termination
                        .map_or(ForLoopWalk::HazardsSettled, ForLoopWalk::Terminated);
                }
                list_producers.sort();
                list_producers.dedup();
            }
            let values = values.as_ref().map(|values| {
                values
                    .iter()
                    .flat_map(|value| self.brace_words(builder, value))
                    .collect::<Vec<_>>()
            });
            let expanded_values = values.as_deref().and_then(|values| {
                let has_unquoted_env = values
                    .iter()
                    .any(|value| matches!(value.segs.as_slice(), [Seg::Env { quoted: false, .. }]));
                let unknown = values.iter().any(|value| match value.segs.as_slice() {
                    [Seg::Special | Seg::ShellPid] => true,
                    [Seg::BackgroundPid { quoted }] => {
                        env.jobs.last.is_none()
                            || env.unread_source
                            || !quoted && !pid_stays_one_word(env)
                    }
                    _ => false,
                });
                if !has_unquoted_env || unknown || substitutes {
                    return None;
                }
                if matches!(fields, ListFields::Zsh { .. })
                    && dialect_sensitive_list(builder, env, values, false)
                {
                    return None;
                }
                Some(self.expand_words(
                    builder,
                    env,
                    original_values.as_deref().unwrap(),
                    true,
                    false,
                ))
            });
            // A word that may expand to no field without the call
            // establishing it adds zero or more unknown fields to the list.
            let unread_fields = expanded_values.is_some()
                && values.as_deref().is_some_and(|values| {
                    values
                        .iter()
                        .any(|value| vanishes_unestablished(builder, env, value))
                });
            if let Some(expansion) = captured_expansion.or(expanded_values) {
                if !unread_fields
                    && let [values] = expansion.variants.as_slice()
                    && values.iter().all(|value| fixed_list_word(&value.word))
                    && values.iter().any(|value| value.word.as_literal().is_none())
                    && !body_has_remote_command(items)
                {
                    let members = values
                        .iter()
                        .map(|value| {
                            vec![IterationValue::Scalar(
                                value.word.clone(),
                                value.producers.clone(),
                            )]
                        })
                        .collect();
                    let termination = self.walk_iterations(
                        builder,
                        env,
                        &[(name.clone(), *span)],
                        members,
                        items,
                        iterations,
                        force_conditional,
                        walk_depth,
                        hazard_depth,
                        entry_filesystem,
                    );
                    if let Some(depth) = hazard_depth {
                        builder.truncate_source_hazards(depth);
                    }
                    return termination
                        .map_or(ForLoopWalk::HazardsSettled, ForLoopWalk::Terminated);
                }
                for values in expansion.variants {
                    // A list of fixed words runs the body once
                    // for each: the members are its iterations.
                    // A member that is a pattern or an unknown
                    // value stands for any number of them.
                    let counted =
                        !unread_fields && values.iter().all(|value| fixed_list_word(&value.word));
                    // Counted iterations run in order, so each
                    // meets the writes of those before it as
                    // recorded, as `walk_iterations` explains.
                    let suspended = hazard_depth
                        .filter(|_| counted)
                        .map(|depth| builder.suspend_source_hazards(depth));
                    let mut members = values
                        .into_iter()
                        .map(|value| (value.word, value.producers))
                        .collect::<Vec<_>>();
                    if unread_fields {
                        members.push((Word::new(vec![WordPart::Unknown]), list_producers.clone()));
                    }
                    // An invalid choice runs a `select` body with
                    // its variable empty.
                    if *select && !members.is_empty() {
                        members.push((Word::literal(""), Vec::new()));
                    }
                    let mut walk = || {
                        let mut iteration = 0;
                        let mut walk_member = |builder: &mut PlanBuilder, member: usize| {
                            let (word, producers) = members[member].clone();
                            bind_loop_variable(
                                builder,
                                env,
                                name.clone(),
                                Some(word),
                                *span,
                                producers,
                            );
                            let instance = self.enter_loop_iteration(builder, items, iteration);
                            iteration += 1;
                            if counted {
                                self.walk_may_region(builder, env, items, walk_depth + 1);
                            } else {
                                self.walk_loop(builder, env, items, None, |builder, env, _| {
                                    self.walk_may_region(builder, env, items, walk_depth + 1);
                                    None
                                });
                            }
                            if let Some(previous) = instance {
                                builder.leave_condition_call(previous);
                            }
                        };
                        // Its input may choose them in any order.
                        if *select {
                            let code_reads = builder.code_read_count();
                            let limit = self.nest.limits.max_value_cardinality as usize;
                            let explored = walk_choices(builder, members.len(), limit, walk_member);
                            self.fail_closed_on_unwalked_choices(
                                builder,
                                env,
                                explored,
                                code_reads,
                                &[(name.clone(), *span)],
                            );
                        } else {
                            for member in 0..members.len() {
                                walk_member(builder, member);
                            }
                        }
                    };
                    match entry_filesystem.filter(|_| counted) {
                        Some(entry) => self.nest.budget.walk_from_region_entry(entry, walk),
                        None => walk(),
                    }
                    if let Some(suspended) = suspended {
                        builder.resume_source_hazards(suspended);
                    }
                }
                if let Some(depth) = hazard_depth {
                    builder.truncate_source_hazards(depth);
                }
                return ForLoopWalk::HazardsSettled;
            }
            // An unconditional break on the first iteration prevents every
            // later value from reaching the body or the following command.
            if !select
                && let Some(values) = values.as_deref()
                && !values.is_empty()
                && values
                    .iter()
                    .all(|word| {
                        super::is_fixed_literal_word(word, super::WordExpansions::POST_BRACE)
                    })
                && !env.may_redefine("break")
                && let Some(stop) = items.iter().position(|item| matches!(item,
                    ShellItem::Pipeline { cmds, conditional: false, .. }
                    if cmds.len() == 1 && cmds[0].redirs.is_empty() && cmds[0].assignments.is_empty()
                        && cmds[0].words.iter().map(parse::unquoted_literal_text).collect::<Option<Vec<_>>>()
                            .is_some_and(|words| words == ["break"] || words == ["break", "1"])))
                && body_runs_every_iteration(&items[..stop])
            {
                bind_loop_variable(builder, env, name.clone(), Some(Word::literal(literal_word_text(&values[0]).unwrap())), *span, Vec::new());
                // The one iteration runs after nothing but what came before the loop.
                let mut walk = || self.walk(builder, env, &items[..stop], force_conditional, walk_depth + 1);
                let termination = match entry_filesystem {
                    Some(entry) => self.nest.budget.walk_from_region_entry(entry, walk),
                    None => walk(),
                };
                if let Some(depth) = hazard_depth { builder.truncate_source_hazards(depth); }
                if let Some(termination) = termination { return ForLoopWalk::Terminated(termination); }
                env.status = Some(true);
                return ForLoopWalk::HazardsSettled;
            }
            if let Some(termination) = self.walk_for_members(
                builder,
                env,
                item,
                force_conditional,
                walk_depth,
                hazard_depth,
                entry_filesystem,
            ) {
                if let Some(termination) = termination {
                    return ForLoopWalk::Terminated(termination);
                }
                return ForLoopWalk::HazardsSettled;
            }
            let mut listed = Vec::new();
            let (value, members, unresolved_expanded_glob) = values
                .as_deref()
                .map(|values| {
                    self.finite_for_value(
                        builder,
                        env,
                        values,
                        &mut listed,
                        hazard_depth,
                        entry_filesystem,
                        fields,
                    )
                })
                .unwrap_or((None, None, false));
            let fixed = members.as_ref().is_some_and(|members| {
                members
                    .iter()
                    .all(|member| !matches!(member, IterationValue::Unread { .. }))
            });
            let walk_members = members.as_ref().is_some_and(|members| {
                (fixed || !*select && value.is_none() && members.iter().any(|member| {
                    matches!(member, IterationValue::Scalar(word, _) if fixed_list_word(word))
                })) && !body_has_remote_command(items)
            });
            let max_cardinality = self.nest.limits.value_limits().max_cardinality;
            single_walk_list = values
                .as_deref()
                .filter(|_| !fixed || !walk_members)
                .filter(|values| {
                    values.len() > max_cardinality
                        || values.iter().any(|value| {
                            value.segs.iter().enumerate().all(|(index, seg)| {
                                super::is_fixed_literal_segment_at(
                                    seg,
                                    super::WordExpansions::POST_BRACE,
                                    index == 0,
                                    false,
                                ) || matches!(seg, Seg::Env { quoted: true, .. })
                            })
                            // A file the request names holds
                            // values too, captured or stored in an
                            // array by `mapfile`.
                            || matches!(value.segs.as_slice(),
                                [Seg::CommandSub { source, .. }]
                                    if command_substitution_file_path(env, source).is_some())
                            || matches!(value.segs.as_slice(),
                                [Seg::ArrayAll { name, .. }]
                                    if matches!(env.arrays.get(name),
                                        Some(ArrayValue::Unknown { file_lines: true, .. })))
                        })
                })
                .and_then(|values| {
                    Some(ShellSpan {
                        start: values.first()?.span.start,
                        end: values.last()?.span.end,
                    })
                })
                .map(|list| {
                    (
                        *span,
                        list,
                        (unresolved_expanded_glob && value.is_some()).then_some(name.as_str()),
                    )
                });
            // Walk known members separately, even where an unread expansion
            // prevents joining the list. Each still supplies its own operand.
            if let Some(members) = members.filter(|_| walk_members) {
                let first_boundary = builder.boundaries_len();
                let first_effect = builder.effects_since(0).len();
                let commands = EveryIterationCommands::of(builder, items);
                let termination = self.walk_iterations(
                    builder,
                    env,
                    &[(name.clone(), *span)],
                    members.into_iter().map(|member| vec![member]).collect(),
                    items,
                    if fixed {
                        iterations
                    } else {
                        Iterations::PartialForList(&list_producers)
                    },
                    force_conditional,
                    walk_depth,
                    hazard_depth,
                    entry_filesystem,
                );
                if !*select {
                    state_pattern_deletes(builder, &listed, first_effect, &commands);
                }
                if let Some((var_span, list_span, inline_variable)) = single_walk_list {
                    self.fail_closed_on_unread_values(
                        builder,
                        env,
                        Some(&[var_span]),
                        list_span,
                        first_boundary,
                        Some(first_effect),
                        inline_variable,
                    );
                }
                if let Some(termination) = termination {
                    return ForLoopWalk::Terminated(termination);
                }
                if !fixed {
                    env.status = None;
                }
                return ForLoopWalk::HazardsSettled;
            }
            // This walk stands for one iteration. Retain the glob as the
            // path estimate, but give the selected entry its own identity.
            let value = value.or(captured_glob_value).map(|mut value| {
                if matches!(value.parts.as_slice(), [WordPart::Glob(_)]) {
                    bound_glob = Some(crate::paths::resolve_fs_word_with_cwd_on_platform(
                        &value,
                        env.cwd_resource.clone(),
                        self.nest.path_platform,
                    ));
                    value.shell_file = Some(Box::new(crate::word::ShellFile::Binding {
                        name: builder.shell_scalar_binding(),
                        single_field: false,
                    }));
                }
                value
            });
            bind_loop_variable(builder, env, name.clone(), value, *span, list_producers);
        }
        if let Some(header) = *arithmetic {
            if let Some(walked) = self.walk_counted_arithmetic(
                builder,
                env,
                header,
                items,
                force_conditional,
                walk_depth,
                hazard_depth,
                entry_filesystem,
            ) {
                return walked;
            }
            // Otherwise what the header assigns is unknown in the body and
            // after the loop.
            self.forget_arithmetic_counters(builder, env, header);
        }
        // A `for (( ))` whose condition holds for its initial
        // values certainly runs a body that always reaches its end.
        if arithmetic.is_some_and(|header| {
            body_runs_every_iteration(items)
                && self
                    .source
                    .get(header.start as usize..header.end as usize)
                    .is_some_and(eval::arithmetic::arithmetic_for_enters)
        }) {
            if let Some(termination) = self.walk_loop(
                builder,
                env,
                items,
                entry_filesystem,
                |builder, env, again| {
                    if again {
                        self.walk_may_region(builder, env, items, walk_depth + 1);
                        return None;
                    }
                    self.walk(builder, env, items, force_conditional, walk_depth + 1)
                },
            ) {
                if let Some(depth) = hazard_depth {
                    builder.truncate_source_hazards(depth);
                }
                return ForLoopWalk::Terminated(termination);
            }
        } else {
            let first_boundary = builder.boundaries_len();
            let first_effect = builder.effects_since(0).len();
            let commands = EveryIterationCommands::of(builder, items);
            self.walk_loop(builder, env, items, entry_filesystem, |builder, env, _| {
                self.walk_may_region(builder, env, items, walk_depth + 1);
                None
            });
            if let Some(glob) = &bound_glob {
                narrow_skipped_glob_deletes(builder, glob, first_effect, &commands);
            }
            if let Some((item_loop, printed)) = printed_items {
                let item_loop = item_loop.with_effects(first_effect..builder.effects_len());
                state_printed_item_deletes(builder, &printed, &item_loop);
            }
            if let Some((var_span, list_span, inline_variable)) = single_walk_list {
                self.fail_closed_on_unread_values(
                    builder,
                    env,
                    Some(&[var_span]),
                    list_span,
                    first_boundary,
                    Some(first_effect),
                    inline_variable,
                );
            }
        }
        env.status = None;
        ForLoopWalk::Walked
    }

    /// A `for` list expands once in the current shell, so the `:=` defaults
    /// it assigns persist after the loop. Kept out of line: `walk_items`
    /// recurses once per nested group, so its frame bounds nesting depth.
    #[inline(never)]
    fn assign_list_defaults(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        values: &[WordTok],
        conditional: bool,
    ) {
        let assigning = values
            .iter()
            .filter(|value| eval::assigns_default(value))
            .cloned()
            .collect::<Vec<_>>();
        if assigning.is_empty() {
            return;
        }
        let expansion = self.expand_words(builder, env, &assigning, true, false);
        for mut converted in expansion.variants.into_iter().flatten() {
            self.apply_pending_assigns(builder, env, &mut converted, conditional, false);
        }
    }

    /// A `for` over `"$@"` or `"${ARRAY[@]}"` with known members walks its
    /// body once per member, bound to it; `None` when the loop is not of that
    /// form. Kept out of line: `walk_items` recurses once per nested group, so
    /// its frame size bounds nesting.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn walk_for_members(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        item: &ShellItem,
        force_conditional: bool,
        walk_depth: u32,
        hazard_depth: Option<crate::builder::HazardDepth>,
        entry_filesystem: Option<&RegionEntryFilesystem>,
    ) -> Option<Option<(Termination, u32)>> {
        let ShellItem::For {
            var: Some((name, span)),
            values: Some(values),
            select,
            items,
            ..
        } = item
        else {
            return None;
        };
        let members = match values.as_slice() {
            [value] => match value.segs.as_slice() {
                [Seg::AllArgs { quoted: true, .. }] => env
                    .positional
                    .as_ref()
                    .and_then(|args| args.definite())
                    .map(<[_]>::to_vec),
                [
                    Seg::ArrayAll {
                        name: array,
                        quoted: true,
                    },
                ] => env
                    .arrays
                    .get(array)
                    .and_then(|array| match array.candidates() {
                        [members] => Some(members.clone()),
                        _ => None,
                    }),
                _ => None,
            },
            _ => None,
        }?;
        if members.is_empty() || body_has_remote_command(items) {
            return None;
        }
        Some(
            self.walk_iterations(
                builder,
                env,
                &[(name.clone(), *span)],
                members
                    .into_iter()
                    .map(|member| vec![IterationValue::Scalar(member.word, member.producers)])
                    .collect(),
                items,
                if *select {
                    Iterations::SelectChoices
                } else {
                    Iterations::ForList
                },
                force_conditional,
                walk_depth,
                hazard_depth,
                entry_filesystem,
            ),
        )
    }

    /// A `for (( INIT; COND; STEP ))` whose header this shell can evaluate
    /// is walked as bash runs it: INIT once, then each iteration while COND
    /// holds, the body bound to the counters' values and STEP after it. Each
    /// section is expanded whole before it is evaluated
    /// (`expand_arithmetic`), and the counters are read back after each
    /// body, so a body that changes one changes the iterations after it.
    /// Like a counted list (`walk_iterations`), each iteration meets the
    /// writes of the ones before it and starts from the filesystem the loop
    /// found on entry. A COND false from the start runs no body. `None` when
    /// INIT or the first COND is unknown, a counter is stored other than as
    /// a plain variable, or a body that runs may leave the loop early; a
    /// later STEP or COND that is unknown, or more iterations than the value
    /// bound, leaves the rest of the loop to the walk of a loop whose count
    /// is unknown.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn walk_counted_arithmetic(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        header: ShellSpan,
        items: &[ShellItem],
        force_conditional: bool,
        walk_depth: u32,
        hazard_depth: Option<crate::builder::HazardDepth>,
        entry_filesystem: Option<&RegionEntryFilesystem>,
    ) -> Option<ForLoopWalk> {
        let text = self
            .source
            .get(header.start as usize..header.end as usize)?;
        let [init, condition, step] = text.split(';').collect::<Vec<_>>()[..] else {
            return None;
        };
        if condition.trim().is_empty() {
            return None;
        }
        // An assignment to a nameref, an array or a readonly name does not
        // store the value in a plain variable of that name.
        let plain = |env: &ShellEnv, name: &str| {
            !env.readonly.contains(name)
                && !env.arrays.contains_key(name)
                && !env.vars.get(name).is_some_and(|entry| entry.nameref)
        };
        let assign = |builder: &mut PlanBuilder, env: &mut ShellEnv, section: &str| {
            let section = self.expand_arithmetic(env, section)?;
            for (name, expression) in eval::arithmetic::arithmetic_assignments(&section)? {
                let value = self.evaluate_arithmetic(env, &expression)?;
                if !plain(env, &name) {
                    return None;
                }
                bind_loop_variable(
                    builder,
                    env,
                    name,
                    Some(Word::literal(value.to_string())),
                    header,
                    Vec::new(),
                );
            }
            Some(())
        };
        assign(builder, env, init)?;
        let mut holds = self.known_condition(env, condition)?;
        if !holds {
            env.status = Some(true);
            return Some(ForLoopWalk::Walked);
        }
        if !body_runs_every_iteration(items) || body_has_remote_command(items) {
            return None;
        }
        let limit = self.nest.limits.value_limits().max_cardinality;
        let mut unfinished = false;
        let suspended = hazard_depth.map(|depth| builder.suspend_source_hazards(depth));
        let mut walk = || {
            let mut iteration = 0;
            while holds {
                if iteration == limit {
                    unfinished = true;
                    return None;
                }
                let instance = self.enter_loop_iteration(builder, items, iteration as u32);
                let termination = self.walk(builder, env, items, force_conditional, walk_depth + 1);
                if let Some(previous) = instance {
                    builder.leave_condition_call(previous);
                }
                if termination.is_some() {
                    return termination;
                }
                iteration += 1;
                match assign(builder, env, step).and_then(|()| self.known_condition(env, condition))
                {
                    Some(next) => holds = next,
                    None => {
                        unfinished = true;
                        return None;
                    }
                }
            }
            None
        };
        let termination = match entry_filesystem {
            Some(entry) => self.nest.budget.walk_from_region_entry(entry, walk),
            None => walk(),
        };
        if let Some(suspended) = suspended {
            builder.resume_source_hazards(suspended);
        }
        if let Some(termination) = termination {
            return Some(ForLoopWalk::Terminated(termination));
        }
        if unfinished {
            self.forget_arithmetic_counters(builder, env, header);
            self.walk_loop(builder, env, items, None, |builder, env, _| {
                self.walk_may_region(builder, env, items, walk_depth + 1);
                None
            });
            env.status = None;
        }
        Some(ForLoopWalk::Walked)
    }

    /// Leave unknown what a `for (( ))` header may assign: the variable a
    /// nameref names, and an array's elements, as well as a plain variable.
    fn forget_arithmetic_counters(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        header: ShellSpan,
    ) {
        let text = self
            .source
            .get(header.start as usize..header.end as usize)
            .unwrap_or_default();
        for name in eval::arithmetic::arithmetic_counters(text) {
            let target = env.reference_target(&name).unwrap_or_else(|| name.clone());
            env.arrays.remove(&target);
            bind_loop_variable(builder, env, target, None, header, Vec::new());
        }
    }

    /// Walk a `for` body once per member, in order, bound to it. The loop's
    /// probe noted every iteration's writes, as source hazards and as
    /// filesystem changes, for reads that may race them. The iterations run
    /// one after another, so each walk meets the writes of the iterations
    /// before it as recorded, and none of the iterations after it: those
    /// hazards are lifted, and the walk starts from the filesystem facts the
    /// loop found on entry. Both hold again after the loop. Otherwise one
    /// value whose program changes the files a later value runs would leave
    /// that later program unread, and the call judged on the values before.
    /// A body that can leave the loop early (`break`, `continue`, `return`,
    /// `exit`) runs each iteration only on some paths, so each is walked as
    /// a region that may run, unless it certainly leaves on the first.
    /// `while read` lines, with one value for each variable `read` stores,
    /// are walked so too, and `select` choices in the order `walk_choices`
    /// gives. The first choice need not be the first member, so no choice
    /// certainly leaves the loop.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn walk_iterations(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        names: &[(String, ShellSpan)],
        mut members: Vec<Vec<IterationValue>>,
        items: &[ShellItem],
        iterations: Iterations<'_>,
        force_conditional: bool,
        walk_depth: u32,
        hazard_depth: Option<crate::builder::HazardDepth>,
        entry_filesystem: Option<&RegionEntryFilesystem>,
    ) -> Option<(Termination, u32)> {
        let every = matches!(
            iterations,
            Iterations::ForList | Iterations::PartialForList(_)
        ) && body_runs_every_iteration(items);
        let list_producers = match iterations {
            Iterations::PartialForList(producers) => producers,
            _ => &[],
        };
        let leaves = (iterations != Iterations::SelectChoices)
            .then(|| first_iteration_leaves(items, env))
            .flatten();
        // An invalid choice runs a `select` body with its variable empty.
        if iterations == Iterations::SelectChoices && !members.is_empty() {
            members.push(
                names
                    .iter()
                    .map(|_| IterationValue::Scalar(Word::literal(""), Vec::new()))
                    .collect(),
            );
        }
        let suspended = hazard_depth.map(|depth| builder.suspend_source_hazards(depth));
        let walk = || {
            if iterations == Iterations::SelectChoices {
                let (mut iteration, code_reads) = (0, builder.code_read_count());
                let limit = self.nest.limits.max_value_cardinality as usize;
                let explored = walk_choices(builder, members.len(), limit, |builder, choice| {
                    self.bind_iteration(
                        builder,
                        env,
                        names,
                        members[choice].clone(),
                        list_producers,
                    );
                    let instance = self.enter_loop_iteration(builder, items, iteration);
                    iteration += 1;
                    self.walk_may_region(builder, env, items, walk_depth + 1);
                    if let Some(previous) = instance {
                        builder.leave_condition_call(previous);
                    }
                });
                self.fail_closed_on_unwalked_choices(builder, env, explored, code_reads, names);
                return None;
            }
            let mut may_have_left = false;
            for (iteration, member) in members.into_iter().enumerate() {
                let unread = match member.as_slice() {
                    [IterationValue::Unread { optional, .. }] => Some(*optional),
                    _ => None,
                };
                self.bind_iteration(builder, env, names, member, list_producers);
                let instance = self.enter_loop_iteration(builder, items, iteration as u32);
                if let Some((stop, terminates)) = leaves {
                    // The statements before the leaving one run, then the
                    // loop ends: no later member runs.
                    let reached = if terminates {
                        &items[..=stop]
                    } else {
                        &items[..stop]
                    };
                    let optional = unread == Some(true);
                    let termination = if optional || may_have_left {
                        self.walk_may_region(builder, env, reached, walk_depth + 1);
                        None
                    } else {
                        self.walk(builder, env, reached, force_conditional, walk_depth + 1)
                    };
                    if let Some(previous) = instance {
                        builder.leave_condition_call(previous);
                    }
                    if optional {
                        may_have_left = true;
                        continue;
                    }
                    return termination;
                }
                let termination = if unread.is_some() {
                    // Like a known member, the unread group records its
                    // writes where it can run. A later member's own probed
                    // writes must not already affect its script read.
                    self.walk_loop(builder, env, items, None, |builder, env, _| {
                        self.walk_may_region(builder, env, items, walk_depth + 1);
                        None
                    })
                } else if every {
                    self.walk(builder, env, items, force_conditional, walk_depth + 1)
                } else {
                    self.walk_may_region(builder, env, items, walk_depth + 1);
                    None
                };
                if let Some(previous) = instance {
                    builder.leave_condition_call(previous);
                }
                if termination.is_some() {
                    return termination;
                }
            }
            None
        };
        let termination = match entry_filesystem {
            Some(entry) => self.nest.budget.walk_from_region_entry(entry, walk),
            None => walk(),
        };
        if let Some(suspended) = suspended {
            builder.resume_source_hazards(suspended);
        }
        if let Some(depth) = hazard_depth {
            builder.truncate_source_hazards(depth);
        }
        termination
    }
}

impl Shell<'_> {
    /// Where `walk_choices` left orders of a `select` unwalked and the body
    /// read code, which a choice in one of those orders may have rewritten:
    /// state the run of a hidden program, so the call is not judged on the
    /// orders walked alone. `code_reads` is the count before the walk.
    pub(super) fn fail_closed_on_unwalked_choices(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        explored: bool,
        code_reads: usize,
        names: &[(String, ShellSpan)],
    ) {
        if !explored
            && builder.code_read_count() > code_reads
            && let Some((_, span)) = names.first()
        {
            self.emit_hidden_program_effect(builder, env, *span, None);
        }
    }

    /// Bind one iteration's values to the loop's variables.
    fn bind_iteration(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        names: &[(String, ShellSpan)],
        member: Vec<IterationValue>,
        list_producers: &[FlowRef],
    ) {
        for ((name, span), value) in names.iter().zip(member) {
            match value {
                IterationValue::Scalar(word, producers) => {
                    bind_loop_variable(builder, env, name.clone(), Some(word), *span, producers);
                }
                IterationValue::Unread { word, .. } => {
                    bind_loop_variable(
                        builder,
                        env,
                        name.clone(),
                        word,
                        *span,
                        list_producers.to_vec(),
                    );
                }
                IterationValue::Array(fields) => bind_read_array(
                    builder,
                    env,
                    name.clone(),
                    fields,
                    *span,
                    self.nest.limits.max_shell_words,
                ),
            }
        }
    }

    /// A list spelled in the request that the walk did not take value by
    /// value, because it holds values the walk cannot resolve, more than it
    /// evaluates, or a body it walks once under one binding, stands for all
    /// of its values at once. If a value supplies unread code, as in
    /// `node -e "$c"`, state the hidden program effect. A script filename
    /// leaves a coverage gap and supplies no code bytes itself.
    /// `var_spans` names the variables' bindings. `None` takes any unread
    /// code in the body, for uses that name no binding, such as array elements.
    /// `source_effects_start` is absent if the body writes the list itself.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn fail_closed_on_unread_values(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        var_spans: Option<&[ShellSpan]>,
        list_span: ShellSpan,
        first_boundary: usize,
        source_effects_start: Option<usize>,
        inline_variable: Option<&str>,
    ) {
        let binding = |node: &ProvenanceNode| {
            var_spans.is_some_and(|spans| {
                spans.iter().any(|span| {
                    node.kind
                        == ProvenanceKind::SourceSpan {
                            start: span.start,
                            end: span.end,
                        }
                })
            }) && node.antecedents.as_slice() == self.scope.as_slice()
        };
        let unread = (first_boundary..builder.boundaries_len()).any(|index| {
            builder.boundary_at(index).is_some_and(|boundary| {
                (boundary.reason == BoundaryReason::DYNAMIC_SOURCE
                    || boundary.reason == BoundaryReason::UNRECOVERABLE_SOURCE)
                    && (var_spans.is_none()
                        || builder.nearest_execution_given(&boundary.provenance, binding))
                    && !source_effects_start.is_some_and(|first_effect| {
                        only_filename_or_inline_template(
                            builder,
                            &boundary.provenance,
                            first_effect,
                            inline_variable,
                        )
                    })
            })
        });
        if unread {
            self.emit_hidden_program_effect(builder, env, list_span, None);
        }
    }

    /// Bind the literal fields of a function capture, keeping a one-field
    /// choice as a union rather than running its alternatives in sequence.
    /// Different multi-field lists require different iteration histories;
    /// they remain unread instead of mixing the histories.
    fn function_list_members(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        converted: &super::Converted,
    ) -> Option<Vec<Vec<IterationValue>>> {
        let [WordPart::Value(value)] = converted.word.parts.as_slice() else {
            return None;
        };
        let alternatives = match value {
            ResourceExpr::Union { alternatives } => alternatives.as_slice(),
            value => std::slice::from_ref(value),
        };
        let limit = self
            .nest
            .limits
            .value_limits()
            .max_cardinality
            .min(self.nest.limits.max_shell_words as usize);
        let mut lists = Vec::new();
        let mut count = 0;
        for output in alternatives {
            let ResourceExpr::Literal { value } = output else {
                return None;
            };
            let fields = if converted.quoted_substitution {
                vec![value.clone()]
            } else {
                captured_for_list_fields(env, value)?
            };
            count += fields.len();
            if count > limit
                || !self.charge(
                    builder,
                    fields.len() as u64,
                    fields
                        .iter()
                        .map(|field| field.len() as u64 + crate::limits::NODE_BYTES)
                        .sum(),
                    converted.span,
                )
            {
                return None;
            }
            if !lists.contains(&fields) {
                lists.push(fields);
            }
        }
        let words = match lists.as_slice() {
            [fields] => fields.iter().map(Word::literal).collect(),
            lists if !lists.is_empty() && lists.iter().all(|fields| fields.len() == 1) => {
                vec![Word::new(vec![WordPart::Union(
                    lists
                        .iter()
                        .map(|fields| Word::literal(&fields[0]))
                        .collect(),
                )])]
            }
            _ => return None,
        };
        Some(
            words
                .into_iter()
                .map(|word| vec![IterationValue::Scalar(word, converted.producers.clone())])
                .collect(),
        )
    }

    /// The joined value of a `for` list and its members in order. An unread
    /// expansion can make the join unknown while leaving other members known.
    #[allow(clippy::too_many_arguments)]
    fn finite_for_value(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        values: &[WordTok],
        listed: &mut Vec<ListedGlob>,
        hazard_depth: Option<crate::builder::HazardDepth>,
        entry_filesystem: Option<&RegionEntryFilesystem>,
        field_reading: ListFields,
    ) -> (Option<Word>, Option<Vec<IterationValue>>, bool) {
        let limits = self.nest.limits.value_limits();
        // Every listed word was lexed, so the list's length is work the run
        // did even when it is too wide to keep as a finite value.
        if let Some(first) = values.first()
            && !self.charge(builder, values.len() as u64, 0, first.span)
        {
            return (None, None, false);
        }
        if values.is_empty() || values.len() > limits.max_cardinality {
            return (None, None, false);
        }
        // A quoted variable keeps one field. A mixed unquoted word such as
        // `$dir/file` also keeps one when the variable's known text neither
        // splits under IFS nor expands as a pathname pattern.
        let mut iterations = Vec::with_capacity(values.len());
        let mut joined = Some(Vec::with_capacity(values.len()));
        let mut unresolved_expanded_glob = false;
        for value in values {
            // A lone `$(cat FILE)` or `$(< FILE)` holds the file's text,
            // which bash already printed before the first iteration.
            if let [Seg::CommandSub { source, quoted, .. }] = value.segs.as_slice()
                && let Some(path) = command_substitution_file_path(env, source)
            {
                let Some(fields) = self
                    .captured_list_members(
                        builder,
                        env,
                        &path,
                        *quoted,
                        hazard_depth,
                        entry_filesystem,
                    )
                    .filter(|fields| iterations.len() + fields.len() <= limits.max_cardinality)
                else {
                    if iterations.len() >= limits.max_cardinality {
                        return (None, None, false);
                    }
                    joined = None;
                    iterations.push(IterationValue::Unread {
                        word: None,
                        optional: !quoted,
                    });
                    continue;
                };
                if let Some(joined) = &mut joined {
                    joined.extend(fields.iter().cloned().map(SemanticValue::literal));
                }
                iterations.extend(
                    fields
                        .into_iter()
                        .map(|field| IterationValue::Scalar(Word::literal(field), Vec::new())),
                );
                continue;
            }
            let ordinary = value.segs.iter().all(|seg| match seg {
                Seg::Literal { .. }
                | Seg::Env { quoted: true, .. }
                | Seg::BackgroundPid { quoted: true } => true,
                Seg::BackgroundPid { quoted: false } => pid_stays_one_word(env),
                Seg::Env {
                    name,
                    quoted: false,
                } => known_list_parameter(builder, env, name).is_some_and(|text| {
                    captured_for_list_fields(env, text).is_some_and(|fields| fields == [text])
                }),
                _ => false,
            });
            let fields = if ordinary {
                None
            } else {
                let ifs = match field_reading {
                    ListFields::Bash | ListFields::Zsh { split: true, .. } => effective_ifs(env),
                    ListFields::Zsh { split: false, .. } => Some(String::new()),
                    ListFields::Unresolved => None,
                };
                let glob_parameters = matches!(
                    field_reading,
                    ListFields::Bash | ListFields::Zsh { glob: true, .. }
                );
                let Some(fields) = ifs.and_then(|ifs| {
                    known_list_fields(value, &ifs, glob_parameters, |name| {
                        known_list_parameter(builder, env, name).map(str::to_owned)
                    })
                }) else {
                    if iterations.len() >= limits.max_cardinality {
                        return (None, None, false);
                    }
                    // The word is not converted, but the list still reads
                    // each variable it names from the environment.
                    for seg in &value.segs {
                        if let Seg::Env { name, .. } | Seg::Param { name, .. } = seg
                            && let Some(target) = env.reference_target(name)
                        {
                            self.record_environment_read(builder, env, &target, value.span);
                        }
                    }
                    joined = None;
                    iterations.push(IterationValue::Unread {
                        word: None,
                        optional: true,
                    });
                    continue;
                };
                Some(fields)
            };
            let converted = self.convert_word(builder, env, value, ordinary, true);
            let producers = if value
                .segs
                .iter()
                .any(|seg| matches!(seg, Seg::Env { quoted: false, .. }))
            {
                converted.producers
            } else {
                Vec::new()
            };
            let ordinary_word = fields.is_none().then_some(converted.word);
            let members_before = iterations.len();
            for mut word in ordinary_word
                .into_iter()
                .chain(fields.into_iter().flatten())
            {
                if iterations.len() >= limits.max_cardinality {
                    return (None, None, false);
                }
                if !ordinary {
                    self.record_pathname_locales(builder, env, value.span, &word);
                }
                // Expand each filename pattern once, before the first iteration.
                if let [WordPart::Glob(pattern)] = word.parts.as_slice()
                    && let Some((matches, glob)) = self
                        .listed_glob_matches(builder, env, pattern, !ordinary, entry_filesystem)
                        .filter(|(matches, _)| {
                            iterations.len() + matches.len() <= limits.max_cardinality
                        })
                {
                    if !matches.is_empty() {
                        listed.push(glob);
                        if let Some(joined) = &mut joined {
                            joined.extend(matches.iter().cloned().map(SemanticValue::literal));
                        }
                        iterations.extend(matches.into_iter().map(|path| {
                            IterationValue::Scalar(Word::literal(path), producers.clone())
                        }));
                        continue;
                    }
                    // Bash keeps an unmatched field when neither nullglob
                    // nor failglob changes its default behavior.
                    if !ordinary
                        && field_reading == ListFields::Bash
                        && !env.nullglob
                        && !env.failglob
                    {
                        let mut chars = pattern.chars();
                        word = Word::literal(
                            std::iter::from_fn(|| match chars.next()? {
                                '\\' => chars.next(),
                                ch => Some(ch),
                            })
                            .collect::<String>(),
                        );
                    }
                }
                let member = match word.parts.as_slice() {
                    [WordPart::Literal(value)] => {
                        if let Some(joined) = &mut joined {
                            joined.push(SemanticValue::literal(value.clone()));
                        }
                        IterationValue::Scalar(word, producers.clone())
                    }
                    [WordPart::Glob(pattern)] => {
                        // A filename pattern with no served matches leaves data
                        // unknown. It does not supply an unread program body.
                        unresolved_expanded_glob |= !ordinary;
                        if let Some(joined) = &mut joined {
                            joined.push(SemanticValue::new(SemanticValueKind::Pattern {
                                pattern: effinterp_proto::ResourcePattern::FsPath {
                                    glob: pattern.clone(),
                                    narrowing: Default::default(),
                                },
                            }));
                        }
                        IterationValue::Unread {
                            word: Some(word),
                            optional: true,
                        }
                    }
                    parts
                        if fixed_list_word(&word)
                            || parts.iter().all(|part| {
                                matches!(part, WordPart::Literal(_) | WordPart::Env(_))
                            }) =>
                    {
                        joined = None;
                        IterationValue::Scalar(word, producers.clone())
                    }
                    _ => {
                        joined = None;
                        IterationValue::Unread {
                            word: None,
                            optional: true,
                        }
                    }
                };
                iterations.push(member);
            }
            // No field here is no field in the agent's shell only where the
            // call established it (`vanishes_unestablished`).
            if iterations.len() == members_before && vanishes_unestablished(builder, env, value) {
                if iterations.len() >= limits.max_cardinality {
                    return (None, None, false);
                }
                joined = None;
                iterations.push(IterationValue::Unread {
                    word: None,
                    optional: true,
                });
            }
        }
        (
            joined.and_then(|joined| for_value_word(join_branches(joined, limits))),
            Some(iterations),
            unresolved_expanded_glob,
        )
    }

    /// The members a lone `$(cat FILE)` in a `for` list holds: FILE's text
    /// less its trailing newlines, as `value_list_file_text` reads it, whole
    /// when the substitution is quoted and split into fields when not. bash
    /// prints the file before the first iteration, so it is read as the loop
    /// found it, with none of the writes its probe noted.
    fn captured_list_members(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        path: &str,
        quoted: bool,
        hazard_depth: Option<crate::builder::HazardDepth>,
        entry_filesystem: Option<&RegionEntryFilesystem>,
    ) -> Option<Vec<String>> {
        let suspended = hazard_depth.map(|depth| builder.suspend_source_hazards(depth));
        let text = match entry_filesystem {
            Some(entry) => self
                .nest
                .budget
                .at_region_entry(entry, || self.value_list_file_text(builder, path)),
            None => self.value_list_file_text(builder, path),
        };
        if let Some(suspended) = suspended {
            builder.resume_source_hazards(suspended);
        }
        let text = text?;
        let text = text.trim_end_matches('\n');
        if quoted {
            return Some(vec![text.to_owned()]);
        }
        captured_for_list_fields(env, text)
    }

    /// The names an unquoted glob in a `for` list expands to, from the served
    /// listing of the one directory it searches, spelled as the pattern
    /// spells that directory, with the glob as the walk found it
    /// (`ListedGlob`). An empty match list proves the pattern found nothing.
    /// `None` means the listing is unavailable, stale, or subject to options
    /// that change matching.
    fn listed_glob_matches(
        &self,
        builder: &PlanBuilder,
        env: &ShellEnv,
        pattern: &str,
        expanded: bool,
        entry_filesystem: Option<&RegionEntryFilesystem>,
    ) -> Option<(Vec<String>, ListedGlob)> {
        if env.nocaseglob || env.dotglob || env.vars.contains_key("GLOBIGNORE") {
            return None;
        }
        // A wildcard directory followed by a literal name needs the
        // listing at the wildcard and at each matching directory.
        let (listing_pattern, suffix) = if expanded
            && let Some((directory, suffix)) = pattern.rsplit_once('/')
            && directory.contains(['*', '?', '['])
            && !suffix.is_empty()
            && !suffix.contains(['*', '?', '[', '\\'])
        {
            (directory, Some(suffix))
        } else {
            (pattern, None)
        };
        let (directory, name, searched, entries) =
            self.glob_directory_listing(builder, env, listing_pattern)?;
        let budget = &self.nest.budget;
        // The listing is of the directory as the invocation found it; a
        // modeled write before the loop may have added an entry.
        let stale = || {
            budget.listing_stale(&searched, budget.unmodeled_steps())
                || budget.changed_under_another_name(&searched)
        };
        if entry_filesystem.map_or_else(stale, |entry| budget.at_region_entry(entry, stale)) {
            return None;
        }
        let within = |name: &str| format!("{}/{name}", searched.trim_end_matches('/'));
        let mut matches = Vec::new();
        let mut glob = ListedGlob {
            pattern: within(name),
            entries: Vec::new(),
        };
        if let Some(suffix) = suffix {
            glob.pattern.push('/');
            glob.pattern.push_str(suffix);
        }
        let mut nested_listings = 0;
        for entry in &entries {
            let entry = entry.rsplit('/').next().unwrap_or(entry);
            if effinterp_proto::glob_match(name, entry).ok()? {
                let mut spelling = match directory {
                    Some("/") => format!("/{entry}"),
                    Some(directory) => format!("{directory}/{entry}"),
                    None => entry.to_owned(),
                };
                let mut path = within(entry);
                if let Some(suffix) = suffix {
                    nested_listings += 1;
                    if nested_listings > self.nest.limits.value_limits().max_cardinality {
                        return None;
                    }
                    let stale = || {
                        budget.listing_stale(&path, budget.unmodeled_steps())
                            || budget.changed_under_another_name(&path)
                    };
                    if entry_filesystem
                        .map_or_else(stale, |entry| budget.at_region_entry(entry, stale))
                    {
                        return None;
                    }
                    let child = format!("{path}/{suffix}");
                    let Some(children) = self.nest.source_siblings(&child) else {
                        if matches!(budget.observe_path(&path), effinterp_proto::ObservationOutcome::Path(fact)
                            if matches!(fact.kind, effinterp_proto::PathKind::File | effinterp_proto::PathKind::Missing))
                        {
                            continue;
                        }
                        return None;
                    };
                    if !children.contains(&child) {
                        continue;
                    }
                    path = child;
                    spelling.push('/');
                    spelling.push_str(suffix);
                }
                matches.push(spelling);
                glob.entries.push(path);
            }
        }
        Some((matches, glob))
    }
}

/// A glob of a `for` list that the walk expanded from a served listing: the
/// pattern and each entry it matched, as absolute paths.
pub(super) struct ListedGlob {
    pattern: String,
    entries: Vec<String>,
}

/// A `for` loop whose body deletes the value a glob bound deletes, one
/// entry at a time, entries of all the pattern matched. The walk names each
/// entry, as bash does, so none of its effects names the pattern, and a
/// rule that reads one, as the delete of a whole project does, would pass
/// `for d in *; do rm -rf "$d"; done` where it stops `rm -rf *`. Each such
/// delete among the effects from slot `first_effect` on that one of
/// `commands` makes, so it runs on every entry, is stated once more over the
/// pattern, with the options of the delete it stands for. The iterations
/// keep their own effects, and a body that deletes none of the entries, or
/// only some (`rm -rf "$d"; break`), states no more.
fn state_pattern_deletes(
    builder: &mut PlanBuilder,
    listed: &[ListedGlob],
    first_effect: usize,
    commands: &EveryIterationCommands,
) {
    for glob in listed {
        let mut stated: Vec<Effect> = Vec::new();
        for (offset, effect) in builder.effects_since(first_effect).iter().enumerate() {
            let of_entry = effect.operation.as_str() == "filesystem.delete"
                && matches!(
                    &effect.resource,
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path },
                    } if glob.entries.contains(path)
                )
                && commands.ran(builder, first_effect + offset);
            if of_entry
                && !stated
                    .iter()
                    .any(|known| known.attributes == effect.attributes)
            {
                stated.push(Effect {
                    id: Default::default(),
                    resource: ResourceExpr::Pattern {
                        pattern: ResourcePattern::FsPath {
                            glob: glob.pattern.clone(),
                            narrowing: Default::default(),
                        },
                    },
                    ..effect.clone()
                });
            }
        }
        for effect in stated {
            builder.effect(effect);
        }
    }
}

/// A loop walked once with its variable bound to `glob` deletes the glob's
/// matches one at a time, so a body delete of the variable reaches every
/// match only when no `break`, `continue`, `return` or `exit` keeps it from
/// one (`commands`). Each other delete or emptying write of the glob, among
/// the effects from slot `first_effect` on, selects only some of the
/// matches, and is narrowed to say so: `for f in DIR/*; do rm "$f"; break;
/// done` deletes one entry of `DIR`, not all.
fn narrow_skipped_glob_deletes(
    builder: &mut PlanBuilder,
    glob: &ResourceExpr,
    first_effect: usize,
    commands: &EveryIterationCommands,
) {
    let ResourceExpr::Pattern {
        pattern: ResourcePattern::FsPath { glob: bound, .. },
    } = glob
    else {
        return;
    };
    let skipped = builder
        .effects_since(first_effect)
        .iter()
        .enumerate()
        .filter(|(offset, effect)| {
            let empties = |name| effect.attributes.get(name) == Some(&AttrValue::Bool(true));
            (effect.operation.as_str() == "filesystem.delete"
                || effect.operation.as_str() == "filesystem.write"
                    && (empties("truncate") || empties("overwrite")))
                && matches!(&effect.resource, ResourceExpr::Pattern {
                    pattern: ResourcePattern::FsPath { glob, .. },
                } if glob == bound)
                && !commands.ran(builder, first_effect + offset)
        })
        .map(|(offset, _)| first_effect + offset)
        .collect::<Vec<_>>();
    for index in skipped {
        builder.narrow_effect_to_unnamed_subset(index);
    }
}

fn for_value_word(value: SemanticValue) -> Option<Word> {
    match value.kind {
        SemanticValueKind::Literal(value) => Some(Word::literal(value)),
        SemanticValueKind::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath { glob: pattern, .. },
        } => Some(Word::new(vec![WordPart::Glob(pattern)])),
        SemanticValueKind::Union(alternatives) => Some(Word::new(vec![WordPart::Union(
            alternatives
                .into_iter()
                .map(for_value_word)
                .collect::<Option<Vec<_>>>()?,
        )])),
        _ => None,
    }
}

/// Whether every code effect at the boundary takes a filename or a literal
/// inline template with the loop variable embedded in it.
fn only_filename_or_inline_template(
    builder: &PlanBuilder,
    provenance: &[ProvenanceRef],
    first_effect: usize,
    inline_variable: Option<&str>,
) -> bool {
    let mut sources = builder.effects_since(first_effect).iter().filter(|effect| {
        effect.operation.as_str() == "process.code_execution"
            && !provenance.is_empty()
            && provenance
                .iter()
                .all(|node| effect.provenance.contains(node))
    });
    let is_filename_or_template = |effect: &Effect| {
        match effect.attributes.get("source") {
            Some(AttrValue::String(source)) if source == "file" => return true,
            Some(AttrValue::String(source)) if source == "argument" => {}
            _ => return false,
        }
        let Some(variable) = inline_variable else {
            return false;
        };
        let Some(spelling) = builder.effect_argument_spelling(effect) else {
            return false;
        };
        let lexed = super::lex::lex(spelling);
        let [super::lex::Tok::Word(word)] = lexed.toks.as_slice() else {
            return false;
        };
        lexed.error.is_none()
            && word.segs.iter().all(|seg| {
                matches!(seg, Seg::Literal { .. })
                    || matches!(seg, Seg::Env { name, quoted: true } if name == variable)
            })
            && word.segs.iter().any(|seg| matches!(seg, Seg::Env { .. }))
            && word
                .segs
                .iter()
                .any(|seg| matches!(seg, Seg::Literal { text, .. } if !text.is_empty()))
    };
    sources.next().is_some_and(is_filename_or_template) && sources.all(is_filename_or_template)
}
