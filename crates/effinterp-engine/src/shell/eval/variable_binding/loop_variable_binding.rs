//! Loop variable bindings and the flow values carried by a `for` list.

use crate::builder::PlanBuilder;
use crate::flow::FlowRef;
use crate::shell::Shell;
use crate::shell::lex::{Seg, ShellSpan, WordTok};
use crate::shell::saturation_memos::variable_saturation_key;
use crate::shell::shell_env::{ArrayValue, ShellEnv};
use crate::word::Word;

use super::super::word_expansion::field_splitting::{effective_ifs, split_ifs_fields};
use super::bind_scalar_variable;

/// The fields an unquoted expansion of `text` in a `for` list splits into
/// under IFS. `None` where IFS is unknown, or a field holds a pattern
/// character, which pathname expansion would match against the filesystem.
pub(in crate::shell) fn captured_for_list_fields(
    env: &ShellEnv,
    text: &str,
) -> Option<Vec<String>> {
    let fields = split_ifs_fields(text, &effective_ifs(env)?);
    (!fields.iter().any(|field| field.contains(['*', '?', '[']))).then_some(fields)
}

/// The pending flow values the words of a `for` list expand from: each
/// iteration binds the loop variable to one of them, so its value carries
/// what a captured variable or a `mapfile` array was read from.
pub(in crate::shell) fn for_list_producers(
    shell: &Shell<'_>,
    builder: &mut PlanBuilder,
    env: &mut ShellEnv,
    values: &[WordTok],
) -> Vec<FlowRef> {
    let mut producers = Vec::new();
    for (value, seg) in values
        .iter()
        .flat_map(|value| value.segs.iter().map(move |seg| (value, seg)))
    {
        let (Seg::Env { name, .. }
        | Seg::Param { name, .. }
        | Seg::ArrayAll { name, .. }
        | Seg::ArrayIndex { name, .. }) = seg
        else {
            continue;
        };
        let Some(name) = env.reference_target(name) else {
            continue;
        };
        // Ask for a mixed word's inherited value even on the first pass,
        // when there is no known text to prove it expands to one field.
        if value.segs.len() > 1 && matches!(seg, Seg::Env { quoted: false, .. }) {
            producers.extend(shell.record_environment_read(builder, env, &name, value.span));
        }
        let observed = env
            .vars
            .get(&name)
            .map(|entry| entry.producers_in_condition(builder, &env.chain_held))
            .unwrap_or_default();
        crate::shell::observed_producers::record_loop_read(
            env.loop_reads.as_ref(),
            &name,
            &observed,
        );
        producers.extend(observed);
        match env.arrays.get(&name) {
            Some(ArrayValue::Unknown { read, .. }) => producers.extend(read.iter().cloned()),
            Some(array) => producers.extend(
                array
                    .candidates()
                    .iter()
                    .flatten()
                    .flat_map(|element| element.producers.iter().cloned()),
            ),
            None => {}
        }
    }
    producers.sort();
    producers.dedup();
    producers
}

/// Bind one iteration to the name itself while keeping its nameref
/// attribute for subsequent writes.
pub(in crate::shell) fn bind_loop_variable(
    builder: &mut PlanBuilder,
    env: &mut ShellEnv,
    name: String,
    word: Option<Word>,
    span: ShellSpan,
    producers: Vec<FlowRef>,
) {
    let nameref = env.vars.get(&name).is_some_and(|entry| entry.nameref);
    if nameref && let Some(entry) = env.vars.get_mut(&name) {
        entry.nameref = false;
    }
    let literal = word.as_ref().and_then(Word::as_literal).map(str::to_string);
    let bound = bind_scalar_variable(
        builder,
        env,
        name.clone(),
        literal,
        false,
        false,
        span,
        Vec::new(),
        producers,
    );
    if let Some(entry) = env.vars.get_mut(&name) {
        entry.nameref = nameref;
    }
    if bound
        && let Some(entry) = env.vars.get_mut(&name)
        && entry.value.is_none()
    {
        entry.word = Some(word.unwrap_or_else(|| builder.unread_shell_scalar()));
        entry.word_condition = None;
        entry.saturation_key = variable_saturation_key(
            entry.value.as_deref(),
            &entry.may,
            entry.word.as_ref(),
            entry.script_may_set,
            entry.unresolved_default_override,
        );
    }
}
