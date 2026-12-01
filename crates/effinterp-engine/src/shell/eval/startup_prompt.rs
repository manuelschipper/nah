//! Commands the profile leaves registered at the first interactive prompt.

use effinterp_proto::CommandShell;

use super::command_substitution::spelled_text;
use super::nested_shell_source::NestedShellMode;
use crate::builder::PlanBuilder;
use crate::shell::Shell;
use crate::shell::lex::{Tok, lex};
use crate::shell::parse::{ShellSimpleCommand, split_shell_assignment};
use crate::shell::shell_env::{ArrayValue, ShellEnv};

impl Shell<'_> {
    pub(in crate::shell) fn finish_startup_prompt(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
    ) {
        match self.nest.context.map(|context| context.shell) {
            Some(CommandShell::Bash) => {
                let Some(entry) = env.vars.get("PROMPT_COMMAND") else {
                    return;
                };
                let Some(value) = entry.value.as_deref().filter(|value| !value.is_empty()) else {
                    return;
                };
                let span = entry.span;
                let Some(raw) = self.source.get(span.start as usize..span.end as usize) else {
                    return;
                };
                let tokens = lex(raw);
                let [Tok::Word(token)] = tokens.toks.as_slice() else {
                    return;
                };
                let Some(assignment) = split_shell_assignment(token) else {
                    return;
                };
                if assignment.name != "PROMPT_COMMAND"
                    || assignment.append
                    || spelled_text(&assignment.value).as_deref() != Some(value)
                {
                    return;
                }
                let value = value.to_owned();
                self.nested_shell_source(
                    builder,
                    env,
                    &value,
                    span,
                    NestedShellMode::Persist,
                    None,
                );
            }
            Some(CommandShell::Zsh) => {
                let hooks = match env.arrays.get("precmd_functions") {
                    Some(
                        ArrayValue::Definite(hooks)
                        | ArrayValue::Unknown {
                            precmd_tail: hooks, ..
                        },
                    ) => hooks,
                    _ => return,
                };
                let hooks = hooks
                    .iter()
                    .filter_map(|hook| Some((hook.word.as_literal()?.to_owned(), hook.span)))
                    .collect::<Vec<_>>();
                for (name, span) in hooks {
                    if !self.charge(builder, 1, name.len() as u64, span) {
                        break;
                    }
                    if env.function_alternatives.contains_key(&name) {
                        continue;
                    }
                    let Some(body) = env.functions.get(&name).cloned() else {
                        continue;
                    };
                    let call = ShellSimpleCommand {
                        assignments: Vec::new(),
                        words: Vec::new(),
                        redirs: Vec::new(),
                        compound_redirects: false,
                        span,
                    };
                    let (_, termination) = self.call_function(
                        builder,
                        env,
                        &name,
                        &body,
                        &[],
                        &call,
                        true,
                        false,
                        false,
                    );
                    if termination.is_some() {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
}
