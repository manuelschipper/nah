//! A shell function's output where a capture or a pipe reads it: what its
//! body prints, read as if the body were written at the call with the
//! call's arguments as its positional parameters. One rule for every body:
//! the value reader (`Shell::printed_source`) reads the body's own text, so
//! a function form and the body written out directly are decided alike, and
//! a body the reader cannot follow stays unknown as the direct form does.

use std::borrow::Cow;
use std::rc::Rc;

use effinterp_proto::{ExecutionNodeRef, ResourceExpr};

use crate::builder::PlanBuilder;
use crate::models::StdinValue;
use crate::shell::function_definition::FnEntry;
use crate::shell::lex::ShellSpan;
use crate::shell::observed_producers::condition_holds;
use crate::shell::parse::{self, ShellSimpleCommand};
use crate::shell::shell_env::{CallerBinding, LocalFrame, ShellEnv};
use crate::shell::{CapturedName, Converted, Shell};
use crate::word::Word;

use super::command_substitution::PrintedOutput;

impl Shell<'_> {
    /// The one definition a call of `name` runs, when the shell is sure to
    /// run it. A name that earlier branches left bound differently is
    /// followed on the path whose condition holds here, as a definition in
    /// an `&&` chain is for a call later in that chain. `None` where it may
    /// run something else: a definition on only some paths the call may
    /// take, one a sourced file made under a condition, one that unread code
    /// run since may have replaced, or an alias of the name. A definition
    /// with its own redirections is not followed either.
    pub(super) fn followed_function(
        &self,
        builder: &PlanBuilder,
        env: &ShellEnv,
        name: &str,
    ) -> Option<Rc<FnEntry>> {
        if env.aliases.contains_key(name)
            || env.alias_alternatives.contains_key(name)
            || env.unread_alias_names
            || env.unread_aliases.contains(name)
            || env.uncertain_bindings.contains(name)
            || env.functions_unread_code_may_redefine.contains(name)
        {
            return None;
        }
        let entry = match env.function_alternatives.get(name) {
            Some(bindings) => {
                let mut taken = bindings.iter().filter(|(_, condition)| {
                    condition.as_ref().is_some_and(|condition| {
                        condition_holds(builder, &env.chain_held, condition)
                    })
                });
                let (((entry, _), _), None) = (taken.next()?, taken.next()) else {
                    return None;
                };
                entry.as_ref()?
            }
            None => env.functions.get(name)?,
        };
        (entry.source_condition.is_none()
            && entry.alternatives.is_empty()
            && entry.redirs.is_empty())
        .then(|| Rc::clone(entry))
    }

    /// What a call of `entry` with `arguments` prints: what its body prints
    /// with the arguments as `$1`, `$2`, ... and `"$@"`, on the path that
    /// runs to its end or on any that returns first. The body's names
    /// made `local` return to the caller's values afterwards; its other
    /// assignments stay, as the call runs in the caller's shell. `sole` says
    /// the call is everything the capture runs, so the body is too.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn function_output(
        &self,
        builder: &mut PlanBuilder,
        env: &mut Cow<'_, ShellEnv>,
        entry: &FnEntry,
        arguments: &[Word],
        call: ShellSpan,
        sole: bool,
        execution: ExecutionNodeRef,
        start: u32,
        end: u32,
        depth: u64,
        fresh_path: &mut Option<bool>,
        depends_on_absence: &mut bool,
    ) -> Option<PrintedOutput> {
        let body = entry.braced_body?;
        let text = entry.source.get(body.start as usize..body.end as usize)?;
        let arguments = arguments
            .iter()
            .map(|word| printed_argument(word, call))
            .collect();
        let shell = env.to_mut();
        let caller_arguments = shell
            .positional
            .replace(crate::shell::positional_arguments::PositionalArguments::new(arguments));
        shell.local_frames.push(LocalFrame::default());
        let printed = self.printed_source(
            builder,
            env,
            text,
            body.start,
            sole,
            execution,
            start,
            end,
            depth + 1,
            fresh_path,
            depends_on_absence,
        );
        let shell = env.to_mut();
        shell.positional = caller_arguments;
        let frame = shell.local_frames.pop().unwrap_or_default();
        for (name, CallerBinding { scalar, .. }) in frame.bindings {
            match scalar {
                Some(entry) => shell.vars.insert(name, entry),
                None => shell.vars.remove(&name),
            };
        }
        let printed = printed?;
        let mut outputs = printed.returned;
        if let Some(value) = printed.value
            && !outputs.contains(&value)
        {
            outputs.push(value);
        }
        Some(PrintedOutput {
            value: Some(match <[_; 1]>::try_from(outputs) {
                Ok([value]) => value,
                Err(alternatives) => ResourceExpr::Union { alternatives },
            }),
            returned: Vec::new(),
            changed_directory: printed.changed_directory,
            assigned: printed.assigned,
        })
    }
}

impl Shell<'_> {
    /// Marks the capture `execution` as printing a function's output the
    /// value reader could not establish: a body it does not follow (a loop,
    /// an `exit`, a call after the capture's `cd`), a definition it cannot
    /// be sure of, or a limit. Its stdout is then as unknown as an unmodeled
    /// program's, which the program-output delete part reads. The root
    /// execution is no capture: `piped_function_output` reads with it, and
    /// a pipe is already another program's input.
    pub(super) fn function_output_unestablished(
        &self,
        builder: &mut PlanBuilder,
        execution: ExecutionNodeRef,
    ) {
        if execution != ExecutionNodeRef(0) {
            builder.mark_function_output_unestablished(execution);
        }
    }
}

impl Shell<'_> {
    /// What a pipeline stage that calls a function writes into the pipe:
    /// the text its body prints, where the value reader knows all of it.
    pub(in crate::shell) fn piped_function_output(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        cmd: &ShellSimpleCommand,
    ) -> Option<StdinValue> {
        // A stage's redirections, the `2>&1` a `|&` adds among them, change
        // what reaches the pipe.
        if !cmd.redirs.is_empty() {
            return None;
        }
        let head = cmd.words.first().and_then(parse::unquoted_literal_text)?;
        self.followed_function(builder, env, &head)?;
        let text = self
            .source
            .get(cmd.span.start as usize..cmd.span.end as usize)?;
        // No effect of the stage is read: only text the body spells out
        // reaches the pipe here.
        let effects = builder.effects_len() as u32;
        let printed = self.printed_source(
            builder,
            &mut Cow::Borrowed(env),
            text,
            cmd.span.start,
            false,
            ExecutionNodeRef(0),
            effects,
            effects,
            0,
            &mut None,
            &mut false,
        )?;
        let Some(ResourceExpr::Literal { value }) = printed.value else {
            return None;
        };
        Some(StdinValue {
            unpacked_from_files: false,
            spelled: false,
            captured_file: None,
            paths: None,
            piped: true,
            file: None,
            word: Word::literal(value),
            provenance: vec![self.span_node(builder, cmd.span)],
        })
    }
}

/// An argument the value reader expanded, as the positional parameter the
/// function's body reads.
pub(super) fn printed_argument(word: &Word, span: ShellSpan) -> Converted {
    Converted {
        pending_assigns: Vec::new(),
        raw: word.render_raw(),
        word: word.clone(),
        span,
        assign_nodes: Vec::new(),
        alts: Vec::new(),
        unresolved_default_override: false,
        producers: Vec::new(),
        unquoted_substitution: false,
        captured_name: CapturedName::Visible,
        quoted_substitution: false,
        expanded_writes: None,
    }
}
