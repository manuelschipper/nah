//! The deletes a call's `rm` asks about before making, for the facts
//! export's `asks`: each delete effect whose `rm`, as the plan's argv states
//! it after aliases and functions, prompts first, so the delete happens only
//! if the prompt is answered yes. Whether anything answers it is not stated.
//!
//! Only what GNU and BSD `rm` agree on is stated. The last of `-i`, `-I` and
//! `-f` decides: a last `-i` asks before each removal, and a last `-I`, with
//! no `-i` and more than three operands, asks once. `-I` over a recursive
//! delete of fewer operands, any long option (`--interactive=WHEN` is
//! GNU's), an option the two do not share, an option after an operand
//! (only GNU reads it), and a computed word where an option may stand are
//! left unstated.
//!
//! A supplied home profile of the call's shell can define an `rm` alias
//! that adds the option. Nah does not know whether the shell running the
//! call loads that file (a non-interactive one usually expands no alias), so
//! such an entry names the alias and its file, and holds only if the shell
//! loads it. A profile is read as shell commands (`commands.rs`): only an
//! `alias` command outside every block, subshell and function body, run
//! whatever precedes it, whose `rm=VALUE` operand is literal, defines it;
//! the last definition counts. One that is computed or conditional, an
//! `unalias` of it, or text that does not lex leaves the file's alias
//! unknown, and a file sourced from the profile is not read. An unknown
//! alias, or another profile's alias that would not ask, leaves the delete
//! unstated. The alias applies only where the call's own shell runs `rm`
//! spelled plainly: `\rm`, `'rm'`, `command rm`, a path such as `/bin/rm`,
//! a program that runs `rm` (`sudo`, `env`, `xargs`, `find -exec`, `bash
//! -c`), and a call that runs `alias` or `unalias` itself state no alias
//! entry. A later `-f` turns it off as it does when spelled.

mod commands;

use nah_proto::ctx::Platform;
use nah_proto::effinterp_proto::{
    BoundaryReason, CommandShell, Effect, EffectId, ExecutionEdgeKind, ExecutionNode,
    ExecutionStream, Plan, ProvenanceKind, ResourceExpr, ResourceIdentity, Subject,
};
use nah_proto::labels::lexical_path::{join_lexical_path, lexically_normalized};
use nah_proto::labels::lexically_contains;
use nah_proto::observation::PathKind;
use serde::Serialize;

use self::commands::StdinRedirect;
use crate::supplied_state::{ObservationFixture, RmImplementation, ShellStdin};

use super::file_mutations::mutates_host_files;

/// One delete `rm` asks about first.
#[derive(Serialize)]
pub(super) struct Ask {
    /// The delete effect's id in the plan.
    effect: EffectId,
    effect_index: usize,
    /// `each`: before each removal; `once`: once before all of them.
    asks: &'static str,
    /// The argv word holding the option that decides it, or for an alias
    /// the word of its value.
    option: String,
    /// The profile alias that adds the option; absent where the call's own
    /// argv decides.
    #[serde(skip_serializing_if = "Option::is_none")]
    alias: Option<ProfileAlias>,
}

/// An alias for `rm` read from a supplied profile file.
#[derive(Clone, Serialize)]
struct ProfileAlias {
    name: &'static str,
    /// The profile file the alias was read from.
    file: String,
    /// Always `if-shell-loads-file`: Nah does not establish that it does.
    applies: &'static str,
}

#[derive(Serialize)]
pub(super) struct ResolvedDelete<'a> {
    effect: &'a EffectId,
    pub(super) effect_index: usize,
    pub(super) path: &'a str,
    pub(super) happens: bool,
    rm_alias: Option<&'a str>,
    stdin: ShellStdin,
}

/// Resolve the prompt for a direct `rm` at shell entry, where no preceding
/// command changed the supplied aliases or stdin.
pub(super) fn resolved_deletes<'a>(
    plan: &'a Plan,
    state: &'a ObservationFixture,
) -> Vec<ResolvedDelete<'a>> {
    let Some((source, command, alias, prefix)) = resolved_rm_entry(plan, state) else {
        return Vec::new();
    };
    let graph = &plan.execution_graph;
    plan.effects
        .iter()
        .enumerate()
        .filter_map(|(effect_index, delete)| {
            let ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } = &delete.resource
            else {
                return None;
            };
            let (run, argv) = rm_for_delete(plan, delete)?;
            let node = graph.nodes.get(run.execution.0 as usize)?;
            let span = node.source_span.as_ref()?;
            if !delete.realm.is_host()
                || delete.condition.is_some()
                || !source.get(..span.start as usize)?.trim().is_empty()
                // The replay lexer can end early on shell syntax such as process substitution.
                || command.end < source.get(..span.end as usize)?.trim_end().chars().count()
                || (state.rm_implementation.is_none()
                    && matches!(&run.resource, ResourceExpr::Concrete {
                        identity: ResourceIdentity::Process { path: Some(executable), .. },
                    } if !matches!(executable.as_str(), "/bin/rm" | "/usr/bin/rm")))
                || !graph.edges.iter().any(|edge| {
                    edge.from == graph.entry
                        && edge.to == run.execution
                        && edge.kind == ExecutionEdgeKind::Launch
                })
            {
                return None;
            }
            let stdin = effective_stdin(plan, node, command.stdin.as_ref(), state)?;
            let words = prefix
                .iter()
                .skip(1)
                .map(|word| Some(word.as_str()))
                .chain(literal_argv(argv));
            let options = rm_options(words, state.rm_implementation)?;
            let happens = match (options.prompt(state, plan, run)?, stdin) {
                (Prompt::Never, _) | (Prompt::IfTerminal, ShellStdin::Eof | ShellStdin::Stream) => {
                    true
                }
                (Prompt::Always(..), ShellStdin::Eof) => false,
                _ => return None,
            };
            if state.replay_file(path).is_none()
                && (happens
                    || !options.recursive
                    || !state.declared_path(path).is_some_and(|entry| {
                        entry.kind == PathKind::Directory && entry.realpath == Some(path)
                    }))
            {
                return None;
            }
            Some(ResolvedDelete {
                effect: &delete.id,
                effect_index,
                path,
                happens,
                rm_alias: alias,
                stdin,
            })
        })
        .collect()
}

fn resolved_rm_entry<'a>(
    plan: &'a Plan,
    state: &'a ObservationFixture,
) -> Option<(&'a str, commands::Command, Option<&'a str>, Vec<String>)> {
    let aliases = state.shell_aliases.as_ref()?;
    let Subject::Shell {
        source, context, ..
    } = &plan.subject
    else {
        return None;
    };
    if state.platform() == Platform::Windows
        || plan.boundaries.iter().any(|boundary| {
            // An unobserved output path cannot supply an answer to the prompt.
            boundary.reason != BoundaryReason::OBSERVATION_UNAVAILABLE
                || boundary.provenance.is_empty()
                || !plan.effects.iter().any(|effect| {
                    effect.execution == plan.execution_graph.entry
                        && effect.operation.as_str() == "filesystem.write"
                        && boundary.affected_resource.as_ref() == Some(&effect.resource)
                        && boundary
                            .provenance
                            .iter()
                            .all(|source| effect.provenance.contains(source))
                })
        })
    {
        return None;
    }
    let command = commands::commands(source)?.into_iter().next()?;
    if !command.top_level || !(command.unconditional || command.pipes_output) {
        return None;
    }
    let head = command.words.iter().find(|word| !assignment(word))?;
    if head.computed {
        return None;
    }
    let alias = if head.plain && head.text == "rm" {
        aliases.get("rm").map(String::as_str)
    } else {
        if aliases.contains_key(&head.raw) && (head.plain || context.shell != CommandShell::Bash) {
            return None;
        }
        let (executable, _) = name(&command)?;
        if executable.rsplit('/').next() != Some("rm")
            || (head.text != executable
                && (head.text != "command" || context.shell != CommandShell::Bash))
        {
            return None;
        }
        None
    };
    let prefix = if let Some(alias) = alias {
        // An alias that introduces operands would also change the plan's deletes.
        let definition = definition(alias)?;
        if alias.ends_with([' ', '\t'])
            || definition[1..]
                .iter()
                .any(|word| !word.starts_with('-') || word == "-" || word == "--")
        {
            return None;
        }
        definition
    } else {
        Vec::new()
    };
    Some((source, command, alias, prefix))
}

fn effective_stdin(
    plan: &Plan,
    node: &ExecutionNode,
    stdin: Option<&commands::Stdin>,
    state: &ObservationFixture,
) -> Option<ShellStdin> {
    // Bash replaces fd 0 in redirect order. Another shell can combine
    // the inputs, as zsh does with MULTIOS.
    if stdin.is_some_and(|stdin| stdin.multiple)
        && !matches!(&plan.subject, Subject::Shell { context, .. } if context.shell == CommandShell::Bash)
    {
        return None;
    }
    match stdin.map(|stdin| stdin.last) {
        // File redirects do not identify fd 0 in the plan. The command's
        // redirect supplies that link and the fixture supplies the device.
        Some(StdinRedirect::Null)
            if state.declared_path("/dev/null").is_some_and(|path| {
                path.kind == PathKind::Other && path.realpath == Some("/dev/null")
            }) =>
        {
            Some(ShellStdin::Eof)
        }
        Some(StdinRedirect::Inline) => {
            let ResourceExpr::Literal { value } = &node.streams.stdin_value.as_ref()?.value else {
                return None;
            };
            // A here-string adds one newline to its text, even when empty.
            matches!(value.as_str(), "" | "\n").then_some(ShellStdin::Eof)
        }
        None if node.streams.stdin_value.is_none()
            && node.streams.stdin.as_ref().is_some_and(|input| {
                input.node == plan.execution_graph.entry && input.stream == ExecutionStream::Stdin
            }) =>
        {
            state.shell_stdin
        }
        _ => None,
    }
}

/// Whether an effective alias might change execution beyond the direct rm
/// whose behavior replay already resolved.
pub(super) fn unmodeled_alias_may_apply(
    plan: &Plan,
    state: &ObservationFixture,
    deletes: &[ResolvedDelete<'_>],
) -> bool {
    let (Subject::Shell { source, .. }, Some(aliases)) = (&plan.subject, &state.shell_aliases)
    else {
        return false;
    };
    if aliases.is_empty() {
        return false;
    }
    // This lexer skips substitutions. Aliases in them require a separate proof.
    if source.contains('`') || ["$(", "<(", ">("].iter().any(|mark| source.contains(mark)) {
        return true;
    }
    commands::commands(source).is_none_or(|commands| {
        commands.iter().enumerate().any(|(index, command)| {
            let evaluates_shell = matches!(name(command), Some(("." | "source" | "eval", _)));
            evaluates_shell
                || command
                    .words
                    .iter()
                    .find(|word| !assignment(word))
                    .is_some_and(|head| {
                        head.plain
                            && aliases.contains_key(&head.text)
                            && !(index == 0 && head.text == "rm" && !deletes.is_empty())
                    })
        })
    })
}

/// The `rm` that deletes runs in the delete's own execution.
fn rm_for_delete<'a>(plan: &'a Plan, delete: &Effect) -> Option<(&'a Effect, &'a [ResourceExpr])> {
    if delete.operation.as_str() != "filesystem.delete" {
        return None;
    }
    let mut runs = plan.effects.iter().filter(|effect| {
        effect.execution == delete.execution && effect.operation.as_str() == "process.exec"
    });
    let (Some(run), None) = (runs.next(), runs.next()) else {
        return None;
    };
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::Process {
            executable, argv, ..
        },
    } = &run.resource
    else {
        return None;
    };
    (executable.rsplit('/').next() == Some("rm")).then_some((run, argv))
}

/// The home profile files of each shell whose `rm` alias is read.
fn profile_files(shell: CommandShell) -> &'static [&'static str] {
    match shell {
        CommandShell::Bash => &[".bashrc", ".bash_profile", ".bash_aliases", ".profile"],
        CommandShell::Zsh => &[".zshrc", ".zshenv"],
        CommandShell::Unknown => &[
            ".bashrc",
            ".bash_profile",
            ".bash_aliases",
            ".profile",
            ".zshrc",
            ".zshenv",
        ],
    }
}

/// The deletes of `plan` its `rm` asks about first, in plan order, with
/// `profile` answering the supplied text of a file below `home`.
pub(super) fn asks(plan: &Plan, home: &str, profile: &dyn Fn(&str) -> Option<String>) -> Vec<Ask> {
    // The `rm` alias each of the shell's supplied profiles defines last.
    let (source, aliases) = match &plan.subject {
        Subject::Shell {
            source, context, ..
        } => {
            let aliases: Vec<(String, Option<Vec<String>>)> = profile_files(context.shell)
                .iter()
                .map(|name| format!("{}/{name}", home.trim_end_matches('/')))
                .filter_map(|file| {
                    let text = profile(&file)?;
                    Some((file, rm_alias(&text)?))
                })
                .collect();
            (source.as_str(), aliases)
        }
        _ => ("", Vec::new()),
    };
    plan.effects
        .iter()
        .enumerate()
        .filter_map(|(effect_index, delete)| {
            let (run, argv) = rm_for_delete(plan, delete)?;
            if let Some(Prompt::Always(asks, option)) = profile_prompt(literal_argv(argv)) {
                return Some(vec![Ask {
                    effect: delete.id.clone(),
                    effect_index,
                    asks,
                    option: option.to_owned(),
                    alias: None,
                }]);
            }
            if aliases.is_empty() || sets_aliases(source) || !spelled_plainly(plan, run, source) {
                return None;
            }
            // Every file's alias must ask, whichever the shell loads last.
            aliases
                .iter()
                .map(|(file, words)| {
                    let words = words.as_ref()?;
                    let expanded = words[1..]
                        .iter()
                        .map(|word| Some(word.as_str()))
                        .chain(literal_argv(argv));
                    let Prompt::Always(asks, option) = profile_prompt(expanded)? else {
                        return None;
                    };
                    Some(Ask {
                        effect: delete.id.clone(),
                        effect_index,
                        asks,
                        option: option.to_owned(),
                        alias: Some(ProfileAlias {
                            name: "rm",
                            file: file.clone(),
                            applies: "if-shell-loads-file",
                        }),
                    })
                })
                .collect()
        })
        .flatten()
        .collect()
}

/// Whether the call's own shell runs `run` with its head spelled `rm`, the
/// one spelling an alias replaces: its only source span is in the call's
/// text, no model launched it, and past any assignments its first word is
/// the bare `rm`.
fn spelled_plainly(plan: &Plan, run: &Effect, source: &str) -> bool {
    let mut pending: Vec<usize> = run.provenance.iter().map(|node| node.0 as usize).collect();
    let mut spans = std::collections::BTreeSet::new();
    while let Some(index) = pending.pop() {
        let Some(node) = plan.provenance.get(index) else {
            return false;
        };
        match &node.kind {
            ProvenanceKind::ModelApplication { .. } => return false,
            // A span with antecedents is in a nested shell's text.
            ProvenanceKind::SourceSpan { .. } if !node.antecedents.is_empty() => return false,
            ProvenanceKind::SourceSpan { start, end } => {
                spans.insert((*start as usize, *end as usize));
            }
            _ => {}
        }
        pending.extend(node.antecedents.iter().map(|node| node.0 as usize));
    }
    let [(start, end)] = spans.into_iter().collect::<Vec<_>>()[..] else {
        return false;
    };
    source
        .get(start..end)
        .and_then(commands::commands)
        .and_then(|commands| {
            let command = commands.into_iter().next()?;
            let head = command.words.into_iter().find(|word| !assignment(word))?;
            Some(head.plain && head.text == "rm")
        })
        .unwrap_or(false)
}

/// Whether the call's text runs `alias` or `unalias`, or cannot be read as
/// commands, so a profile's alias may not be the one its `rm` meets.
fn sets_aliases(source: &str) -> bool {
    commands::commands(source).is_none_or(|commands| {
        commands
            .iter()
            .any(|command| matches!(name(command), Some((name, _)) if name == "alias" || name == "unalias"))
    })
}

/// Whether `word` is a shell assignment, `NAME=...`, as written.
fn assignment(word: &commands::Word) -> bool {
    word.raw.split_once('=').is_some_and(|(name, _)| {
        name.chars()
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
            && name
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '_')
    })
}

/// The name `command` runs past its assignments and any `builtin` or
/// `command` before it, with the words after it.
fn name(command: &commands::Command) -> Option<(&str, &[commands::Word])> {
    let mut words = &command.words[..];
    while let [word, rest @ ..] = words {
        if assignment(word) || matches!(word.text.as_str(), "builtin" | "command") {
            words = rest;
        } else {
            return Some((word.text.as_str(), rest));
        }
    }
    None
}

/// The `rm` alias a profile's `text` defines last: `None` where it names
/// none, `Some(None)` where the last one cannot be read, else its value's
/// words, which start with `rm`.
fn rm_alias(text: &str) -> Option<Option<Vec<String>>> {
    let Some(commands) = commands::commands(text) else {
        // Text that does not lex may still define one.
        return (text.contains("alias") && names_rm(text)).then_some(None);
    };
    let mut alias = None;
    for command in &commands {
        match name(command) {
            Some(("alias", operands)) => {
                let options = operands.iter().any(|word| word.text.starts_with('-'));
                for operand in operands {
                    let Some(("rm", value)) = operand.text.split_once('=') else {
                        continue;
                    };
                    let readable =
                        command.top_level && command.unconditional && !options && !operand.computed;
                    alias = Some(readable.then(|| definition(value)).flatten());
                }
            }
            Some(("unalias", operands))
                if operands
                    .iter()
                    .any(|word| word.text == "rm" || word.text == "-a") =>
            {
                alias = Some(None);
            }
            _ => {}
        }
    }
    alias
}

/// Whether `text` holds `rm` as a name of its own, not inside a longer one
/// such as `rmdir` or `perms`.
fn names_rm(text: &str) -> bool {
    let part_of_name = |character: char| character.is_ascii_alphanumeric() || character == '_';
    text.match_indices("rm").any(|(at, _)| {
        !text[..at].chars().next_back().is_some_and(part_of_name)
            && !text[at + 2..].chars().next().is_some_and(part_of_name)
    })
}

/// The words of an alias `value` after its quotes are removed, when they
/// start with `rm` and hold nothing a shell would expand, quote or split on
/// where the alias is used.
fn definition(value: &str) -> Option<Vec<String>> {
    if value
        .chars()
        .any(|character| "$`\\'\";&|<>()*?[]{}~#!\n".contains(character))
    {
        return None;
    }
    let words: Vec<String> = value
        .split([' ', '\t'])
        .filter(|word| !word.is_empty())
        .map(str::to_owned)
        .collect();
    (words.first().map(String::as_str) == Some("rm")).then_some(words)
}

enum Prompt<'a> {
    Always(&'static str, &'a str),
    IfTerminal,
    Never,
}

#[derive(Clone, Copy)]
enum PromptSetting<'a> {
    Default,
    Never,
    Each(&'a str),
    Once(&'a str),
}

impl<'a> PromptSetting<'a> {
    fn without_once(self) -> Prompt<'a> {
        match self {
            Self::Never => Prompt::Never,
            Self::Each(word) => Prompt::Always("each", word),
            Self::Default | Self::Once(_) => Prompt::IfTerminal,
        }
    }
}

struct RmOptions<'a> {
    implementation: Option<RmImplementation>,
    setting: PromptSetting<'a>,
    once: Option<&'a str>,
    saw_each: bool,
    recursive: bool,
    late_terminator: bool,
    operands: Vec<Option<&'a str>>,
}

impl<'a> RmOptions<'a> {
    fn prompt(&self, state: &ObservationFixture, plan: &Plan, run: &Effect) -> Option<Prompt<'a>> {
        if self.late_terminator {
            return None;
        }
        match self.implementation {
            Some(RmImplementation::Gnu) => {
                if let PromptSetting::Once(word) = self.setting {
                    if self.recursive || self.operands.iter().flatten().count() > 3 {
                        return Some(Prompt::Always("once", word));
                    }
                    if self.operands.iter().any(Option::is_none) {
                        return None;
                    }
                }
            }
            Some(RmImplementation::MacosBsd) => {
                if let Some(word) = self.once
                    && !matches!(self.setting, PromptSetting::Each(_))
                    && self.macos_asks_once(state, plan, run)?
                {
                    return Some(Prompt::Always("once", word));
                }
            }
            None if self.once.is_some() => return None,
            None => {}
        }
        Some(self.setting.without_once())
    }

    fn macos_asks_once(
        &self,
        state: &ObservationFixture,
        plan: &Plan,
        run: &Effect,
    ) -> Option<bool> {
        if !self.recursive && self.operands.len() <= 3 && self.operands.iter().all(Option::is_some)
        {
            return Some(false);
        }
        let mut existing = 0;
        let mut complete = true;
        let platform = state.platform();
        for operand in &self.operands {
            let Some(operand) = operand.filter(|operand| {
                !operand.split('/').any(|part| part == "..")
                    && !matches!(
                        operand.trim_end_matches('/').rsplit('/').next(),
                        Some("." | "")
                    )
            }) else {
                complete = false;
                continue;
            };
            let absolute = if operand.starts_with('/') {
                operand.to_owned()
            } else {
                join_lexical_path(&state.cwd, operand, platform)
            };
            let path = lexically_normalized(&absolute, platform);
            // The shell can create a redirect target before rm counts its operands.
            if plan.effects.iter().any(|change| {
                if change.execution == run.execution || !mutates_host_files(change) {
                    return false;
                }
                let ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path: changed },
                } = &change.resource
                else {
                    return true;
                };
                lexically_contains(changed, &path, platform)
                    || state
                        .declared_path(changed)
                        .and_then(|entry| entry.realpath.or(entry.followed))
                        .is_none_or(|target| lexically_contains(target, &path, platform))
            }) {
                complete = false;
                continue;
            }
            let Some(entry) = state.declared_path(&path) else {
                complete = false;
                continue;
            };
            if entry.kind == PathKind::Missing {
                continue;
            }
            if entry.realpath != Some(path.as_str()) || entry.kind == PathKind::Symlink {
                complete = false;
                continue;
            }
            if operand.ends_with('/') && entry.kind != PathKind::Directory {
                continue;
            }
            existing += 1;
            if existing > 3 || (self.recursive && entry.kind == PathKind::Directory) {
                return Some(true);
            }
        }
        complete.then_some(false)
    }
}

/// The older profile-conditioned `asks` projection uses the common options
/// and its original, conservative threshold.
fn profile_prompt<'a>(words: impl Iterator<Item = Option<&'a str>>) -> Option<Prompt<'a>> {
    let options = rm_options(words, None)?;
    match options.setting {
        PromptSetting::Once(word) if !options.saw_each && options.operands.len() > 3 => {
            Some(Prompt::Always("once", word))
        }
        PromptSetting::Once(_) => None,
        setting => Some(setting.without_once()),
    }
}

fn literal_argv(argv: &[ResourceExpr]) -> impl Iterator<Item = Option<&str>> {
    argv.iter().map(|word| match word {
        ResourceExpr::Literal { value } => Some(value.as_str()),
        _ => None,
    })
}

/// Both the typed and alias-supplied words go through the same option scan.
fn rm_options<'a>(
    words: impl Iterator<Item = Option<&'a str>>,
    implementation: Option<RmImplementation>,
) -> Option<RmOptions<'a>> {
    let mut options = RmOptions {
        implementation,
        setting: PromptSetting::Default,
        once: None,
        saw_each: false,
        recursive: false,
        late_terminator: false,
        operands: Vec::new(),
    };
    let macos = implementation == Some(RmImplementation::MacosBsd);
    let gnu = implementation == Some(RmImplementation::Gnu);
    let mut options_done = false;
    for word in words {
        if options_done {
            options.operands.push(word);
            continue;
        }
        let value = word?;
        if value == "--" {
            options.late_terminator = !options.operands.is_empty();
            options_done = true;
        } else if let Some(flags) = value.strip_prefix('-').filter(|flags| !flags.is_empty()) {
            // A GNU option after an operand may be permuted, but the plan
            // treats it as a filename and cannot bind its resulting deletes.
            if !options.operands.is_empty() {
                return None;
            }
            if let Some(long) = flags.strip_prefix('-') {
                if !gnu {
                    return None;
                }
                let (name, argument) = long
                    .split_once('=')
                    .map_or((long, None), |(name, argument)| (name, Some(argument)));
                if name.is_empty() {
                    return None;
                }
                // Each of these prompt-related options has a unique first letter in GNU rm.
                match (name, argument) {
                    (name, None) if "force".starts_with(name) => {
                        options.setting = PromptSetting::Never
                    }
                    (name, None) if "recursive".starts_with(name) => options.recursive = true,
                    (name, argument) if "interactive".starts_with(name) => {
                        let when = argument.unwrap_or("always");
                        options.setting = match when {
                            "never" | "no" | "none" | "n" | "ne" | "nev" | "neve" | "non" => {
                                PromptSetting::Never
                            }
                            "once" | "o" | "on" | "onc" => PromptSetting::Once(value),
                            "always" | "a" | "al" | "alw" | "alwa" | "alway" | "yes" | "y"
                            | "ye" => PromptSetting::Each(value),
                            _ => return None,
                        };
                    }
                    (
                        "dir" | "verbose" | "one-file-system" | "preserve-root"
                        | "no-preserve-root",
                        None,
                    )
                    | ("preserve-root", Some("all")) => {}
                    _ => return None,
                }
                continue;
            }
            for flag in flags.chars() {
                match flag {
                    'i' => {
                        options.saw_each = true;
                        options.setting = PromptSetting::Each(value);
                    }
                    'I' => {
                        options.once = Some(value);
                        if !macos {
                            options.setting = PromptSetting::Once(value);
                        }
                    }
                    'f' => options.setting = PromptSetting::Never,
                    'r' | 'R' => options.recursive = true,
                    'd' | 'v' => {}
                    'P' | 'x' if macos => {}
                    _ => return None,
                }
            }
        } else {
            options.operands.push(word);
            options_done = macos;
        }
    }
    Some(options)
}

#[cfg(test)]
mod tests;
