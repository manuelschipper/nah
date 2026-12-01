//! Definitions that can persist in the shell reading a startup file.

use std::collections::BTreeSet;

use super::lex::{self, Seg, WordTok};
use super::parse::{self, ShellGroupKind, ShellItem, ShellSimpleCommand};

/// The indices of fragments that bind a name to something other than a
/// permitted forwarding invocation. The policy also receives whether an
/// alias replacement ends with a blank.
pub fn shell_command_rebindings(
    sources: &[&str],
    names: &[&str],
    all_fragments_available: bool,
    allows_forwarding: impl Fn(&str, &[String], bool) -> bool,
) -> Vec<usize> {
    let fragments: Vec<_> = sources
        .iter()
        .map(|source| {
            let lexed = lex::lex(source);
            lexed
                .error
                .is_none()
                .then(|| parse::parse_shell_items(&lexed.toks, source.len() as u32))
        })
        .collect();
    let definitions: Vec<_> = fragments
        .iter()
        .map(|items| {
            let mut definitions = Vec::new();
            collect_definitions(items.as_deref().unwrap_or_default(), &mut definitions);
            definitions
        })
        .collect();
    let all_fragments_read = all_fragments_available && fragments.iter().all(Option::is_some);
    // A companion definition can replace the builtin that skips function lookup.
    let builtin_command = all_fragments_read
        && !definitions
            .iter()
            .flatten()
            .any(|definition| match definition {
                Definition::Alias { name, .. } => {
                    name.as_deref().is_none_or(|name| name == "command")
                }
                Definition::Function { name, .. } => *name == "command",
            });
    // A trailing blank also expands the next word. Any other alias defined
    // by the call could be the one the user's next word names.
    let sole_alias = all_fragments_read
        && definitions
            .iter()
            .flatten()
            .filter(|definition| matches!(definition, Definition::Alias { .. }))
            .take(2)
            .count()
            == 1;
    let allows_alias = |name: &str, args: &[String], trailing_blank: bool| {
        (!trailing_blank || sole_alias) && allows_forwarding(name, args, trailing_blank)
    };
    definitions
        .iter()
        .zip(sources)
        .enumerate()
        .filter_map(|(index, (definitions, source))| {
            definitions
                .iter()
                .any(|definition| match definition {
                    Definition::Function {
                        name,
                        body,
                        redirected,
                    } => {
                        names.contains(name)
                            && (!builtin_command
                                || *redirected
                                || !forwarding_function(body, source, name, &allows_forwarding))
                    }
                    Definition::Alias {
                        name: Some(name),
                        word,
                    } => {
                        names.contains(&name.as_str())
                            && parse::command_name_text(word).is_none_or(|literal| {
                                !forwarding_alias(
                                    &literal[name.len() + 1..],
                                    name,
                                    builtin_command,
                                    &allows_alias,
                                )
                            })
                    }
                    Definition::Alias { name: None, .. } => false,
                })
                .then_some(index)
        })
        .collect()
}

enum Definition<'a> {
    Function {
        name: &'a str,
        body: &'a [ShellItem],
        redirected: bool,
    },
    Alias {
        name: Option<String>,
        word: &'a WordTok,
    },
}

fn collect_definitions<'a>(items: &'a [ShellItem], definitions: &mut Vec<Definition<'a>>) {
    for item in items {
        match item {
            ShellItem::Function {
                name, body, redirs, ..
            } => definitions.push(Definition::Function {
                name,
                body,
                redirected: !redirs.is_empty(),
            }),
            ShellItem::Pipeline { cmds, .. } => {
                if let [cmd] = cmds.as_slice() {
                    definitions.extend(
                        alias_operands(&cmd.words)
                            .iter()
                            .filter_map(alias_definition),
                    );
                }
            }
            // The parser wraps redirected pipeline stages in a subshell.
            ShellItem::Group {
                kind:
                    ShellGroupKind::Brace
                    | ShellGroupKind::Case { .. }
                    | ShellGroupKind::Redirected
                    | ShellGroupKind::Conditional { .. }
                    | ShellGroupKind::ShortCircuit(_),
                items,
            }
            | ShellItem::For { items, .. } => collect_definitions(items, definitions),
            ShellItem::Alternatives { arms, .. } => {
                for arm in arms {
                    collect_definitions(arm, definitions);
                }
            }
            _ => {}
        }
    }
}

fn forwarding_function(
    body: &[ShellItem],
    source: &str,
    name: &str,
    allows_forwarding: &impl Fn(&str, &[String], bool) -> bool,
) -> bool {
    let [
        ShellItem::Pipeline {
            cmds,
            conditional: false,
            ..
        },
    ] = body
    else {
        return false;
    };
    let [cmd] = cmds.as_slice() else {
        return false;
    };
    let [prefix, target, options @ .., forwarded] = cmd.words.as_slice() else {
        return false;
    };
    // Prefixes such as `!` are absent from the parser's command words.
    // An escaped name alone also looks up this function again.
    if !cmd.assignments.is_empty()
        || !cmd.redirs.is_empty()
        || cmd.span.start != prefix.span.start
        || parse::command_name_text(prefix).as_deref() != Some("command")
        || parse::command_name_text(target).as_deref() != Some(name)
        || source.get(forwarded.span.start as usize..forwarded.span.end as usize) != Some(r#""$@""#)
    {
        return false;
    }
    options
        .iter()
        .map(parse::command_name_text)
        .collect::<Option<Vec<_>>>()
        .is_some_and(|options| allows_forwarding(name, &options, false))
}

fn alias_operands(words: &[WordTok]) -> &[WordTok] {
    let [head, args @ ..] = words else {
        return &[];
    };
    match parse::command_name_text(head).as_deref() {
        Some("alias") => args,
        Some("command" | "builtin") => match args {
            [builtin, operands @ ..]
                if parse::command_name_text(builtin).as_deref() == Some("alias") =>
            {
                operands
            }
            _ => &[],
        },
        _ => &[],
    }
}

fn alias_definition(word: &WordTok) -> Option<Definition<'_>> {
    let mut name = String::new();
    for segment in &word.segs {
        let Seg::Literal { text, .. } = segment else {
            // Expansion can supply the alias name and the equals sign.
            return Some(Definition::Alias { name: None, word });
        };
        if let Some((prefix, _)) = text.split_once('=') {
            name.push_str(prefix);
            return Some(Definition::Alias {
                name: Some(name),
                word,
            });
        }
        name.push_str(text);
    }
    None
}

fn forwarding_alias(
    body: &str,
    name: &str,
    builtin_command: bool,
    allows_alias: &impl Fn(&str, &[String], bool) -> bool,
) -> bool {
    let lexed = lex::lex(body);
    let Some(lex::Tok::Word(last)) = lexed.toks.last() else {
        return false;
    };
    if lexed.error.is_some()
        || !body[last.span.end as usize..]
            .chars()
            .all(|c| matches!(c, ' ' | '\t'))
    {
        return false;
    }
    let words = lexed
        .toks
        .iter()
        .map(|tok| match tok {
            lex::Tok::Word(word) => parse::command_name_text(word),
            _ => None,
        })
        .collect::<Option<Vec<_>>>();
    let args = match words.as_deref() {
        Some([head, args @ ..]) if head == name => args,
        Some([prefix, target, args @ ..])
            if builtin_command && prefix == "command" && target == name =>
        {
            args
        }
        _ => return false,
    };
    allows_alias(name, args, body.ends_with([' ', '\t']))
}

/// What a startup file leaves in the shell for the commands that shell runs
/// next, besides the functions and aliases [`shell_command_rebindings`]
/// finds. Changes inside a subshell, a background job or a pipeline stage
/// do not persist and are left out.
#[derive(Default)]
pub struct ShellLeftState {
    /// Variables it assigns, exports, unsets or reads into.
    pub variables: BTreeSet<String>,
    /// It changes the working directory (`cd`, `pushd`, `popd`).
    pub changes_directory: bool,
    /// It changes how later words expand or names resolve: an expansion
    /// option (`set -f`, `shopt -s dotglob`), new positional parameters, an
    /// enabled or disabled builtin, a hashed path or an exported function.
    pub changes_expansion: bool,
}

/// [`ShellLeftState`] for one startup file. None where the file cannot be
/// read so: it does not parse, runs text it builds (`eval`, a computed
/// command name), or sets a trap.
pub fn shell_left_state(source: &str) -> Option<ShellLeftState> {
    let lexed = lex::lex(source);
    if lexed.error.is_some() {
        return None;
    }
    let items = parse::parse_shell_items(&lexed.toks, source.len() as u32);
    let mut state = ShellLeftState::default();
    left_state_of(&items, &mut state)?;
    Some(state)
}

fn left_state_of(items: &[ShellItem], state: &mut ShellLeftState) -> Option<()> {
    for item in items {
        match item {
            ShellItem::Pipeline { cmds, .. } => {
                // Bash runs each stage of a longer pipeline in a subshell.
                if let [cmd] = cmds.as_slice() {
                    left_state_of_command(cmd, state)?;
                }
            }
            ShellItem::Group {
                kind:
                    ShellGroupKind::Subshell
                    | ShellGroupKind::Background
                    | ShellGroupKind::CompoundPipeline
                    | ShellGroupKind::Coprocess { .. }
                    | ShellGroupKind::Unreachable { .. },
                ..
            }
            | ShellItem::CaseMatch { .. } => {}
            ShellItem::Group { items, .. } => left_state_of(items, state)?,
            ShellItem::For { var, items, .. } => {
                if let Some((name, _)) = var {
                    state.variables.insert(name.clone());
                }
                left_state_of(items, state)?;
            }
            // A call of the function runs its body in this shell.
            ShellItem::Function { body, .. } => left_state_of(body, state)?,
            ShellItem::Alternatives { arms, .. } => {
                for arm in arms {
                    left_state_of(arm, state)?;
                }
            }
            ShellItem::Unsupported { .. }
            | ShellItem::ParseError { .. }
            | ShellItem::UnwalkedExpansion { .. }
            | ShellItem::UnboundedSpawn { .. } => return None,
        }
    }
    Some(())
}

fn left_state_of_command(cmd: &ShellSimpleCommand, state: &mut ShellLeftState) -> Option<()> {
    state.variables.extend(
        cmd.assignments
            .iter()
            .map(|assignment| assignment.name.clone()),
    );
    let mut words = cmd.words.iter().map(parse::command_name_text).peekable();
    let head = loop {
        match words.next() {
            None => return Some(()),
            Some(Some(name)) if name == "command" || name == "builtin" => {
                while matches!(words.peek(), Some(Some(option)) if option.starts_with('-')) {
                    words.next();
                }
            }
            Some(head) => break head?,
        }
    };
    if matches!(head.as_str(), "eval" | "trap") {
        return None;
    }
    // Each operand's literal text up to its first expansion. Options and
    // names are literal; a value may expand (`PATH="$HOME/bin:$PATH"`).
    let operands_from = cmd.words.len() - words.count();
    let args = cmd.words[operands_from..]
        .iter()
        .map(|word| {
            let mut text = String::new();
            for segment in &word.segs {
                let Seg::Literal { text: literal, .. } = segment else {
                    return (text, false);
                };
                text.push_str(literal);
            }
            (text, true)
        })
        .collect::<Vec<_>>();
    if args
        .iter()
        .any(|(text, whole)| !whole && !text.contains(['=', '[']))
    {
        // An expansion can supply any option or name.
        state.changes_expansion = true;
        return Some(());
    }
    let args = args.into_iter().map(|(text, _)| text).collect::<Vec<_>>();
    let operands = || args.iter().filter(|arg| !arg.starts_with(['-', '+']));
    let named = |arg: &String| {
        let name = arg.split(['=', '+', '[']).next().unwrap_or_default();
        (!name.is_empty()).then(|| name.to_string())
    };
    match head.as_str() {
        "cd" | "pushd" | "popd" => state.changes_directory = true,
        "set" => {
            let mut args = args.iter();
            while let Some(arg) = args.next() {
                let flags = arg
                    .strip_prefix(['-', '+'])
                    .filter(|flags| !flags.is_empty());
                match flags {
                    Some("o") => {
                        if args.next().is_none_or(|name| {
                            matches!(
                                name.as_str(),
                                "noglob" | "braceexpand" | "posix" | "keyword"
                            )
                        }) {
                            state.changes_expansion = true;
                        }
                    }
                    Some(flags) if !flags.starts_with('-') && !flags.contains(['f', 'B', 'k']) => {}
                    _ => state.changes_expansion = true,
                }
            }
        }
        "shopt" => {
            if args.iter().any(|arg| matches!(arg.as_str(), "-s" | "-u"))
                && operands().any(|name| {
                    matches!(
                        name.as_str(),
                        "nullglob"
                            | "failglob"
                            | "dotglob"
                            | "nocaseglob"
                            | "extglob"
                            | "globstar"
                            | "globasciiranges"
                            | "globskipdots"
                            | "expand_aliases"
                            | "nocasematch"
                            | "lastpipe"
                    )
                })
            {
                state.changes_expansion = true;
            }
        }
        "enable" | "hash" => state.changes_expansion |= !args.is_empty(),
        "export" | "declare" | "typeset" | "local" | "readonly" => {
            if args
                .iter()
                .any(|arg| arg.starts_with('-') && arg.contains('f'))
            {
                state.changes_expansion = true;
            }
            state.variables.extend(operands().filter_map(named));
        }
        "unset" | "read" | "mapfile" | "readarray" | "getopts" | "printf" | "let" => {
            state.variables.extend(operands().filter_map(named));
        }
        _ => {}
    }
    Some(())
}
