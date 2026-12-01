use effinterp_proto::{BoundaryClass, BoundaryReason, ProvenanceRef, ResourceExpr};

use crate::builder::PlanBuilder;
use crate::models::common::{
    CodeInput, declare_code_input, fs_full_no_spawn, operand_effect, program_input_attrs,
    unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::{Word, WordPart};

/// Vim Ex commands are read from literal argv or literal stdin in Ex mode.
/// Script files are recorded as reads and leave an unsupported boundary.
/// Every command argument, script file and Ex-mode standard input is a code
/// input: `:!CMD` hands a shell whatever follows it.
pub(super) struct VimEx;

impl CommandModel for VimEx {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "editor/vim@v1"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["vim", "vi", "nvim"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let mut commands = Vec::new();
        let mut files = Vec::new();
        let mut scripts = Vec::new();
        let mut unknown = Vec::new();
        let mut ex_silent = false;
        let mut writes_disabled = false;
        let mut flags = true;
        let mut i = 1;
        while i < ctx.argv.len() {
            let word = &ctx.argv[i];
            let index = i as u32;
            let Some(text) = word.as_literal() else {
                unknown.push((index, word.render_raw()));
                i += 1;
                continue;
            };
            if flags && text == "--" {
                flags = false;
            } else if flags && matches!(text, "-c" | "--cmd") {
                match ctx.argv.get(i + 1) {
                    Some(command) => {
                        declare_code_input(
                            builder,
                            ctx,
                            model_node,
                            CodeInput::Argument(index + 1),
                        );
                        match command.as_literal() {
                            Some(command) => commands.push((index + 1, command)),
                            None => unknown.push((index + 1, command.render_raw())),
                        }
                        i += 1;
                    }
                    None => unknown.push((index, text.into())),
                }
            } else if flags && text.starts_with("-c") && text.len() > 2 {
                declare_code_input(builder, ctx, model_node, CodeInput::Argument(index));
                commands.push((index, &text[2..]));
            } else if flags && text.starts_with('+') {
                if text.len() > 1 {
                    declare_code_input(builder, ctx, model_node, CodeInput::Argument(index));
                    commands.push((index, &text[1..]));
                }
            } else if flags && matches!(text, "-es" | "-e" | "-E") {
                ex_silent = true;
            } else if flags && matches!(text, "-m" | "-M") {
                writes_disabled = true;
            } else if flags
                && matches!(
                    text,
                    "-u" | "-U"
                        | "-T"
                        | "-S"
                        | "-s"
                        | "-w"
                        | "-W"
                        | "-i"
                        | "--startuptime"
                        | "--log"
                )
            {
                if let Some(value) = ctx.argv.get(i + 1) {
                    // `-S FILE` sources an Ex script and `-u`/`-U FILE` name
                    // the startup scripts; `NONE`, `NORC` and `DEFAULTS`
                    // name no file.
                    if matches!(text, "-S" | "-u" | "-U")
                        && !matches!(value.as_literal(), Some("NONE" | "NORC" | "DEFAULTS"))
                    {
                        scripts.push((index + 1, value));
                    }
                    i += 1;
                } else {
                    unknown.push((index, text.into()));
                }
            } else if flags
                && (text.starts_with('-')
                    && !matches!(
                        text,
                        "-v" | "-b"
                            | "-l"
                            | "-C"
                            | "-N"
                            | "-V"
                            | "-D"
                            | "-n"
                            | "-R"
                            | "-Z"
                            | "--clean"
                            | "--noplugin"
                            | "--not-a-term"
                            | "--ttyfail"
                    ))
            {
                unknown.push((index, text.into()));
            } else if !text.starts_with('-') {
                files.push((index, word));
            }
            i += 1;
        }

        for (index, file) in &files {
            if file.as_literal() != Some("-") {
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    *index,
                    file,
                    "filesystem.read",
                    program_input_attrs(),
                );
            }
        }
        // A script file is read by Vim but not here, so the Ex commands it
        // holds are unknown.
        for (index, script) in &scripts {
            let read = operand_effect(
                builder,
                ctx,
                model_node,
                *index,
                script,
                "filesystem.read",
                Default::default(),
            );
            declare_code_input(builder, ctx, model_node, CodeInput::File(read));
        }
        if ex_silent {
            declare_code_input(builder, ctx, model_node, CodeInput::Stdin);
        }
        if !scripts.is_empty() {
            crate::models::common::boundary(
                builder,
                model_node,
                BoundaryReason::UNPARSED_SCRIPT,
                BoundaryClass::Unsupported,
                &["filesystem", "process"],
                "Vim script files are not read",
            );
        }
        let mut write_current = false;
        let mut write_all = false;
        let mut unmodeled = false;
        // Standard input has no argv word of its own, so its commands are
        // attributed to the editor.
        let stdin_commands = ex_silent.then(|| ctx.stdin_literal()).flatten();
        for (index, command) in commands
            .into_iter()
            .chain(stdin_commands.iter().map(|source| (0, *source)))
            .flat_map(|(index, source)| source.lines().map(move |line| (index, line)))
            .flat_map(|(index, line)| ex_commands(line).into_iter().map(move |c| (index, c)))
        {
            match command {
                ExCommand::Inert => {}
                ExCommand::WriteCurrent => write_current = true,
                ExCommand::WriteAll => write_all = true,
                ExCommand::WriteFile(_) if writes_disabled => {}
                ExCommand::WriteFile(name) => match ex_file_word(ctx, name) {
                    Some(file) => {
                        operand_effect(
                            builder,
                            ctx,
                            model_node,
                            index,
                            &file,
                            "filesystem.write",
                            Default::default(),
                        );
                    }
                    None => unmodeled = true,
                },
                ExCommand::Shell(source) => {
                    // Vim replaces `%`, `#` and `!` in the command before the
                    // shell reads it.
                    unmodeled |= source.contains(['%', '#', '!']);
                    let arg = crate::models::common::arg_node(builder, ctx, index);
                    ctx.nest_subject(
                        builder,
                        effinterp_proto::Subject::Shell {
                            source: source.to_string(),
                            cwd: ctx.cwd.map(str::to_string),
                            context: Default::default(),
                        },
                        &[model_node, arg],
                    );
                }
                ExCommand::Unmodeled => unmodeled = true,
            }
        }
        if unmodeled {
            crate::models::common::boundary(
                builder,
                model_node,
                BoundaryReason::UNPARSED_SCRIPT,
                BoundaryClass::Unsupported,
                &["filesystem", "process"],
                "Vim Ex commands other than writes, quits and shell escapes are not modeled",
            );
        }
        if !writes_disabled {
            let selected = if write_all {
                files.as_slice()
            } else if write_current {
                &files[..files.len().min(1)]
            } else {
                &[]
            };
            for (index, file) in selected {
                if file.as_literal() != Some("-") {
                    operand_effect(
                        builder,
                        ctx,
                        model_node,
                        *index,
                        file,
                        "filesystem.write",
                        Default::default(),
                    );
                }
            }
        }
        if ex_silent && ctx.stdin.is_some() && ctx.stdin_literal().is_none() {
            crate::models::common::boundary(
                builder,
                model_node,
                BoundaryReason::DYNAMIC_SOURCE,
                BoundaryClass::Unresolved,
                &["filesystem", "process"],
                "Vim Ex commands from standard input are not statically recoverable",
            );
        }
        fs_full_no_spawn(builder);
        unrecognized_arguments_boundary(builder, model_node, &["filesystem", "process"], &unknown);
    }
}

/// What one Vim Ex command does, as far as the Vim model reads it.
enum ExCommand<'a> {
    /// A quit, a line jump or a search: no effect outside the editor.
    Inert,
    WriteCurrent,
    WriteAll,
    /// `w FILE`, `saveas FILE` and the like write the file they name.
    WriteFile(&'a str),
    /// `!CMD` and `w !CMD` hand the rest of the line to the shell.
    Shell(&'a str),
    Unmodeled,
}

/// The Ex commands on one line. `|` separates commands, except after `!`,
/// which takes the rest of the line as its shell command.
fn ex_commands(line: &str) -> Vec<ExCommand<'_>> {
    // `name` is `full` or an abbreviation of it no shorter than `short`.
    fn is(name: &str, short: &str, full: &str) -> bool {
        name.len() >= short.len() && full.starts_with(name)
    }
    let mut commands = Vec::new();
    let mut rest = line;
    'commands: loop {
        // The range before the command name: line numbers, `%`, marks and
        // `/pattern/` addresses. A pattern left open is a search for it.
        loop {
            rest = rest.trim_start_matches([
                ' ', '\t', ':', '%', '$', '.', ',', ';', '+', '-', '0', '1', '2', '3', '4', '5',
                '6', '7', '8', '9',
            ]);
            match rest.chars().next() {
                Some(delimiter @ ('/' | '?')) => {
                    let mut escaped = false;
                    let close = rest[1..].find(|c| {
                        let closes = c == delimiter && !escaped;
                        escaped = c == '\\' && !escaped;
                        closes
                    });
                    match close {
                        Some(close) => rest = &rest[close + 2..],
                        None => {
                            commands.push(ExCommand::Inert);
                            break 'commands;
                        }
                    }
                }
                Some('\'') => rest = rest.get(2..).unwrap_or(""),
                _ => break,
            }
        }
        if let Some(source) = rest.strip_prefix('!') {
            commands.push(ExCommand::Shell(source));
            break;
        }
        let name_end = rest
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(rest.len());
        let (name, after) = rest.split_at(name_end);
        let after = after.strip_prefix('!').unwrap_or(after);
        if is(name, "sil", "silent") {
            rest = after;
            continue;
        }
        if is(name, "w", "write") && after.trim_start().starts_with('!') {
            commands.push(ExCommand::Shell(&after.trim_start()[1..]));
            break;
        }
        let (argument, next) = match after.split_once('|') {
            Some((argument, next)) => (argument, Some(next)),
            None => (after, None),
        };
        let argument = argument.trim();
        let argument = argument.strip_prefix(">>").unwrap_or(argument).trim();
        commands.push(
            if is(name, "w", "write")
                || is(name, "up", "update")
                || is(name, "sav", "saveas")
                || is(name, "x", "xit")
                || is(name, "exi", "exit")
                || name == "wq"
            {
                if argument.is_empty() {
                    ExCommand::WriteCurrent
                } else {
                    ExCommand::WriteFile(argument)
                }
            } else if !argument.is_empty() {
                ExCommand::Unmodeled
            } else if is(name, "wa", "wall") || is(name, "wqa", "wqall") || is(name, "xa", "xall") {
                ExCommand::WriteAll
            } else if name.is_empty()
                || is(name, "q", "quit")
                || is(name, "qa", "qall")
                || is(name, "quita", "quitall")
                || is(name, "cq", "cquit")
            {
                ExCommand::Inert
            } else {
                ExCommand::Unmodeled
            },
        );
        match next {
            Some(next) => rest = next,
            None => break,
        }
    }
    commands
}

/// The file an Ex write names, or None where Vim would expand the name (`%`,
/// `#`, an environment variable, a wildcard, backticks) or take part of it as
/// an option (`++enc=`). A leading `~` is the home directory.
fn ex_file_word(ctx: &InvocationCtx, name: &str) -> Option<Word> {
    if name.starts_with("++")
        || name.contains([' ', '\t', '%', '#', '$', '`', '*', '?', '[', '{', '\\', '<'])
    {
        return None;
    }
    Some(match name.strip_prefix('~') {
        Some(below) if below.is_empty() || below.starts_with('/') => {
            match ctx.environment_value("HOME") {
                Some(ResourceExpr::Literal { value }) => Word::literal(format!("{value}{below}")),
                _ => Word::new(vec![
                    WordPart::Env("HOME".into()),
                    WordPart::Literal(below.into()),
                ]),
            }
        }
        Some(_) => return None,
        None => Word::literal(name),
    })
}
