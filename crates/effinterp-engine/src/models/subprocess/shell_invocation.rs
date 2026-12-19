mod bash_options;
mod shell_startup;

pub(crate) use self::bash_options::BashOptions;
use self::bash_options::{LongOption, long_option, short_option};
use self::shell_startup::{bash_startup_input, shell_startup_input};
use crate::builder::PlanBuilder;
use crate::models::common::{
    arg_node, boundary, code_execution, executed_file_read, is_attached_inline_source,
    opaque_source, operand_effect, program_input_attrs, shell_launch_arguments,
    unrecognized_arguments_boundary,
};
use crate::models::{
    CommandModel, InvocationCtx, ModelBindingEnd, ModelCausalBinding, source_refusal_detail,
};
use crate::nest::SourceResolution;
use crate::process_paths::names_stdin_descriptor;
use crate::program_roles::{ProgramCapability, shell_has_capability};
use crate::word::{Word, WordPart};
use effinterp_model_schema::EffectSelection;
use effinterp_proto::{
    BoundaryClass, BoundaryReason, CausalAssurance, CoverageLevel, Domain, Port, ProvenanceRef,
    Subject,
};
use std::collections::BTreeMap;

/// The shell option whose script may be attached to the flag itself.
const INLINE_SOURCE_FLAGS: [&str; 1] = ["-c"];

// Complete argv proof shared by request assurance and stdin causal bindings.
fn accepted_stdin_shell(argv: &[Word]) -> bool {
    let shell = argv
        .first()
        .and_then(Word::as_literal)
        .map(|name| name.rsplit('/').next().unwrap());
    if !shell
        .is_some_and(|shell| shell_has_capability(shell, ProgramCapability::AuditedScriptSelection))
        || argv.iter().any(|word| word.as_literal().is_none())
    {
        return false;
    }
    let mut stdin = false;
    let mut noexec = false;
    let mut index = 1;
    while let Some(word) = argv.get(index).and_then(Word::as_literal) {
        if matches!(word, "-" | "--") {
            index += 1;
            break;
        }
        if !word.starts_with(['-', '+']) {
            break;
        }
        let enabled = word.starts_with('-');
        let mut named_options = 0;
        for option in word[1..].chars() {
            match option {
                'e' | 'u' | 'f' | 'v' | 'x' | 'i' => {}
                's' => stdin = shell == Some("bash") || enabled,
                'n' => noexec = enabled,
                'o' => named_options += 1,
                _ => return false,
            }
        }
        if word.len() == 1 || named_options > 1 {
            return false;
        }
        if named_options == 1 {
            index += 1;
            match argv.get(index).and_then(Word::as_literal) {
                Some("errexit" | "nounset" | "noglob" | "verbose" | "xtrace") => {}
                Some("pipefail") if shell == Some("bash") => {}
                Some("noexec") => noexec = enabled,
                _ => return false,
            }
        }
        index += 1;
    }
    !noexec
        && (stdin
            || index == argv.len()
            || argv
                .get(index)
                .and_then(Word::as_literal)
                // The proof holds without knowing the host: only the names
                // Linux and macOS share.
                .is_some_and(|operand| names_stdin_descriptor(operand, false)))
}

// Narrow proof for the file selector whose request assurance is audited.
fn accepted_file_shell(argv: &[Word]) -> Option<usize> {
    let shell = argv
        .first()
        .and_then(Word::as_literal)
        .map(|name| name.rsplit('/').next().unwrap());
    if !shell
        .is_some_and(|shell| shell_has_capability(shell, ProgramCapability::AuditedScriptSelection))
        || argv.iter().any(|word| word.as_literal().is_none())
    {
        return None;
    }
    let (index, script) = match argv.get(1).and_then(Word::as_literal)? {
        "--" => (2, argv.get(2).and_then(Word::as_literal)?),
        script if !script.starts_with(['-', '+']) => (1, script),
        _ => return None,
    };
    (!script.is_empty() && script != "-").then_some(index)
}

/// `sh`/`bash`/`dash`/`zsh` and kin run shell source from one of three
/// selectors: the `-c` argument, a script file operand, or stdin (`-s` or no
/// operand). Recovered source is analyzed as a nested shell subject; a script
/// file or stdin whose source is unavailable ends in an opaque boundary.
pub(super) struct ShellInvocation;

impl CommandModel for ShellInvocation {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "posix/shell@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        crate::models::registry::SHELL_MODEL_PROGRAMS
    }

    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        if !accepted_stdin_shell(argv) {
            return Vec::new();
        }
        vec![
            ModelCausalBinding {
                assurance: CausalAssurance::Exact,
                from: ModelBindingEnd::Port(Port::Stdin),
                to: ModelBindingEnd::Port(Port::Code),
            },
            ModelCausalBinding {
                assurance: CausalAssurance::Exact,
                from: ModelBindingEnd::Port(Port::Code),
                to: ModelBindingEnd::Effect {
                    operation: "process.exec".into(),
                    selection: EffectSelection::First,
                },
            },
            ModelCausalBinding {
                assurance: CausalAssurance::Exact,
                from: ModelBindingEnd::Port(Port::Code),
                to: ModelBindingEnd::Effect {
                    operation: "process.code_execution".into(),
                    selection: EffectSelection::All,
                },
            },
        ]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let shell = ctx.argv[0]
            .as_literal()
            .and_then(|name| name.rsplit('/').next());
        if shell == Some("bash") {
            bash(builder, ctx, model_node);
            return;
        }
        if let Some(shell @ ("csh" | "tcsh")) = shell {
            opaque_source(
                builder,
                model_node,
                &format!("{shell} syntax outside the shared shell grammar is unparsed"),
            );
        }
        let mut i = 1;
        let mut inline_selected = false;
        let scan_past_inline_flag = matches!(shell, Some("sh" | "dash" | "ash" | "zsh"));
        let mut stdin_selected = false;
        let mut noexec = false;
        // `-v` echoes every line the shell reads, so a script it only parses
        // is still printed.
        let mut verbose = false;
        while i < ctx.argv.len() {
            if is_attached_inline_source(&ctx.argv[i], &INLINE_SOURCE_FLAGS) {
                if noexec {
                    return;
                }
                nest_inline_shell(builder, ctx, model_node, i, None);
                return;
            }
            match ctx.argv[i].as_literal() {
                Some("-c") if scan_past_inline_flag => {
                    inline_selected = true;
                    i += 1;
                }
                Some("-c") => {
                    if noexec {
                        return;
                    }
                    let script = i + 1 + usize::from(end_of_options(ctx.argv.get(i + 1)));
                    let Some(source) = ctx.argv.get(script) else {
                        vanished_shell_operand(builder, ctx, model_node, script);
                        return;
                    };
                    nest_inline_shell(builder, ctx, model_node, script, Some(source));
                    return;
                }
                Some(flag)
                    if flag.starts_with("-c")
                        && flag.len() > 2
                        && !inline_selected
                        && shell != Some("zsh")
                        && !clustered_shell_inline_source(flag) =>
                {
                    if noexec {
                        return;
                    }
                    let source = Word::literal(&flag[2..]);
                    nest_inline_shell(builder, ctx, model_node, i, Some(&source));
                    return;
                }
                // Both delimiters end option parsing; a following operand is
                // the script file unless -s selected standard input.
                Some("-" | "--") => {
                    i += 1;
                    break;
                }
                Some("+") if shell == Some("zsh") => {
                    i += 1;
                    break;
                }
                Some(flag)
                    if inline_selected
                        && shell_option(flag)
                        && unreviewed_inline_option(shell, flag) =>
                {
                    // Bash's long options must precede its short options.
                    // Keep the command string the remaining argv selects.
                    builder.argument_rejection(model_node, "shell may reject an option after -c");
                    unrecognized_arguments_boundary(
                        builder,
                        model_node,
                        &["process"],
                        &[(i as u32, flag.to_string())],
                    );
                    i += 1;
                }
                Some("--help" | "--version") => return,
                Some(flag) if shell_option(flag) => {
                    let cluster = !flag.starts_with("--");
                    // In Zsh, -o ends the cluster and takes its value from
                    // the suffix if present. Bash reads a separate word.
                    let (flags, named) = if shell == Some("zsh") {
                        zsh_short_option(flag)
                    } else {
                        (flag, None)
                    };
                    if cluster && flags[1..].contains('s') {
                        stdin_selected = flag.starts_with('-');
                    }
                    if cluster
                        && (flags[1..].contains('n')
                            || shell != Some("zsh") && flags[1..].contains('D'))
                    {
                        noexec = flag.starts_with('-');
                    }
                    if cluster && flags[1..].contains('v') {
                        verbose = flag.starts_with('-');
                    }
                    if flag == "--verbose" {
                        verbose = true;
                    }
                    if shell == Some("zsh") {
                        match flag {
                            "--noexec" | "--no-exec" => noexec = true,
                            "--exec" => noexec = false,
                            _ => {}
                        }
                    }
                    if matches!(
                        flag,
                        "--dump-strings" | "--dump-po-strings" | "--pretty-print"
                    ) {
                        noexec = true;
                    }
                    let takes_value = if shell == Some("zsh") {
                        named == Some("")
                    } else {
                        shell_option_takes_value(flag)
                    };
                    if takes_value && ctx.argv.get(i + 1).is_none() {
                        return;
                    }
                    if cluster && (named.is_some() || flags[1..].contains('o')) {
                        let value = named
                            .filter(|value| !value.is_empty())
                            .or_else(|| ctx.argv.get(i + 1).and_then(Word::as_literal));
                        match value {
                            Some("noexec") => noexec = flag.starts_with('-'),
                            Some("exec") if shell == Some("zsh") => noexec = flag.starts_with('+'),
                            Some("verbose") => verbose = flag.starts_with('-'),
                            _ => {}
                        }
                    }
                    // A clustered `-c` (`bash -ec 'cmd'`) still takes the
                    // following word as the script, like a bare `-c`.
                    if cluster && flags[1..].contains('c') && flag.starts_with('-') {
                        if scan_past_inline_flag {
                            inline_selected = true;
                        } else {
                            if noexec {
                                return;
                            }
                            let mut script = i + 1 + usize::from(takes_value);
                            script += usize::from(end_of_options(ctx.argv.get(script)));
                            let Some(source) = ctx.argv.get(script) else {
                                vanished_shell_operand(builder, ctx, model_node, script);
                                return;
                            };
                            nest_inline_shell(builder, ctx, model_node, script, Some(source));
                            return;
                        }
                    }
                    i += if takes_value { 2 } else { 1 };
                    if shell == Some("zsh") && cluster && flags[1..].contains('b') {
                        break;
                    }
                }
                _ => break,
            }
        }
        if inline_selected {
            match ctx.argv.get(i) {
                Some(source) if !noexec => {
                    nest_inline_shell(builder, ctx, model_node, i, Some(source));
                }
                None if !noexec => {
                    vanished_shell_operand(builder, ctx, model_node, i);
                }
                _ => {}
            }
            return;
        }
        if noexec {
            if let Some(script) = ctx.argv.get(i) {
                builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    i as u32,
                    script,
                    "filesystem.read",
                    if verbose {
                        program_input_attrs()
                    } else {
                        BTreeMap::new()
                    },
                );
            }
            return;
        }
        if stdin_selected {
            stdin_shell(builder, ctx, model_node, None, ctx.argv.len());
            return;
        }
        if let Some(script) = ctx.argv.get(i) {
            if !vanished_shell_operand(builder, ctx, model_node, i) {
                file_shell(builder, ctx, model_node, i, script, true);
            }
            return;
        }
        if !vanished_shell_operand(builder, ctx, model_node, i) {
            stdin_shell(builder, ctx, model_node, None, ctx.argv.len());
        }
    }
}

fn bash(builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
    let bash32 = BashOptions::is_apple_system_bash(
        ctx.os_dialect(builder),
        builder
            .certified_executable
            .as_deref()
            .or_else(|| ctx.argv[0].as_literal()),
    );
    let options = BashOptions::parse(ctx.argv, bash32);
    unrecognized_arguments_boundary(builder, model_node, &["process"], &options.rejected);
    if let Some(flag) = options.missing_value {
        builder.argument_rejection(model_node, &format!("Bash {flag} requires a filename"));
        return;
    }
    if options.exit {
        return;
    }
    let index = options.end;
    let source = ctx.argv.get(index);
    if options.command && source.is_none() {
        if !vanished_shell_operand(builder, ctx, model_node, index) {
            builder.argument_rejection(model_node, "Bash -c requires a command string");
        }
        return;
    }
    let file = !options.stdin && !options.command && source.is_some();
    let stdin = !file && !options.command;
    let arguments = if options.command {
        shell_launch_arguments(builder, ctx, index + 1)
    } else if file {
        shell_launch_arguments(builder, ctx, index)
    } else {
        let mut arguments = vec![(ctx.argv[0].clone(), arg_node(builder, ctx, 0))];
        arguments.extend(shell_launch_arguments(builder, ctx, index));
        arguments
    };
    let startup_arguments = (!bash32 && !arguments.is_empty()).then_some(arguments.as_slice());
    bash_startup_input(builder, ctx, model_node, &options, startup_arguments, stdin);
    if options.noexec || options.pretty_print {
        if let Some(script) = source.filter(|_| file) {
            builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
            operand_effect(
                builder,
                ctx,
                model_node,
                index as u32,
                script,
                "filesystem.read",
                if options.verbose {
                    program_input_attrs()
                } else {
                    BTreeMap::new()
                },
            );
        }
    } else if options.command {
        let capture = ctx.nest.budget.captured_operand(ctx.argv, index);
        nest_inline_shell_program(builder, ctx, model_node, index, source, capture, index + 1);
    } else if vanished_shell_operand(builder, ctx, model_node, index) {
        // The script file or the selection of stdin is unknown.
    } else if let Some(script) = source.filter(|_| file) {
        file_shell(builder, ctx, model_node, index, script, false);
    } else {
        stdin_shell_program(builder, ctx, model_node, None, Some(arguments));
    }
    // A known option with a rejected value still owns that word in the
    // independent reading. Dropping only -O would promote its value to a script.
    for detail in &options.rejected_values {
        builder.argument_rejection(model_node, detail);
    }
    for detail in options.boundaries.iter().chain(&options.rejected_values) {
        boundary(
            builder,
            model_node,
            BoundaryReason::MODEL_COVERAGE,
            BoundaryClass::Unmodeled,
            &["process", "filesystem"],
            detail,
        );
    }
}

fn file_shell(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    i: usize,
    script: &Word,
    select_startup: bool,
) {
    // `sh "$(cat NAME_FILE)"` runs the script NAME_FILE names.
    let named = script
        .as_literal()
        .is_none()
        .then(|| ctx.captured_operand_text(builder, i))
        .flatten()
        .filter(|name| !name.is_empty())
        .map(Word::literal);
    let script = named.as_ref().unwrap_or(script);
    if script
        .as_literal()
        .is_some_and(|script| names_stdin_descriptor(script, builder.proc_filesystem_here()))
    {
        operand_effect(
            builder,
            ctx,
            model_node,
            i as u32,
            script,
            "filesystem.read",
            BTreeMap::new(),
        );
        if select_startup {
            shell_startup_input(builder, ctx, model_node, i, None);
        }
        let arguments = (!select_startup).then(|| shell_launch_arguments(builder, ctx, i));
        stdin_shell_program(builder, ctx, model_node, None, arguments);
        return;
    }
    if select_startup {
        shell_startup_input(builder, ctx, model_node, i, Some(i));
    }
    executed_file_read(builder, ctx, model_node, i as u32, script, BTreeMap::new());
    code_execution(
        if accepted_file_shell(ctx.argv) == Some(i) {
            effinterp_proto::RequestAssurance::Exact
        } else {
            effinterp_proto::RequestAssurance::Conservative
        },
        builder,
        ctx,
        model_node,
        Some(i as u32),
        "file",
        BTreeMap::new(),
    );
    if let Some(path) = crate::paths::bound_shell_path(script, ctx.cwd_resource.as_ref())
        && let Some((source, authorship)) = builder.written_bound_shell_source(&path)
    {
        let source = source.to_owned();
        let arg = arg_node(builder, ctx, i as u32);
        *ctx.nest.shell_arguments.borrow_mut() = Some(shell_launch_arguments(builder, ctx, i));
        ctx.nest_subject_with_origin(
            builder,
            Subject::Shell {
                source,
                cwd: ctx.cwd.map(str::to_string),
                context: Default::default(),
            },
            &[model_node, arg],
            Some(authorship),
        );
        ctx.nest.shell_arguments.borrow_mut().take();
        return;
    }
    if let Some(content) = ctx.descriptor_content(script)
        && let Some(source) = crate::shell::printed_pattern_script_text(&content, ctx.cwd)
    {
        let arg = arg_node(builder, ctx, i as u32);
        *ctx.nest.shell_arguments.borrow_mut() = Some(shell_launch_arguments(builder, ctx, i));
        ctx.nest_subject_with_origin(
            builder,
            Subject::Shell {
                source,
                cwd: ctx.cwd.map(str::to_string),
                context: Default::default(),
            },
            &[model_node, arg],
            Some(crate::builder::SourceAuthorship::External),
        );
        ctx.nest.shell_arguments.borrow_mut().take();
        return;
    }
    ctx.for_launched_script_source(
        builder,
        ctx.script_operand_path(script).as_deref(),
        |builder, resolved| match resolved {
            SourceResolution::Source { origin, source } => {
                let arg = arg_node(builder, ctx, i as u32);
                *ctx.nest.shell_arguments.borrow_mut() =
                    Some(shell_launch_arguments(builder, ctx, i));
                ctx.nest_file_subject(
                    builder,
                    Subject::Shell {
                        source,
                        cwd: ctx.cwd.map(str::to_string),
                        context: Default::default(),
                    },
                    &[model_node, arg],
                    origin,
                );
                ctx.nest.shell_arguments.borrow_mut().take();
            }
            SourceResolution::Refused(refusal) => {
                if let Some(detail) =
                    source_refusal_detail(builder, refusal, "shell script source is unavailable")
                {
                    opaque_source(builder, model_node, &detail);
                }
            }
            SourceResolution::UnsupportedEncoding => opaque_source(
                builder,
                model_node,
                "shell script source is not valid UTF-8",
            ),
            SourceResolution::AlreadySelected => (),
            SourceResolution::Unavailable => {
                opaque_source(builder, model_node, "shell script source is unavailable")
            }
        },
    );
}

fn stdin_shell(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    argument: Option<u32>,
    options_end: usize,
) {
    shell_startup_input(builder, ctx, model_node, options_end, None);
    stdin_shell_program(builder, ctx, model_node, argument, None);
}

fn stdin_shell_program(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    argument: Option<u32>,
    arguments: Option<Vec<(Word, ProvenanceRef)>>,
) {
    let request_assurance = if accepted_stdin_shell(ctx.argv) {
        effinterp_proto::RequestAssurance::Exact
    } else {
        effinterp_proto::RequestAssurance::Conservative
    };
    code_execution(
        request_assurance,
        builder,
        ctx,
        model_node,
        argument,
        "stdin",
        BTreeMap::new(),
    );
    let recovered = ctx.stdin_source_with_origin(builder).or_else(|| {
        let stdin = ctx.stdin?;
        let source = crate::shell::printed_pattern_script_text(&stdin.word, ctx.cwd)?;
        Some((source, crate::builder::SourceAuthorship::External))
    });
    if let Some((source, authorship)) = recovered {
        let mut provenance = vec![model_node];
        provenance.extend(ctx.stdin.unwrap().provenance.iter().copied());
        let bind_arguments = arguments.is_some();
        if bind_arguments {
            *ctx.nest.shell_arguments.borrow_mut() = arguments;
        }
        ctx.nest_subject_with_origin(
            builder,
            Subject::Shell {
                source,
                cwd: ctx.cwd.map(str::to_string),
                context: Default::default(),
            },
            &provenance,
            Some(authorship),
        );
        if bind_arguments {
            ctx.nest.shell_arguments.borrow_mut().take();
        }
    } else if ctx.stdin.is_some() {
        opaque_source(
            builder,
            model_node,
            "stdin program is not statically recoverable",
        );
    } else {
        opaque_source(builder, model_node, "shell reads code from stdin");
    }
}

/// Reuse the shared shell grammar for a literal command in a different shell.
pub(in crate::models) fn apply_simple_command_source(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
) -> bool {
    use crate::models::args::{FlagSpec, scan_leading_options};

    // A synthetic option reading can omit a no-execute switch.
    if builder.current_execution_argv().len() != ctx.argv.len() {
        return false;
    }
    let parsed = scan_leading_options(
        ctx.argv,
        &FlagSpec {
            value_flags: &["-c", "--command", "-C", "--init-command"],
            known_flags: &[
                "-i",
                "--interactive",
                "-N",
                "--no-config",
                "-n",
                "--no-execute",
            ],
            allow_abbreviation: false,
        },
    );
    if !parsed.unknown_flags.is_empty() || parsed.has(&["-n", "--no-execute"]) {
        return false;
    }
    let apply_command = |builder: &mut PlanBuilder, flag: &crate::models::args::Flag<'_>| {
        let Some((source, index)) = flag.value.as_ref().zip(flag.value_index) else {
            return false;
        };
        if !source
            .as_literal()
            .is_some_and(|text| shared_fish_source(text, builder, ctx, model_node))
        {
            return false;
        }
        // The shared syntax cannot reference fish's argv or positional parameters.
        nest_inline_shell_program(
            builder,
            ctx,
            model_node,
            index as usize,
            Some(source),
            None,
            ctx.argv.len(),
        );
        true
    };
    for init in parsed
        .flags
        .iter()
        .filter(|flag| matches!(flag.name, "-C" | "--init-command"))
    {
        if !apply_command(builder, init) {
            opaque_source(
                builder,
                model_node,
                "fish init command is outside the shared shell syntax",
            );
        }
    }
    let mut commands = parsed
        .flags
        .iter()
        .filter(|flag| matches!(flag.name, "-c" | "--command"));
    let Some(command) = commands.next() else {
        if parsed.operands.is_empty()
            && ctx.stdin.is_some_and(|stdin| stdin.file.is_none())
            && ctx
                .stdin_literal()
                .is_some_and(|text| shared_fish_source(text, builder, ctx, model_node))
        {
            stdin_shell_program(builder, ctx, model_node, None, None);
            return true;
        }
        return false;
    };
    commands.next().is_none() && apply_command(builder, command)
}

/// The shared lexer proves a list of plain commands, with no Fish-only
/// substitution, assignments, keywords, expansions, or redirection forms.
fn shared_fish_source(
    text: &str,
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
) -> bool {
    use crate::shell::lex::{Op, RedirKind, Seg, Tok, lex};

    if text.len() as u64 > ctx.nest.limits.max_source_bytes
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b" \t\n./-_~$\"';&|<>".contains(&byte))
    {
        return false;
    }
    let lexed = lex(text);
    if lexed.error.is_some() || lexed.toks.is_empty() {
        return false;
    }
    let dialect = ctx.os_dialect(builder);
    let mut home_is_one_word = None;
    let mut home_is_one_word = || {
        *home_is_one_word.get_or_insert_with(|| {
            crate::models::common::known_environment_value(builder, ctx, model_node, "HOME")
                .flatten()
                .is_some_and(|home| {
                    !home.is_empty()
                        && !home.bytes().any(|byte| byte.is_ascii_whitespace())
                        && !home.contains(['*', '?', '['])
                })
        })
    };
    lexed
        .toks
        .split(|token| {
            matches!(
                token,
                Tok::Op(Op::Semi | Op::AndIf | Op::OrIf | Op::Pipe | Op::Newline, _)
            )
        })
        .filter(|command| !command.is_empty())
        .all(|command| {
            let [Tok::Word(head), arguments @ ..] = command else {
                return false;
            };
            let [
                Seg::Literal {
                    text,
                    quoted: false,
                },
            ] = head.segs.as_slice()
            else {
                return false;
            };
            // echo is shared shell syntax even without an executable model.
            (text == "echo"
                || ctx
                    .nest
                    .catalog
                    .find(&crate::models::platform_program_name(text, dialect))
                    .is_some())
                && arguments.iter().all(|argument| match argument {
                    Tok::Word(word) => word.segs.iter().all(|segment| match segment {
                        Seg::Literal { text, .. } => !text.contains('$'),
                        Seg::Env { name, quoted } => {
                            name == "HOME" && (*quoted || home_is_one_word())
                        }
                        _ => false,
                    }),
                    Tok::Redir {
                        kind: RedirKind::In | RedirKind::Out | RedirKind::Append,
                        both: false,
                        force: false,
                        ..
                    } => true,
                    _ => false,
                })
        })
}

/// Nest inline shell source, using the launcher's captured operand when available.
pub(crate) fn nest_inline_shell(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: usize,
    word: Option<&Word>,
) {
    let capture = ctx.nest.budget.captured_operand(ctx.argv, index);
    nest_inline_shell_source(builder, ctx, model_node, index, word, capture, index + 1);
}

/// [`nest_inline_shell`] for a command string whose captured file, if its word
/// is spelled `"$(cat FILE)"`, the caller found, and whose `$0`, `$1`, ...
/// are the words from `arguments_start` on (none at `ctx.argv.len()`).
pub(crate) fn nest_inline_shell_source(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: usize,
    word: Option<&Word>,
    capture: Option<crate::shell::captured_file::CapturedFile>,
    arguments_start: usize,
) {
    shell_startup_input(builder, ctx, model_node, index, Some(arguments_start));
    nest_inline_shell_program(
        builder,
        ctx,
        model_node,
        index,
        word,
        capture,
        arguments_start,
    );
}

fn nest_inline_shell_program(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: usize,
    word: Option<&Word>,
    capture: Option<crate::shell::captured_file::CapturedFile>,
    arguments_start: usize,
) {
    code_execution(
        effinterp_proto::RequestAssurance::Conservative,
        builder,
        ctx,
        model_node,
        Some(index as u32),
        "argument",
        BTreeMap::new(),
    );
    if vanished_shell_operand(builder, ctx, model_node, index) {
        return;
    }
    let captured;
    let mut authorship = None;
    // A union runs each literal reading. A blank one the call does not spell
    // (`sh -c "$X"` where X only looks empty here, as the host shows it) and
    // one no literal recovers are unknown code; the others still run.
    let union_readings;
    let alternatives = match word {
        Some(word) if word.blank_unestablished && word.as_literal().is_some() => {
            opaque_source(
                builder,
                model_node,
                "shell -c script is blank text the call does not spell",
            );
            return;
        }
        Some(word) if word.as_literal().is_some() => std::slice::from_ref(word),
        Some(word) => match word.parts.as_slice() {
            [WordPart::Union(alternatives)]
                if alternatives
                    .iter()
                    .any(|alternative| alternative.as_literal().is_some()) =>
            {
                let unspelled_blank =
                    |alternative: &Word| word.blank_unestablished && alternative.blank_text();
                if alternatives.iter().any(unspelled_blank) {
                    opaque_source(
                        builder,
                        model_node,
                        "shell -c script is blank text the call does not spell",
                    );
                }
                if alternatives
                    .iter()
                    .any(|alternative| alternative.as_literal().is_none())
                {
                    opaque_source(builder, model_node, "shell -c script is not recoverable");
                }
                union_readings = alternatives
                    .iter()
                    .filter(|alternative| {
                        alternative.as_literal().is_some() && !unspelled_blank(alternative)
                    })
                    .cloned()
                    .collect::<Vec<_>>();
                union_readings.as_slice()
            }
            // `sh -c "$(cat FILE)"` runs FILE's text; `sh -c "$(echo rm -rf /*)"`
            // carries the printed pathname pattern into the nested script.
            _ => match capture
                .and_then(|capture| capture.text_with_origin(ctx.nest, builder))
                .or_else(|| {
                    crate::shell::printed_pattern_script_text(word, ctx.cwd)
                        .map(|text| (text, crate::builder::SourceAuthorship::External))
                }) {
                Some((text, source_authorship)) => {
                    captured = Word::literal(text);
                    authorship = Some(source_authorship);
                    std::slice::from_ref(&captured)
                }
                None => {
                    opaque_source(builder, model_node, "shell -c script is not recoverable");
                    return;
                }
            },
        },
        None => {
            opaque_source(builder, model_node, "shell -c script is not recoverable");
            return;
        }
    };
    let arg = arg_node(builder, ctx, index as u32);
    // `sh -c CODE ARG0 ARG1 ...` binds `$0`, `$1`, ... of the nested shell.
    let arguments = shell_launch_arguments(builder, ctx, arguments_start);
    for alternative in alternatives {
        *ctx.nest.shell_arguments.borrow_mut() = Some(arguments.clone());
        ctx.nest_subject_with_origin(
            builder,
            Subject::Shell {
                source: alternative.as_literal().unwrap().to_string(),
                cwd: ctx.cwd.map(str::to_string),
                context: Default::default(),
            },
            &[model_node, arg],
            authorship.clone(),
        );
        ctx.nest.shell_arguments.borrow_mut().take();
    }
}

/// Whether a word the call did not spell vanished from the shell's argv
/// before `operand`, the index of its command string or script (the argv's
/// length when it has none): in the agent's shell that word may be the code
/// or an option that moves it, so the code is unknown. Records the boundary.
fn vanished_shell_operand(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    operand: usize,
) -> bool {
    let vanished = ctx.argv[..operand.min(ctx.argv.len())]
        .iter()
        .any(|word| word.followed_by_vanished);
    if vanished {
        opaque_source(
            builder,
            model_node,
            "shell code operand may be an expansion the call does not spell",
        );
    }
    vanished
}

/// `--` ends the shell's option parsing, so the command string `-c` takes is
/// the operand after it, not the delimiter itself.
fn end_of_options(word: Option<&Word>) -> bool {
    word.and_then(Word::as_literal) == Some("--")
}

fn shell_option(flag: &str) -> bool {
    flag.len() > 1 && (flag.starts_with('-') || flag.starts_with('+'))
}

/// Zsh reads short letters up to -o; the remainder is one named option.
fn zsh_short_option(flag: &str) -> (&str, Option<&str>) {
    if let Some(short) = flag
        .strip_prefix(['-', '+'])
        .filter(|short| !short.starts_with('-'))
        && let Some((cluster, value)) = short.split_once('o')
    {
        return (&flag[..cluster.len() + 1], Some(value));
    }
    (flag, None)
}

fn unreviewed_inline_option(shell: Option<&str>, flag: &str) -> bool {
    if shell == Some("zsh") {
        // Options outside the modeled subset may still be accepted by Zsh.
        return !matches!(flag, "--help" | "--version")
            && flag.strip_prefix("--").is_some_and(|name| {
                let name = name.replace(['-', '_'], "").to_ascii_lowercase();
                let name = name.strip_prefix("no").unwrap_or(&name);
                !matches!(
                    name,
                    "rcs"
                        | "globalrcs"
                        | "login"
                        | "interactive"
                        | "verbose"
                        | "xtrace"
                        | "exec"
                        | "extendedglob"
                )
            });
    }
    flag.starts_with("--")
}

fn clustered_shell_inline_source(flag: &str) -> bool {
    let mut value_options = 0;
    flag[2..].chars().all(|letter| {
        let Some(option) = short_option(letter, false) else {
            return false;
        };
        if option.takes_name() {
            value_options += 1;
        }
        value_options <= 1
    })
}

fn shell_option_takes_value(flag: &str) -> bool {
    if flag.starts_with("--") {
        matches!(long_option(flag, false), Some(LongOption::RcFile(_)))
    } else {
        flag[1..]
            .chars()
            .any(|letter| short_option(letter, false).is_some_and(|option| option.takes_name()))
    }
}
