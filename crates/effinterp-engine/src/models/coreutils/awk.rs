use std::collections::{BTreeMap, BTreeSet};

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain, Effect, Modality, Operation,
    OsDialect, ProvenanceRef, RequestAssurance, ResourceExpr, ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::models::common::{
    CodeInput, declare_code_input, filesystem_read_stdout_binding, fs_full_no_spawn,
    operand_effect, program_input_attrs, record_rejected_options, stdin_stdout_binding,
    system_directory_program, unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding, unknown_program_file};
use crate::word::Word;

mod constant_integer;
mod locale_matches;
mod printed_fields;
mod program_io;
mod tokens;
mod variable_flow;

use locale_matches::{awk_ignore_case_value, record_awk_locale_matches};
use printed_fields::{FieldInputOptions, FieldSeparator};
use program_io::{FieldInput, plan_awk_program_io};

/// One awk invocation's program, program files and input operands.
#[derive(PartialEq, Eq)]
struct AwkInvocation<'a> {
    program: Vec<(u32, ProgramPart)>,
    files: Vec<(u32, &'a Word)>,
    unknown: Vec<(u32, String)>,
    dump: bool,
    informational: bool,
    rejected: Vec<(u32, String)>,
    unsupported_mawk_expression: bool,
    in_place: bool,
    /// A `-` operand names stdin as an input.
    reads_stdin: bool,
    field_options: Option<FieldInputOptions<'a>>,
}

#[derive(PartialEq, Eq)]
enum ProgramPart {
    Inline(Word),
    File(Word),
}

fn awk_program_name(argv: &[Word]) -> Option<&str> {
    argv.first()?.as_literal()?.rsplit('/').next()
}

#[derive(Clone, Copy, PartialEq)]
enum AwkDialect {
    OneTrue,
    Gawk,
    Mawk,
}

impl AwkDialect {
    fn from_name(name: &str) -> Option<Self> {
        match name.rsplit('/').next()? {
            "gawk" => Some(Self::Gawk),
            "mawk" => Some(Self::Mawk),
            _ => None,
        }
    }
}

const GAWK_LONG_OPTIONS: &[&str] = &[
    "--assign",
    "--bignum",
    "--characters-as-bytes",
    "--copyright",
    "--csv",
    "--debug",
    "--dump-variables",
    "--exec",
    "--field-separator",
    "--file",
    "--gen-pot",
    "--help",
    "--include",
    "--lint",
    "--lint-old",
    "--load",
    "--locale",
    "--no-optimize",
    "--non-decimal-data",
    "--optimize",
    "--parsedebug",
    "--persist",
    "--posix",
    "--pretty-print",
    "--profile",
    "--re-interval",
    "--sandbox",
    "--source",
    "--trace",
    "--traditional",
    "--use-lc-numeric",
    "--version",
];

/// Locale evidence is merged separately from effect readings, so discovering
/// an IGNORECASE setting does not cause a second walk of the same program.
#[derive(Default)]
struct AwkLocaleFacts {
    ignore_case: Option<u32>,
    ignore_case_supported: bool,
    collation_ranges: bool,
}

fn awk_invocations(
    argv: &[Word],
    dialect: Option<AwkDialect>,
) -> Vec<(AwkInvocation<'_>, AwkLocaleFacts)> {
    if let Some(dialect) = dialect {
        return vec![awk_invocation(argv, dialect)];
    }
    let mut invocations: Vec<(AwkInvocation<'_>, AwkLocaleFacts)> = Vec::new();
    for dialect in [AwkDialect::OneTrue, AwkDialect::Gawk, AwkDialect::Mawk] {
        let (mut invocation, locale_facts) = awk_invocation(argv, dialect);
        // Evidence from a single dialect cannot reject an unresolved launch.
        invocation.rejected.clear();
        invocation.unsupported_mawk_expression = false;
        if let Some((_, existing)) = invocations
            .iter_mut()
            .find(|(existing, _)| *existing == invocation)
        {
            existing.ignore_case = existing.ignore_case.or(locale_facts.ignore_case);
            existing.ignore_case_supported |= locale_facts.ignore_case_supported;
            existing.collation_ranges |= locale_facts.collation_ranges;
        } else {
            invocations.push((invocation, locale_facts));
        }
    }
    invocations
}

fn awk_invocation(argv: &[Word], dialect: AwkDialect) -> (AwkInvocation<'_>, AwkLocaleFacts) {
    let mut program = Vec::new();
    let mut files = Vec::new();
    let mut unknown: Vec<(u32, String)> = Vec::new();
    let mut flags_done = false;
    let mawk = dialect == AwkDialect::Mawk;
    let gawk = dialect == AwkDialect::Gawk;
    let one_true = dialect == AwkDialect::OneTrue;
    let mut dump = false;
    let mut informational = false;
    let mut rejected = Vec::new();
    let mut unsupported_mawk_expression = false;
    let mut in_place = false;
    let mut reads_stdin = false;
    let mut separator_flag = None;
    let mut separator_assignment = None;
    let mut indices = BTreeMap::new();
    let mut input_options_known = true;
    let mut gawk_posix = false;
    let mut gawk_compat = false;
    let mut ignore_case = None;
    let mut disallow_var_assigns = false;

    let mut i = 1;
    while i < argv.len() {
        let word = &argv[i];
        let index = i as u32;
        match word.as_literal() {
            Some("--") if !flags_done => flags_done = true,
            Some(t) if !flags_done && t.starts_with('-') && t.len() > 1 => {
                unsupported_mawk_expression |= mawk && t.starts_with("-e");
                let option =
                    gawk.then(|| crate::models::args::canonical_long_option(t, GAWK_LONG_OPTIONS));
                let option = option.as_deref().unwrap_or(t);
                gawk_posix |= gawk && matches!(option, "--posix" | "-P");
                gawk_compat |= gawk && matches!(option, "--traditional" | "-c" | "--compat");
                if gawk && matches!(option, "--help" | "-h")
                    || mawk && matches!(option, "--version" | "--help")
                    || one_true && matches!(option, "--version" | "-version")
                {
                    informational = true;
                    break;
                }
                if gawk && matches!(option, "--version" | "-V") {
                    // gawk handles version after argument parsing and loading extensions.
                    informational = true;
                    i += 1;
                    continue;
                }
                if one_true && !t[1..].starts_with(['f', 'F', 'v']) {
                    // One True Awk ignores switches such as --file rather
                    // than consuming their following word as an option value.
                    input_options_known &= t != "--csv";
                    i += 1;
                    continue;
                }
                if gawk
                    && (matches!(option, "-E" | "--exec")
                        || option.starts_with("--exec=")
                        || option.starts_with("-E"))
                {
                    let attached = option
                        .strip_prefix("--exec=")
                        .or_else(|| option.strip_prefix("-E").filter(|value| !value.is_empty()));
                    if let Some(value) = attached {
                        program.push((index, ProgramPart::File(Word::literal(value))));
                    } else if let Some(value) = argv.get(i + 1) {
                        program.push((index + 1, ProgramPart::File(value.clone())));
                        i += 1;
                    } else {
                        unknown.push((index, t.to_string()));
                    }
                    // GNU --exec names a program file and disables options
                    // and variable assignments in the remaining arguments.
                    flags_done = true;
                    disallow_var_assigns = true;
                } else if matches!(option, "-f" | "--file" | "-e" | "--source") {
                    if let Some(value) = argv.get(i + 1) {
                        let part = if matches!(option, "-f" | "--file") {
                            ProgramPart::File(value.clone())
                        } else {
                            ProgramPart::Inline(value.clone())
                        };
                        program.push((index + 1, part));
                    } else {
                        unknown.push((index, t.to_string()));
                    }
                    i += 1;
                } else if matches!(option, "-i" | "--include") {
                    if let Some(value) = argv.get(i + 1).and_then(Word::as_literal) {
                        in_place = value == "inplace";
                        if !in_place {
                            unknown.push((index, format!("{t} {value}")));
                        }
                    } else {
                        unknown.push((index, t.to_string()));
                    }
                    i += 1;
                } else if matches!(option, "-iinplace" | "--include=inplace") {
                    in_place = true;
                } else if t.starts_with("-i") || option.starts_with("--include=") {
                    unknown.push((index, t.to_string()));
                } else if let Some(rest) = option.strip_prefix("--file=") {
                    program.push((index, ProgramPart::File(Word::literal(rest))));
                } else if let Some(rest) = option.strip_prefix("--source=") {
                    program.push((index, ProgramPart::Inline(Word::literal(rest))));
                } else if let Some(attached) = t.strip_prefix("-W") {
                    let value = if attached.is_empty() {
                        argv.get(i + 1).and_then(Word::as_literal)
                    } else {
                        Some(attached)
                    };
                    input_options_known = false;
                    // mawk `-W name[=value]`; any unique prefix selects the
                    // option, and `-W exec file` reads the program like `-f`
                    // and ends option parsing.
                    i += usize::from(attached.is_empty());
                    if gawk && let Some(value) = value {
                        let long = format!("--{value}");
                        let option =
                            crate::models::args::canonical_long_option(&long, GAWK_LONG_OPTIONS);
                        if option == "--help" {
                            informational = true;
                            break;
                        }
                        if option == "--version" {
                            informational = true;
                            i += 1;
                            continue;
                        }
                    }
                    let folded = value.filter(|_| mawk).map(str::to_ascii_lowercase);
                    let value = folded.as_deref().or(value);
                    if mawk
                        && value.is_some_and(|name| {
                            !name.is_empty()
                                && ["help", "usage", "version"]
                                    .iter()
                                    .any(|option| option.starts_with(name))
                        })
                    {
                        informational = true;
                        break;
                    }
                    match value.map(|value| value.split_once('=').map_or(value, |(n, _)| n)) {
                        Some(name) if !name.is_empty() && "exec".starts_with(name) => {
                            if let Some(file) = argv.get(i + 1) {
                                program.push(((i + 1) as u32, ProgramPart::File(file.clone())));
                            }
                            i += 1;
                            flags_done = true;
                        }
                        Some(name) if mawk && !name.is_empty() && "dump".starts_with(name) => {
                            dump = true;
                        }
                        Some(name)
                            if !name.is_empty()
                                && [
                                    "version",
                                    "dump",
                                    "interactive",
                                    "posix_space",
                                    "sprintf",
                                    "random",
                                    "usage",
                                ]
                                .iter()
                                .any(|option| option.starts_with(name)) => {}
                        _ => unknown.push((index, t.to_string())),
                    }
                } else if let Some(attached) = t.strip_prefix("-F") {
                    let separator = if attached.is_empty() {
                        i += 1;
                        argv.get(i).and_then(Word::as_literal)
                    } else {
                        Some(attached)
                    };
                    input_options_known &= separator.is_some();
                    // Some awks treat a bare `-F t` as a tab.
                    separator_flag = Some(separator.filter(|value| *value != "t"));
                } else if let Some(attached) = t.strip_prefix("-v") {
                    let assignment = if attached.is_empty() {
                        i += 1;
                        argv.get(i).and_then(Word::as_literal)
                    } else {
                        Some(attached)
                    };
                    match assignment
                        .filter(|value| is_awk_assignment(value))
                        .and_then(|value| value.split_once('='))
                    {
                        Some(("FS", separator)) => separator_assignment = Some(separator),
                        Some(("IGNORECASE", value)) if gawk => {
                            ignore_case = awk_ignore_case_value(value).then_some(index);
                            input_options_known = false;
                        }
                        Some((name, value)) if awk_filter_variable(name) => {
                            let index = value.parse::<u32>().ok().filter(|_| {
                                !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
                            });
                            indices
                                .entry(name)
                                .and_modify(|value| *value = None)
                                .or_insert(index);
                        }
                        _ => input_options_known = false,
                    }
                } else if gawk
                    && matches!(
                        option.split_once('=').map_or(option, |(name, _)| name),
                        "--assign" | "--field-separator" | "--load" | "-l"
                    )
                {
                    // Retain the boundary for unmodeled options while keeping
                    // their values out of the option scan.
                    if option.starts_with("--assign") {
                        let assignment = option
                            .split_once('=')
                            .map(|(_, value)| value)
                            .or_else(|| argv.get(i + 1).and_then(Word::as_literal));
                        if let Some(value) =
                            assignment.and_then(|assignment| assignment.strip_prefix("IGNORECASE="))
                        {
                            ignore_case = awk_ignore_case_value(value).then_some(index);
                        }
                    }
                    unknown.push((index, t.to_string()));
                    i += usize::from(!option.contains('='));
                    input_options_known = false;
                } else if gawk
                    && !gawk_posix
                    && t.starts_with("--")
                    && !GAWK_LONG_OPTIONS.iter().any(|known| {
                        known.starts_with(t.split_once('=').map_or(t, |(name, _)| name))
                    })
                {
                    // gawk leaves an unrecognized option in ARGV when it
                    // already has a program and otherwise exits with usage.
                    if program.is_empty() {
                        rejected.push((index, t.to_owned()));
                    } else {
                        flags_done = true;
                        continue;
                    }
                } else if t.starts_with("--") {
                    if !matches!(option, "--version" | "--help" | "--posix" | "--traditional") {
                        unknown.push((index, t.to_string()));
                    }
                    input_options_known = false;
                } else if let Some(rest) = t.strip_prefix("-f") {
                    program.push((index, ProgramPart::File(Word::literal(rest))));
                } else if let Some(rest) = t.strip_prefix("-e") {
                    program.push((index, ProgramPart::Inline(Word::literal(rest))));
                } else if mawk && matches!(t, "-h" | "-V") {
                    rejected.push((index, t.to_owned()));
                } else if !(matches!(t, "-h" | "-V") || gawk && t == "-P") {
                    unknown.push((index, t.to_string()));
                }
            }
            _ => {
                // The first operand ends option parsing, including after -f.
                // An unresolved word might still be an option.
                flags_done |= word.as_literal().is_some() || program.is_empty();
                if program.is_empty() {
                    program.push((index, ProgramPart::Inline(word.clone())));
                } else {
                    match word.as_literal() {
                        Some("-") => reads_stdin = true,
                        Some(t) if !disallow_var_assigns && is_awk_assignment(t) => {
                            if gawk
                                && let Some(value) = t.strip_prefix("IGNORECASE=")
                                && awk_ignore_case_value(value)
                            {
                                ignore_case = Some(index);
                            }
                            input_options_known = false;
                        }
                        _ => files.push((index, word)),
                    }
                }
            }
        }
        i += 1;
    }
    (
        AwkInvocation {
            program,
            files,
            unknown,
            dump,
            informational,
            rejected,
            unsupported_mawk_expression,
            in_place,
            reads_stdin,
            field_options: input_options_known.then(|| FieldInputOptions {
                separator: match (separator_flag, separator_assignment) {
                    (None, None) => Some(FieldSeparator::Whitespace),
                    (Some(Some(value)), None) | (None, Some(value)) => {
                        FieldSeparator::command_line(value)
                    }
                    // POSIX leaves the order of `-F` and `-v FS=...` unspecified.
                    _ => None,
                },
                indices,
            }),
        },
        AwkLocaleFacts {
            ignore_case: if gawk_posix || gawk_compat {
                None
            } else {
                ignore_case
            },
            ignore_case_supported: gawk && !gawk_posix && !gawk_compat,
            // GNU awk uses native character ordering in bracket ranges,
            // not LC_COLLATE. Other possible implementations may collate.
            collation_ranges: !gawk,
        },
    )
}

/// `awk [-F sep] [-v var=val] [-f progfile] ['program'] [file...]`: a stream
/// filter that reads its file operands; `name=value` operands are variable
/// assignments, not files. The program itself only touches the stream unless
/// it redirects `print`/`printf` output (`> file`, `>> file`, `| cmd`), reads
/// with `getline < file` or `cmd | getline`, or calls `system(cmd)`. A literal
/// program is scanned for those: a literal file becomes a read or write, a
/// literal command is analyzed as `sh -c` source, and any other target, or a
/// program we cannot inspect, keeps a boundary.
pub(super) struct Awk;

impl CommandModel for Awk {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "posix/awk@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["awk", "gawk", "mawk", "nawk"]
    }

    /// Records the program prints reach stdout: stdin when no input file
    /// operand names the input or a `-` operand does, and the files it reads
    /// when any does. gawk's in-place mode writes them back to the files
    /// instead.
    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        let mut stdin = false;
        let mut files = false;
        for (awk, _) in
            awk_invocations(argv, awk_program_name(argv).and_then(AwkDialect::from_name))
        {
            if awk.informational {
                continue;
            }
            if awk.dump {
                files |= awk
                    .program
                    .iter()
                    .any(|(_, part)| matches!(part, ProgramPart::File(_)));
            } else if !awk.in_place {
                stdin |= awk.files.is_empty() || awk.reads_stdin;
                files |= !awk.files.is_empty();
            }
        }
        let mut bindings = Vec::new();
        if stdin {
            bindings.push(stdin_stdout_binding());
        }
        if files {
            bindings.push(filesystem_read_stdout_binding());
        }
        bindings
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let dialect = builder
            .certified_executable
            .as_deref()
            .and_then(AwkDialect::from_name)
            .or_else(|| awk_program_name(ctx.argv).and_then(AwkDialect::from_name))
            .or_else(|| {
                (ctx.os_dialect(builder) == OsDialect::Macos
                    && system_directory_program(builder, &ctx.argv[0]))
                .then_some(AwkDialect::OneTrue)
            });
        let invocations = awk_invocations(ctx.argv, dialect);
        let program_inputs = invocations
            .iter()
            .map(|(awk, _)| awk)
            .filter(|awk| !awk.informational && !awk.dump && awk.unknown.is_empty())
            .flat_map(|awk| awk.files.iter().map(|(index, _)| *index))
            .collect::<BTreeSet<_>>();
        let mut data_reads = BTreeMap::new();
        for invocation in invocations {
            Self::apply_invocation(
                builder,
                ctx,
                model_node,
                invocation,
                &program_inputs,
                &mut data_reads,
            );
        }
    }
}

impl Awk {
    fn apply_invocation(
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        model_node: ProvenanceRef,
        (invocation, locale_facts): (AwkInvocation<'_>, AwkLocaleFacts),
        program_inputs: &BTreeSet<u32>,
        data_reads: &mut BTreeMap<u32, Option<u32>>,
    ) {
        let AwkInvocation {
            program,
            files,
            unknown,
            dump,
            informational,
            rejected,
            unsupported_mawk_expression,
            in_place,
            reads_stdin,
            field_options,
        } = invocation;
        // The documented mawk options omit -e. Keep the program and data
        // operands from the reading where the installed interpreter accepts it.
        if unsupported_mawk_expression {
            builder.argument_rejection(model_node, "mawk does not document -e");
        }
        record_rejected_options(builder, model_node, &rejected);
        if informational {
            fs_full_no_spawn(builder);
            unrecognized_arguments_boundary(builder, model_node, &["filesystem"], &unknown);
            return;
        }
        if dump {
            fs_full_no_spawn(builder);
            for (index, part) in &program {
                if let ProgramPart::File(file) = part {
                    operand_effect(
                        builder,
                        ctx,
                        model_node,
                        *index,
                        file,
                        "filesystem.read",
                        Default::default(),
                    );
                }
            }
            unrecognized_arguments_boundary(builder, model_node, &["filesystem"], &unknown);
            return;
        }
        // With no input file, or `-`, standard input holds the records, so
        // a file redirected onto it is program input as an operand is.
        if (files.is_empty() || reads_stdin) && unknown.is_empty() {
            builder.note_stdin_consumed();
        }

        // Load the whole program before processing any input records.
        let mut program_text = Some(String::new());
        let mut file_program = false;
        let mut spelled = true;
        let mut unresolved_inline = false;
        for (index, part) in &program {
            let source = match part {
                ProgramPart::Inline(word) => {
                    declare_code_input(builder, ctx, model_node, CodeInput::Argument(*index));
                    spelled &= ctx.literal_request_argument(builder, *index);
                    let text = word.as_literal();
                    unresolved_inline |= text.is_none();
                    text.map(str::to_owned)
                }
                ProgramPart::File(file) => {
                    file_program = true;
                    if file.as_literal().is_some_and(|path| {
                        path == "-"
                            || crate::process_paths::names_stdin_descriptor(
                                path,
                                builder.proc_filesystem_here(),
                            )
                    }) {
                        declare_code_input(builder, ctx, model_node, CodeInput::Stdin);
                        ctx.stdin_source_with_origin(builder)
                            .map(|(source, authorship)| {
                                spelled &= authorship.is_subject();
                                source
                            })
                    } else {
                        let read = operand_effect(
                            builder,
                            ctx,
                            model_node,
                            *index,
                            file,
                            "filesystem.read",
                            Default::default(),
                        );
                        declare_code_input(builder, ctx, model_node, CodeInput::File(read));
                        if awk_file_is_direct(builder, ctx, model_node, file) {
                            ctx.resolve_program_file(builder, file, model_node).map(
                                |(text, authored)| {
                                    spelled &= authored;
                                    text
                                },
                            )
                        } else {
                            unknown_program_file(
                                builder,
                                model_node,
                                "awk program location depends on AWKPATH",
                            );
                            None
                        }
                    }
                }
            };
            if let (Some(program_text), Some(source)) = (&mut program_text, source) {
                if !program_text.is_empty() && !program_text.ends_with('\n') {
                    program_text.push('\n');
                }
                program_text.push_str(&source);
            } else {
                program_text = None;
            }
        }
        // The shell can attach stdin evidence to a read emitted by an
        // earlier stage. A speculative walk must not decorate that read.
        let mut header_input = if files.is_empty()
            && unknown.is_empty()
            && !in_place
            && !ctx.nest.budget.measuring()
        {
            ctx.stdin
                .and_then(|stdin| stdin.file.as_ref())
                .and_then(|file| {
                    Some(FieldInput::Stdin {
                        path: file.as_literal()?,
                        read: file.read.as_ref()?,
                    })
                })
        } else {
            None
        };
        for (index, file) in &files {
            // Different dialects can agree on this data operand even when
            // their program or other option arguments differ.
            let read = *data_reads.entry(*index).or_insert_with(|| {
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    *index,
                    file,
                    "filesystem.read",
                    if program_inputs.contains(index) {
                        program_input_attrs()
                    } else {
                        Default::default()
                    },
                )
            });
            if files.len() == 1
                && !reads_stdin
                && unknown.is_empty()
                && !in_place
                && file.as_literal().is_some()
                && let Some(read) = read
            {
                header_input = Some(FieldInput::Operand(read));
            }
            if in_place {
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
        fs_full_no_spawn(builder);

        let ignore_case_supported = locale_facts.ignore_case_supported
            && ctx.environment_value("POSIXLY_CORRECT").is_none()
            && !crate::locale_match::omitted_locale_options(builder, ctx)
                .iter()
                .any(|(_, word)| {
                    matches!(
                        *word,
                        "--traditional" | "--posix" | "--compat" | "-c" | "-P"
                    )
                });
        if ignore_case_supported && let Some(index) = locale_facts.ignore_case {
            crate::locale_match::record_invocation_locale_match(
                builder,
                ctx,
                model_node,
                index,
                "awk_ignore_case",
                crate::locale_match::LocaleCategory::CharacterType,
            );
        }
        let danger = match (program.first(), program_text) {
            (Some((index, _)), Some(text)) => tokens::scan_awk_tokens(&text)
                .and_then(|tokens| {
                    record_awk_locale_matches(
                        builder,
                        ctx,
                        model_node,
                        *index,
                        &tokens,
                        ignore_case_supported,
                        locale_facts.collation_ranges,
                    );
                    plan_awk_program_io(
                        builder,
                        ctx,
                        model_node,
                        *index,
                        tokens,
                        field_options.as_ref().zip(header_input),
                        file_program.then(|| spelled.into()),
                    )
                })
                .err(),
            (_, None) if unresolved_inline => Some("awk program is not statically recoverable"),
            _ => None,
        };
        if let Some(detail) = danger {
            builder.boundary(Boundary {
                reason: BoundaryReason::UNPARSED_SCRIPT,
                class: BoundaryClass::Unsupported,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: ["filesystem", "process"].map(Domain::new).into(),
                provenance: vec![model_node],
                limit: None,
                detail: Some(detail.to_string()),
            });
        }
        unrecognized_arguments_boundary(builder, model_node, &["filesystem"], &unknown);
    }
}

/// A bare gawk filename selects the cwd only with cwd first in AWKPATH.
/// Other searches remain unobserved. An explicit path needs no search.
fn awk_file_is_direct(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model: ProvenanceRef,
    file: &Word,
) -> bool {
    let Some(file) = file.as_literal() else {
        return true;
    };
    let program = awk_program_name(ctx.argv);
    if file.contains('/') || matches!(file, "-" | "") || program == Some("mawk") {
        return true;
    }
    const NAME: &str = "AWKPATH";
    match ctx.environment_value(NAME) {
        Some(ResourceExpr::Literal { value }) => value
            .split(':')
            .next()
            .is_some_and(|dir| matches!(dir, "" | ".") || Some(dir) == ctx.runtime_cwd),
        Some(_) => false,
        None if ctx.nest.environment_is_closed()
            || ctx.nest.current_environment_unsets().contains(NAME)
            || ctx
                .nest
                .host_environment_context()
                .is_some_and(|host| host.env_unset.contains(NAME)) =>
        {
            true
        }
        None => {
            if builder.is_host_realm() {
                builder.effect(Effect {
                    id: Default::default(),
                    operation: Operation::new("environment.read"),
                    resource: ResourceExpr::Concrete {
                        identity: ResourceIdentity::EnvironmentVariable { name: NAME.into() },
                    },
                    attributes: Default::default(),
                    request_assurance: RequestAssurance::Conservative,
                    modality: Modality::May,
                    realm: Default::default(),
                    condition: None,
                    execution: builder.current_execution(),
                    provenance: vec![model],
                });
            }
            false
        }
    }
}

/// An awk file operand of the form `name=value` is a variable assignment.
fn is_awk_assignment(text: &str) -> bool {
    match text.split_once('=') {
        Some((name, _)) => {
            !name.is_empty()
                && name.chars().enumerate().all(|(i, c)| {
                    c == '_' || c.is_ascii_alphabetic() || (i > 0 && c.is_ascii_digit())
                })
        }
        None => false,
    }
}

/// A literal `-v` binding can supply a row filter without changing input
/// records, field splitting, or the file list.
fn awk_filter_variable(name: &str) -> bool {
    !matches!(
        name,
        "FS" | "RS"
            | "FPAT"
            | "FIELDWIDTHS"
            | "NF"
            | "NR"
            | "FNR"
            | "FILENAME"
            | "ARGIND"
            | "ARGV"
            | "ARGC"
            | "ENVIRON"
            | "SYMTAB"
            | "PROCINFO"
            | "BINMODE"
            | "IGNORECASE"
    )
}
