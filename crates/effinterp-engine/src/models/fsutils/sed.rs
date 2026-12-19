use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain, ProvenanceKind, ProvenanceRef,
    ResourceExpr, Subject,
};

use crate::builder::PlanBuilder;
use crate::locale_match::{
    LocaleCategory, environment_is_unset, invocation_locale, observe_environment,
    observes_host_environment, record_locale_match,
};
use crate::models::common::{
    CodeInput, arg_node, attrs, declare_code_input, filesystem_read_stdout_binding,
    fs_full_no_spawn, opaque_source, operand_effect, operands_read_stdin, program_input_attrs,
    stdin_stdout_binding, unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::word::Word;

mod invocation;
mod line_edits;
mod script_effects;
mod substitution;

use super::listed_glob_members::listed_glob_members;
use invocation::{SedInvocation, bsd_sed_invocation, gnu_sed_invocation};
use line_edits::sed_line_edits;
use script_effects::sed_script_effects;
pub use substitution::sed_substitution;

/// sed's script is a mini-program: `w` writes arbitrary files and GNU `e`
/// executes commands. A command GNU sed runs whose text the invocation
/// determines is analyzed as `sh -c` source; a command sed takes from input
/// it cannot read is unrecoverable code execution. A literal script that
/// provably uses only these and the stream-editing commands needs no other
/// boundary; anything else keeps one.
/// BSD sed has neither `e` form and rejects a script using one, so reading
/// every script as GNU's only adds executions a BSD sed would refuse to run.
pub(super) struct Sed;

impl CommandModel for Sed {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "coreutils/sed@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["sed"]
    }

    /// The edited stream reaches stdout: stdin when no file operand (or `-`)
    /// names the input, and the files it reads otherwise. In-place editing
    /// writes the files back. GNU's debug trace still prints input to stdout.
    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        // Causal bindings have no host to read the program's name with.
        let sed = gnu_sed_invocation(argv, false, effinterp_proto::OsDialect::Unknown);
        if sed.terminal || sed.in_place && !sed.debug {
            return Vec::new();
        }
        let mut bindings = Vec::new();
        if operands_read_stdin(&sed.files) {
            bindings.push(stdin_stdout_binding());
        }
        if sed
            .files
            .iter()
            .any(|(_, file)| file.as_literal() != Some("-"))
        {
            bindings.push(filesystem_read_stdout_binding());
        }
        bindings
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        // macOS ships BSD sed and Linux GNU's. Where a macOS `sed` may be
        // GNU's found first on `PATH`, and on an unknown host, both readings
        // hold: GNU's is the plan, and BSD's adds the files and backup copies
        // GNU's does not name. A reading whose sed exits before it opens a
        // file (GNU's `--help`, a BSD usage error) adds nothing.
        let dialect = ctx.utility_dialect(builder);
        let mut readings = Vec::new();
        let mut gnu = false;
        if dialect != effinterp_proto::OsDialect::Macos
            || !crate::models::common::system_directory_program(builder, &ctx.argv[0])
        {
            let reading = gnu_sed_invocation(
                ctx.argv,
                ctx.environment_value("POSIXLY_CORRECT").is_some(),
                ctx.os_dialect(builder),
            );
            gnu = !reading.terminal;
            readings.push(reading);
        }
        if matches!(
            dialect,
            effinterp_proto::OsDialect::Macos | effinterp_proto::OsDialect::Unknown
        ) {
            readings.push(bsd_sed_invocation(ctx.argv));
        }
        if readings.iter().any(|reading| reading.rejects_option) {
            builder.argument_rejection(model_node, "sed rejects an unknown long option");
        }
        readings.retain(|reading| !reading.terminal);
        let Some((first, others)) = readings.split_first() else {
            fs_full_no_spawn(builder);
            return;
        };
        let others = others.iter().collect::<Vec<_>>();
        let SedInvocation {
            in_place,
            backup: _,
            files,
            script_files,
            scripts: _,
            unknown,
            rejects_option: _,
            terminal: _,
            null_data,
            quiet,
            ..
        } = first;
        let (in_place, null_data, quiet) = (*in_place, *null_data, *quiet);

        // The script is code: GNU `e` runs commands it spells. Each script
        // argument and script file is a code input, `-f -` standard input.
        for (index, script_file) in script_files {
            if script_file.as_literal().is_some_and(|path| {
                path == "-"
                    || crate::process_paths::names_stdin_descriptor(
                        path,
                        builder.proc_filesystem_here(),
                    )
            }) {
                declare_code_input(builder, ctx, model_node, CodeInput::Stdin);
                continue;
            }
            let read = operand_effect(
                builder,
                ctx,
                model_node,
                *index,
                script_file,
                "filesystem.read",
                Default::default(),
            );
            declare_code_input(builder, ctx, model_node, CodeInput::File(read));
        }
        for (index, _) in &first.scripts {
            if !script_files.iter().any(|(file, _)| file == index) {
                declare_code_input(builder, ctx, model_node, CodeInput::Argument(*index));
            }
        }
        // The read of each file operand other than `-`, which supplies the
        // code when the script runs input lines.
        let mut file_reads = Vec::new();
        let readings = || std::iter::once(first).chain(others.iter().copied());
        let options_known = ctx.argv[1..].iter().all(|word| word.as_literal().is_some())
            && readings().all(|reading| reading.unknown.is_empty());
        // Sed loads its program before editing any of the input files.
        let programs: Vec<_> = readings()
            .map(|reading| SedProgram::resolve(builder, ctx, model_node, reading))
            .collect();
        let program = &programs[0];
        // An unread part keeps the program unknown. The walker can still
        // state possible commands spelled in a literal part.
        let script = sed_script_effects(&program.scripts);
        let modifiers_known = readings()
            .all(|reading| !reading.dynamic_options && reading.unknown.is_empty())
            && program.scripts.iter().all(|(_, text)| text.is_some());
        let has_modifiers = modifiers_known
            && (!script.case_insensitive.is_empty() || script.multiline_substitution);
        let has_case_conversion = modifiers_known && !script.case_conversion.is_empty();
        let permuted = readings().any(|reading| reading.permuted);
        let gnu_modifiers = readings().any(|reading| reading.gnu && !reading.posix);
        if has_modifiers && gnu_modifiers || permuted && options_known && in_place {
            observe_environment(builder, ctx.nest, model_node, "POSIXLY_CORRECT");
        } else if has_case_conversion
            && gnu_modifiers
            && ctx
                .nest
                .injected_environment_node_for("POSIXLY_CORRECT")
                .is_none()
            && observes_host_environment(builder, ctx.nest, "POSIXLY_CORRECT")
        {
            // Replacement conversion only needs evidence about the GNU mode;
            // it must not introduce an executable environment-read effect.
            builder.node(
                ProvenanceKind::SedPosixModeRequest {
                    execution: builder.current_execution().0,
                },
                &[model_node],
            );
        }
        let posix_env_unset = ctx
            .nest
            .injected_environment_node_for("POSIXLY_CORRECT")
            .is_none()
            && environment_is_unset(ctx, "POSIXLY_CORRECT");
        // An explicitly selected POSIX mode or unstated injected environment
        // cannot certify GNU modifier-dependent facts.
        let modifiers_allowed =
            |reading: &SedInvocation| !reading.gnu || (!reading.posix && posix_env_unset);
        let mut locale_requested = false;
        if options_known
            && in_place
            // With POSIXLY_CORRECT, any option after the first operand is
            // a filename. Effect planning keeps its conservative GNU reading.
            && (!permuted || posix_env_unset)
            && let Some(mut edits) = sed_line_edits(
                readings().zip(programs.iter().map(SedProgram::joined)),
                modifiers_allowed,
                ctx.runtime_cwd,
            )
        {
            if let [edit] = edits.as_mut_slice()
                && let Some(spec) = &mut edit.substitution
            {
                use effinterp_proto::{OsDialect, SedRegexDialect};
                spec.dialect = match dialect {
                    OsDialect::Linux if first.posix => SedRegexDialect::GnuPosix,
                    OsDialect::Linux => SedRegexDialect::Gnu,
                    OsDialect::Macos if !first.gnu => SedRegexDialect::Bsd,
                    _ => SedRegexDialect::Portable,
                };
                if crate::models::literal_substitution::parse(&spec.script).is_none() {
                    spec.c_locale = c_locale(builder, ctx, model_node);
                    locale_requested = true;
                }
            }
            builder.node(
                ProvenanceKind::SedLineEdits {
                    execution: builder.current_execution().0,
                    edits,
                },
                &[model_node],
            );
        }
        let fragments: Vec<_> = readings()
            .zip(&programs)
            .enumerate()
            .map(|(position, (reading, program))| {
                inserted_fragment(reading, program, gnu && position == 0)
            })
            .collect();
        // The file operands already planned, by argv index: every reading
        // names an operand by the same word.
        let mut planned = Vec::new();
        for reading in readings() {
            let primary = std::ptr::eq(reading, first);
            for (index, file) in &reading.files {
                if planned.contains(index) {
                    continue;
                }
                planned.push(*index);
                let read = operand_effect(
                    builder,
                    ctx,
                    model_node,
                    *index,
                    file,
                    "filesystem.read",
                    program_input_attrs(),
                );
                if primary && file.as_literal() != Some("-") {
                    file_reads.push(read);
                }
                let edits = |reading: &SedInvocation| {
                    reading.in_place && reading.files.iter().any(|(other, _)| other == index)
                };
                // The copies the readings that edit this file keep of its
                // original bytes: a copy read of the file, apart from the
                // read the edit runs its program over, and one write for
                // each copy's name.
                let mut backups = Vec::new();
                for backup in readings()
                    .filter(|reading| edits(reading))
                    .filter_map(|reading| reading.backup.as_ref())
                {
                    if !backups.contains(&backup) {
                        backups.push(backup);
                    }
                }
                if !backups.is_empty() {
                    // A glob keeps one copy for each file it expands to, read
                    // from the listing before the edit changes it, so each
                    // copy holds its own file's bytes. A plain suffix names
                    // the copy the same whether the file is spelled as the
                    // glob spells it or as an absolute path.
                    let members = backups
                        .iter()
                        .any(|backup| backup.appends_only())
                        .then(|| listed_glob_members(builder, ctx, model_node, file))
                        .flatten();
                    // The copy read of each file a backup is kept of.
                    let mut copies: Vec<(Word, Option<u32>)> = Vec::new();
                    for backup in backups {
                        let names = members
                            .clone()
                            .filter(|_| backup.appends_only())
                            .unwrap_or_else(|| vec![(*file).clone()]);
                        for name in names {
                            let copied = match copies.iter().find(|(read, _)| *read == name) {
                                Some((_, copied)) => *copied,
                                None => {
                                    let copied = operand_effect(
                                        builder,
                                        ctx,
                                        model_node,
                                        *index,
                                        &name,
                                        "filesystem.read",
                                        Default::default(),
                                    );
                                    copies.push((name.clone(), copied));
                                    copied
                                }
                            };
                            let kept = operand_effect(
                                builder,
                                ctx,
                                model_node,
                                *index,
                                &backup.name(&name),
                                "filesystem.write",
                                Default::default(),
                            );
                            if let (Some(copied), Some(kept)) = (copied, kept) {
                                builder.transfer_binding(
                                    crate::resource_transfer::TransferBinding::exact(copied, kept),
                                );
                            }
                        }
                    }
                }
                // The edit is written back where a reading edits in place;
                // the edited bytes are known only where every reading edits
                // this file with the same program.
                if readings().any(edits) {
                    let same_edit = primary
                        && unknown.is_empty()
                        && !null_data
                        && !quiet
                        && others
                            .iter()
                            .zip(&programs[1..])
                            .all(|(other, other_program)| {
                                edits(other)
                                    && other_program.scripts == program.scripts
                                    && other.quiet == quiet
                                    && other.null_data == null_data
                            });
                    let content = same_edit
                        .then(|| literal_sed_output(builder, ctx, &program.scripts, file))
                        .flatten();
                    let mut attributes = attrs(&[("in_place", true)]);
                    // Certify where the normal stream goes only when every
                    // viable reading edits this operand and no trace prints it.
                    if options_known {
                        attributes.insert(
                            "in_place_output_only".into(),
                            effinterp_proto::AttrValue::Bool(
                                readings().all(|reading| edits(reading) && !reading.debug),
                            ),
                        );
                    }
                    if let Some(content) = content {
                        attributes.insert(
                            "resulting_content".into(),
                            effinterp_proto::AttrValue::String(content),
                        );
                    }
                    let write = operand_effect(
                        builder,
                        ctx,
                        model_node,
                        *index,
                        file,
                        "filesystem.write",
                        attributes,
                    );
                    if let Some(write) = write
                        && file.as_literal() != Some("-")
                        && let Some((text, spelled)) =
                            readings().zip(&fragments).find_map(|(reading, fragment)| {
                                edits(reading).then_some(fragment.as_ref()).flatten()
                            })
                    {
                        builder.note_written_fragment(write, text, *spelled);
                    }
                }
            }
        }
        // With no file operand, or `-`, the stream sed edits is its standard
        // input, which it takes as program input as it does a file's. An
        // option the model does not read may have named the input instead.
        if !in_place && unknown.is_empty() && operands_read_stdin(files) {
            builder.note_stdin_consumed();
        }
        fs_full_no_spawn(builder);
        if has_modifiers
            && !script.case_insensitive.is_empty()
            && readings().all(|reading| !reading.posix)
        {
            let selection = invocation_locale(builder, ctx, LocaleCategory::CharacterType);
            // Preserve sed's existing environment effects for modifier matching.
            // Other comparisons request locale as fact evidence only.
            if !locale_requested {
                for variable in &selection.observations {
                    observe_environment(builder, ctx.nest, model_node, variable.as_str());
                }
            }
            if readings().all(modifiers_allowed) {
                for &(index, match_kind) in &script.case_insensitive {
                    let argument = arg_node(builder, ctx, index);
                    record_locale_match(builder, match_kind, &selection, &[model_node, argument]);
                }
            }
        }
        if has_case_conversion
            && readings().any(|reading| reading.gnu && modifiers_allowed(reading))
        {
            let selection = invocation_locale(builder, ctx, LocaleCategory::CharacterType);
            for &index in &script.case_conversion {
                let argument = arg_node(builder, ctx, index);
                record_locale_match(
                    builder,
                    "sed_case_conversion",
                    &selection,
                    &[model_node, argument],
                );
            }
        }
        if options_known {
            for &(index, category) in &script.locale_brackets {
                let selection = invocation_locale(builder, ctx, category);
                let argument = arg_node(builder, ctx, index);
                record_locale_match(
                    builder,
                    category.bracket_match_kind(),
                    &selection,
                    &[model_node, argument],
                );
            }
        }
        for (index, command) in &script.commands {
            let arg = arg_node(builder, ctx, *index);
            ctx.nest_subject_with_origin(
                builder,
                Subject::Shell {
                    source: command.clone(),
                    cwd: ctx.cwd.map(str::to_string),
                    context: Default::default(),
                },
                &[model_node, arg],
                (!script_files.is_empty()).then(|| program.spelled.into()),
            );
        }
        if script.runs_input_lines || script.runs_edited_input {
            // The command is the edited line, so its code is the input sed
            // reads: standard input, its file operands, or both.
            let reads_stdin = operands_read_stdin(files);
            if reads_stdin {
                declare_code_input(builder, ctx, model_node, CodeInput::Stdin);
            }
            for read in &file_reads {
                declare_code_input(builder, ctx, model_node, CodeInput::File(*read));
            }
            // Input records run as read are known when they are the literal
            // standard input; standard input has no argv word of its own.
            let stdin_records = (reads_stdin && script.runs_input_lines)
                .then(|| ctx.stdin_literal())
                .flatten();
            if let Some(records) = stdin_records {
                let mut provenance = vec![model_node];
                provenance.extend(ctx.stdin.unwrap().provenance.iter().copied());
                let separator = if null_data { '\0' } else { '\n' };
                for record in records
                    .split(separator)
                    .filter(|record| !record.trim().is_empty())
                {
                    ctx.nest_subject(
                        builder,
                        Subject::Shell {
                            source: record.to_string(),
                            cwd: ctx.cwd.map(str::to_string),
                            context: Default::default(),
                        },
                        &provenance,
                    );
                }
            }
            // Code sed takes from input it cannot read, or after an edit the
            // walk does not compute, stays unknown.
            if script.runs_edited_input || stdin_records.is_none() || !file_reads.is_empty() {
                opaque_source(
                    builder,
                    model_node,
                    "sed executes commands taken from its input lines",
                );
            }
        }
        // A boundary for a non-literal or unparsable script, or one using
        // the commands that write or read other files. An unknown flag may
        // have swallowed a script, so it also keeps the boundary.
        if !unknown.is_empty() || script.unparsed && !program.unread_file {
            builder.boundary(Boundary {
                reason: BoundaryReason::UNPARSED_SCRIPT,
                class: BoundaryClass::Unsupported,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: vec![Domain::new("filesystem"), Domain::new("process")],
                provenance: vec![model_node],
                limit: None,
                detail: Some("sed scripts may write files (w) or execute commands (e)".to_string()),
            });
        }
        unrecognized_arguments_boundary(builder, model_node, &["filesystem"], unknown);
    }
}

fn c_locale(builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) -> bool {
    for variable in ["LC_ALL", "LC_CTYPE", "LC_COLLATE", "LANG"] {
        observe_environment(builder, ctx.nest, model_node, variable);
    }
    ["LC_CTYPE", "LC_COLLATE"].into_iter().all(|category| {
        for variable in ["LC_ALL", category, "LANG"] {
            if ctx.nest.injected_environment_node_for(variable).is_some() {
                return false;
            }
            match ctx.environment_value(variable) {
                Some(ResourceExpr::Literal { value }) if value.is_empty() => {}
                Some(ResourceExpr::Literal { value }) => {
                    return matches!(value.as_str(), "C" | "POSIX");
                }
                None if environment_is_unset(ctx, variable) => {}
                _ => return false,
            }
        }
        true
    })
}

struct SedProgram {
    scripts: Vec<(u32, Option<String>)>,
    spelled: bool,
    unread_file: bool,
}

impl SedProgram {
    fn resolve(
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        model: ProvenanceRef,
        sed: &SedInvocation<'_>,
    ) -> Self {
        let mut spelled = true;
        let mut unread_file = false;
        let mut files = sed.script_files.iter().peekable();
        let scripts = sed
            .scripts
            .iter()
            .enumerate()
            .map(|(position, (index, text))| {
                if let Some((_, path)) = files.next_if(|(arg, _)| arg == index) {
                    match ctx.resolve_program_file(builder, path, model) {
                        Some((mut text, authored)) => {
                            spelled &= authored;
                            // The walker inserts a newline between program parts.
                            if position + 1 < sed.scripts.len() && text.ends_with('\n') {
                                text.pop();
                            }
                            (*index, Some(text))
                        }
                        None => {
                            spelled = false;
                            unread_file = true;
                            (*index, None)
                        }
                    }
                } else {
                    spelled &= ctx.literal_request_argument(builder, *index);
                    (*index, text.clone())
                }
            })
            .collect();
        Self {
            scripts,
            spelled,
            unread_file,
        }
    }

    fn joined(&self) -> Option<String> {
        Some(
            self.scripts
                .iter()
                .map(|(_, text)| text.as_deref())
                .collect::<Option<Vec<_>>>()?
                .join("\n"),
        )
    }
}

fn inserted_fragment(
    sed: &SedInvocation<'_>,
    program: &SedProgram,
    gnu: bool,
) -> Option<(String, bool)> {
    if !sed.in_place
        || sed.files.is_empty()
        || sed.quiet
        || sed.null_data
        || !sed.unknown.is_empty()
    {
        return None;
    }
    Some((sed_inserted_text(&program.joined()?, gnu)?, program.spelled))
}

/// A standalone insert, append or change emits text independently of the
/// input line. Keep the fragment without claiming the rest of the file.
fn sed_inserted_text(script: &str, gnu: bool) -> Option<String> {
    if script.contains('\0') {
        return None;
    }
    fn address(text: &str) -> Option<&str> {
        if let Some(rest) = text.strip_prefix('$') {
            return Some(rest);
        }
        let rest = text.trim_start_matches(|c: char| c.is_ascii_digit());
        let number = text[..text.len() - rest.len()].parse::<u64>().ok()?;
        (number != 0).then_some(rest)
    }

    let script = script.trim_start_matches([' ', '\t']);
    let script = if script.starts_with(|c: char| c.is_ascii_digit() || c == '$') {
        let rest = address(script)?;
        match rest.strip_prefix(',') {
            Some(last) => address(last)?,
            None => rest,
        }
    } else {
        script
    };
    let mut chars = script.trim_start_matches([' ', '\t']).chars();
    if !matches!(chars.next()?, 'a' | 'i' | 'c') {
        return None;
    }
    let text = chars.as_str().trim_start_matches([' ', '\t']);
    let text = match text.strip_prefix("\\\n") {
        Some(text) => text,
        None if gnu => text.strip_prefix('\\').unwrap_or(text),
        None => return None,
    };
    if text.is_empty() {
        return None;
    }
    let mut fragment = String::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' if chars.next_if_eq(&'\n').is_some() => fragment.push('\n'),
            '\\' => return None,
            '\n' if chars.peek().is_none() => break,
            '\n' => return None,
            ch => fragment.push(ch),
        }
    }
    fragment.push('\n');
    Some(fragment)
}

/// A single literal substitution can be applied to observed input without
/// interpreting a sed program. Regex syntax and replacement expansions stay
/// unknown, as do all other commands and flags.
fn literal_sed_output(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    scripts: &[(u32, Option<String>)],
    file: &Word,
) -> Option<String> {
    let [(_, Some(script))] = scripts else {
        return None;
    };
    let substitution = crate::models::literal_substitution::parse(script)?;
    let (namespace, path) = crate::paths::join_source_path(ctx.runtime_cwd, file.as_literal()?)?;
    let crate::nest::SourceResolution::Source { source, .. } =
        ctx.nest.resolve_data_file(builder, &path, namespace)
    else {
        return None;
    };
    let output = substitution.apply(&source, ctx.nest.limits.max_source_bytes);
    if output.is_none() {
        builder.note_saturated("max_source_bytes");
    }
    output
}
