//! The `read` builtin and the lines and fields a `while read` loop binds.

use effinterp_proto::{
    AttrValue, BoundaryClass, BoundaryReason, CoverageLevel, Domain, Effect, Modality, Operation,
    Port, ResourceExpr, ResourceIdentity,
};

use crate::builder::{PlanBuilder, ScriptInterpreter};
use crate::flow::{BindEnd, Descriptor, FlowRef, FlowStage, PortBinding};
use crate::models::StdinValue;
use crate::shell::lex::{RedirKind, Seg, ShellDupTarget, ShellSpan};
use crate::shell::saturation_memos::variable_saturation_key;
use crate::shell::shell_env::ShellEnv;
use crate::shell::{CapturedName, Converted, Shell, parse};
use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};

use super::super::redirection::{descriptor_file_read, descriptor_read_producer, word_descriptor};
use super::super::simple_command::captured_literal_text;
use super::super::word_expansion::field_splitting::effective_ifs;
use super::array_assignment::bind_array_variable;
use super::bind_scalar_variable;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::shell) enum ReadDialect {
    Bash,
    Zsh,
    Unknown,
}

impl From<ScriptInterpreter<'_>> for ReadDialect {
    fn from(shell: ScriptInterpreter<'_>) -> Self {
        match shell {
            ScriptInterpreter::Root | ScriptInterpreter::Program("bash") => Self::Bash,
            ScriptInterpreter::Program("zsh") => Self::Zsh,
            _ => Self::Unknown,
        }
    }
}

impl Shell<'_> {
    /// What `read` reads from `descriptor`: the channel it is, or the file an
    /// earlier redirection opened on it, whose bytes become the variables.
    pub(in crate::shell::eval) fn read_input_producer(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        descriptor: Descriptor,
        span: ShellSpan,
    ) -> Option<FlowRef> {
        if let Some(producer) = descriptor_read_producer(env.redirections.iter(), descriptor) {
            return Some(producer);
        }
        let read = descriptor_file_read(env.redirections.iter(), descriptor)?;
        let node = self.span_node(builder, span);
        let stage = builder.pending_flow_stage(FlowStage {
            execution: None,
            effects: vec![read],
            bindings: vec![PortBinding {
                assurance: effinterp_proto::CausalAssurance::Exact,
                from: BindEnd::Effect(read),
                to: BindEnd::Port(Port::Stdout),
            }],
            provenance: vec![node],
        });
        Some(FlowRef {
            stage: stage as u32,
            port: Port::Stdout,
        })
    }

    /// `read [-flags] [name...]`: writes each named variable (REPLY when no
    /// name is given) with input text. `-p`, `-t`, `-n`, `-N`, `-d`, `-u`,
    /// `-i`, and `-a` consume a value; attached values ride in their token.
    /// A child-scope invocation emits the write effect without updating the
    /// caller's binding. The `-a` target here uses the scalar binding path;
    /// `bind_read_array` handles known fields for `while read -a` iterations.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::shell::eval) fn read_builtin(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        converted: &[Converted],
        stdin: Option<&StdinValue>,
        mut input_producers: Vec<FlowRef>,
        persist: bool,
        conditional: bool,
        cmd: &parse::ShellSimpleCommand,
    ) {
        builder.declare_coverage(Domain::new("environment"), CoverageLevel::Full);
        let dialect = ReadDialect::from(builder.script_interpreter());
        let separated = separate_read_options(converted);
        let converted = separated.as_slice();
        let mut targets = Vec::new();
        // `read -u N` reads the descriptor instead of standard input.
        let mut uses_stdin = true;
        let mut descriptor_input = None;
        // `read -u N` from a channel or file an earlier redirection opened.
        let mut descriptor_producer = None;
        // `-d`, `-n` and `-N` end the input somewhere other than the first
        // newline; any option but `-r` keeps several names from recovering
        // literal fields.
        let mut shaped_input = false;
        let mut other_options = false;
        let mut raw = false;
        let mut i = 1;
        let mut options = true;
        while i < converted.len() {
            let target = &converted[i];
            match target.word.as_literal() {
                Some("--") if options => options = false,
                Some("-r") if options => raw = true,
                // Bash's -e enables Readline. Zsh displays the input
                // without assigning it to any variable.
                Some("-e") if options => match dialect {
                    ReadDialect::Bash => {}
                    ReadDialect::Zsh => return,
                    ReadDialect::Unknown => shaped_input = true,
                },
                Some("-s") if options => {}
                Some(flag)
                    if options
                        && flag.strip_prefix('-').is_some_and(|name| {
                            name.len() == 1 && READ_OPTIONS_WITH_VALUE.contains(name)
                        }) =>
                {
                    other_options = true;
                    shaped_input |= matches!(flag, "-n" | "-N" | "-d");
                    i += 1;
                    let value = converted.get(i);
                    if flag == "-a"
                        && let Some(value) = value
                    {
                        targets.push(value);
                    }
                    if flag == "-u" {
                        let descriptor = value.and_then(|value| word_descriptor(&value.word, env));
                        uses_stdin = descriptor == Some(Descriptor::Number(0));
                        descriptor_input = None;
                        descriptor_producer = None;
                        if let Some(descriptor) = descriptor {
                            if let Some(content) = env.descriptors.get(&descriptor).cloned() {
                                let node = self.span_node(builder, target.span);
                                descriptor_input = Some(StdinValue {
                                    unpacked_from_files: false,
                                    spelled: false,
                                    captured_file: None,
                                    paths: None,
                                    piped: false,
                                    file: None,
                                    word: content,
                                    provenance: vec![node],
                                });
                            }
                            descriptor_producer =
                                self.read_input_producer(builder, env, descriptor, target.span);
                        }
                    }
                    if value.is_none()
                        || flag == "-u"
                            && !uses_stdin
                            && descriptor_input.is_none()
                            && descriptor_producer.is_none()
                        || flag == "-a"
                            && value.is_some_and(|value| value.word.as_literal().is_none())
                    {
                        self.opaque_boundary(
                            builder,
                            BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                            BoundaryClass::Unresolved,
                            "read option changes unresolved input or writes",
                            target.span,
                        );
                    }
                }
                Some(flag) if options && flag.starts_with('-') => {
                    other_options = true;
                    self.opaque_boundary(
                        builder,
                        BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                        BoundaryClass::Unresolved,
                        "unsupported read option",
                        target.span,
                    );
                }
                _ => {
                    if target.word.as_literal().is_none() {
                        self.opaque_boundary(
                            builder,
                            BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                            BoundaryClass::Unresolved,
                            "read variable or option not statically recoverable",
                            target.span,
                        );
                    }
                    targets.push(target);
                }
            }
            i += 1;
        }
        if !uses_stdin {
            input_producers.clear();
        }
        if let Some(producer) = descriptor_producer
            && !input_producers.contains(&producer)
        {
            input_producers.push(producer);
        }
        let stdin = if uses_stdin {
            stdin.or(descriptor_input.as_ref())
        } else {
            descriptor_input.as_ref()
        };
        let input_nodes = stdin
            .map(|stdin| stdin.provenance.clone())
            .unwrap_or_default();
        let reply = targets.is_empty();
        let targets = if reply {
            vec![(Some("REPLY"), converted[0].span)]
        } else {
            targets
                .iter()
                .map(|target| (target.word.as_literal(), target.span))
                .collect()
        };
        let condition = conditional.then(|| builder.current_condition()).flatten();
        let in_loop = condition.as_ref().is_some_and(innermost_is_loop);
        let ifs = read_ifs(env, cmd);
        let ifs = ifs.as_deref();
        // A here-string may hold known substitution output and its appended
        // newline as separate parts. Read those bytes before splitting them.
        let lines = stdin
            .filter(|_| {
                !shaped_input
                    && (dialect == ReadDialect::Bash && reply
                        || ifs.is_some_and(|ifs| !other_options || matches!(ifs, " \t\n" | "")))
            })
            .and_then(|stdin| {
                if let Some(text) = captured_literal_text(&stdin.word) {
                    return Some(text);
                }
                if other_options || in_loop || stdin.piped || env.observes_later_bindings {
                    return None;
                }
                let path = stdin.file.as_ref()?.as_literal()?;
                if !direct_read_file(cmd) {
                    return None;
                }
                let purpose = crate::SourcePurpose::InvocationInput;
                if !self.nest.host_source_readable(builder, path, purpose) {
                    return None;
                }
                match self
                    .nest
                    .resolve_source_file(builder, path, purpose, "shell")
                {
                    crate::nest::SourceResolution::Source { source, .. } => Some(source),
                    _ => None,
                }
            })
            .map(|text| assigned_lines(&text, raw, !in_loop));
        // The condition of a `while read` loop reads one line per iteration,
        // so inside the loop its one variable holds any line of the input.
        let loop_lines = lines
            .as_ref()
            .filter(|_| in_loop && targets.len() == 1)
            .and_then(|lines| {
                lines
                    .iter()
                    .map(|line| {
                        read_fields(line.as_deref()?, 1, ifs, reply, dialect)?
                            .into_iter()
                            .next()
                    })
                    .collect::<Option<Vec<_>>>()
            })
            .map(|mut lines| {
                lines.dedup();
                lines.into_iter().map(Word::literal).collect::<Vec<_>>()
            })
            .filter(|lines| {
                lines.len() > 1 && lines.len() as u64 <= self.nest.limits.max_value_cardinality
            });
        // Later iterations assign lines the first does not show, so a loop
        // whose lines differ and are not all bound above recovers none.
        let line = lines
            .as_ref()
            .filter(|lines| {
                !in_loop || loop_lines.is_some() || lines.iter().all(|line| *line == lines[0])
            })
            .and_then(|lines| lines[0].as_deref());
        let mut fields = line
            .filter(|_| !other_options || targets.len() == 1)
            .and_then(|line| read_fields(line, targets.len(), ifs, reply, dialect))
            .map(Vec::into_iter);
        for (name, span) in targets {
            let line = fields.as_mut().and_then(Iterator::next);
            let mut attributes = Default::default();
            let resource = match name {
                Some(name) => {
                    let Some(resolved) = env.reference_target(name) else {
                        self.opaque_boundary(
                            builder,
                            BoundaryReason::UNRESOLVED_SOURCE,
                            BoundaryClass::Unresolved,
                            "cyclic or unresolved nameref read destination",
                            span,
                        );
                        continue;
                    };
                    let name = resolved.as_str();
                    if persist {
                        let bound = bind_scalar_variable(
                            builder,
                            env,
                            name.to_string(),
                            line.clone(),
                            conditional,
                            false,
                            span,
                            input_nodes.clone(),
                            input_producers.clone(),
                        );
                        if bound
                            && !other_options
                            && loop_lines.is_none()
                            && !env.attributed.contains_key(name)
                            && name.starts_with(crate::shell::lex::is_name_start)
                            && name.chars().all(crate::shell::lex::is_name_char)
                            && let Some(value) = &line
                        {
                            attributes =
                                [("read_value".into(), AttrValue::String(value.clone()))].into();
                        }
                        // A conditional read still precedes every use inside
                        // its own region, where the line it stored is known.
                        let word = match &loop_lines {
                            Some(lines) => Some(Word::new(vec![WordPart::Union(lines.clone())])),
                            None => line.clone().map(Word::literal),
                        };
                        // A line Nah cannot read still gives the name one
                        // value, which the call's later uses of it share, as
                        // an unread assignment or loop binding does.
                        if word.is_none()
                            && bound
                            && !conditional
                            && let Some(entry) = env.vars.get_mut(name)
                            && entry.value.is_none()
                        {
                            entry.word = Some(builder.unread_shell_scalar());
                            entry.word_condition = None;
                            entry.saturation_key = variable_saturation_key(
                                entry.value.as_deref(),
                                &entry.may,
                                entry.word.as_ref(),
                                entry.script_may_set,
                                entry.unresolved_default_override,
                            );
                        }
                        if let Some(word) = word
                            && let Some(condition) = &condition
                            && let Some(entry) = env.vars.get_mut(name)
                            && entry.value.is_none()
                        {
                            entry.word = Some(word);
                            entry.word_condition = Some(condition.clone());
                            let mut hash = blake3::Hasher::new();
                            hash.update(
                                variable_saturation_key(
                                    None,
                                    &entry.may,
                                    entry.word.as_ref(),
                                    entry.script_may_set,
                                    entry.unresolved_default_override,
                                )
                                .as_bytes(),
                            );
                            hash.update(condition.identity_key().as_bytes());
                            entry.saturation_key = hash.finalize();
                        }
                    }
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::EnvironmentVariable {
                            name: name.to_string(),
                        },
                    }
                }
                None => unresolved_resource("environment"),
            };
            let mut provenance = vec![self.span_node(builder, span)];
            provenance.extend(input_nodes.iter().copied());
            builder.effect(Effect {
                request_assurance: effinterp_proto::RequestAssurance::Conservative,
                id: Default::default(),
                operation: Operation::new("environment.write"),
                resource,
                attributes,
                modality: Modality::May,
                realm: effinterp_proto::ExecutionRealm::Host,
                condition: None,
                execution: effinterp_proto::ExecutionNodeRef(0),
                provenance,
            });
        }
    }
}

/// The IFS a `read` command splits and strips with: an `IFS=` prefix
/// assignment's value, which lasts only for this command, or the shell's.
pub(in crate::shell) fn read_ifs(
    env: &ShellEnv,
    cmd: &parse::ShellSimpleCommand,
) -> Option<String> {
    match cmd.assignments.iter().rfind(|a| a.name == "IFS") {
        Some(assignment) if assignment.value.segs.is_empty() => Some(String::new()),
        Some(assignment) => parse::command_name_text(&assignment.value),
        None => effective_ifs(env),
    }
}

/// A direct input opening can use its file's bytes when the other
/// redirects only duplicate standard output or error onto each other.
fn direct_read_file(cmd: &parse::ShellSimpleCommand) -> bool {
    let mut openings = cmd.redirs.iter().filter(|redir| {
        !(redir.kind == RedirKind::Dup
            && redir.named_fd.is_none()
            && matches!(
                redir.fd.zip(redir.dup),
                Some((1 | 2, ShellDupTarget::Fd(1 | 2)))
            ))
    });
    openings.next().is_some_and(|redir| {
        matches!(redir.kind, RedirKind::In | RedirKind::ReadWrite)
            && redir.fd.unwrap_or(0) == 0
            && redir.named_fd.is_none()
            && redir.target.as_ref().is_some_and(|target| {
                !target
                    .segs
                    .iter()
                    .any(|seg| matches!(seg, Seg::ProcSub { .. }))
            })
            && openings.next().is_none()
    })
}

/// The values a `while read` condition `cmd` stores in its `count`
/// variables, or in its `-a` array, from input `text`, for each iteration:
/// each complete line as `read` cuts it, whole into REPLY when `cmd` names
/// no variable, split as `read_fields` splits it among several, or into all
/// its fields for an array. A last line with no newline is stored, but that
/// `read` fails and the loop ends before the body runs for it. `None` where
/// a line is not cut into known text, or several variables or an array
/// split it under another IFS than the default.
pub(in crate::shell) fn read_loop_lines(
    ifs: Option<&str>,
    dialect: ReadDialect,
    raw: bool,
    reply: bool,
    array: bool,
    count: usize,
    text: &str,
) -> Option<Vec<Vec<String>>> {
    let complete = text.rfind('\n').map_or("", |end| &text[..=end]);
    if complete.is_empty() {
        return Some(Vec::new());
    }
    if (array || count > 1) && ifs != Some(" \t\n") {
        return None;
    }
    assigned_lines(complete, raw, false)
        .into_iter()
        .map(|line| {
            let line = line?;
            match array {
                true => Some(
                    line.split([' ', '\t'])
                        .filter(|field| !field.is_empty())
                        .map(str::to_string)
                        .collect(),
                ),
                false => read_fields(&line, count, ifs, reply, dialect),
            }
        })
        .collect()
}

/// The `read` options that take a value (`-a NAME`, `-d DELIM`, `-p
/// PROMPT`, ...): the rest of a clustered word, or the next word. The
/// `read` builtin, `separate_read_options` and a `while read` condition
/// (`read_loop`) parse options by this one set.
pub(in crate::shell) const READ_OPTIONS_WITH_VALUE: &str = "aptnNdui";

/// `read`'s words with each cluster of options, such as `-ra NAME`, taken
/// apart as bash's option parser takes it: one word per option, and the
/// rest of the word after an option that takes a value as that value.
fn separate_read_options(converted: &[Converted]) -> Vec<Converted> {
    let mut separated = Vec::with_capacity(converted.len());
    let mut options = true;
    for (index, word) in converted.iter().enumerate() {
        let cluster = word
            .word
            .as_literal()
            .filter(|text| index > 0 && options && text.starts_with('-') && text.len() > 2)
            .filter(|text| *text != "--");
        options &= word.word.as_literal() != Some("--");
        let Some(cluster) = cluster else {
            separated.push(word.clone());
            continue;
        };
        let with_text = |text: &str| Converted {
            word: Word::literal(text.to_string()),
            raw: text.to_string(),
            ..word.clone()
        };
        for (offset, flag) in cluster.char_indices().skip(1) {
            separated.push(with_text(&format!("-{flag}")));
            if READ_OPTIONS_WITH_VALUE.contains(flag) {
                if offset + 1 < cluster.len() {
                    separated.push(with_text(&cluster[offset + 1..]));
                }
                break;
            }
        }
    }
    separated
}

/// Bind the array `read -a` fills from one line in a loop: its known fields,
/// one element each, named by the word at `span`.
pub(in crate::shell) fn bind_read_array(
    builder: &mut PlanBuilder,
    env: &mut ShellEnv,
    name: String,
    fields: Vec<String>,
    span: ShellSpan,
    max_shell_words: u64,
) {
    let elements = fields
        .into_iter()
        .map(|field| Converted {
            pending_assigns: Vec::new(),
            word: Word::literal(field.clone()),
            raw: field,
            span,
            assign_nodes: Vec::new(),
            alts: Vec::new(),
            unresolved_default_override: false,
            producers: Vec::new(),
            unquoted_substitution: false,
            captured_name: CapturedName::Visible,
            quoted_substitution: false,
            expanded_writes: None,
        })
        .collect();
    bind_array_variable(
        builder,
        env,
        name,
        vec![elements],
        false,
        false,
        max_shell_words,
    );
}

/// `read` takes one field for each early name, then all remaining fields
/// and their separators for the last name. A nonblank IFS separator and
/// the IFS whitespace around it end one field, including an empty field.
fn read_fields(
    line: &str,
    count: usize,
    ifs: Option<&str>,
    reply: bool,
    dialect: ReadDialect,
) -> Option<Vec<String>> {
    // A non-ASCII delimiter can only split ASCII input at an ASCII
    // character. Otherwise its recognition can depend on the locale.
    let usable = |ifs: &str| ifs.is_ascii() || line.is_ascii();
    let bash = || {
        let ifs = if reply { "" } else { ifs? };
        usable(ifs).then(|| bash_read_fields(line, count, ifs))
    };
    let zsh = || {
        let ifs = ifs?;
        if !usable(ifs)
            || ifs
                .as_bytes()
                .windows(2)
                .any(|bytes| bytes[0] == bytes[1] && b" \t\n".contains(&bytes[0]))
        {
            return None;
        }
        Some(zsh_read_fields(line, count, ifs))
    };
    match dialect {
        ReadDialect::Bash => bash(),
        ReadDialect::Zsh => zsh(),
        ReadDialect::Unknown => {
            let fields = bash()?;
            (fields == zsh()?).then_some(fields)
        }
    }
}

fn bash_read_fields(line: &str, count: usize, ifs: &str) -> Vec<String> {
    let blank = |ch: char| matches!(ch, ' ' | '\t' | '\n') && ifs.contains(ch);
    let next = |text: &str| {
        let end = text.find(|ch| ifs.contains(ch)).unwrap_or(text.len());
        let after = &text[end..];
        let tail = after.trim_start_matches(blank);
        let tail = match tail.chars().next() {
            Some(ch) if ifs.contains(ch) => tail[ch.len_utf8()..].trim_start_matches(blank),
            _ => tail,
        };
        (end, text.len() - tail.len())
    };
    let mut fields = Vec::with_capacity(count);
    let mut rest = line.trim_start_matches(blank);
    for _ in 1..count {
        let (end, next) = next(rest);
        fields.push(rest[..end].to_owned());
        rest = &rest[next..];
    }
    let (end, next) = next(rest);
    fields.push(
        if next == rest.len() {
            &rest[..end]
        } else {
            rest.trim_end_matches(blank)
        }
        .to_owned(),
    );
    fields
}

/// zsh retains trailing nonblank separators for the last name. A
/// nonblank separator immediately after a run of IFS whitespace belongs
/// to that run, unless the previous field already ended on a nonblank.
fn zsh_read_fields(line: &str, count: usize, ifs: &str) -> Vec<String> {
    let blank = |ch: char| matches!(ch, ' ' | '\t' | '\n') && ifs.contains(ch);
    let mut fields = Vec::with_capacity(count);
    let mut rest = line;
    let mut nonblank_separator = true;
    for index in 1..=count {
        rest = rest.trim_start_matches(blank);
        if !nonblank_separator && let Some(ch) = rest.chars().next().filter(|&ch| ifs.contains(ch))
        {
            rest = rest[ch.len_utf8()..].trim_start_matches(blank);
        }
        if index == count {
            fields.push(rest.trim_end_matches(blank).to_owned());
            break;
        }
        let end = rest.find(|ch| ifs.contains(ch)).unwrap_or(rest.len());
        fields.push(rest[..end].to_owned());
        if let Some(separator) = rest[end..].chars().next() {
            rest = &rest[end + separator.len_utf8()..];
            nonblank_separator = !blank(separator);
        } else {
            rest = "";
        }
    }
    fields
}

/// Logical lines of a literal input. Without `-r` an unescaped backslash
/// before a newline continues the line. Other escapes and NUL bytes leave
/// the line unresolved.
fn assigned_lines(text: &str, raw: bool, first_only: bool) -> Vec<Option<String>> {
    let mut lines: Vec<String> = Vec::new();
    let mut continued = false;
    for line in text.strip_suffix('\n').unwrap_or(text).split('\n') {
        if continued && let Some(last) = lines.last_mut() {
            last.push_str(line);
        } else {
            lines.push(line.to_string());
        }
        let trailing = line.chars().rev().take_while(|c| *c == '\\').count();
        continued = !raw && trailing % 2 == 1;
        if continued && let Some(last) = lines.last_mut() {
            last.pop();
        }
        if first_only && !continued {
            break;
        }
    }
    lines
        .into_iter()
        .map(|line| (!line.contains('\0') && (raw || !line.contains('\\'))).then_some(line))
        .collect()
}

/// Whether the region a condition most narrowly names is a loop.
fn innermost_is_loop(condition: &effinterp_proto::Condition) -> bool {
    match condition {
        effinterp_proto::Condition::Atom { atom } => {
            atom.origin.kind == effinterp_proto::ConditionKind::Loop
        }
        effinterp_proto::Condition::All { conditions } => {
            conditions.last().is_some_and(innermost_is_loop)
        }
        _ => false,
    }
}
