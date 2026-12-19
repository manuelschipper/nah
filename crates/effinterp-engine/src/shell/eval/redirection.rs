//! Shell redirection: how a command's redirects open, duplicate and close file
//! descriptors, which files and sockets they reach, and the literal output a
//! redirect is predicted to write.

use crate::program_roles::{ProgramCapability, shell_has_capability};
use std::collections::{BTreeMap, HashMap};

use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, CoverageLevel, Domain, Effect,
    ExecutionNodeRef, Modality, ObservationOutcome, Operation, PathKind, Port, ProvenanceKind,
    ResourceExpr, ResourceIdentity,
};

use crate::builder::{PlanBuilder, ScriptInterpreter, WrittenSource};
use crate::flow::{Descriptor, FlowRef};
use crate::models::StdinValue;
use crate::shell::lex::{RedirKind, Seg, ShellDupTarget, ShellSpan, WordTok};
use crate::shell::parse::ShellSimpleCommand;
use crate::shell::saturation_memos::variable_saturation_key;
use crate::shell::shell_env::{ShellEnv, VarEntry};
use crate::shell::{Converted, Redirects, Shell, build_redirections, parse};
use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};

use super::command_substitution::spelled_text;
use super::literal_output;
use super::variable_binding::bind_scalar_variable;
use super::word_expansion::pathname_expansion::dotglob_patterns;

/// Parameter name an allocated descriptor keeps while it flows through a
/// variable. It stands for one descriptor number the shell chose.
pub(super) const DESCRIPTOR_PARAMETER: &str = "shell_fd_";

pub(super) fn descriptor_word(descriptor: Descriptor) -> Word {
    match descriptor {
        Descriptor::Number(number) => Word::literal(number.to_string()),
        Descriptor::Allocated(node) => Word::new(vec![WordPart::Value(ResourceExpr::Parameter {
            name: format!("{DESCRIPTOR_PARAMETER}{}", node.0),
        })]),
    }
}

/// The shell descriptor a path word names: `/dev/fd/N`, `/dev/stdin` and
/// their per-process spellings, as `crate::process_paths::named_descriptor`
/// reads them. `proc_filesystem` says the host has `/proc`; there
/// `/proc/self/cwd` is the directory the opening command runs in, the
/// shell's own when the shell knows it exactly.
pub(in crate::shell) fn descriptor_path(
    word: &Word,
    env: &ShellEnv,
    proc_filesystem: bool,
) -> Option<Descriptor> {
    let (number, rest) = spelled_descriptor_number(word, env, proc_filesystem)?;
    let mut parts = Vec::new();
    if !number.is_empty() {
        parts.push(WordPart::Literal(number));
    }
    parts.extend(rest.iter().cloned());
    word_descriptor(&Word::new(parts), env)
}

/// Whether a path word is spelled as a descriptor of its opener, even one
/// whose number the shell cannot read (`/dev/fd/$fd`), as
/// [`descriptor_path`] reads the spelling.
pub(in crate::shell) fn spells_descriptor_path(
    word: &Word,
    env: &ShellEnv,
    proc_filesystem: bool,
) -> bool {
    spelled_descriptor_number(word, env, proc_filesystem).is_some()
}

/// The text of the descriptor number a path word's literal start spells,
/// and the parts of the word after it.
fn spelled_descriptor_number<'a>(
    word: &'a Word,
    env: &ShellEnv,
    proc_filesystem: bool,
) -> Option<(String, &'a [WordPart])> {
    let [WordPart::Literal(prefix), rest @ ..] = word.parts.as_slice() else {
        return None;
    };
    let cwd = match &env.cwd_resource {
        Some(ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path: cwd },
        }) if !cwd.starts_with("/proc/") => Some(cwd.as_str()),
        _ => None,
    };
    let number = crate::process_paths::named_descriptor(prefix, cwd, proc_filesystem)?;
    Some((number, rest))
}

/// Whether segment `at` of `/proc/$$/fd/N`, `/proc/$BASHPID/cwd`, and the
/// like names the shell's own process, so the path is `/proc/self/...` for
/// the command it runs: that command inherits the shell's descriptor table,
/// working directory and root. Other `/proc/PID` entries (`environ`, `exe`,
/// `cmdline`) differ between the shell and its command, so only these three
/// stay aliased.
/// A command's own redirections change only its descriptor table, so its
/// `/proc/$$/fd/N` stays the shell's descriptor and is left unresolved when
/// one of them may redirect N.
pub(super) fn names_own_process_entry(tok: &WordTok, at: usize, env: &ShellEnv) -> bool {
    let own = match &tok.segs[at] {
        Seg::ShellPid => env.pid_is_own,
        // An unset BASHPID is an ordinary name. A script binding is refused
        // as well, although bash ignores assignments to BASHPID.
        Seg::Env { name, .. } => {
            name == "BASHPID" && !env.vars.contains_key(name) && !env.unset.contains(name)
        }
        _ => false,
    };
    own && at == 1
        && matches!(&tok.segs[0], Seg::Literal { text, .. } if text == "/proc/")
        && matches!(tok.segs.get(2), Some(Seg::Literal { text, .. })
        if ["/fd", "/cwd", "/root"].iter().any(|entry| {
            text.strip_prefix(entry).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
                && !(*entry == "/fd" && redirects_named_descriptor(tok, env))
        }))
}

/// The absolute path a `< FILE` redirection opens: the shell opens it in its
/// own cwd before the command runs, so a wrapper that changes the command's
/// cwd (`env -C dir`) does not move it. Unknown unless both the target and
/// that cwd are concrete.
pub(in crate::shell) fn redirected_file(
    target: Option<&WordTok>,
    cwd: Option<ResourceExpr>,
) -> Box<Word> {
    let path = target.and_then(static_path_text).and_then(|text| {
        match crate::paths::resolve_fs_word_with_cwd(&Word::literal(text), cwd) {
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } => Some(path),
            _ => None,
        }
    });
    Box::new(path.map_or_else(|| Word::new(vec![WordPart::Unknown]), Word::literal))
}

/// A redirection target spelled only from text that no expansion changes:
/// quoted text, or unquoted text without a glob, brace or tilde.
pub(super) fn static_path_text(w: &WordTok) -> Option<String> {
    crate::shell::fixed_literal_word_text(w, crate::shell::WordExpansions::COMMAND_WORD)
        .filter(|text| !text.is_empty())
}

/// The descriptors a command's redirections change: each redirected number,
/// or `None` for a `{name}` descriptor.
pub(super) fn redirected_descriptors(redirs: &[parse::ShellRedirection]) -> Vec<Option<u32>> {
    let mut descriptors = Vec::new();
    for redir in redirs {
        if redir.named_fd.is_some() {
            descriptors.push(None);
            continue;
        }
        let default = match redir.kind {
            RedirKind::Out | RedirKind::Append => 1,
            _ => 0,
        };
        descriptors.push(Some(redir.fd.unwrap_or(default)));
        if redir.both {
            descriptors.push(Some(2));
        }
        // `N<&M-` moves M, closing it.
        if let Some(ShellDupTarget::Move(moved)) = redir.dup {
            descriptors.push(Some(moved));
        }
    }
    descriptors
}

/// Whether the command's redirections may change the descriptor that
/// `/proc/$$/fd/N` in `tok` names.
fn redirects_named_descriptor(tok: &WordTok, env: &ShellEnv) -> bool {
    let redirects = &env.command_redirects;
    if redirects.is_empty() {
        return false;
    }
    let named = match (&tok.segs[2], tok.segs.get(3)) {
        (Seg::Literal { text, .. }, _) if text.len() > "/fd/".len() => text["/fd/".len()..]
            .split('/')
            .next()
            .filter(|number| number.chars().all(|character| character.is_ascii_digit()))
            .and_then(|number| number.parse().ok())
            .map(Descriptor::Number),
        (Seg::Literal { text, .. }, Some(Seg::Env { name, .. })) if text == "/fd/" => env
            .vars
            .get(name)
            .and_then(|entry| entry.word.as_ref())
            .and_then(|word| word_descriptor(word, env)),
        _ => None,
    };
    match named {
        Some(Descriptor::Number(number)) => redirects
            .iter()
            .any(|redirect| redirect.is_none_or(|fd| fd == number)),
        // The shell allocates a descriptor from 10 up, among those not open.
        Some(Descriptor::Allocated(_)) => redirects
            .iter()
            .any(|redirect| redirect.is_none_or(|fd| fd >= 10)),
        None => true,
    }
}

pub(super) fn word_descriptor(word: &Word, env: &ShellEnv) -> Option<Descriptor> {
    match word.parts.as_slice() {
        [WordPart::Value(_)] => env
            .descriptor_values
            .iter()
            .find_map(|(value, descriptor)| (value == word).then_some(*descriptor)),
        _ => {
            let value = word.as_literal()?;
            (!value.is_empty() && value.chars().all(|character| character.is_ascii_digit()))
                .then(|| value.parse().ok().map(Descriptor::Number))
                .flatten()
        }
    }
}

fn word_descriptors(word: &Word, env: &ShellEnv) -> Vec<Descriptor> {
    let mut descriptors: Vec<Descriptor> = match word.parts.as_slice() {
        [WordPart::Union(alternatives)] => alternatives
            .iter()
            .flat_map(|alternative| word_descriptors(alternative, env))
            .collect(),
        _ => word_descriptor(word, env).into_iter().collect(),
    };
    descriptors.sort_unstable();
    descriptors.dedup();
    descriptors
}

pub(in crate::shell) fn descriptor_read_producer<'a>(
    redirections: impl DoubleEndedIterator<Item = &'a crate::flow::Redirection>,
    mut descriptor: Descriptor,
) -> Option<FlowRef> {
    for redirection in redirections.rev() {
        if redirection.fd != descriptor {
            continue;
        }
        match (&redirection.role, &redirection.dup) {
            (
                crate::flow::RedirRole::Channel {
                    stage, read: true, ..
                },
                _,
            ) => {
                return Some(FlowRef {
                    stage: *stage,
                    port: Port::Stdout,
                });
            }
            (crate::flow::RedirRole::Dup, Some(crate::flow::DupTarget::Fd(source))) => {
                descriptor = *source;
            }
            (crate::flow::RedirRole::Inherited(source), _) => descriptor = *source,
            _ => return None,
        }
    }
    None
}

/// The file read that opened `descriptor` for input, such as the `.git/config`
/// read of `exec 3<.git/config`, when the descriptor still reads that file.
pub(super) fn descriptor_file_read<'a>(
    redirections: impl DoubleEndedIterator<Item = &'a crate::flow::Redirection>,
    mut descriptor: Descriptor,
) -> Option<u32> {
    for redirection in redirections.rev() {
        if redirection.fd != descriptor {
            continue;
        }
        match (&redirection.role, &redirection.dup) {
            (crate::flow::RedirRole::In | crate::flow::RedirRole::ReadWrite, _) => {
                return redirection.read_effect;
            }
            (crate::flow::RedirRole::Dup, Some(crate::flow::DupTarget::Fd(source))) => {
                descriptor = *source;
            }
            (crate::flow::RedirRole::Inherited(source), _) => descriptor = *source,
            _ => return None,
        }
    }
    None
}

fn socket_target(
    builder: &PlanBuilder,
    execution: Option<ExecutionNodeRef>,
    word: &Word,
    source: &WordTok,
) -> Option<(ResourceExpr, BTreeMap<String, AttrValue>, bool)> {
    // The shell interpreting this script opens a redirection before it runs
    // the command, so `sh -i >&/dev/tcp/…` in a bash script is bash's socket
    // and `dash -c 'bash </dev/tcp/…'` is dash's missing file.
    match builder.script_interpreter() {
        // A shell Nah cannot name may be bash, which opens the socket; one
        // without the device fails the open and runs nothing, so the
        // redirection is a possible socket (its effects are `May`). A named
        // `sh` is one of them: bash on macOS and several Linux
        // distributions, dash or ash on others. Only a shell named as one
        // without the device skips it.
        ScriptInterpreter::Root
        | ScriptInterpreter::Program("sh")
        | ScriptInterpreter::Unresolved => {}
        ScriptInterpreter::Program(shell)
            if shell_has_capability(shell, ProgramCapability::SocketRedirection) => {}
        ScriptInterpreter::Program(shell)
            if shell_has_capability(shell, ProgramCapability::NoSocketRedirection) =>
        {
            return None;
        }
        // A program such as tmux, or a nesting with no interpreter evidence,
        // hands the script to a shell Nah cannot name, so only a redirected
        // command that is itself bash reads as a socket.
        ScriptInterpreter::Program(_) | ScriptInterpreter::Unknown => {
            let command = execution.and_then(|execution| {
                (0..builder.effects_len()).rev().find_map(|index| {
                    (builder.effect_execution(index) == Some(execution)
                        && builder.effect_operation(index) == Some("process.exec"))
                    .then(|| builder.effect_execution_command(index))
                    .flatten()
                })
            });
            if !command.is_some_and(|shell| {
                shell_has_capability(shell, ProgramCapability::SocketRedirection)
            }) {
                return None;
            }
        }
    }
    let source_protocol = source.segs.first().and_then(|segment| match segment {
        Seg::Literal { text, .. } if text.starts_with("/dev/tcp/") => Some("tcp"),
        Seg::Literal { text, .. } if text.starts_with("/dev/udp/") => Some("udp"),
        _ => None,
    });
    let source_is_dynamic = source
        .segs
        .iter()
        .any(|segment| !matches!(segment, Seg::Literal { .. }));
    let protocol = match word.as_literal() {
        Some(text) => {
            let Some((protocol, endpoint)) = text
                .strip_prefix("/dev/tcp/")
                .map(|endpoint| ("tcp", endpoint))
                .or_else(|| {
                    text.strip_prefix("/dev/udp/")
                        .map(|endpoint| ("udp", endpoint))
                })
            else {
                return source_is_dynamic
                    .then_some(source_protocol?)
                    .map(|protocol| unresolved_socket(protocol, true));
            };
            let mut parts = endpoint.split('/');
            let host = parts.next().unwrap_or_default();
            let service = parts.next().unwrap_or_default();
            if host.is_empty() || service.is_empty() || parts.next().is_some() {
                return source_is_dynamic
                    .then(|| unresolved_socket(source_protocol.unwrap_or(protocol), true));
            }
            let port = service.parse::<u16>().ok();
            let mut attributes = BTreeMap::from([(
                "protocol".to_string(),
                AttrValue::String(protocol.to_string()),
            )]);
            if port.is_none() {
                attributes.insert(
                    "service".to_string(),
                    AttrValue::String(service.to_string()),
                );
            }
            return Some((
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::NetworkEndpoint {
                        host: host.to_string(),
                        scheme: None,
                        port,
                        path: None,
                    },
                },
                attributes,
                false,
            ));
        }
        None => match word.parts.first() {
            Some(WordPart::Literal(text)) if text.starts_with("/dev/tcp/") => "tcp",
            Some(WordPart::Literal(text)) if text.starts_with("/dev/udp/") => "udp",
            _ => return None,
        },
    };
    Some(unresolved_socket(protocol, source_is_dynamic))
}

fn unresolved_socket(
    protocol: &str,
    dynamic: bool,
) -> (ResourceExpr, BTreeMap<String, AttrValue>, bool) {
    (
        unresolved_resource("network"),
        BTreeMap::from([(
            "protocol".to_string(),
            AttrValue::String(protocol.to_string()),
        )]),
        dynamic,
    )
}

/// Whether the subject spells out every byte a literal `echo`, `printf` or
/// `cat` prints: `cmd` is the subject's own text (`Shell::spells_subject`),
/// every word that ran is the command's own word unchanged by expansion, so
/// no variable, alias or substitution supplied a byte, and `cat`'s stdin is
/// spelled too.
pub(super) fn spelled_output(
    spells_subject: bool,
    cmd: &ShellSimpleCommand,
    name: Option<&str>,
    converted: &[Converted],
    stdin: Option<&StdinValue>,
) -> bool {
    // Each word is one the subject spells; a word missing is an option the
    // command is read without (`exec::rejected_words`).
    let read = |token: &WordTok| converted.iter().any(|word| word.span == token.span);
    spells_subject
        && converted.iter().all(|word| {
            cmd.words.iter().any(|token| {
                token.span == word.span
                    && spelled_text(token)
                        .is_some_and(|text| word.word.as_literal() == Some(text.as_str()))
            })
        })
        && cmd.words.iter().filter(|token| read(token)).count() == converted.len()
        && cmd
            .words
            .iter()
            .filter(|token| !read(token))
            .all(|token| spelled_text(token).is_some_and(|text| text.starts_with('-')))
        && match name.map(|name| literal_output::system_twin(name).unwrap_or(name)) {
            Some("echo" | "printf") => true,
            Some("cat") => stdin.is_some_and(|stdin| stdin.spelled),
            _ => false,
        }
}

/// Record the exact file content written by a literal `echo`, `printf`, or
/// heredoc-fed `cat` whose only redirection sends stdout to one file. A
/// script written this way and executed later is analyzed from these bytes;
/// `spelled` is its `spelled_output`.
#[allow(clippy::too_many_arguments)]
pub(super) fn predict_redirected_output(
    builder: &mut PlanBuilder,
    nest: &crate::nest::Nest<'_>,
    env: &ShellEnv,
    cmd: &ShellSimpleCommand,
    name: Option<&str>,
    converted: &[Converted],
    stdin: Option<&StdinValue>,
    redirections: &[crate::flow::Redirection],
    spelled: bool,
) {
    let [(redir, flow)] = cmd
        .redirs
        .iter()
        .zip(redirections)
        .filter(|(redir, _)| redir.kind != RedirKind::HereDoc)
        .collect::<Vec<_>>()[..]
    else {
        return;
    };
    if !matches!(redir.kind, RedirKind::Out | RedirKind::Append)
        || redir.fd.is_some_and(|fd| fd != 1)
        || redir.named_fd.is_some()
        || redir.both
        || flow.read_effect.is_some()
        || flow.write_effect.is_none()
    {
        return;
    }
    let slots = flow.writes(builder).collect::<Vec<_>>();
    // jq object literals and plain member assignments establish JSON members,
    // without claiming exact output bytes or any unobserved input members.
    if name == Some("jq")
        && redir.kind == RedirKind::Out
        && let Some(fields) = jq_written_fields(builder, nest, env, converted, stdin)
    {
        for &slot in &slots {
            builder.predict_written_json_fields(slot, &fields);
        }
    }
    if redir.kind == RedirKind::Out
        && (!env.noclobber || redir.force)
        && converted.get(1..).is_some_and(|arguments| arguments.iter().any(|arg| {
            arg.word.parts.iter().any(|part| {
                matches!(part, WordPart::Value(value) if value.background_launch().is_some())
            })
        }))
        && env.redirections.is_empty()
        && name.is_some_and(|name| !env.may_redefine(name))
        && let Some(output) = literal_output::render_pid_words(
            name,
            &converted[1..].iter().map(|arg| &arg.word).collect::<Vec<_>>(),
            nest.limits.max_source_bytes,
        )
        && let [WordPart::Value(value), tail @ ..] = output.parts.as_slice()
        && matches!(tail, [] | [WordPart::Literal(_) ])
        && tail.iter().all(|part| matches!(part, WordPart::Literal(text) if !text.is_empty() && text.bytes().all(|byte| byte == b'\n')))
        && let Some(launch) = value.background_launch()
    {
        let newlines = match tail {
            [WordPart::Literal(text)] => text.len(),
            _ => 0,
        };
        for &slot in &slots {
            if !redirect_targets_nonfile(builder, slot) {
                builder.predict_written_pid(slot, launch, newlines);
            }
        }
    }
    // A file holding NUL bytes is not predicted shell source.
    let Some(content) = literal_output(name, converted, stdin, nest.limits.max_source_bytes)
        .filter(|content| !content.contains('\0'))
    else {
        return;
    };
    for slot in slots {
        builder.predict_written_content(
            slot,
            content.as_bytes(),
            redir.kind == RedirKind::Append,
            spelled,
            |resource, path| nest.source_mutation_may_alias(resource, path),
        );
    }
}

/// A PID file needs a destination that can retain regular file contents.
fn redirect_targets_nonfile(builder: &PlanBuilder, slot: u32) -> bool {
    let Some(ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    }) = builder
        .effect_at(slot as usize)
        .filter(|effect| effect.realm.is_host())
        .map(|effect| &effect.resource)
    else {
        return false;
    };
    let ObservationOutcome::Path(fact) = builder.budget().observe_path(path) else {
        return false;
    };
    let kind = fact
        .followed
        .known()
        .and_then(|target| target.kind.known())
        .copied()
        .unwrap_or(fact.kind);
    matches!(kind, PathKind::Directory | PathKind::Fifo | PathKind::Other)
}

/// Mark the one file a command's stdout is redirected to when what the
/// command prints is a compressed or archived stream spelled in code the
/// request supplies (`crate::embedded_archive`): `printf` of an escaped
/// format or of `%b` and an escaped argument, `echo -e`, or `base64 -d`,
/// `openssl base64 -d` and `xxd -r -p` of a literal here-document,
/// here-string or echoed text. `authored` says the command's own text is
/// the request's, as the root shell, an `eval` or a `sh -c` of request text
/// is. The printed text must also be spelled in the request's own text
/// (`request`), so a value a sourced project file assigned is not marked:
/// its span carries no scope that would tell it from the request's.
#[allow(clippy::too_many_arguments)]
pub(super) fn mark_embedded_output(
    builder: &mut PlanBuilder,
    nest: &crate::nest::Nest<'_>,
    cmd: &ShellSimpleCommand,
    name: Option<&str>,
    converted: &[Converted],
    stdin: Option<&StdinValue>,
    redirections: &[crate::flow::Redirection],
    authored: bool,
) {
    if !authored {
        return;
    }
    let [(redir, flow)] = cmd
        .redirs
        .iter()
        .zip(redirections)
        .filter(|(redir, _)| !matches!(redir.kind, RedirKind::HereDoc | RedirKind::HereString))
        .collect::<Vec<_>>()[..]
    else {
        return;
    };
    if !matches!(redir.kind, RedirKind::Out | RedirKind::Append)
        || redir.fd.is_some_and(|fd| fd != 1)
        || redir.named_fd.is_some()
        || redir.both
        || flow.read_effect.is_some()
        || flow.write_effect.is_none()
    {
        return;
    }
    let spelled = |text: &str| {
        nest.subject_source
            .is_some_and(|request| request.contains(text.trim_end_matches('\n')))
    };
    let words = converted
        .iter()
        .skip(1)
        .map(|word| word.word.as_literal().filter(|text| spelled(text)))
        .collect::<Option<Vec<_>>>();
    let literal_stdin = || {
        stdin
            .filter(|stdin| stdin.file.is_none() && stdin.captured_file.is_none())
            .and_then(|stdin| stdin.word.as_literal())
            .filter(|text| spelled(text))
    };
    let base64 = |text: &str| crate::embedded_archive::decode_base64(text.as_bytes(), false);
    let name = name.map(|name| literal_output::system_twin(name).unwrap_or(name));
    let bytes = match (name, words.as_deref()) {
        (Some("printf"), Some([format])) => escaped_bytes(format, Escapes::Printf),
        (Some("printf"), Some(["%b", text])) => escaped_bytes(text, Escapes::Echo),
        (Some("echo"), Some(["-e" | "-ne" | "-en", text])) => escaped_bytes(text, Escapes::Echo),
        (Some("base64"), Some(["-d" | "-D" | "--decode"])) => literal_stdin().and_then(base64),
        (Some("openssl"), Some([command, options @ ..]))
            if openssl_base64_decode(command, options) =>
        {
            literal_stdin().and_then(base64)
        }
        (
            Some("xxd"),
            Some(["-r", "-p"] | ["-p", "-r"] | ["-rp"] | ["-pr"] | ["-r", "-ps"] | ["-ps", "-r"]),
        ) => literal_stdin().and_then(|text| crate::embedded_archive::decode_hex(text.as_bytes())),
        _ => None,
    };
    if let Some(bytes) = bytes.as_deref() {
        let slots = flow.writes(builder).collect::<Vec<_>>();
        let format = crate::embedded_archive::format(bytes);
        for slot in slots {
            if let Some(format) = format {
                builder.set_effect_string_attribute(
                    slot as usize,
                    crate::embedded_archive::ATTRIBUTE,
                    format,
                );
            }
            if redir.kind == RedirKind::Out {
                crate::embedded_archive::retain_write(builder, nest, slot as usize, bytes);
            }
        }
    }
}

/// `openssl base64 -d` or `openssl enc -base64 -d` (also `-a`), with `-A`
/// for single-line input allowed among the options.
fn openssl_base64_decode(command: &str, options: &[&str]) -> bool {
    let allowed: &[&str] = match command {
        "base64" => &["-d", "-A"],
        "enc"
            if options
                .iter()
                .any(|option| matches!(*option, "-base64" | "-a")) =>
        {
            &["-d", "-A", "-a", "-base64"]
        }
        _ => return false,
    };
    options.contains(&"-d") && options.iter().all(|option| allowed.contains(option))
}

/// Which backslash escapes a command decodes, as Bash's builtins do.
#[derive(Clone, Copy, PartialEq)]
enum Escapes {
    /// A `printf` format: octal `\NNN` of one to three digits, and `%%`.
    Printf,
    /// `echo -e` and printf's `%b` argument: octal only as `\0NNN`, and
    /// `\c` ends the output; a bare `\NNN` stays as written.
    Echo,
}

/// The bytes `text` prints under `escapes`, including `\xHH`; an escape
/// the command does not know stays as written. `None` for a `printf`
/// conversion other than `%%`, or a Unicode escape.
fn escaped_bytes(text: &str, escapes: Escapes) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let [first, tail @ ..] = rest {
        rest = tail;
        match first {
            b'%' if escapes == Escapes::Printf => match rest {
                [b'%', tail @ ..] => {
                    bytes.push(b'%');
                    rest = tail;
                }
                _ => return None,
            },
            b'\\' => {
                let (radix, max) = match (rest, escapes) {
                    ([b'x', tail @ ..], _) => {
                        rest = tail;
                        (16, 2)
                    }
                    ([b'0', tail @ ..], Escapes::Echo) => {
                        rest = tail;
                        (8, 3)
                    }
                    ([b'0'..=b'7', ..], Escapes::Printf) => (8, 3),
                    ([b'c', ..], Escapes::Echo) => break,
                    ([b'u' | b'U', ..], _) => return None,
                    ([escape, tail @ ..], _) => {
                        rest = tail;
                        match escape {
                            b'n' => bytes.push(b'\n'),
                            b't' => bytes.push(b'\t'),
                            b'r' => bytes.push(b'\r'),
                            b'a' => bytes.push(0x07),
                            b'b' => bytes.push(0x08),
                            b'e' | b'E' => bytes.push(0x1b),
                            b'f' => bytes.push(0x0c),
                            b'v' => bytes.push(0x0b),
                            b'\\' => bytes.push(b'\\'),
                            b'"' | b'\'' | b'?' if escapes == Escapes::Printf => {
                                bytes.push(*escape)
                            }
                            _ => bytes.extend([b'\\', *escape]),
                        }
                        continue;
                    }
                    ([], _) => {
                        bytes.push(b'\\');
                        continue;
                    }
                };
                let digits = rest
                    .iter()
                    .take(max)
                    .take_while(|digit| char::from(**digit).is_digit(radix))
                    .count();
                if digits == 0 && radix == 16 {
                    bytes.extend(b"\\x");
                    continue;
                }
                let value = std::str::from_utf8(&rest[..digits])
                    .ok()
                    .and_then(|digits| u32::from_str_radix(digits, radix).ok())
                    .unwrap_or(0);
                bytes.push(u8::try_from(value).ok()?);
                rest = &rest[digits..];
            }
            byte => bytes.push(*byte),
        }
    }
    Some(bytes)
}

/// Constant members of jq's object output, including a right-hand object
/// merge. Bare object keys are jq syntax; every value must still be JSON.
fn jq_written_fields(
    builder: &PlanBuilder,
    nest: &crate::nest::Nest<'_>,
    env: &ShellEnv,
    converted: &[Converted],
    stdin: Option<&StdinValue>,
) -> Option<String> {
    let mut args = converted.get(1..)?;
    let mut null_input = false;
    let mut output_options = false;
    while let Some(option) = args
        .first()?
        .word
        .as_literal()
        .filter(|arg| arg.starts_with('-'))
    {
        match option {
            "--" => {
                args = &args[1..];
                break;
            }
            "-n" | "--null-input" => null_input = true,
            "--compact-output" | "--sort-keys" | "--monochrome-output" | "--exit-status" => {
                output_options = true
            }
            option
                if option.starts_with('-')
                    && !option.starts_with("--")
                    && option[1..]
                        .chars()
                        .all(|flag| matches!(flag, 'c' | 'S' | 'M' | 'e' | 'n')) =>
            {
                null_input |= option.contains('n');
                output_options = true;
            }
            _ => return None,
        }
        args = &args[1..];
    }
    let [filter, inputs @ ..] = args else {
        return None;
    };
    if inputs.len() > 1 {
        return None;
    }
    let filter = filter.word.as_literal()?.trim();
    let assignment = filter
        .strip_prefix('.')
        .and_then(|text| text.split_once('='))
        .filter(|(field, _)| {
            let field = field.strip_suffix('|').unwrap_or(field).trim();
            !field.is_empty()
                && field
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        });
    let update = assignment.is_some_and(|(field, _)| field.ends_with('|'));
    let multiplication = filter
        .strip_prefix('.')
        .is_some_and(|tail| tail.trim_start().starts_with('*'));
    let object = if let Some((field, value)) = assignment {
        let value: serde_json::Value = serde_json::from_str(value).ok()?;
        serde_json::json!({field.strip_suffix('|').unwrap_or(field).trim(): value}).to_string()
    } else {
        filter
            .strip_prefix('.')
            .map_or(Some(filter), |tail| {
                tail.trim_start()
                    .strip_prefix(['+', '*'])
                    .map(str::trim_start)
            })?
            .to_string()
    };
    let mut json = String::with_capacity(object.len());
    let mut chars = object.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            json.push(ch);
            while let Some(ch) = chars.next() {
                json.push(ch);
                if ch == '\\' {
                    json.push(chars.next()?);
                } else if ch == '"' {
                    break;
                }
            }
        } else if ch.is_ascii_alphabetic() || ch == '_' {
            let mut name = String::from(ch);
            while chars
                .peek()
                .is_some_and(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
            {
                name.push(chars.next()?);
            }
            let mut spaces = String::new();
            while chars.peek().is_some_and(|ch| ch.is_whitespace()) {
                spaces.push(chars.next()?);
            }
            if chars.peek() == Some(&':') {
                json.push_str(&serde_json::to_string(&name).ok()?);
            } else {
                json.push_str(&name);
            }
            json.push_str(&spaces);
        } else {
            json.push(ch);
        }
    }
    let fields: serde_json::Value = serde_json::from_str(&json).ok()?;
    let fields = fields.as_object()?;
    let transformed = assignment.is_some() || filter.starts_with('.');
    if !transformed {
        return Some(serde_json::Value::Object(fields.clone()).to_string());
    }
    let source = if null_input {
        None
    } else if let [input] = inputs {
        let path = crate::paths::resolve_fs_word_with_cwd(&input.word, env.cwd_resource.clone());
        if let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = path
        {
            match nest.resolve_data_file(builder, &path, crate::SourceNamespace::Host) {
                crate::nest::SourceResolution::Source { source, .. } => Some(source),
                _ => None,
            }
        } else {
            None
        }
    } else {
        stdin
            .and_then(|stdin| stdin.word.as_literal())
            .map(str::to_owned)
    };
    if let Some(source) = source {
        let mut document: serde_json::Value = serde_json::from_str(&source).ok()?;
        let document = document.as_object_mut()?;
        // Recursive multiplication only shares shallow merge semantics when
        // the assigned values are not objects. Other transforms stay unknown.
        if multiplication && fields.values().any(serde_json::Value::is_object) {
            return None;
        }
        document.extend(fields.clone());
        return Some(serde_json::Value::Object(document.clone()).to_string());
    }
    // Existing member summaries do not claim a complete input document.
    // Newly supported transforms require the input bytes above.
    (!output_options && !update && !multiplication)
        .then(|| serde_json::Value::Object(fields.clone()).to_string())
}

pub(super) struct CopiedSource {
    destination: CopyDestination,
    spelling: String,
    path: String,
    source: WrittenSource,
    plain_copy: bool,
}

enum CopyDestination {
    Operand(ResourceExpr),
    CatStdout,
    TeeFile(ResourceExpr),
}

/// Snapshot a plain copy's input before its write invalidates the old
/// destination. Later changes to the source cannot change these bytes.
pub(super) fn copied_file_source(
    builder: &mut PlanBuilder,
    nest: &crate::nest::Nest<'_>,
    env: &ShellEnv,
    name: Option<&str>,
    converted: &[Converted],
    cmd: &ShellSimpleCommand,
    stdin: Option<&StdinValue>,
) -> Option<CopiedSource> {
    let spelling = name?.rsplit('/').next()?;
    let name = crate::models::utility_base(spelling);
    let install = name == "install";
    let apple = builder.is_host_realm()
        && nest
            .context
            .is_some_and(|context| context.os_dialect == effinterp_proto::OsDialect::Macos);
    let gnu_install = install && (spelling != name || !apple);
    if !(converted
        .first()
        .is_some_and(|head| crate::exec::established_program(&head.word, nest.os_dialect(builder)))
        && !env.functions.contains_key(spelling)
        && !env.aliases.contains_key(spelling)
        && !env.function_alternatives.contains_key(spelling)
        && !env.alias_alternatives.contains_key(spelling)
        && !env.unread_alias_names
        && !env.unread_aliases.contains(spelling))
    {
        return None;
    }
    let copied_stream = |source: &Word, destination| {
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = crate::paths::resolve_fs_word_with_cwd(source, env.cwd_resource.clone())
        else {
            return None;
        };
        if source
            .as_literal()
            .is_none_or(|text| matches!(text, "" | "-"))
        {
            return None;
        }
        Some((path, destination))
    };
    if !cmd.redirs.is_empty()
        && env.redirections.is_empty()
        && let Some((path, destination)) = match name {
            "cat" => copied_stream(cat_copy_operand(converted)?, CopyDestination::CatStdout),
            "tee" => {
                let stdin = stdin.filter(|stdin| !stdin.piped)?;
                let file = stdin.file.as_ref()?;
                let argv = converted
                    .iter()
                    .map(|arg| arg.word.clone())
                    .collect::<Vec<_>>();
                let dialect = nest
                    .context
                    .map_or(effinterp_proto::OsDialect::Unknown, |ctx| ctx.os_dialect);
                let destination = crate::models::tee_single_file_output(&argv, dialect)?;
                copied_stream(
                    file,
                    CopyDestination::TeeFile(crate::paths::resolve_fs_word_with_cwd(
                        destination,
                        env.cwd_resource.clone(),
                    )),
                )
            }
            _ => None,
        }
    {
        let spelling = path.clone();
        let (path, source) = builder.file_copy_source(path, false, |resource, path| {
            nest.source_mutation_may_alias(resource, path)
        })?;
        return Some(CopiedSource {
            destination,
            spelling,
            path,
            source,
            plain_copy: true,
        });
    }
    if matches!(name, "cp" | "mv" | "install")
        && let Some((source, destination, directory, recursive)) =
            copy_operands(converted, name == "cp", install, gnu_install)
        && source
            .word
            .as_literal()
            .is_some_and(|text| !text.starts_with('-'))
        && destination
            .as_literal()
            .is_some_and(|text| !text.starts_with('-'))
        && let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = crate::paths::resolve_fs_word_with_cwd(&source.word, env.cwd_resource.clone())
    {
        let basename = source.word.as_literal()?.rsplit('/').next()?;
        // A move or recursive copy can carry a directory or a symlink as
        // an entry. Mark initial bytes only when the source is a regular file.
        let may_alias =
            |resource: &ResourceExpr, path: &str| nest.source_mutation_may_alias(resource, path);
        let spelling = path.clone();
        let (path, source, plain_copy) = if name == "mv" || recursive {
            // These commands take the entry, not the contents of its link
            // target. A previously written regular file can be that entry.
            if builder.created_alias_path(&path).is_some()
                || matches!(builder.budget().observe_initial_path(&path),
                    ObservationOutcome::Path(fact) if fact.kind == PathKind::Symlink)
            {
                return None;
            }
            let source = builder.written_source(&path, may_alias);
            let regular = builder.copy_source_is_regular_entry(&path, &source);
            (path, source, regular)
        } else {
            let (path, source) = builder.file_copy_source(path, false, may_alias)?;
            (path, source, true)
        };
        let destination =
            crate::paths::resolve_fs_word_with_cwd(&destination, env.cwd_resource.clone());
        let destination = if directory
            || matches!(
                crate::models::common::directory_entry(builder, &destination, &[]),
                crate::models::common::DirectoryEntry::Directory
            ) {
            let ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path: directory },
            } = &destination
            else {
                return None;
            };
            crate::value::fs_path_resource(&format!(
                "{}/{basename}",
                directory.trim_end_matches('/')
            ))
        } else {
            destination
        };
        Some(CopiedSource {
            destination: CopyDestination::Operand(destination),
            spelling,
            path,
            source,
            plain_copy,
        })
    } else {
        None
    }
}

/// A single file operand of cat, with no options that change its bytes.
/// The literal "-" always reads stdin, even after the option delimiter.
fn cat_copy_operand(converted: &[Converted]) -> Option<&Word> {
    let mut args = converted.get(1..)?;
    while let Some(option) = args.first()?.word.as_literal() {
        match option {
            "--" => {
                args = &args[1..];
                break;
            }
            "-u" => args = &args[1..],
            option if option.starts_with('-') => return None,
            _ => break,
        }
    }
    let [source] = args else { return None };
    Some(&source.word)
}

fn copy_operands(
    converted: &[Converted],
    cp: bool,
    install: bool,
    gnu_install: bool,
) -> Option<(&Converted, Word, bool, bool)> {
    let mut operands = converted.get(1..)?;
    let mut directory = None;
    let mut recursive = false;
    while let Some(option) = operands.first()?.word.as_literal() {
        if option == "--" {
            operands = &operands[1..];
            break;
        }
        if !option.starts_with('-') {
            break;
        }
        if install && option.starts_with("--") {
            let (name, attached) = option
                .split_once('=')
                .map_or((option, None), |(name, value)| (name, Some(value)));
            let name = if gnu_install {
                crate::models::gnu_install_long_option(name)?
            } else {
                name
            };
            if !matches!(
                name,
                "--mode" | "--owner" | "--group" | "--target-directory"
            ) {
                return None;
            }
            let (value, consumed) = match attached {
                Some(value) => (Word::literal(value), 1),
                None => (operands.get(1)?.word.clone(), 2),
            };
            if name == "--target-directory" {
                directory = Some(value);
            }
            operands = operands.get(consumed..)?;
            continue;
        }
        let flags = option.strip_prefix('-')?;
        if flags.is_empty() {
            return None;
        }
        let mut consumed = 1;
        for (offset, flag) in flags.char_indices() {
            if install && matches!(flag, 'm' | 'o' | 'g' | 't') {
                let attached = &flags[offset + 1..];
                let value = if attached.is_empty() {
                    consumed = 2;
                    operands.get(1)?.word.clone()
                } else {
                    Word::literal(attached)
                };
                if flag == 't' {
                    directory = Some(value);
                }
                break;
            }
            if cp && matches!(flag, 'a' | 'R' | 'r') {
                recursive = true;
            } else if !(matches!(flag, 'f' | 'p' | 'v') || install && flag == 'D') {
                return None;
            }
        }
        operands = operands.get(consumed..)?;
    }
    match (operands, directory) {
        ([source], Some(directory)) => Some((source, directory, true, recursive)),
        ([source, destination], None) => Some((
            source,
            destination.word.clone(),
            destination.word.as_literal()?.ends_with('/'),
            recursive,
        )),
        _ => None,
    }
}

/// Bind a saved copy input to the one destination write its command emitted.
pub(super) fn predict_copied_output(
    builder: &mut PlanBuilder,
    nest: &crate::nest::Nest<'_>,
    copied_source: CopiedSource,
    execution: Option<ExecutionNodeRef>,
    effect_start: usize,
    redirects: &Redirects,
) {
    let CopiedSource {
        destination,
        spelling,
        path,
        source,
        plain_copy,
    } = copied_source;
    let stream_copy = !matches!(destination, CopyDestination::Operand(_));
    let slots = match &destination {
        CopyDestination::Operand(destination) | CopyDestination::TeeFile(destination) => {
            (effect_start..builder.effects_len())
                .filter(|&effect| {
                    builder.effect_execution(effect) == execution
                        && builder.effect_operation(effect) == Some("filesystem.write")
                        && builder.effect_is_on(effect, destination)
                })
                .collect::<Vec<_>>()
        }
        CopyDestination::CatStdout => {
            // The final stdout descriptor owns the write; independent diagnostic
            // redirects do not change it. Appending or sharing it with stderr
            // does not establish a verbatim file.
            let descriptors = descriptor_write_redirects(&redirects.flows);
            let Some(stdout) = descriptors.get(&Descriptor::Number(1)).copied().flatten() else {
                return;
            };
            if !matches!(stdout.role, crate::flow::RedirRole::Out)
                || stdout.both
                || descriptors
                    .get(&Descriptor::Number(2))
                    .copied()
                    .flatten()
                    .is_some_and(|stderr| std::ptr::eq(stdout, stderr))
            {
                return;
            }
            stdout.writes(builder).map(|slot| slot as usize).collect()
        }
    };
    let [slot] = slots[..] else {
        return;
    };
    let source_resource = crate::value::fs_path_resource(&path);
    // The modeled read must name the same file the snapshot named. For
    // example, a lexical ".." can resolve differently through a host link.
    let read = match destination {
        CopyDestination::TeeFile(_) => crate::flow::stdin_file_read(&redirects.flows, None)
            .map(|read| read as usize)
            .filter(|&read| {
                // A shell input open can retain the entry name instead of
                // the content identity the source snapshot resolved.
                builder.effect_is_on(read, &source_resource)
                    || builder.effect_is_on(read, &crate::value::fs_path_resource(&spelling))
            }),
        _ => (effect_start..builder.effects_len()).find(|&read| {
            builder.effect_execution(read) == execution
                && builder.effect_operation(read) == Some("filesystem.read")
                && builder.effect_is_on(read, &source_resource)
        }),
    };
    let Some(read) = read else {
        return;
    };
    let effect = builder.effect_at(slot).expect("selected write exists");
    let may_change_input = |resource: &ResourceExpr| {
        nest.source_mutation_may_alias(resource, &path)
            || spelling != path && nest.source_mutation_may_alias(resource, &spelling)
    };
    let destination_path = crate::models::common::concrete_fs_path(&effect.resource);
    // An output redirect (or tee's output open) can truncate the input
    // before its bytes are read. Do not use the pre-call bytes in that case.
    if stream_copy && may_change_input(&effect.resource)
        || redirects
            .flows
            .iter()
            .flat_map(|flow| flow.writes(builder))
            .any(|write| {
                write as usize != slot
                    && builder
                        .effect_resource(write as usize)
                        .is_some_and(|resource| {
                            may_change_input(resource)
                                || stream_copy
                                    && destination_path.as_ref().is_some_and(|destination| {
                                        nest.source_mutation_may_alias(resource, destination)
                                    })
                        })
            })
        || redirects.target_writes.iter().any(|(_, writes)| {
            [&path, &spelling].into_iter().any(|path| {
                builder.source_written_in(writes.clone(), path, |resource, path| {
                    nest.source_mutation_may_alias(resource, path)
                })
            })
        })
    {
        return;
    }
    builder.predict_copied_content(
        slot as u32,
        read as u32,
        path,
        source,
        plain_copy,
        |resource, path| nest.source_mutation_may_alias(resource, path),
    );
}

/// Each descriptor's file open after applying redirects and descriptor copies.
fn descriptor_write_redirects<'a>(
    redirections: impl IntoIterator<Item = &'a crate::flow::Redirection>,
) -> HashMap<Descriptor, Option<&'a crate::flow::Redirection>> {
    let mut table = HashMap::new();
    for redir in redirections {
        let write = match (&redir.role, &redir.dup) {
            (crate::flow::RedirRole::Out | crate::flow::RedirRole::Append, _)
                if redir.read_effect.is_none() && redir.write_effect.is_some() =>
            {
                Some(redir)
            }
            (
                crate::flow::RedirRole::Dup,
                Some(crate::flow::DupTarget::Fd(source) | crate::flow::DupTarget::Move(source)),
            ) if redir.read_effect.is_none() && redir.write_effect.is_none() => {
                table.get(source).copied().flatten()
            }
            _ => None,
        };
        if redir.both {
            table.insert(Descriptor::Number(1), write);
            table.insert(Descriptor::Number(2), write);
        } else {
            table.insert(redir.fd, write);
        }
        if let Some(crate::flow::DupTarget::Move(source)) = &redir.dup {
            table.insert(*source, None);
        }
    }
    table
}

/// Bytes a literal `echo` or `printf` sends to a file through a descriptor
/// a group or `exec N>file` left open extend the file's predicted content. Any
/// other command running while such a descriptor is open may write to it,
/// so the file's content becomes unknown. `spelled` is the output's
/// `spelled_output`.
pub(super) fn predict_descriptor_output(
    builder: &mut PlanBuilder,
    nest: &crate::nest::Nest<'_>,
    inherited: &[crate::flow::Redirection],
    local: &[crate::flow::Redirection],
    output: Option<&str>,
    spelled: bool,
) {
    let mut open: Vec<u32> = descriptor_write_redirects(inherited)
        .into_values()
        .flatten()
        .flat_map(|redir| redir.writes(builder))
        .collect();
    open.sort_unstable();
    open.dedup();
    if open.is_empty() {
        return;
    }
    let stdout = descriptor_write_redirects(inherited.iter().chain(local))
        .get(&Descriptor::Number(1))
        .copied()
        .flatten();
    let directory_alternative =
        stdout.is_some_and(|redir| redir.alternative_writes.0 != redir.alternative_writes.1);
    let stdout = stdout
        .map(|redir| redir.writes(builder).collect::<Vec<_>>())
        .unwrap_or_default();
    let output = output.filter(|output| !output.contains('\0'));
    for slot in open {
        match output {
            Some(output) if stdout.contains(&slot) => builder.extend_written_content(
                slot,
                Some(output.as_bytes()),
                spelled,
                directory_alternative,
                |resource, path| nest.source_mutation_may_alias(resource, path),
            ),
            Some(_) => {}
            None => builder.extend_written_content(slot, None, false, false, |resource, path| {
                nest.source_mutation_may_alias(resource, path)
            }),
        }
    }
}

impl Shell<'_> {
    /// Emit each redirection's resource effect. Returns, aligned with
    /// `cmd.redirs`, the (read, write) effect index the redirect produced, so
    /// the flow builder can bind a stage port to that effect.
    /// `{var}<...` opens a new descriptor and binds its identity to `var`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn allocate_descriptor(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        name: &str,
        span: ShellSpan,
        persist: bool,
        conditional: bool,
        guarded: bool,
        scoped_variables: &mut Vec<(String, Option<VarEntry>, bool)>,
    ) -> Descriptor {
        let node = self.span_node(builder, span);
        let descriptor = Descriptor::Allocated(node);
        env.descriptor_values
            .push((descriptor_word(descriptor), descriptor));
        if !persist {
            scoped_variables.push((
                name.to_string(),
                env.vars.get(name).cloned(),
                env.unset.contains(name),
            ));
        }
        bind_scalar_variable(
            builder,
            env,
            name.to_string(),
            None,
            conditional,
            guarded,
            span,
            vec![node],
            Vec::new(),
        );
        if !guarded && let Some(entry) = env.vars.get_mut(name) {
            entry.word = Some(descriptor_word(descriptor));
            entry.word_condition = builder.current_condition();
            entry.saturation_key =
                variable_saturation_key(None, &entry.may, entry.word.as_ref(), true, false);
        }
        descriptor
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::shell) fn redirects(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        cmd: &ShellSimpleCommand,
        persist_fds: bool,
        persist: bool,
        conditional: bool,
        guarded: bool,
        here_contents: &HashMap<usize, Word>,
        execution: Option<ExecutionNodeRef>,
        initial_effect_start: usize,
    ) -> Redirects {
        let mut binds = Vec::with_capacity(cmd.redirs.len());
        let mut flows = build_redirections(&cmd.redirs);
        let mut input_producers = Vec::new();
        let mut working = env.socket_fds.clone();
        let mut dup_sockets = HashMap::new();
        let mut scoped_variables = Vec::new();
        let mut target_writes = Vec::new();
        for (index, redir) in cmd.redirs.iter().enumerate() {
            if redir.kind == RedirKind::HereDoc {
                // `exec {var}<<EOF` and `exec 3<<EOF` leave the body readable
                // on that descriptor; anything else leaves it unresolved.
                let content = here_contents.get(&index).filter(|_| persist_fds);
                if let Some(name) = &redir.named_fd {
                    let descriptor = self.allocate_descriptor(
                        builder,
                        env,
                        name,
                        redir.span,
                        persist,
                        conditional,
                        guarded,
                        &mut scoped_variables,
                    );
                    flows[index].fd = descriptor;
                    match content {
                        Some(content) => {
                            env.descriptors.insert(descriptor, content.clone());
                        }
                        None => self.opaque_boundary(
                            builder,
                            BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                            BoundaryClass::Unsupported,
                            "heredoc descriptor allocation is unresolved",
                            redir.span,
                        ),
                    }
                } else if let (Some(fd), Some(content)) = (redir.fd, content) {
                    env.descriptors
                        .insert(Descriptor::Number(fd), content.clone());
                }
                match &redir.heredoc {
                    None => self.opaque_boundary(
                        builder,
                        BoundaryReason::PARSE_ERROR,
                        BoundaryClass::ParseFailure,
                        "missing heredoc delimiter",
                        redir.span,
                    ),
                    Some(heredoc) if heredoc.terminator_span.is_none() => self.opaque_boundary(
                        builder,
                        BoundaryReason::PARSE_ERROR,
                        BoundaryClass::ParseFailure,
                        "unterminated heredoc",
                        ShellSpan {
                            start: redir.span.start,
                            end: heredoc.body_span.end,
                        },
                    ),
                    Some(_)
                        if redir.fd.is_some_and(|fd| fd != 0)
                            && !redir.fd.is_some_and(|fd| {
                                env.descriptors.contains_key(&Descriptor::Number(fd))
                            }) =>
                    {
                        self.opaque_boundary(
                            builder,
                            BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                            BoundaryClass::Unsupported,
                            &format!("heredoc on descriptor {}", redir.fd.unwrap()),
                            redir.span,
                        )
                    }
                    Some(_) => {}
                }
                binds.push((None, None));
                continue;
            }
            let mut kind = redir.kind;
            // A command's earlier redirections are already open in its own
            // descriptor table when it opens this target. `exec` opens them
            // in this shell.
            let command_redirects = std::mem::replace(
                &mut env.command_redirects,
                if persist_fds {
                    Vec::new()
                } else {
                    redirected_descriptors(&cmd.redirs[..index])
                },
            );
            let expanded_from = builder.source_write_count();
            let mut converted_target = redir
                .target
                .as_ref()
                .filter(|_| kind != RedirKind::HereString)
                .map(|target| {
                    env.dispatch_stdin
                        .converted_targets
                        .remove(&(target.span.start, target.span.end))
                        .unwrap_or_else(|| {
                            self.convert_word(builder, env, target, kind != RedirKind::Dup, true)
                        })
                });
            target_writes.push((index, expanded_from..builder.source_write_count()));
            env.command_redirects = command_redirects;
            if persist && let Some(converted) = &mut converted_target {
                self.apply_pending_assigns(builder, env, converted, conditional, guarded);
            }
            let default_fd = match redir.kind {
                RedirKind::Out | RedirKind::Append => 1,
                _ => 0,
            };
            let fd = if let Some(name) = &redir.named_fd {
                if redir.dup == Some(ShellDupTarget::Close) {
                    let descriptor = env.vars.get(name).and_then(|entry| {
                        entry
                            .observed_word(builder, &env.chain_held)
                            .and_then(|word| word_descriptor(word, env))
                            .or_else(|| {
                                entry
                                    .value
                                    .as_deref()
                                    .and_then(|value| value.parse().ok())
                                    .map(Descriptor::Number)
                            })
                    });
                    let Some(descriptor) = descriptor else {
                        self.opaque_boundary(
                            builder,
                            BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                            BoundaryClass::Unsupported,
                            "descriptor to close is unresolved",
                            redir.span,
                        );
                        binds.push((None, None));
                        continue;
                    };
                    descriptor
                } else {
                    // An `exec {fd}<>…` that may not run leaves an unset name
                    // unset, so a later `<&$fd` names no descriptor and fails
                    // before its command runs: the binding is the only one
                    // under which that command runs, as for zsh's `ztcp`.
                    let unset = persist && !env.vars.contains_key(name.as_str());
                    let descriptor = self.allocate_descriptor(
                        builder,
                        env,
                        name,
                        redir.span,
                        persist,
                        conditional && !unset,
                        guarded && !unset,
                        &mut scoped_variables,
                    );
                    if unset && let Some(entry) = env.vars.get_mut(name.as_str()) {
                        entry.word_condition = None;
                    }
                    descriptor
                }
            } else {
                Descriptor::Number(redir.fd.unwrap_or(default_fd))
            };
            flows[index].fd = fd;
            // `/dev/stdin`, `/dev/stdout` and `/dev/stderr` name the shell's
            // own standard descriptors, like `/dev/fd/0` through 2.
            let proc_filesystem = builder.proc_filesystem_here();
            let path_descriptor = converted_target
                .as_ref()
                .and_then(|target| descriptor_path(&target.word, env, proc_filesystem));
            if path_descriptor.is_some() {
                kind = RedirKind::Dup;
                flows[index].role = crate::flow::RedirRole::Dup;
            }
            if kind == RedirKind::Dup {
                if fd == Descriptor::Number(0)
                    && let Some(converted) = &converted_target
                {
                    let mut descriptors = word_descriptors(&converted.word, env);
                    descriptors.extend(
                        converted
                            .alts
                            .iter()
                            .flat_map(|value| word_descriptors(&Word::literal(value), env)),
                    );
                    if let Some(target) = redir.target.as_ref()
                        && let [Seg::Env { name, .. }] = target.segs.as_slice()
                        && let Some(entry) = env.vars.get(name)
                    {
                        descriptors.extend(
                            entry
                                .may
                                .iter()
                                .flat_map(|value| word_descriptors(&Word::literal(value), env)),
                        );
                        if let Some(word) = &entry.word {
                            descriptors.extend(word_descriptors(word, env));
                        }
                    }
                    descriptors.sort_unstable();
                    descriptors.dedup();
                    for descriptor in descriptors {
                        if let Some(producer) = descriptor_read_producer(
                            env.redirections.iter().chain(flows[..index].iter()),
                            descriptor,
                        ) && !input_producers.contains(&producer)
                        {
                            input_producers.push(producer);
                        }
                    }
                }
                let target = if let Some(descriptor) = path_descriptor {
                    Some(crate::flow::DupTarget::Fd(descriptor))
                } else {
                    match redir.dup {
                    Some(ShellDupTarget::Fd(source)) => {
                        Some(crate::flow::DupTarget::Fd(Descriptor::Number(source)))
                    }
                    Some(ShellDupTarget::Move(source)) => Some(crate::flow::DupTarget::Move(Descriptor::Number(source))),
                    Some(ShellDupTarget::Close) => Some(crate::flow::DupTarget::Close),
                    None => converted_target.as_ref().and_then(|converted| {
                        if converted.word.as_literal() == Some("-") {
                            Some(crate::flow::DupTarget::Close)
                        } else if let Some(literal) = converted.word.as_literal().and_then(|value| value.strip_suffix('-')) {
                            word_descriptor(&Word::literal(literal), env).map(crate::flow::DupTarget::Move)
                        } else if matches!(converted.word.parts.last(), Some(WordPart::Literal(suffix)) if suffix == "-") {
                            word_descriptor(&Word::new(converted.word.parts[..converted.word.parts.len() - 1].to_vec()), env)
                                .map(crate::flow::DupTarget::Move)
                        } else {
                            word_descriptor(&converted.word, env).map(crate::flow::DupTarget::Fd)
                        }
                    }),
                }
                };
                if target.is_none()
                    && fd == Descriptor::Number(1)
                    && converted_target
                        .as_ref()
                        .and_then(|value| value.word.as_literal())
                        .is_some_and(|value| {
                            !value.is_empty()
                                && !value.contains(['*', '?', '['])
                                && !value.chars().all(|character| character.is_ascii_digit())
                        })
                {
                    // >&word names a file when its expanded word is not a descriptor.
                    kind = RedirKind::Out;
                    flows[index].role = crate::flow::RedirRole::Out;
                    flows[index].both = true;
                } else {
                    flows[index].dup = target.clone();
                    if let Some(
                        crate::flow::DupTarget::Fd(source) | crate::flow::DupTarget::Move(source),
                    ) = &target
                        && !crate::flow::descriptor_open(
                            &env.redirections,
                            &flows[..index],
                            *source,
                        )
                    {
                        self.opaque_boundary(
                            builder,
                            BoundaryReason::UNRESOLVED_SOURCE,
                            BoundaryClass::Unresolved,
                            "descriptor source has no established open endpoint",
                            redir.span,
                        );
                    }
                    if persist_fds && (!conditional || cmd.compound_redirects) {
                        let content = match &target {
                            Some(
                                crate::flow::DupTarget::Fd(source)
                                | crate::flow::DupTarget::Move(source),
                            ) => env.descriptors.get(source).cloned(),
                            _ => None,
                        };
                        if let Some(content) = content {
                            env.descriptors.insert(fd, content);
                        } else {
                            env.descriptors.remove(&fd);
                        }
                        if let Some(crate::flow::DupTarget::Move(source)) = &target {
                            env.descriptors.remove(source);
                        }
                    }
                    match target {
                        Some(
                            crate::flow::DupTarget::Fd(source)
                            | crate::flow::DupTarget::Move(source),
                        ) => {
                            if let Some(mut socket) = working.get(&source).cloned() {
                                if let Some(converted) = &converted_target {
                                    socket.2.extend(&converted.assign_nodes);
                                }
                                socket.2.push(self.span_node(builder, redir.span));
                                working.insert(fd, socket.clone());
                                if !persist_fds && matches!(fd, Descriptor::Number(0..=2)) {
                                    dup_sockets.insert(fd, (binds.len(), socket));
                                }
                            } else {
                                working.remove(&fd);
                                dup_sockets.remove(&fd);
                            }
                        }
                        Some(crate::flow::DupTarget::Close) => {
                            working.remove(&fd);
                            dup_sockets.remove(&fd);
                        }
                        None => {
                            working.remove(&fd);
                            dup_sockets.remove(&fd);
                            self.opaque_boundary(
                                builder,
                                BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                                BoundaryClass::Unsupported,
                                "file descriptor duplication target is unresolved",
                                redir.span,
                            );
                        }
                    }
                    if let Some(crate::flow::DupTarget::Move(source)) = target {
                        working.remove(&source);
                        dup_sockets.remove(&source);
                    }
                    binds.push((None, None));
                    continue;
                }
            }
            let operations: &[(&str, bool)] = match kind {
                RedirKind::Out => &[("filesystem.write", false)],
                RedirKind::Append => &[("filesystem.write", true)],
                RedirKind::In => &[("filesystem.read", false)],
                RedirKind::ReadWrite => &[("filesystem.read", false), ("filesystem.write", false)],
                RedirKind::Dup | RedirKind::HereString => &[],
                RedirKind::HereDoc => unreachable!(),
            };
            if operations.is_empty() {
                // `exec 3<<<text` and `exec {var}<<<text` leave the text
                // readable on that descriptor.
                match here_contents.get(&index).filter(|_| persist_fds) {
                    Some(content) if kind == RedirKind::HereString => {
                        env.descriptors.insert(fd, content.clone());
                    }
                    _ if redir.named_fd.is_some() && kind == RedirKind::HereString => self
                        .opaque_boundary(
                            builder,
                            BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                            BoundaryClass::Unsupported,
                            "here-string descriptor allocation is unresolved",
                            redir.span,
                        ),
                    _ => {}
                }
                binds.push((None, None));
                continue;
            }
            if persist_fds {
                env.descriptors.remove(&fd);
            }
            let Some(target) = &redir.target else {
                self.opaque_boundary(
                    builder,
                    BoundaryReason::PARSE_ERROR,
                    BoundaryClass::ParseFailure,
                    "missing redirection target",
                    redir.span,
                );
                binds.push((None, None));
                continue;
            };
            let converted = converted_target.unwrap();
            let node = self.span_node(builder, target.span);
            if let Some((resource, attributes, dynamic)) =
                socket_target(builder, execution, &converted.word, target)
            {
                let mut provenance = vec![node];
                provenance.extend(&converted.assign_nodes);
                if dynamic {
                    builder.boundary(Boundary {
                        reason: BoundaryReason::DYNAMIC_SOURCE,
                        class: BoundaryClass::Unresolved,
                        scope: effinterp_proto::BoundaryScope::Invocation,
                        affected_resource: Some(resource.clone()),
                        callee: None,
                        domains: vec![Domain::new("network")],
                        provenance: provenance.clone(),
                        limit: None,
                        detail: Some(
                            "/dev socket endpoint contains a dynamic host or service".into(),
                        ),
                    });
                }
                working.insert(fd, (resource.clone(), attributes.clone(), provenance));
                dup_sockets.remove(&fd);
                builder.declare_coverage(Domain::new("network"), CoverageLevel::Full);
                let operations: &[&str] = match kind {
                    // bash opens a `/dev/tcp` or `/dev/udp` socket for both
                    // directions whatever the operator says, so a descriptor
                    // `exec N>` leaves open also delivers what the peer sends,
                    // and an input socket, standard input included and
                    // whether `exec` leaves it open or not, also carries
                    // writes to its descriptor.
                    RedirKind::Out | RedirKind::Append
                        if persist_fds && !matches!(fd, Descriptor::Number(0..=2)) =>
                    {
                        &["network.connect", "network.upload", "network.download"]
                    }
                    RedirKind::Out | RedirKind::Append => &["network.connect", "network.upload"],
                    RedirKind::In if !matches!(fd, Descriptor::Number(1 | 2)) => {
                        &["network.connect", "network.download", "network.upload"]
                    }
                    RedirKind::In => &["network.connect", "network.download"],
                    RedirKind::ReadWrite => {
                        &["network.connect", "network.download", "network.upload"]
                    }
                    _ => unreachable!(),
                };
                let (mut read, mut write) = (None, None);
                for operation in operations {
                    let mut provenance = vec![node];
                    provenance.extend(&converted.assign_nodes);
                    let before = builder.effects_len();
                    builder.effect(Effect {
                        request_assurance: effinterp_proto::RequestAssurance::Conservative,
                        id: Default::default(),
                        operation: Operation::new(*operation),
                        resource: resource.clone(),
                        attributes: attributes.clone(),
                        modality: Modality::May,
                        realm: effinterp_proto::ExecutionRealm::Host,
                        condition: None,
                        execution: ExecutionNodeRef(0),
                        provenance,
                    });
                    if builder.effects_len() > before {
                        match *operation {
                            "network.download" => read = Some(before as u32),
                            "network.upload" => write = Some(before as u32),
                            _ => {}
                        }
                    }
                }
                binds.push((read, write));
                continue;
            }
            working.remove(&fd);
            dup_sockets.remove(&fd);
            builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
            // A glob still needs its path selection so the observer can
            // follow links to any protected file the redirect opens.
            let resolve = |cwd: Option<&ResourceExpr>| {
                (!matches!(converted.word.parts.as_slice(), [WordPart::Glob(_)]))
                    .then(|| crate::paths::bound_shell_path(&converted.word, cwd))
                    .flatten()
                    .unwrap_or_else(|| {
                        crate::paths::resolve_fs_word_with_cwd_on_platform(
                            &converted.word,
                            cwd.cloned(),
                            self.nest.path_platform,
                        )
                    })
            };
            let cwd_alternatives = match env.cwd_resource.as_ref() {
                Some(ResourceExpr::Union { alternatives })
                    if crate::paths::fs_word_uses_cwd(&converted.word, self.nest.path_platform)
                        && crate::paths::directory_alternatives(alternatives) =>
                {
                    alternatives.as_slice()
                }
                _ => &[],
            };
            // An unknown HOME beside the account home is one union. Each
            // alternative is its own open: a union is not labeled as the
            // protected file, and only a concrete path can be followed.
            let mut resources = if cwd_alternatives.is_empty() {
                crate::paths::separate_unresolved_path_union(resolve(env.cwd_resource.as_ref()))
                    .into_iter()
                    .map(|resource| (resource, None))
                    .collect::<Vec<_>>()
            } else {
                cwd_alternatives
                    .iter()
                    .enumerate()
                    .flat_map(|(arm, cwd)| {
                        let condition = self.directory_arm_condition(
                            builder,
                            env,
                            cwd,
                            redir.span,
                            arm,
                            cwd_alternatives.len(),
                        );
                        crate::paths::separate_unresolved_path_union(resolve(Some(cwd)))
                            .into_iter()
                            .map(move |resource| (resource, Some(condition.clone())))
                    })
                    .collect()
            };
            let separate_cwds = !cwd_alternatives.is_empty();
            // Under `dotglob` the one file a pattern names may be hidden: the
            // open reads one of the pattern's readings, each an effect of its
            // own. The pattern itself comes last, as the one the
            // redirection's read and write stand for; its hidden readings'
            // reads are `alternative_reads`.
            let mut hidden_readings = 0;
            if env.dotglob
                && let [
                    (
                        ResourceExpr::Pattern {
                            pattern: effinterp_proto::ResourcePattern::FsPath { glob, narrowing },
                        },
                        None,
                    ),
                ] = resources.as_slice()
                && let Some(globs) = dotglob_patterns(glob)
            {
                hidden_readings = globs.len() - 1;
                let narrowing = narrowing.clone();
                resources = globs
                    .into_iter()
                    .rev()
                    .map(|glob| {
                        (
                            ResourceExpr::Pattern {
                                pattern: effinterp_proto::ResourcePattern::FsPath {
                                    glob,
                                    narrowing: narrowing.clone(),
                                },
                            },
                            None,
                        )
                    })
                    .collect();
            }
            let alternatives_start = builder.effects_len() as u32;
            let (mut read, mut write) = (None, None);
            let last = resources.len().saturating_sub(1);
            for (reading, (mut resource, condition)) in resources.into_iter().enumerate() {
                if reading == hidden_readings || separate_cwds && reading == last {
                    flows[index].alternative_reads =
                        (alternatives_start, builder.effects_len() as u32);
                }
                if separate_cwds && reading == last {
                    flows[index].alternative_writes =
                        (alternatives_start, builder.effects_len() as u32);
                }
                let conditional_open = condition.is_some();
                if let Some(condition) = condition {
                    builder.push_condition(condition);
                }
                let observation =
                    crate::models::common::follow_final_link(builder, &mut resource, &[node]);
                // A quoted variable or positional parameter is not expanded as a
                // pattern, so a pattern there is the selection its binding stands
                // for: the entries `find -exec sh -c … _ {} \;` passes one at a
                // time, or a loop variable's. The redirection opens each of them.
                // A glob written as the target, or an unquoted variable holding
                // pattern text, names one file only when it matches one.
                let selection = matches!(&resource, ResourceExpr::Pattern { .. })
                    && matches!(
                        target.segs.as_slice(),
                        [Seg::Env { quoted: true, .. } | Seg::Positional { quoted: true, .. }]
                    );
                let exact_selection =
                    selection || matches!(&resource, ResourceExpr::Concrete { .. });
                let selection_node = exact_selection.then(|| {
                    builder.node(
                        ProvenanceKind::ModelApplication {
                            model: "shell/redirection@v0".to_string(),
                        },
                        &[node],
                    )
                });
                for (operation, append) in operations {
                    let mut attributes = std::collections::BTreeMap::new();
                    if *append {
                        attributes
                            .insert("append".to_string(), effinterp_proto::AttrValue::Bool(true));
                    }
                    // `<>` opens the file without truncating it, so a write
                    // through it leaves whatever bytes it does not reach.
                    if *operation == "filesystem.write" && kind == RedirKind::ReadWrite {
                        attributes.insert(
                            "truncate".to_string(),
                            effinterp_proto::AttrValue::Bool(false),
                        );
                    }
                    if *operation == "filesystem.write" {
                        attributes.insert(
                            "disclosure".to_string(),
                            effinterp_proto::AttrValue::String("contents".into()),
                        );
                    }
                    // A file named relative to a cwd whose path is unknown
                    // keeps that spelling, as a model's operand does.
                    if !separate_cwds
                        && let Some(text) = converted.word.as_literal()
                        && let Some(spelling) = builder.unknown_cwd_spelling(
                            env.cwd_resource.as_ref(),
                            env.cwd_node,
                            self.nest.path_platform,
                            text,
                        )
                    {
                        attributes.insert(
                            effinterp_proto::UNWALKED_SPELLING.to_string(),
                            effinterp_proto::AttrValue::String(spelling),
                        );
                    }
                    let mut provenance = vec![node];
                    provenance.extend(observation.iter().copied());
                    provenance.extend(selection_node);
                    provenance.extend(&converted.assign_nodes);
                    if crate::paths::fs_word_uses_cwd(&converted.word, self.nest.path_platform) {
                        provenance.extend(env.cwd_node);
                    }
                    let before = builder.effects_len();
                    builder.effect(Effect {
                        request_assurance: if exact_selection {
                            effinterp_proto::RequestAssurance::Exact
                        } else {
                            effinterp_proto::RequestAssurance::Conservative
                        },
                        id: Default::default(),
                        operation: Operation::new(*operation),
                        resource: resource.clone(),
                        attributes,
                        modality: Modality::May,
                        realm: effinterp_proto::ExecutionRealm::Host,
                        condition: None,
                        execution: effinterp_proto::ExecutionNodeRef(0),
                        provenance,
                    });
                    if builder.effects_len() > before {
                        if *operation == "filesystem.read" {
                            read = Some(before as u32);
                        } else {
                            write = Some(before as u32);
                        }
                    }
                }
                if conditional_open {
                    builder.pop_condition();
                }
            }
            // `exec N>file` leaves the file open for later literal writes, which
            // extend the content it holds right after the open.
            if let Some(write) = write
                && read.is_none()
                && persist_fds
                && (!conditional || cmd.compound_redirects)
                && (cmd.compound_redirects || !matches!(fd, Descriptor::Number(0..=2)))
            {
                let (start, end) = flows[index].alternative_writes;
                let slots = (start..end)
                    .filter(|slot| {
                        builder.effect_operation(*slot as usize) == Some("filesystem.write")
                    })
                    .chain([write])
                    .collect::<Vec<_>>();
                for write in slots {
                    builder.predict_written_content(
                        write,
                        b"",
                        kind == RedirKind::Append,
                        // No byte is written yet; each later one keeps the mark
                        // only if spelled too.
                        true,
                        |resource, path| self.nest.source_mutation_may_alias(resource, path),
                    );
                }
            }
            binds.push((read, write));
        }
        for (flow, &(read, write)) in flows.iter_mut().zip(&binds) {
            flow.read_effect = read;
            flow.write_effect = write;
        }
        if persist_fds {
            if conditional && !cmd.compound_redirects && !cmd.redirs.is_empty() {
                // Retain conditionally opened sockets for later consumers, and
                // keep prior sockets when this exec might close them. Other
                // descriptor alternatives need a boundary until fd state can join.
                env.socket_fds.extend(working);
                let node = self.span_node(builder, cmd.span);
                builder.boundary(Boundary {
                    reason: BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                    class: BoundaryClass::Unsupported,
                    scope: effinterp_proto::BoundaryScope::Invocation,
                    affected_resource: None,
                    callee: None,
                    domains: vec![Domain::new("dataflow"), Domain::new("network")],
                    provenance: vec![node],
                    limit: None,
                    detail: Some(
                        "conditional exec redirection has unresolved persistent descriptor destinations"
                            .into(),
                    ),
                });
            } else {
                env.socket_fds = working;
                env.redirections.extend(flows.clone());
            }
        } else {
            if persist {
                for (redir, flow) in cmd.redirs.iter().zip(&flows) {
                    if redir.named_fd.is_some() {
                        if conditional {
                            self.opaque_boundary(
                                builder,
                                BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                                BoundaryClass::Unsupported,
                                "conditional descriptor allocation is unresolved",
                                redir.span,
                            );
                        } else {
                            env.redirections.push(flow.clone());
                            if let Some(socket) = working.get(&flow.fd) {
                                env.socket_fds.insert(flow.fd, socket.clone());
                            } else {
                                env.socket_fds.remove(&flow.fd);
                            }
                        }
                    }
                }
            }
            let mut dup_sockets: Vec<_> = dup_sockets.into_iter().collect();
            dup_sockets.sort_by_key(|(fd, (index, _))| (*index, *fd));
            for (fd, (index, (resource, attributes, mut provenance))) in dup_sockets {
                let operation = if fd == Descriptor::Number(0) {
                    "network.download"
                } else {
                    "network.upload"
                };
                builder.declare_coverage(Domain::new("network"), CoverageLevel::Full);
                provenance.push(self.span_node(builder, cmd.redirs[index].span));
                provenance.sort_unstable();
                provenance.dedup();
                let before = builder.effects_len();
                builder.effect(Effect {
                    request_assurance: effinterp_proto::RequestAssurance::Conservative,
                    id: Default::default(),
                    operation: Operation::new(operation),
                    resource,
                    attributes,
                    modality: Modality::May,
                    realm: effinterp_proto::ExecutionRealm::Host,
                    condition: None,
                    execution: ExecutionNodeRef(0),
                    provenance,
                });
                if builder.effects_len() > before {
                    if fd == Descriptor::Number(0) {
                        binds[index].0 = Some(before as u32);
                    } else {
                        binds[index].1 = Some(before as u32);
                    }
                }
            }
        }
        for (flow, &(read, write)) in flows.iter_mut().zip(&binds) {
            flow.read_effect = read;
            flow.write_effect = write;
        }
        for (name, previous, was_unset) in scoped_variables.into_iter().rev() {
            if let Some(previous) = previous {
                env.vars.insert(name.clone(), previous);
            } else {
                env.vars.remove(&name);
            }
            if was_unset {
                env.unset.insert(name);
            }
        }
        self.wire_code_producers(
            builder,
            cmd.span,
            execution,
            &input_producers,
            initial_effect_start,
            builder.effects_len(),
            false,
        );
        Redirects {
            binds,
            flows,
            target_writes,
        }
    }
}
