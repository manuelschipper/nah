use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    ProvenanceRef, ResourceExpr, ResourceIdentity, Subject,
};

use crate::builder::PlanBuilder;
use crate::models::common::{
    Attrs, arg_effect, arg_node, attrs, code_execution, operand_effect, program_input_attrs,
    program_output_attrs,
};
use crate::models::{InvocationCtx, StdinFileRead};
use crate::nest::{SourceCandidate, argument_word, word_resource};
use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};
use crate::{SourceNamespace, SourcePurpose};

use super::printed_fields::{FieldInputOptions, FieldSeparator, PrintedField, printed_fields};
use super::tokens::{AwkToken, awk_after_closing_delimiter, awk_operand_end};
use super::variable_flow::AwkVariableFlow;

/// Where a literal awk program reads, writes and runs commands outside its
/// input and output streams.
#[derive(Default)]
struct AwkIo {
    /// `getline < "file"`.
    reads: Vec<String>,
    /// `print > "file"` and, when appending, `print >> "file"`.
    writes: Vec<(Word, bool)>,
    /// `system("cmd")`, `"cmd" | getline` and `print | "cmd"`, each run by `sh -c`.
    commands: Vec<(Word, &'static str)>,
    /// Why a redirection or command target is not a literal, with its domains.
    unresolved: Vec<(&'static [&'static str], &'static str)>,
    /// The gawk network special files the program opens with `|&`.
    sockets: Vec<AwkSocket>,
    /// Those whose text, read with `s |& getline NAME`, a command the
    /// program runs may be.
    fed_sockets: Vec<AwkSocket>,
}

/// A gawk network special file, `/inet/PROTOCOL/LOCAL-PORT/HOST/REMOTE-PORT`:
/// a client of HOST:REMOTE-PORT, or with host and remote port `0` a server
/// on LOCAL-PORT.
#[derive(PartialEq)]
struct AwkSocket {
    protocol: &'static str,
    /// The remote host and port, or `None` for a server.
    peer: Option<(String, u16)>,
    port: u16,
}

fn awk_socket(path: &str) -> Option<AwkSocket> {
    let mut parts = path.trim_start_matches('/').split('/');
    let (
        Some("inet" | "inet4" | "inet6"),
        Some(protocol),
        Some(local),
        Some(host),
        Some(remote),
        None,
    ) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    )
    else {
        return None;
    };
    let protocol = match protocol {
        "tcp" => "tcp",
        "udp" => "udp",
        _ => return None,
    };
    let (local, remote) = (local.parse::<u16>().ok()?, remote.parse::<u16>().ok()?);
    match (host, remote) {
        ("0", 0) if local != 0 => Some(AwkSocket {
            protocol,
            peer: None,
            port: local,
        }),
        (host, remote) if remote != 0 && !host.is_empty() && host != "0" => Some(AwkSocket {
            protocol,
            peer: Some((host.to_string(), remote)),
            port: remote,
        }),
        _ => None,
    }
}

pub(super) enum FieldInput<'a> {
    Operand(u32),
    Stdin {
        path: &'a str,
        read: &'a StdinFileRead,
    },
}

/// Plan I/O outside a literal awk program's streams, keeping unresolved targets as boundaries.
pub(super) fn plan_awk_program_io(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    tokens: Vec<AwkToken>,
    header_input: Option<(&FieldInputOptions<'_>, FieldInput<'_>)>,
    authorship: Option<crate::builder::SourceAuthorship>,
) -> Result<(), &'static str> {
    let header_fields =
        header_input
            .filter(|_| builder.is_host_realm())
            .and_then(|(options, read)| {
                let (separator, fields) = printed_fields(&tokens, options)?;
                Some((read, separator, fields))
            });
    let io = scan_awk_program_io(tokens, ctx.nest.limits.max_source_bytes)?;
    if let Some((read, separator, mut fields)) = header_fields {
        // Even with a fixed separator, rereading the observed records cannot
        // prove their widths if the program may rewrite the input as it runs.
        if !io.commands.is_empty()
            || !io.writes.is_empty()
            || !io.unresolved.is_empty()
            || !io.sockets.is_empty()
        {
            fields.retain(|field| *field != PrintedField::Last);
        }
        if !fields.is_empty() {
            record_field_headers(builder, ctx, read, separator, &fields);
        }
    }
    // Bound retained host text across every command and output target.
    let mut remaining_expansion_bytes = ctx.nest.limits.max_source_bytes;
    let mut unresolved: Vec<_> = io
        .unresolved
        .into_iter()
        .map(|(domains, detail)| (domains, detail, None))
        .collect();
    for path in &io.reads {
        operand_effect(
            builder,
            ctx,
            model_node,
            index,
            &Word::literal(path),
            "filesystem.read",
            program_input_attrs(),
        );
    }
    for (target, append) in &io.writes {
        let value = awk_expression_value(target, ctx, "filesystem", &mut remaining_expansion_bytes);
        if target.as_literal().is_none() {
            unresolved.push((
                &["filesystem"][..],
                "awk output file is not a literal",
                Some(value.clone()),
            ));
        }
        let mut attributes = program_output_attrs();
        attributes.extend(attrs(&[("append", *append)]));
        operand_effect(
            builder,
            ctx,
            model_node,
            index,
            &argument_word(&value),
            "filesystem.write",
            attributes,
        );
    }
    let arg = arg_node(builder, ctx, index);
    for (command, detail) in io.commands {
        let value = awk_expression_value(&command, ctx, "process", &mut remaining_expansion_bytes);
        if command.as_literal().is_none() {
            unresolved.push((&["filesystem", "process"][..], detail, Some(value.clone())));
        }
        let alternatives = match value {
            ResourceExpr::Union { alternatives } => alternatives,
            value => vec![value],
        };
        for alternative in alternatives {
            if let ResourceExpr::Literal { value: source } = alternative {
                ctx.nest_subject_with_origin(
                    builder,
                    Subject::Shell {
                        source,
                        cwd: ctx.cwd.map(str::to_string),
                        context: Default::default(),
                    },
                    &[model_node, arg],
                    authorship.clone(),
                );
            }
        }
    }
    // A socket's bytes are what `s |& getline` reads and what `print |& s`
    // sends; a command run from the text read off it runs the peer's code.
    let mut downloads = Vec::new();
    for socket in &io.sockets {
        let fed = io.fed_sockets.contains(socket);
        let attributes = Attrs::from([
            ("listen".into(), AttrValue::Bool(socket.peer.is_none())),
            ("port".into(), AttrValue::String(socket.port.to_string())),
            ("protocol".into(), AttrValue::String(socket.protocol.into())),
        ]);
        let peer = match &socket.peer {
            Some((host, port)) => ResourceExpr::Concrete {
                identity: ResourceIdentity::NetworkEndpoint {
                    host: host.clone(),
                    scheme: Some(socket.protocol.into()),
                    port: Some(*port),
                    path: None,
                },
            },
            None => unresolved_resource("network"),
        };
        let opening = if socket.peer.is_some() {
            "network.connect"
        } else {
            "network.listen"
        };
        for operation in [opening, "network.download", "network.upload"] {
            let effect = arg_effect(
                builder,
                ctx,
                model_node,
                index,
                operation,
                peer.clone(),
                attributes.clone(),
            );
            if operation == "network.download" && fed {
                downloads.extend(effect);
            }
        }
    }
    if !io.sockets.is_empty() {
        builder.declare_coverage(Domain::new("network"), CoverageLevel::Full);
    }
    if !downloads.is_empty() {
        let at = builder.effects_len();
        code_execution(
            effinterp_proto::RequestAssurance::Conservative,
            builder,
            ctx,
            model_node,
            Some(index),
            "argument",
            Default::default(),
        );
        if builder.effects_len() > at {
            let execution = at as u32;
            builder.flow_stage(crate::flow::FlowStage {
                execution: Some(builder.current_execution()),
                effects: downloads.iter().copied().chain([execution]).collect(),
                bindings: downloads
                    .iter()
                    .map(|download| crate::flow::PortBinding {
                        assurance: effinterp_proto::CausalAssurance::Conservative,
                        from: crate::flow::BindEnd::Effect(*download),
                        to: crate::flow::BindEnd::Effect(execution),
                    })
                    .collect(),
                provenance: vec![model_node, arg],
            });
        }
    }
    for (domains, detail, affected_resource) in unresolved {
        builder.boundary(Boundary {
            reason: BoundaryReason::UNPARSED_SCRIPT,
            class: BoundaryClass::Unresolved,
            scope: BoundaryScope::Invocation,
            affected_resource,
            callee: None,
            domains: domains.iter().map(|d| Domain::new(*d)).collect(),
            provenance: vec![model_node, arg],
            limit: None,
            detail: Some(detail.to_string()),
        });
    }
    Ok(())
}

/// Whether the `ARGV` (subscripted when `subscript`) or `ARGC` name at `at`
/// is assigned, incremented or decremented. ARGV is also written without an
/// assignment operator: passed whole (to `split` or a function, whose array
/// parameter aliases it), as a getline target, or as a later call argument
/// (`sub`/`gsub` rewrite their third).
fn awk_assigned(tokens: &[AwkToken], at: usize, subscript: bool) -> bool {
    let before = at.checked_sub(1).map(|i| &tokens[i]);
    if subscript
        && (tokens.get(at + 1) != Some(&AwkToken::Punct("["))
            || matches!(before, Some(AwkToken::Punct(",")))
            || matches!(before, Some(AwkToken::Name(name)) if name == "getline"))
    {
        return true;
    }
    let after = if subscript && tokens.get(at + 1) == Some(&AwkToken::Punct("[")) {
        awk_after_closing_delimiter(tokens, at + 1)
    } else {
        at + 1
    };
    let assignment = |token: Option<&AwkToken>| {
        matches!(
            token,
            Some(AwkToken::Punct(
                "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "^=" | "++" | "--"
            ))
        )
    };
    assignment(tokens.get(after)) || matches!(before, Some(AwkToken::Punct("++" | "--")))
}

/// Concatenated strings and literal ENVIRON subscripts, with grouping.
fn awk_expression(tokens: &[AwkToken]) -> Option<Word> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut rest = tokens;
    while let Some(token) = rest.first() {
        match token {
            AwkToken::Text(Some(value)) => parts.push(WordPart::Literal(value.clone())),
            AwkToken::Name(name) if name == "ENVIRON" => {
                let [
                    AwkToken::Punct("["),
                    AwkToken::Text(Some(name)),
                    AwkToken::Punct("]"),
                    tail @ ..,
                ] = &rest[1..]
                else {
                    return None;
                };
                parts.push(WordPart::Env(name.clone()));
                rest = tail;
                continue;
            }
            AwkToken::Punct("(") => depth += 1,
            AwkToken::Punct(")") if depth > 0 => depth -= 1,
            _ => return None,
        }
        rest = &rest[1..];
    }
    (!parts.is_empty() && depth == 0).then(|| Word::new(parts))
}

fn awk_literal_expression(tokens: &[AwkToken]) -> Option<String> {
    awk_expression(tokens)?.as_literal().map(str::to_string)
}

/// An ENVIRON read may still have its launch value, but awk can rewrite it
/// directly or through aliases. Keep that host-valued expression beside an
/// unresolved alternative. Before observation, the named environment resource
/// requests the value without rendering it as shell syntax.
fn awk_expression_value(
    word: &Word,
    ctx: &InvocationCtx,
    family: &str,
    remaining_bytes: &mut u64,
) -> ResourceExpr {
    if word.as_literal().is_some() {
        return word_resource(word);
    }
    if *remaining_bytes == 0 {
        return unresolved_resource(family);
    }
    let mut parts = Vec::new();
    for part in &word.parts {
        parts.push(match part {
            WordPart::Env(name) => match ctx.environment_value(name) {
                Some(ResourceExpr::Literal { value }) => {
                    let Some(remaining) = remaining_bytes.checked_sub(value.len() as u64) else {
                        *remaining_bytes = 0;
                        return unresolved_resource(family);
                    };
                    *remaining_bytes = remaining;
                    WordPart::Literal(value)
                }
                None if ctx.nest.current_environment_unsets().contains(name) => {
                    WordPart::Literal(String::new())
                }
                _ if !ctx.tracks_host_context_environment() => WordPart::Env(name.clone()),
                _ => WordPart::Unknown,
            },
            part => part.clone(),
        });
    }
    ResourceExpr::Union {
        alternatives: vec![
            unresolved_resource(family),
            word_resource(&Word::new(parts)),
        ],
    }
}

/// Substitute a straight-line literal assignment prelude before one I/O
/// statement. Other statements reject all substitutions, so control flow,
/// aliases or I/O that rewrites awk state cannot leave a stale binding.
fn awk_literal_variables(tokens: &[AwkToken], mut remaining_bytes: u64) -> Option<Vec<AwkToken>> {
    let start = match tokens {
        [AwkToken::Name(name), AwkToken::Punct("{"), ..] if name == "BEGIN" => 2,
        [AwkToken::Punct("{"), ..] => 1,
        _ => return None,
    };
    if tokens.last() != Some(&AwkToken::Punct("}")) {
        return None;
    }
    let mut resolved = tokens.to_vec();
    let end = resolved.len() - 1;
    let mut bindings = std::collections::BTreeMap::<String, String>::new();
    let mut reached_io = false;
    for statement in resolved[start..end]
        .split_mut(|token| matches!(token, AwkToken::Newline | AwkToken::Punct(";")))
    {
        if statement.is_empty() {
            continue;
        }
        if reached_io {
            return None;
        }
        let (name, expression_start) = match statement {
            [AwkToken::Name(name), AwkToken::Punct("="), ..]
                if !matches!(name.as_str(), "ENVIRON" | "SYMTAB" | "ARGV" | "ARGC") =>
            {
                (Some(name.clone()), 2)
            }
            [AwkToken::Name(name), ..]
                if matches!(name.as_str(), "system" | "print" | "printf") =>
            {
                (None, 1)
            }
            _ => return None,
        };
        for token in &mut statement[expression_start..] {
            if let AwkToken::Name(name) = token {
                if name == "ENVIRON" {
                    continue;
                }
                let value = bindings.get(name)?;
                // Charge each copy before repeated doubling can grow it.
                remaining_bytes = remaining_bytes.checked_sub(value.len() as u64)?;
                *token = AwkToken::Text(Some(value.clone()));
            }
        }
        if let Some(name) = name {
            bindings.insert(
                name,
                awk_literal_expression(&statement[expression_start..])?,
            );
        } else if matches!(&statement[0], AwkToken::Name(name) if name == "system") {
            awk_expression(&statement[1..])?;
            reached_io = true;
        } else if !statement[1..]
            .split(|token| matches!(token, AwkToken::Punct("(" | ")" | "," | ">" | ">>" | "|")))
            .all(|expression| expression.is_empty() || awk_expression(expression).is_some())
        {
            return None;
        } else {
            reached_io = true;
        }
    }
    Some(resolved)
}

fn awk_literal(tokens: &[AwkToken]) -> Option<&str> {
    match tokens {
        [AwkToken::Text(Some(value))] => Some(value),
        _ => None,
    }
}

/// Scan a literal awk program for the files and commands it reaches outside
/// its streams, or refuse one whose I/O this scan cannot place.
fn scan_awk_program_io(
    tokens: Vec<AwkToken>,
    max_expansion_bytes: u64,
) -> Result<AwkIo, &'static str> {
    const COMMAND: &[&str] = &["filesystem", "process"];
    const FILE: &[&str] = &["filesystem"];
    const ARGV: &str = "awk program assigns its input files through ARGV";
    // gawk opens `/inet/...`, `/inet4/...` and `/inet6/...` names as sockets.
    const NETWORK: &[&str] = &["network", "process"];
    let socket = |path: &str| {
        ["/inet/", "/inet4/", "/inet6/"]
            .iter()
            .any(|p| path.starts_with(p))
    };
    let tokens = awk_literal_variables(&tokens, max_expansion_bytes).unwrap_or(tokens);
    let mut io = AwkIo::default();
    let flow = AwkVariableFlow::new(&tokens);
    // Where the program assigns a name a network special file
    // (`s = "/inet/tcp/0/host/80"`), and where `s |& getline NAME` fills a
    // name with what such a socket sends.
    let socket_writes = tokens
        .windows(3)
        .enumerate()
        .filter_map(|(at, window)| match window {
            [
                AwkToken::Name(name),
                AwkToken::Punct("="),
                AwkToken::Text(Some(path)),
            ] if socket(path) => Some((at, name.as_str(), path.as_str())),
            _ => None,
        })
        .collect::<Vec<_>>();
    // The network special files the operand at `at` may name.
    let socket_paths = |at: usize| match tokens.get(at) {
        Some(AwkToken::Text(Some(path))) if socket(path) => vec![path.as_str()],
        Some(AwkToken::Name(name)) => socket_writes
            .iter()
            .filter(|(write, written, _)| {
                written == name && flow.write_reaches_use(*write, at, name)
            })
            .map(|(_, _, path)| *path)
            .collect(),
        _ => Vec::new(),
    };
    let socket_reads = (0..tokens.len().saturating_sub(3))
        .filter_map(|at| match &tokens[at + 1..at + 4] {
            [
                AwkToken::Punct("|&"),
                AwkToken::Name(getline),
                AwkToken::Name(name),
            ] if getline == "getline" => {
                let paths = socket_paths(at);
                (!paths.is_empty()).then_some((at + 3, name.as_str(), paths))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    // The sockets whose text a command expression starting at `at` may
    // hold: a name a socket read filled, where that read reaches it, alone
    // or concatenated with other names and string literals, as in
    // `system("sh -c " c)`. The shell parses the whole string, so text the
    // peer sent anywhere in it is code.
    let fed_sockets = |expression: &[AwkToken], at: usize| {
        let flow = &flow;
        let socket_reads = &socket_reads;
        if !expression
            .iter()
            .all(|token| matches!(token, AwkToken::Name(_) | AwkToken::Text(_)))
        {
            return Vec::new();
        }
        expression
            .iter()
            .enumerate()
            .filter_map(|(offset, token)| match token {
                AwkToken::Name(name) => Some((at + offset, name)),
                _ => None,
            })
            .flat_map(|(use_at, name)| {
                socket_reads
                    .iter()
                    .filter(move |(read, read_name, _)| {
                        read_name == name && flow.write_reaches_use(*read, use_at, name)
                    })
                    .flat_map(|(_, _, paths)| paths.iter().filter_map(|path| awk_socket(path)))
            })
            .collect::<Vec<_>>()
    };
    for (i, token) in tokens.iter().enumerate() {
        match token {
            // `@include`, `@load` and indirect calls reach code this scan
            // never sees.
            AwkToken::Punct("@") => return Err("awk program uses a gawk @ directive"),
            // Assigning ARGV or ARGC changes which files the main input
            // loop reads.
            AwkToken::Name(name)
                if (name == "ARGV" || name == "ARGC")
                    && awk_assigned(&tokens, i, name == "ARGV")
                    && !io.unresolved.iter().any(|(_, detail)| *detail == ARGV) =>
            {
                io.unresolved.push((FILE, ARGV));
            }
            // `s |& getline` reads, and `print … |& s` writes, the socket a
            // network special file names; any other `|&` runs a coprocess.
            AwkToken::Punct("|&") => {
                let paths = if matches!(tokens.get(i + 1), Some(AwkToken::Name(name)) if name == "getline")
                {
                    if i >= 1 && !awk_operand_end(i.checked_sub(2).map(|j| &tokens[j])) {
                        socket_paths(i - 1)
                    } else {
                        Vec::new()
                    }
                } else if matches!(
                    tokens.get(i + 2),
                    None | Some(AwkToken::Newline | AwkToken::Punct(";" | "}" | ")"))
                ) {
                    socket_paths(i + 1)
                } else {
                    Vec::new()
                };
                if paths.is_empty() {
                    io.unresolved
                        .push((COMMAND, "awk program runs a coprocess"));
                }
                for path in paths {
                    match awk_socket(path) {
                        Some(socket) => {
                            if !io.sockets.contains(&socket) {
                                io.sockets.push(socket);
                            }
                        }
                        None => io
                            .unresolved
                            .push((NETWORK, "awk network special file is unmodeled")),
                    }
                }
            }
            AwkToken::Name(name) if name == "system" => {
                if tokens.get(i + 1) != Some(&AwkToken::Punct("(")) {
                    continue;
                }
                let end = awk_after_closing_delimiter(&tokens, i + 1);
                let expression = tokens.get(i + 2..end - 1).unwrap_or_default();
                io.fed_sockets.extend(fed_sockets(expression, i + 2));
                match awk_expression(expression) {
                    Some(command) => io
                        .commands
                        .push((command, "awk system() command is not a literal")),
                    None => io
                        .unresolved
                        .push((COMMAND, "awk system() command is not a literal")),
                }
            }
            AwkToken::Name(name) if name == "getline" => {
                if i >= 1 && tokens[i - 1] == AwkToken::Punct("|") {
                    // Recover the complete expression to the left of `|`,
                    // including ENVIRON subscripts and concatenated literals.
                    let end = i - 1;
                    let mut start = end;
                    let mut depth = 0usize;
                    while start > 0 {
                        match &tokens[start - 1] {
                            AwkToken::Punct(")" | "]") => depth += 1,
                            AwkToken::Punct("(" | "[") if depth > 0 => depth -= 1,
                            AwkToken::Punct("(" | "[") => break,
                            AwkToken::Newline | AwkToken::Punct(";" | "{" | "}" | "=" | ",")
                                if depth == 0 =>
                            {
                                break;
                            }
                            _ => {}
                        }
                        start -= 1;
                    }
                    let expression = &tokens[start..end];
                    io.fed_sockets.extend(fed_sockets(expression, start));
                    match awk_expression(expression) {
                        Some(command) => {
                            io.commands
                                .push((command, "awk getline command is not a literal"));
                            // gawk/BWK use the whole concatenation; mawk can
                            // pipe only its last term. Grouping makes one term.
                            let mut next = 0;
                            let mut last = 0;
                            while next < expression.len() {
                                last = next;
                                next = match &expression[next] {
                                    AwkToken::Punct("(") => {
                                        awk_after_closing_delimiter(expression, next)
                                    }
                                    AwkToken::Name(_) => next + 4, // ENVIRON["NAME"]
                                    _ => next + 1,                 // A string literal.
                                };
                            }
                            if last > 0 {
                                if let Some(command) = awk_expression(&expression[last..]) {
                                    io.commands
                                        .push((command, "awk getline command is not a literal"));
                                }
                                io.unresolved
                                    .push((COMMAND, "awk getline command is not a literal"));
                            }
                        }
                        None => io
                            .unresolved
                            .push((COMMAND, "awk getline command is not a literal")),
                    }
                    continue;
                }
                // `getline [lvalue] [< file]`: the first unbracketed `<`
                // before the expression ends names the file. A shape the scan
                // does not recognize is a boundary rather than a silent miss.
                let mut depth = 0usize;
                let mut j = i + 1;
                while let Some(token) = tokens.get(j) {
                    match token {
                        AwkToken::Punct("(" | "[") => depth += 1,
                        AwkToken::Punct(")" | "]") if depth > 0 => depth -= 1,
                        _ if depth > 0 => {}
                        AwkToken::Punct("<") => {
                            let end = matches!(
                                tokens.get(j + 2),
                                None | Some(
                                    AwkToken::Newline
                                        | AwkToken::Punct(
                                            ";" | "}" | ")" | "]" | "," | "&&" | "||" | ">"
                                        )
                                )
                            );
                            match end.then(|| awk_literal(&tokens[j + 1..j + 2])).flatten() {
                                Some("-" | "/dev/stdin") => {}
                                Some(path) if socket(path) => io.unresolved.push((
                                    NETWORK,
                                    "awk getline reads a gawk network special file",
                                )),
                                Some(path) => io.reads.push(path.to_string()),
                                None => io
                                    .unresolved
                                    .push((FILE, "awk getline file is not a literal")),
                            }
                            break;
                        }
                        AwkToken::Name(_)
                        | AwkToken::Number(_)
                        | AwkToken::Punct("$" | "++" | "--") => {}
                        AwkToken::Newline
                        | AwkToken::Punct(
                            ";" | "}" | ")" | "]" | "," | "&&" | "||" | ">" | ">=" | "<=" | "=="
                            | "!=" | "?" | ":" | "~" | "" | "+" | "-" | "*" | "/" | "%" | "^",
                        ) => break,
                        _ => {
                            io.unresolved
                                .push((FILE, "awk getline target is not modeled"));
                            break;
                        }
                    }
                    j += 1;
                }
            }
            AwkToken::Name(name) if name == "print" || name == "printf" => {
                // The statement's first unbracketed `>`, `>>` or `|` redirects
                // its output; the target runs to the end of the statement.
                let mut depth = 0usize;
                let mut j = i + 1;
                while let Some(token) = tokens.get(j) {
                    match token {
                        AwkToken::Punct("(" | "[") => depth += 1,
                        AwkToken::Punct(")" | "]") if depth > 0 => depth -= 1,
                        AwkToken::Punct(";" | "}" | ")" | "]") => break,
                        AwkToken::Newline
                            if !matches!(
                                tokens.get(j - 1),
                                Some(AwkToken::Punct("," | "&&" | "||"))
                            ) =>
                        {
                            break;
                        }
                        AwkToken::Punct(op @ (">" | ">>" | "|")) if depth == 0 => {
                            let start = j + 1;
                            let mut end = start;
                            while tokens.get(end).is_some_and(|token| {
                                !matches!(token, AwkToken::Newline | AwkToken::Punct(";" | "}"))
                            }) {
                                end += 1;
                            }
                            let target = awk_expression(&tokens[start..end]);
                            if *op == "|" {
                                io.fed_sockets
                                    .extend(fed_sockets(&tokens[start..end], start));
                            }
                            match (*op, target) {
                                ("|", Some(command)) => io
                                    .commands
                                    .push((command, "awk output pipe command is not a literal")),
                                ("|", None) => io
                                    .unresolved
                                    .push((COMMAND, "awk output pipe command is not a literal")),
                                (op, Some(target)) => match target.as_literal() {
                                    Some("/dev/stdout" | "/dev/stderr" | "-") => {}
                                    Some(path) if socket(path) => io.unresolved.push((
                                        NETWORK,
                                        "awk output goes to a gawk network special file",
                                    )),
                                    _ => io.writes.push((target, op == ">>")),
                                },
                                (_, None) => io
                                    .unresolved
                                    .push((FILE, "awk output file is not a literal")),
                            }
                            break;
                        }
                        _ => {}
                    }
                    j += 1;
                }
            }
            _ => {}
        }
    }
    Ok(io)
}

fn record_field_headers(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    input: FieldInput<'_>,
    separator: FieldSeparator,
    fields: &[PrintedField],
) {
    let path = match input {
        FieldInput::Operand(read) => match builder.effect_resource(read as usize) {
            Some(ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            }) => Some(path.as_str()),
            _ => None,
        },
        FieldInput::Stdin { path, .. } => Some(path),
    };
    let Some(path) = path else {
        return;
    };
    let source = ctx.nest.resolve_source_candidate(
        builder,
        path,
        SourceNamespace::Host,
        SourcePurpose::InvocationInput,
    );
    let bytes = match source {
        SourceCandidate::Source(bytes)
        | SourceCandidate::Written {
            bytes,
            conditional: false,
            ..
        } => bytes,
        _ => return,
    };
    let line = bytes
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    let Ok(line) = std::str::from_utf8(line) else {
        return;
    };
    if line.is_empty() {
        return;
    }
    let last = fields
        .contains(&PrintedField::Last)
        .then(|| uniform_record_width(&bytes, separator, line))
        .flatten();
    let mut numbers = Vec::new();
    let mut headers = Vec::new();
    for (index, header) in separator.split(line).enumerate() {
        let number = index + 1;
        if header.len() <= 256
            && (last == Some(number) || fields.contains(&PrintedField::Number(number as u32)))
        {
            numbers.push(AttrValue::Int(number as i64));
            headers.push(AttrValue::String(header.to_owned()));
        }
    }
    if !numbers.is_empty() {
        let evidence = [
            ("awk_field_numbers".into(), AttrValue::List(numbers)),
            ("awk_field_headers".into(), AttrValue::List(headers)),
        ];
        match input {
            FieldInput::Operand(read) => builder.extend_effect_evidence(read as usize, evidence),
            FieldInput::Stdin { read, .. } => {
                read.evidence.replace(evidence.into());
            }
        }
    }
}

fn uniform_record_width(bytes: &[u8], separator: FieldSeparator, first: &str) -> Option<usize> {
    let text = std::str::from_utf8(bytes).ok()?;
    if text.contains('\0') {
        return None;
    }
    let width = separator.split(first).count();
    (width > 0
        && text
            .split_terminator('\n')
            .skip(1)
            .all(|record| !record.is_empty() && separator.split(record).count() == width))
    .then_some(width)
}
