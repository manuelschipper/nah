//! Code from outside the request that `Invoke-Expression` runs in the
//! session: a web response body (read by `web_requests::remote_content`),
//! the clipboard (`Get-Clipboard`), a string decoded from base64
//! (`[Convert]::FromBase64String`), or a line read from a TCP connection the
//! script opened (`System.Net.Sockets.TcpClient`). Each is a source effect
//! (`network.download`, `process.stream_transform`, `network.connect`) whose
//! bytes are transferred into one `process.code_execution`, the evidence
//! `untrusted-code/remote-script-run`, `hidden-payload-run` and
//! `reverse-shell-open` read. A `$name` variable carries a source from the
//! statement that assigned it to the one that runs it.
//!
//! Unsupported: a decode the grammar does not name (a character array joined
//! back, `-bxor`, a compressed stream), which stays the boundary the command
//! grammar raises for it.

use effinterp_proto::{
    AttrValue, BoundaryClass, BoundaryReason, Effect, Modality, Operation, ProvenanceKind,
    ProvenanceRef, RequestAssurance, ResourceExpr,
};

use crate::builder::PlanBuilder;
use crate::nest::Nest;
use crate::resource_transfer::TransferBinding;
use crate::value::unresolved_resource;

use super::ps_words::{parenthesized, ps_statement_words, ps_word, variable_index};
use super::web_requests::{DownloadExpression, remote_content};
use super::{Session, powershell_unsupported_boundary};

/// Where the code an expression evaluates to comes from.
pub(super) enum CodeSource {
    /// A web response body, from the literal URL when there is one.
    Download(Option<String>),
    /// What the clipboard holds.
    Clipboard,
    /// A string decoded from base64.
    Decoded,
    /// A source effect an earlier statement stated, which a variable holds.
    Stated(u32),
    /// Nested past the unwrap limit; the limit boundary is recorded.
    Saturated,
}

/// What a session variable holds that the grammar follows: code from one of
/// the sources above, or a TCP connection (the client, its stream or a reader
/// over it) whose lines are such code once read.
#[derive(Clone, Copy)]
pub(super) enum UntrustedValue {
    /// The source effect of code the variable holds.
    Code(u32),
    /// The `network.connect` of the connection the variable reads from.
    Connection(u32),
}

/// The code source `expression` evaluates to, or `None` for any other
/// expression: a download, `Get-Clipboard`, a base64 decode, or a variable
/// or a connection read that holds one.
pub(super) fn code_source(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &Session,
    expression: &str,
    node: ProvenanceRef,
) -> Option<CodeSource> {
    if let Some(download) = remote_content(builder, nest, session, expression, node) {
        return Some(match download {
            DownloadExpression::Content(url) => CodeSource::Download(url),
            DownloadExpression::Saturated => CodeSource::Saturated,
        });
    }
    let mut expression = expression.trim();
    while let Some(inner) = parenthesized(expression) {
        expression = inner.trim();
    }
    if clipboard_read(expression) {
        return Some(CodeSource::Clipboard);
    }
    if base64_decode(expression) {
        return Some(CodeSource::Decoded);
    }
    // An encoding turns the bytes a variable holds into the same code.
    let expression = encoded_string_argument(expression).unwrap_or(expression);
    let (name, call) = variable_call(expression)?;
    match (session.untrusted_value(name)?, call) {
        (UntrustedValue::Code(source), "") => Some(CodeSource::Stated(source)),
        (UntrustedValue::Connection(connect), call) if reads_text(call) => {
            Some(CodeSource::Stated(connect))
        }
        _ => None,
    }
}

/// `$name` and what follows it, such as `.ReadLine()`.
fn variable_call(expression: &str) -> Option<(&str, &str)> {
    let rest = expression.strip_prefix('$')?;
    let end = rest
        .find(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .unwrap_or(rest.len());
    let (name, call) = rest.split_at(end);
    (!name.is_empty()).then_some((name, call.trim()))
}

/// The methods of a stream reader that return the text a connection sent
/// (System.IO.StreamReader).
fn reads_text(call: &str) -> bool {
    let call = call.to_ascii_lowercase();
    [".readline()", ".readtoend()"].contains(&call.as_str())
}

/// `Get-Clipboard`, with `-Raw` or `-Format Text` at most: the clipboard's text.
fn clipboard_read(expression: &str) -> bool {
    let Ok(parsed) = ps_statement_words(expression) else {
        return false;
    };
    let Some((head, arguments)) = parsed.words.split_first() else {
        return false;
    };
    let switch = |index: usize, name: &str| {
        arguments
            .get(index)
            .is_some_and(|word| !word.quoted && word.text.eq_ignore_ascii_case(name))
    };
    !head.quoted
        && head.text.eq_ignore_ascii_case("Get-Clipboard")
        && parsed.redirections.is_empty()
        && match arguments.len() {
            0 => true,
            1 => switch(0, "-Raw"),
            2 => switch(0, "-Format") && switch(1, "Text"),
            _ => false,
        }
}

/// The argument of `[Text.Encoding]::NAME.GetString(ARGUMENT)`, which makes a
/// string of ARGUMENT's bytes.
fn encoded_string_argument(expression: &str) -> Option<&str> {
    let lowercase = expression.to_ascii_lowercase();
    let rest = ENCODING_TYPES
        .iter()
        .find_map(|name| lowercase.strip_prefix(name))?
        .strip_prefix("::")?;
    let (encoding, call) = rest.split_once('.')?;
    let named = !encoding.is_empty()
        && encoding
            .chars()
            .all(|character| character.is_ascii_alphanumeric());
    // ASCII lowercasing keeps every byte offset.
    named
        .then(|| call.strip_prefix("getstring"))
        .flatten()
        .filter(|arguments| arguments.starts_with('('))
        .and_then(|arguments| parenthesized(&expression[expression.len() - arguments.len()..]))
        .map(str::trim)
}

/// The spellings of the .NET types whose calls decode base64, in lowercase;
/// `System.` is implied in a type name.
const CONVERT_TYPES: &[&str] = &["[system.convert]", "[convert]"];
const ENCODING_TYPES: &[&str] = &["[system.text.encoding]", "[text.encoding]"];

/// `[Convert]::FromBase64String(VALUE)`, or the string an encoding makes of
/// it, `[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(VALUE))`:
/// bytes decoded from a literal string or a variable. Other arguments can
/// evaluate commands of their own, so they stay with the statement grammar.
fn base64_decode(expression: &str) -> bool {
    let decoded = encoded_string_argument(expression).unwrap_or(expression);
    let lowercase = decoded.to_ascii_lowercase();
    let Some(arguments) = CONVERT_TYPES
        .iter()
        .find_map(|name| lowercase.strip_prefix(name))
        .and_then(|call| call.strip_prefix("::frombase64string"))
        .filter(|arguments| arguments.starts_with('('))
        .and_then(|rest| parenthesized(&decoded[decoded.len() - rest.len()..]))
    else {
        return false;
    };
    let argument = arguments.trim();
    if let Some((_, suffix)) = variable_call(argument) {
        return suffix.is_empty() || variable_index(suffix);
    }
    matches!(ps_word(argument), Ok((word, "")) if word.leading_quote && !word.expandable && word.elements.is_empty())
}

/// The connection an assigned expression opens or reads from: `New-Object
/// System.Net.Sockets.TcpClient('HOST', PORT)` or `[...TcpClient]::new(...)`
/// opens one to HOST:PORT (`network.connect`); `$client.GetStream()` and a
/// `System.IO.StreamReader` over a connection read from the same one.
/// `None` for any other expression.
pub(super) fn connection_value(
    builder: &mut PlanBuilder,
    session: &Session,
    expression: &str,
    node: ProvenanceRef,
) -> Option<u32> {
    let mut expression = expression.trim();
    while let Some(inner) = parenthesized(expression) {
        expression = inner.trim();
    }
    if let Some((name, call)) = variable_call(expression)
        && call.eq_ignore_ascii_case(".GetStream()")
        && let Some(UntrustedValue::Connection(connect)) = session.untrusted_value(name)
    {
        return Some(connect);
    }
    let (type_name, arguments) = constructed_object(expression)?;
    if type_name == "system.io.streamreader" {
        let (name, call) = variable_call(arguments.trim())?;
        let stream = call.is_empty() || call.eq_ignore_ascii_case(".GetStream()");
        return match session.untrusted_value(name)? {
            UntrustedValue::Connection(connect) if stream => Some(connect),
            _ => None,
        };
    }
    if type_name != "system.net.sockets.tcpclient" {
        return None;
    }
    let (word, "") = ps_word(arguments.trim()).ok()? else {
        return None;
    };
    let [host, port] = word.elements.as_slice() else {
        return None;
    };
    if word.expandable || host.is_empty() || port.parse::<u16>().is_err() {
        return None;
    }
    let endpoint = crate::value::url_endpoint_resource(&format!("tcp://{host}:{port}"));
    let connect = untrusted_effect(
        builder,
        "network.connect",
        endpoint,
        Default::default(),
        node,
        "powershell/tcpclient-connect@v1",
    );
    builder.effect(connect)
}

/// The `System.`-qualified lowercase type name and the argument text of
/// `New-Object TYPE(ARGS)`, `New-Object -TypeName TYPE -ArgumentList ARGS`
/// or `[TYPE]::new(ARGS)`.
fn constructed_object(expression: &str) -> Option<(String, &str)> {
    // ASCII lowercasing keeps every byte offset, so a part of `lowercase`
    // names the same span of `expression`.
    let lowercase = expression.to_ascii_lowercase();
    let (type_name, arguments, grouped) = if let Some(rest) = lowercase.strip_prefix('[') {
        let (type_name, call) = rest.split_once(']')?;
        let arguments = call.strip_prefix("::new")?;
        if !arguments.starts_with('(') {
            return None;
        }
        (type_name, arguments, true)
    } else {
        let rest = lowercase.strip_prefix("new-object")?;
        if !rest.starts_with(char::is_whitespace) {
            return None;
        }
        let rest = rest.trim_start();
        let rest = rest
            .strip_prefix("-typename")
            .filter(|rest| rest.starts_with(char::is_whitespace))
            .map_or(rest, str::trim_start);
        let end = rest
            .find(|character: char| character == '(' || character.is_whitespace())
            .unwrap_or(rest.len());
        let (type_name, after) = rest.split_at(end);
        let after = after.trim_start();
        let after = after
            .strip_prefix("-argumentlist")
            .filter(|after| after.starts_with(char::is_whitespace))
            .map_or(after, str::trim_start);
        (type_name, after, after.starts_with('('))
    };
    let arguments = &expression[expression.len() - arguments.len()..];
    let arguments = if grouped {
        parenthesized(arguments)?
    } else {
        arguments
    };
    Some((prefixed_type(type_name), arguments))
}

/// A type name as `System.`-qualified, so either spelling compares equal.
fn prefixed_type(name: &str) -> String {
    if name.starts_with("system.") {
        name.to_string()
    } else {
        format!("system.{name}")
    }
}

/// One effect of an untrusted-code model, in the PowerShell process itself.
fn untrusted_effect(
    builder: &mut PlanBuilder,
    operation: &str,
    resource: ResourceExpr,
    attributes: crate::models::common::Attrs,
    node: ProvenanceRef,
    model: &str,
) -> Effect {
    let model = builder.node(
        ProvenanceKind::ModelApplication {
            model: model.into(),
        },
        &[node],
    );
    Effect {
        id: Default::default(),
        operation: Operation::new(operation),
        resource,
        attributes,
        modality: Modality::May,
        request_assurance: RequestAssurance::Exact,
        realm: effinterp_proto::ExecutionRealm::Host,
        condition: None,
        execution: Default::default(),
        provenance: vec![node, model],
    }
}

/// The PowerShell process the code runs in, which a clipboard read or a
/// decode also happens in.
fn interpreter(builder: &PlanBuilder) -> ResourceExpr {
    match builder.launching_command() {
        Some(command) => ResourceExpr::Concrete {
            identity: crate::paths::process_identity_with_cwd(
                &[crate::word::Word::literal(command)],
                builder.current_execution_cwd(),
            ),
        },
        None => unresolved_resource("process"),
    }
}

/// State the effect a code source reads its bytes with, and return its slot:
/// the download, the clipboard read or the decode. A source an earlier
/// statement stated is that statement's effect.
pub(super) fn code_source_effect(
    builder: &mut PlanBuilder,
    source: &CodeSource,
    node: ProvenanceRef,
) -> Option<u32> {
    let transform = |builder: &mut PlanBuilder, transform: &str, model: &str| {
        let process = interpreter(builder);
        let effect = untrusted_effect(
            builder,
            "process.stream_transform",
            process,
            [("transform".to_string(), AttrValue::String(transform.into()))].into(),
            node,
            model,
        );
        builder.effect(effect)
    };
    match source {
        CodeSource::Download(url) => {
            let endpoint = match url.as_deref().and_then(crate::value::parse_url_endpoint) {
                Some(identity) => ResourceExpr::Concrete { identity },
                None => unresolved_resource("network"),
            };
            let effect = untrusted_effect(
                builder,
                "network.download",
                endpoint,
                Default::default(),
                node,
                "powershell/invoke-expression-download@v1",
            );
            builder.effect(effect)
        }
        CodeSource::Clipboard => {
            transform(builder, "clipboard_read", "powershell/get-clipboard@v1")
        }
        CodeSource::Decoded => transform(builder, "decode", "powershell/frombase64string@v1"),
        CodeSource::Stated(source) => Some(*source),
        CodeSource::Saturated => None,
    }
}

/// Run the code `source` supplies through `Invoke-Expression`, in this
/// session's process. The code itself is unknown, so the session is too once
/// it has run; a saturated source states nothing more.
pub(super) fn run_code_source(builder: &mut PlanBuilder, source: CodeSource, node: ProvenanceRef) {
    if matches!(source, CodeSource::Saturated) {
        return;
    }
    let read = code_source_effect(builder, &source, node);
    let process = interpreter(builder);
    let execution = untrusted_effect(
        builder,
        "process.code_execution",
        process,
        [("source".to_string(), AttrValue::String("argument".into()))].into(),
        node,
        "powershell/invoke-expression@v1",
    );
    let execution = builder.effect(execution);
    if let (Some(read), Some(execution)) = (read, execution) {
        builder.transfer_binding(TransferBinding::new(read, execution));
    }
    let mut code = powershell_unsupported_boundary(node);
    code.reason = BoundaryReason::UNMODELED_DYNAMIC_CODE;
    code.class = BoundaryClass::Unresolved;
    code.detail = Some(
        match source {
            CodeSource::Download(_) => "PowerShell Invoke-Expression runs downloaded code",
            CodeSource::Clipboard => "PowerShell Invoke-Expression runs clipboard text",
            CodeSource::Decoded => "PowerShell Invoke-Expression runs decoded text",
            CodeSource::Stated(_) | CodeSource::Saturated => {
                "PowerShell Invoke-Expression runs code from outside the request"
            }
        }
        .into(),
    );
    builder.boundary(code);
}

/// `Invoke-Expression ARG` (or `-Command ARG`), where ARG is an expression in
/// parentheses or `$(...)`, or a variable: the code source ARG evaluates to.
/// `None` where the statement runs anything else.
pub(super) fn invoked_code_source(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &Session,
    statement: &str,
    node: ProvenanceRef,
) -> Option<CodeSource> {
    let statement = statement.trim();
    let name_len = statement
        .find(|character: char| character.is_whitespace() || character == '(')
        .unwrap_or(statement.len());
    let (name, argument) = statement.split_at(name_len);
    if !session.runs_cmdlet(name, "Invoke-Expression") {
        return None;
    }
    let argument = argument.trim();
    let argument = argument
        .strip_prefix('-')
        .and_then(|rest| {
            let (parameter, value) = rest.split_once(char::is_whitespace)?;
            "Command"
                .get(..parameter.len())
                .is_some_and(|prefix| {
                    !parameter.is_empty() && prefix.eq_ignore_ascii_case(parameter)
                })
                .then_some(value.trim_start())
        })
        .unwrap_or(argument);
    // Only an argument in expression mode is evaluated before it is passed;
    // a variable passes the value it holds, or what a method on it returns.
    let variable =
        variable_call(argument).is_some_and(|(_, call)| call.is_empty() || reads_text(call));
    if !argument.starts_with('(') && !argument.starts_with("$(") && !variable {
        return None;
    }
    code_source(builder, nest, session, argument, node)
}
