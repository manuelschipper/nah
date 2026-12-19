//! PowerShell web requests and the code they carry: `Invoke-WebRequest` and
//! `Invoke-RestMethod` downloads and uploads, `System.Net.WebClient`
//! downloads, and the remote content a script block compiles. Content that
//! `Invoke-Expression` runs is `untrusted_code`'s.

use effinterp_proto::{
    AttrValue, BoundaryClass, BoundaryReason, CoverageLevel, Domain, Effect, Modality, Operation,
    ProvenanceKind, ProvenanceRef, RequestAssurance, ResourceExpr, ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::nest::Nest;
use crate::resource_transfer::TransferBinding;
use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};

use super::cmdlet_parameters::{
    PsBoundParameters, WEB_REQUEST, bind_cmdlet_parameters, read_cmdlet_parameters,
};
use super::path_resolution::{filesystem_effect, refused_expansion, resolved_path};
use super::ps_words::{
    PsExpansion, PsWord, leading_group, parenthesized, ps_statement_words, ps_word,
};
use super::subexpression_arguments::{content_subexpression, is_content_subexpression};
use super::{
    Session, VARIABLE_PARAMETERS, powershell_boundary, powershell_unsupported_boundary,
    session_variable,
};

/// `Invoke-WebRequest` and `Invoke-RestMethod` with `-OutFile` store the
/// response body in that file; with `-InFile` or `-Body` they send that file
/// or value to the URI, whatever the method. Without `-OutFile` the response
/// reaches the success stream.
pub(super) fn web_request(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    arguments: &[PsWord],
    location: Option<&str>,
    node: ProvenanceRef,
) -> bool {
    let bound = match bind_cmdlet_parameters(builder, node, arguments, &WEB_REQUEST) {
        Ok(bound) => bound,
        Err(detail) => {
            powershell_boundary(builder, node, detail);
            return false;
        }
    };
    // Only -Body and the common variable parameters read a `$name`
    // argument here, and only -Body a subexpression's output; anywhere else
    // its value is unknown.
    let readable = ["Body"]
        .iter()
        .chain(VARIABLE_PARAMETERS)
        .filter_map(|parameter| bound.word(parameter))
        .collect::<Vec<_>>();
    if arguments
        .iter()
        .enumerate()
        .any(|(index, argument)| session_variable(argument) && !readable.contains(&index))
    {
        powershell_boundary(
            builder,
            node,
            "PowerShell web request argument is a variable the grammar cannot read",
        );
        return false;
    }
    if bound.bound("InFile") || bound.bound("Body") {
        return upload(builder, nest, session, arguments, &bound, location, node);
    }
    let (Ok(Some(uri)), Ok(file)) = (bound.value("Uri"), bound.value("OutFile")) else {
        powershell_boundary(
            builder,
            node,
            "PowerShell web request does not name one URI and at most one -OutFile",
        );
        return false;
    };
    let complete = web_request_complete(builder, arguments, &bound, node);
    let Some(file) = file else {
        let method = bound.value("Method").ok().flatten();
        if let Some(request) = web_response_request(builder, uri, method, node) {
            send_expanded_environment(builder, arguments, &bound, request);
        }
        return complete;
    };
    let start = builder.effects_len();
    let downloaded = download(
        builder,
        nest,
        uri,
        file,
        location,
        node,
        "powershell/invoke-webrequest@v1",
    );
    send_with_download(builder, arguments, &bound, start);
    downloaded && complete
}

/// The -Body argument whose subexpression the request model walks while it
/// binds the produced bytes to the upload.
pub(super) fn content_subexpression_argument(
    session: &Session,
    arguments: &[PsWord],
) -> Option<usize> {
    let bound = read_cmdlet_parameters(arguments, &WEB_REQUEST).ok()?;
    let index = bound.word("Body")?;
    let body = &arguments[index];
    (!body.runs_nested_statements || is_content_subexpression(session, body)).then_some(index)
}

/// A request to `uri` whose response the cmdlet writes to its success
/// stream: a `network.request` with the method `-Method` names, GET by
/// default. Where the response goes after that is the pipeline's.
fn web_response_request(
    builder: &mut PlanBuilder,
    uri: &str,
    method: Option<&str>,
    node: ProvenanceRef,
) -> Option<u32> {
    let model = builder.node(
        ProvenanceKind::ModelApplication {
            model: "powershell/invoke-webrequest-response@v1".into(),
        },
        &[node],
    );
    let endpoint = match crate::value::parse_url_endpoint(uri) {
        Some(identity) => ResourceExpr::Concrete { identity },
        None => unresolved_resource("network"),
    };
    let method = method.map_or_else(|| "GET".to_string(), str::to_ascii_uppercase);
    let request = builder.effect(Effect {
        id: Default::default(),
        operation: Operation::new("network.request"),
        resource: endpoint,
        attributes: [("method".to_string(), AttrValue::String(method))].into(),
        modality: Modality::May,
        request_assurance: RequestAssurance::Exact,
        realm: effinterp_proto::ExecutionRealm::Host,
        condition: None,
        execution: Default::default(),
        provenance: vec![node, model],
    });
    builder.declare_coverage(Domain::new("network"), CoverageLevel::Full);
    request
}

/// Whether a web request's binding is complete: a hashtable literal bound to
/// `-Body` or `-Headers` is read here, entry by entry, so it is established
/// when every value is.
fn web_request_complete(
    builder: &mut PlanBuilder,
    arguments: &[PsWord],
    bound: &PsBoundParameters,
    node: ProvenanceRef,
) -> bool {
    bound.complete_reading(builder, node, "Invoke-WebRequest", |name, index| {
        matches!(name, "Body" | "Headers") && established_dictionary(&arguments[index])
    })
}

/// A hashtable literal whose every value is a word the analysis knows.
fn established_dictionary(word: &PsWord) -> bool {
    !word.entries.is_empty()
        && word.entries.iter().all(|entry| {
            !matches!(
                entry.value.expansion,
                PsExpansion::Unestablished | PsExpansion::Subexpression
            )
        })
}

/// The environment values expanded into a web request's `-Body`, `-Uri` or
/// `-Headers` leave with the request `sent`: each read is marked
/// `sent_in_request`, as the shell marks a value it expands into an argument
/// curl sends, and its bytes are bound to the request. Where the request's
/// one computed value is an established authentication header to an HTTPS
/// URI (`request_authentication_header`), the request carries
/// `authentication_header` and `authentication_bound`.
fn send_expanded_environment(
    builder: &mut PlanBuilder,
    arguments: &[PsWord],
    bound: &PsBoundParameters,
    sent: u32,
) {
    if let Some(kind) = request_authentication_header(builder, arguments, bound) {
        builder.set_model_effect_attribute(
            sent as usize,
            "authentication_header",
            AttrValue::String(kind.into()),
        );
        builder.set_model_effect_attribute(
            sent as usize,
            "authentication_bound",
            AttrValue::Bool(true),
        );
    }
    for read in ["Body", "Uri", "Headers"]
        .into_iter()
        .filter_map(|parameter| bound.word(parameter))
        .flat_map(|index| arguments[index].environment_reads.clone())
    {
        builder.set_effect_attribute(read as usize, "sent_in_request", AttrValue::Bool(true));
        builder.transfer_binding(TransferBinding::new(read, sent));
    }
}

/// The scheme of a request's one computed value when it is an
/// `Authorization: Bearer` or `token` header written as one `-Headers`
/// hashtable entry that ends with one environment value, sent to a literal
/// HTTPS URI. Any other computed value (in the URI, the body or another
/// header) leaves the request uncertified. The cmdlets follow redirects and
/// drop only `Authorization` from them, so other authentication headers stay
/// uncertified.
fn request_authentication_header(
    builder: &PlanBuilder,
    arguments: &[PsWord],
    bound: &PsBoundParameters,
) -> Option<&'static str> {
    let uri = bound.literal_value(arguments, "Uri")?;
    if !crate::models::certifiable_https_url(uri)
        || ["Uri", "Body", "InFile"].into_iter().any(|parameter| {
            bound
                .word(parameter)
                .is_some_and(|index| !arguments[index].environment_reads.is_empty())
        })
    {
        return None;
    }
    let headers = &arguments[bound.word("Headers")?];
    if !established_dictionary(headers) {
        return None;
    }
    let mut computed = headers
        .entries
        .iter()
        .filter(|entry| !entry.value.environment_reads.is_empty());
    let entry = computed.next()?;
    if computed.next().is_some() {
        return None;
    }
    let [(bytes, read)] = entry.value.environment_value_ranges.as_slice() else {
        return None;
    };
    if bytes.end != entry.value.text.len() || entry.value.environment_reads != [*read] {
        return None;
    }
    let Some(ResourceExpr::Concrete {
        identity: ResourceIdentity::EnvironmentVariable { name },
    }) = builder.effect_resource(*read as usize)
    else {
        return None;
    };
    let header = Word::new(vec![
        WordPart::Literal(format!(
            "{}: {}",
            entry.key,
            &entry.value.text[..bytes.start]
        )),
        WordPart::Env(name.clone()),
    ]);
    crate::models::authentication_header_kind(&header)
        .filter(|kind| matches!(*kind, "bearer" | "token"))
}

/// A request that saves its response with `-OutFile` sends its `-Uri` and
/// headers all the same: `send_expanded_environment` reads them for the
/// download the request states from effect `start` on.
fn send_with_download(
    builder: &mut PlanBuilder,
    arguments: &[PsWord],
    bound: &PsBoundParameters,
    start: usize,
) {
    if let Some(download) = (start..builder.effects_len())
        .find(|&effect| builder.effect_operation(effect) == Some("network.download"))
    {
        send_expanded_environment(builder, arguments, bound, download as u32);
    }
}

/// A web request that sends `-InFile`'s file or `-Body`'s value to its URI.
/// The body's sources are the file `-InFile` reads, the Get-Content read a
/// `-Body $name` variable holds, or every file a `-Body (Get-Content PATH)`
/// subexpression reads. A literal body has none.
///
/// The bytes leave whatever the method: a GET sends a dictionary body as the
/// URI's query and, in PowerShell 7, any other body as the request content,
/// and an omitted `-Method` is GET. The response goes to `-OutFile` when the
/// request names one, otherwise to the success stream.
fn upload(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    arguments: &[PsWord],
    bound: &PsBoundParameters,
    location: Option<&str>,
    node: ProvenanceRef,
) -> bool {
    let (Ok(Some(uri)), Ok(in_file), Ok(out_file)) = (
        bound.value("Uri"),
        bound.value("InFile"),
        bound.value("OutFile"),
    ) else {
        powershell_boundary(
            builder,
            node,
            "PowerShell web request does not name one URI, one body and at most one -OutFile",
        );
        return false;
    };
    // PowerShell refuses to bind both: the request is never sent.
    if bound.bound("InFile") && bound.bound("Body") {
        powershell_boundary(
            builder,
            node,
            "PowerShell web request combines -InFile and -Body",
        );
        return false;
    }
    let mut complete = web_request_complete(builder, arguments, bound, node);
    let model = "powershell/invoke-webrequest-upload@v1";
    let sources = if bound.bound("InFile") {
        match in_file {
            Some(file) => {
                let Some(resource) =
                    resolved_path(builder, nest, file, false, location, node, "upload")
                else {
                    return false;
                };
                filesystem_effect(
                    builder,
                    "filesystem.read",
                    resource,
                    crate::models::common::program_input_attrs(),
                    node,
                    model,
                )
                .into_iter()
                .collect()
            }
            None => Vec::new(),
        }
    } else if bound.bound("Body") {
        match bound.word("Body").map(|index| &arguments[index]) {
            // `-Body (Get-Content PATH)` sends what the read returns. Any
            // other command's output is a body the grammar does not read; the
            // request is still sent.
            Some(body) if body.expansion == PsExpansion::Subexpression => {
                match content_subexpression(builder, nest, session, body, location, node, false) {
                    Some((read, reads)) => {
                        complete &= read;
                        reads
                    }
                    None => {
                        refused_expansion(builder, node, &body.expansion);
                        complete = false;
                        Vec::new()
                    }
                }
            }
            // The request is still sent; only what its body carries is
            // unknown.
            Some(body) if session_variable(body) => {
                let content = session.content(body);
                if content.is_none() {
                    powershell_boundary(
                        builder,
                        node,
                        "PowerShell web request body is a variable the grammar cannot read",
                    );
                    complete = false;
                }
                content.into_iter().collect()
            }
            _ => Vec::new(),
        }
    } else {
        Vec::new()
    };
    let model = builder.node(
        ProvenanceKind::ModelApplication {
            model: model.into(),
        },
        &[node],
    );
    let endpoint = match crate::value::parse_url_endpoint(uri) {
        Some(identity) => ResourceExpr::Concrete { identity },
        None => unresolved_resource("network"),
    };
    let sent = builder.effect(Effect {
        id: Default::default(),
        operation: Operation::new("network.upload"),
        resource: endpoint,
        attributes: Default::default(),
        modality: Modality::May,
        request_assurance: RequestAssurance::Exact,
        realm: effinterp_proto::ExecutionRealm::Host,
        condition: None,
        execution: Default::default(),
        provenance: vec![node, model],
    });
    if let Some(sent) = sent {
        for source in sources {
            builder.transfer_binding(TransferBinding::new(source, sent));
        }
        send_expanded_environment(builder, arguments, bound, sent);
    }
    builder.declare_coverage(Domain::new("network"), CoverageLevel::Full);
    match out_file {
        Some(file) => {
            let start = builder.effects_len();
            let downloaded = download(
                builder,
                nest,
                uri,
                file,
                location,
                node,
                "powershell/invoke-webrequest@v1",
            );
            send_with_download(builder, arguments, bound, start);
            downloaded && complete
        }
        None => {
            let method = bound.value("Method").ok().flatten();
            web_response_request(builder, uri, method, node);
            complete
        }
    }
}

/// The `System.Net.WebClient` constructions whose `DownloadFile` call this
/// grammar reads, written in lowercase with single spaces.
const WEBCLIENT_RECEIVERS: &[&str] = &[
    "(new-object system.net.webclient)",
    "(new-object net.webclient)",
    "(new-object -typename system.net.webclient)",
    "(new-object -typename net.webclient)",
    "[system.net.webclient]::new()",
    "[net.webclient]::new()",
];

/// `(New-Object System.Net.WebClient).DownloadFile(URL, FILE)` stores the
/// response body in FILE. Returns `None` for any other statement.
pub(super) fn webclient_download(
    builder: &mut PlanBuilder,
    nest: &Nest,
    statement: &str,
    node: ProvenanceRef,
) -> Option<bool> {
    let statement = statement.trim();
    let lowercase = statement.to_ascii_lowercase();
    let (receiver, call) = lowercase.split_once(".downloadfile(")?;
    let receiver = receiver
        .split_ascii_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if !WEBCLIENT_RECEIVERS.contains(&receiver.as_str()) {
        return None;
    }
    // Lowercasing keeps every byte offset, so the call's arguments are the
    // same span of the original statement.
    let arguments = statement[statement.len() - call.len()..]
        .strip_suffix(')')
        .map(|arguments| ps_word(arguments.trim()));
    let elements = match &arguments {
        Some(Ok((word, rest))) if rest.is_empty() && word.quoted && !word.expandable => {
            word.elements.as_slice()
        }
        _ => &[],
    };
    let [url, file] = elements else {
        powershell_boundary(
            builder,
            node,
            "PowerShell WebClient.DownloadFile does not pass two literal strings",
        );
        return Some(false);
    };
    // .NET resolves a relative file against the process directory, which
    // the current location does not set.
    Some(download(
        builder,
        nest,
        url,
        file,
        None,
        node,
        "powershell/webclient-downloadfile@v1",
    ))
}

/// A download expression [`remote_content`] recognized.
pub(super) enum DownloadExpression {
    /// A web response body, from the literal URL when there is one.
    Content(Option<String>),
    /// Nested past the unwrap limit; the limit boundary is recorded.
    Saturated,
}

/// The value of an expression that is a web response body: a web request
/// without `-OutFile`, its `.Content`, or `WebClient.DownloadString`, inside
/// any `(...)` or `$(...)`. `None` for any other expression. Each unwrapped
/// layer is charged to the analysis budget and the layers are bounded by
/// `max_value_depth`, past which the expression is left unexplained.
pub(super) fn remote_content(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &Session,
    expression: &str,
    node: ProvenanceRef,
) -> Option<DownloadExpression> {
    let mut expression = expression.trim();
    let mut layers = 0;
    loop {
        if !crate::nest::charge_analysis_steps(builder, nest.budget, 1, None) {
            return Some(DownloadExpression::Saturated);
        }
        let lowercase = expression.to_ascii_lowercase();
        let inner = match parenthesized(expression) {
            Some(inner) => Some(inner),
            None => match lowercase.strip_suffix(".content") {
                Some(receiver) => Some(parenthesized(&expression[..receiver.len()])?),
                None => None,
            },
        };
        let Some(inner) = inner else { break };
        layers += 1;
        if layers > nest.limits.max_value_depth {
            let mut saturated = powershell_unsupported_boundary(node);
            saturated.reason = BoundaryReason::LIMIT_SATURATED;
            saturated.class = BoundaryClass::Limit;
            saturated.limit = Some("max_value_depth".into());
            builder.boundary(saturated);
            return Some(DownloadExpression::Saturated);
        }
        expression = inner.trim();
    }
    let lowercase = expression.to_ascii_lowercase();
    if let Some((receiver, call)) = lowercase.split_once(".downloadstring(") {
        let receiver = receiver
            .split_ascii_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if !WEBCLIENT_RECEIVERS.contains(&receiver.as_str()) {
            return None;
        }
        let argument = expression[expression.len() - call.len()..].strip_suffix(')')?;
        return Some(DownloadExpression::Content(
            match ps_word(argument.trim()) {
                Ok((url, rest)) if rest.is_empty() && url.quoted && !url.expandable => {
                    Some(url.text)
                }
                _ => None,
            },
        ));
    }
    let parsed = ps_statement_words(expression).ok()?;
    let (head, arguments) = parsed.words.split_first()?;
    if !parsed.redirections.is_empty()
        || head.quoted
        || !(session.runs_cmdlet(&head.text, "Invoke-WebRequest")
            || session.runs_cmdlet(&head.text, "Invoke-RestMethod"))
    {
        return None;
    }
    // A request that sends a body keeps the upload grammar, and one that
    // stores the response in a file returns none of it.
    let bound = read_cmdlet_parameters(arguments, &WEB_REQUEST).ok()?;
    if bound.unbound > 0
        || bound.has_unknown()
        || ["OutFile", "InFile", "Body"]
            .iter()
            .any(|name| bound.bound(name))
    {
        return None;
    }
    let uri = bound.value("Uri").ok()??;
    Some(DownloadExpression::Content(
        (!uri.contains('$')).then(|| uri.to_string()),
    ))
}

/// The spellings of the ScriptBlock type; `System.` is implied in a type name.
const SCRIPTBLOCK_TYPES: &[&str] = &[
    "[scriptblock]",
    "[management.automation.scriptblock]",
    "[system.management.automation.scriptblock]",
];

/// A downloaded script block that runs. The block is
/// `[scriptblock]::Create(DOWNLOAD)`, possibly grouped, or a variable an
/// earlier statement assigned one to. It runs under `&` or `.`, with or
/// without arguments; through `.Invoke()`, `.InvokeReturnAsIs()` or
/// `.InvokeWithContext()`; or as the script block of a local
/// `Invoke-Command`. `Create` only compiles its string; the call and
/// dot-source operators, the invoke methods and Invoke-Command run it
/// (about_Operators, ScriptBlock.Create, ScriptBlock.InvokeWithContext,
/// Invoke-Command).
pub(super) fn invoked_scriptblock_content(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &Session,
    statement: &str,
    node: ProvenanceRef,
) -> Option<DownloadExpression> {
    let statement = statement.trim();
    let name_len = statement
        .find(|character: char| character.is_whitespace() || character == '(')
        .unwrap_or(statement.len());
    let (name, arguments) = statement.split_at(name_len);
    let block = match statement.strip_prefix(['&', '.']) {
        // Arguments after the block are passed to it.
        Some(rest)
            if rest.starts_with(|character: char| {
                character.is_whitespace() || matches!(character, '(' | '$')
            }) =>
        {
            let (block, after) = scriptblock(session, rest)?;
            (after.is_empty() || after.starts_with(char::is_whitespace)).then_some(block)?
        }
        _ if session.runs_cmdlet(name, "Invoke-Command") => {
            let arguments = arguments.trim_start();
            let block = arguments
                .split_once(char::is_whitespace)
                .filter(|(parameter, _)| {
                    ["-ScriptBlock", "-Command"]
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case(parameter))
                })
                .map_or(arguments, |(_, block)| block);
            let (block, after) = scriptblock(session, block)?;
            // Only the block's own parameters may follow; any other, such
            // as a computer, session or container, may run it somewhere else.
            // A negative number is an argument value, not a parameter.
            after
                .split_whitespace()
                .filter(|token| {
                    token
                        .strip_prefix('-')
                        .is_some_and(|name| !name.starts_with(|c: char| c.is_ascii_digit()))
                })
                .all(|parameter| {
                    ["-ArgumentList", "-Args", "-NoNewScope"]
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case(parameter))
                })
                .then_some(block)?
        }
        _ => {
            let (block, after) = scriptblock(session, statement)?;
            let after = after.trim_start().to_ascii_lowercase();
            [".invoke(", ".invokereturnasis(", ".invokewithcontext("]
                .iter()
                .any(|method| after.starts_with(method))
                .then_some(block)?
        }
    };
    match block {
        Block::Create(argument) => remote_content(builder, nest, session, argument, node),
        Block::Variable(url) => Some(DownloadExpression::Content(url)),
    }
}

/// A script block expression.
enum Block<'a> {
    /// `[scriptblock]::Create(...)` of this string argument.
    Create(&'a str),
    /// A variable holding a block compiled from a download of this URL.
    Variable(Option<String>),
}

/// The script block that opens `expression`, and the text after it.
fn scriptblock<'a>(session: &Session, expression: &'a str) -> Option<(Block<'a>, &'a str)> {
    let expression = expression.trim_start();
    let Some(rest) = expression.strip_prefix('$') else {
        let (argument, after) = scriptblock_create(expression)?;
        return Some((Block::Create(argument), after));
    };
    let end = rest
        .find(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .unwrap_or(rest.len());
    let (name, after) = rest.split_at(end);
    let (_, url) = session
        .remote_blocks
        .iter()
        .rev()
        .find(|(bound, _)| bound.eq_ignore_ascii_case(name))?;
    Some((Block::Variable(url.clone()), after))
}

/// The string argument of a `[scriptblock]::Create(...)` call that opens
/// `expression`, possibly inside grouping parentheses, and the text after it.
pub(super) fn scriptblock_create(expression: &str) -> Option<(&str, &str)> {
    let expression = expression.trim_start();
    if expression.starts_with('(') {
        let (group, after) = leading_group(expression)?;
        let (argument, rest) = scriptblock_create(group)?;
        return rest.trim().is_empty().then_some((argument, after));
    }
    let lowercase = expression.to_ascii_lowercase();
    let rest = SCRIPTBLOCK_TYPES
        .iter()
        .find_map(|name| lowercase.strip_prefix(name))?
        .trim_start()
        .strip_prefix("::create")?
        .trim_start();
    let call = &expression[expression.len() - rest.len()..];
    call.starts_with('(').then(|| leading_group(call))?
}

/// A download of `url` whose body is written to `file`.
fn download(
    builder: &mut PlanBuilder,
    nest: &Nest,
    url: &str,
    file: &str,
    location: Option<&str>,
    node: ProvenanceRef,
    model: &str,
) -> bool {
    let Some(written) = resolved_path(builder, nest, file, false, location, node, "download")
    else {
        return false;
    };
    let model = builder.node(
        ProvenanceKind::ModelApplication {
            model: model.into(),
        },
        &[node],
    );
    let effect = |operation: &str, resource, attributes| Effect {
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
    };
    let endpoint = match crate::value::parse_url_endpoint(url) {
        Some(identity) => ResourceExpr::Concrete { identity },
        None => unresolved_resource("network"),
    };
    let source = builder.effect(effect("network.download", endpoint, Default::default()));
    let destination = builder.effect(effect(
        "filesystem.write",
        written,
        crate::models::common::program_output_attrs(),
    ));
    if let (Some(source), Some(destination)) = (source, destination) {
        builder.transfer_binding(TransferBinding::new(source, destination));
    }
    builder.declare_coverage(Domain::new("network"), CoverageLevel::Full);
    true
}
