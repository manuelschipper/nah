use super::{CommandModel, InvocationCtx, common::arg_node, common::concrete_fs_path};
use crate::value::unresolved_resource;
use crate::{
    SourcePurpose,
    builder::PlanBuilder,
    nest::SourceResolution,
    word::{Word, WordPart},
};
use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain, Effect, ExecutionNodeRef,
    ExecutionRealm, Modality, Operation, ProvenanceRef, ResourceExpr, ResourceIdentity,
};

pub(super) fn gap(
    builder: &mut PlanBuilder,
    provenance: &[ProvenanceRef],
    domains: &[&str],
    reason: BoundaryReason,
    detail: &str,
) {
    scoped_gap(
        builder,
        provenance,
        domains,
        reason,
        BoundaryScope::Invocation,
        detail,
    );
}

/// A gap in what the environment does once the invocation runs: providers,
/// daemons, cluster state and live inventory, not the invocation's own input.
pub(super) fn environment_gap(
    builder: &mut PlanBuilder,
    provenance: &[ProvenanceRef],
    domains: &[&str],
    reason: BoundaryReason,
    detail: &str,
) {
    scoped_gap(
        builder,
        provenance,
        domains,
        reason,
        BoundaryScope::Environment,
        detail,
    );
}

pub(super) fn scoped_gap(
    builder: &mut PlanBuilder,
    provenance: &[ProvenanceRef],
    domains: &[&str],
    reason: BoundaryReason,
    scope: BoundaryScope,
    detail: &str,
) {
    builder.boundary(Boundary {
        reason,
        class: BoundaryClass::Unresolved,
        scope,
        affected_resource: None,
        callee: None,
        domains: domains.iter().map(|d| Domain::new(*d)).collect(),
        provenance: provenance.to_vec(),
        limit: None,
        detail: Some(detail.into()),
    });
}

pub(super) fn emit(
    builder: &mut PlanBuilder,
    provenance: &[ProvenanceRef],
    operation: &str,
    resource: ResourceExpr,
) -> Option<u32> {
    emit_with_attributes(builder, provenance, operation, resource, Default::default())
}

pub(super) fn emit_with_attributes(
    builder: &mut PlanBuilder,
    provenance: &[ProvenanceRef],
    operation: &str,
    resource: ResourceExpr,
    attributes: std::collections::BTreeMap<String, effinterp_proto::AttrValue>,
) -> Option<u32> {
    emit_with_request_assurance(
        builder,
        provenance,
        operation,
        resource,
        attributes,
        effinterp_proto::RequestAssurance::Conservative,
    )
}

fn emit_with_request_assurance(
    builder: &mut PlanBuilder,
    provenance: &[ProvenanceRef],
    operation: &str,
    resource: ResourceExpr,
    attributes: std::collections::BTreeMap<String, effinterp_proto::AttrValue>,
    request_assurance: effinterp_proto::RequestAssurance,
) -> Option<u32> {
    builder.declare_coverage(
        Domain::new(Operation::new(operation).domain()),
        effinterp_proto::CoverageLevel::Full,
    );
    builder.effect(Effect {
        request_assurance,
        id: Default::default(),
        operation: Operation::new(operation),
        resource,
        attributes,
        modality: Modality::May,
        realm: ExecutionRealm::Host,
        condition: None,
        execution: ExecutionNodeRef(0),
        provenance: provenance.to_vec(),
    })
}

fn destroy_attributes() -> std::collections::BTreeMap<String, effinterp_proto::AttrValue> {
    [
        ("mode", effinterp_proto::AttrValue::String("destroy".into())),
        ("whole_stack", effinterp_proto::AttrValue::Bool(true)),
        ("active", effinterp_proto::AttrValue::Bool(true)),
        ("preview", effinterp_proto::AttrValue::Bool(false)),
        ("help", effinterp_proto::AttrValue::Bool(false)),
        ("dry_run", effinterp_proto::AttrValue::Bool(false)),
    ]
    .into_iter()
    .map(|(key, value)| (key.into(), value))
    .collect()
}

fn split_env_args(value: &str) -> Option<Vec<Word>> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut token_started = false;
    let mut single_quoted = false;
    let mut double_quoted = false;
    let mut back_quoted = false;
    let mut dollar_quoted = false;
    let mut escaped = false;
    for character in value.chars() {
        if escaped {
            current.push(character);
            token_started = true;
            escaped = false;
            continue;
        }
        if character == '\\' {
            if single_quoted {
                current.push(character);
                token_started = true;
            } else {
                escaped = true;
            }
            continue;
        }
        if matches!(character, ' ' | '\t' | '\r' | '\n') {
            if single_quoted || double_quoted || back_quoted || dollar_quoted {
                current.push(character);
                token_started = true;
            } else if token_started {
                words.push(Word::literal(std::mem::take(&mut current)));
                token_started = false;
            }
            continue;
        }
        match character {
            '`' if !single_quoted && !double_quoted && !dollar_quoted => {
                back_quoted = !back_quoted;
            }
            ')' if !single_quoted && !double_quoted && !back_quoted => {
                // Terraform pins go-shellwords v1.0.12 with command execution
                // disabled. That parser still toggles its dollar-quote state
                // on a closing parenthesis and retains the byte literally.
                dollar_quoted = !dollar_quoted;
            }
            '(' if !single_quoted && !double_quoted && !back_quoted => {
                if !dollar_quoted && current.ends_with('$') {
                    dollar_quoted = true;
                } else {
                    return None;
                }
            }
            '"' if !single_quoted && !dollar_quoted => {
                double_quoted = !double_quoted;
                token_started = true;
                continue;
            }
            '\'' if !double_quoted && !dollar_quoted => {
                single_quoted = !single_quoted;
                token_started = true;
                continue;
            }
            ';' | '&' | '|' | '<' | '>'
                if !(single_quoted || double_quoted || back_quoted || dollar_quoted) =>
            {
                if character == '>' && current.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                    current.clear();
                    token_started = false;
                }
                break;
            }
            _ => {
                current.push(character);
                token_started = true;
            }
        }
    }
    if escaped || single_quoted || double_quoted || back_quoted || dollar_quoted {
        return None;
    }
    if token_started {
        words.push(Word::literal(current));
    }
    Some(words)
}

fn env_cli_args(
    ctx: &InvocationCtx,
    verb: &str,
    builder: &mut PlanBuilder,
    provenance: &[ProvenanceRef],
) -> Option<Vec<Word>> {
    let verb_name = format!("TF_CLI_ARGS_{verb}");
    // The launchers insert each variable directly after the command, with
    // the command-specific insertion second. Explicit argv stays last.
    let names = [verb_name.clone(), "TF_CLI_ARGS".to_string()];
    let mut injected = Vec::new();
    for name in names {
        let unresolved_injection = ctx
            .nest
            .current_environment_node(&name)
            .is_some_and(|node| {
                builder.source_span(&[node]).is_some_and(|assignment| {
                    (0..builder.effects_len()).any(|effect| {
                        builder.effect_operation(effect) == Some("environment.read")
                            && matches!(
                                builder.effect_resource(effect),
                                Some(ResourceExpr::Concrete {
                                    identity: ResourceIdentity::EnvironmentVariable {
                                        name: read_name
                                    }
                                }) if read_name != "TF_CLI_ARGS" && read_name != &verb_name
                            )
                            && builder
                                .effect_provenance(effect)
                                .and_then(|provenance| builder.source_span(provenance))
                                .is_some_and(|read| {
                                    read.start >= assignment.start && read.end <= assignment.end
                                })
                    })
                })
            });
        super::common::environment_input(builder, ctx, provenance[0], &name);
        if unresolved_injection {
            gap(
                builder,
                provenance,
                &["cloud", "process"],
                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                "Terraform CLI argument environment contains an unresolved injected value",
            );
            return None;
        }
        let Some(value) = ctx.environment_value(&name) else {
            continue;
        };
        let Some(value) = (match value {
            ResourceExpr::Literal { value } => split_env_args(&value),
            _ => None,
        }) else {
            gap(
                builder,
                provenance,
                &["cloud", "process"],
                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                "Terraform CLI argument environment is symbolic or malformed",
            );
            return None;
        };
        injected.extend(value);
    }
    Some(injected)
}

/// Terraform's launcher requires `-chdir=DIR`. OpenTofu's root command
/// also accepts a detached value. The last directory is the selected root.
fn extract_chdir(argv: &mut Vec<Word>, tofu: bool) -> Option<Word> {
    let mut selected = None;
    let mut consumed = Vec::new();
    let mut index = 1;
    while let Some(word) = argv.get(index) {
        let raw = word.render_raw();
        if raw == "--" || !raw.starts_with('-') {
            break;
        }
        if let Some((flag, value)) = word.split_assignment()
            && (flag == "-chdir" || tofu && flag == "--chdir")
            && (tofu || value.as_literal() != Some(""))
        {
            selected = Some((index..index + 1, value));
            consumed.push(index);
        } else if tofu
            && matches!(raw.as_str(), "-chdir" | "--chdir")
            && let Some(value) = argv.get(index + 1)
        {
            selected = Some((index..index + 2, value.clone()));
            consumed.extend([index, index + 1]);
            index += 1;
        }
        index += 1;
    }
    let (range, directory) = selected?;
    if tofu {
        let mut consumed = consumed.into_iter().peekable();
        let mut index = 0;
        argv.retain(|_| {
            let removed = consumed.next_if_eq(&index).is_some();
            index += 1;
            !removed
        });
    } else {
        argv.drain(range);
    }
    directory.nonempty().map(std::borrow::Cow::into_owned)
}

fn verb_index(argv: &[Word]) -> Option<usize> {
    argv.iter()
        .enumerate()
        .skip(1)
        .take_while(|(_, word)| word.as_literal() != Some("--"))
        .find(|(_, word)| {
            let raw = word.render_raw();
            !raw.is_empty() && !raw.starts_with('-')
        })
        .map(|(index, _)| index)
}

fn option_bool(value: Option<&Word>) -> Option<bool> {
    match value {
        None => Some(true),
        Some(value) => match value.as_literal()? {
            "1" | "t" | "T" | "true" | "True" | "TRUE" => Some(true),
            "0" | "f" | "F" | "false" | "False" | "FALSE" => Some(false),
            _ => None,
        },
    }
}

fn tofu_root_information(argv: &[Word]) -> bool {
    let mut help = false;
    let mut version = false;
    for word in argv
        .iter()
        .take_while(|word| word.as_literal() != Some("--"))
    {
        let (flag, value) = match word.split_assignment() {
            Some((flag, value)) => (flag, Some(value)),
            None => (word.as_literal().unwrap_or_default(), None),
        };
        let enabled = match option_bool(value.as_ref()) {
            Some(enabled) => enabled,
            // A symbolic value could unset a previously enabled flag.
            None if value
                .as_ref()
                .is_some_and(|value| value.as_literal().is_none()) =>
            {
                false
            }
            None => continue,
        };
        match flag {
            "-h" | "-help" | "--help" => help = enabled,
            "-v" | "-version" | "--version" => version = enabled,
            _ => {}
        }
    }
    help || version
}

fn literal_is_bool(value: Option<&Word>) -> bool {
    option_bool(value).is_some()
}

/// A Go `time.ParseDuration` value: signed zero or a sequence of
/// decimal numbers each followed by a unit, such as `1h30m` or `1.5s`.
fn literal_is_duration(value: Option<&Word>) -> bool {
    let Some(mut rest) = value.and_then(Word::as_literal) else {
        return false;
    };
    rest = rest.strip_prefix(['-', '+']).unwrap_or(rest);
    if rest == "0" {
        return true;
    }
    if rest.is_empty() {
        return false;
    }
    while !rest.is_empty() {
        let number = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(rest.len());
        let (whole, fraction) = rest[..number]
            .split_once('.')
            .unwrap_or((&rest[..number], ""));
        if whole.is_empty() && fraction.is_empty() || fraction.contains('.') {
            return false;
        }
        rest = &rest[number..];
        let Some(unit) = ["ns", "us", "\u{b5}s", "\u{3bc}s", "ms", "s", "m", "h"]
            .into_iter()
            .find(|unit| rest.starts_with(unit))
        else {
            return false;
        };
        rest = &rest[unit.len()..];
    }
    true
}

fn literal_is_var(value: Option<&Word>) -> bool {
    value.and_then(Word::as_literal).is_some_and(|value| {
        value
            .split_once('=')
            .is_some_and(|(key, _)| !key.is_empty() && !key.ends_with(' '))
    })
}

fn literal_is_positive_integer(value: Option<&Word>) -> bool {
    let Some(value) = value.and_then(Word::as_literal) else {
        return false;
    };
    let value = value.strip_prefix('+').unwrap_or(value);
    let (digits, radix, prefixed) = if let Some(digits) = value
        .strip_prefix("0b")
        .or_else(|| value.strip_prefix("0B"))
    {
        (digits, 2, true)
    } else if let Some(digits) = value
        .strip_prefix("0o")
        .or_else(|| value.strip_prefix("0O"))
    {
        (digits, 8, true)
    } else if let Some(digits) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        (digits, 16, true)
    } else if value.len() > 1 && value.starts_with('0') {
        (&value[1..], 8, true)
    } else {
        (value, 10, false)
    };
    let mut previous_digit = false;
    let valid = !digits.is_empty()
        && digits.chars().enumerate().all(|(index, character)| {
            if character == '_' {
                let allowed = previous_digit || prefixed && index == 0;
                previous_digit = false;
                allowed
            } else {
                previous_digit = character.is_digit(radix);
                previous_digit
            }
        })
        && previous_digit;
    valid && i64::from_str_radix(&digits.replace('_', ""), radix).is_ok_and(|value| value > 0)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InfrastructureAddress {
    Target,
    Replacement,
    Action,
}

enum SelectorValue<'a> {
    Address(&'a str),
    Rejected,
    Unknown,
}

fn selector_value(
    value: Option<&Word>,
    selection: InfrastructureAddress,
    tofu: bool,
) -> SelectorValue<'_> {
    let Some(word) = value else {
        return SelectorValue::Rejected;
    };
    match word.as_literal().filter(|_| !word.depends_on_absence) {
        Some(address) if infrastructure_address(address, selection, tofu) => {
            SelectorValue::Address(address)
        }
        Some(_) => SelectorValue::Rejected,
        None => SelectorValue::Unknown,
    }
}

fn selector_glob_assignment(word: &Word, tofu: bool) -> Option<(&str, Word)> {
    let [WordPart::Glob(pattern)] = word.parts.as_slice() else {
        return None;
    };
    let (flag, pattern) = pattern.split_once('=')?;
    (matches!(flag, "-target" | "--target" | "-replace" | "--replace")
        || tofu && matches!(flag, "-exclude" | "--exclude"))
    .then(|| (flag, Word::new(vec![WordPart::Glob(pattern.to_string())])))
}

/// Parse a resource or action address, including any module instance prefix.
fn infrastructure_address(value: &str, selection: InfrastructureAddress, tofu: bool) -> bool {
    use hcl::expr::TraversalOperator::{FullSplat, GetAttr, Index};

    let Ok(hcl::Expression::Traversal(traversal)) = value.parse::<hcl::Expression>() else {
        return false;
    };
    let hcl::Expression::Variable(root) = &traversal.expr else {
        return false;
    };
    let mut kind = root.as_str();
    let mut operators = traversal.operators.iter().peekable();
    let action = selection == InfrastructureAddress::Action;
    loop {
        if !matches!(operators.next(), Some(GetAttr(_))) {
            return false;
        }
        let non_managed = matches!(kind, "data" | "ephemeral") || !tofu && kind == "list";
        if (non_managed || !tofu && kind == "resource" || action && kind == "action")
            && !matches!(operators.next(), Some(GetAttr(_)))
        {
            return false;
        }
        match operators.peek() {
            Some(Index(index)) => {
                if !matches!(index, hcl::Expression::String(_))
                    && !matches!(index, hcl::Expression::Number(number) if number.as_u64().is_some())
                {
                    return false;
                }
                operators.next();
            }
            Some(FullSplat) if action => {
                // Terraform accepts [*] as an action or module instance key.
                operators.next();
            }
            _ => {}
        }
        if kind != "module" {
            // Terraform only accepts these resource types with the
            // explicit resource prefix. OpenTofu has no such prefix.
            let reserved = !tofu
                && matches!(
                    kind,
                    "count"
                        | "each"
                        | "local"
                        | "path"
                        | "self"
                        | "terraform"
                        | "var"
                        | "template"
                        | "lazy"
                        | "arg"
                );
            let selects_kind = match selection {
                InfrastructureAddress::Target => !reserved,
                InfrastructureAddress::Replacement => !reserved && !non_managed && kind != "action",
                InfrastructureAddress::Action => kind == "action",
            };
            return selects_kind && operators.next().is_none();
        }
        match operators.next() {
            Some(GetAttr(next)) => kind = next.as_str(),
            None => return selection == InfrastructureAddress::Target,
            _ => return false,
        }
    }
}

pub(super) fn read_input(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    provenance: &[ProvenanceRef],
    file: &Word,
) -> Option<(String, ProvenanceRef)> {
    if file.as_literal() == Some("-") {
        let source = ctx
            .stdin_literal()
            .filter(|s| s.len() as u64 <= ctx.nest.limits.max_source_bytes)
            .map(str::to_string);
        if source.is_none() {
            gap(
                builder,
                provenance,
                &["filesystem", "container"],
                BoundaryReason::PARTIAL_ANALYSIS,
                "Infrastructure stdin is not statically recoverable",
            );
        }
        return source.map(|source| {
            let node = source_evidence(builder, provenance, "stdin", &source);
            (source, node)
        });
    }
    if file.as_literal().is_some_and(|path| path.contains("://")) {
        emit(
            builder,
            provenance,
            "network.request",
            unresolved_resource("network"),
        );
        gap(
            builder,
            provenance,
            &["network", "container", "cloud"],
            BoundaryReason::PARTIAL_ANALYSIS,
            "Infrastructure remote source is not expanded",
        );
        return None;
    }
    emit(
        builder,
        provenance,
        "filesystem.read",
        ctx.resolve_fs_word(file),
    );
    let Some(path) = file.as_literal().filter(|path| !path.contains("://")) else {
        gap(
            builder,
            provenance,
            &["filesystem", "network", "container", "cloud"],
            BoundaryReason::PARTIAL_ANALYSIS,
            "Infrastructure source is symbolic or remote",
        );
        return None;
    };
    // A manifest is data the cluster acts on, not code this host runs. When
    // an earlier step of this call left bytes there the planner cannot read,
    // such as a download, it is not selected as a source either, which
    // would make the file a program waiting to run: it stays unexpanded,
    // as the manifest a URL names does.
    let unread = concrete_fs_path(&ctx.resolve_fs_word(file)).is_some_and(|host_path| {
        builder.unstated_bytes_written_before_invocation(&host_path, |resource, path| {
            ctx.nest.source_mutation_may_alias(resource, path)
        })
    });
    let resolution = if unread {
        SourceResolution::Unavailable
    } else {
        ctx.resolve_source_operand(builder, path, SourcePurpose::InvocationInput)
    };
    match resolution {
        SourceResolution::Source { source, origin } => {
            let node = source_evidence(builder, provenance, &origin, &source);
            Some((source, node))
        }
        _ => {
            gap(
                builder,
                provenance,
                &["filesystem", "container", "cloud"],
                BoundaryReason::PARTIAL_ANALYSIS,
                "Infrastructure source is unavailable; directories and generated inputs are not expanded",
            );
            None
        }
    }
}

fn source_evidence(
    builder: &mut PlanBuilder,
    provenance: &[ProvenanceRef],
    path: &str,
    source: &str,
) -> ProvenanceRef {
    if !builder.budget().try_charge_bytes(path.len() as u64 + 128) {
        builder.note_saturated("max_analysis_bytes");
        return provenance[0];
    }
    builder.node(
        effinterp_proto::ProvenanceKind::SourceInput {
            path: path.into(),
            digest: effinterp_proto::content_digest(source.as_bytes()),
        },
        provenance,
    )
}

// Consume parser events before constructing a tree: no alias expansion, arbitrary tags,
// duplicate mappings or unbounded recursive data reaches semantic analysis.
pub(super) fn parse_data(
    builder: &mut PlanBuilder,
    source: &str,
) -> Result<Vec<serde_json::Value>, ()> {
    use serde_json::{Map, Value};
    use yaml_rust2::parser::{Event, Parser};
    enum YamlFrame {
        Array(Vec<Value>),
        Object(Map<String, Value>, Option<String>),
    }
    fn insert(stack: &mut [YamlFrame], docs: &mut Vec<Value>, value: Value) -> Result<(), ()> {
        match stack.last_mut() {
            Some(YamlFrame::Array(items)) => items.push(value),
            Some(YamlFrame::Object(map, key)) => {
                if let Some(key) = key.take() {
                    if map.insert(key, value).is_some() {
                        return Err(());
                    }
                } else {
                    *key = Some(value.as_str().ok_or(())?.to_string());
                }
            }
            None => docs.push(value),
        }
        Ok(())
    }
    let budget = builder.budget();
    if source.len() > 4 * 1024 * 1024 || !budget.try_charge_bytes(source.len() as u64) {
        return Err(());
    }
    let mut parser = Parser::new_from_str(source);
    let mut stack = Vec::new();
    let mut docs = Vec::new();
    loop {
        if !budget.try_charge_steps(1) {
            return Err(());
        }
        let (event, _) = parser.next_token().map_err(|_| ())?;
        match event {
            Event::StreamEnd => break,
            Event::Alias(_) => return Err(()),
            Event::Scalar(value, style, _, None) => {
                let scalar = if style == yaml_rust2::scanner::TScalarStyle::Plain {
                    match yaml_rust2::Yaml::from_str(&value) {
                        yaml_rust2::Yaml::Null => Value::Null,
                        yaml_rust2::Yaml::Boolean(value) => Value::Bool(value),
                        yaml_rust2::Yaml::Integer(value) => Value::Number(value.into()),
                        yaml_rust2::Yaml::Real(_) => value
                            .parse::<f64>()
                            .ok()
                            .and_then(serde_json::Number::from_f64)
                            .map_or(Value::Null, Value::Number),
                        _ => Value::String(value),
                    }
                } else {
                    Value::String(value)
                };
                insert(&mut stack, &mut docs, scalar)?
            }
            Event::SequenceStart(_, None) => stack.push(YamlFrame::Array(Vec::new())),
            Event::MappingStart(_, None) => stack.push(YamlFrame::Object(Map::new(), None)),
            Event::SequenceEnd | Event::MappingEnd => {
                let value = match stack.pop().ok_or(())? {
                    YamlFrame::Array(items) => Value::Array(items),
                    YamlFrame::Object(map, None) => Value::Object(map),
                    _ => return Err(()),
                };
                insert(&mut stack, &mut docs, value)?;
            }
            Event::Scalar(..) | Event::SequenceStart(..) | Event::MappingStart(..) => {
                return Err(());
            }
            _ => {}
        }
        if stack.len() > 32 {
            return Err(());
        }
    }
    Ok(docs)
}

struct Terragrunt {
    owner: Box<dyn CommandModel>,
}

pub(super) fn with_terraform_forward(owner: Box<dyn CommandModel>) -> Box<dyn CommandModel> {
    Box::new(Terragrunt { owner })
}

struct TerragruntForward {
    argv: Vec<Word>,
    working_directory: Option<(u32, Word)>,
    multiple_units: bool,
}

fn terragrunt_forward(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    provenance: &[ProvenanceRef],
) -> Result<Option<TerragruntForward>, ()> {
    let mut forwarded = vec![Word::literal("terraform")];
    let mut working_directory = None;
    let mut multiple_units = false;
    let mut run = false;
    let mut verb = None;
    let mut separated = false;
    let mut index = 1;
    while index < ctx.argv.len() {
        let word = &ctx.argv[index];
        let raw = word.render_raw();
        if !separated && raw == "--" {
            separated = true;
            if verb.is_none() {
                index += 1;
                continue;
            }
        }
        if !separated {
            if matches!(
                word.as_literal(),
                Some("--help" | "-h" | "--version" | "-v")
            ) {
                if verb.is_some() {
                    forwarded.push(word.clone());
                    break;
                }
                return Ok(None);
            }
            let (flag, attached) = word
                .split_assignment()
                .map_or((raw.as_str(), None), |(flag, value)| (flag, Some(value)));
            if matches!(flag, "--terragrunt-working-dir" | "--working-dir") {
                if working_directory.is_some() {
                    gap(
                        builder,
                        provenance,
                        &["cloud", "filesystem", "process"],
                        BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                        "Terragrunt working directory was repeated",
                    );
                    return Err(());
                }
                let value = if let Some(value) = attached {
                    value
                } else if let Some(value) = ctx.argv.get(index + 1) {
                    index += 1;
                    value.clone()
                } else {
                    gap(
                        builder,
                        provenance,
                        &["cloud", "filesystem", "process"],
                        BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                        "Terragrunt working directory is missing",
                    );
                    return Err(());
                };
                if value.as_literal().is_none() {
                    gap(
                        builder,
                        provenance,
                        &["cloud", "filesystem", "process"],
                        BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                        "Terragrunt working directory is unresolved",
                    );
                    return Err(());
                }
                working_directory = Some((index as u32, value));
                index += 1;
                continue;
            }
            if raw.starts_with("--terragrunt-") {
                gap(
                    builder,
                    provenance,
                    &["cloud", "filesystem", "network", "process"],
                    BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                    "Terragrunt option semantics are unresolved",
                );
                index += 1;
                continue;
            }
            if run && raw == "--all" {
                multiple_units = true;
                index += 1;
                continue;
            }
        }
        if verb.is_none() {
            match word.as_literal() {
                Some("run") => run = true,
                Some("run-all") => {
                    run = true;
                    multiple_units = true;
                }
                Some("destroy") => {
                    verb = Some("destroy");
                    forwarded.push(word.clone());
                }
                _ if !separated && raw.starts_with('-') && raw != "-" => {
                    gap(
                        builder,
                        provenance,
                        &["cloud", "process"],
                        BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                        "Terragrunt option semantics are unresolved",
                    );
                }
                _ => return Ok(None),
            }
        } else {
            forwarded.push(word.clone());
        }
        index += 1;
    }
    if verb.is_none() && run {
        return Ok(None);
    }
    Ok(verb.map(|_| TerragruntForward {
        argv: forwarded,
        working_directory,
        multiple_units,
    }))
}

impl CommandModel for Terragrunt {
    fn domains(&self) -> &'static [&'static str] {
        self.owner.domains()
    }

    fn id(&self) -> &'static str {
        self.owner.id()
    }

    fn command_names(&self) -> &'static [&'static str] {
        self.owner.command_names()
    }

    fn declaration_digest(&self) -> Option<&str> {
        self.owner.declaration_digest()
    }

    fn matches_subcommand(&self, argv: &[Word], name: &str) -> bool {
        self.owner.matches_subcommand(argv, name)
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model: ProvenanceRef) {
        let mut provenance = vec![model];
        for index in 1..ctx.argv.len() {
            provenance.push(arg_node(builder, ctx, index as u32));
        }
        let forward = match terragrunt_forward(builder, ctx, &provenance) {
            Ok(Some(forward)) => forward,
            Ok(None) => {
                self.owner.apply(builder, ctx, model);
                return;
            }
            Err(()) => return,
        };
        let (cwd, cwd_resource, runtime_cwd, cwd_node) = ctx.command_cwd(
            builder,
            forward
                .working_directory
                .as_ref()
                .map(|(index, word)| (*index, word)),
        );
        let forwarded = InvocationCtx {
            argv: &forward.argv,
            stdin: ctx.stdin,
            argv_provenance: None,
            cwd: cwd.as_deref(),
            cwd_resource,
            runtime_cwd: runtime_cwd.as_deref(),
            scope: ctx.scope,
            cwd_node,
            nest: ctx.nest,
            depth: ctx.depth,
            model_stack: ctx.model_stack.clone(),
        };
        Infrastructure("terraform", forward.multiple_units).apply(builder, &forwarded, model);
    }
}

struct Infrastructure(&'static str, bool);
pub(super) fn infrastructure_models() -> Vec<Box<dyn CommandModel>> {
    vec![
        Box::new(Infrastructure("terraform", false)),
        Box::new(Infrastructure("tofu", false)),
    ]
}
impl CommandModel for Infrastructure {
    fn domains(&self) -> &'static [&'static str] {
        &[
            "cloud",
            "container",
            "environment",
            "filesystem",
            "network",
            "process",
        ]
    }

    fn id(&self) -> &'static str {
        if self.0 == "terraform" {
            "infrastructure/terraform@v1"
        } else {
            "infrastructure/tofu@v1"
        }
    }
    fn command_names(&self) -> &'static [&'static str] {
        if self.0 == "terraform" {
            &["terraform"]
        } else {
            &["tofu"]
        }
    }
    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model: ProvenanceRef) {
        let mut provenance = vec![model];
        for i in 1..ctx.argv.len() {
            provenance.push(arg_node(builder, ctx, i as u32));
        }
        let mut argv = ctx.argv.to_vec();
        let tofu = self.0 == "tofu";
        let chdir_directory = extract_chdir(&mut argv, tofu);
        let verb_index = verb_index(&argv);
        let mut selection_known = true;
        if let Some(index) = verb_index
            && let Some(verb) = argv[index].as_literal()
        {
            match env_cli_args(ctx, verb, builder, &provenance) {
                Some(injected) => {
                    argv.splice(index + 1..index + 1, injected);
                }
                None => selection_known = false,
            }
        }
        // Terraform scans raw argv after inserting the environment. OpenTofu
        // selects version in the root command before inserting those flags.
        let version =
            |word: &Word| matches!(word.as_literal(), Some("-v" | "-version" | "--version"));
        let raw_help = |word: &Word| matches!(word.as_literal(), Some("-h" | "-help" | "--help"));
        let global = &argv[1..verb_index.unwrap_or(argv.len())];
        if if tofu {
            tofu_root_information(global)
        } else {
            argv[1..].iter().any(version)
                || argv[1..]
                    .iter()
                    .take_while(|word| word.as_literal() != Some("--"))
                    .any(raw_help)
        } {
            return;
        }
        let mut root = ".".to_string();
        if let Some(directory) = chdir_directory {
            let Some(literal) = directory.as_literal() else {
                gap(
                    builder,
                    &provenance,
                    &["filesystem", "cloud"],
                    BoundaryReason::PARTIAL_ANALYSIS,
                    "Infrastructure configuration root is symbolic",
                );
                return;
            };
            root = literal.to_string();
        }
        let verb = verb_index.and_then(|index| argv[index].as_literal());
        if !matches!(verb, Some("plan" | "apply" | "destroy")) {
            gap(
                builder,
                &provenance,
                &["cloud", "filesystem", "network", "process"],
                BoundaryReason::PARTIAL_ANALYSIS,
                "Infrastructure subcommand is unresolved",
            );
            return;
        }
        let verb_index = verb_index.unwrap();
        if verb_index > 1 {
            gap(
                builder,
                &provenance,
                &["cloud", "process"],
                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                "Infrastructure global option is unresolved",
            );
        }
        let mut saved_plan = None;
        let mut destroy = false;
        let mut refresh_only = false;
        let mut minimal_refresh = false;
        let mut refresh = true;
        let mut output = None;
        let mut var_files = Vec::new();
        let mut targeting_files = Vec::new();
        let mut targeting = false;
        let mut selectors = Vec::new();
        let mut unknown_selector = false;
        let mut replace = false;
        let mut json = false;
        let mut help = false;
        let mut json_into = None;
        let mut allow_deferral = false;
        let mut flags_done = false;
        let mut option_parser_active = true;
        let mut i = verb_index + 1;
        while i < argv.len() {
            let word = &argv[i];
            let raw = word.render_raw();
            if raw == "--" && !flags_done {
                flags_done = true;
                option_parser_active = false;
                i += 1;
                continue;
            }
            if flags_done || raw == "-" || !raw.starts_with('-') {
                flags_done |= !tofu;
                option_parser_active = false;
                if verb == Some("apply") && saved_plan.is_none() {
                    saved_plan = Some(word.clone());
                } else {
                    selection_known = false;
                    gap(
                        builder,
                        &provenance,
                        &["cloud"],
                        BoundaryReason::PARTIAL_ANALYSIS,
                        "Infrastructure command operands are unresolved",
                    );
                }
                i += 1;
                continue;
            }
            let (mut flag, assigned) = word
                .split_assignment()
                .or_else(|| selector_glob_assignment(word, tofu))
                .map_or((raw.as_str(), None), |(flag, value)| (flag, Some(value)));
            let prepass_only_long = !tofu && matches!(flag, "--no-color" | "--compact-warnings");
            if flag.starts_with("--") && !prepass_only_long {
                flag = &flag[1..];
            }
            let needs_value = matches!(
                flag,
                "-backup"
                    | "-state"
                    | "-state-out"
                    | "-lock-timeout"
                    | "-var"
                    | "-var-file"
                    | "-target"
                    | "-replace"
                    | "-parallelism"
            ) || verb == Some("plan")
                && matches!(flag, "-out" | "-generate-config-out")
                || self.0 == "terraform" && matches!(flag, "-policies" | "-invoke")
                || tofu
                    && (matches!(
                        flag,
                        "-exclude"
                            | "-target-file"
                            | "-exclude-file"
                            | "-json-into"
                            | "-deprecation"
                    ) || flag == "-lint" && verb != Some("destroy"));
            let value = if needs_value && assigned.is_none() {
                if let Some(next) = argv.get(i + 1) {
                    i += 1;
                    Some(next.clone())
                } else {
                    option_parser_active = false;
                    gap(
                        builder,
                        &provenance,
                        &["cloud"],
                        BoundaryReason::PARTIAL_ANALYSIS,
                        "Infrastructure option value is missing",
                    );
                    None
                }
            } else {
                assigned.clone()
            };
            match flag {
                "-out" if verb == Some("plan") => output = value,
                "-detailed-exitcode" if verb == Some("plan") => {}
                "-backup" | "-state" | "-state-out" => {
                    if value.as_ref().and_then(Word::as_literal).is_none() {
                        gap(
                            builder,
                            &provenance,
                            &["filesystem", "cloud"],
                            BoundaryReason::PARTIAL_ANALYSIS,
                            "Terraform state path is symbolic or missing",
                        );
                    }
                }
                "-destroy" | "-refresh-only" => {
                    if let Some(enabled) = option_bool(value.as_ref()) {
                        if flag == "-destroy" {
                            destroy = enabled;
                        } else {
                            refresh_only = enabled;
                        }
                    } else {
                        if value.as_ref().and_then(Word::as_literal).is_some() {
                            option_parser_active = false;
                        } else if verb == Some("apply") {
                            selection_known = false;
                        }
                        gap(
                            builder,
                            &provenance,
                            &["cloud"],
                            BoundaryReason::PARTIAL_ANALYSIS,
                            "Infrastructure mode flag is symbolic or invalid",
                        );
                    }
                }
                "-minimal-refresh" if self.0 == "terraform" => {
                    if literal_is_bool(value.as_ref()) {
                        minimal_refresh = option_bool(value.as_ref()).unwrap();
                    } else {
                        gap(
                            builder,
                            &provenance,
                            &["cloud"],
                            BoundaryReason::PARTIAL_ANALYSIS,
                            "Terraform minimal-refresh value is invalid",
                        );
                    }
                }
                "-policies" if self.0 == "terraform" => {
                    if let Some(value) = value.filter(|value| value.as_literal().is_some()) {
                        var_files.push(value);
                    } else {
                        gap(
                            builder,
                            &provenance,
                            &["cloud", "filesystem"],
                            BoundaryReason::PARTIAL_ANALYSIS,
                            "Terraform policy path is symbolic or missing",
                        );
                    }
                }
                "-lint" if tofu && verb != Some("destroy") => {
                    // Lint diagnostics do not change the requested planning mode.
                    if value.as_ref().and_then(Word::as_literal).is_none() {
                        gap(
                            builder,
                            &provenance,
                            &["cloud"],
                            BoundaryReason::PARTIAL_ANALYSIS,
                            "OpenTofu lint selection is symbolic or missing",
                        );
                    }
                }
                "-var-file" => {
                    if let Some(value) = value {
                        if value.as_literal().is_none() {
                            gap(
                                builder,
                                &provenance,
                                &["cloud"],
                                BoundaryReason::PARTIAL_ANALYSIS,
                                "Terraform var-file path is symbolic or unresolved",
                            );
                        }
                        var_files.push(value);
                    }
                }
                "-target" | "-replace" | "-exclude" if flag != "-exclude" || tofu => {
                    let replacement = flag == "-replace";
                    let selection = if replacement {
                        InfrastructureAddress::Replacement
                    } else {
                        InfrastructureAddress::Target
                    };
                    match selector_value(value.as_ref(), selection, tofu) {
                        SelectorValue::Address(_) if replacement => replace = true,
                        SelectorValue::Address(address) => {
                            targeting = true;
                            selectors.push((flag[1..].to_string(), address.to_string()));
                        }
                        SelectorValue::Rejected if replacement => {}
                        state => {
                            if matches!(state, SelectorValue::Unknown) {
                                unknown_selector = true;
                                targeting |= !replacement;
                            }
                            gap(
                                builder,
                                &provenance,
                                &["cloud"],
                                BoundaryReason::PARTIAL_ANALYSIS,
                                "Infrastructure resource selector is symbolic, missing or not a resource address",
                            );
                        }
                    }
                }
                "-invoke" if self.0 == "terraform" => {
                    // Only an accepted action address replaces normal planning.
                    if value
                        .as_ref()
                        .and_then(Word::as_literal)
                        .is_some_and(|value| {
                            infrastructure_address(value, InfrastructureAddress::Action, tofu)
                        })
                    {
                        targeting = true;
                    } else if value.is_some() {
                        gap(
                            builder,
                            &provenance,
                            &["cloud"],
                            BoundaryReason::PARTIAL_ANALYSIS,
                            "Terraform action selector is symbolic or invalid",
                        );
                    }
                }
                "-target-file" | "-exclude-file" if self.0 == "tofu" => {
                    targeting = true;
                    if let Some(value) = value {
                        targeting_files.push(value);
                    } else {
                        selection_known = false;
                    }
                }
                "-help" | "-h" if tofu => {
                    if let Some(enabled) = option_bool(value.as_ref()) {
                        help = enabled;
                    }
                }
                "-auto-approve" if verb != Some("plan") => {
                    if !literal_is_bool(assigned.as_ref()) {
                        if assigned.as_ref().and_then(Word::as_literal).is_some() {
                            option_parser_active = false;
                        }
                        gap(
                            builder,
                            &provenance,
                            &["cloud"],
                            BoundaryReason::PARTIAL_ANALYSIS,
                            "Terraform -auto-approve value is invalid",
                        );
                    }
                }
                // Both are stripped from the command line before option
                // parsing, so only the exact word is accepted.
                "-no-color" | "-compact-warnings" if !tofu => {
                    if assigned.is_some() {
                        option_parser_active = false;
                        gap(
                            builder,
                            &provenance,
                            &["cloud"],
                            BoundaryReason::PARTIAL_ANALYSIS,
                            &format!("Terraform {flag} does not take a value"),
                        );
                    }
                }
                "-input" | "-refresh" | "-lock" => {
                    if flag == "-refresh" {
                        refresh = option_bool(value.as_ref()).unwrap_or(refresh);
                    }
                    if !literal_is_bool(value.as_ref()) {
                        if value.as_ref().and_then(Word::as_literal).is_some() {
                            option_parser_active = false;
                        }
                        gap(
                            builder,
                            &provenance,
                            &["cloud"],
                            BoundaryReason::PARTIAL_ANALYSIS,
                            "Terraform boolean option value is invalid",
                        );
                    }
                }
                "-lock-timeout" => {
                    if !literal_is_duration(value.as_ref()) {
                        if value.as_ref().and_then(Word::as_literal).is_some() {
                            option_parser_active = false;
                        }
                        gap(
                            builder,
                            &provenance,
                            &["cloud"],
                            BoundaryReason::PARTIAL_ANALYSIS,
                            "Terraform lock-timeout value is invalid",
                        );
                    }
                }
                "-parallelism" => {
                    if !literal_is_positive_integer(value.as_ref()) {
                        if value.as_ref().and_then(Word::as_literal).is_some() {
                            option_parser_active = false;
                        }
                        gap(
                            builder,
                            &provenance,
                            &["cloud"],
                            BoundaryReason::PARTIAL_ANALYSIS,
                            "Terraform parallelism value is invalid",
                        );
                    }
                }
                "-var" => {
                    if !literal_is_var(value.as_ref()) {
                        gap(
                            builder,
                            &provenance,
                            &["cloud"],
                            BoundaryReason::PARTIAL_ANALYSIS,
                            "Terraform var value is invalid",
                        );
                    }
                }
                // The last occurrence wins; stable builds reject only an
                // enabled deferral once options are parsed.
                "-allow-deferral" if self.0 == "terraform" => {
                    if literal_is_bool(value.as_ref()) {
                        allow_deferral = option_bool(value.as_ref()).unwrap();
                    } else {
                        if value.as_ref().and_then(Word::as_literal).is_some() {
                            option_parser_active = false;
                        }
                        gap(
                            builder,
                            &provenance,
                            &["cloud"],
                            BoundaryReason::PARTIAL_ANALYSIS,
                            "Terraform deferral is unavailable in stable builds",
                        );
                    }
                }
                "-show-sensitive" if self.0 == "tofu" => {
                    if !literal_is_bool(value.as_ref()) {
                        if value.as_ref().and_then(Word::as_literal).is_some() {
                            option_parser_active = false;
                        }
                        gap(
                            builder,
                            &provenance,
                            &["cloud"],
                            BoundaryReason::PARTIAL_ANALYSIS,
                            "OpenTofu show-sensitive value is invalid",
                        );
                    }
                }
                "-no-color"
                | "-compact-warnings"
                | "-concise"
                | "-consolidate-errors"
                | "-consolidate-warnings"
                    if tofu =>
                {
                    if !literal_is_bool(value.as_ref()) {
                        option_parser_active = false;
                        gap(
                            builder,
                            &provenance,
                            &["cloud"],
                            BoundaryReason::PARTIAL_ANALYSIS,
                            "OpenTofu view option value is invalid",
                        );
                    }
                }
                "-deprecation" if self.0 == "tofu" => {
                    if !value
                        .as_ref()
                        .and_then(Word::as_literal)
                        .is_some_and(|value| value.starts_with("module:"))
                    {
                        option_parser_active = false;
                        gap(
                            builder,
                            &provenance,
                            &["cloud"],
                            BoundaryReason::PARTIAL_ANALYSIS,
                            "OpenTofu deprecation option is invalid",
                        );
                    }
                }
                "-suppress-forget-errors" if self.0 == "tofu" => {
                    if !literal_is_bool(value.as_ref()) {
                        if value.as_ref().and_then(Word::as_literal).is_some() {
                            option_parser_active = false;
                        }
                        gap(
                            builder,
                            &provenance,
                            &["cloud"],
                            BoundaryReason::PARTIAL_ANALYSIS,
                            "OpenTofu suppress-forget-errors value is invalid",
                        );
                    }
                }
                "-json" => {
                    if !literal_is_bool(value.as_ref()) {
                        if value.as_ref().and_then(Word::as_literal).is_some() {
                            option_parser_active = false;
                        }
                        gap(
                            builder,
                            &provenance,
                            &["cloud"],
                            BoundaryReason::PARTIAL_ANALYSIS,
                            "OpenTofu JSON option value is invalid",
                        );
                    } else {
                        json = option_bool(value.as_ref()).unwrap();
                    }
                }
                "-json-into" if self.0 == "tofu" => {
                    if value
                        .as_ref()
                        .and_then(Word::as_literal)
                        .is_none_or(str::is_empty)
                    {
                        gap(
                            builder,
                            &provenance,
                            &["cloud"],
                            BoundaryReason::PARTIAL_ANALYSIS,
                            "OpenTofu json-into path is invalid",
                        );
                    }
                    if option_parser_active {
                        json_into = value;
                    }
                }
                _ => {
                    option_parser_active = false;
                    gap(
                        builder,
                        &provenance,
                        &["cloud", "filesystem", "network", "process"],
                        BoundaryReason::PARTIAL_ANALYSIS,
                        "Infrastructure option semantics are unresolved",
                    );
                }
            }
            i += 1;
        }
        if help {
            return;
        }
        if allow_deferral {
            gap(
                builder,
                &provenance,
                &["cloud"],
                BoundaryReason::PARTIAL_ANALYSIS,
                "Terraform deferral is unavailable in stable builds",
            );
        }
        if minimal_refresh && (!refresh || refresh_only) {
            gap(
                builder,
                &provenance,
                &["cloud"],
                BoundaryReason::PARTIAL_ANALYSIS,
                "Terraform minimal-refresh conflicts with refresh mode",
            );
        }
        if verb == Some("destroy") && (destroy || refresh_only) {
            gap(
                builder,
                &provenance,
                &["cloud"],
                BoundaryReason::PARTIAL_ANALYSIS,
                "Infrastructure destroy does not accept a planning mode override",
            );
        }
        if json && json_into.is_some() {
            gap(
                builder,
                &provenance,
                &["cloud"],
                BoundaryReason::PARTIAL_ANALYSIS,
                "OpenTofu json and json-into are mutually exclusive",
            );
        }
        if replace && (verb == Some("destroy") || destroy || refresh_only) {
            // A valid replacement selection is incompatible with these modes.
            selection_known = false;
            gap(
                builder,
                &provenance,
                &["cloud", "filesystem", "network", "process"],
                BoundaryReason::PARTIAL_ANALYSIS,
                "Infrastructure replacement is incompatible with destroy or refresh-only mode",
            );
        }
        environment_gap(
            builder,
            &provenance,
            &["cloud", "filesystem", "network", "process"],
            BoundaryReason::PROVIDER_IO,
            "Infrastructure providers, data sources, modules, provisioners, state backend and locks may execute code or perform I/O; configuration expressions and state-only inventory are unresolved",
        );
        if targeting && (selectors.is_empty() || !targeting_files.is_empty()) {
            gap(
                builder,
                &provenance,
                &["cloud"],
                BoundaryReason::PARTIAL_ANALYSIS,
                "Infrastructure targeting and dependency closure are unresolved",
            );
        }
        let prefix = |word: &Word| -> Word {
            if root == "." {
                word.clone()
            } else if let Some(path) = word.as_literal() {
                Word::literal(if path.starts_with('/') {
                    path.to_string()
                } else {
                    format!("{root}/{path}")
                })
            } else {
                word.clone()
            }
        };
        for file in var_files {
            emit_with_attributes(
                builder,
                &provenance,
                "filesystem.read",
                ctx.resolve_fs_word(&prefix(&file)),
                super::common::program_input_attrs(),
            );
        }
        for file in &targeting_files {
            emit(
                builder,
                &provenance,
                "filesystem.read",
                ctx.resolve_fs_word(&prefix(file)),
            );
        }
        if let Some(file) = json_into {
            emit_with_attributes(
                builder,
                &provenance,
                "filesystem.write",
                ctx.resolve_fs_word(&prefix(&file)),
                super::common::program_output_attrs(),
            );
        }
        if verb == Some("plan")
            && let Some(file) = output
        {
            emit(
                builder,
                &provenance,
                "filesystem.write",
                ctx.resolve_fs_word(&prefix(&file)),
            );
        }
        if let Some(file) = saved_plan {
            emit_with_attributes(
                builder,
                &provenance,
                "filesystem.read",
                ctx.resolve_fs_word(&prefix(&file)),
                super::common::program_input_attrs(),
            );
            gap(
                builder,
                &provenance,
                &["cloud"],
                BoundaryReason::PARTIAL_ANALYSIS,
                &format!(
                    "Infrastructure saved plan {} determines resource actions; its opaque contents are not analyzed",
                    file.render_raw()
                ),
            );
            return;
        }
        let destroy_request = verb == Some("destroy") || destroy;
        let operations: &[&str] = if verb == Some("plan") || refresh_only && !destroy_request {
            &[]
        } else if verb == Some("destroy") || destroy {
            &["cloud.resource.delete"]
        } else {
            &[
                "cloud.resource.create",
                "cloud.resource.update",
                "cloud.resource.delete",
            ]
        };
        // Syntax diagnostics do not erase a teardown when its mode, root and
        // selection are still established.
        let unknown_scope_destroy = destroy_request && selection_known && unknown_selector;
        let whole_stack_destroy =
            destroy_request && !targeting && selection_known && !unknown_selector;
        let scoped_destroy = destroy_request
            && targeting
            && selection_known
            && !unknown_selector
            && targeting_files.is_empty()
            && !selectors.is_empty()
            && selectors.iter().all(|(kind, _)| kind == &selectors[0].0);
        let root_expr = ctx.resolve_fs_word(&Word::literal(&root));
        let root_expr = if self.1 {
            match root_expr {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } => ResourceExpr::Pattern {
                    pattern: effinterp_proto::ResourcePattern::FsPath {
                        glob: format!("{}/**", path.trim_end_matches('/')),
                        narrowing: Default::default(),
                    },
                },
                resource => resource,
            }
        } else {
            root_expr
        };
        let sibling_anchor = crate::paths::join_source_path(
            ctx.runtime_cwd,
            &format!("{root}/.effinterp-infrastructure-root"),
        )
        .map(|(_, path)| path);
        let files = (!self.1)
            .then(|| {
                sibling_anchor
                    .as_deref()
                    .and_then(|path| ctx.source_siblings(path))
            })
            .flatten();
        if let Some(mut files) = files {
            files.sort();
            for file in files
                .into_iter()
                .filter(|file| file.ends_with(".tf") || file.ends_with(".tf.json"))
            {
                // The tool parses each root configuration file it discovers, so the
                // read consumes the operand's contents like any other program input.
                emit_with_attributes(
                    builder,
                    &provenance,
                    "filesystem.read",
                    effinterp_proto::filesystem_path(
                        &file,
                        None,
                        effinterp_proto::PathPlatform::Posix,
                    ),
                    super::common::program_input_attrs(),
                );
                match ctx.resolve_source_file(builder, &file, SourcePurpose::InvocationInput) {
                    SourceResolution::Source { source, origin } => {
                        let mut provenance = provenance.clone();
                        provenance.push(source_evidence(builder, &provenance, &origin, &source));
                        let resources = if file.ends_with(".tf.json") {
                            json_resources(builder, &source)
                        } else {
                            hcl_resources(builder, &source)
                        };
                        match resources {
                            Ok(resources) => {
                                for (resource_type, name) in resources {
                                    let resource = ResourceExpr::Concrete {
                                        identity: ResourceIdentity::ManagedInfrastructure {
                                            tool: self.0.into(),
                                            configuration_root: Box::new(root_expr.clone()),
                                            workspace: Box::new(
                                                ctx.environment_value("TF_WORKSPACE")
                                                    .unwrap_or_else(|| {
                                                        unresolved_resource("value")
                                                    }),
                                            ),
                                            address: Some(format!("{resource_type}.{name}")),
                                            resource_type: Some(resource_type),
                                            instance: Box::new(unresolved_resource("value")),
                                        },
                                    };
                                    for operation in operations {
                                        if *operation == "cloud.resource.delete"
                                            && whole_stack_destroy
                                        {
                                            emit_with_request_assurance(
                                                builder,
                                                &provenance,
                                                operation,
                                                resource.clone(),
                                                destroy_attributes(),
                                                effinterp_proto::RequestAssurance::Exact,
                                            );
                                        } else if *operation != "cloud.resource.delete"
                                            || (!targeting
                                                && (!destroy_request
                                                    || selection_known && !unknown_selector))
                                        {
                                            emit(builder, &provenance, operation, resource.clone());
                                        }
                                    }
                                }
                            }
                            Err(()) => gap(
                                builder,
                                &provenance,
                                &["cloud", "filesystem", "process"],
                                BoundaryReason::PARTIAL_ANALYSIS,
                                "Infrastructure configuration syntax, nesting or resource declarations are unresolved",
                            ),
                        }
                    }
                    _ => gap(
                        builder,
                        &provenance,
                        &["cloud", "filesystem"],
                        BoundaryReason::PARTIAL_ANALYSIS,
                        "Infrastructure configuration file was not admitted or resolved",
                    ),
                }
            }
        } else {
            gap(
                builder,
                &provenance,
                &["cloud", "filesystem"],
                BoundaryReason::PARTIAL_ANALYSIS,
                "Infrastructure root configuration discovery is unavailable; root is not known empty",
            );
        }
        for operation in operations {
            if *operation == "cloud.resource.delete"
                && !unknown_scope_destroy
                && (targeting && !scoped_destroy || destroy_request && !selection_known)
            {
                continue;
            }
            let resource = ResourceExpr::Concrete {
                identity: ResourceIdentity::ManagedInfrastructure {
                    tool: self.0.into(),
                    configuration_root: Box::new(root_expr.clone()),
                    workspace: Box::new(
                        ctx.environment_value("TF_WORKSPACE")
                            .unwrap_or_else(|| unresolved_resource("value")),
                    ),
                    resource_type: None,
                    address: None,
                    instance: Box::new(unresolved_resource("value")),
                },
            };
            if *operation == "cloud.resource.delete" && whole_stack_destroy {
                emit_with_request_assurance(
                    builder,
                    &provenance,
                    operation,
                    resource,
                    destroy_attributes(),
                    effinterp_proto::RequestAssurance::Exact,
                );
            } else if *operation == "cloud.resource.delete"
                && (scoped_destroy || unknown_scope_destroy)
            {
                // The selector denotes a set, including dependency closure. It is
                // not a concrete provider object or a whole-stack request.
                let mut attributes = destroy_attributes();
                attributes.insert(
                    "whole_stack".into(),
                    effinterp_proto::AttrValue::Bool(false),
                );
                attributes.insert(
                    "selection".into(),
                    effinterp_proto::AttrValue::String(if scoped_destroy {
                        selectors[0].0.clone()
                    } else {
                        "unknown".into()
                    }),
                );
                if scoped_destroy {
                    attributes.insert(
                        "selectors".into(),
                        effinterp_proto::AttrValue::String(
                            serde_json::to_string(
                                &selectors.iter().map(|(_, value)| value).collect::<Vec<_>>(),
                            )
                            .unwrap(),
                        ),
                    );
                }
                emit_with_attributes(builder, &provenance, operation, resource, attributes);
            } else {
                emit(builder, &provenance, operation, resource);
            }
        }
    }
}

fn json_resources(builder: &mut PlanBuilder, source: &str) -> Result<Vec<(String, String)>, ()> {
    let docs = parse_data(builder, source)?;
    serde_json::from_str::<serde_json::Value>(source).map_err(|_| ())?;
    let mut resources = Vec::new();
    for doc in docs {
        if let Some(types) = doc.get("resource").and_then(|v| v.as_object()) {
            for (kind, names) in types {
                for name in names.as_object().ok_or(())?.keys() {
                    if kind.is_empty() || name.is_empty() {
                        return Err(());
                    }
                    resources.push((kind.clone(), name.clone()));
                }
            }
        }
    }
    Ok(resources)
}

fn hcl_resources(builder: &mut PlanBuilder, source: &str) -> Result<Vec<(String, String)>, ()> {
    if source.len() > 4 * 1024 * 1024
        || !builder.budget().try_charge_bytes(source.len() as u64)
        || !builder
            .budget()
            .try_charge_steps(source.len() as u64 / 16 + 1)
    {
        return Err(());
    }
    // Bound parser recursion before parsing, conservatively including delimiters in strings.
    let mut depth = 0usize;
    let mut operators = 0usize;
    for ch in source.chars() {
        if matches!(ch, '+' | '-' | '*' | '/' | '%' | '?' | '!' | '&' | '|') {
            operators += 1;
            if operators > 256 {
                return Err(());
            }
        }
        if matches!(ch, '{' | '[' | '(') {
            depth += 1;
            if depth > 32 {
                return Err(());
            }
        } else if matches!(ch, '}' | ']' | ')') {
            depth = depth.saturating_sub(1);
        }
    }
    let body: hcl::Body = hcl::parse(source).map_err(|_| ())?;
    let mut resources = Vec::new();
    for block in body.blocks() {
        if block.identifier() == "resource" {
            if block.labels.len() != 2 || block.labels.iter().any(|label| label.as_str().is_empty())
            {
                return Err(());
            }
            let target = (
                block.labels[0].as_str().to_string(),
                block.labels[1].as_str().to_string(),
            );
            if resources.contains(&target) {
                return Err(());
            }
            resources.push(target);
        }
    }
    Ok(resources)
}
