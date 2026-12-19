//! `ruby`/`irb`: `-e "code"` runs inline Ruby (nested as a Source subject); a
//! script path nests source supplied by a repository resolver, or stays a read
//! plus an explicit boundary when unavailable.

use std::collections::BTreeMap;

use effinterp_model_schema::{LauncherGrammarDeclaration, LauncherOptionClassDeclaration};
use effinterp_proto::{
    ExecutionInputReason, ExecutionInputRole, ExecutionPhase, ExecutionSelector, ProvenanceRef,
    ResourceExpr, Subject,
};

use crate::SourcePurpose;
use crate::builder::PlanBuilder;
use crate::models::common::{
    RuntimeSourceLanguage, arg_node, code_execution, executed_file_read, opaque_source,
    runtime_possible_written_source, runtime_searched_source, runtime_selected_source,
    runtime_unobserved_input, syntax_check_operand,
};
use crate::models::registry::launcher::LauncherInvocation;
use crate::models::{InvocationCtx, source_refusal_detail};
use crate::nest::{SourceCandidate, SourceResolution};
use crate::word::Word;

pub(crate) fn apply(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    invocation: &LauncherInvocation,
    grammar: &LauncherGrammarDeclaration,
) {
    let rubyopt_disabled = rubyopt_disabled(ctx, grammar);
    let prior = ctx.nest.ruby_include_roots.replace(ruby_include_roots(
        builder,
        ctx,
        invocation,
        grammar,
        rubyopt_disabled,
    ));
    apply_ruby(builder, ctx, model_node, invocation, rubyopt_disabled);
    ctx.nest.ruby_include_roots.replace(prior);
}

fn apply_ruby(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    invocation: &LauncherInvocation,
    rubyopt_disabled: bool,
) {
    let is_irb = ctx.argv[0]
        .as_literal()
        .and_then(|command| command.rsplit('/').next())
        == Some("irb");
    let source_option = invocation
        .options
        .iter()
        .find(|option| option.class == LauncherOptionClassDeclaration::InlineSource);
    let source_index = source_option
        .map(|option| option.index)
        .or_else(|| invocation.script.as_ref().map(|script| script.index))
        .unwrap_or(u32::MAX);
    let preceding = invocation
        .options
        .iter()
        .filter(|option| option.index < source_index)
        .collect::<Vec<_>>();
    let mut runtime_cwd = ctx.runtime_cwd.map(str::to_string);
    let mut cwd = ctx.cwd.map(str::to_string);
    let mut cwd_resource = ctx.cwd_resource();
    let mut strip_preamble = false;
    let mut stdin_is_code = true;
    let mut saw_version = false;
    let mut saw_other_switch = false;
    for option in &preceding {
        if matches!(
            option.name.as_str(),
            "-h" | "--help" | "--version" | "--copyright" | "--dump=version"
        ) || option.name == "-v" && is_irb
        {
            return;
        }
        if option.name == "-v" {
            saw_version = true;
            continue;
        }
        if option.name == "-x" {
            strip_preamble = true;
        }
        if option.name == "--verbose" && !is_irb {
            stdin_is_code = false;
        }
        if option.class == LauncherOptionClassDeclaration::Chdir {
            let Some(directory) = option.value.as_ref() else {
                return;
            };
            change_ruby_cwd(
                &directory.word,
                &mut runtime_cwd,
                &mut cwd,
                &mut cwd_resource,
            );
        }
        if matches!(
            option.class,
            LauncherOptionClassDeclaration::Value | LauncherOptionClassDeclaration::Preload
        ) && option.value.is_none()
        {
            return;
        }
        if option.name != "--" {
            saw_other_switch = true;
        }
    }
    let current_ctx = InvocationCtx {
        argv: ctx.argv,
        stdin: ctx.stdin,
        argv_provenance: ctx.argv_provenance,
        cwd: cwd.as_deref(),
        cwd_resource,
        runtime_cwd: runtime_cwd.as_deref(),
        scope: ctx.scope,
        cwd_node: ctx.cwd_node,
        nest: ctx.nest,
        depth: ctx.depth,
        model_stack: ctx.model_stack.clone(),
    };

    if let Some(check) = preceding
        .iter()
        .find(|option| option.class == LauncherOptionClassDeclaration::SyntaxCheck)
    {
        syntax_check_operand(builder, &current_ctx, model_node, check.index as usize + 1);
        return;
    }
    ruby_preload_inputs(
        builder,
        &current_ctx,
        model_node,
        invocation,
        rubyopt_disabled,
    );

    if let Some(option) = source_option {
        let Some(source) = option.value.as_ref() else {
            return;
        };
        code_execution(
            effinterp_proto::RequestAssurance::Conservative,
            builder,
            &current_ctx,
            model_node,
            Some(source.index),
            "argument",
            BTreeMap::new(),
        );
        if let Some(code) = source.word.as_literal() {
            let arg = arg_node(builder, &current_ctx, source.index);
            current_ctx.nest_subject(
                builder,
                Subject::Source {
                    dialect: None,
                    language: "ruby".to_string(),
                    source: code.to_string(),
                    cwd: cwd.clone(),
                    context: Default::default(),
                },
                &[model_node, arg],
            );
        } else {
            opaque_source(
                builder,
                model_node,
                "ruby script source is not part of the invocation",
            );
        }
        return;
    }
    if let Some(script) = invocation.script.as_ref() {
        if script.word.as_literal() == Some("-") {
            stdin_program(builder, ctx, &current_ctx, model_node, Some(script.index));
        } else {
            nest_script(
                builder,
                &current_ctx,
                model_node,
                script.index as usize,
                &script.word,
                strip_preamble,
                cwd.clone(),
            );
        }
        return;
    }
    if stdin_is_code && (!saw_version || saw_other_switch) {
        stdin_program(builder, ctx, &current_ctx, model_node, None);
    }
}

fn nest_script(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: usize,
    script: &Word,
    strip_preamble: bool,
    cwd: Option<String>,
) {
    executed_file_read(
        builder,
        ctx,
        model_node,
        index as u32,
        script,
        BTreeMap::new(),
    );
    code_execution(
        effinterp_proto::RequestAssurance::Conservative,
        builder,
        ctx,
        model_node,
        Some(index as u32),
        "file",
        BTreeMap::new(),
    );
    ctx.for_launched_script_source(
        builder,
        ctx.script_operand_path(script).as_deref(),
        |builder, resolved| match resolved {
            SourceResolution::Source {
                origin: path,
                source,
            } => {
                let source = if strip_preamble {
                    let Some(offset) = source
                        .split_inclusive('\n')
                        .scan(0, |offset, line| {
                            let start = *offset;
                            *offset += line.len();
                            Some((start, line))
                        })
                        .find_map(|(offset, line)| {
                            (line.starts_with("#!") && line.contains("ruby")).then_some(offset)
                        })
                    else {
                        opaque_source(builder, model_node, "ruby -x source has no ruby shebang");
                        return;
                    };
                    source[offset..].to_string()
                } else {
                    source
                };
                let arg = arg_node(builder, ctx, index as u32);
                ctx.nest_script_subject(
                    builder,
                    Subject::Source {
                        dialect: None,
                        language: "ruby".to_string(),
                        source,
                        cwd: cwd.clone(),
                        context: Default::default(),
                    },
                    &[model_node, arg],
                    path,
                    index,
                );
            }
            SourceResolution::Refused(refusal) => {
                if let Some(detail) = source_refusal_detail(
                    builder,
                    refusal,
                    "ruby script source is not part of the invocation",
                ) {
                    opaque_source(builder, model_node, &detail);
                }
            }
            SourceResolution::UnsupportedEncoding => {
                opaque_source(builder, model_node, "ruby script source is not valid UTF-8")
            }
            SourceResolution::AlreadySelected => (),
            SourceResolution::Unavailable => opaque_source(
                builder,
                model_node,
                "ruby script source is not part of the invocation",
            ),
        },
    );
}

fn ruby_option_has_class(
    grammar: &LauncherGrammarDeclaration,
    name: &str,
    class: LauncherOptionClassDeclaration,
) -> bool {
    grammar.options.iter().any(|option| {
        option.class == class && option.names.iter().any(|candidate| candidate == name)
    })
}

fn rubyopt_disabled(ctx: &InvocationCtx, grammar: &LauncherGrammarDeclaration) -> bool {
    ctx.argv.iter().filter_map(Word::as_literal).any(|option| {
        ruby_option_has_class(
            grammar,
            option,
            LauncherOptionClassDeclaration::RubyoptDisable,
        )
    })
}

/// The load path before installed features: -I directories, then `RUBYLIB`
/// entries (ruby(1)). Stop at the first root whose spelling, base, or
/// precedence cannot be established.
fn ruby_include_roots(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    invocation: &LauncherInvocation,
    grammar: &LauncherGrammarDeclaration,
    rubyopt_disabled: bool,
) -> Vec<String> {
    if !rubyopt_disabled
        && ctx.environment_value("RUBYOPT").is_some_and(|value| {
            !matches!(value, ResourceExpr::Literal { value }
                if rubyopt_keeps_load_path(&value, grammar))
        })
    {
        return Vec::new();
    }
    let separator = if builder.path_platform() == effinterp_proto::PathPlatform::Windows {
        ';'
    } else {
        ':'
    };
    let mut roots = Vec::new();
    for option in invocation
        .options
        .iter()
        .filter(|option| option.name == "-I")
    {
        let Some(path) = option
            .value
            .as_ref()
            .and_then(|argument| argument.word.as_literal())
        else {
            return roots;
        };
        if !push_ruby_load_path_entries(&mut roots, path, separator, ctx, invocation) {
            return roots;
        }
    }
    if let Some(ResourceExpr::Literal { value }) = ctx.environment_value("RUBYLIB") {
        push_ruby_load_path_entries(&mut roots, &value, separator, ctx, invocation);
    }
    roots
}

/// Append the entries of one load-path list; false at the first entry whose
/// directory cannot be established, which ends the established prefix. A
/// repeated entry is kept once, where it first appears: searching it again
/// finds nothing new.
fn push_ruby_load_path_entries(
    roots: &mut Vec<String>,
    list: &str,
    separator: char,
    ctx: &InvocationCtx,
    invocation: &LauncherInvocation,
) -> bool {
    let directory = |entry: &str| crate::paths::join_source_path(ctx.runtime_cwd, entry);
    for entry in list.split(separator).filter(|entry| !entry.is_empty()) {
        if entry.starts_with('~') || (invocation.cwd.is_some() && !crate::paths::is_absolute(entry))
        {
            return false;
        }
        let Some(joined) = directory(entry) else {
            return false;
        };
        if !roots
            .iter()
            .any(|root| directory(root) == Some(joined.clone()))
        {
            roots.push(entry.to_string());
        }
    }
    true
}

/// Whether a literal `RUBYOPT` leaves the load path as the command line and
/// `RUBYLIB` state it: only warning switches and `-r` features, which Ruby
/// searches for on that path.
fn rubyopt_keeps_load_path(value: &str, grammar: &LauncherGrammarDeclaration) -> bool {
    let mut words = value.split_ascii_whitespace();
    while let Some(word) = words.next() {
        let option = word.trim_matches(['\'', '"']);
        if matches!(option, "-r" | "--require") {
            if words.next().is_none() {
                return false;
            }
        } else if !(option.len() > 2 && option.starts_with("-r")
            || option.starts_with("--require=")
            || ruby_option_has_class(
                grammar,
                option,
                LauncherOptionClassDeclaration::RubyoptWarning,
            ))
        {
            return false;
        }
    }
    true
}

fn ruby_preload_inputs(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    invocation: &LauncherInvocation,
    rubyopt_disabled: bool,
) {
    if !rubyopt_disabled {
        match ctx.environment_value("RUBYOPT") {
            Some(ResourceExpr::Literal { value }) => {
                let words = value.split_ascii_whitespace().collect::<Vec<_>>();
                let mut index = 0;
                while index < words.len() {
                    let option = words[index].trim_matches(['\'', '"']);
                    let request = option
                        .strip_prefix("-r")
                        .filter(|request| !request.is_empty())
                        .or_else(|| option.strip_prefix("--require="))
                        .or_else(|| {
                            matches!(option, "-r" | "--require")
                                .then(|| words.get(index + 1).copied())
                                .flatten()
                        });
                    if let Some(request) = request {
                        let request = request.trim_matches(['\'', '"']);
                        let selector = ExecutionSelector::Environment {
                            variable: "RUBYOPT".to_string(),
                        };
                        if crate::dependency_calls::is_path_specifier(request)
                            || !ruby_preload_search(builder, ctx, model_node, request, &selector)
                        {
                            ruby_preload(builder, ctx, model_node, request, selector);
                        }
                        if matches!(option, "-r" | "--require") {
                            index += 1;
                        }
                    }
                    index += 1;
                }
            }
            Some(_) => runtime_unobserved_input(
                builder,
                ctx,
                "$RUBYOPT",
                ExecutionInputRole::UnexpectedSelected,
                ExecutionPhase::Preload,
                ExecutionSelector::Environment {
                    variable: "RUBYOPT".to_string(),
                },
                ExecutionInputReason::Ambiguous,
            ),
            None => {}
        }
    }
    for option in invocation
        .options
        .iter()
        .filter(|option| option.class == LauncherOptionClassDeclaration::Preload)
    {
        if let Some(request) = option
            .value
            .as_ref()
            .and_then(|value| value.word.as_literal())
        {
            let selector = ExecutionSelector::RuntimeOption {
                option: "-r".to_string(),
            };
            if !crate::dependency_calls::is_path_specifier(request)
                && ruby_preload_search(builder, ctx, model_node, request, &selector)
            {
                continue;
            }
            ruby_preload(builder, ctx, model_node, request, selector);
        }
    }
}

fn ruby_preload(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    request: &str,
    selector: ExecutionSelector,
) {
    if crate::dependency_calls::is_path_specifier(request) {
        let request = crate::lang::ruby::ruby_require_feature_path(request);
        runtime_selected_source(
            builder,
            ctx,
            model_node,
            &request,
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::Preload,
            selector,
            RuntimeSourceLanguage::Source("ruby"),
        );
    } else {
        runtime_unobserved_input(
            builder,
            ctx,
            request,
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::Preload,
            selector,
            ExecutionInputReason::ResolverUnavailable,
        );
    }
}

/// Only a first established feature can become a preload selection. Probe
/// in order first so the common runtime search never attributes a later write
/// to an unknown earlier root.
fn ruby_preload_search(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    request: &str,
    selector: &ExecutionSelector,
) -> bool {
    if !builder.is_host_realm() {
        return false;
    }
    let feature = crate::lang::ruby::ruby_require_feature_path(request);
    let roots = ctx.nest.ruby_include_roots.borrow().clone();
    // Stop at the first root that cannot be joined: it may hold the feature.
    let (candidates, requests): (Vec<_>, Vec<_>) = roots
        .iter()
        .map_while(|root| {
            let candidate = format!("{root}/{feature}");
            crate::paths::join_source_path(ctx.runtime_cwd, &candidate)
                .map(|request| (candidate, request))
        })
        .unzip();
    for (index, (namespace, path)) in requests.iter().enumerate() {
        match ctx.nest.resolve_source_candidate(
            builder,
            path,
            *namespace,
            SourcePurpose::InvocationInput,
        ) {
            SourceCandidate::Refused(crate::SourceRefusal::Unavailable(
                crate::UnavailableReason::Missing | crate::UnavailableReason::NotAFile,
            )) => continue,
            SourceCandidate::Source(_) | SourceCandidate::Written { .. } => {}
            SourceCandidate::Refused(crate::SourceRefusal::Unavailable(
                crate::UnavailableReason::Stale,
            )) if ctx.nest.has_named_source_write(builder, path) => {}
            _ => {
                runtime_possible_written_source(
                    builder,
                    ctx,
                    request,
                    &requests,
                    index,
                    ExecutionInputRole::UnexpectedSelected,
                    ExecutionPhase::Preload,
                    selector.clone(),
                );
                return false;
            }
        }
        runtime_searched_source(
            builder,
            ctx,
            model_node,
            request,
            candidates[..=index].to_vec(),
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::Preload,
            selector.clone(),
            if feature.ends_with(".rb") {
                RuntimeSourceLanguage::Source("ruby")
            } else {
                RuntimeSourceLanguage::Opaque
            },
            false,
        );
        return true;
    }
    false
}

fn change_ruby_cwd(
    directory: &Word,
    runtime_cwd: &mut Option<String>,
    cwd: &mut Option<String>,
    cwd_resource: &mut Option<effinterp_proto::ResourceExpr>,
) {
    *cwd_resource = Some(crate::paths::resolve_fs_word_with_cwd(
        directory,
        cwd_resource.take(),
    ));
    let Some(directory) = directory.as_literal() else {
        *runtime_cwd = None;
        *cwd = None;
        return;
    };
    *runtime_cwd = crate::paths::join_file(runtime_cwd.as_deref(), directory);
    *cwd = crate::paths::join_file(cwd.as_deref(), directory);
}

fn stdin_program(
    builder: &mut PlanBuilder,
    launch_ctx: &InvocationCtx,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    argument: Option<u32>,
) {
    code_execution(
        effinterp_proto::RequestAssurance::Conservative,
        builder,
        ctx,
        model_node,
        argument,
        "stdin",
        BTreeMap::new(),
    );
    // The shell opens the redirect before Ruby's -C changes directory.
    if let Some(code) = launch_ctx.stdin_source(builder) {
        let mut provenance = vec![model_node];
        provenance.extend(ctx.stdin.unwrap().provenance.iter().copied());
        ctx.nest_subject(
            builder,
            Subject::Source {
                dialect: None,
                language: "ruby".to_string(),
                source: code,
                cwd: ctx.cwd.map(str::to_string),
                context: Default::default(),
            },
            &provenance,
        );
    } else if ctx.stdin.is_some() {
        opaque_source(
            builder,
            model_node,
            "stdin program is not statically recoverable",
        );
    } else {
        opaque_source(
            builder,
            model_node,
            "ruby script source is not part of the invocation",
        );
    }
}
