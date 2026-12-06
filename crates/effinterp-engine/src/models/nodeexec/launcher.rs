//! The Node launcher parses its options before it selects a program. Startup
//! file discovery is a separate, earlier pass over the original arguments.

mod effects;

use effinterp_proto::{
    ExecutionInputReason, ExecutionInputRole, ExecutionPhase, ExecutionSelector, ProvenanceRef,
    ResourceExpr,
};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::strip_literal_prefix;
use crate::models::common::{
    RuntimeSourceLanguage, runtime_selected_source, runtime_unobserved_input, syntax_check_operand,
    unrecognized_arguments_boundary,
};
use crate::models::registry::launcher::LauncherArgument;
use crate::word::Word;

use super::options::{Form, Impact, spec};
use super::{
    inline_program, js_dialect, node_option_words, node_script, node_selected_module, stdin_program,
};

#[derive(Clone)]
struct OptionUse {
    name: String,
    spelling: String,
    index: u32,
    value: Option<LauncherArgument>,
    enabled: bool,
    in_env: bool,
    impact: Impact,
}

#[derive(Clone, Default)]
struct Parsed {
    options: Vec<OptionUse>,
    operand: usize,
    bare_config: bool,
    unknown: Vec<(u32, String)>,
    rejection: Option<String>,
}

impl Parsed {
    fn scan(&mut self, argv: &[Word], in_env: bool, bare_config_is_default: bool) {
        let mut index = 1;
        while let Some(word) = argv.get(index) {
            let prefix = word.literal_prefix();
            if !prefix.starts_with('-') || word.as_literal() == Some("-") {
                break;
            }
            if word.as_literal() == Some("--") {
                if in_env {
                    self.rejection = Some("-- is not allowed in NODE_OPTIONS".into());
                }
                index += 1;
                break;
            }
            let option_index = index;
            index += 1;
            let (raw, attached) = prefix
                .split_once('=')
                .map_or((prefix, None), |(name, _)| (name, Some(name.len() + 1)));
            let name: String = raw
                .char_indices()
                .map(|(offset, ch)| if offset >= 2 && ch == '_' { '-' } else { ch })
                .collect();
            let (lookup, negated) = name.strip_prefix("--no-").map_or_else(
                || (name.clone(), false),
                |suffix| (format!("--{suffix}"), true),
            );
            let direct = spec(&lookup);
            // Unhandled options go to V8. Unlike Node's aliases, V8 permits
            // one leading dash and negation without the hyphen after "no".
            let v8 = lookup
                .strip_prefix("--")
                .or_else(|| lookup.strip_prefix('-'))
                .unwrap_or(&lookup);
            let (v8, v8_negated) = v8.strip_prefix("no").map_or((v8, negated), |name| {
                (name.strip_prefix('-').unwrap_or(name), true)
            });
            let v8_long = format!("--{v8}");
            let fallback = || {
                spec(&v8_long)
                    .filter(|option| !in_env && matches!(option.form, Form::V8Flag | Form::V8Value))
            };
            let Some(option) = direct.or_else(fallback) else {
                self.unknown.push((option_index as u32, word.render_raw()));
                continue;
            };
            let negated = if direct.is_some() {
                negated
            } else {
                v8_negated
            };
            if !option.available(in_env) {
                self.rejection = Some(format!("{raw} is not allowed in NODE_OPTIONS"));
                continue;
            }
            if word.as_literal().is_none() && attached.is_none() {
                self.unknown.push((option_index as u32, word.render_raw()));
                continue;
            }
            if attached.is_some()
                && (!name.starts_with("--") && !matches!(option.form, Form::V8Flag | Form::V8Value)
                    || option.form == Form::V8Flag)
                || negated
                    && !matches!(
                        option.form,
                        Form::Bool | Form::V8Flag | Form::Inspect | Form::Print
                    )
                || negated && option.form == Form::Inspect && attached.is_some()
            {
                self.rejection = Some(format!("Node rejects the form of {raw}"));
                continue;
            }
            let next = argv.get(index);
            let print_source = option.form == Form::Print
                && next.is_some_and(|next| {
                    !next.literal_prefix().starts_with('-') && next.as_literal() != Some("")
                });
            // Current Node 24 rewrites a bare config flag to an attached
            // default. Node 22 and earlier Node 24 take a separate path.
            let bare_config = !in_env && raw == "--experimental-config-file" && attached.is_none();
            self.bare_config |= bare_config;
            let needs_value = matches!(option.form, Form::Value | Form::V8Value)
                && !(bare_config && bare_config_is_default)
                || print_source;
            let takes_attached = matches!(
                option.form,
                Form::Value | Form::OptionalValue | Form::V8Value | Form::Inspect
            );
            let value = if let Some(len) = attached.filter(|_| takes_attached) {
                let word = strip_literal_prefix(word, len);
                (word.as_literal() != Some("")).then_some(LauncherArgument {
                    index: if in_env { 0 } else { option_index as u32 },
                    word,
                })
            } else if (needs_value && option.form != Form::V8Value)
                || option.form == Form::OptionalValue
            {
                next.filter(|next| !next.literal_prefix().starts_with('-'))
                    .map(|next| {
                        let word = if next.literal_prefix().starts_with("\\-") {
                            strip_literal_prefix(next, 1)
                        } else {
                            next.clone()
                        };
                        index += 1;
                        LauncherArgument {
                            index: if in_env { 0 } else { (index - 1) as u32 },
                            word,
                        }
                    })
            } else {
                None
            };
            if value.is_none()
                && (needs_value
                    || takes_attached && attached.is_some() && option.form != Form::OptionalValue)
            {
                self.rejection = Some(format!("{raw} requires a value"));
                if attached.is_none()
                    && option.form == Form::Value
                    && let Some(next) = next
                    && next.literal_prefix().starts_with('-')
                    && !matches!(
                        next.literal_prefix().split('=').next(),
                        Some("--" | "-e" | "--eval" | "-pe" | "-p" | "--print")
                    )
                {
                    // The native parser has consumed an invalid value here.
                    // Preserve an independent inline source selector for the
                    // rejected invocation, as for other interpreter models.
                    index += 1;
                }
                continue;
            }
            self.options.push(OptionUse {
                name: option.name.into(),
                spelling: raw.into(),
                index: option_index as u32,
                value,
                enabled: !negated,
                in_env,
                impact: option.impact,
            });
            if option.name == "--prof-process" {
                break;
            }
        }
        if in_env {
            if index < argv.len() {
                self.rejection =
                    Some("NODE_OPTIONS must contain only options and their values".into());
            }
        } else {
            self.operand = index;
        }
    }

    fn last(&self, name: &str) -> Option<&OptionUse> {
        self.options.iter().rev().find(|item| item.name == name)
    }

    fn enabled(&self, name: &str) -> bool {
        self.last(name).is_some_and(|item| item.enabled)
    }

    fn enabled_by(&self, name: &str, implies: &[&str]) -> bool {
        self.options
            .iter()
            .rev()
            .find(|item| item.name == name || item.enabled && implies.contains(&item.name.as_str()))
            .is_some_and(|item| item.enabled)
    }

    fn value(&self, name: &str) -> Option<&LauncherArgument> {
        self.last(name).and_then(|item| item.value.as_ref())
    }
}

pub(super) fn apply(builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
    effects::startup_files(builder, ctx, model_node);
    let mut parsed = Parsed::default();
    if let Some(value) = ctx.environment_value("NODE_OPTIONS") {
        let words = match value {
            ResourceExpr::Literal { value } => node_option_words(&value),
            _ => None,
        };
        if let Some(words) = words {
            let words = std::iter::once(Word::literal("node"))
                .chain(words.into_iter().map(Word::literal))
                .collect::<Vec<_>>();
            parsed.scan(&words, true, false);
        } else {
            runtime_unobserved_input(
                builder,
                ctx,
                "$NODE_OPTIONS",
                ExecutionInputRole::UnexpectedSelected,
                ExecutionPhase::Preload,
                environment_selector(),
                ExecutionInputReason::Ambiguous,
            );
        }
    }
    let environment = parsed.clone();
    parsed.scan(ctx.argv, false, false);
    if parsed.bare_config {
        let mut current = environment;
        current.scan(ctx.argv, false, true);
        if current.operand != parsed.operand
            || current.options.len() != parsed.options.len()
            || current.rejection != parsed.rejection
        {
            apply_parsed(builder, ctx, model_node, &current);
            // The valid Node 24 bare form should not inherit the older
            // parser's missing-argument rejection.
            if parsed.rejection.is_some() {
                return;
            }
        }
    }
    apply_parsed(builder, ctx, model_node, &parsed);
}

fn apply_parsed(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    parsed: &Parsed,
) {
    let prior = ctx.nest.node_custom_loader.replace(false);
    apply_with_loader_context(builder, ctx, model_node, parsed);
    ctx.nest.node_custom_loader.set(prior);
}

fn apply_with_loader_context(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    parsed: &Parsed,
) {
    if !parsed.unknown.is_empty() {
        unrecognized_arguments_boundary(
            builder,
            model_node,
            &["filesystem", "process"],
            &parsed.unknown,
        );
        builder.argument_rejection(model_node, "Node may reject an unreviewed option");
    }
    if let Some(detail) = &parsed.rejection {
        builder.argument_rejection(model_node, detail);
    }

    // Run, version, completion and V8 help are handled before Node initializes
    // a main instance. SEA and snapshot generation are selected before main.
    if let Some(run) = parsed.last("--run") {
        effects::package_task(builder, ctx, model_node, run);
        return;
    }
    if ["--version", "--completion-bash", "--v8-options"]
        .into_iter()
        .any(|name| parsed.enabled(name))
    {
        return;
    }
    if effects::snapshot_or_sea(builder, ctx, model_node, parsed) {
        return;
    }
    effects::runtime(builder, ctx, model_node, parsed);
    let help = parsed.enabled("--help");
    let profile = parsed.enabled("--prof-process");
    let test = parsed.enabled("--test");
    let preloads: &[_] = if help || profile {
        &["--require"]
    } else {
        &["--require", "--experimental-loader", "--import"]
    };
    for name in preloads {
        for item in parsed.options.iter().filter(|item| item.name == *name) {
            if let Some(value) = &item.value {
                select_module(
                    builder,
                    ctx,
                    model_node,
                    item,
                    value,
                    ExecutionPhase::Preload,
                );
                if *name == "--experimental-loader" {
                    // The loader itself was selected normally; its hooks
                    // can change all subsequent module selections.
                    ctx.nest.node_custom_loader.set(true);
                }
            }
        }
    }
    if help {
        return;
    }
    if profile {
        effects::process_profile(builder, ctx, model_node, parsed);
        return;
    }
    if parsed.enabled("--check") {
        syntax_check_operand(builder, ctx, model_node, parsed.operand);
        return;
    }
    if test {
        effects::tests(builder, ctx, model_node, parsed);
        return;
    }
    effects::conditional_test_options(builder, model_node, parsed);
    let script = ctx.argv.get(parsed.operand);
    let no_file = script.is_none_or(|word| matches!(word.as_literal(), Some("" | "-")));
    if let Some(source) = parsed
        .options
        .iter()
        .rev()
        .find_map(|option| {
            matches!(option.name.as_str(), "--eval" | "--print" | "-pe")
                .then_some(option.value.as_ref())
                .flatten()
        })
        .filter(|_| !parsed.enabled("--interactive") || no_file)
    {
        let previous = ctx
            .nest
            .node_inline_module
            .replace(explicit_inline_module(parsed));
        inline_program(
            builder,
            ctx,
            model_node,
            source,
            ctx.argv[parsed.operand..].iter(),
            parsed.enabled_by("--print", &["-pe"]),
        );
        ctx.nest.node_inline_module.set(previous);
    } else if let Some(script) = script.filter(|_| !no_file) {
        if parsed.enabled("--entry-url") {
            if let Some(path) = script.as_literal().and_then(entry_url_path) {
                node_script(
                    builder,
                    ctx,
                    model_node,
                    parsed.operand,
                    &Word::literal(path),
                );
            } else {
                effects::gap(
                    builder,
                    model_node,
                    "--entry-url",
                    "entry URL cannot be resolved to a local script",
                    &["filesystem", "process"],
                );
            }
        } else {
            if script.as_literal().is_none() {
                runtime_unobserved_input(
                    builder,
                    ctx,
                    "$OPTION",
                    ExecutionInputRole::UnexpectedSelected,
                    ExecutionPhase::Preload,
                    ExecutionSelector::RuntimeOption {
                        option: "unresolved argument".into(),
                    },
                    ExecutionInputReason::Ambiguous,
                );
            }
            node_script(builder, ctx, model_node, parsed.operand, script);
        }
    } else if parsed.rejection.is_none() && !parsed.enabled_by("--watch", &["--watch-path"]) {
        let index = script.map(|_| parsed.operand);
        let args = (parsed.operand + usize::from(index.is_some())).min(ctx.argv.len());
        let previous = ctx
            .nest
            .node_inline_module
            .replace(explicit_inline_module(parsed));
        stdin_program(
            builder,
            ctx,
            model_node,
            Some((index, args)),
            "node program is read from stdin",
        );
        ctx.nest.node_inline_module.set(previous);
    }
}

fn explicit_inline_module(parsed: &Parsed) -> bool {
    parsed
        .value("--input-type")
        .and_then(|input| input.word.as_literal())
        .is_some_and(|mode| matches!(mode, "module" | "module-typescript"))
}

fn environment_selector() -> ExecutionSelector {
    ExecutionSelector::Environment {
        variable: "NODE_OPTIONS".into(),
    }
}

fn select_module(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    item: &OptionUse,
    value: &LauncherArgument,
    phase: ExecutionPhase,
) {
    let selector = if item.in_env {
        environment_selector()
    } else {
        ExecutionSelector::RuntimeOption {
            option: item.spelling.clone(),
        }
    };
    let Some(request) = value.word.as_literal() else {
        runtime_unobserved_input(
            builder,
            ctx,
            "$PRELOAD",
            ExecutionInputRole::UnexpectedSelected,
            phase,
            selector,
            ExecutionInputReason::Ambiguous,
        );
        return;
    };
    if ctx.nest.node_custom_loader.get() {
        runtime_unobserved_input(
            builder,
            ctx,
            request,
            ExecutionInputRole::UnexpectedSelected,
            phase,
            selector,
            ExecutionInputReason::Ambiguous,
        );
        return;
    }
    if item.name == "--require" {
        if !crate::js::is_node_builtin_module(request) && !request.starts_with(['.', '/']) {
            effects::gap(
                builder,
                model_node,
                &item.spelling,
                "package search is unresolved",
                &["filesystem", "process"],
            );
        }
        node_selected_module(builder, ctx, model_node, request, selector, false);
        return;
    }
    if crate::js::is_node_builtin_module(request) {
        return;
    }
    let path = match item.name.as_str() {
        // Test setup is resolved from cwd even without a ./ prefix.
        "--test-global-setup" => Some(request.into()),
        _ if request.starts_with("file:") || request.starts_with(['.', '/']) => {
            entry_url_path(request)
        }
        _ => None,
    };
    if let Some(path) = path {
        runtime_selected_source(
            builder,
            ctx,
            model_node,
            &path,
            ExecutionInputRole::UnexpectedSelected,
            phase,
            selector,
            if path.ends_with(".node") || path.ends_with(".json") {
                RuntimeSourceLanguage::Opaque
            } else {
                RuntimeSourceLanguage::JavaScript(js_dialect(&path))
            },
        );
    } else {
        effects::gap(
            builder,
            model_node,
            &item.spelling,
            "module specifier is not resolved",
            &["filesystem", "process"],
        );
        runtime_unobserved_input(
            builder,
            ctx,
            request,
            ExecutionInputRole::UnexpectedSelected,
            phase,
            selector,
            ExecutionInputReason::ResolverUnavailable,
        );
    }
}

fn entry_url_path(specifier: &str) -> Option<String> {
    let path = specifier.split(['?', '#']).next()?;
    if path.starts_with("file://") {
        crate::js::file_url_path(path)
    } else if !path.contains(':') {
        crate::js::decode_file_url_path(path)
    } else {
        None
    }
}
