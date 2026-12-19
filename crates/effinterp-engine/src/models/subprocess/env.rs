use super::WRAP_DOMAINS;
use super::environment_disclosure::environment_disclosure;
use crate::builder::PlanBuilder;
use crate::models::common::{arg_node, unrecognized_arguments_boundary};
use crate::models::{CommandModel, InvocationCtx};
use crate::nest::{INJECTED_ENVIRONMENT, Transition, word_resource};
use crate::word::Word;
use effinterp_proto::{CoverageLevel, Domain, ExecutionEdgeKind, ProvenanceRef};

/// `env [NAME=VALUE...] [-i] [-S STRING] [--] command args`: strips its own
/// options and assignments, then runs the remaining argv as a nested exec.
/// With no remaining argv, it models disclosure of the resulting environment.
pub(super) struct Env;

const ENV_LONG_OPTIONS: &[&str] = &[
    "--argv0",
    "--block-signal",
    "--chdir",
    "--debug",
    "--default-signal",
    "--help",
    "--ignore-environment",
    "--ignore-signal",
    "--list-signal-handling",
    "--null",
    "--split-string",
    "--unset",
    "--version",
];

impl CommandModel for Env {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "coreutils/env@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["env"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let mut environment = ctx
            .nest
            .environments
            .borrow()
            .last()
            .cloned()
            .unwrap_or_default();
        let mut environment_nodes = ctx
            .nest
            .environment_nodes
            .borrow()
            .last()
            .cloned()
            .unwrap_or_default();
        let mut environment_unsets = ctx.nest.current_environment_unsets();
        // `env` copies the inherited environment, so a concealed captured name
        // it does not overwrite, unset or reset stays concealed in the child.
        let mut environment_concealed = ctx.nest.current_environment_concealed();
        let mut clears_environment = false;
        let mut closed = ctx.nest.environment_is_closed();
        let mut cwd = None;
        let mut unknown = Vec::new();
        let mut null_output = None;
        let mut split_string = None;
        let mut i = 1;
        let gnu = ctx.utility_dialect(builder) != effinterp_proto::OsDialect::Macos;
        let mut options = true;
        while i < ctx.argv.len() {
            let word = &ctx.argv[i];
            if options && word.as_literal() == Some("--") {
                options = false;
                i += 1;
                continue;
            }
            // An option spelled with `=`, such as `--split-string=...`, is
            // still an option while options are read.
            if !(options && word.literal_prefix().starts_with('-'))
                && let Some((name, value)) = env_assignment(word)
            {
                environment_unsets.remove(name);
                // `env X=…` defines a fresh value for X; it is no longer the
                // inherited concealed capture (`env X=ls` must not stay marked).
                environment_concealed.remove(name);
                ctx.nest.forget_environment_case_variants(
                    name,
                    &mut environment,
                    &mut environment_nodes,
                    &mut environment_unsets,
                    &mut environment_concealed,
                );
                environment.insert(name.to_string(), Some(word_resource(&value)));
                let node = arg_node(builder, ctx, i as u32);
                let producers = builder.environment_value_producers(
                    ctx.argv_provenance
                        .and_then(|values| values.get(i))
                        .map(Vec::as_slice)
                        .unwrap_or_default(),
                );
                builder.register_environment_value_producers(node, &producers);
                environment_nodes.insert(name.to_string(), node);
                i += 1;
                continue;
            }
            let raw = word.as_literal();
            let option = raw
                .filter(|_| options && gnu)
                .map(|word| crate::models::args::canonical_long_option(word, ENV_LONG_OPTIONS));
            match option.as_deref().or(raw) {
                Some("--help" | "--version") if options => return,
                Some("-i" | "--ignore-environment" | "-") if options => {
                    clears_environment = true;
                    closed = true;
                    environment.clear();
                    environment_nodes.clear();
                    environment_unsets.clear();
                    environment_unsets.insert("BASH_ENV".to_string());
                    environment_concealed.clear();
                }
                Some("-0" | "--null") if options => null_output = Some(i as u32),
                Some(flag @ ("-u" | "--unset" | "-C" | "--chdir")) if options => {
                    i += 1;
                    if let Some(value) = ctx.argv.get(i) {
                        if matches!(flag, "-C" | "--chdir") {
                            cwd = Some((i as u32, value.clone()));
                        } else if let Some(name) = value.as_literal() {
                            environment.insert(name.to_string(), None);
                            environment_nodes.remove(name);
                            environment_unsets.insert(name.to_string());
                            environment_concealed.remove(name);
                        } else {
                            unknown.push((i as u32, "symbolic unset name".to_string()));
                        }
                    } else {
                        unknown.push(((i - 1) as u32, flag.to_string()));
                    }
                }
                Some(flag)
                    if options
                        && (flag.starts_with("--unset=")
                            || flag.starts_with("-u") && flag.len() > 2) =>
                {
                    let name = flag.strip_prefix("--unset=").unwrap_or(&flag[2..]);
                    environment.insert(name.to_string(), None);
                    environment_nodes.remove(name);
                    environment_unsets.insert(name.to_string());
                    environment_concealed.remove(name);
                }
                Some(flag) if options && flag.starts_with("--chdir=") => {
                    cwd = Some((i as u32, Word::literal(&flag[8..])));
                }
                Some(flag @ ("-S" | "--split-string")) if options => {
                    i += 1;
                    match ctx.argv.get(i) {
                        Some(value) => {
                            split_string = env_split_string(&mut unknown, i as u32, value)
                        }
                        None => unknown.push(((i - 1) as u32, flag.to_string())),
                    }
                }
                Some(flag)
                    if options
                        && (flag.starts_with("--split-string=")
                            || flag.starts_with("-S") && flag.len() > 2) =>
                {
                    let text = flag.strip_prefix("--split-string=").unwrap_or(&flag[2..]);
                    split_string = env_split_string(&mut unknown, i as u32, &Word::literal(text));
                }
                Some(flag) if options && flag.starts_with('-') => {
                    unknown.push((i as u32, flag.to_string()));
                }
                _ => break,
            }
            i += 1;
        }
        let start = i.min(ctx.argv.len());
        // `-S` words are the command; arguments given after it follow them.
        let (command_index, mut prefix) =
            split_string.map_or((start as u32, Vec::new()), |(index, words)| (index, words));
        // A `--` opening the split words ends env's options there as on argv,
        // so the assignments after it are still env's.
        if prefix.first().and_then(Word::as_literal) == Some("--") {
            prefix.remove(0);
        }
        while let Some((name, value)) = prefix.first().and_then(|word| {
            env_assignment(word).map(|(name, value)| (name.to_string(), word_resource(&value)))
        }) {
            let node = arg_node(builder, ctx, command_index);
            environment_unsets.remove(&name);
            // A split-string assignment defines a fresh value, so it clears an
            // inherited concealment mark just as an ordinary `env X=…` does.
            environment_concealed.remove(&name);
            ctx.nest.forget_environment_case_variants(
                &name,
                &mut environment,
                &mut environment_nodes,
                &mut environment_unsets,
                &mut environment_concealed,
            );
            environment.insert(name.clone(), Some(value));
            environment_nodes.insert(name, node);
            prefix.remove(0);
        }
        let prefix_len = prefix.len();
        let mut rest = prefix;
        rest.extend_from_slice(&ctx.argv[start..]);
        let rest = &rest;
        if !rest.is_empty()
            && let Some(index) = null_output
        {
            unknown.push((index, "null output with a command".into()));
        }
        if rest.is_empty()
            && let Some((index, _)) = &cwd
        {
            unknown.push((*index, "chdir without a command".into()));
        }
        unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &unknown);
        if rest.is_empty() {
            if !unknown.is_empty() {
                return;
            }
            builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
            if closed && !environment_nodes.contains_key(INJECTED_ENVIRONMENT) {
                for name in environment.keys() {
                    if !environment_unsets.contains(name) {
                        let mut provenance = vec![model_node];
                        provenance.extend(environment_nodes.get(name).copied());
                        environment_disclosure(builder, Some(name), provenance);
                    }
                }
            } else {
                let mut provenance = vec![model_node];
                provenance.extend(environment_nodes.values().copied());
                environment_disclosure(builder, None, provenance);
            }
            return;
        }
        let arg = arg_node(builder, ctx, command_index);
        let mut argv_provenance =
            vec![ctx.argv_provenance_at(builder, command_index as usize); prefix_len];
        argv_provenance.extend(ctx.argv_provenance_range(builder, start..ctx.argv.len()));
        {
            let cwd: Option<(u32, &Word)> = cwd.as_ref().map(|(index, word)| (*index, word));
            let (cwd, cwd_resource, runtime_cwd, cwd_node) = ctx.command_cwd(builder, cwd);
            {
                let words: &[Word] = rest;
                ctx.nest.nest(
                    builder,
                    Transition::exec(words.iter().map(word_resource).collect(), words.to_vec())
                        .exec_cwd(cwd.as_deref())
                        .cwd(cwd_resource, cwd_node)
                        .stdin(ctx.stdin)
                        .runtime_cwd(runtime_cwd.as_deref())
                        .argv_provenance(Some(argv_provenance.as_slice()))
                        .kind(ExecutionEdgeKind::ToolModel)
                        .environment(environment, environment_nodes, environment_unsets)
                        .environment_concealed(environment_concealed)
                        .shell_text_executable()
                        .inherit_environment(!clears_environment),
                    &[model_node, arg],
                    ctx.depth,
                )
            };
        };
    }
}

/// `env` hands any argument containing `=` to `putenv`, so a name the shell
/// would reject, such as an exported function's `BASH_FUNC_f%%`, is still an
/// assignment here and never the command.
fn env_assignment(word: &Word) -> Option<(&str, Word)> {
    let (name, value) = word.split_assignment()?;
    (!name.is_empty()).then_some((name, value))
}

/// `env -S STRING` splits STRING into arguments: blanks separate words and
/// quotes group them. Escapes, variable substitution and comments change that
/// grammar, so a string carrying their markers stays unrecognized. Leading
/// assignments in the split words belong to env, as they do on its argv.
fn env_split_string(
    unknown: &mut Vec<(u32, String)>,
    index: u32,
    word: &Word,
) -> Option<(u32, Vec<Word>)> {
    let Some(words) = word.as_literal().and_then(split_arguments) else {
        unknown.push((
            index,
            "-S string with escapes, substitution, or symbolic words".to_string(),
        ));
        return None;
    };
    Some((index, words))
}

fn split_arguments(text: &str) -> Option<Vec<Word>> {
    if text.contains(['\\', '$', '#']) {
        return None;
    }
    let mut words = Vec::new();
    let mut current = String::new();
    let mut started = false;
    let mut quote = None;
    for character in text.chars() {
        match quote {
            Some(open) if character == open => quote = None,
            Some(_) => current.push(character),
            None if character == '\'' || character == '"' => {
                quote = Some(character);
                started = true;
            }
            None if character.is_ascii_whitespace() => {
                if started {
                    words.push(Word::literal(std::mem::take(&mut current)));
                    started = false;
                }
            }
            None => {
                current.push(character);
                started = true;
            }
        }
    }
    if quote.is_some() {
        return None;
    }
    if started {
        words.push(Word::literal(current));
    }
    Some(words)
}
