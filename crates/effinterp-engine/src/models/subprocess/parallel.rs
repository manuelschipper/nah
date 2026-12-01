mod moreutils;
mod options;

use crate::builder::PlanBuilder;
use crate::models::args::strip_literal_prefix;
use crate::models::common::{
    CodeInput, arg_node, boundary, code_execution, declare_code_input, operand_effect,
    unrecognized_arguments_boundary,
};
use crate::models::subprocess::WRAP_DOMAINS;
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;
use effinterp_proto::{
    BoundaryClass, BoundaryReason, CoverageLevel, Domain, ProvenanceRef, Subject,
};
use std::collections::BTreeMap;

/// GNU parallel: `parallel [options] [command [arguments]] ::: inputs`. The
/// command words joined by spaces are a template the shell runs once per
/// input, with each replacement string substituted by that input, or with the
/// input appended when the template has none. A plain name can also select
/// moreutils parallel, which has its own argv grammar.
pub(crate) struct Parallel;

/// The bench frequency table reads the command name out of this prefix.
const PARALLEL_UNMODELED: &str = "no model for command \"parallel\"";

impl CommandModel for Parallel {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "gnu/parallel@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["parallel"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        moreutils::apply(builder, ctx, model_node);
        let arg0 = arg_node(builder, ctx, 0);
        let unmodeled = |builder: &mut PlanBuilder, detail: &str| {
            crate::exec::unmodeled(builder, arg0, &format!("{PARALLEL_UNMODELED}: {detail}"));
        };
        let mut options = options::ParallelOptions::default();
        let command = options.read(ctx.argv);
        if !options.plain && ctx.environment_value("PARALLEL").is_some() {
            unmodeled(builder, "$PARALLEL supplies default options");
            return;
        }
        unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &options.unknown);
        for detail in &options.gaps {
            boundary(
                builder,
                model_node,
                BoundaryReason::MODEL_COVERAGE,
                BoundaryClass::Unmodeled,
                &WRAP_DOMAINS,
                detail,
            );
        }
        if options.exit {
            builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
            return;
        }
        if let Some((index, file)) = options.joblog
            && !matches!(file.as_literal(), Some("" | "-"))
        {
            let file = if file.literal_prefix().starts_with('+') {
                strip_literal_prefix(&file, 1)
            } else {
                file
            };
            operand_effect(
                builder,
                ctx,
                model_node,
                index,
                &file,
                "filesystem.write",
                Default::default(),
            );
        }
        // Shell-quote replaces each job with a printer after log setup.
        if options.shell_quote {
            builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
            return;
        }
        let Some(command) = command else {
            unmodeled(builder, "the option list or its value is not recoverable");
            return;
        };
        if options.unresolved_job {
            return;
        }
        let separator = ctx.argv[command..]
            .iter()
            .position(|word| matches!(word.as_literal(), Some(":::" | ":::+" | "::::" | "::::+")))
            .map_or(ctx.argv.len(), |offset| command + offset);
        let Some(words) = ctx.argv[command..separator]
            .iter()
            .map(Word::as_literal)
            .collect::<Option<Vec<_>>>()
        else {
            unmodeled(builder, "the command template is not recoverable");
            return;
        };
        // Each input with the argv index that supplied it; stdin inputs have none.
        let mut inputs: Vec<(&str, Option<usize>)> =
            match ctx.argv.get(separator).and_then(Word::as_literal) {
                Some(":::") => {
                    let group = &ctx.argv[separator + 1..];
                    let Some(values) = group
                        .iter()
                        .map(Word::as_literal)
                        .collect::<Option<Vec<_>>>()
                    else {
                        unmodeled(builder, "an input is not recoverable");
                        return;
                    };
                    if values.is_empty()
                        || values
                            .iter()
                            .any(|value| matches!(*value, ":::" | ":::+" | "::::" | "::::+"))
                    {
                        unmodeled(builder, "only one non-empty ::: input source is modeled");
                        return;
                    }
                    // parallel writes `:::` inputs to a file one per line, so a
                    // newline splits one word into several inputs.
                    if values.iter().any(|value| value.contains('\n')) {
                        unmodeled(builder, "an input spans several lines");
                        return;
                    }
                    values
                        .into_iter()
                        .enumerate()
                        .map(|(offset, value)| (value, Some(separator + 1 + offset)))
                        .collect()
                }
                Some(separator) => {
                    unmodeled(
                        builder,
                        &format!("{separator} input sources are not modeled"),
                    );
                    return;
                }
                None => match ctx.stdin_literal() {
                    Some(stdin) => stdin
                        .split_terminator('\n')
                        .map(|line| (line, None))
                        .collect(),
                    None => {
                        if inputs_name_the_command(&words) {
                            declare_code_input(builder, ctx, model_node, CodeInput::Stdin);
                        }
                        unmodeled(builder, "inputs come from stdin");
                        return;
                    }
                },
            };
        if options.skip_empty {
            inputs.retain(|(input, _)| !input.trim().is_empty());
        }
        // With no command each input is itself the command line.
        let mut template = if words.is_empty() {
            "{}".to_string()
        } else {
            words.join(" ")
        };
        let mut tokens = match parallel_replacements(&template) {
            Ok(tokens) => tokens,
            Err(detail) => {
                unmodeled(builder, &detail);
                return;
            }
        };
        if tokens.is_empty() {
            tokens.push((template.len() + 1..template.len() + 3, ""));
            template.push_str(" {}");
        }
        // Replacements are shell-quoted unless one is part of the command
        // name itself (src/parallel: `/^[^ \t\n=]*\177</`).
        let quote = template[..tokens[0].0.start].contains([' ', '\t', '\n', '=']);
        let count = inputs.len();
        let shuffled_pairs = options.shuffle
            && count > 1
            && tokens.iter().any(|(_, token)| *token == "#")
            && tokens.iter().any(|(_, token)| *token != "#");
        let enumerate_pairs = shuffled_pairs
            && (count as u64).saturating_pow(2) <= ctx.nest.limits.max_execution_fanout;
        if shuffled_pairs && !enumerate_pairs {
            boundary(
                builder,
                model_node,
                BoundaryReason::MODEL_COVERAGE,
                BoundaryClass::Unmodeled,
                &WRAP_DOMAINS,
                "parallel --shuf can pair each input with other job numbers",
            );
        }
        // Every input can receive any sequence number after the shuffle.
        let jobs = inputs.iter().enumerate().flat_map(|(sequence, input)| {
            let numbers = if enumerate_pairs {
                1..=count
            } else {
                sequence + 1..=sequence + 1
            };
            numbers.map(move |number| (input, number))
        });
        let mut sources = Vec::new();
        for ((input, input_arg), number) in jobs {
            let mut source = String::new();
            let mut end = 0;
            for (range, token) in &tokens {
                let Some(value) = parallel_replacement(token, input, number) else {
                    unmodeled(
                        builder,
                        &format!("{{{token}}} of input {input:?} is not derived exactly"),
                    );
                    return;
                };
                source.push_str(&template[end..range.start]);
                source.push_str(&if quote { parallel_quote(&value) } else { value });
                end = range.end;
            }
            source.push_str(&template[end..]);
            sources.push((input_arg, source));
        }
        if sources.is_empty() {
            builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
            return;
        }
        let template_arg = (command < separator).then_some(command);
        let code_arg = template_arg.or(inputs[0].1);
        code_execution(
            effinterp_proto::RequestAssurance::Conservative,
            builder,
            ctx,
            model_node,
            code_arg.map(|index| index as u32),
            if code_arg.is_some() {
                "argument"
            } else {
                "stdin"
            },
            BTreeMap::new(),
        );
        for (input_arg, source) in sources {
            let mut provenance = vec![model_node];
            for index in template_arg.iter().chain(input_arg) {
                provenance.push(arg_node(builder, ctx, *index as u32));
            }
            if input_arg.is_none() {
                provenance.extend(ctx.stdin.unwrap().provenance.iter().copied());
            }
            ctx.nest_subject(
                builder,
                Subject::Shell {
                    source,
                    cwd: ctx.cwd.map(str::to_string),
                    context: Default::default(),
                },
                &provenance,
            );
        }
    }
}

/// Whether each input fills the command name of the template, where parallel
/// leaves it unquoted, so the shell reads the input as code: no template,
/// or `{}` before the first blank or `=`.
fn inputs_name_the_command(words: &[&str]) -> bool {
    let template = if words.is_empty() {
        "{}".to_string()
    } else {
        words.join(" ")
    };
    parallel_replacements(&template).is_ok_and(|tokens| {
        tokens
            .first()
            .is_some_and(|(range, _)| !template[..range.start].contains([' ', '\t', '\n', '=']))
    })
}

/// A `--jobs` value only sizes the job slots when it is a count, percentage or
/// offset; any other value names a procfile read while the jobs run.
fn jobs_refusal(value: Option<&str>) -> Option<&'static str> {
    let count = value?.strip_suffix("auto").unwrap_or(value?);
    (count.is_empty()
        || !count
            .chars()
            .all(|c| c.is_ascii_digit() || "+-%.".contains(c)))
    .then_some("--jobs names a procfile")
}

/// The replacement strings in a GNU parallel template, by byte range and the
/// text between the braces. Braces that cannot open a replacement string, as
/// in `${HOME}` or `{a,b}`, stay shell text; a replacement string other than
/// `{}`, `{.}`, `{/}`, `{//}`, `{/.}` or `{#}` is refused.
fn parallel_replacements(
    template: &str,
) -> Result<Vec<(std::ops::Range<usize>, &'static str)>, String> {
    let mut tokens = Vec::new();
    let mut offset = 0;
    while let Some(open) = template[offset..].find('{').map(|found| offset + found) {
        let rest = &template[open + 1..];
        let token = rest.find('}').map(|close| &rest[..close]);
        offset = open + 1;
        if let Some(token) = token.and_then(|token| {
            ["", ".", "/", "//", "/.", "#"]
                .into_iter()
                .find(|known| *known == token)
        }) {
            offset = open + token.len() + 2;
            tokens.push((open..offset, token));
        } else if rest.starts_with(|c: char| c.is_ascii_digit() || "-=./#%:+".contains(c)) {
            return Err(format!(
                "replacement string {{{}}} is not modeled",
                token.unwrap_or(rest)
            ));
        }
    }
    Ok(tokens)
}

/// The value a replacement string takes for the `seq`th input, following the
/// Perl each one is defined by in src/parallel (`%Global::replace`). `{//}` is
/// File::Basename's dirname, which this derives only for a path that does not
/// end in `/`.
fn parallel_replacement(token: &str, input: &str, seq: usize) -> Option<String> {
    // s:.*/::
    let basename = |input: &str| input.rsplit('/').next().unwrap_or(input).to_string();
    // s:\.[^/.]*$::
    let strip_extension = |input: &str| match input.rfind('.') {
        Some(dot) if !input[dot..].contains('/') => input[..dot].to_string(),
        _ => input.to_string(),
    };
    Some(match token {
        "" => input.to_string(),
        "." => strip_extension(input),
        "/" => basename(input),
        "/." => strip_extension(&basename(input)),
        "#" => seq.to_string(),
        "//" if !input.is_empty() && !input.ends_with('/') => match input.rfind('/') {
            None => ".".to_string(),
            Some(slash) => match input[..=slash].trim_end_matches('/') {
                "" => "/".to_string(),
                directory => directory.to_string(),
            },
        },
        _ => return None,
    })
}

/// GNU parallel's `shell_quote_scalar_default`: a value with any character
/// outside `[-_.+a-zA-Z0-9/]` is single-quoted, each run of `'` double-quoted.
fn parallel_quote(value: &str) -> String {
    if value.is_empty() {
        return "''".to_string();
    }
    if value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-_.+/".contains(c))
    {
        return value.to_string();
    }
    let mut quoted = String::from("'");
    let mut rest = value;
    while let Some(start) = rest.find('\'') {
        let run = rest[start..].len() - rest[start..].trim_start_matches('\'').len();
        quoted.push_str(&rest[..start]);
        quoted.push_str("'\"");
        quoted.push_str(&rest[start..start + run]);
        quoted.push_str("\"'");
        rest = &rest[start + run..];
    }
    quoted.push_str(rest);
    quoted.push('\'');
    let quoted = quoted.strip_prefix("''").unwrap_or(&quoted);
    quoted.strip_suffix("''").unwrap_or(quoted).to_string()
}
