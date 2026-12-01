//! Declarative nested source from argv and stdin.

use effinterp_model_schema::{BehaviorDeclaration, NestedSourceFrom};
use effinterp_proto::{ProvenanceRef, SourceDialect, Subject};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::word::Word;

use super::super::invocation::ParsedInvocation;

/// For inline flag values, only the last occurrence is analyzed. Earlier values leave a boundary.
pub(super) fn apply_nested_source(
    behavior: &BehaviorDeclaration,
    parsed: &ParsedInvocation,
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
) {
    for source in &behavior.nested_source {
        if !parsed.matches_rule_condition(&source.when) {
            continue;
        }
        let subject = |text| nested_source_subject(&source.language, text, ctx.cwd);
        match &source.from {
            NestedSourceFrom::FlagTail { flags } => {
                if let Some((index, word)) = parsed.values(flags).first() {
                    let words = std::iter::once(word)
                        .chain(ctx.argv.iter().skip(*index as usize + 1))
                        .map(Word::as_literal)
                        .collect::<Option<Vec<_>>>();
                    if let Some(words) = words {
                        let text = words.join(" ");
                        let mut provenance = vec![model_node];
                        provenance.extend((*index as usize..ctx.argv.len()).map(|index| {
                            crate::models::common::arg_node(builder, ctx, index as u32)
                        }));
                        if source.language != "powershell"
                            || !crate::models::clipboard::powershell_clipboard_stdout(
                                builder, ctx, model_node, &text,
                            )
                        {
                            ctx.nest_subject(builder, subject(text), &provenance);
                        }
                    } else {
                        crate::models::common::dynamic_source(
                            builder,
                            model_node,
                            "interpreter command tail contains a dynamic source argument",
                        );
                    }
                }
            }
            NestedSourceFrom::Positional { name } => {
                for (index, word) in parsed.captures.get(name).into_iter().flatten() {
                    crate::models::sourceexec::nest(
                        builder,
                        ctx,
                        model_node,
                        *index as usize,
                        word,
                        |text| nested_source_subject(&source.language, text, ctx.cwd),
                    );
                }
            }
            NestedSourceFrom::FlagValues { flags } => {
                let values = parsed.values(flags);
                // Only the last value is analyzed; earlier repetitions of
                // the option stay an explicit remainder.
                if values.len() > 1 {
                    crate::models::common::dynamic_source(
                        builder,
                        model_node,
                        "earlier repetitions of the inline source option are not analyzed",
                    );
                }
                if let Some((index, word)) = values.last() {
                    if let Some(text) = word.as_literal() {
                        let arg = crate::models::common::arg_node(builder, ctx, *index);
                        ctx.nest_subject(builder, subject(text.to_string()), &[model_node, arg]);
                    } else {
                        crate::models::common::dynamic_source(
                            builder,
                            model_node,
                            "interpreter code source is not recoverable",
                        );
                    }
                }
            }
            NestedSourceFrom::Stdin => {
                if let Some(text) = ctx.stdin_literal() {
                    let mut provenance = vec![model_node];
                    if let Some(stdin) = ctx.stdin {
                        provenance.extend(&stdin.provenance);
                    }
                    ctx.nest_subject(builder, subject(text.to_string()), &provenance);
                } else if ctx.stdin.is_some() {
                    crate::models::common::dynamic_source(
                        builder,
                        model_node,
                        "interpreter code source is not recoverable",
                    );
                }
            }
        }
    }
}

fn nested_source_subject(language: &str, source: String, cwd: Option<&str>) -> Subject {
    let cwd = cwd.map(str::to_string);
    match language {
        "sql" => Subject::Sql {
            source,
            dialect: effinterp_proto::SqlDialect::Generic,
            connection: Default::default(),
        },
        "python" => Subject::Source {
            dialect: None,
            language: "python".into(),
            source,
            cwd,
            context: Default::default(),
        },
        "js" | "ts" => Subject::Source {
            language: "js".into(),
            source,
            cwd,
            dialect: Some(if language == "js" {
                SourceDialect::Js
            } else {
                SourceDialect::Ts
            }),
            context: Default::default(),
        },
        "shell" => Subject::Shell {
            source,
            cwd,
            context: Default::default(),
        },
        _ => Subject::Source {
            dialect: None,
            language: language.to_string(),
            source,
            cwd,
            context: Default::default(),
        },
    }
}
