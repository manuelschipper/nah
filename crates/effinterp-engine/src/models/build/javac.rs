use effinterp_proto::{ExecutionInputRole, ExecutionPhase, ExecutionSelector, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::common::{RuntimeSourceLanguage, runtime_searched_source};
use crate::models::{CommandModel, InvocationCtx};

use super::target_source::unresolved_build_target;

/// Model a javac annotation processor only when its name and search path are explicit.
pub(super) struct Javac;

impl CommandModel for Javac {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "build/javac@v1"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["javac"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        if ctx
            .argv
            .iter()
            .filter_map(|word| word.as_literal())
            .filter_map(|argument| argument.strip_prefix("-proc:"))
            .next_back()
            == Some("none")
        {
            unresolved_build_target(
                builder,
                model_node,
                "javac compilation is not modeled when annotation processing is disabled",
            );
            return;
        }
        let processor = javac_option_operand(ctx, &["-processor"]);
        let processor_path = javac_option_operand(
            ctx,
            &["-processorpath", "--processor-path", "-processor-path"],
        );
        let (Some(processor), Some(processor_path)) = (processor, processor_path) else {
            unresolved_build_target(
                builder,
                model_node,
                "javac annotation processor is not explicitly selected",
            );
            return;
        };
        let processor_class = format!("{}.class", processor.replace('.', "/"));
        let candidates = processor_path
            .split(':')
            .map(|entry| {
                if entry.ends_with(".jar") {
                    entry.to_string()
                } else {
                    format!("{entry}/{processor_class}")
                }
            })
            .collect::<Vec<_>>();
        let opaque = candidates
            .iter()
            .any(|candidate| candidate.ends_with(".jar"));
        runtime_searched_source(
            builder,
            ctx,
            model_node,
            processor,
            candidates,
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::BuildHook,
            ExecutionSelector::RuntimeOption {
                option: "-processorpath".to_string(),
            },
            if opaque {
                RuntimeSourceLanguage::Opaque
            } else {
                RuntimeSourceLanguage::Source("java")
            },
            true,
        );
    }
}

fn javac_option_operand<'a>(ctx: &'a InvocationCtx<'_>, names: &[&str]) -> Option<&'a str> {
    let mut index = 1;
    while index < ctx.argv.len() {
        let argument = ctx.argv[index].as_literal()?;
        if names.contains(&argument) {
            return ctx.argv.get(index + 1).and_then(|word| word.as_literal());
        }
        for name in names {
            if let Some(value) = argument.strip_prefix(&format!("{name}=")) {
                return Some(value);
            }
        }
        index += 1;
    }
    None
}
