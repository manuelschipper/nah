use effinterp_proto::{AttrValue, BoundaryReason, ProvenanceRef, RequestAssurance};

use super::package_options::{CHOCOLATEY_FLAGS, CHOCOLATEY_NON_REMOVING, CHOCOLATEY_SOURCE};
use super::package_removal::record_package_removal;
use crate::builder::PlanBuilder;
use crate::models::args::scan_with_slash_options;
use crate::models::artifact::{artifact_boundary, emit_artifact_mutation, unresolved_artifact};
use crate::models::common::{
    Attrs, operand_effect, reviewed_source_node, unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

const CHOCOLATEY_PUSH_SOURCE: &str = "https://docs.chocolatey.org/en-us/create/commands/push/";
const CHOCOLATEY_UNINSTALL_SOURCE: &str =
    "https://docs.chocolatey.org/en-us/choco/commands/uninstall/";

/// Chocolatey publishes packages to a feed and removes packages selected by name.
pub(super) struct Chocolatey;

impl CommandModel for Chocolatey {
    fn id(&self) -> &'static str {
        "package/chocolatey@v1"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["choco"]
    }

    fn domains(&self) -> &'static [&'static str] {
        &["artifact", "filesystem", "network", "process"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx<'_>, node: ProvenanceRef) {
        let parsed = scan_with_slash_options(ctx.argv, &CHOCOLATEY_FLAGS);
        unrecognized_arguments_boundary(builder, node, self.domains(), &parsed.unknown_flags);
        if parsed.proves_literal_switch(ctx.argv, CHOCOLATEY_NON_REMOVING) {
            return;
        }
        let command = |word: &Word| {
            word.as_literal()
                .map(str::to_ascii_lowercase)
                .filter(|verb| matches!(verb.as_str(), "push" | "uninstall"))
        };
        // An unknown option might consume an operand before the command.
        // Keep that reading beside the unrecognized-argument boundary.
        let Some((verb_position, &(verb_index, verb))) =
            parsed
                .operands
                .iter()
                .enumerate()
                .find(|(_, (index, word))| {
                    command(word).is_some() || !parsed.may_be_unknown_option_value(ctx.argv, *index)
                })
        else {
            return;
        };
        if command(verb).as_deref() == Some("uninstall") {
            let node = reviewed_source_node(builder, ctx, node, CHOCOLATEY_UNINSTALL_SOURCE);
            record_package_removal(
                builder,
                ctx,
                node,
                parsed.operands[verb_position + 1..]
                    .iter()
                    .filter(|(index, _)| !parsed.may_be_unknown_option_value(ctx.argv, *index))
                    .copied(),
                Some("Chocolatey can run the selected package's uninstaller"),
            );
            return;
        }
        if command(verb).is_none() {
            artifact_boundary(
                builder,
                node,
                self.domains(),
                BoundaryReason::UNMODELED_SUBCOMMAND,
                "Chocolatey command is outside the modeled package surface",
            );
            return;
        }
        let node = reviewed_source_node(builder, ctx, node, CHOCOLATEY_PUSH_SOURCE);
        let mut attrs = Attrs::from([
            ("active".into(), AttrValue::Bool(true)),
            ("dry_run".into(), AttrValue::Bool(false)),
            ("ecosystem".into(), AttrValue::String("chocolatey".into())),
        ]);
        if let Some(source) = parsed
            .value_of(CHOCOLATEY_SOURCE)
            .and_then(Word::as_literal)
        {
            attrs.insert("registry".into(), AttrValue::String(source.into()));
        }
        let mut index = verb_index;
        if let [(package_index, package)] = &parsed.operands[verb_position + 1..]
            && !parsed.may_be_unknown_option_value(ctx.argv, *package_index)
        {
            index = *package_index;
            operand_effect(
                builder,
                ctx,
                node,
                index,
                package,
                "filesystem.read",
                Attrs::new(),
            );
        }
        emit_artifact_mutation(
            builder,
            ctx,
            node,
            None,
            index as usize,
            "artifact.publish",
            unresolved_artifact(),
            attrs,
            Some(RequestAssurance::Exact),
        );
    }
}
