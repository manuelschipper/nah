use effinterp_proto::{BoundaryClass, BoundaryReason, ProvenanceRef};

use super::package_removal::record_package_removal;
use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan};
use crate::models::common::{boundary, reviewed_source_node, unrecognized_arguments_boundary};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

const SCOOP_UNINSTALL_SOURCE: &str =
    "https://github.com/ScoopInstaller/Scoop/blob/master/libexec/scoop-uninstall.ps1";

/// Scoop removes the named apps and can run their uninstall scripts.
pub(super) struct Scoop;

impl CommandModel for Scoop {
    fn id(&self) -> &'static str {
        "windows/scoop@v1"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["scoop"]
    }

    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx<'_>, node: ProvenanceRef) {
        if !ctx
            .argv
            .get(1)
            .and_then(Word::as_literal)
            .is_some_and(|verb| verb.eq_ignore_ascii_case("uninstall"))
        {
            boundary(
                builder,
                node,
                BoundaryReason::UNMODELED_SUBCOMMAND,
                BoundaryClass::Unmodeled,
                self.domains(),
                "Scoop command is outside the modeled package removal surface",
            );
            return;
        }
        let parsed = scan(
            ctx.argv,
            &FlagSpec {
                allow_abbreviation: false,
                value_flags: &[],
                known_flags: &["-g", "--global", "-p", "--purge"],
            },
        );
        unrecognized_arguments_boundary(builder, node, self.domains(), &parsed.unknown_flags);
        let node = reviewed_source_node(builder, ctx, node, SCOOP_UNINSTALL_SOURCE);
        record_package_removal(
            builder,
            ctx,
            node,
            parsed
                .operands
                .iter()
                .filter(|(index, _)| {
                    *index > 1 && !parsed.may_be_unknown_option_value(ctx.argv, *index)
                })
                .copied(),
            Some("Scoop can run the selected app's uninstaller"),
        );
    }
}
