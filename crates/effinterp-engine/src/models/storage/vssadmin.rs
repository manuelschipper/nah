use effinterp_proto::{AttrValue, ProvenanceRef};

use super::storage_unmodeled_subcommand;
use crate::builder::PlanBuilder;
use crate::models::common::{Attrs, arg_effect, reviewed_source_node, system_full};
use crate::models::{CommandModel, InvocationCtx};
use crate::value::unresolved_resource;
use crate::word::Word;

const VSSADMIN_SOURCE: &str = "https://learn.microsoft.com/windows-server/administration/windows-commands/vssadmin-delete-shadows";

/// Models deletion of Volume Shadow Copy recovery points. The volume option
/// scopes the copies; the live volume remains intact.
pub(super) struct VssAdmin;

impl CommandModel for VssAdmin {
    fn id(&self) -> &'static str {
        "windows/vssadmin@v1"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["vssadmin"]
    }

    fn domains(&self) -> &'static [&'static str] {
        &["system"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx<'_>, node: ProvenanceRef) {
        if !ctx.runs_windows_tool(builder, "vssadmin.exe") {
            crate::exec::unmodeled(builder, node, "no model for command \"vssadmin\"");
            return;
        }
        let literal = |index: usize| {
            ctx.argv
                .get(index)
                .and_then(Word::as_literal)
                .unwrap_or_default()
        };
        let verb = literal(1);
        if verb.eq_ignore_ascii_case("list")
            || ctx
                .argv
                .iter()
                .skip(1)
                .any(|word| word.as_literal() == Some("/?"))
        {
            system_full(builder);
            return;
        }
        if !verb.eq_ignore_ascii_case("delete") || !literal(2).eq_ignore_ascii_case("shadows") {
            storage_unmodeled_subcommand(
                builder,
                node,
                "vssadmin command is outside the modeled shadow copy deletion surface",
            );
            return;
        }
        let mut attrs = Attrs::from([("mode".into(), AttrValue::String("delete_snapshot".into()))]);
        for argument in ctx.argv.iter().skip(3).filter_map(Word::as_literal) {
            if let Some((switch, value)) = argument.split_once('=') {
                let switch = switch.to_ascii_lowercase();
                let key = match switch.as_str() {
                    "/for" => "volume",
                    "/shadow" => "shadow_copy",
                    _ => continue,
                };
                attrs.insert(key.into(), AttrValue::String(value.into()));
            } else if argument.eq_ignore_ascii_case("/all") {
                attrs.insert("scope".into(), AttrValue::String("all".into()));
            } else if argument.eq_ignore_ascii_case("/oldest") {
                attrs.insert("scope".into(), AttrValue::String("oldest".into()));
            }
        }
        let node = reviewed_source_node(builder, ctx, node, VSSADMIN_SOURCE);
        arg_effect(
            builder,
            ctx,
            node,
            2,
            crate::models::system::STORAGE_DESTROY,
            unresolved_resource("system"),
            attrs,
        );
        system_full(builder);
    }
}
