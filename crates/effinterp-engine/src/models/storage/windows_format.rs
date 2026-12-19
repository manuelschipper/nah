use effinterp_proto::{BoundaryClass, BoundaryReason, ProvenanceRef};

use super::windows_storage_targets::{WindowsStorageTarget, destroy_windows_storage};
use crate::builder::PlanBuilder;
use crate::models::common::{boundary, fs_full_no_spawn, unrecognized_arguments_boundary};
use crate::models::{CommandModel, InvocationCtx};
use crate::value::unresolved_resource;

/// Switches Windows `format` accepts without a value (`/Q` quick, `/C`
/// compress, `/X` dismount first, `/Y` answer yes, `/L` and `/D` UDF and
/// large-record options, `/1`, `/4`, `/8` floppy layouts, `/DAX`) and with one after
/// a colon (`/FS:`, `/V:`, `/P:`, `/A:`, `/F:`, `/T:`, `/N:`, `/R:`, `/S:`,
/// `/I:`, `/DAX:`).
const FORMAT_FLAGS: [&str; 10] = ["q", "c", "x", "y", "l", "d", "1", "4", "8", "dax"];
const FORMAT_VALUE_SWITCHES: [&str; 11] =
    ["fs", "v", "p", "a", "f", "t", "n", "r", "s", "i", "dax"];

/// Windows `format VOLUME [switches]` writes a new, empty filesystem over the
/// volume, so whatever it held is lost: a drive letter (`D:`), a mount point
/// or a volume name (`\\?\Volume{GUID}\`). `/?` only prints help. Elsewhere
/// `format` is not this program, so it stays the unmodeled command it was.
pub(super) struct WindowsFormat;

impl CommandModel for WindowsFormat {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process", "system"]
    }

    fn id(&self) -> &'static str {
        "windows/format@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["format", "format.com"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        if !ctx.runs_windows_tool(builder, "format.com") {
            crate::exec::unmodeled(builder, model_node, "no model for command \"format\"");
            return;
        }
        fs_full_no_spawn(builder);
        let mut volume = None;
        let mut unknown = Vec::new();
        for (index, word) in ctx.argv.iter().enumerate().skip(1) {
            let index = index as u32;
            let Some(text) = word.as_literal() else {
                match volume {
                    None => volume = Some((index, None)),
                    Some(_) => unknown.push((index, "<dynamic>".to_string())),
                }
                continue;
            };
            let Some(switch) = text.strip_prefix('/') else {
                match volume {
                    None => volume = Some((index, Some(text))),
                    Some(_) => unknown.push((index, text.to_string())),
                }
                continue;
            };
            let switch = switch.to_ascii_lowercase();
            if switch == "?" {
                return;
            }
            let known = match switch.split_once(':') {
                // `/V:` with no label formats without asking for one.
                Some((name, value)) => {
                    FORMAT_VALUE_SWITCHES.contains(&name) && (!value.is_empty() || name == "v")
                }
                None => FORMAT_FLAGS.contains(&switch.as_str()),
            };
            if !known {
                unknown.push((index, text.to_string()));
            }
        }
        let Some((index, text)) = volume else {
            boundary(
                builder,
                model_node,
                BoundaryReason::MISSING_REQUIRED_ARGUMENTS,
                BoundaryClass::Unmodeled,
                &["system"],
                "format names no volume",
            );
            return;
        };
        match text {
            Some(text) if !text.is_empty() => {
                let target = WindowsStorageTarget::drive_letter(text)
                    .unwrap_or_else(|| WindowsStorageTarget::Volume(text.to_string()));
                destroy_windows_storage(builder, ctx, model_node, index, &target);
            }
            // A volume word that is not literal, or empty, names no volume
            // the model can spell.
            _ => {
                crate::models::common::arg_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    crate::models::system::STORAGE_DESTROY,
                    unresolved_resource("system"),
                    Default::default(),
                );
            }
        }
        // An unknown switch makes format print usage instead; the volume stays named.
        unrecognized_arguments_boundary(builder, model_node, &["system"], &unknown);
    }
}
