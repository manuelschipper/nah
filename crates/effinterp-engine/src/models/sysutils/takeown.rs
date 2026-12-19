use effinterp_proto::{AttrValue, BoundaryClass, BoundaryReason, ProvenanceRef};

use super::exact_metadata_effect;
use crate::builder::PlanBuilder;
use crate::models::common::{
    Attrs, boundary, fs_full_no_spawn, operand_effect, unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx};

/// Windows `takeown /F FILE [/A] [/R [/D Y|N]] [/SKIPSL]` makes the current
/// user, or with `/A` the Administrators group, the owner of FILE, and with
/// `/R` of everything beneath it: the ownership change `chown -R` makes, so
/// it is the same `filesystem.metadata` effect. `/S`, `/U` and `/P` take it
/// to another computer, whose files are not this host's. `/?` only prints
/// help. Switches start with `/` or `-` and ignore case; a wildcard in FILE
/// is matched at run time.
pub(super) struct Takeown;

impl CommandModel for Takeown {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "windows/takeown@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["takeown", "takeown.exe"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        fs_full_no_spawn(builder);
        let mut file = None;
        let (mut recursive, mut remote) = (false, false);
        let mut unknown = Vec::new();
        let mut index = 1;
        while let Some(word) = ctx.argv.get(index) {
            let text = word.as_literal().unwrap_or("<dynamic>");
            let value = ctx.argv.get(index + 1);
            let value_text = value.and_then(|value| value.as_literal());
            index += 1;
            // takeown's switches start with `/` or `-` (`-F`, which Git Bash
            // leaves alone where it rewrites `/F` as a path).
            let switch = match text.strip_prefix('-') {
                Some(rest) => format!("/{}", rest.to_ascii_lowercase()),
                None => text.to_ascii_lowercase(),
            };
            match switch.as_str() {
                "/?" => return,
                "/f" if value.is_some() => {
                    file = Some(index as u32);
                    index += 1;
                }
                "/r" | "/a" | "/skipsl" => recursive |= switch == "/r",
                "/d" if value_text.is_some_and(|answer| {
                    answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("n")
                }) =>
                {
                    index += 1
                }
                "/s" | "/u" if value.is_some() => {
                    remote = true;
                    index += 1;
                }
                // The password is optional; without one takeown prompts.
                "/p" => {
                    remote = true;
                    if value_text.is_none_or(|next| !next.starts_with(['/', '-']))
                        && value.is_some()
                    {
                        index += 1;
                    }
                }
                _ => unknown.push((index as u32 - 1, text.to_string())),
            }
        }
        if remote {
            boundary(
                builder,
                model_node,
                BoundaryReason::MODEL_COVERAGE,
                BoundaryClass::Unmodeled,
                &["filesystem"],
                "takeown /S changes ownership on another computer",
            );
            return;
        }
        let Some(file) = file else {
            boundary(
                builder,
                model_node,
                BoundaryReason::MISSING_REQUIRED_ARGUMENTS,
                BoundaryClass::Unmodeled,
                &["filesystem"],
                "takeown names no file",
            );
            return;
        };
        let target = &ctx.argv[file as usize];
        if target
            .as_literal()
            .is_some_and(|text| text.contains(['*', '?']))
        {
            boundary(
                builder,
                model_node,
                BoundaryReason::MODEL_COVERAGE,
                BoundaryClass::Unmodeled,
                &["filesystem"],
                "takeown matches its wildcard against the directory at run time",
            );
        }
        let mut attributes = Attrs::new();
        attributes.insert("action".into(), AttrValue::String("chown".into()));
        if recursive {
            attributes.insert("recursive".into(), AttrValue::Bool(true));
        }
        if unknown.is_empty() {
            exact_metadata_effect(builder, ctx, model_node, file, target, attributes);
        } else {
            // An unrecognized switch may stop takeown, but not widen its reach.
            operand_effect(
                builder,
                ctx,
                model_node,
                file,
                target,
                "filesystem.metadata",
                attributes,
            );
        }
        unrecognized_arguments_boundary(builder, model_node, &["filesystem"], &unknown);
    }
}
