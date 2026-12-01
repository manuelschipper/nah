use effinterp_proto::{AttrValue, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{operand_effect, program_input_attrs};
use crate::word::Word;

use super::{ArchivePattern, ArchiveReadSelection, ArchiveSelectionDialect, archive_list};

/// Add the exclusion masks of the declaratively modeled add operations.
/// Their declaration continues to own the member and archive operands.
pub(in crate::models) fn apply_creation_filters(
    model: &str,
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    provenance: ProvenanceRef,
    first_effect: usize,
) {
    let dialect = match model {
        "p18b/transfer-archive-process/7z@v1" | "p18b/transfer-archive-process/7za@v1" => {
            ArchiveSelectionDialect::SevenZip
        }
        "p18b/transfer-archive-process/rar@v1" => ArchiveSelectionDialect::Rar,
        _ => return,
    };
    if ctx.argv.get(1).and_then(Word::as_literal) != Some("a") {
        return;
    }
    let seven_zip = matches!(dialect, ArchiveSelectionDialect::SevenZip);
    let mut excluded = Vec::new();
    let mut recurse = "-";
    let mut literal = false;
    for (index, option) in ctx.argv.iter().enumerate().skip(2) {
        let Some(option) = option.as_literal() else {
            return;
        };
        if option == "--" {
            break;
        }
        if !option.starts_with('-') {
            continue;
        }
        if let Some(mask) = option.strip_prefix("-x") {
            if !mask.is_empty() {
                excluded.push((index as u32, mask));
            }
        } else if let Some(mode) = match option {
            "-r" => Some(""),
            "-r-" => Some("-"),
            "-r0" => Some("0"),
            _ => None,
        } {
            recurse = mode;
        } else if seven_zip && option == "-spd" {
            literal = true;
        } else if !compression_option(option, seven_zip) {
            // Other switches can change path spelling, masks or traversal.
            return;
        }
    }
    let inputs_end = builder.effects_len();
    let mut patterns = Vec::new();
    for (index, operand) in excluded {
        let (recursion, file, mask) = if seven_zip {
            let Some((at, marker)) = operand.char_indices().find(|(_, c)| matches!(c, '!' | '@'))
            else {
                continue;
            };
            let recursion = match &operand[..at] {
                "" => recurse,
                "r" => "",
                "r-" => "-",
                "r0" => "0",
                _ => continue,
            };
            (recursion, marker == '@', &operand[at + 1..])
        } else {
            (
                "",
                operand.starts_with('@'),
                operand.strip_prefix('@').unwrap_or(operand),
            )
        };
        let list = if file && !mask.is_empty() {
            let file = Word::literal(mask);
            operand_effect(
                builder,
                ctx,
                provenance,
                index,
                &file,
                "filesystem.read",
                program_input_attrs(),
            );
            if file.as_literal() == Some("-") {
                continue;
            }
            archive_list(builder, ctx, &file).text().unwrap_or_default()
        } else {
            mask.to_owned()
        };
        let masks = if file {
            list.lines().collect::<Vec<_>>()
        } else {
            vec![list.as_str()]
        };
        for mask in masks {
            if mask.is_empty() || mask.contains(['\\', '[', '"', '\0']) || mask.ends_with('/') {
                continue;
            }
            let mut pattern = ArchivePattern::glob(mask.into());
            let wildcard = !literal && mask.contains(['*', '?']);
            // 7-Zip's -r0 recurses for wildcards. RAR recurses for a
            // wildcard without a path but anchors an exact name or path.
            pattern.anchored = if seven_zip {
                mask.contains('/') || recursion == "-" || recursion == "0" && !wildcard
            } else {
                !wildcard || mask.contains('/')
            };
            pattern.wildcards = !literal;
            pattern.match_slash = false;
            patterns.push(pattern);
        }
    }
    if seven_zip && patterns.is_empty() {
        return;
    }
    for index in first_effect..inputs_end {
        let Some(effect) = builder.effect_at(index) else {
            continue;
        };
        if effect.operation.as_str() != "filesystem.read" {
            continue;
        }
        let Some(operand) = builder.effect_argument_spelling(effect) else {
            continue;
        };
        if operand.contains(['*', '?', '[', '@']) || !seven_zip && operand.contains('\\') {
            continue;
        }
        let mut attributes = if seven_zip {
            crate::models::common::Attrs::new()
        } else {
            // A literal RAR directory operand includes its descendants even
            // without -r, which changes wildcard searches for operands.
            let mut attributes = program_input_attrs();
            attributes.insert("recursive".into(), AttrValue::Bool(true));
            attributes
        };
        if let Some(selection) =
            ArchiveReadSelection::new(dialect, operand, patterns.clone(), Vec::new())
        {
            selection.add_to(&mut attributes);
        }
        builder.extend_effect_evidence(index, attributes.into_iter().collect::<Vec<_>>());
    }
}

fn compression_option(option: &str, seven_zip: bool) -> bool {
    if seven_zip {
        matches!(option, "-sdel" | "-bd") || option.starts_with("-t") || option.starts_with("-mx")
    } else {
        option
            .strip_prefix("-m")
            .is_some_and(|level| matches!(level, "0" | "1" | "2" | "3" | "4" | "5"))
    }
}
