use effinterp_proto::ProvenanceRef;

use super::DOMAINS;
use crate::builder::PlanBuilder;
use crate::models::args::{self, FlagSpec, Scanned, scan, strip_literal_prefix};
use crate::models::common::unrecognized_arguments_boundary;
use crate::word::Word;

/// Report unknown options at their absolute argument indices, even when scanning a subcommand slice.
pub(super) fn scan_container_options<'a>(
    builder: &mut PlanBuilder,
    model_node: ProvenanceRef,
    argv: &'a [Word],
    offset: usize,
    spec: &FlagSpec<'a>,
) -> args::Scanned<'a> {
    report_container_options(
        builder,
        model_node,
        args::scan_with_value_indices(argv, spec, true),
        offset,
        spec,
    )
}

pub(super) fn report_container_options<'a>(
    builder: &mut PlanBuilder,
    model_node: ProvenanceRef,
    mut parsed: Scanned<'a>,
    offset: usize,
    spec: &FlagSpec<'a>,
) -> Scanned<'a> {
    for flag in &mut parsed.flags {
        flag.index += offset as u32;
        flag.value_index = flag.value_index.map(|index| index + offset as u32);
        if spec.value_flags.contains(&flag.name) && flag.value.is_none() {
            parsed
                .unknown_flags
                .push((flag.index - offset as u32, flag.name.to_string()));
        }
    }
    for (index, _) in &mut parsed.operands {
        *index += offset as u32;
    }
    for (index, _) in &mut parsed.unknown_flags {
        *index += offset as u32;
    }
    unrecognized_arguments_boundary(builder, model_node, &DOMAINS, &parsed.unknown_flags);
    parsed
}

/// A detached option of unknown arity can leave the first container or build operand ambiguous.
pub(super) fn scan_container_operand_options<'a>(
    argv: &'a [Word],
    start: usize,
    spec: &FlagSpec<'static>,
    dash_is_option: bool,
) -> (Scanned<'a>, usize, bool) {
    let offset = start - 1;
    let mut scanned = scan(&argv[offset..], spec);
    for flag in &mut scanned.flags {
        flag.index += offset as u32;
        flag.value_index = flag.value_index.map(|index| index + offset as u32);
        if flag.value_index == Some(flag.index)
            && !flag.name.starts_with("--")
            && argv[flag.index as usize]
                .literal_prefix()
                .starts_with(&format!("{}=", flag.name))
        {
            flag.value = Some(strip_literal_prefix(
                &argv[flag.index as usize],
                flag.name.len() + 1,
            ));
        }
    }
    for (index, _) in &mut scanned.operands {
        *index += offset as u32;
    }
    for (index, name) in &mut scanned.unknown_flags {
        *index += offset as u32;
        *name = argv[*index as usize].render_raw();
    }
    // Short values other than bind mounts use '=' or a separate word;
    // boolean options with '=' remain explicit gaps.
    for flag in &scanned.flags {
        let word = &argv[flag.index as usize];
        let unsupported = flag.value_index == Some(flag.index)
            && !flag.name.starts_with("--")
            && flag.name != "-v"
            && !word
                .literal_prefix()
                .starts_with(&format!("{}=", flag.name))
            || flag.value.is_none() && word.split_assignment().is_some()
            || flag.name == "-l" && flag.value.is_none() && word.as_literal() != Some("-l");
        if unsupported {
            scanned.unknown_flags.push((flag.index, word.render_raw()));
        }
    }
    // A bare dash is an unsupported option here, not a container or build context.
    for (index, word) in &scanned.operands {
        if dash_is_option
            && word.as_literal() == Some("-")
            && scanned
                .dashdash
                .is_none_or(|dd| *index < dd + offset as u32)
        {
            scanned.unknown_flags.push((*index, "-".into()));
        }
    }
    scanned.operands.retain(|(index, word)| {
        !dash_is_option
            || word.as_literal() != Some("-")
            || scanned
                .dashdash
                .is_some_and(|dd| *index > dd + offset as u32)
    });
    let symbolic_operands = scanned
        .flags
        .iter()
        .map(|flag| flag.index)
        .chain(scanned.unknown_flags.iter().map(|(index, _)| *index))
        .filter(|index| {
            argv[*index as usize].as_literal().is_none()
                && argv[*index as usize].split_assignment().is_none()
                && !scanned
                    .flags
                    .iter()
                    .any(|flag| flag.index == *index && flag.name == "-v" && flag.value.is_some())
        })
        .collect::<Vec<_>>();
    for index in &symbolic_operands {
        scanned.operands.push((*index, &argv[*index as usize]));
    }
    scanned.operands.sort_by_key(|(index, _)| *index);
    scanned.operands.dedup_by_key(|(index, _)| *index);
    scanned
        .unknown_flags
        .retain(|(index, _)| !symbolic_operands.contains(index));
    scanned.unknown_flags.sort_by_key(|(index, _)| *index);
    scanned.unknown_flags.dedup_by_key(|(index, _)| *index);
    scanned.flags.retain(|flag| {
        !symbolic_operands.contains(&flag.index)
            && !scanned
                .unknown_flags
                .iter()
                .any(|(index, _)| *index == flag.index)
    });
    scanned.dashdash = scanned.dashdash.map(|index| index + offset as u32);
    let mut end = scanned
        .operands
        .first()
        .map_or(argv.len(), |(index, _)| *index as usize);
    if let Some(separator) = scanned.dashdash {
        end = end.min(separator as usize + 1);
    }
    let ambiguous = scanned
        .unknown_flags
        .iter()
        .find(|(index, _)| {
            (*index as usize) < end
                && !argv[*index as usize].literal_prefix().contains('=')
                && unknown_option_arity_ambiguous(argv, *index as usize)
        })
        .map(|(index, _)| *index as usize);
    if let Some(index) = ambiguous {
        end = index;
    }
    scanned.flags.retain(|flag| (flag.index as usize) < end);
    scanned
        .unknown_flags
        .retain(|(index, _)| (*index as usize) < end || ambiguous == Some(*index as usize));
    (scanned, end, ambiguous.is_some())
}

fn unknown_option_arity_ambiguous(argv: &[Word], index: usize) -> bool {
    argv[index].split_assignment().is_none()
        && argv
            .get(index + 1)
            .is_some_and(|word| !word.render_raw().starts_with('-'))
}
