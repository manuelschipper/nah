use effinterp_proto::{BoundaryClass, BoundaryReason, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::word::{Word, WordPart};

use super::command_boundaries::command_boundary;

/// Branch on model option unions only where alternatives can change option parsing. Union
/// groups correlate repeated uses of one shell binding without correlating
/// structurally equal values from independent bindings. Ordinary operand
/// unions stay intact so models can preserve them as union resources.
pub(super) fn branch_model_option_unions(
    builder: &mut PlanBuilder,
    provenance: ProvenanceRef,

    argv: &[Word],
    argv_union_groups: Option<&[Option<ProvenanceRef>]>,
    value_limits: crate::ValueLimits,
) -> Option<Vec<Vec<Word>>> {
    let mut grouped = vec![false; argv.len()];
    let mut option_unions = Vec::<(Vec<usize>, Vec<Word>)>::new();
    for (index, word) in argv.iter().enumerate() {
        if grouped[index] {
            continue;
        }
        let [WordPart::Union(alternatives)] = word.parts.as_slice() else {
            continue;
        };
        if alternatives.iter().any(|alternative| {
            alternative
                .as_literal()
                .is_some_and(|text| text.starts_with('-') && text.len() > 1)
        }) {
            let group = argv_union_groups
                .and_then(|groups| groups.get(index))
                .copied()
                .flatten();
            let positions: Vec<_> = argv
                .iter()
                .enumerate()
                .filter(|(candidate, candidate_word)| {
                    !grouped[*candidate]
                        && *candidate_word == word
                        && argv_union_groups
                            .and_then(|groups| groups.get(*candidate))
                            .copied()
                            .flatten()
                            == group
                })
                .map(|(candidate, _)| candidate)
                .collect();
            for position in &positions {
                grouped[*position] = true;
            }
            option_unions.push((positions, alternatives.clone()));
        }
    }
    if option_unions.is_empty() {
        return None;
    }

    let max_cardinality = value_limits.max_cardinality;
    let mut branches = vec![argv.to_vec()];
    for (positions, alternatives) in &option_unions {
        if branches.len().saturating_mul(alternatives.len()) > max_cardinality {
            command_boundary(
                builder,
                provenance,
                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                BoundaryClass::Unresolved,
                &crate::builder::KNOWN_DOMAINS,
                "option alternatives exceed bounded operation selection",
            );

            return Some(vec![argv.iter().map(widen_option_union).collect()]);
        }
        let mut expanded = Vec::with_capacity(branches.len() * alternatives.len());
        for branch in branches {
            for alternative in alternatives {
                let mut branch = branch.clone();
                for position in positions {
                    branch[*position] = alternative.clone();
                }
                expanded.push(branch);
            }
        }
        branches = expanded;
    }
    Some(branches)
}

fn widen_option_union(word: &Word) -> Word {
    let [WordPart::Union(alternatives)] = word.parts.as_slice() else {
        return word.clone();
    };
    if !alternatives.iter().any(|alternative| {
        alternative
            .as_literal()
            .is_some_and(|text| text.starts_with('-') && text.len() > 1)
    }) {
        return word.clone();
    }
    let operands: Vec<_> = alternatives
        .iter()
        .filter(|alternative| {
            !alternative
                .as_literal()
                .is_some_and(|text| text.starts_with('-') && text.len() > 1)
        })
        .cloned()
        .collect();
    match operands.as_slice() {
        [] => Word::new(vec![WordPart::Unknown]),
        [operand] => operand.clone(),
        _ => Word::new(vec![WordPart::Union(operands)]),
    }
}
