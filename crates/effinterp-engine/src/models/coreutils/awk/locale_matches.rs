//! Case conversion and matching operations in the tokenized awk program.

use super::tokens::AwkToken;
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use effinterp_proto::ProvenanceRef;

pub(super) fn awk_ignore_case_value(value: &str) -> bool {
    !value.is_empty() && value.parse::<f64>() != Ok(0.0)
}

pub(super) fn record_awk_locale_matches(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    tokens: &[AwkToken],
    ignore_case_supported: bool,
    collation_ranges: bool,
) {
    use crate::locale_match::{
        LocaleCategory, bracket_locale_categories, record_invocation_locale_match,
    };
    let mut reported = Vec::new();
    for (position, token) in tokens.iter().enumerate() {
        let fact = match (token, tokens.get(position + 1), tokens.get(position + 2)) {
            (AwkToken::Name(name), Some(AwkToken::Punct("(")), _) if name == "tolower" => {
                Some(("awk_tolower", LocaleCategory::CharacterType))
            }
            (AwkToken::Name(name), Some(AwkToken::Punct("(")), _) if name == "toupper" => {
                Some(("awk_toupper", LocaleCategory::CharacterType))
            }
            (AwkToken::Name(name), Some(AwkToken::Punct("=")), Some(value))
                if ignore_case_supported
                    && name == "IGNORECASE"
                    && !matches!(value, AwkToken::Number(Some(0)))
                    && !matches!(value, AwkToken::Text(Some(text)) if !awk_ignore_case_value(text)) =>
            {
                Some(("awk_ignore_case", LocaleCategory::CharacterType))
            }
            _ => None,
        };
        let mut facts: Vec<_> = fact.into_iter().collect();
        if let AwkToken::Regex(pattern) = token {
            facts.extend(
                bracket_locale_categories(pattern)
                    .into_iter()
                    .filter(|category| collation_ranges || *category != LocaleCategory::Collation)
                    .map(|category| (category.bracket_match_kind(), category)),
            );
        }
        for (kind, category) in facts {
            if !reported.contains(&(kind, category)) {
                reported.push((kind, category));
                record_invocation_locale_match(builder, ctx, model_node, index, kind, category);
            }
        }
    }
}
