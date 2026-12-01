use effinterp_proto::AttrValue;

use crate::models::common::Attrs;
use crate::models::find::unanchored_exclusion_drops;
use crate::word::Word;

/// Whether GNU tar's default unanchored `--exclude` matching drops the member
/// `name` entirely: `Some(false)` when no pattern does, `None` when a pattern
/// or the name is not literal.
pub(super) fn tar_member_excluded(excludes: &[Word], name: Option<&str>) -> Option<bool> {
    if excludes.is_empty() {
        return Some(false);
    }
    let name = name?;
    excludes.iter().try_fold(false, |dropped, pattern| {
        Some(dropped || unanchored_exclusion_drops(pattern.as_literal()?, name)?)
    })
}
/// The attributes of a recursive read that skips the entries literal
/// exclusion `patterns` name: whole names and `name*` prefixes, as the
/// sorted `excluded_names` list. Such a pattern, without `/` or another wildcard, drops every
/// entry below the read's root with a path component it matches, and that
/// entry's subtree, under GNU tar's default unanchored matching and rsync's
/// final-component matching alike. Every pattern passed must be an
/// exclusion that applies to the read, so leaving any other shape out only
/// keeps more entries read; the caller rules out includes, clears and
/// exclusions that apply to only some of the entries. `None` when no pattern
/// is read.
pub(in crate::models) fn excluded_names<'a>(
    patterns: impl IntoIterator<Item = &'a str>,
) -> Option<Attrs> {
    let names = patterns
        .into_iter()
        .filter(|pattern| {
            let name = pattern.strip_suffix('*').unwrap_or(pattern);
            !(name.is_empty() || name.contains(['*', '?', '[', '\\', '/']))
        })
        .collect::<std::collections::BTreeSet<_>>();
    (!names.is_empty()).then(|| {
        Attrs::from([(
            "excluded_names".into(),
            AttrValue::List(
                names
                    .iter()
                    .map(|name| AttrValue::String((*name).into()))
                    .collect(),
            ),
        )])
    })
}
