//! Parser registrations generated from `git_option_catalogue.jsonl`.
//!
//! The catalogue's `effect` field describes the current model:
//! - `effect`: the scoped model reads the option to determine an effect or
//!   proof. The class gate checks these reads against the source.
//! - `silent`: the model does not read it and its documented behavior leaves
//!   the stated effects unchanged.
//! - `unmodeled`: the documented control has an effect the model does not
//!   read yet, and the current parser has no boundary for it.
//! - `boundary`: the parser records a coverage boundary, subject to its
//!   discard reach classification.
//! - `stated`: the existing stash-show selection and output rows whose
//!   effects are explicitly projected by the model.
//!
//! Only `boundary` sets `OptionSpec::boundary` in the generated registrations.
//! The separate `hidden` field describes upstream visibility.
//!
//! The global `-c` row also classifies configuration keys (lowercase).
//! `preserves_discard_for` covers settings that leave discard evidence
//! intact; `preserves_content_selection_for` adds keys that preserve filename
//! observation, with `non_history_keys` excluding log, show and stash show.

use super::git_parser::{Arity, DiscardReach, OptionSpec};

include!(concat!(env!("OUT_DIR"), "/git_options.rs"));

/// Read boundary options and classified global options from the parser's registrations.
/// Each entry is the spelling, whether it requires a value, and whether it
/// preserves discard evidence.
pub fn git_boundary_options(scope: &str) -> impl Iterator<Item = (&'static str, bool, bool)> {
    options(scope)
        .into_iter()
        .flatten()
        .filter(move |option| {
            option.boundary
                || scope == "global" && !matches!(option.discard_reach, DiscardReach::Unknown)
        })
        .flat_map(|option| {
            [option.short, option.long, option.negative]
                .into_iter()
                .filter(|spelling| !spelling.is_empty())
                .map(|spelling| {
                    let requires_value = spelling != option.negative
                        && !matches!(option.arity, Arity::Flag | Arity::Optional);
                    (
                        spelling,
                        requires_value,
                        option.preserves_discard(spelling, None),
                    )
                })
        })
}
