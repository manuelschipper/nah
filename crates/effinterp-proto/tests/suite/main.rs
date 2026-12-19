//! Protocol integration tests, one module per contract area.

// Clippy checks a `thread_local!` item against the crate's lint level, not
// its module's, so this allows the one `satisfies` counts allocations in.
#![allow(clippy::disallowed_macros)]

mod analysis_v1;
mod condition_combine;
mod condition_excludes;
mod condition_model;
mod effect_edits;
mod effect_query;
mod path_normalization;
mod protocol;
mod redacted;
mod resource_algebra;
mod satisfies;
