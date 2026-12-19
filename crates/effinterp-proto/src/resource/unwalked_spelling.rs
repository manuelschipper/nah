//! The spelling of a path the plan cannot resolve, kept to relate its uses.
//!
//! Two cases leave a path unresolved though its spelling still names one file
//! for the rest of the call:
//!
//! - A `..` the host left unanswered. A `..` names the parent of what the
//!   component before it resolves to, so an engine resolves it through the
//!   host's links. When the host cannot say whether a cancelled component is
//!   a link, no check may read the path as its lexical collapse.
//! - A relative spelling from a working directory whose path the plan does
//!   not know, such as the one `cd "$(mktemp -d)"` enters. Whatever directory
//!   that `cd` entered stays the working directory until the next one.
//!
//! Two uses of one spelling from one working directory, with nothing between
//! them that can change what the spelling reaches, name one file wherever it
//! physically is: `tar -C ../out` and a later `../out/run` meet, and so do
//! `tar -C out` and `out/run` after `cd "$(mktemp -d)"`. The effect keeps its
//! unresolved resource and records that spelling in [`UNWALKED_SPELLING`],
//! with the working-directory identity and the count of earlier link changes
//! it was read under, so only byte flow relates such uses, and only to each
//! other.

use std::collections::BTreeMap;

use super::ResourceExpr;
use crate::AttrValue;

/// The attribute of an effect on an unresolved path that holds its
/// [`unwalked_spelling`].
pub const UNWALKED_SPELLING: &str = "unwalked_spelling";

/// Starts every unwalked spelling, so its text never equals or lies below a
/// concrete path or a bound shell path.
const UNWALKED_SPELLING_START: char = '\u{3}';

/// The text an engine records in [`UNWALKED_SPELLING`]: the identity of the
/// working directory a relative spelling was resolved from (any word for an
/// absolute one), the number of link changes the plan had stated before it
/// (each a link made, moved or removed that may lie on the path), then the
/// spelling with its `..` kept: absolute, or, from a working directory whose
/// path is unknown, relative to it and starting with `.`. Two uses compare
/// equal only when all three agree.
pub fn unwalked_spelling(cwd_identity: &str, link_changes: usize, spelled: &str) -> String {
    format!(
        "{UNWALKED_SPELLING_START}cwd={cwd_identity};links={link_changes}{UNWALKED_SPELLING_START}{spelled}"
    )
}

impl ResourceExpr {
    /// The unwalked spelling of an effect on one unresolved filesystem path
    /// (unresolved, or joined from parts not all known), compared like a
    /// pathname with another unwalked spelling.
    pub fn unwalked_path_text<'a>(
        &self,
        attributes: &'a BTreeMap<String, AttrValue>,
    ) -> Option<&'a str> {
        if !matches!(self, Self::Unresolved { .. } | Self::Join { .. })
            || super::resource_domain(self) != Some("filesystem")
        {
            return None;
        }
        match attributes.get(UNWALKED_SPELLING)? {
            AttrValue::String(text) => Some(text),
            _ => None,
        }
    }

    /// Whether a write on this resource, with `attributes`, reaches a read
    /// whose unwalked spelling is `read`: it writes that spelling, or it is a
    /// write to a pattern under an unresolved folder (an extraction into it:
    /// a join whose last part is the pattern, its spelling the folder's) and
    /// the read lies beneath that folder's spelling, with its remaining
    /// components matching the pattern. A remainder that climbs
    /// with `..` reaches nothing: its walk is the host's to answer.
    pub fn unwalked_write_reaches(
        &self,
        attributes: &BTreeMap<String, AttrValue>,
        read: &str,
    ) -> bool {
        let Some(written) = self.unwalked_path_text(attributes) else {
            return false;
        };
        let glob = match self {
            Self::Join { parts } => match parts.as_slice() {
                [
                    _,
                    ..,
                    Self::Pattern {
                        pattern: crate::ResourcePattern::FsPath { glob, .. },
                    },
                ] => Some(glob),
                _ => None,
            },
            _ => None,
        };
        let Some(glob) = glob else {
            return written == read;
        };
        read.strip_prefix(written.trim_end_matches('/'))
            .and_then(|rest| rest.strip_prefix('/'))
            .filter(|rest| !rest.split('/').any(|component| component == ".."))
            .is_some_and(|rest| crate::glob_match(glob, rest).unwrap_or(false))
    }
}
