//! Whether transparent writes make an earlier concealed value unreachable.

use crate::condition_coverage::{branch_arms_cover_paths, exhaustive_branch_arms};
use crate::shell::shell_env::VarEntry;

use super::MAX_TRANSPARENT_WRITES;

/// Whether a variable definitely holds a source-visible literal value on
/// every reachable path, so a concealed capture assigned earlier can no longer
/// reach a command head. Proven by `transparent_writes`: source-literal writes
/// whose branch conditions together cover every path, including nested and
/// `elif` joins and `export` assignments. A
/// value recovered from a concealing producer (`X=$(rev <<< mr)` recovers `rm`)
/// is never recorded there, so it can never satisfy this. Arms with different
/// literals are transparent only when expansion recovers the concrete heads.
pub(in crate::shell::eval) fn variable_definitely_transparent(
    entry: &VarEntry,
    allow_distinct: bool,
) -> bool {
    if entry.transparent_writes.is_empty() || entry.unresolved_default_override {
        return false;
    }
    let first = &entry.transparent_writes[0].1;
    if !allow_distinct
        && entry
            .transparent_writes
            .iter()
            .any(|(_, value)| value != first)
    {
        return false;
    }
    let Some(terms) = entry
        .transparent_writes
        .iter()
        .map(|(condition, _)| exhaustive_branch_arms(condition))
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    branch_arms_cover_paths(&terms)
}

/// Whether a condition is made only of exhaustive `Branch` atoms, so a write
/// under it can contribute to a coverage proof.
fn condition_is_exhaustive_branches(condition: &effinterp_proto::Condition) -> bool {
    exhaustive_branch_arms(condition).is_some()
}

/// Update a variable's transparent-write coverage after a write. A definite
/// write starts fresh: its own state decides concealment directly. A
/// conditional concealing write empties the set, since the concealed value is
/// reachable on that path again. A conditional source-literal write under an
/// exhaustive branch condition extends the set; any other conditional write
/// (unknown value, `&&`/`||` region, non-exhaustive branch) breaks the proof
/// that every path holds the same literal.
pub(super) fn record_transparent_write(
    entry: &mut VarEntry,
    conditional: bool,
    guarded: bool,
    own_hidden: bool,
    literal: Option<String>,
    condition: Option<effinterp_proto::Condition>,
) {
    if (!conditional && !guarded) || own_hidden {
        entry.transparent_writes.clear();
        return;
    }
    match (literal, condition) {
        (Some(value), Some(condition)) if condition_is_exhaustive_branches(&condition) => {
            if entry.transparent_writes.len() >= MAX_TRANSPARENT_WRITES {
                entry.transparent_writes.clear();
            } else {
                entry.transparent_writes.push((condition, value));
            }
        }
        _ => entry.transparent_writes.clear(),
    }
}
