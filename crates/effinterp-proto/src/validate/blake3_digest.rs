use crate::occurrence::{FactId, OccurrenceId};

/// A BLAKE3 digest uses `blake3:` followed by 64 lowercase hexadecimal digits.
pub(super) fn valid_blake3_digest(value: &str) -> bool {
    let Some(hex) = value.strip_prefix("blake3:") else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// An occurrence ID prefixes its BLAKE3 digest with `occurrence:`.
pub(super) fn valid_occurrence_id(id: &OccurrenceId) -> bool {
    id.0.strip_prefix("occurrence:")
        .is_some_and(valid_blake3_digest)
}

/// A fact ID prefixes its BLAKE3 digest with `fact:`.
pub(super) fn valid_fact_id(id: &FactId) -> bool {
    id.0.strip_prefix("fact:").is_some_and(valid_blake3_digest)
}

/// A boundary ID prefixes its BLAKE3 digest with `boundary:`.
pub(super) fn valid_boundary_id(id: &str) -> bool {
    id.strip_prefix("boundary:")
        .is_some_and(valid_blake3_digest)
}
