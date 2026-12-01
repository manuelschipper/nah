use super::RedactedValidationError;
use crate::{REDACTED_LITERAL_HASH_DOMAIN, stable_hash};

/// A redacted literal digest uses the plan redaction hash domain and 16 hex digits.
pub(super) fn redacted_literal_digest(value: &str) -> String {
    stable_hash(REDACTED_LITERAL_HASH_DOMAIN, &value)[..23].to_string()
}

/// Check the prefix and lowercase hex length of a redacted digest.
pub(super) fn check_redacted_digest(
    value: &str,
    length: usize,
    errors: &mut Vec<RedactedValidationError>,
) {
    if !value.strip_prefix("blake3:").is_some_and(|hex| {
        hex.len() == length
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }) {
        errors.push(RedactedValidationError {
            context: "digest".into(),
        });
    }
}
