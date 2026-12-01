use super::RedactedValidationError;
use super::literal_digest::{check_redacted_digest, redacted_literal_digest};
use crate::AttrValue;
use std::collections::BTreeMap;

/// Attribute redaction keeps keys, integers, and Booleans and digests strings at every list depth.
pub(super) fn redact_attributes(
    attributes: &BTreeMap<String, AttrValue>,
) -> BTreeMap<String, AttrValue> {
    attributes
        .iter()
        .map(|(key, value)| (key.clone(), redact_attribute(value)))
        .collect()
}
fn redact_attribute(value: &AttrValue) -> AttrValue {
    match value {
        AttrValue::String(value) => AttrValue::String(redacted_literal_digest(value)),
        AttrValue::List(values) => AttrValue::List(values.iter().map(redact_attribute).collect()),
        value => value.clone(),
    }
}
/// Check string digests at every depth of the redacted attributes.
pub(super) fn check_attribute_digests(
    attributes: &BTreeMap<String, AttrValue>,
    errors: &mut Vec<RedactedValidationError>,
) {
    for value in attributes.values() {
        check_attribute_digest(value, errors);
    }
}
fn check_attribute_digest(value: &AttrValue, errors: &mut Vec<RedactedValidationError>) {
    match value {
        AttrValue::String(value) => check_redacted_digest(value, 16, errors),
        AttrValue::List(values) => {
            for value in values {
                check_attribute_digest(value, errors);
            }
        }
        AttrValue::Bool(_) | AttrValue::Int(_) => {}
    }
}
