//! Rendering declarative flag value assignments as query parameters or a JSON body.

use std::collections::{BTreeMap, BTreeSet};

use effinterp_model_schema::AssignmentValueKind;

use super::ParsedInvocation;

impl ParsedInvocation {
    /// Flag value assignments are read the same way for a query string and a JSON body.
    /// The destination determines which of the read values it can express.
    pub(super) fn flag_value_assignments_render(
        &self,
        typed_flags: &[String],
        raw_flags: &[String],
        destination: AssignmentValueKind,
        empty_array_fields: bool,
    ) -> bool {
        let mut assignments = self
            .values(typed_flags)
            .into_iter()
            .map(|(index, word)| (index, false, word))
            .chain(
                self.values(raw_flags)
                    .into_iter()
                    .map(|(index, word)| (index, true, word)),
            )
            .collect::<Vec<_>>();
        assignments.sort_by_key(|(index, _, _)| *index);

        let mut parameters = BTreeMap::new();
        let mut typed_owned = BTreeSet::new();
        for (_, raw, word) in assignments {
            let Some(field) = word.as_literal() else {
                return false;
            };
            // An empty name is a query parameter like any other; only a field
            // with no separator at all is refused.
            let (key, value) = match field.split_once('=') {
                Some((key, _)) if raw => (key, QueryAssignmentValue::Scalar),
                Some((key, source)) => {
                    let Some(value) = typed_query_assignment_value(source) else {
                        return false;
                    };
                    (key, value)
                }
                None if empty_array_fields && empty_array_field(field) => {
                    (field, QueryAssignmentValue::Array(Vec::new()))
                }
                None => return false,
            };
            let accumulates = key.ends_with("[]");
            if raw && typed_owned.contains(key) {
                continue;
            }
            if !raw && !accumulates {
                typed_owned.insert(key.to_string());
            }
            if accumulates {
                let parameter = match parameters.remove(key) {
                    None => QueryParameterValue::Single(value),
                    Some(QueryParameterValue::Single(previous)) => {
                        QueryParameterValue::List(vec![previous, value])
                    }
                    Some(QueryParameterValue::List(mut values)) => {
                        values.push(value);
                        QueryParameterValue::List(values)
                    }
                };
                parameters.insert(key.to_string(), parameter);
            } else {
                parameters.insert(key.to_string(), QueryParameterValue::Single(value));
            }
        }

        if matches!(destination, AssignmentValueKind::JsonBodyCompatible) {
            // Every value that was read is a JSON value, and a JSON body holds
            // all of them: a later field of the same name simply replaces the
            // earlier one.
            return true;
        }

        let mut wire_keys = BTreeSet::new();
        parameters.iter().all(|(key, value)| {
            let compatible = match value {
                QueryParameterValue::Single(QueryAssignmentValue::Scalar)
                | QueryParameterValue::Single(QueryAssignmentValue::Null) => true,
                QueryParameterValue::Single(QueryAssignmentValue::Array(values)) => values
                    .iter()
                    .all(|value| matches!(value, QueryAssignmentValue::Scalar)),
                // An object has no query-string rendering; it needs a request body.
                QueryParameterValue::Single(QueryAssignmentValue::Object) => false,
                QueryParameterValue::List(values) => values.iter().all(|value| {
                    matches!(
                        value,
                        QueryAssignmentValue::Scalar | QueryAssignmentValue::Null
                    )
                }),
            };
            let wire_key = if matches!(
                value,
                QueryParameterValue::Single(QueryAssignmentValue::Array(_))
            ) && !key.ends_with("[]")
            {
                format!("{key}[]")
            } else {
                key.clone()
            };
            compatible && wire_keys.insert(wire_key)
        })
    }
}

enum QueryAssignmentValue {
    Scalar,
    Null,
    Array(Vec<QueryAssignmentValue>),
    Object,
}

enum QueryParameterValue {
    Single(QueryAssignmentValue),
    List(Vec<QueryAssignmentValue>),
}

/// Whether gh's field parser reads a field without `=` as an empty array: its
/// key components are the text before the first `[` and each `[...]`, and the
/// last one must be empty (`a[]`, `a[b][]`, `[]`).
fn empty_array_field(field: &str) -> bool {
    let mut components = Vec::new();
    let mut key_start = None;
    for (index, character) in field.char_indices() {
        match character {
            '[' => {
                if key_start.is_none() {
                    components.push(&field[..index]);
                }
                key_start = Some(index + 1);
            }
            ']' => components.push(&field[key_start.unwrap_or(0)..index]),
            _ => {}
        }
    }
    components.last() == Some(&"")
}

fn typed_query_assignment_value(source: &str) -> Option<QueryAssignmentValue> {
    if !source.starts_with(['[', '{']) {
        return Some(if source == "null" {
            QueryAssignmentValue::Null
        } else {
            QueryAssignmentValue::Scalar
        });
    }
    fn convert(value: serde_json::Value) -> QueryAssignmentValue {
        match value {
            serde_json::Value::Null => QueryAssignmentValue::Null,
            serde_json::Value::Array(values) => {
                QueryAssignmentValue::Array(values.into_iter().map(convert).collect())
            }
            serde_json::Value::Object(_) => QueryAssignmentValue::Object,
            serde_json::Value::Bool(_)
            | serde_json::Value::Number(_)
            | serde_json::Value::String(_) => QueryAssignmentValue::Scalar,
        }
    }
    serde_json::from_str(source).ok().map(convert)
}
