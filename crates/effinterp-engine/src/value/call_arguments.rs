use std::collections::HashMap;

use super::SemanticValue;

/// One call argument as a semantic value, by position and, for a keyword
/// argument, by name.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ValueArgument {
    pub name: Option<String>,
    pub index: usize,
    pub value: SemanticValue,
}

impl ValueArgument {
    pub fn positional(index: usize, value: impl Into<SemanticValue>) -> Self {
        Self {
            name: None,
            index,
            value: value.into(),
        }
    }

    pub fn keyword(name: impl Into<String>, index: usize, value: impl Into<SemanticValue>) -> Self {
        Self {
            name: Some(name.into()),
            index,
            value: value.into(),
        }
    }
}

/// Number values as positional call arguments from index 0.
pub fn positional_arguments<T: Into<SemanticValue>>(
    values: impl IntoIterator<Item = T>,
) -> Vec<ValueArgument> {
    values
        .into_iter()
        .enumerate()
        .map(|(index, value)| ValueArgument::positional(index, value))
        .collect()
}

/// Overlay call arguments: an overlay with the same index and name replaces that
/// argument, any other overlay is appended.
pub fn merge_arguments(arguments: &mut Vec<ValueArgument>, overlays: Vec<ValueArgument>) {
    for overlay in overlays {
        if let Some(argument) = arguments
            .iter_mut()
            .find(|argument| argument.index == overlay.index && argument.name == overlay.name)
        {
            *argument = overlay;
        } else {
            arguments.push(overlay);
        }
    }
    arguments.sort_by(|left, right| {
        (left.index, left.name.as_deref()).cmp(&(right.index, right.name.as_deref()))
    });
}

/// Bind call arguments by keyword when present, or by position otherwise.
/// For a repeated parameter, the last binding wins.
pub(crate) fn bind_arguments(
    params: &[String],
    arguments: &[ValueArgument],
) -> HashMap<String, SemanticValue> {
    let mut bindings = HashMap::new();
    for argument in arguments {
        let parameter = argument
            .name
            .as_ref()
            .or_else(|| params.get(argument.index));
        if let Some(parameter) = parameter
            && params.contains(parameter)
        {
            bindings.insert(parameter.clone(), argument.value.clone());
        }
    }
    bindings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameter_binding_accepts_named_arguments() {
        let mut arguments = vec![
            ValueArgument::positional(0, SemanticValue::literal("first")),
            ValueArgument::positional(1, SemanticValue::literal("second")),
        ];
        merge_arguments(
            &mut arguments,
            vec![ValueArgument::keyword(
                "right",
                1,
                SemanticValue::literal("named"),
            )],
        );
        let bindings = bind_arguments(&["left".into(), "right".into()], &arguments);
        assert_eq!(bindings["left"], SemanticValue::literal("first"));
        assert_eq!(bindings["right"], SemanticValue::literal("named"));
    }
}
