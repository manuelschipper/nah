use std::collections::BTreeMap;

use crate::models::InvocationCtx;
use crate::word::Word;

#[derive(Default)]
pub(super) struct ArtifactOptions {
    pub(super) values: BTreeMap<String, Word>,
    pub(super) operands: Vec<usize>,
    pub(super) invalid: bool,
}

impl ArtifactOptions {
    pub(super) fn boolean(&self, name: &str) -> bool {
        self.values.get(name).and_then(Word::as_literal) == Some("true")
    }
    pub(super) fn text(&self, name: &str) -> Option<&str> {
        self.values.get(name).and_then(Word::as_literal)
    }
}

/// Artifact options consume flag values before collecting operands.
pub(super) fn artifact_options(
    ctx: &InvocationCtx,
    start: usize,
    booleans: &[&str],
    values: &[&str],
    aliases: &[(&str, &str)],
) -> ArtifactOptions {
    let mut out = ArtifactOptions::default();
    let mut index = start;
    let mut positional = false;
    while index < ctx.argv.len() {
        let word = &ctx.argv[index];
        let prefix = word.literal_prefix();
        if !positional && word.as_literal() == Some("--") {
            positional = true;
        } else if !positional && prefix.starts_with('-') {
            let (raw, attached) = word
                .split_assignment()
                .map_or((prefix, None), |(key, value)| (key, Some(value)));
            let name = aliases
                .iter()
                .find(|(alias, _)| *alias == raw)
                .map_or(raw, |(_, name)| *name);
            let value = if booleans.contains(&name) {
                let value = attached.unwrap_or_else(|| Word::literal("true"));
                if !matches!(value.as_literal(), Some("true" | "false")) {
                    out.invalid = true;
                }
                value
            } else if values.contains(&name) {
                if let Some(value) = attached {
                    value
                } else if ctx.argv.get(index + 1).is_some_and(|w| {
                    !w.literal_prefix().starts_with('-') || w.as_literal() == Some("-")
                }) {
                    index += 1;
                    ctx.argv[index].clone()
                } else {
                    out.invalid = true;
                    Word::literal("")
                }
            } else {
                out.invalid = true;
                index += 1;
                continue;
            };
            if value.as_literal() == Some("") {
                out.invalid = true;
            }
            if let Some(previous) = out.values.insert(name.into(), value.clone())
                && previous != value
            {
                out.invalid = true;
            }
        } else {
            out.operands.push(index);
        }
        index += 1;
    }
    out
}
