use std::borrow::Cow;

use effinterp_proto::{ResourceExpr, ResourceIdentity};

/// An abstract argv word. The exec frontend produces fully literal words;
/// the shell frontend produces words whose expansions could not be resolved
/// statically. Adjacent literal parts are merged on construction, so a fully
/// literal word always has exactly one part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    pub parts: Vec<WordPart>,
    /// A modeled shell value can retain its ordinary word parts while also
    /// identifying the file selected by repeated expansions.
    pub(crate) shell_file: Option<Box<ShellFile>>,
    /// An apparent literal that depended on a missing input expanding to empty.
    pub(crate) depends_on_absence: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ShellFile {
    Binding {
        name: String,
        /// The produced filename has no default IFS or pathname pattern bytes.
        single_field: bool,
    },
    Expansion {
        parts: Vec<WordPart>,
        single_field: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WordPart {
    Literal(String),
    /// An environment variable whose value is unknown at analysis time.
    Env(String),
    /// Captured stdout with a modeled resource value; display remains opaque.
    Value(effinterp_proto::ResourceExpr),
    /// Unquoted text containing glob metacharacters, kept as pattern text.
    Glob(String),
    /// Exactly one of a finite set of complete words.
    Union(Vec<Word>),
    /// A value the frontend could not recover (command substitution output,
    /// unsupported expansion, ...).
    Unknown,
}

impl Word {
    pub fn literal(text: impl Into<String>) -> Self {
        Self {
            parts: vec![WordPart::Literal(text.into())],
            shell_file: None,
            depends_on_absence: false,
        }
    }

    pub fn new(parts: Vec<WordPart>) -> Self {
        let mut merged: Vec<WordPart> = Vec::new();
        for part in parts {
            match (merged.last_mut(), part) {
                (Some(WordPart::Literal(acc)), WordPart::Literal(next)) => acc.push_str(&next),
                (_, part) => merged.push(part),
            }
        }
        Self {
            parts: merged,
            shell_file: None,
            depends_on_absence: false,
        }
    }

    /// The word's text if it is fully literal.
    pub fn as_literal(&self) -> Option<&str> {
        match self.parts.as_slice() {
            [WordPart::Literal(text)] => Some(text),
            [] => Some(""),
            _ => None,
        }
    }

    /// One whole pathname from Git's unmerged listing, relative to the
    /// producer's repository root or, with `--relative`, to its cwd.
    pub(crate) fn unmerged_git_path(
        cwd: &str,
        relative: bool,
        spaces: &str,
        producer: u32,
    ) -> Self {
        let kind = if relative { "relative" } else { "root" };
        Self::new(vec![WordPart::Value(ResourceExpr::Property {
            base: Box::new(crate::value::fs_path_resource(cwd)),
            name: format!("git.unmerged_path.{kind}.{spaces}.{producer}"),
        })])
    }

    pub(crate) fn unmerged_git_path_source(&self) -> Option<(&str, bool, &str, u32)> {
        let [WordPart::Value(ResourceExpr::Property { base, name })] = self.parts.as_slice() else {
            return None;
        };
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = base.as_ref()
        else {
            return None;
        };
        let (kind, source) = name.strip_prefix("git.unmerged_path.")?.split_once('.')?;
        let (spaces, producer) = source.split_once('.')?;
        match (kind, spaces) {
            ("root" | "relative", "preserved" | "split" | "joined") => {
                Some((path, kind == "relative", spaces, producer.parse().ok()?))
            }
            _ => None,
        }
    }

    /// The possible nonempty spellings of this word. An empty pathname, for
    /// example, cannot name the file the command acts on.
    pub(crate) fn nonempty(&self) -> Option<Cow<'_, Self>> {
        if self.as_literal() == Some("") {
            return None;
        }
        if let [WordPart::Union(alternatives)] = self.parts.as_slice()
            && alternatives
                .iter()
                .any(|word| word.as_literal() == Some(""))
        {
            let mut words = alternatives
                .iter()
                .filter(|word| word.as_literal() != Some(""))
                .cloned()
                .collect::<Vec<_>>();
            return match words.len() {
                0 => None,
                1 => words.pop().map(Cow::Owned),
                _ => Some(Cow::Owned(Self::new(vec![WordPart::Union(words)]))),
            };
        }
        Some(Cow::Borrowed(self))
    }

    /// The word's leading literal text, empty when the word starts with a
    /// symbolic part. A symbolic word still shows its option prefix this way,
    /// so `-c"$(curl …)"` is recognized as an attached inline-source option.
    pub fn literal_prefix(&self) -> &str {
        match self.parts.first() {
            Some(WordPart::Literal(text)) => text,
            _ => "",
        }
    }

    /// An approximate source rendering, used to record the argv of a nested
    /// invocation for display. Symbolic parts render back to shell-ish text
    /// (`$VAR`, the glob pattern, `?` for unrecoverable values); this is a
    /// label for the plan, not a re-parseable command.
    pub fn render_raw(&self) -> String {
        let mut out = String::new();
        for part in &self.parts {
            match part {
                WordPart::Literal(text) => out.push_str(text),
                WordPart::Env(name) => {
                    out.push('$');
                    out.push_str(name);
                }
                WordPart::Glob(pattern) => out.push_str(pattern),
                WordPart::Union(alternatives) => {
                    out.push_str("one_of(");
                    out.push_str(
                        &alternatives
                            .iter()
                            .map(Word::render_raw)
                            .collect::<Vec<_>>()
                            .join(", "),
                    );
                    out.push(')');
                }
                WordPart::Value(_) | WordPart::Unknown => out.push('?'),
            }
        }
        out
    }

    /// Split `NAME=value` while preserving symbolic parts in `value`.
    /// A union whose every alternative is the same name is that assignment:
    /// the value is the union of the alternatives' values. Wrappers such as
    /// `env` and `sudo` then still see the command after the assignment.
    pub fn split_assignment(&self) -> Option<(&str, Self)> {
        if let [WordPart::Union(alternatives)] = self.parts.as_slice() {
            let mut parsed = alternatives.iter().map(Self::split_assignment);
            let (name, first) = parsed.next().flatten()?;
            let mut values = vec![first];
            for alternative in parsed {
                let (next, value) = alternative?;
                if next != name {
                    return None;
                }
                values.push(value);
            }
            let value = if values.len() == 1 {
                values.remove(0)
            } else {
                Self::new(vec![WordPart::Union(values)])
            };
            return Some((name, value));
        }
        let WordPart::Literal(first) = self.parts.first()? else {
            return None;
        };
        let (name, first_value) = first.split_once('=')?;
        let mut parts = self.parts[1..].to_vec();
        if !first_value.is_empty() {
            parts.insert(0, WordPart::Literal(first_value.to_string()));
        }
        let mut value = Self::new(parts);
        value.depends_on_absence = self.depends_on_absence;
        Some((name, value))
    }
}
