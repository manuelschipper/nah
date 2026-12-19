use std::borrow::Cow;

use effinterp_proto::{ResourceExpr, ResourceIdentity};

/// An abstract argv word. The exec frontend produces fully literal words;
/// the shell frontend produces words whose expansions could not be resolved
/// statically. Adjacent literal parts are merged on construction, so a fully
/// literal word always has exactly one part.
#[derive(Debug, Clone)]
pub struct Word {
    pub parts: Vec<WordPart>,
    /// One of the finite readings a modeled external command may need as
    /// a literal argument. This dispatch evidence does not change the value.
    pub(crate) model_argument_choice: bool,
    /// A modeled shell value can retain its ordinary word parts while also
    /// identifying the file selected by repeated expansions.
    pub(crate) shell_file: Option<Box<ShellFile>>,
    /// An apparent literal that depended on a missing input expanding to empty.
    pub(crate) depends_on_absence: bool,
    /// A word that is, or may be one alternative of, blank text (empty or
    /// whitespace) the call did not spell: a variable the host shows unset
    /// or empty, a default such as `${X:-}`, a capture or an argument. The
    /// agent's shell may hold other text there, so a model must not read it
    /// as no code (`Word::blank_text`).
    pub(crate) blank_unestablished: bool,
    /// An expansion right after this word that the call did not spell
    /// expanded to no field here (`sh -c $X`), so the program the agent's
    /// shell starts may receive one more word after this one.
    pub(crate) followed_by_vanished: bool,
}

impl PartialEq for Word {
    fn eq(&self, other: &Self) -> bool {
        self.parts == other.parts
            && self.shell_file == other.shell_file
            && self.depends_on_absence == other.depends_on_absence
            && self.blank_unestablished == other.blank_unestablished
            && self.followed_by_vanished == other.followed_by_vanished
    }
}

impl Eq for Word {}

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
    /// Record one value in a union, keeping the dispatch evidence of equal values.
    pub(crate) fn push_alternative(alternatives: &mut Vec<Self>, word: Self) {
        if let Some(existing) = alternatives.iter_mut().find(|existing| **existing == word) {
            existing.merge_model_argument_evidence(&word);
        } else {
            alternatives.push(word);
        }
    }

    fn merge_model_argument_evidence(&mut self, equivalent: &Self) {
        self.model_argument_choice |= equivalent.model_argument_choice;
        for (part, other) in self.parts.iter_mut().zip(&equivalent.parts) {
            if let (WordPart::Union(words), WordPart::Union(others)) = (part, other) {
                for (word, other) in words.iter_mut().zip(others) {
                    word.merge_model_argument_evidence(other);
                }
            }
        }
    }

    pub fn literal(text: impl Into<String>) -> Self {
        Self {
            parts: vec![WordPart::Literal(text.into())],
            model_argument_choice: false,
            shell_file: None,
            depends_on_absence: false,
            blank_unestablished: false,
            followed_by_vanished: false,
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
            model_argument_choice: false,
            shell_file: None,
            depends_on_absence: false,
            blank_unestablished: false,
            followed_by_vanished: false,
        }
    }

    /// Whether the word is blank literal text (empty or whitespace), or a
    /// union of which some alternative is.
    pub(crate) fn blank_text(&self) -> bool {
        let blank = |word: &Word| word.as_literal().is_some_and(|text| text.trim().is_empty());
        match self.parts.as_slice() {
            [WordPart::Union(alternatives)] => alternatives.iter().any(blank),
            _ => blank(self),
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

    /// The complete words this word is exactly one of, when it contains a
    /// finite choice: a `Union` of words, or a captured value that is a union
    /// (`"$(pick)/rm"` when `pick` prints `/bin` or `/usr/bin`), at any depth
    /// and in any number of parts, each combination spelled out. A captured
    /// literal becomes literal text; a member the value cannot spell, such
    /// as an unknown output, stays the value it is in its own alternative.
    /// `None` when the word holds no choice or has more than `max`
    /// combinations. Alternatives keep their first-spelled order, once each.
    pub(crate) fn finite_alternatives(&self, max: usize) -> Option<Vec<Self>> {
        let mut chosen = false;
        let spellings = word_part_choices(&self.parts, max, &mut chosen)?;
        if !chosen {
            return None;
        }
        let mut alternatives: Vec<Self> = Vec::new();
        for parts in spellings {
            let word = Self::new(parts);
            if !alternatives.contains(&word) {
                alternatives.push(word);
            }
        }
        Some(alternatives)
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
        value.model_argument_choice = self.model_argument_choice;
        value.depends_on_absence = self.depends_on_absence;
        Some((name, value))
    }
}

/// Every spelling of `parts`, one part list each, or `None` past `max`.
/// `chosen` records whether any part was a choice.
fn word_part_choices(
    parts: &[WordPart],
    max: usize,
    chosen: &mut bool,
) -> Option<Vec<Vec<WordPart>>> {
    let mut spellings = vec![Vec::new()];
    for part in parts {
        let choices = match part {
            WordPart::Union(words) => {
                *chosen = true;
                let mut choices = Vec::new();
                for word in words {
                    choices.extend(word_part_choices(&word.parts, max, chosen)?);
                    if choices.len() > max {
                        return None;
                    }
                }
                choices
            }
            WordPart::Value(value) => resource_part_choices(value, max, chosen)?,
            part => vec![vec![part.clone()]],
        };
        spellings = followed_by_each(&spellings, &choices, max)?;
    }
    Some(spellings)
}

/// Each spelling followed by each choice, or `None` past `max` spellings.
fn followed_by_each(
    spellings: &[Vec<WordPart>],
    choices: &[Vec<WordPart>],
    max: usize,
) -> Option<Vec<Vec<WordPart>>> {
    if spellings.len().saturating_mul(choices.len()) > max {
        return None;
    }
    Some(
        spellings
            .iter()
            .flat_map(|prefix| {
                choices.iter().map(move |choice| {
                    let mut spelling = prefix.clone();
                    spelling.extend(choice.iter().cloned());
                    spelling
                })
            })
            .collect(),
    )
}

/// The word parts a captured value spells: its text when literal, each
/// member of a union, and the parts of a join in order.
fn resource_part_choices(
    value: &ResourceExpr,
    max: usize,
    chosen: &mut bool,
) -> Option<Vec<Vec<WordPart>>> {
    match value {
        ResourceExpr::Literal { value } => Some(vec![vec![WordPart::Literal(value.clone())]]),
        ResourceExpr::Union { alternatives } => {
            *chosen = true;
            let mut choices = Vec::new();
            for alternative in alternatives {
                choices.extend(resource_part_choices(alternative, max, chosen)?);
                if choices.len() > max {
                    return None;
                }
            }
            Some(choices)
        }
        ResourceExpr::Join { parts } => {
            let mut spellings = vec![Vec::new()];
            for part in parts {
                let choices = resource_part_choices(part, max, chosen)?;
                spellings = followed_by_each(&spellings, &choices, max)?;
            }
            Some(spellings)
        }
        value => Some(vec![vec![WordPart::Value(value.clone())]]),
    }
}
