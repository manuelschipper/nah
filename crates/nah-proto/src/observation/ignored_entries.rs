use super::{BindingError, MAX_IGNORED_ENTRIES};
use serde::{Deserialize, Serialize};

/// The entries below a directory in a Git repository that an ignore rule
/// matches: what a search that honours `.gitignore`, `.ignore` and
/// `.rgignore` files, the repository's `info/exclude` and the user's global
/// excludes file does not open. Only as far as a walk of the directory's
/// descendants reaches ([`super::MAX_DESCENDANT_ENTRIES`]): an entry past it
/// is not listed, ignored or not.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct IgnoredEntriesObservation {
    entries: Vec<IgnoredEntry>,
    /// The files whose rules decide the entries, and the global excludes
    /// file whether or not a rule of it matched: absolute paths, as named
    /// and as resolved. The entries stand only while these do.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rule_files: Vec<String>,
}

/// One ignored entry with the rule that decides it.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct IgnoredEntry {
    /// The entry's path below the observed directory. A directory ends in
    /// `/`, and nothing it holds is listed.
    path: String,
    /// The ignore-file line that matches the entry, as written.
    pattern: String,
    /// The ignore file holding that line, as a path below the observed
    /// directory. None for a file outside it: one in a directory above, or
    /// the global excludes file.
    #[serde(skip_serializing_if = "Option::is_none")]
    rule_file: Option<String>,
}

impl IgnoredEntry {
    pub fn new(path: String, pattern: String, rule_file: Option<String>) -> Self {
        Self {
            path,
            pattern,
            rule_file,
        }
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    pub fn rule_file(&self) -> Option<&str> {
        self.rule_file.as_deref()
    }
}

impl IgnoredEntriesObservation {
    pub fn new(
        mut entries: Vec<IgnoredEntry>,
        mut rule_files: Vec<String>,
    ) -> Result<Self, BindingError> {
        if entries.len() > MAX_IGNORED_ENTRIES || rule_files.len() > MAX_IGNORED_ENTRIES {
            return Err(BindingError::ExceedsLimit);
        }
        entries.sort();
        rule_files.sort();
        Ok(Self {
            entries,
            rule_files,
        })
    }

    pub(super) fn normalize_ignored_entries(&mut self) -> Result<(), BindingError> {
        *self = Self::new(
            std::mem::take(&mut self.entries),
            std::mem::take(&mut self.rule_files),
        )?;
        Ok(())
    }

    pub fn rule_files(&self) -> &[String] {
        &self.rule_files
    }

    pub fn entries(&self) -> &[IgnoredEntry] {
        &self.entries
    }
}
