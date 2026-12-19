use effinterp_proto::{AttrValue, Effect};
use serde::{Deserialize, Serialize};

use crate::models::common::Attrs;
use crate::models::find::find_fnmatch_with_slash;

const ATTRIBUTE: &str = "archive_read_selection";

#[derive(Clone, Copy, Deserialize, Serialize)]
pub(in crate::models) enum ArchiveSelectionDialect {
    GnuTar,
    BsdTar,
    Zip,
    SevenZip,
    Rar,
}

#[derive(Clone, Deserialize, Serialize)]
pub(in crate::models) struct ArchivePattern {
    pub text: String,
    pub anchored: bool,
    pub wildcards: bool,
    pub match_slash: bool,
    pub match_prefix: bool,
    pub ignore_case: bool,
}

impl ArchivePattern {
    pub fn glob(text: String) -> Self {
        Self {
            text,
            anchored: false,
            wildcards: true,
            match_slash: true,
            match_prefix: true,
            ignore_case: false,
        }
    }
}

/// Filters on one archive input, relative to the spelling of the operand.
/// Consumers can apply these filters to an observed descendant without
/// confusing the filesystem's absolute path with the archive member name.
#[derive(Deserialize, Serialize)]
pub struct ArchiveReadSelection {
    dialect: ArchiveSelectionDialect,
    root: String,
    exclusions: Vec<ArchivePattern>,
    inclusions: Vec<String>,
}

impl ArchiveReadSelection {
    pub(in crate::models) fn new(
        dialect: ArchiveSelectionDialect,
        root: &str,
        mut exclusions: Vec<ArchivePattern>,
        mut inclusions: Vec<String>,
    ) -> Option<Self> {
        if exclusions.is_empty() && inclusions.is_empty()
            || root.is_empty()
            || root.matches('/').count() > 32
        {
            return None;
        }
        let parent_components = root.split('/').any(|part| part == "..");
        if parent_components
            && !matches!(
                dialect,
                ArchiveSelectionDialect::GnuTar | ArchiveSelectionDialect::BsdTar
            )
        {
            return None;
        }
        // The tool may name these members otherwise than the operand spells
        // them: tar may drop parent components, and a Windows home is
        // `C:\Users\me` here but `/c/Users/me` to a shell that expands `~`.
        // A backslash may also be part of a Unix file name.
        let root = if parent_components || root.contains('\\') {
            // Keep only the exclusions that hold however the folders above
            // are named: an unanchored base name, or a zip mask, which is
            // matched against the whole member name, that starts with `*`.
            exclusions.retain(|pattern| match dialect {
                ArchiveSelectionDialect::Zip => pattern.text.starts_with('*'),
                _ => {
                    !pattern.anchored
                        && !pattern.text.contains('/')
                        && !pattern.text.starts_with('^')
                }
            });
            inclusions.clear();
            if exclusions.is_empty() {
                return None;
            }
            root.rsplit('/')
                .find(|part| !part.is_empty() && *part != ".")
                .filter(|part| *part != ".." && !part.contains('\\'))
                .unwrap_or("")
        } else {
            match dialect {
                ArchiveSelectionDialect::Zip => zip_member_name(root)?,
                _ => root,
            }
        };
        Some(Self {
            dialect,
            root: if root.starts_with('/') && root.trim_end_matches('/').is_empty() {
                "/".to_owned()
            } else {
                root.trim_end_matches('/').to_owned()
            },
            exclusions,
            inclusions,
        })
    }

    pub(in crate::models) fn add_to(&self, attributes: &mut Attrs) {
        attributes.insert(
            ATTRIBUTE.into(),
            AttrValue::String(serde_json::to_string(self).expect("archive selection serializes")),
        );
    }

    /// Recover the archive model's selection evidence from a filesystem read.
    pub fn from_effect(effect: &Effect) -> Option<Self> {
        let AttrValue::String(selection) = effect.attributes.get(ATTRIBUTE)? else {
            return None;
        };
        serde_json::from_str(selection).ok()
    }

    /// Whether a member is proven outside the selection. `relative` is empty
    /// for the operand itself or a slash-delimited descendant below it.
    pub fn skips(&self, relative: &str) -> bool {
        if relative.is_empty() && self.root.is_empty() {
            return false;
        }
        let name = if relative.is_empty() {
            self.root.as_str().into()
        } else if self.root.is_empty()
            || matches!(self.dialect, ArchiveSelectionDialect::Zip) && self.root == "."
        {
            std::borrow::Cow::Borrowed(relative)
        } else {
            format!("{}/{relative}", self.root.trim_end_matches('/')).into()
        };
        self.exclusions
            .iter()
            .any(|pattern| self.excludes(pattern, &name) == Some(true))
            || !self.inclusions.is_empty()
                && self
                    .inclusions
                    .iter()
                    .all(|pattern| self.includes(pattern, &name) == Some(false))
    }

    fn excludes(&self, pattern: &ArchivePattern, name: &str) -> Option<bool> {
        match self.dialect {
            ArchiveSelectionDialect::GnuTar => {
                matches_components(name, pattern.anchored, pattern.match_prefix, |name| {
                    match_pattern(pattern, name)
                })
            }
            ArchiveSelectionDialect::BsdTar => bsd_match(&pattern.text, name, false),
            ArchiveSelectionDialect::Zip => zip_match(&pattern.text, name),
            ArchiveSelectionDialect::SevenZip | ArchiveSelectionDialect::Rar => matches_components(
                name.trim_start_matches("./"),
                pattern.anchored,
                true,
                |part| match_pattern(pattern, part),
            ),
        }
    }

    fn includes(&self, pattern: &str, name: &str) -> Option<bool> {
        match self.dialect {
            ArchiveSelectionDialect::BsdTar => bsd_match(pattern, name, true),
            ArchiveSelectionDialect::Zip => zip_match(pattern, name),
            _ => None,
        }
    }
}

// Try component boundaries, including the full name. A prefix match on a
// directory applies below it. An unanchored pattern also tries later starts.
fn matches_components(
    name: &str,
    anchored: bool,
    prefix: bool,
    matches: impl Fn(&str) -> Option<bool>,
) -> Option<bool> {
    let mut result = Some(false);
    let mut tail = name;
    loop {
        let lengths = tail.match_indices('/').map(|(end, _)| end);
        for end in lengths
            .filter(|end| prefix && *end > 0)
            .chain(std::iter::once(tail.len()))
        {
            match matches(&tail[..end]) {
                Some(true) => return Some(true),
                None => result = None,
                Some(false) => {}
            }
        }
        match tail.split_once('/') {
            Some((_, rest)) if !anchored => tail = rest,
            _ => return result,
        }
    }
}

fn match_pattern(pattern: &ArchivePattern, name: &str) -> Option<bool> {
    if pattern.ignore_case && !(pattern.text.is_ascii() && name.is_ascii()) {
        return None;
    }
    if !pattern.wildcards || !pattern.text.contains(['*', '?', '[', '\\']) {
        return Some(if pattern.ignore_case {
            pattern.text.eq_ignore_ascii_case(name)
        } else {
            pattern.text == name
        });
    }
    bounded_glob(
        &pattern.text,
        name,
        pattern.ignore_case,
        pattern.match_slash,
    )
}

fn bsd_match(pattern: &str, name: &str, inclusion: bool) -> Option<bool> {
    let pattern = pattern.strip_suffix('/').unwrap_or(pattern);
    let (pattern, anchored) = match pattern.strip_prefix('^') {
        Some(pattern) if !inclusion => (pattern, true),
        _ => (pattern, inclusion || pattern.starts_with(['*', '/'])),
    };
    if pattern.starts_with('/') && !name.starts_with('/') {
        return Some(false);
    }
    // libarchive's bracket edge cases and escaped slashes differ from fnmatch.
    if pattern.contains('\\')
        || ["[]", "[!]", "[^]", "[[:", "/./", "//"]
            .iter()
            .any(|shape| pattern.contains(shape))
        || !pattern.is_ascii()
        || !name.is_ascii()
    {
        return None;
    }
    let (pattern, prefix) = match pattern.strip_suffix('$') {
        // libarchive cannot consume the end anchor with an empty star suffix.
        Some(pattern) if pattern.ends_with('*') => return None,
        Some(pattern) => (pattern, false),
        None => (pattern, true),
    };
    let pattern = pattern.trim_start_matches("./");
    let name = name.trim_start_matches("./");
    if name.contains("/./") || name.contains("//") {
        return None;
    }
    matches_components(name, anchored, prefix, |candidate| {
        bounded_glob(pattern, candidate, false, true)
    })
}

fn zip_match(pattern: &str, name: &str) -> Option<bool> {
    if pattern.contains('\\')
        || ["[]", "[[:", "[^", "[!"]
            .iter()
            .any(|shape| pattern.contains(shape))
        || !pattern.is_ascii()
        || !name.is_ascii()
    {
        return None;
    }
    bounded_glob(zip_member_name(pattern)?, name, false, true)
}

// Info-ZIP runs both filter masks and filesystem names through ex2in.
fn zip_member_name(name: &str) -> Option<&str> {
    if name.starts_with("//") {
        return None;
    }
    Some(name.trim_start_matches('/').trim_start_matches("./"))
}

fn bounded_glob(pattern: &str, name: &str, fold: bool, match_slash: bool) -> Option<bool> {
    if !pattern.contains(['*', '?', '[', '\\']) {
        return Some(pattern == name);
    }
    // Stop trying a proof when a pattern and path exceed the matching budget.
    (pattern.len().saturating_mul(name.len().max(1)) <= 32_768)
        .then(|| find_fnmatch_with_slash(pattern, name, fold, match_slash))?
}
