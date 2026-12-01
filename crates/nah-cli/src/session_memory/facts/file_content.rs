use std::collections::BTreeMap;

use nah_proto::effinterp_proto::{AttrValue, Effect, Plan, ResourceExpr, content_digest};
use serde::Serialize;

use super::{CallFacts, World, concrete_path};

/// A state a write leaves a file in, where the plan states the content.
#[derive(Serialize)]
pub(in crate::session_memory) struct WrittenFile {
    /// Plan position of the write.
    pub(in crate::session_memory) at: usize,
    pub(in crate::session_memory) path: String,
    /// Exported as its digest.
    #[serde(rename = "digest", serialize_with = "digest")]
    pub(in crate::session_memory) content: String,
    /// The write replaces the file rather than adding to it.
    pub(in crate::session_memory) replaces: bool,
    /// The content is the file's own, edited in place (`Edit`, `sed -i`),
    /// so what it held before may survive in it.
    pub(in crate::session_memory) in_place: bool,
}

/// A write whose content the plan does not state: a copy, a move, a
/// download, a decode or a program's output.
#[derive(Serialize)]
pub(in crate::session_memory) struct OpaqueFileWrite {
    pub(in crate::session_memory) at: usize,
    pub(in crate::session_memory) path: String,
    /// The file a copy or move takes its bytes from, when the plan names it.
    pub(in crate::session_memory) source: Option<String>,
    /// An append whose content is unknown only because what the file held
    /// before could not be read.
    #[serde(skip)]
    pub(in crate::session_memory) unread_before: bool,
}

/// A filesystem effect on one concrete path, with what its content view is.
#[derive(Serialize)]
pub(in crate::session_memory) struct FileContentTouch {
    pub(in crate::session_memory) effect: usize,
    pub(in crate::session_memory) path: String,
    /// A read, move or delete, whose content can flow on.
    pub(in crate::session_memory) carries: bool,
    /// The digest of the call's own content written there earlier, which
    /// this effect sees instead of what was on disk.
    pub(in crate::session_memory) own: Option<String>,
    /// That content replaced the file, so none of what it held before the
    /// call is left; an append keeps it.
    pub(in crate::session_memory) replaced: bool,
}

#[derive(Default)]
pub(super) struct CallFileContent {
    // The content each file holds so far in this call: absent before the
    // call writes it, `None` once a write leaves it unknown.
    contents: BTreeMap<String, Option<String>>,
    // Each stated write, in plan order: its position, path and the
    // content it leaves (`None` when unknown).
    history: Vec<(usize, String, Option<String>)>,
    // Files this call has replaced with content it states.
    replaced: Vec<String>,
}

impl CallFileContent {
    /// A filesystem touch sees the content left by writes earlier in plan order.
    pub(super) fn file_content_touch(
        &self,
        index: usize,
        operation: &str,
        path: String,
    ) -> FileContentTouch {
        let own = self
            .contents
            .get(&path)
            .and_then(Option::as_ref)
            .map(|content| content_digest(content.as_bytes()));
        FileContentTouch {
            effect: index,
            carries: matches!(
                operation,
                "filesystem.read" | "filesystem.move" | "filesystem.delete"
            ),
            replaced: own.is_some() && self.replaced.contains(&path),
            path,
            own,
        }
    }

    /// Record a concrete file write where it occurs in the plan so later
    /// touches and launches see the same-call content it leaves.
    pub(super) fn record_file_write(
        &mut self,
        facts: &mut CallFacts,
        index: usize,
        effect: &Effect,
        path: String,
        world: &dyn World,
    ) {
        facts.write_effects.push((index, path.clone()));
        let content = resulting_content(&effect.attributes, &path, self.contents.get(&path), world);
        let appends = matches!(effect.attributes.get("append"), Some(AttrValue::Bool(true)));
        // Recovering the written content only failed to read the file's prior text.
        let unread_before = content.is_none()
            && appends
            && !self.contents.contains_key(&path)
            && !matches!(
                effect.attributes.get("resulting_content"),
                Some(AttrValue::String(_))
            )
            && matches!(
                effect.attributes.get("written_content"),
                Some(AttrValue::String(_))
            );
        if content.is_none() {
            self.replaced.retain(|known| *known != path);
        } else if !appends && !self.replaced.contains(&path) {
            self.replaced.push(path.clone());
        }
        match &content {
            Some(content) => facts.writes.push(WrittenFile {
                at: index,
                path: path.clone(),
                content: content.clone(),
                replaces: !matches!(effect.attributes.get("append"), Some(AttrValue::Bool(true))),
                in_place: matches!(
                    effect.attributes.get("in_place"),
                    Some(AttrValue::Bool(true))
                ),
            }),
            None => facts.opaque.push(OpaqueFileWrite {
                at: index,
                path: path.clone(),
                source: None,
                unread_before,
            }),
        }
        self.history.push((index, path.clone(), content.clone()));
        self.contents.insert(path, content);
    }

    /// An earlier opaque write prevents using the disk's pre-call digest.
    pub(super) fn file_digest_before(
        &self,
        path: &str,
        runs_at: usize,
        world: &dyn World,
    ) -> Option<String> {
        match self
            .history
            .iter()
            .rev()
            .find(|(at, written, _)| *at < runs_at && written == path)
        {
            Some((_, _, Some(content))) => Some(content_digest(content.as_bytes())),
            Some((_, _, None)) => None,
            None => world.digest(path),
        }
    }
}

impl CallFacts {
    /// A patterned archive extraction takes its archive from the nearest
    /// earlier concrete read in the same execution.
    pub(super) fn record_archive_extraction(
        &mut self,
        plan: &Plan,
        index: usize,
        effect: &Effect,
        world: &dyn World,
    ) {
        if let Some(folder) = pattern_folder(&effect.resource) {
            for read in plan.effects[..index].iter().rev() {
                if read.execution == effect.execution
                    && read.operation.as_str() == "filesystem.read"
                    && let Some(archive) = concrete_path(&read.resource)
                {
                    self.extractions
                        .push((world.canonical(archive), world.canonical(&folder)));
                    break;
                }
            }
        }
    }

    /// An opaque file write takes its source from the preceding same-execution
    /// reads or deletes, excluding the destination itself.
    pub(super) fn record_opaque_write_sources(&mut self, plan: &Plan, world: &dyn World) {
        // A move or copy names its source by the transfer edge into its
        // destination; the plan lists the source's read or delete first in
        // the same execution.
        for opaque in &mut self.opaque {
            let execution = plan.effects[opaque.at].execution;
            opaque.source = plan.effects[..opaque.at]
                .iter()
                .rev()
                .take_while(|effect| effect.execution == execution)
                .find(|effect| {
                    matches!(
                        effect.operation.as_str(),
                        "filesystem.read" | "filesystem.delete"
                    ) && effect
                        .attributes
                        .get("access_purpose")
                        .is_none_or(|purpose| {
                            matches!(purpose, AttrValue::String(purpose) if purpose == "program_input")
                        })
                })
                .and_then(|effect| concrete_path(&effect.resource))
                .map(|path| world.canonical(path))
                .filter(|source| *source != opaque.path);
        }
    }
}

fn digest<S: serde::Serializer>(content: &str, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&content_digest(content.as_bytes()))
}

/// The content a write leaves at `path`: the plan's resulting content, or
/// the written bytes, after what an earlier write of this call left there
/// (`earlier`) or else what is on disk when the write appends. `None` when
/// the plan does not state it.
fn resulting_content(
    attributes: &BTreeMap<String, AttrValue>,
    path: &str,
    earlier: Option<&Option<String>>,
    world: &dyn World,
) -> Option<String> {
    let text = |name: &str| match attributes.get(name) {
        Some(AttrValue::String(value)) => Some(value.clone()),
        _ => None,
    };
    if let Some(content) = text("resulting_content") {
        return Some(content);
    }
    let written = text("written_content")?;
    if !matches!(attributes.get("append"), Some(AttrValue::Bool(true))) {
        return Some(written);
    }
    let existing = match earlier {
        Some(earlier) => earlier.clone()?,
        None => match world.text(path) {
            Ok(existing) => existing,
            Err(std::io::ErrorKind::NotFound) => String::new(),
            Err(_) => return None,
        },
    };
    Some(existing + &written)
}

/// The folder above a filesystem pattern's first wildcard.
fn pattern_folder(resource: &ResourceExpr) -> Option<String> {
    let ResourceExpr::Pattern { pattern } = resource else {
        return None;
    };
    let glob = serde_json::to_value(pattern)
        .ok()?
        .get("glob")?
        .as_str()?
        .to_owned();
    let fixed = &glob[..glob.find(['*', '?', '[']).unwrap_or(glob.len())];
    let folder = fixed.trim_end_matches('/');
    (folder.starts_with('/') && folder.len() > 1).then(|| folder.to_owned())
}
