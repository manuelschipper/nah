use std::collections::BTreeMap;

use nah_proto::effinterp_proto::{AttrValue, Effect, Plan, ResourceExpr, content_digest};
use serde::Serialize;

use super::super::flow::PlanFlow;
use super::super::within;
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
        local_index: usize,
        effect_offset: usize,
        effect: &Effect,
        path: String,
        world: &dyn World,
    ) {
        let global_index = effect_offset + local_index;
        facts.write_effects.push((global_index, path.clone()));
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
                at: global_index,
                path: path.clone(),
                content: content.clone(),
                replaces: !matches!(effect.attributes.get("append"), Some(AttrValue::Bool(true))),
                in_place: matches!(
                    effect.attributes.get("in_place"),
                    Some(AttrValue::Bool(true))
                ),
            }),
            None => facts.opaque.push(OpaqueFileWrite {
                at: global_index,
                path: path.clone(),
                source: None,
                unread_before,
            }),
        }
        self.history
            .push((local_index, path.clone(), content.clone()));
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
    /// A download's write whose file name the server chooses, in one folder,
    /// among names its globs fix: the engine's unnamed download attributes
    /// with name globs, none of which leaves the name open. A download that
    /// may also fill subfolders, or whose name nothing narrows, states no
    /// pattern: session memory cannot tell which later file it wrote.
    pub(super) fn record_patterned_download(
        &mut self,
        global_index: usize,
        effect: &Effect,
        world: &dyn World,
    ) {
        use nah_proto::effinterp_proto::{
            UNNAMED_DOWNLOAD_DIRECTORY, UNNAMED_DOWNLOAD_NAME_GLOBS, UNNAMED_DOWNLOAD_RECURSIVE,
        };
        let Some(AttrValue::String(folder)) = effect.attributes.get(UNNAMED_DOWNLOAD_DIRECTORY)
        else {
            return;
        };
        if effect.attributes.get(UNNAMED_DOWNLOAD_RECURSIVE) == Some(&AttrValue::Bool(true)) {
            return;
        }
        let globs = match effect.attributes.get(UNNAMED_DOWNLOAD_NAME_GLOBS) {
            Some(AttrValue::String(glob)) => vec![glob],
            Some(AttrValue::List(globs)) => globs
                .iter()
                .map(|glob| match glob {
                    AttrValue::String(glob) => Some(glob),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        if globs.is_empty()
            || globs
                .iter()
                .any(|glob| glob.contains('/') || glob.chars().all(|c| c == '*'))
        {
            return;
        }
        let folder = world.canonical(folder);
        let folder = folder.trim_end_matches('/');
        self.patterned_downloads.push((
            global_index,
            globs
                .into_iter()
                .map(|glob| format!("{folder}/{glob}"))
                .collect(),
        ));
    }

    /// Each patterned archive extraction of `plan` takes its archive from
    /// the nearest earlier read whose bytes reach the extraction, through a
    /// pipe too (`dpkg-deb --fsys-tarfile pkg.deb | tar -x`), or else from
    /// the nearest earlier read in the extractor's own execution. A read of
    /// the extraction's own folder is never its archive. The archive is a
    /// path or, where the read names one, a glob.
    pub(super) fn add_archive_extractions(
        &mut self,
        plan: &Plan,
        flow: &PlanFlow,
        world: &dyn World,
    ) {
        for (index, effect) in plan.effects.iter().enumerate() {
            if effect.operation.as_str() != "filesystem.write"
                || concrete_path(&effect.resource).is_some()
            {
                continue;
            }
            let Some(folder) = pattern_folder(&effect.resource) else {
                continue;
            };
            let archive_of = |read: &Effect| {
                if read.operation.as_str() != "filesystem.read" || read.realm != effect.realm {
                    return None;
                }
                let archive = match concrete_path(&read.resource) {
                    Some(path) => path.to_owned(),
                    None => read_glob(&read.resource)?,
                };
                (archive != folder && !within(&archive, &folder)).then_some(archive)
            };
            let earlier = plan.effects[..index].iter().enumerate().rev();
            let archive = earlier
                .clone()
                .filter(|(read, _)| flow.reaches_local(*read, index))
                .find_map(|(_, read)| archive_of(read))
                .or_else(|| {
                    earlier
                        .filter(|(_, read)| read.execution == effect.execution)
                        .find_map(|(_, read)| archive_of(read))
                });
            if let Some(archive) = archive {
                let extraction = (canonical_glob(&archive, world), world.canonical(&folder));
                if !self.extractions.contains(&extraction) {
                    self.extractions.push(extraction);
                }
            }
        }
    }

    /// An opaque file write takes its source from the preceding same-execution
    /// reads or deletes, excluding the destination itself.
    pub(super) fn record_opaque_write_sources(
        &mut self,
        plan: &Plan,
        opaque_start: usize,
        effect_offset: usize,
        world: &dyn World,
    ) {
        // A move or copy names its source by the transfer edge into its
        // destination; the plan lists the source's read or delete first in
        // the same execution.
        for opaque in &mut self.opaque[opaque_start..] {
            let local_at = opaque.at - effect_offset;
            let execution = plan.effects[local_at].execution;
            opaque.source = plan.effects[..local_at]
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

/// The glob a filesystem read names, if its resource is a path pattern.
fn read_glob(resource: &ResourceExpr) -> Option<String> {
    let ResourceExpr::Pattern { pattern } = resource else {
        return None;
    };
    serde_json::to_value(pattern)
        .ok()?
        .get("glob")?
        .as_str()
        .map(str::to_owned)
}

/// `glob` with the folder before its first wildcard canonical, as a
/// concrete path is.
fn canonical_glob(glob: &str, world: &dyn World) -> String {
    let Some(wildcard) = glob.find(['*', '?', '[']) else {
        return world.canonical(glob);
    };
    match glob[..wildcard].rfind('/') {
        Some(slash) if slash > 0 => {
            format!("{}{}", world.canonical(&glob[..slash]), &glob[slash..])
        }
        _ => glob.to_owned(),
    }
}
