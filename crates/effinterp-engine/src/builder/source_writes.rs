use effinterp_proto::{AttrValue, ByteSpan, Condition, Effect, ResourceExpr, ResourceIdentity};

use super::PlanBuilder;
use super::checkpoint::BuilderCheckpoint;
use crate::limits::NODE_BYTES;

mod source_hazards;
mod written_source;

pub(super) use source_hazards::SourceHazard;
pub(crate) use source_hazards::{HazardDepth, SourceMutation};
pub(crate) use written_source::{PlanReadingMark, WrittenSource};

pub(super) struct SourceWrite {
    resource: ResourceExpr,
    /// A directory placement keeps the directory's identity. An empty list
    /// leaves the names it writes unknown.
    placed_entries: Option<Vec<ResourceExpr>>,
    /// Whether every alternative places the written entry inside the
    /// destination directory. False when the destination is only possibly a
    /// directory.
    directory_placement_certain: bool,
    changes_identity: bool,
    effect: Option<u32>,
    /// Exact bytes after the mutation, or a suffix of the initial file named by copied_from.
    content: Option<Vec<u8>>,
    subject_spans: Vec<ByteSpan>,
    /// A redirect or tee preserves an existing mode and creates a missing file
    /// without execute bits. A copy or other write can carry its own mode.
    plain_content_write: bool,
    /// Initial host bytes retained by a copy or append, observed only if needed as source.
    copied_from: Option<String>,
    /// The read this predicted copy used, so a shell redirect opened before
    /// that read can invalidate the prediction.
    copy_input: Option<u32>,
    pipeline_stages: Vec<usize>,
    /// Conditions active at the mutation; `None` when they cannot be compared.
    conditions: Option<Vec<Condition>>,
    /// A create of a name no file held, such as `mktemp`'s: it changes no
    /// existing file's bytes, and the file it makes is empty.
    fresh: bool,
    /// A copy, move or install whose every source was a file on disk when it
    /// ran ([`PlanBuilder::note_copy_of_files_on_disk`]): the bytes it
    /// writes are those files' bytes, not the request's.
    copies_files_on_disk: bool,
    /// A Git working-tree write (`Effect::rewritten_filesystem_tree`):
    /// Git checks out no path with a `.git` component (`verify_path`), so
    /// the hooks and config below a repository's `.git` keep their bytes.
    git_worktree_write: bool,
}

impl SourceWrite {
    /// Whether this mutation may change the bytes at `path`, as the paths
    /// it names say; a link it may have redirected through is the reader's
    /// own question.
    fn reaches(&self, path: &str) -> bool {
        source_mutation_reaches(&self.resource, path) && !self.spares_git_folder(path)
    }

    /// Whether `path` may name a file this mutation changes through a link
    /// (`may_alias`, the resolver's disjointness question). A Git
    /// working-tree write follows no link and spares `.git` paths.
    fn may_alias(&self, path: &str, may_alias: &impl Fn(&ResourceExpr, &str) -> bool) -> bool {
        !self.spares_git_folder(path) && may_alias(&self.resource, path)
    }

    fn spares_git_folder(&self, path: &str) -> bool {
        self.git_worktree_write && below_git_folder(&self.resource, path)
    }
}

/// Whether `path` has a `.git` component below the tree `resource` names,
/// or anywhere when the tree is not a concrete path. Git compares the name
/// without case (`verify_dotfile`).
fn below_git_folder(resource: &ResourceExpr, path: &str) -> bool {
    let below = match resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path: tree },
        } => path
            .strip_prefix(tree.trim_end_matches('/'))
            .filter(|suffix| suffix.starts_with('/'))
            .unwrap_or(path),
        _ => path,
    };
    below
        .split('/')
        .any(|component| component.eq_ignore_ascii_case(".git"))
}

impl PlanBuilder {
    /// Retain inserted text without treating it as the file's resulting bytes.
    pub(crate) fn note_written_fragment(&mut self, slot: u32, fragment: &str, spelled: bool) {
        let bytes = (fragment.len() + "written_fragment".len()) as u64 + 2 * NODE_BYTES;
        if !self.budget.try_charge_bytes(bytes) {
            self.note_saturated("max_analysis_bytes");
            return;
        }
        self.accounted_effect_bytes += bytes;
        let attributes = &mut self.effects[slot as usize].attributes;
        attributes.insert(
            "written_fragment".into(),
            AttrValue::String(fragment.to_owned()),
        );
        if spelled {
            attributes.insert("written_from_subject".into(), AttrValue::Bool(true));
        }
    }

    /// Record the host source mutation before its effect slot is appended.
    /// A write through a created alias keeps the alias's name in the journal.
    /// An operation outside the filesystem domain that rewrites a tree's
    /// files (`git pull`'s working-tree write) is journaled as a write over
    /// that tree (`Effect::rewritten_filesystem_tree`), so a later read
    /// or launch of a file below it sees bytes the walk cannot name.
    pub(super) fn record_host_source_write(
        &mut self,
        effect: &Effect,
        slot: u32,
        alias_resource: Option<ResourceExpr>,
        preset_condition: bool,
    ) {
        let rewritten_tree = effect.rewritten_filesystem_tree(self.path_platform());
        let git_worktree_write = rewritten_tree.is_some();
        let resource = alias_resource
            .or(rewritten_tree)
            .unwrap_or_else(|| effect.resource.clone());
        // Bytes written to /dev/null are discarded; no file changes.
        let discarded = effect.operation.as_str() == "filesystem.write"
            && matches!(&resource, ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } } if path == "/dev/null");
        if effect.realm.is_host()
            && !discarded
            // mkdir cannot replace a file or redirect a later write. Files
            // below it retain their bytes (or their absence) from the host.
            && !(effect.operation.as_str() == "filesystem.create"
                && effect.attributes.get("directory") == Some(&AttrValue::Bool(true)))
            && (git_worktree_write
                || matches!(
                    effect.operation.as_str(),
                    "filesystem.write"
                        | "filesystem.create"
                        | "filesystem.delete"
                        | "filesystem.move"
                        | "filesystem.mount"
                        | "filesystem.unmount"
                ))
        {
            self.source_writes.push(SourceWrite {
                resource,
                placed_entries: None,
                directory_placement_certain: false,
                // A rewritten tree is journaled as a write over it, as an
                // rsync into a folder is: it replaces bytes below, and any
                // path a model states it creating there carries its own
                // effect.
                changes_identity: matches!(
                    effect.operation.as_str(),
                    "filesystem.create"
                        | "filesystem.move"
                        | "filesystem.mount"
                        | "filesystem.unmount"
                ),
                effect: Some(slot),
                content: None,
                subject_spans: Vec::new(),
                plain_content_write: false,
                copied_from: None,
                copy_input: None,
                pipeline_stages: self.pipeline_stages.clone(),
                conditions: (self.condition_overflow == 0).then(|| {
                    if preset_condition {
                        effect.condition.iter().cloned().collect()
                    } else {
                        self.condition_stack.clone()
                    }
                }),
                fresh: false,
                copies_files_on_disk: false,
                git_worktree_write,
            });
        }
    }

    pub(crate) fn note_directory_placement(
        &mut self,
        slot: u32,
        entries: &[ResourceExpr],
        certain: bool,
    ) {
        let entries = entries
            .iter()
            .map(|entry| self.entry_named(entry).unwrap_or_else(|| entry.clone()))
            .collect();
        if let Some(write) = self
            .source_writes
            .last_mut()
            .filter(|write| write.effect == Some(slot))
        {
            write.placed_entries = Some(entries);
            write.directory_placement_certain = certain;
        }
    }

    pub(super) fn writes_into_directory(&self, slot: u32) -> bool {
        self.placed_entries(slot).is_some()
    }

    /// Whether the write is a directory placement in every alternative;
    /// `None` when it is not recorded as a placement.
    pub(super) fn directory_placement_certain(&self, slot: u32) -> Option<bool> {
        self.source_writes
            .iter()
            .rev()
            .find(|write| write.effect == Some(slot) && write.placed_entries.is_some())
            .map(|write| write.directory_placement_certain)
    }

    /// The entries the write in `slot` places into the directory it names,
    /// when it is such a placement; an empty list leaves them unknown.
    pub(super) fn placed_entries(&self, slot: u32) -> Option<&[ResourceExpr]> {
        self.source_writes
            .iter()
            .rev()
            .find(|write| write.effect == Some(slot) && write.placed_entries.is_some())
            .and_then(|write| write.placed_entries.as_deref())
    }

    /// Record the exact bytes a file holds after the write effect in `slot`.
    /// An append retains the initial file or a proven earlier write as its
    /// prefix. `spelled` says every byte written is literal text of
    /// the analyzed subject, which the effect records as
    /// `written_from_subject`.
    ///
    /// Each per-process alias reading of the written path holds the same
    /// bytes ([`Self::alias_reading_siblings`]).
    pub(crate) fn predict_written_content(
        &mut self,
        slot: u32,
        content: &[u8],
        append: bool,
        spelled: bool,
        may_alias: impl Fn(&ResourceExpr, &str) -> bool,
    ) {
        for slot in std::iter::once(slot).chain(self.alias_reading_siblings(slot)) {
            self.predict_written_content_at(slot, content, append, spelled, &may_alias);
        }
    }

    fn predict_written_content_at(
        &mut self,
        slot: u32,
        content: &[u8],
        append: bool,
        spelled: bool,
        may_alias: impl Fn(&ResourceExpr, &str) -> bool,
    ) {
        let bytes = content.len() as u64
            + NODE_BYTES
            + "written_content".len() as u64
            + u64::from(!append) * (NODE_BYTES + "written_file_complete".len() as u64);
        if !self.budget.try_charge_bytes(bytes) {
            self.note_saturated("max_analysis_bytes");
            return;
        }
        self.accounted_effect_bytes += bytes;
        let attributes = &mut self.effects[slot as usize].attributes;
        attributes.insert(
            "written_content".into(),
            AttrValue::String(
                std::str::from_utf8(content)
                    .expect("predicted shell output is UTF-8")
                    .to_owned(),
            ),
        );
        if !append {
            attributes.insert("written_content_complete".into(), AttrValue::Bool(true));
        }
        if spelled {
            attributes.insert("written_from_subject".into(), AttrValue::Bool(true));
        } else {
            attributes.remove("written_from_subject");
        }
        let Some(index) = self
            .source_writes
            .iter()
            .rposition(|write| write.effect == Some(slot))
        else {
            return;
        };
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = &self.source_writes[index].resource
        else {
            return;
        };
        if !self.sole_region_write(index, path, &may_alias) {
            return;
        }
        if append && self.source_identity_changed(path, index, &may_alias) {
            return;
        }
        let (mut bytes, mut subject_spans, copied_from) = if append {
            let write = &self.source_writes[index];
            let prior = self.source_writes[..index]
                .iter()
                .rev()
                .find(|prior| prior.reaches(path) || prior.may_alias(path, &may_alias));
            match prior {
                None => (Vec::new(), Vec::new(), Some(path.clone())),
                Some(prior)
                    if prior.resource == write.resource
                        && prior.conditions.as_ref().is_some_and(|conditions| {
                            write.conditions.as_ref() == Some(conditions)
                                || conditions
                                    .iter()
                                    .all(|condition| self.condition_is_held(condition))
                        })
                        && (prior.content.is_some() || prior.copied_from.is_some()) =>
                {
                    (
                        prior.content.clone().unwrap_or_default(),
                        prior.subject_spans.clone(),
                        prior.copied_from.clone(),
                    )
                }
                _ => return,
            }
        } else {
            (Vec::new(), Vec::new(), None)
        };
        let start = bytes.len();
        bytes.extend_from_slice(content);
        if spelled {
            record_subject_span(&mut subject_spans, start, bytes.len());
        }
        self.source_writes[index].content = Some(bytes);
        self.source_writes[index].subject_spans = subject_spans;
        self.source_writes[index].plain_content_write = true;
        self.source_writes[index].copied_from = copied_from;
        self.source_writes[index].copy_input = None;
        if !append {
            self.effects[slot as usize]
                .attributes
                .insert("written_file_complete".into(), AttrValue::Bool(true));
        }
    }

    /// Retain known JSON members without claiming complete file bytes.
    /// Symbolic file content needs the same ordering evidence as literal
    /// bytes, and an unmodeled filesystem operation can replace it.
    pub(crate) fn pid_file_mutations_are_known(&self) -> bool {
        self.boundaries.iter().all(|boundary| {
            boundary.reason == effinterp_proto::BoundaryReason::OBSERVATION_UNAVAILABLE
                || boundary
                    .domains
                    .iter()
                    .all(|domain| domain.0 != "filesystem")
        })
    }

    pub(crate) fn predict_written_pid(
        &mut self,
        slot: u32,
        launch: effinterp_proto::ExecutionNodeRef,
        newlines: usize,
    ) {
        if self.budget.try_charge_bytes(2 * NODE_BYTES) {
            self.has_written_background_pid = true;
            self.accounted_effect_bytes += 2 * NODE_BYTES;
            let attributes = &mut self.effects[slot as usize].attributes;
            attributes.insert(
                "written_background_pid".into(),
                AttrValue::Int(launch.0.into()),
            );
            if newlines != 0 {
                attributes.insert(
                    "written_background_pid_newlines".into(),
                    AttrValue::Int(newlines as i64),
                );
            }
        }
    }

    pub(crate) fn predict_written_json_fields(&mut self, slot: u32, fields: &str) {
        let bytes = (fields.len() + "written_json_fields".len()) as u64 + NODE_BYTES;
        if !self.budget.try_charge_bytes(bytes) {
            self.note_saturated("max_analysis_bytes");
            return;
        }
        self.accounted_effect_bytes += bytes;
        self.set_effect_string_attribute(slot as usize, "written_json_fields", fields);
    }

    /// Whether a transfer that preserves entries can copy file bytes from
    /// this name. An ordered earlier file write can establish a regular
    /// entry at a name the initial host showed absent.
    pub(crate) fn copy_source_is_regular_entry(&self, path: &str, source: &WrittenSource) -> bool {
        use effinterp_proto::{ObservationOutcome, PathKind};
        self.created_alias_path(path).is_none()
            && matches!(self.budget.observe_initial_path(path),
                ObservationOutcome::Path(fact)
                    if fact.kind == PathKind::File
                        || fact.kind == PathKind::Missing
                            && matches!(source, WrittenSource::Exact { .. }
                                | WrittenSource::Copied { file_copy: true, .. }))
    }

    /// Snapshot the input of a file transfer before it can change either name.
    /// Content readers follow the final link as the emitted read does; an
    /// entry-preserving transfer must instead establish a regular entry.
    pub(crate) fn file_copy_source(
        &self,
        path: String,
        require_regular_entry: bool,
        may_alias: impl Fn(&ResourceExpr, &str) -> bool,
    ) -> Option<(String, WrittenSource)> {
        if !self.is_host_realm() {
            return None;
        }
        let alias = self.created_alias_path(&path);
        if require_regular_entry && alias.is_some() {
            return None;
        }
        let mut path = match alias {
            None => path,
            Some((Some(target), _)) => target,
            // The links name nothing a reader can open (ELOOP).
            Some((None, _)) => return None,
        };
        if !require_regular_entry
            && path.starts_with('/')
            && self.budget.observations.is_some()
            && let effinterp_proto::ObservationOutcome::Path(fact) = self.budget.observe_path(&path)
            && let effinterp_proto::Fact::Known(target) = fact.followed
            && target.kind == effinterp_proto::Fact::Known(effinterp_proto::PathKind::File)
        {
            path = target.path;
        }
        let source = self.written_source(&path, may_alias);
        if require_regular_entry && !self.copy_source_is_regular_entry(&path, &source) {
            return None;
        }
        Some((path, source))
    }

    /// Retain the source state a copy read, before the destination was
    /// written, for each per-process alias reading of the destination
    /// ([`Self::alias_reading_siblings`]).
    pub(crate) fn predict_copied_content(
        &mut self,
        slot: u32,
        read: u32,
        source_path: String,
        source: WrittenSource,
        plain_copy: bool,
        may_alias: impl Fn(&ResourceExpr, &str) -> bool,
    ) {
        for sibling in self.alias_reading_siblings(slot) {
            self.predict_copied_content_at(
                sibling,
                read,
                source_path.clone(),
                source.clone(),
                plain_copy,
                &may_alias,
            );
        }
        self.predict_copied_content_at(slot, read, source_path, source, plain_copy, may_alias);
    }

    fn predict_copied_content_at(
        &mut self,
        slot: u32,
        read: u32,
        source_path: String,
        source: WrittenSource,
        plain_copy: bool,
        may_alias: impl Fn(&ResourceExpr, &str) -> bool,
    ) {
        let Some(index) = self
            .source_writes
            .iter()
            .rposition(|write| write.effect == Some(slot))
        else {
            return;
        };
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = &self.source_writes[index].resource
        else {
            return;
        };
        if !self.sole_region_write(index, path, &may_alias) {
            return;
        }
        let (source, condition) = match source {
            WrittenSource::Conditional { source, condition } => (*source, Some(condition)),
            source => (source, None),
        };
        let attribute = match &source {
            WrittenSource::Exact { bytes, .. } => std::str::from_utf8(bytes)
                .ok()
                .map(|content| ("written_content", content)),
            WrittenSource::JsonFields(fields) => Some(("written_json_fields", fields.as_str())),
            WrittenSource::Host if plain_copy => Some(("copied_source", source_path.as_str())),
            WrittenSource::Copied {
                path,
                file_copy: true,
            } if plain_copy => Some(("copied_source", path.as_str())),
            _ => None,
        };
        if let Some((name, content)) = attribute {
            let complete = plain_copy && condition.is_none() && name == "written_content";
            let bytes = (content.len() + name.len()) as u64
                + NODE_BYTES
                + u64::from(complete) * (NODE_BYTES + "written_file_complete".len() as u64);
            if !self.budget.try_charge_bytes(bytes) {
                self.note_saturated("max_analysis_bytes");
                return;
            }
            self.accounted_effect_bytes += bytes;
            if name == "copied_source" {
                self.effects[slot as usize]
                    .attributes
                    .insert(name.into(), AttrValue::String(content.to_owned()));
            } else {
                self.set_effect_string_attribute(slot as usize, name, content);
            }
            if complete {
                self.effects[slot as usize]
                    .attributes
                    .insert("written_file_complete".into(), AttrValue::Bool(true));
            }
            if plain_copy
                && condition.is_none()
                && matches!(&source, WrittenSource::Exact { bytes, subject_spans }
                    if matches!(subject_spans.as_slice(), [span] if span.start == 0 && span.end as usize == bytes.len()))
            {
                self.effects[slot as usize]
                    .attributes
                    .insert("written_from_subject".into(), AttrValue::Bool(true));
            }
        }
        let write = &mut self.source_writes[index];
        write.copy_input = attribute.is_some().then_some(read);
        write.plain_content_write = false;
        if let Some(condition) = condition
            && let Some(conditions) = &mut write.conditions
        {
            conditions.push(condition);
        }
        match source {
            WrittenSource::Host => write.copied_from = Some(source_path),
            WrittenSource::Copied { path, .. } => write.copied_from = Some(path),
            WrittenSource::Exact {
                bytes,
                subject_spans,
            } => {
                write.content = Some(bytes);
                write.subject_spans = subject_spans;
            }
            WrittenSource::Appended {
                prefix,
                bytes,
                subject_spans,
            } => {
                write.copied_from = Some(prefix);
                write.content = Some(bytes);
                write.subject_spans = subject_spans;
            }
            WrittenSource::JsonFields(_)
            | WrittenSource::BackgroundPid(..)
            | WrittenSource::Stale { .. }
            | WrittenSource::Ambiguous
            | WrittenSource::Conditional { .. } => {}
        }
    }

    /// Add bytes written later through the descriptor the write in `slot`
    /// opened. They extend its exact content only when no other mutation of
    /// the path came after it and the write happens under the same conditions.
    /// A `directory_alternative` may also carry the condition that picked
    /// this open's directory. Unknown bytes (`None`) leave the content unknown. The content stays
    /// `written_from_subject` only while every fragment is `spelled`.
    pub(crate) fn extend_written_content(
        &mut self,
        slot: u32,
        content: Option<&[u8]>,
        spelled: bool,
        directory_alternative: bool,
        may_alias: impl Fn(&ResourceExpr, &str) -> bool,
    ) {
        // The inserted fragment is distinct from the resulting file: an append
        // can have known bytes even when the pre-existing file is unobserved.
        let attributes = &mut self.effects[slot as usize].attributes;
        let fragment = attributes.remove("written_content");
        let marked = attributes.remove("written_from_subject").is_some();
        let complete = attributes.remove("written_file_complete");
        if let (Some(AttrValue::String(mut fragment)), Some(content)) = (fragment, content) {
            let bytes = fragment.len() as u64 + content.len() as u64 + NODE_BYTES;
            if self.budget.try_charge_bytes(bytes) {
                fragment.push_str(
                    std::str::from_utf8(content).expect("predicted shell output is UTF-8"),
                );
                self.accounted_effect_bytes += bytes;
                let attributes = &mut self.effects[slot as usize].attributes;
                attributes.insert("written_content".into(), AttrValue::String(fragment));
                if marked && spelled {
                    attributes.insert("written_from_subject".into(), AttrValue::Bool(true));
                }
            } else {
                self.note_saturated("max_analysis_bytes");
            }
        }
        let Some(index) = self
            .source_writes
            .iter()
            .rposition(|write| write.effect == Some(slot))
        else {
            return;
        };
        let write = &self.source_writes[index];
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = &write.resource
        else {
            return;
        };
        let current = self.condition_overflow == 0
            && write.conditions.as_ref().is_some_and(|conditions| {
                conditions == &self.condition_stack
                    || directory_alternative
                        && conditions
                            .split_last()
                            .is_some_and(|(_, prefix)| prefix == self.condition_stack.as_slice())
            });
        let later = self.source_writes[index + 1..]
            .iter()
            .any(|later| later.reaches(path) || later.may_alias(path, &may_alias));
        let hazard = self.source_hazards_at_current_stage().any(|hazard| {
            source_mutation_reaches(&hazard.resource, path) || may_alias(&hazard.resource, path)
        });
        let extended = match (&write.content, content) {
            (Some(bytes), Some(content)) if current && !later && !hazard => {
                Some([bytes.as_slice(), content].concat())
            }
            _ => None,
        };
        let write = &mut self.source_writes[index];
        match &extended {
            Some(extended) if spelled => record_subject_span(
                &mut write.subject_spans,
                write.content.as_ref().unwrap().len(),
                extended.len(),
            ),
            None => {
                write.subject_spans.clear();
                write.copied_from = None;
                write.copy_input = None;
            }
            _ => {}
        }
        let complete = complete.filter(|_| extended.is_some());
        write.content = extended;
        let attributes = &mut self.effects[slot as usize].attributes;
        if let Some(complete) = complete
            && attributes.contains_key("written_content")
        {
            attributes.insert("written_file_complete".into(), complete);
        }
    }

    /// Collect mutations and whether they change path identity before rollback.
    pub(crate) fn source_mutations_since(
        &self,
        checkpoint: &BuilderCheckpoint,
    ) -> Vec<SourceMutation> {
        self.source_writes[checkpoint.source_writes..]
            .iter()
            .map(|write| {
                (
                    write.resource.clone(),
                    write.changes_identity,
                    write.pipeline_stages.clone(),
                )
            })
            .collect()
    }

    /// Run `read` with the host mutations recorded from index `mark` on set
    /// aside, as a read completed at `mark` saw the files. Hazards stay in
    /// view: a concurrent write may still have reached that read. `read`
    /// records no mutation of its own.
    pub(crate) fn with_source_writes_before<T>(
        &mut self,
        mark: usize,
        read: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let later = self
            .source_writes
            .split_off(mark.min(self.source_writes.len()));
        let result = read(self);
        self.source_writes.extend(later);
        result
    }

    /// Record that the shell read `path` as code while it opened a
    /// command's redirections: at its redirection `redirection` for a
    /// here-string, beside all of them for a process substitution.
    pub(crate) fn note_script_read(&mut self, path: &str, redirection: Option<usize>) {
        self.script_reads.push((path.to_string(), redirection));
    }

    pub(crate) fn script_read_count(&self) -> usize {
        self.script_reads.len()
    }

    /// Record that `path`'s bytes were read as code.
    pub(crate) fn note_code_read(&mut self, path: &str) {
        self.code_reads.push(path.to_string());
    }

    pub(crate) fn code_read_count(&self) -> usize {
        self.code_reads.len()
    }

    /// Whether a host write recorded at an index in `writes` may reach a file
    /// read as code at an index in `reads`.
    pub(crate) fn code_reads_rewritten(
        &self,
        reads: std::ops::Range<usize>,
        writes: std::ops::Range<usize>,
        may_alias: impl Fn(&ResourceExpr, &str) -> bool,
    ) -> bool {
        let reads = reads.start.min(self.code_reads.len())..reads.end.min(self.code_reads.len());
        self.code_reads[reads]
            .iter()
            .any(|path| self.source_written_in(writes.clone(), path, &may_alias))
    }

    /// Mark the write in `slot` as a copy whose every source was a file on
    /// disk when it ran, so a later reader of what it wrote reads local bytes.
    pub(crate) fn note_copy_of_files_on_disk(&mut self, slot: u32) {
        if let Some(write) = self
            .source_writes
            .iter_mut()
            .rev()
            .find(|write| write.effect == Some(slot))
        {
            write.copies_files_on_disk = true;
        }
    }

    /// Whether the write in `slot` copies files on disk
    /// ([`PlanBuilder::note_copy_of_files_on_disk`]).
    pub(crate) fn copies_files_on_disk(&self, slot: u32) -> bool {
        self.source_writes
            .iter()
            .any(|write| write.effect == Some(slot) && write.copies_files_on_disk)
    }

    /// Mark the effect at `slot`, and the host write it recorded, as a create
    /// of a name no file held: a temporary name the tool generates
    /// (`mktemp`, Python's `tempfile`). The effect carries `fresh_name`, so
    /// a reader knows nothing that existed before the call lies at or below
    /// it.
    pub(crate) fn note_fresh_create(&mut self, slot: u32) {
        self.effects[slot as usize]
            .attributes
            .insert("fresh_name".into(), AttrValue::Bool(true));
        if let Some(write) = self
            .source_writes
            .iter_mut()
            .rev()
            .find(|write| write.effect == Some(slot))
        {
            write.fresh = true;
        }
    }

    /// Bash expands a command's redirection target words before the command
    /// runs, left to right; the walk expands them afterwards, recording the
    /// writes in `target_writes` by redirection index. A target write that
    /// reaches a file read as code since `reads_from` changed the bytes
    /// before that read, in an order the walk did not follow, so the read
    /// fails closed. A here-string's read follows only the targets before
    /// it; a process substitution's races every target.
    pub(crate) fn note_script_reads_rewritten(
        &mut self,
        reads_from: usize,
        target_writes: &[(usize, std::ops::Range<usize>)],
        may_alias: impl Fn(&ResourceExpr, &str) -> bool,
    ) {
        if self.script_reads[reads_from.min(self.script_reads.len())..]
            .iter()
            .any(|(path, redirection)| {
                target_writes
                    .iter()
                    .filter(|(index, _)| redirection.is_none_or(|read_at| *index < read_at))
                    .any(|(_, range)| self.source_written_in(range.clone(), path, &may_alias))
            })
        {
            self.note_unpinned_source();
        }
    }

    /// Models run before the shell walk opens their redirects. A pre-command
    /// redirect that can change a copied input invalidates the bytes the
    /// model predicted, not the write effect itself.
    pub(crate) fn discard_copies_rewritten_by_redirects(
        &mut self,
        writes_from: usize,
        redirections: &[crate::flow::Redirection],
        target_writes: &[(usize, std::ops::Range<usize>)],
        may_alias: impl Fn(&ResourceExpr, &str) -> bool,
    ) {
        if redirections.is_empty() && target_writes.is_empty() {
            return;
        }
        let invalidated = self
            .source_writes
            .iter()
            .enumerate()
            .skip(writes_from)
            .filter_map(|(index, write)| {
                let slot = write.effect?;
                let ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } = self.effect_resource(write.copy_input? as usize)?
                else {
                    return None;
                };
                (redirections
                    .iter()
                    .flat_map(|flow| flow.writes(self))
                    .any(|slot| {
                        self.effect_resource(slot as usize)
                            .is_some_and(|resource| may_alias(resource, path))
                    })
                    || target_writes.iter().any(|(_, writes)| {
                        self.source_written_in(writes.clone(), path, &may_alias)
                    }))
                .then_some((index, slot))
            })
            .collect::<Vec<_>>();
        for (index, slot) in invalidated {
            let write = &mut self.source_writes[index];
            write.content = None;
            write.subject_spans.clear();
            write.copied_from = None;
            write.copy_input = None;
            let attributes = &mut self.effects[slot as usize].attributes;
            for name in [
                "copied_source",
                "written_content",
                "written_file_complete",
                "written_from_subject",
                "written_json_fields",
            ] {
                attributes.remove(name);
            }
        }
    }

    /// How many host file mutations have been recorded.
    pub(crate) fn source_write_count(&self) -> usize {
        self.source_writes.len()
    }

    /// Whether a host file mutation recorded at an index in `range` may reach
    /// the file at `path`: a capture of the file taken at `range.start` no
    /// longer holds the bytes a read after `range.end` would see.
    pub(crate) fn source_written_in(
        &self,
        range: std::ops::Range<usize>,
        path: &str,
        may_alias: impl Fn(&ResourceExpr, &str) -> bool,
    ) -> bool {
        let named = self.entry_named_path(path);
        let path = named.as_deref().unwrap_or(path);
        self.source_writes
            .iter()
            .enumerate()
            .take(range.end)
            .skip(range.start)
            .filter(|(_, write)| !write.fresh)
            .any(|(index, write)| {
                write.reaches(path)
                    || write.may_alias(path, &may_alias)
                    || self.source_mutation_redirected(&write.resource, index, &may_alias)
            })
    }
}

fn record_subject_span(spans: &mut Vec<ByteSpan>, start: usize, end: usize) {
    let (Ok(start), Ok(end)) = (start.try_into(), end.try_into()) else {
        return;
    };
    if start < end {
        if let Some(last) = spans.last_mut().filter(|last| last.end == start) {
            last.end = end;
        } else {
            spans.push(ByteSpan { start, end });
        }
    }
}

/// Whether a mutation of `written` can change the file at `path`: the file
/// itself or a directory containing it.
fn written_path_reaches(written: &str, path: &str) -> bool {
    let platform = crate::paths::path_platform(Some(path));
    let written = effinterp_proto::path_comparison_text(written, platform);
    let path = effinterp_proto::path_comparison_text(path, platform);
    path.strip_prefix(written.as_ref())
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/') || written.ends_with('/'))
}

/// The same source file spelling, including case and separator aliases on Windows.
fn same_written_path(written: &str, path: &str) -> bool {
    let platform = crate::paths::path_platform(Some(path));
    effinterp_proto::path_comparison_text(written, platform)
        == effinterp_proto::path_comparison_text(path, platform)
}

/// Unknown targets may alias any source; retain disjointness supplied by typed
/// paths, finite alternatives, and filesystem patterns in reviewed models.
fn source_mutation_reaches(resource: &ResourceExpr, path: &str) -> bool {
    // A bound shell path has an opaque expansion identity and is compared
    // only with another bound shell path, never with a concrete candidate.
    if resource.is_bound_shell_path() {
        return false;
    }
    match resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path: written },
        } => written_path_reaches(written, path),
        ResourceExpr::Concrete { .. } => false,
        ResourceExpr::Union { alternatives } => alternatives
            .iter()
            .any(|resource| source_mutation_reaches(resource, path)),
        ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
        } => {
            let mut ancestor = path;
            loop {
                if effinterp_proto::glob_match(glob, ancestor).unwrap_or(true) {
                    return true;
                }
                let Some((parent, _)) = ancestor.rsplit_once('/') else {
                    return false;
                };
                if parent.is_empty() {
                    if ancestor == "/" {
                        return false;
                    }
                    ancestor = "/";
                } else {
                    ancestor = parent;
                }
            }
        }
        // A resolver's relative selection and a cwd-relative resource share
        // the invocation cwd even when its absolute value was not supplied.
        ResourceExpr::Join { parts } if !path.starts_with('/') => {
            let mut parts = parts.as_slice();
            if matches!(parts.first(), Some(ResourceExpr::Parameter { name }) if name == "cwd") {
                parts = &parts[1..];
            }
            let Some(parts) = parts
                .iter()
                .map(|part| match part {
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path },
                    } => Some(path.as_str()),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()
            else {
                return true;
            };
            written_path_reaches(&crate::paths::normalize_path(&parts.join("/")), path)
        }
        ResourceExpr::Join { parts } => {
            // A symbolic prefix cannot erase a fixed, traversal-free suffix.
            // Check directory ancestors too: mutations may replace a whole tree.
            let suffix = parts
                .iter()
                .rev()
                .take_while(|part| {
                    matches!(
                        part,
                        ResourceExpr::Literal { .. }
                            | ResourceExpr::Concrete {
                                identity: ResourceIdentity::FsPath { .. }
                            }
                    )
                })
                .collect::<Vec<_>>();
            let mut tail = String::new();
            for part in suffix.into_iter().rev() {
                match part {
                    ResourceExpr::Literal { value } => tail.push_str(value),
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path },
                    } => {
                        if !tail.ends_with('/') && !path.starts_with('/') {
                            tail.push('/');
                        }
                        tail.push_str(path);
                    }
                    _ => unreachable!(),
                }
            }
            if tail.is_empty() || tail.split('/').any(|part| matches!(part, "." | "..")) {
                return true;
            }
            let mut ancestor = path;
            loop {
                if ancestor.ends_with(tail.trim_end_matches('/')) {
                    return true;
                }
                let Some((parent, _)) = ancestor.rsplit_once('/') else {
                    return false;
                };
                if parent.is_empty() {
                    if ancestor == "/" {
                        return false;
                    }
                    ancestor = "/";
                } else {
                    ancestor = parent;
                }
            }
        }
        _ => true,
    }
}
