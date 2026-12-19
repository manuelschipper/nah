use effinterp_proto::{
    AttrValue, ByteSpan, Condition, Effect, ProvenanceKind, ProvenanceRef, ResourceExpr,
    ResourceIdentity,
};

use super::{
    record_subject_span, same_written_path, source_mutation_reaches, written_path_reaches,
};
use crate::builder::PlanBuilder;

/// The plan a reading of host paths was answered against: the conditions
/// in force and how many effects and source writes the plan held then
/// (`PlanBuilder::plan_reads_as_at`).
pub(crate) struct PlanReadingMark {
    conditions: Vec<Condition>,
    read_conditions: Vec<Condition>,
    effects: usize,
    source_writes: usize,
}

/// What a source read at a host path sees after earlier mutations.
#[derive(Clone)]
pub(crate) enum WrittenSource {
    /// No earlier mutation reaches the path; the host file is authoritative.
    Host,
    /// Every path to this read passes the write that produced these bytes.
    Exact {
        bytes: Vec<u8>,
        subject_spans: Vec<ByteSpan>,
    },
    Appended {
        prefix: String,
        bytes: Vec<u8>,
        subject_spans: Vec<ByteSpan>,
    },
    /// Known top-level JSON members, with the remaining members unobserved.
    JsonFields(String),
    /// A copy retained the initial bytes at this host path. A verbatim file
    /// copy can also establish a regular entry at a previously absent name.
    Copied {
        path: String,
        file_copy: bool,
    },
    BackgroundPid(effinterp_proto::ExecutionNodeRef, usize),
    /// Known bytes on the paths where a conditional write ran. Other paths
    /// still need a boundary rather than a claim about the host's old bytes.
    Conditional {
        source: Box<WrittenSource>,
        condition: Condition,
    },
    /// A mutation may have replaced the file with bytes the walk cannot name.
    Stale {
        /// The exact path spelling the last ordered write named, or None when
        /// a containing directory or unknown alias may have reached the file.
        named_path: Option<String>,
        /// That write runs on every path to this read: it is not conditional.
        held: bool,
    },
    /// Concurrent or widened mutations prevent qualifying the source bytes.
    Ambiguous,
}

impl PlanBuilder {
    /// Whether this call has recorded a write with this filename.
    pub(crate) fn wrote_source_named(&self, name: &str) -> bool {
        self.source_writes.iter().any(|write| {
            matches!(&write.resource,
                ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } }
                    if path.rsplit('/').next() == Some(name))
        })
    }

    /// The last ordered write can supply a complete shell script even if its
    /// filename is known only through the expansion that selected it.
    pub(crate) fn written_bound_shell_source(
        &self,
        path: &ResourceExpr,
    ) -> Option<(&str, super::super::SourceAuthorship)> {
        if !path.is_bound_shell_path() || !self.is_host_realm() {
            return None;
        }
        let write = self.source_writes.last()?;
        if write.resource.bound_shell_path_text(self.path_platform())
            != path.bound_shell_path_text(self.path_platform())
            || write.pipeline_stages != self.pipeline_stages
            || !self.conditions_held(write.conditions.as_deref()?)
            || self
                .source_hazards_at_current_stage()
                .any(|hazard| hazard.background)
        {
            return None;
        }
        let effect = self.effects.get(write.effect? as usize)?;
        if effect.operation.as_str() != "filesystem.write"
            || effect.attributes.get("written_content_complete") != Some(&AttrValue::Bool(true))
        {
            return None;
        }
        let AttrValue::String(source) = effect.attributes.get("written_content")? else {
            return None;
        };
        if source.len() as u64 > self.limits.max_source_bytes || source.contains('\0') {
            return None;
        }
        let authored =
            effect.attributes.get("written_from_subject") == Some(&AttrValue::Bool(true));
        Some((source, authored.into()))
    }

    /// Direct writes invalidate basename-only executable models. A possible
    /// alias alone is insufficient evidence to replace a known command model.
    /// A Windows host (`ignore_case`) names a file without regard to case, so
    /// a write of `git.exe` is the file a launch of `GIT.EXE` runs.
    pub(crate) fn executable_was_written(
        &self,
        resource: &ResourceExpr,
        ignore_case: bool,
    ) -> bool {
        let same = |written: &ResourceExpr, launched: &ResourceExpr| {
            written == launched
                || ignore_case
                    && matches!(
                        (written, launched),
                        (
                            ResourceExpr::Concrete {
                                identity: ResourceIdentity::FsPath { path: written },
                            },
                            ResourceExpr::Concrete {
                                identity: ResourceIdentity::FsPath { path: launched },
                            },
                        ) if effinterp_proto::path_comparison_text(
                            written,
                            effinterp_proto::PathPlatform::Windows,
                        ) == effinterp_proto::path_comparison_text(
                            launched,
                            effinterp_proto::PathPlatform::Windows,
                        )
                    )
        };
        let named = self.entry_named(resource);
        self.is_host_realm()
            && self.source_writes.iter().any(|write| {
                same(&write.resource, resource)
                    || named
                        .as_ref()
                        .is_some_and(|named| same(&write.resource, named))
            })
    }

    /// Bytes a startup file may contain when a conditional write or an unknown
    /// prefix prevents an exact source read. The caller keeps that boundary.
    pub(crate) fn written_source_fragments(&self, path: &str) -> Vec<String> {
        let named = self.entry_named_path(path);
        let path = named.as_deref().unwrap_or(path);
        let mut fragments = Vec::new();
        let mut sources = Vec::new();
        let retain = |prefix: &str,
                      fragments: &[(&str, bool)],
                      include_conditional: bool,
                      sources: &mut Vec<String>| {
            let selected = fragments
                .iter()
                .rev()
                .filter(|(_, definite)| *definite || include_conditional)
                .map(|(part, _)| *part);
            let bytes = prefix.len() + selected.clone().map(str::len).sum::<usize>();
            if self.budget.try_charge_bytes(bytes as u64) {
                let source = std::iter::once(prefix).chain(selected).collect();
                if !sources.contains(&source) {
                    sources.push(source);
                }
            }
        };
        for write in self
            .source_writes
            .iter()
            .rev()
            .filter(|write| write.reaches(path))
        {
            if !self.budget.try_charge_steps(1)
                || !matches!(&write.resource, ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path: written } } if same_written_path(written, path))
            {
                break;
            }
            let definite = self.condition_overflow == 0
                && write.conditions.as_ref().is_some_and(|conditions| {
                    conditions
                        .iter()
                        .all(|condition| self.condition_is_held(condition))
                });
            let attributes = write
                .effect
                .map(|effect| &self.effects[effect as usize].attributes);
            let content = write
                .content
                .as_deref()
                .filter(|_| write.copied_from.is_none())
                .and_then(|content| std::str::from_utf8(content).ok())
                .or_else(|| {
                    let attributes = attributes?;
                    match (
                        attributes.get("truncate"),
                        attributes.get("written_content"),
                    ) {
                        (Some(AttrValue::Bool(true)), Some(AttrValue::String(source))) => {
                            Some(source.as_str())
                        }
                        _ => None,
                    }
                });
            if let Some(content) = content {
                retain(content, &fragments, true, &mut sources);
                if fragments.iter().any(|(_, definite)| !definite) {
                    retain(content, &fragments, false, &mut sources);
                }
                // A conditional replacement can be skipped. A held overwrite
                // ends the history; older bytes cannot reach this read.
                if definite {
                    fragments.clear();
                    break;
                }
                continue;
            }
            let Some(attributes) = attributes else { break };
            match (attributes.get("append"), attributes.get("written_content")) {
                (Some(AttrValue::Bool(true)), Some(AttrValue::String(source))) => {
                    fragments.push((source.as_str(), definite))
                }
                _ if !definite => continue,
                _ => break,
            }
        }
        if !fragments.is_empty() {
            retain("", &fragments, true, &mut sources);
            if fragments.iter().any(|(_, definite)| !definite) {
                retain("", &fragments, false, &mut sources);
            }
        }
        sources
    }

    /// A source read uses host bytes only where no earlier mutation can reach it.
    /// An unordered write that may reach the path makes the source ambiguous.
    pub(crate) fn written_source(
        &self,
        path: &str,
        may_alias: impl Fn(&ResourceExpr, &str) -> bool,
    ) -> WrittenSource {
        self.written_source_for(path, may_alias, None, false)
    }

    /// Structured dumps can answer a lookup in their own format. Other
    /// readers still require the actual bytes the file would contain.
    pub(crate) fn written_data_source(
        &self,
        path: &str,
        may_alias: impl Fn(&ResourceExpr, &str) -> bool,
        format: &str,
    ) -> WrittenSource {
        self.written_source_for(path, may_alias, Some(format), false)
    }

    /// Whether an earlier write reaching `path` put bytes there that it does
    /// not state, such as a download or a container writing through a host
    /// mount. A move, a delete, a create such as `touch`'s, and a copy of a
    /// named file state what the path holds or that it is gone.
    pub(crate) fn unstated_bytes_written_at(
        &self,
        path: &str,
        may_alias: impl Fn(&ResourceExpr, &str) -> bool,
    ) -> bool {
        self.unstated_bytes_written_by(path, may_alias, |_| true)
    }

    /// Whether an earlier step of the call, not the current invocation
    /// itself, put bytes at `path` that it does not state, such as a
    /// download. A program's own outputs (`ninja`'s, `npm install`'s) are
    /// written after it reads the control file it is judged by.
    pub(crate) fn unstated_bytes_written_before_invocation(
        &self,
        path: &str,
        may_alias: impl Fn(&ResourceExpr, &str) -> bool,
    ) -> bool {
        let current = self.current_execution();
        self.unstated_bytes_written_by(path, may_alias, |execution| {
            !self.execution_is_within(current, execution)
        })
    }

    fn unstated_bytes_written_by(
        &self,
        path: &str,
        may_alias: impl Fn(&ResourceExpr, &str) -> bool,
        writer: impl Fn(effinterp_proto::ExecutionNodeRef) -> bool,
    ) -> bool {
        self.is_host_realm()
            && self.source_writes.iter().any(|write| {
                write.content.is_none()
                    && write.copied_from.is_none()
                    && !write.fresh
                    && write.effect.is_some_and(|slot| {
                        let effect = &self.effects[slot as usize];
                        effect.operation.as_str() == "filesystem.write" && writer(effect.execution)
                    })
                    && (write.reaches(path) || write.may_alias(path, &may_alias))
            })
    }

    /// A PATH candidate's entry is compared lexically with ordinary writes.
    /// Directory placements also need the host's proof that the new entries
    /// cannot alias the candidate.
    pub(crate) fn written_executable_source(
        &self,
        path: &str,
        may_alias: impl Fn(&ResourceExpr, &str) -> bool,
    ) -> WrittenSource {
        self.written_source_for(path, may_alias, None, true)
    }

    fn written_source_for(
        &self,
        path: &str,
        may_alias: impl Fn(&ResourceExpr, &str) -> bool,
        format: Option<&str>,
        executable_lookup: bool,
    ) -> WrittenSource {
        if !self.is_host_realm() {
            return WrittenSource::Host;
        }
        // Writes are recorded under the names their effects carry.
        let named = self.entry_named_path(path);
        let path = named.as_deref().unwrap_or(path);
        let source_may_alias =
            |resource: &ResourceExpr, path: &str| !executable_lookup && may_alias(resource, path);
        if self.source_hazards_at_current_stage().any(|hazard| {
            source_mutation_reaches(&hazard.resource, path)
                || source_may_alias(&hazard.resource, path)
                || (!hazard.changes_identity
                    && self.source_mutation_redirected(
                        &hazard.resource,
                        self.source_writes.len(),
                        &source_may_alias,
                    ))
        }) {
            return WrittenSource::Ambiguous;
        }
        let Some((index, write)) =
            self.source_writes
                .iter()
                .enumerate()
                .rev()
                .find(|(index, write)| {
                    if write.conditions.as_ref().is_some_and(|conditions| {
                        conditions
                            .iter()
                            .any(|condition| self.condition_is_excluded(condition))
                    }) {
                        return false;
                    }
                    // Creating or moving an entry changes the name itself.
                    // Its previous final link cannot redirect that change
                    // into the source being read. The move's paired source
                    // deletion changes the entry for the same reason.
                    let changes_entry = self.source_write_changes_entry(write);
                    let redirects_content = |resource: &ResourceExpr| {
                        !changes_entry
                            && self.source_mutation_redirected(resource, *index, &source_may_alias)
                    };
                    let reaches = if let Some(entries) = &write.placed_entries
                        && !entries.is_empty()
                    {
                        entries.iter().any(|entry| {
                            source_mutation_reaches(entry, path)
                                || may_alias(entry, path)
                                || redirects_content(entry)
                        })
                    } else {
                        write.reaches(path)
                            // Creating a link changes its entry, not the bytes
                            // of the target that a later open follows.
                            || !changes_entry && write.may_alias(path, &source_may_alias)
                            || redirects_content(&write.resource)
                    };
                    reaches && !self.write_made_only_where_current_use_never_runs(write)
                })
        else {
            return WrittenSource::Host;
        };
        if !self.source_write_changes_entry(write)
            && self.source_mutation_redirected(&write.resource, index, &source_may_alias)
            && !matches!(&write.resource, ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path: written } } if same_written_path(written, path))
        {
            return WrittenSource::Stale {
                named_path: None,
                held: false,
            };
        }
        let fields = write.effect.and_then(|slot| {
            let attributes = &self.effects[slot as usize].attributes;
            let key = if let Some(format) = format {
                if !matches!(attributes.get("python_dump_format"), Some(AttrValue::String(value)) if value == format) {
                    return None;
                }
                "written_data_document"
            } else {
                "written_json_fields"
            };
            match attributes.get(key) {
                Some(AttrValue::String(fields)) => Some(fields),
                _ => None,
            }
        });
        let stated_content = write.effect.and_then(|slot| {
            let attributes = &self.effects[slot as usize].attributes;
            match (
                attributes.get("truncate"),
                attributes.get("written_content"),
            ) {
                (Some(AttrValue::Bool(true)), Some(AttrValue::String(content))) => Some((
                    content,
                    attributes.get("written_from_subject") == Some(&AttrValue::Bool(true)),
                )),
                _ => None,
            }
        });
        let pid = write.effect.and_then(|slot| {
            let attributes = &self.effects[slot as usize].attributes;
            let AttrValue::Int(launch) = attributes.get("written_background_pid")? else {
                return None;
            };
            Some(WrittenSource::BackgroundPid(
                effinterp_proto::ExecutionNodeRef(u32::try_from(*launch).ok()?),
                match attributes.get("written_background_pid_newlines") {
                    Some(AttrValue::Int(newlines)) => usize::try_from(*newlines).ok()?,
                    _ => 0,
                },
            ))
        });
        match (&write.content, &write.copied_from, &write.conditions) {
            (content, copied, Some(conditions))
                if (content.is_some()
                    || copied.is_some()
                    || fields.is_some()
                    || stated_content.is_some()
                    || pid.is_some())
                    && matches!(&write.resource, ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path: written } } if same_written_path(written, path))
                    && self.condition_overflow == 0 =>
            {
                let source = if let (Some(bytes), Some(prefix)) = (content, copied) {
                    WrittenSource::Appended {
                        prefix: prefix.clone(),
                        bytes: bytes.clone(),
                        subject_spans: write.subject_spans.clone(),
                    }
                } else if let Some(bytes) = content {
                    WrittenSource::Exact {
                        bytes: bytes.clone(),
                        subject_spans: write.subject_spans.clone(),
                    }
                } else if let Some((content, written_from_subject)) = stated_content {
                    let mut subject_spans = Vec::new();
                    if written_from_subject {
                        record_subject_span(&mut subject_spans, 0, content.len());
                    }
                    WrittenSource::Exact {
                        bytes: content.as_bytes().to_vec(),
                        subject_spans,
                    }
                } else if let Some(pid) = pid {
                    pid
                } else if let Some(copied) = copied {
                    WrittenSource::Copied {
                        path: copied.clone(),
                        file_copy: write.effect.is_some_and(|slot| {
                            self.effects[slot as usize]
                                .attributes
                                .contains_key("copied_source")
                        }),
                    }
                } else {
                    WrittenSource::JsonFields(fields.expect("JSON members retained").clone())
                };
                if conditions
                    .iter()
                    .all(|condition| self.condition_is_held(condition))
                {
                    source
                } else if let Some(condition) = Condition::compose(conditions.iter())
                    && !condition.is_widened()
                    && matches!(source, WrittenSource::Exact { .. })
                {
                    WrittenSource::Conditional {
                        source: Box::new(source),
                        condition,
                    }
                } else {
                    WrittenSource::Ambiguous
                }
            }
            (Some(_), _, _) | (_, Some(_), _) if matches!(&write.resource, ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path: written } } if same_written_path(written, path)) => {
                WrittenSource::Ambiguous
            }
            _ => WrittenSource::Stale {
                named_path: match &write.resource {
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path: written },
                    } if same_written_path(written, path)
                        && write.effect.is_some_and(|slot| {
                            self.effects[slot as usize].operation.as_str() == "filesystem.write"
                        }) =>
                    {
                        Some(written.clone())
                    }
                    _ => None,
                },
                held: write
                    .conditions
                    .as_ref()
                    .is_some_and(|conditions| self.conditions_held(conditions)),
            },
        }
    }

    /// Whether a journaled mutation changes its entry instead of following a
    /// final link to content. Move models pair the vacated source deletion to
    /// the landing write, so both have move semantics even though ordinary
    /// deletes and writes still need alias observation.
    fn source_write_changes_entry(&self, write: &super::SourceWrite) -> bool {
        write.changes_identity
            || write.effect.is_some_and(|slot| {
                let operation = self.effects[slot as usize].operation.as_str();
                self.transfer_bindings.iter().any(|binding| {
                    operation == "filesystem.delete" && binding.source == slot
                        || operation == "filesystem.write"
                            && binding.destination == slot
                            && self.effects[binding.source as usize].operation.as_str()
                                == "filesystem.delete"
                })
            })
    }

    /// Earlier known versions remain possible when the latest write did not
    /// run. Keep the skipped-write conditions so reads inside each version
    /// observe that version rather than a mutually exclusive later write.
    pub(crate) fn earlier_written_sources(
        &self,
        path: &str,
        may_alias: impl Fn(&ResourceExpr, &str) -> bool,
    ) -> Vec<(Vec<u8>, Vec<ByteSpan>, Condition)> {
        let named = self.entry_named_path(path);
        let path = named.as_deref().unwrap_or(path);
        let mut skipped = Vec::new();
        let mut versions = Vec::new();
        for write in self.source_writes.iter().rev().filter(|write| {
            (write.reaches(path)
                || !self.source_write_changes_entry(write) && write.may_alias(path, &may_alias))
                && !write.conditions.as_ref().is_some_and(|conditions| {
                    conditions
                        .iter()
                        .any(|condition| self.condition_is_excluded(condition))
                })
                && !self.write_made_only_where_current_use_never_runs(write)
        }) {
            let Some(conditions) = &write.conditions else {
                break;
            };
            if !skipped.is_empty()
                && matches!(&write.resource, ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path: written } } if same_written_path(written, path))
                && let Some(condition) = Condition::compose(conditions.iter().chain(&skipped))
                && !condition.is_widened()
                && !Self::source_condition_conflicts(&condition)
            {
                let stated = write.effect.and_then(|slot| {
                    let attributes = &self.effects[slot as usize].attributes;
                    (attributes.get("truncate") == Some(&AttrValue::Bool(true)))
                        .then(|| attributes.get("written_content"))
                        .flatten()
                        .and_then(|content| match content {
                            AttrValue::String(content) => Some((
                                content.as_bytes(),
                                attributes.get("written_from_subject")
                                    == Some(&AttrValue::Bool(true)),
                            )),
                            _ => None,
                        })
                });
                if let Some(bytes) = write
                    .content
                    .as_deref()
                    .filter(|_| write.copied_from.is_none())
                {
                    versions.push((bytes.to_vec(), write.subject_spans.clone(), condition));
                } else if let Some((bytes, written_from_subject)) = stated {
                    let mut subject_spans = Vec::new();
                    if written_from_subject {
                        record_subject_span(&mut subject_spans, 0, bytes.len());
                    }
                    versions.push((bytes.to_vec(), subject_spans, condition));
                }
            }
            if conditions
                .iter()
                .all(|condition| self.condition_is_held(condition))
            {
                break;
            }
            let Some(condition) = Condition::compose(conditions.iter()) else {
                break;
            };
            skipped.push(Self::negate_source_condition(&condition));
        }
        versions
    }

    fn negate_source_condition(condition: &Condition) -> Condition {
        match condition {
            Condition::Atom { atom }
                if atom.exhaustive
                    && atom.arms as usize <= effinterp_proto::MAX_CONDITION_NODES =>
            {
                let alternatives = (0..atom.arms)
                    .filter(|arm| *arm != atom.arm)
                    .map(|arm| {
                        let mut atom = atom.clone();
                        atom.arm = arm;
                        atom.polarity = atom.polarity.map(|positive| !positive);
                        Condition::atom(atom)
                    })
                    .collect::<Vec<_>>();
                Condition::disjoin(alternatives.iter()).unwrap_or(Condition::Widened)
            }
            Condition::All { conditions } => Condition::disjoin(
                conditions
                    .iter()
                    .map(Self::negate_source_condition)
                    .collect::<Vec<_>>()
                    .iter(),
            )
            .unwrap_or(Condition::Widened),
            Condition::Any { conditions } => Condition::compose(
                conditions
                    .iter()
                    .map(Self::negate_source_condition)
                    .collect::<Vec<_>>()
                    .iter(),
            )
            .unwrap_or(Condition::Widened),
            _ => Condition::Widened,
        }
    }

    fn source_condition_conflicts(condition: &Condition) -> bool {
        fn conjuncts<'a>(
            condition: &'a Condition,
            atoms: &mut Vec<&'a effinterp_proto::ConditionAtom>,
        ) {
            match condition {
                Condition::Atom { atom } => atoms.push(atom),
                Condition::All { conditions } => conditions
                    .iter()
                    .for_each(|condition| conjuncts(condition, atoms)),
                _ => {}
            }
        }
        let mut atoms = Vec::new();
        conjuncts(condition, &mut atoms);
        atoms.iter().enumerate().any(|(index, atom)| {
            atoms[..index]
                .iter()
                .any(|other| other.origin == atom.origin && other.arm != atom.arm)
        }) || match condition {
            Condition::All { conditions } => {
                conditions.iter().any(Self::source_condition_conflicts)
            }
            Condition::Any { conditions } => {
                conditions.iter().all(Self::source_condition_conflicts)
            }
            _ => false,
        }
    }

    /// Whether the command that made `write` succeeded only where the
    /// command modeled now never runs: this one is on the `||` side of a
    /// list whose left side ends with that one
    /// ([`PlanBuilder::current_use_runs_only_after_failure_of`]), so the
    /// write never happened when this one runs.
    fn write_made_only_where_current_use_never_runs(&self, write: &super::SourceWrite) -> bool {
        write
            .effect
            .is_some_and(|slot| self.current_use_runs_only_after_failure_of(slot as usize))
    }

    /// The plan a reading taken now is answered against; `None` past the
    /// condition budget, where the conditions in force are not all known.
    pub(crate) fn plan_reading_mark(&self) -> Option<PlanReadingMark> {
        (self.condition_overflow == 0).then(|| PlanReadingMark {
            conditions: self.condition_stack.clone(),
            read_conditions: self.source_read_conditions.clone(),
            effects: self.effects.len(),
            source_writes: self.source_writes.len(),
        })
    }

    /// Whether every question about earlier writes and mode changes is
    /// answered here as it was at `mark`: at most one condition in force
    /// differs, the condition of an alternative the current conditions
    /// exclude, as a sibling arm of the same choice is, whose choices no
    /// effect or source write before the mark names; and every effect and
    /// source write recorded since runs only in an alternative the current
    /// conditions exclude. The alternatives of a working-directory choice
    /// read one plan this way (`exec::SharedPathSearch`).
    pub(crate) fn plan_reads_as_at(&self, mark: &PlanReadingMark) -> bool {
        fn origins<'a>(
            condition: &'a Condition,
            found: &mut Vec<&'a effinterp_proto::ConditionOrigin>,
        ) {
            match condition {
                Condition::Atom { atom } => found.push(&atom.origin),
                Condition::All { conditions } | Condition::Any { conditions } => conditions
                    .iter()
                    .for_each(|condition| origins(condition, found)),
                Condition::Widened => {}
            }
        }
        if self.condition_overflow > 0
            || self.source_read_conditions != mark.read_conditions
            || self.condition_stack.len() != mark.conditions.len()
            || self.effects.len() < mark.effects
            || self.source_writes.len() < mark.source_writes
        {
            return false;
        }
        let mut differing = self
            .condition_stack
            .iter()
            .zip(&mark.conditions)
            .filter(|(now, then)| now != then);
        match (differing.next(), differing.next()) {
            (None, _) => {}
            (Some((now, then)), None) if self.condition_is_excluded(then) => {
                let mut chosen = Vec::new();
                origins(now, &mut chosen);
                origins(then, &mut chosen);
                let names_choice = |condition: &Condition| {
                    let mut named = Vec::new();
                    origins(condition, &mut named);
                    named.iter().any(|origin| chosen.contains(origin))
                };
                if self.effects[..mark.effects]
                    .iter()
                    .filter_map(|effect| effect.condition.as_ref())
                    .any(names_choice)
                    || self.source_writes[..mark.source_writes]
                        .iter()
                        .flat_map(|write| write.conditions.iter().flatten())
                        .any(names_choice)
                {
                    return false;
                }
            }
            _ => return false,
        }
        self.effects[mark.effects..].iter().all(|effect| {
            effect
                .condition
                .as_ref()
                .is_some_and(|condition| self.condition_is_excluded(condition))
        }) && self.source_writes[mark.source_writes..]
            .iter()
            .all(|write| {
                write.conditions.as_ref().is_some_and(|conditions| {
                    conditions
                        .iter()
                        .any(|condition| self.condition_is_excluded(condition))
                })
            })
    }

    /// Whether the walk now runs in an arm that excludes `required`, so a
    /// write made under it never happened. A script a model launched may
    /// stand for several runs, each free to take another arm, and a write
    /// one run made stands for the next, so there nothing is excluded
    /// ([`PlanBuilder::launched_by_model`]).
    fn condition_is_excluded(&self, required: &Condition) -> bool {
        if self.launched_by_model(self.current_execution()) {
            return false;
        }
        let negated = Self::negate_source_condition(required);
        self.condition_is_held(&negated)
            || match required {
                Condition::All { conditions } => conditions
                    .iter()
                    .any(|condition| self.condition_is_excluded(condition)),
                Condition::Any { conditions } => conditions
                    .iter()
                    .all(|condition| self.condition_is_excluded(condition)),
                _ => false,
            }
    }

    /// A chmod or mode-carrying write after the last identity change. Only a
    /// plain content write can retain the host's initial mode or create a
    /// missing file without execute bits. Copies and broad chmod selections
    /// cannot establish non-executability from the host's earlier absence.
    pub(crate) fn written_executable_mode(
        &self,
        path: &str,
        proof: &mut Vec<ProvenanceRef>,
    ) -> Option<Option<bool>> {
        let named = self.entry_named_path(path);
        let path = named.as_deref().unwrap_or(path);
        fn reaches_resource(
            builder: &PlanBuilder,
            resource: &ResourceExpr,
            recursive: bool,
            path: &str,
        ) -> bool {
            match resource {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path: target },
                } => {
                    let named = builder.entry_named_path(target);
                    let target = named.as_deref().unwrap_or(target);
                    target == path || recursive && written_path_reaches(target, path)
                }
                ResourceExpr::Union { alternatives } => alternatives
                    .iter()
                    .any(|resource| reaches_resource(builder, resource, recursive, path)),
                ResourceExpr::Pattern {
                    pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
                } if !recursive => effinterp_proto::glob_match(glob, path).unwrap_or(true),
                resource => source_mutation_reaches(resource, path),
            }
        }
        let reaches = |effect: &Effect, path: &str| {
            reaches_resource(
                self,
                &effect.resource,
                effect.attributes.get("recursive") == Some(&AttrValue::Bool(true)),
                path,
            )
        };
        // A write or chmod in a branch arm the lookup's own arm excludes never
        // ran before it, as for every other written-source question.
        let mode_change = self.source_writes.iter().rev().find(|write| {
            (if let Some(entries) = &write.placed_entries
                && !entries.is_empty()
            {
                entries
                    .iter()
                    .any(|entry| source_mutation_reaches(entry, path))
            } else {
                write.reaches(path)
            }) && (write.changes_identity || !write.plain_content_write)
                && !write.conditions.as_ref().is_some_and(|conditions| {
                    conditions
                        .iter()
                        .any(|condition| self.condition_is_excluded(condition))
                })
        });
        if mode_change.is_some_and(|write| write.effect.is_none()) {
            return Some(None);
        }
        let changed = mode_change
            .and_then(|write| write.effect)
            .map(|slot| slot as usize);
        let start = changed.unwrap_or(0);
        let alias_proof = |index: usize, effect: &Effect| {
            self.effects[..index].iter().find_map(|entry| {
                let ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path: name },
                } = &entry.resource
                else {
                    return None;
                };
                if entry.operation.as_str() != "filesystem.create" || !reaches(effect, name) {
                    return None;
                }
                // Recursive traversal skips symlinks inside a directory;
                // an explicitly named link is a different chmod operand.
                if effect.attributes.get("recursive") == Some(&AttrValue::Bool(true))
                    && entry.attributes.get("symlink") == Some(&AttrValue::Bool(true))
                    && effect.resource != entry.resource
                {
                    return None;
                }
                let mut target = entry.resource.clone();
                let nodes = self.follow_created_aliases_before(&mut target, index);
                (self.entry_named(&target).as_ref().unwrap_or(&target)
                    == &crate::value::fs_path_resource(path))
                    .then_some(nodes)
            })
        };
        let relevant = |(index, effect): &(usize, &Effect)| {
            effect.realm.is_host()
                && effect.operation.as_str() == "filesystem.metadata"
                && effect.attributes.get("action") == Some(&AttrValue::String("chmod".into()))
                && (reaches(effect, path) || alias_proof(*index, effect).is_some())
                && !effect
                    .condition
                    .as_ref()
                    .is_some_and(|condition| self.condition_is_excluded(condition))
        };
        let Some((index, effect)) = self
            .effects
            .iter()
            .enumerate()
            .skip(start)
            .rev()
            .find(relevant)
        else {
            if let Some(write) = mode_change
                && write.resource == crate::value::fs_path_resource(path)
                && let Some(effect) = write.effect.map(|slot| &self.effects[slot as usize])
                && let Some(AttrValue::String(mode)) = effect.attributes.get("mode")
            {
                proof.extend(&effect.provenance);
                return Some(
                    effect
                        .condition
                        .as_ref()
                        .is_none_or(|condition| self.condition_is_held(condition))
                        .then(|| crate::models::executable_permission_mode(mode, false))
                        .flatten(),
                );
            }
            return mode_change.map(|_| None);
        };
        // Permission-grant annotations are additional views of the same chmod.
        // Its spec-bearing effect states the actual mode operation.
        let (index, effect) = self
            .effects
            .iter()
            .enumerate()
            .skip(start)
            .rev()
            .filter(relevant)
            .find(|(_, candidate)| {
                candidate.execution == effect.execution
                    && candidate.attributes.contains_key("spec")
                    && candidate.provenance.iter().any(|reference| {
                        effect.provenance.contains(reference)
                            && matches!(
                                self.provenance[reference.0 as usize].kind,
                                ProvenanceKind::ModelApplication { .. }
                            )
                    })
            })
            .unwrap_or((index, effect));
        proof.extend(&effect.provenance);
        proof.extend(alias_proof(index, effect).into_iter().flatten());
        if effect
            .condition
            .as_ref()
            .is_some_and(|condition| !self.condition_is_held(condition))
        {
            return Some(None);
        }
        let Some(AttrValue::String(spec)) = effect.attributes.get("spec") else {
            return Some(None);
        };
        if !matches!(
            &effect.resource,
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { .. }
            } | ResourceExpr::Pattern {
                pattern: effinterp_proto::ResourcePattern::FsPath { .. }
            }
        ) {
            return Some(None);
        }
        if let ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
        } = &effect.resource
            && effinterp_proto::glob_match(glob, path).is_err()
        {
            return Some(None);
        }
        Some(crate::models::executable_permission_mode(
            spec,
            effect.attributes.contains_key("execute_umask"),
        ))
    }
}
