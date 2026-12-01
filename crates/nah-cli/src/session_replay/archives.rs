//! Inspection of archive outputs after the replayed call has been decided.

use std::collections::BTreeMap;

use nah_effinterp::{
    AnalysisLimits, ArchiveInventory, ArchiveMember, archive_member_plan, read_archive_inventory,
};
use nah_proto::effinterp_proto::{AttrValue, Plan, ResourceExpr, ResourceIdentity, Subject};
use nah_proto::observation::PathKind;
use serde_json::{Value, json};

use crate::supplied_state::ObservationFixture;

use super::file_mutations::supplied_path_is_unchanged;

pub(super) fn export(
    plan: &Plan,
    snapshots: &BTreeMap<String, Vec<u8>>,
    state: &ObservationFixture,
    facts: &mut Value,
) {
    let mut writes = Vec::new();
    let mut comparisons = Vec::new();
    let limits = AnalysisLimits::default();
    for (index, effect) in plan.effects.iter().enumerate() {
        let snapshot = effect.attributes.get("archive_bytes_key");
        if snapshot.is_some()
            && let Some(attributes) = facts["plan"]["effects"][index]["attributes"].as_object_mut()
        {
            attributes.remove("archive_bytes_key");
        }
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = &effect.resource
        else {
            continue;
        };
        if !effect.realm.is_host() || effect.operation.as_str() != "filesystem.write" {
            continue;
        }
        if let Some(AttrValue::String(key)) = snapshot {
            let Some(archive) = snapshots
                .get(key)
                .and_then(|bytes| read_archive_inventory(bytes))
            else {
                continue;
            };
            let members: Vec<_> = archive
                .members
                .iter()
                .enumerate()
                .map(|(index, member)| {
                    let name_for_analysis = member.name.as_deref().or_else(|| {
                        (archive.format == "gzip" && archive.complete && archive.members.len() == 1)
                            .then(|| path.rsplit('/').next()?.strip_suffix(".gz"))
                            .flatten()
                    });
                    member_fact(
                        index,
                        member.name.as_deref(),
                        name_for_analysis,
                        member.bytes.as_deref(),
                    )
                })
                .collect();
            writes.push(
                json!({"effect": index, "effect_id": effect.id, "format": archive.format,
                "members_complete": archive.complete, "members": members}),
            );
            if let Some((source_path, source_kind, extra)) =
                compare(plan, index, path, &archive, state)
            {
                comparisons.push(
                    json!({"effect": index, "effect_id": effect.id, "source_path": source_path,
                    "source_kind": source_kind, "members_absent_from_source": extra}),
                );
            }
        } else if let (Some(AttrValue::String(source)), Some(AttrValue::String(name))) = (
            effect.attributes.get("archive_input_path"),
            effect.attributes.get("archive_input_name"),
        ) && !name.is_empty()
            && let Some(paths) = state.archive_source_paths(source)
        {
            let files = paths
                .into_iter()
                .filter(|path| supplied_path_is_unchanged(plan, index, path, state.platform()));
            let members: Vec<_> = files
                .filter(|entry| *entry != path)
                .take(limits.max_value_cardinality as usize)
                .enumerate()
                .filter_map(|(index, path)| {
                    let suffix = path.strip_prefix(source)?;
                    let member_name = format!("{name}{suffix}");
                    let bytes = state
                        .declared_path(path)
                        .filter(|entry| !entry.oversize)
                        .and_then(|entry| entry.contents)
                        .filter(|contents| contents.len() as u64 <= limits.max_source_bytes)
                        .map(str::as_bytes);
                    Some(member_fact(
                        index,
                        Some(&member_name),
                        Some(&member_name),
                        bytes,
                    ))
                })
                .collect();
            // One add supplies evidence for its own entries. Other calls on
            // the writer may add members to the same archive.
            writes.push(json!({"effect": index, "effect_id": effect.id, "format": "tar", "source_path": source,
                "members_complete": false, "members": members}));
        }
    }
    if !writes.is_empty() {
        facts["call_facts"]["archive_writes"] = json!(writes);
    }
    if !comparisons.is_empty() {
        facts["call_facts"]["archive_source_comparisons"] = json!(comparisons);
    }
    if !snapshots.is_empty()
        && let Some(nodes) = facts["plan"]
            .pointer_mut("/causality/graph/nodes")
            .and_then(Value::as_array_mut)
    {
        for node in nodes {
            if let Some(attributes) = node.get_mut("attributes").and_then(Value::as_object_mut) {
                attributes.remove("archive_bytes_key");
            }
        }
    }
}

fn member_fact(
    index: usize,
    name: Option<&str>,
    source_name: Option<&str>,
    bytes: Option<&[u8]>,
) -> Value {
    let mut fact = json!({"index": index, "name": name, "content_read": bytes.is_some()});
    if let Some(plan) =
        bytes.and_then(|bytes| archive_member_plan(source_name.unwrap_or(""), bytes, None))
    {
        let language = match &plan.subject {
            Subject::Shell { .. } => "shell",
            Subject::Source { language, .. } => language,
            _ => return fact,
        };
        let effects: Vec<_> = plan.effects.iter().map(|effect| json!({
            "operation": effect.operation, "resource": effect.resource, "attributes": effect.attributes,
            "modality": effect.modality,
        })).collect();
        fact["program"] = json!({"language": language, "effects": effects});
    }
    fact
}

fn compare<'a>(
    plan: &Plan,
    index: usize,
    path: &'a str,
    archive: &ArchiveInventory<'_>,
    state: &ObservationFixture,
) -> Option<(&'a str, &'static str, Vec<usize>)> {
    if !archive.complete {
        return None;
    }
    match archive.format {
        "gzip" => {
            let source = path.strip_suffix(".gz")?;
            let entry = state.declared_path(source)?;
            if entry.kind != PathKind::File
                || entry.realpath != Some(source)
                || !supplied_path_is_unchanged(plan, index, source, state.platform())
            {
                return None;
            }
            let source_bytes = entry.contents?.as_bytes();
            Some((
                source,
                "gzip_stem_file",
                extra_gzip_members(&archive.members, source_bytes)?,
            ))
        }
        "tar" => {
            let source = path.strip_suffix(".tar")?;
            let root = state.declared_path(source)?;
            if root.kind != PathKind::Directory
                || root.realpath != Some(source)
                || !supplied_path_is_unchanged(plan, index, source, state.platform())
            {
                return None;
            }
            let mut absent = Vec::new();
            let stem = source.rsplit('/').next()?;
            for (member_index, member) in archive.members.iter().enumerate() {
                let name = member.name.as_deref()?.trim_end_matches('/');
                if name == stem {
                    continue;
                }
                let relative = name.strip_prefix(stem)?.strip_prefix('/')?;
                if relative
                    .split('/')
                    .any(|part| matches!(part, "" | "." | ".."))
                {
                    return None;
                }
                let path = format!("{source}/{relative}");
                if !supplied_path_is_unchanged(plan, index, &path, state.platform()) {
                    return None;
                }
                if !state.archive_source_has_entry(source, &path, member.regular)? {
                    absent.push(member_index);
                }
            }
            Some((source, "tar_stem_directory", absent))
        }
        _ => None,
    }
}

fn extra_gzip_members(members: &[ArchiveMember<'_>], source: &[u8]) -> Option<Vec<usize>> {
    let bodies = members
        .iter()
        .map(|member| member.bytes.as_deref())
        .collect::<Option<Vec<_>>>()?;
    if bodies
        .iter()
        .try_fold(source, |rest, body| rest.strip_prefix(*body))
        .is_some_and(<[u8]>::is_empty)
    {
        return Some(Vec::new());
    }
    // A gzip member is unnamed in many gzip streams. A member is extra
    // only when the file's lines have one exact alignment to whole members.
    let lines: Vec<_> = source
        .split_inclusive(|&byte| byte == b'\n')
        .take(members.len() + 1)
        .collect();
    let mut forward = Vec::new();
    let mut wanted = lines.iter().peekable();
    for (index, body) in bodies.iter().enumerate() {
        if wanted.peek() == Some(&body) {
            wanted.next();
            forward.push(index);
        }
    }
    if wanted.next().is_some() {
        return None;
    }
    let mut wanted = lines.iter().rev().peekable();
    for (index, body) in bodies.iter().enumerate().rev() {
        if wanted.peek() == Some(&body) {
            wanted.next();
            if forward.pop() != Some(index) {
                return None;
            }
        }
    }
    let mut source_lines = lines.into_iter().peekable();
    Some(
        bodies
            .iter()
            .enumerate()
            .filter_map(|(index, body)| {
                if source_lines.peek() == Some(body) {
                    source_lines.next();
                    None
                } else {
                    Some(index)
                }
            })
            .collect(),
    )
}

/// Inline archives come from command text as marked by the engine.
pub(super) fn export_inline_archives(plan: &Plan, facts: &mut Value) {
    let archives: Vec<_> = plan
        .effects
        .iter()
        .enumerate()
        .filter_map(|(index, effect)| {
            let AttrValue::String(format) = effect.attributes.get("embedded_archive")? else {
                return None;
            };
            Some(json!({"effect": index, "effect_id": effect.id,
                "format": format, "bytes_from_command_text": true}))
        })
        .collect();
    if !archives.is_empty() {
        facts["inline_archives"] = json!(archives);
    }
}

#[cfg(test)]
mod tests;
