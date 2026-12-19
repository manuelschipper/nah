use effinterp_proto::{BoundaryClass, BoundaryReason, ProvenanceRef};

use super::windows_storage_targets::{WindowsStorageTarget, destroy_windows_storage};
use crate::builder::PlanBuilder;
use crate::models::common::{
    boundary, fs_full_no_spawn, operand_effect, program_input_attrs,
    unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx};
use crate::nest::SourceResolution;

/// DiskPart's commands. A script may abbreviate a command or object word to
/// any prefix of three letters or more (`sel dis 0`, `cle`), as DiskPart
/// accepts. Only `clean`, `format` and `delete partition|volume` lose data;
/// the others list, select, describe or rearrange storage without erasing
/// it (`create` uses free space, `convert` refuses a disk that holds data).
const DISKPART_COMMANDS: [&str; 39] = [
    "active",
    "add",
    "assign",
    "attach",
    "attributes",
    "automount",
    "break",
    "clean",
    "compact",
    "convert",
    "create",
    "delete",
    "detach",
    "detail",
    "exit",
    "expand",
    "extend",
    "filesystems",
    "format",
    "gpt",
    "help",
    "import",
    "inactive",
    "list",
    "merge",
    "offline",
    "online",
    "recover",
    "rem",
    "remove",
    "repair",
    "rescan",
    "retain",
    "san",
    "select",
    "setid",
    "shrink",
    "uniqueid",
    "?",
];
const DISKPART_OBJECTS: [&str; 4] = ["disk", "partition", "volume", "vdisk"];

/// Windows `diskpart [/s SCRIPT]` runs DiskPart commands from SCRIPT, or
/// from standard input when no script is named, one per line. Each command
/// acts on the object in focus: `select disk N` focuses a disk, `select
/// partition N` a partition of it, and `select volume D|N` a volume. `clean`
/// and `clean all` erase the focused disk's partition table (all of it with
/// `all`); `format` writes a new filesystem over the focused volume or
/// partition; `delete partition` and `delete volume` remove it. A volume
/// focus leaves its disk unnamed, so a `clean` after it names the volume.
/// `select disk=0` is the same select as `select disk 0`, and `create
/// partition` or `create volume` moves the focus to the object it creates.
/// `/?` only prints help; with neither a script nor standard input DiskPart
/// waits at its prompt.
pub(super) struct Diskpart;

impl CommandModel for Diskpart {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process", "system"]
    }

    fn id(&self) -> &'static str {
        "windows/diskpart@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["diskpart", "diskpart.exe"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        fs_full_no_spawn(builder);
        let mut script = None;
        let mut unknown = Vec::new();
        let mut index = 1;
        while let Some(word) = ctx.argv.get(index) {
            let text = word.as_literal().unwrap_or("<dynamic>");
            match text.to_ascii_lowercase().as_str() {
                "/?" => return,
                "/s" if ctx.argv.get(index + 1).is_some() => {
                    script = Some(index + 1);
                    index += 1;
                }
                _ => unknown.push((index as u32, text.to_string())),
            }
            index += 1;
        }
        unrecognized_arguments_boundary(builder, model_node, &["system"], &unknown);
        let (source, origin) = match script {
            Some(file) => {
                let word = &ctx.argv[file];
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    file as u32,
                    word,
                    "filesystem.read",
                    program_input_attrs(),
                );
                let source = ctx.script_operand_path(word).and_then(|path| {
                    match ctx.resolve_source_operand(
                        builder,
                        &path,
                        crate::SourcePurpose::InvocationInput,
                    ) {
                        SourceResolution::Source { source, .. } => Some(source),
                        _ => None,
                    }
                });
                (source, file as u32)
            }
            None if ctx.stdin.is_none() => return,
            None => (ctx.stdin_source(builder), 0),
        };
        let Some(source) = source else {
            boundary(
                builder,
                model_node,
                BoundaryReason::MODEL_COVERAGE,
                BoundaryClass::Unmodeled,
                &["system"],
                "diskpart script text is not known",
            );
            return;
        };
        let reading = read_diskpart_script(&source);
        for target in &reading.destroyed {
            destroy_windows_storage(builder, ctx, model_node, origin, target);
        }
        if !reading.unknown_lines.is_empty() {
            boundary(
                builder,
                model_node,
                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                BoundaryClass::Unmodeled,
                &["system"],
                &format!(
                    "diskpart script command is not understood: {}",
                    reading.unknown_lines.join("; ")
                ),
            );
        }
    }
}

/// What a DiskPart script destroys, and the lines it could not read.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct DiskpartScriptReading {
    pub destroyed: Vec<WindowsStorageTarget>,
    pub unknown_lines: Vec<String>,
}

/// The object a DiskPart command acts on: named, or in focus but unnamed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Focus {
    Named(WindowsStorageTarget),
    Unnamed,
}

/// Read a DiskPart script line by line, following the focus each `select`
/// sets, and list what its `clean`, `format` and `delete` commands destroy.
/// A destroying command whose object is in focus but unnamed, or a select
/// whose object cannot be read, is an unknown line.
pub(crate) fn read_diskpart_script(source: &str) -> DiskpartScriptReading {
    let mut reading = DiskpartScriptReading::default();
    let mut disk: Option<Focus> = None;
    let mut partition: Option<Focus> = None;
    let mut volume: Option<Focus> = None;
    for line in source.lines() {
        let mut words = line.split_whitespace().collect::<Vec<_>>();
        // `select disk=0` spells the operand after `=` on the object word.
        if let Some((object, operand)) = words.get(1).and_then(|word| word.split_once('=')) {
            words.splice(
                1..2,
                [object, operand]
                    .into_iter()
                    .filter(|part| !part.is_empty()),
            );
        }
        let Some(&first) = words.first() else {
            continue;
        };
        let Some(command) = diskpart_word(first, &DISKPART_COMMANDS) else {
            reading.unknown_lines.push(line.trim().to_string());
            continue;
        };
        let object = words
            .get(1)
            .and_then(|word| diskpart_word(word, &DISKPART_OBJECTS));
        let operand = words.get(2).copied();
        match (command, object) {
            ("rem", _) => {}
            // A select without its operand only shows what is in focus.
            ("select", Some(_)) if operand.is_none() => {}
            ("select", Some("disk")) => {
                disk = Some(
                    operand
                        .and_then(WindowsStorageTarget::disk_number)
                        .map_or(Focus::Unnamed, Focus::Named),
                );
                partition = None;
                volume = None;
            }
            ("select", Some("partition")) => {
                partition = match (&disk, operand) {
                    (Some(Focus::Named(WindowsStorageTarget::PhysicalDrive(number))), Some(n)) => {
                        Some(
                            WindowsStorageTarget::partition(&number.to_string(), n)
                                .map_or(Focus::Unnamed, Focus::Named),
                        )
                    }
                    (Some(_), _) => Some(Focus::Unnamed),
                    (None, _) => None,
                };
                volume = None;
            }
            ("select", Some("volume")) => {
                let named = operand.and_then(|operand| {
                    WindowsStorageTarget::drive_letter(operand).or_else(|| {
                        operand
                            .bytes()
                            .all(|byte| byte.is_ascii_digit())
                            .then(|| WindowsStorageTarget::Volume(format!("Volume {operand}")))
                    })
                });
                volume = Some(named.map_or(Focus::Unnamed, Focus::Named));
                // The volume's disk and partition come into focus unnamed.
                disk = Some(Focus::Unnamed);
                partition = Some(Focus::Unnamed);
            }
            // A new partition or volume takes the focus. Its number and
            // letter are not known here, so a later destroying command names
            // nothing and stays an unknown line: had `create` failed, the
            // focus would still be the object selected before it.
            ("create", Some("partition")) if disk.is_some() => {
                partition = Some(Focus::Unnamed);
                volume = None;
            }
            ("create", Some("volume")) => {
                volume = Some(Focus::Unnamed);
                disk = Some(Focus::Unnamed);
                partition = Some(Focus::Unnamed);
            }
            ("clean", _) => match (&volume, &disk) {
                (Some(focus), _) | (None, Some(focus)) => destroy(&mut reading, focus, line),
                (None, None) => {}
            },
            ("format", _) => match (&volume, &partition) {
                (Some(focus), _) | (None, Some(focus)) => destroy(&mut reading, focus, line),
                (None, None) => {}
            },
            ("delete", Some("partition")) => {
                if let Some(focus) = &partition {
                    destroy(&mut reading, focus, line);
                }
            }
            ("delete", Some("volume")) => {
                if let Some(focus) = &volume {
                    destroy(&mut reading, focus, line);
                }
            }
            ("select" | "delete", _) => reading.unknown_lines.push(line.trim().to_string()),
            _ => {}
        }
    }
    reading
}

fn destroy(reading: &mut DiskpartScriptReading, focus: &Focus, line: &str) {
    match focus {
        Focus::Named(target) => reading.destroyed.push(target.clone()),
        Focus::Unnamed => reading.unknown_lines.push(line.trim().to_string()),
    }
}

/// The DiskPart word `word` abbreviates: itself, or the one entry it is a
/// prefix of three letters or more of.
fn diskpart_word(word: &str, words: &[&'static str]) -> Option<&'static str> {
    let word = word.to_ascii_lowercase();
    if let Some(exact) = words.iter().find(|entry| **entry == word) {
        return Some(exact);
    }
    if word.len() < 3 {
        return None;
    }
    let mut matches = words.iter().filter(|entry| entry.starts_with(&word));
    let first = matches.next()?;
    matches.next().is_none().then_some(*first)
}
