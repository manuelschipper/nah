use effinterp_proto::{CoverageLevel, Domain, ProvenanceRef};

use super::STORAGE_DESTROY;
use super::powershell_power::{COMMON_VALUE_PARAMETERS, bound_parameter, named_parameter};
use crate::builder::PlanBuilder;
use crate::lang::ps_statement_words;
use crate::models::storage::windows_storage_targets::WindowsStorageTarget;

/// The Storage module cmdlets that erase what a disk, partition or volume
/// holds, and how each names its target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StorageCmdlet {
    /// `Clear-Disk` removes every partition and the partition table.
    ClearDisk,
    /// `Initialize-Disk` writes a partition table over a disk Windows reads
    /// as RAW, which may still hold another system's data (a whole-disk LVM
    /// or ZFS member reads as RAW).
    InitializeDisk,
    /// `Format-Volume` writes a new, empty filesystem over a volume.
    FormatVolume,
    /// `Remove-Partition` deletes a partition and what it holds.
    RemovePartition,
}

impl StorageCmdlet {
    fn named(command: &str) -> Option<Self> {
        [
            ("Clear-Disk", Self::ClearDisk),
            ("Initialize-Disk", Self::InitializeDisk),
            ("Format-Volume", Self::FormatVolume),
            ("Remove-Partition", Self::RemovePartition),
        ]
        .into_iter()
        .find(|(name, _)| command.eq_ignore_ascii_case(name))
        .map(|(_, cmdlet)| cmdlet)
    }

    /// Parameters that select the target, then the cmdlet's other switches
    /// and value parameters (the CIM `-CimSession`, `-ThrottleLimit` and
    /// `-AsJob` included).
    fn parameters(
        self,
    ) -> (
        &'static [&'static str],
        &'static [&'static str],
        &'static [&'static str],
    ) {
        const CIM_VALUES: [&str; 2] = ["cimsession", "throttlelimit"];
        match self {
            Self::ClearDisk => (
                &[
                    "number",
                    "uniqueid",
                    "friendlyname",
                    "serialnumber",
                    "path",
                    "inputobject",
                ],
                &[
                    "removedata",
                    "removeoem",
                    "zerooutentiredisk",
                    "passthru",
                    "asjob",
                ],
                &CIM_VALUES,
            ),
            Self::InitializeDisk => (
                &[
                    "number",
                    "uniqueid",
                    "friendlyname",
                    "serialnumber",
                    "path",
                    "inputobject",
                ],
                &["passthru", "asjob"],
                &["partitionstyle", "cimsession", "throttlelimit"],
            ),
            Self::FormatVolume => (
                &[
                    "driveletter",
                    "path",
                    "objectid",
                    "filesystemlabel",
                    "partition",
                    "inputobject",
                ],
                &[
                    "full",
                    "force",
                    "compress",
                    "setintegritystreams",
                    "uselargefrs",
                    "disableheatgathering",
                    "isdax",
                    "asjob",
                ],
                &[
                    "filesystem",
                    "newfilesystemlabel",
                    "allocationunitsize",
                    "shortfilenamesupport",
                    "cimsession",
                    "throttlelimit",
                ],
            ),
            Self::RemovePartition => (
                &[
                    "disknumber",
                    "partitionnumber",
                    "diskid",
                    "offset",
                    "diskpath",
                    "driveletter",
                    "inputobject",
                ],
                &["passthru", "asjob"],
                &CIM_VALUES,
            ),
        }
    }

    /// The parameters positional values bind to, in order, in the cmdlet's
    /// default parameter set.
    fn positions(self) -> &'static [&'static str] {
        match self {
            Self::ClearDisk | Self::InitializeDisk => &["number"],
            Self::FormatVolume => &["driveletter"],
            Self::RemovePartition => &["disknumber", "partitionnumber"],
        }
    }

    /// What the selectors name, or `None` when the target is not established
    /// from literal values (a pipeline object, a variable, an offset).
    fn targets(
        self,
        selected: &[(&'static str, Vec<String>)],
    ) -> Option<Vec<WindowsStorageTarget>> {
        let values = |parameter: &str| {
            selected
                .iter()
                .find(|(name, _)| *name == parameter)
                .map(|(_, values)| values.as_slice())
        };
        let mut targets = Vec::new();
        match self {
            Self::ClearDisk | Self::InitializeDisk => {
                for (parameter, values) in selected {
                    for value in values {
                        targets.push(match *parameter {
                            "number" => WindowsStorageTarget::disk_number(value)?,
                            // A disk named another way is no device path
                            // here; it is the storage object Windows knows
                            // by that name.
                            "uniqueid" | "friendlyname" | "serialnumber" | "path" => {
                                WindowsStorageTarget::Volume(format!("disk {parameter} {value}"))
                            }
                            _ => return None,
                        });
                    }
                }
            }
            Self::FormatVolume => {
                for (parameter, values) in selected {
                    for value in values {
                        targets.push(match *parameter {
                            "driveletter" => WindowsStorageTarget::drive_letter(value)?,
                            "path" | "objectid" => WindowsStorageTarget::Volume(value.clone()),
                            "filesystemlabel" => {
                                WindowsStorageTarget::Volume(format!("volume label {value}"))
                            }
                            _ => return None,
                        });
                    }
                }
            }
            Self::RemovePartition => {
                if let Some(letters) = values("driveletter") {
                    for letter in letters {
                        targets.push(WindowsStorageTarget::drive_letter(letter)?);
                    }
                } else if let (Some([disk]), Some(partitions)) =
                    (values("disknumber"), values("partitionnumber"))
                {
                    for partition in partitions {
                        targets.push(WindowsStorageTarget::partition(disk, partition)?);
                    }
                } else {
                    // A disk by number, id or path, and the partition on it
                    // by number or starting offset: a Windows storage volume
                    // named by the selectors given.
                    let disk = [
                        ("disknumber", "disk"),
                        ("diskid", "disk id"),
                        ("diskpath", "disk path"),
                    ]
                    .into_iter()
                    .find_map(|(parameter, label)| {
                        match values(parameter)? {
                            [disk] => Some(format!("{label} {disk}")),
                            _ => None,
                        }
                    })?;
                    let (label, partitions) =
                        [("partitionnumber", "partition"), ("offset", "offset")]
                            .into_iter()
                            .find_map(|(parameter, label)| Some((label, values(parameter)?)))?;
                    for partition in partitions {
                        targets.push(WindowsStorageTarget::Volume(format!(
                            "{disk} {label} {partition}"
                        )));
                    }
                }
            }
        }
        (!targets.is_empty()).then_some(targets)
    }
}

/// Retain what a Storage module cmdlet erases (`Clear-Disk`,
/// `Initialize-Disk`, `Format-Volume`, `Remove-Partition`), then let the
/// frontend finish any statement whose arguments are not fully understood,
/// as `powershell_power` does. `-WhatIf` names no destruction. Returns
/// whether the statement was fully understood.
pub(crate) fn powershell_storage(
    builder: &mut PlanBuilder,
    source: &str,
    node: ProvenanceRef,
) -> bool {
    let source = source.trim();
    let Some(cmdlet) = source
        .split_ascii_whitespace()
        .next()
        .and_then(StorageCmdlet::named)
    else {
        return false;
    };
    if source.contains(['\n', '\r']) {
        return false;
    }
    let Ok(parsed) = ps_statement_words(source) else {
        return false;
    };
    let (selectors, switches, value_parameters) = cmdlet.parameters();
    let mut complete = parsed.redirections.is_empty();
    let mut what_if = false;
    let mut selected: Vec<(&'static str, Vec<String>)> = Vec::new();
    let mut positional = Vec::new();
    let mut words = parsed.words[1..].iter().peekable();
    while let Some(word) = words.next() {
        let Some((name, inline)) = named_parameter(word) else {
            positional.push(word);
            continue;
        };
        let name = name.to_ascii_lowercase();
        if name == "?" && inline.is_none() {
            return complete;
        }
        let candidates = selectors
            .iter()
            .chain(switches)
            .chain(value_parameters)
            .chain(COMMON_VALUE_PARAMETERS)
            .chain(&["whatif", "confirm", "verbose", "debug"])
            .copied();
        let Some(parameter) = bound_parameter(&name, candidates) else {
            complete = false;
            continue;
        };
        let is_switch = switches.contains(&parameter)
            || matches!(parameter, "whatif" | "confirm" | "verbose" | "debug");
        if is_switch {
            let on = match inline {
                None => Some(true),
                Some(value) if !word.quoted && value.eq_ignore_ascii_case("$true") => Some(true),
                Some(value) if !word.quoted && value.eq_ignore_ascii_case("$false") => Some(false),
                Some(_) => None,
            };
            complete &= on.is_some();
            if parameter == "whatif" {
                // Only an established preview names no destruction: an
                // unreadable value (`-WhatIf:0`, `-WhatIf:$dry`) may be false,
                // and the statement is then incomplete.
                what_if = on.unwrap_or(false);
            }
            continue;
        }
        let values = match inline {
            Some(value) if !word.expandable => Some(vec![value.to_string()]),
            Some(_) => None,
            None => words
                .next_if(|value| named_parameter(value).is_none())
                .filter(|value| !value.expandable)
                .map(|value| value.values()),
        };
        let Some(values) = values.filter(|values| values.iter().all(|value| !value.is_empty()))
        else {
            complete = false;
            if selectors.contains(&parameter) {
                // A selector whose value is not known names no target.
                selected.push((parameter, Vec::new()));
            }
            continue;
        };
        if selectors.contains(&parameter) {
            selected.push((parameter, values));
        }
    }
    // Positional values bind, in order, to the positions not named.
    let mut open_positions = cmdlet
        .positions()
        .iter()
        .filter(|position| !selected.iter().any(|(name, _)| name == *position))
        .collect::<Vec<_>>()
        .into_iter();
    for word in positional {
        match open_positions.next() {
            Some(&position) if !word.expandable => selected.push((position, word.values())),
            _ => complete = false,
        }
    }
    let targets = if selected.iter().any(|(_, values)| values.is_empty()) {
        None
    } else {
        cmdlet.targets(&selected)
    };
    let Some(targets) = targets else {
        return false;
    };
    for domain in ["system", "filesystem"] {
        builder.declare_coverage(Domain::new(domain), CoverageLevel::Full);
    }
    if what_if {
        return complete;
    }
    let model = builder.node(
        effinterp_proto::ProvenanceKind::ModelApplication {
            model: "system/powershell-storage@v1".into(),
        },
        &[node],
    );
    for target in targets {
        let (resource, attributes) = target.destroy_resource();
        crate::models::infrastructure::emit_with_attributes(
            builder,
            &[node, model],
            STORAGE_DESTROY,
            resource,
            attributes,
        );
    }
    complete
}
