//! PowerShell cmdlet parameter binding: the parameter table of each modeled
//! cmdlet, and how one invocation's arguments bind to it.

use effinterp_proto::ProvenanceRef;

use crate::builder::PlanBuilder;

use super::powershell_boundary;
use super::ps_words::{PsExpansion, PsWord};

/// The declared parameter a written `-Name` resolves to.
enum Parameter {
    Switch(&'static str),
    Valued(&'static str),
}

/// One cmdlet's parameters: its switches, its value parameters, and the value
/// parameters its positional arguments bind, in position order.
pub(crate) struct Cmdlet {
    pub(crate) name: &'static str,
    pub(crate) switches: &'static [&'static str],
    pub(crate) values: &'static [&'static str],
    pub(crate) positions: &'static [&'static str],
}

/// A cmdlet whose whole effect is one filesystem access to each path it
/// binds. Its first position names that path.
pub(super) struct FileCmdlet {
    pub(super) cmdlet: Cmdlet,
    pub(super) operation: &'static str,
    pub(super) model: &'static str,
}

/// The common parameters every cmdlet binds (about_CommonParameters), with
/// the risk-mitigation switches.
const COMMON_SWITCHES: &[&str] = &["WhatIf", "Confirm", "Verbose", "Debug"];
const COMMON_VALUES: &[&str] = &[
    "ErrorAction",
    "WarningAction",
    "InformationAction",
    "ProgressAction",
    "ErrorVariable",
    "WarningVariable",
    "InformationVariable",
    "OutVariable",
    "OutBuffer",
    "PipelineVariable",
];

const ITEM_PATHS: &[&str] = &[
    "Path",
    "LiteralPath",
    "Filter",
    "Include",
    "Exclude",
    "Stream",
    "Credential",
];

pub(super) const REMOVE_ITEM: Cmdlet = Cmdlet {
    name: "Remove-Item",
    switches: &["Recurse", "Force"],
    values: ITEM_PATHS,
    positions: &["Path"],
};

const CONTENT_VALUES: &[&str] = &[
    "Path",
    "LiteralPath",
    "Value",
    "Encoding",
    "Filter",
    "Include",
    "Exclude",
    "Stream",
    "Credential",
];

pub(super) const FILE_CMDLETS: &[FileCmdlet] = &[
    FileCmdlet {
        cmdlet: Cmdlet {
            name: "Clear-Content",
            switches: &["Force", "NoNewline"],
            values: ITEM_PATHS,
            positions: &["Path"],
        },
        operation: "filesystem.write",
        model: "powershell/clear-content@v1",
    },
    FileCmdlet {
        cmdlet: Cmdlet {
            name: "Set-Content",
            switches: &["Force", "NoNewline", "PassThru", "AsByteStream"],
            values: CONTENT_VALUES,
            positions: &["Path", "Value"],
        },
        operation: "filesystem.write",
        model: "powershell/set-content@v1",
    },
    FileCmdlet {
        cmdlet: Cmdlet {
            name: "Add-Content",
            switches: &["Force", "NoNewline", "PassThru", "AsByteStream"],
            values: CONTENT_VALUES,
            positions: &["Path", "Value"],
        },
        operation: "filesystem.write",
        model: "powershell/add-content@v1",
    },
    FileCmdlet {
        cmdlet: Cmdlet {
            name: "Get-Content",
            switches: &["Force", "Raw", "Wait", "AsByteStream"],
            values: &[
                "Path",
                "LiteralPath",
                "ReadCount",
                "TotalCount",
                "Tail",
                "Delimiter",
                "Encoding",
                "Filter",
                "Include",
                "Exclude",
                "Stream",
                "Credential",
            ],
            positions: &["Path"],
        },
        operation: "filesystem.read",
        model: "powershell/get-content@v1",
    },
    FileCmdlet {
        cmdlet: Cmdlet {
            name: "Out-File",
            switches: &["Append", "Force", "NoClobber", "NoNewline"],
            values: &[
                "FilePath",
                "LiteralPath",
                "Encoding",
                "Width",
                "InputObject",
            ],
            positions: &["FilePath", "Encoding"],
        },
        operation: "filesystem.write",
        model: "powershell/out-file@v1",
    },
];

pub(super) const COPY_ITEM: Cmdlet = Cmdlet {
    name: "Copy-Item",
    switches: &["Container", "Force", "PassThru", "Recurse"],
    values: &[
        "Path",
        "LiteralPath",
        "Destination",
        "Filter",
        "Include",
        "Exclude",
        "Credential",
    ],
    positions: &["Path", "Destination"],
};

pub(super) const MOVE_ITEM: Cmdlet = Cmdlet {
    name: "Move-Item",
    switches: &["Force", "PassThru"],
    values: &[
        "Path",
        "LiteralPath",
        "Destination",
        "Filter",
        "Include",
        "Exclude",
        "Credential",
    ],
    positions: &["Path", "Destination"],
};

pub(super) const RENAME_ITEM: Cmdlet = Cmdlet {
    name: "Rename-Item",
    switches: &["Force", "PassThru"],
    values: &["Path", "LiteralPath", "NewName", "Credential"],
    positions: &["Path", "NewName"],
};

pub(super) const NEW_ITEM: Cmdlet = Cmdlet {
    name: "New-Item",
    switches: &["Force"],
    values: &["Path", "Name", "ItemType", "Value", "Target", "Credential"],
    positions: &["Path"],
};

/// The item property cmdlets, which the registry provider reads as the
/// values of a key.
pub(super) const SET_ITEM_PROPERTY: Cmdlet = Cmdlet {
    name: "Set-ItemProperty",
    switches: &["Force", "PassThru"],
    values: &[
        "Path",
        "LiteralPath",
        "Name",
        "Value",
        "Type",
        "Filter",
        "Include",
        "Exclude",
        "Credential",
    ],
    positions: &["Path", "Name", "Value"],
};

pub(super) const NEW_ITEM_PROPERTY: Cmdlet = Cmdlet {
    name: "New-ItemProperty",
    switches: &["Force"],
    values: &[
        "Path",
        "LiteralPath",
        "Name",
        "Value",
        "PropertyType",
        "Type",
        "Filter",
        "Include",
        "Exclude",
        "Credential",
    ],
    positions: &["Path", "Name"],
};

pub(super) const REMOVE_ITEM_PROPERTY: Cmdlet = Cmdlet {
    name: "Remove-ItemProperty",
    switches: &["Force"],
    values: &[
        "Path",
        "LiteralPath",
        "Name",
        "Filter",
        "Include",
        "Exclude",
        "Credential",
    ],
    positions: &["Path", "Name"],
};

/// The item cmdlets that only read: on a registry path the registry
/// provider reads them as reads of a key, which change nothing.
pub(super) const GET_ITEM: Cmdlet = Cmdlet {
    name: "Get-Item",
    switches: &["Force"],
    values: ITEM_PATHS,
    positions: &["Path"],
};

pub(super) const GET_ITEM_PROPERTY: Cmdlet = Cmdlet {
    name: "Get-ItemProperty",
    switches: &[],
    values: &[
        "Path",
        "LiteralPath",
        "Name",
        "Filter",
        "Include",
        "Exclude",
        "Credential",
    ],
    positions: &["Path", "Name"],
};

pub(super) const GET_CHILD_ITEM: Cmdlet = Cmdlet {
    name: "Get-ChildItem",
    switches: &[
        "Recurse",
        "Force",
        "Name",
        "Directory",
        "File",
        "Hidden",
        "ReadOnly",
        "System",
        "FollowSymlink",
    ],
    values: &[
        "Path",
        "LiteralPath",
        "Filter",
        "Include",
        "Exclude",
        "Depth",
        "Attributes",
    ],
    positions: &["Path", "Filter"],
};

pub(super) const TEST_PATH: Cmdlet = Cmdlet {
    name: "Test-Path",
    switches: &["IsValid"],
    values: &[
        "Path",
        "LiteralPath",
        "Filter",
        "Include",
        "Exclude",
        "PathType",
        "OlderThan",
        "NewerThan",
        "Credential",
    ],
    positions: &["Path"],
};

pub(super) const WEB_REQUEST: Cmdlet = Cmdlet {
    name: "Invoke-WebRequest",
    switches: &["UseBasicParsing", "PassThru"],
    values: &["Uri", "OutFile", "Method", "Body", "InFile", "Headers"],
    positions: &["Uri"],
};

pub(super) const COMPRESS_ARCHIVE: Cmdlet = Cmdlet {
    name: "Compress-Archive",
    switches: &["Update", "Force", "PassThru"],
    values: &["Path", "LiteralPath", "DestinationPath", "CompressionLevel"],
    positions: &["Path", "DestinationPath"],
};

pub(super) const WRITE_OUTPUT: Cmdlet = Cmdlet {
    name: "Write-Output",
    switches: &["NoEnumerate"],
    values: &["InputObject"],
    positions: &["InputObject"],
};

pub(super) const WRITE_HOST: Cmdlet = Cmdlet {
    name: "Write-Host",
    switches: &["NoNewline"],
    values: &["Object", "Separator", "ForegroundColor", "BackgroundColor"],
    positions: &["Object"],
};

pub(super) const SET_LOCATION: Cmdlet = Cmdlet {
    name: "Set-Location",
    switches: &["PassThru"],
    values: &["Path", "LiteralPath", "StackName"],
    positions: &["Path"],
};

pub(super) const START_PROCESS: Cmdlet = Cmdlet {
    name: "Start-Process",
    switches: &["Wait", "NoNewWindow", "PassThru"],
    values: &["FilePath", "ArgumentList", "WorkingDirectory"],
    positions: &["FilePath", "ArgumentList"],
};

pub(super) const SET_ALIAS: Cmdlet = Cmdlet {
    name: "Set-Alias",
    switches: &["Force", "PassThru"],
    values: &["Name", "Value", "Description", "Option", "Scope"],
    positions: &["Name", "Value"],
};

/// The parameters one invocation bound.
#[derive(Default)]
pub(crate) struct PsBoundParameters {
    switches: Vec<(&'static str, bool)>,
    values: Vec<(&'static str, Vec<String>)>,
    /// The argument word each value parameter bound, where its value is a
    /// word of its own rather than attached as `-Name:value`.
    words: Vec<(&'static str, usize)>,
    /// The `-Name:value` argument word each attached value came from.
    attached_words: Vec<(&'static str, usize)>,
    /// Positional arguments no positional parameter was left to bind.
    pub(crate) unbound: usize,
    unknown: Vec<String>,
    /// Value parameters whose word is computed rather than established text.
    /// They remain bound, but their raw source spelling is never a value a
    /// model may treat as concrete.
    unestablished: Vec<(&'static str, usize)>,
}

impl PsBoundParameters {
    /// Whether the invocation bound the parameter `name`, as a switch or a value.
    pub(crate) fn bound(&self, name: &str) -> bool {
        self.switches.iter().any(|(bound, _)| *bound == name)
            || self.values.iter().any(|(bound, _)| *bound == name)
            || self.unestablished.iter().any(|(bound, _)| *bound == name)
    }

    /// Whether the switch `name` is on: bound, and not written `-Name:$false`.
    pub(crate) fn switch(&self, name: &str) -> bool {
        self.switches
            .iter()
            .any(|(bound, value)| *bound == name && *value)
    }

    /// The index of the argument word that the value parameter `name` bound.
    pub(crate) fn word(&self, name: &str) -> Option<usize> {
        self.words
            .iter()
            .find(|(bound, _)| *bound == name)
            .map(|(_, index)| *index)
    }

    /// The index of the argument word that holds the value of `name`: its own
    /// word, or the `-Name:value` word it is attached to.
    pub(crate) fn value_word(&self, name: &str) -> Option<usize> {
        self.word(name).or_else(|| {
            self.attached_words
                .iter()
                .find(|(bound, _)| *bound == name)
                .map(|(_, index)| *index)
        })
    }

    /// Whether the cmdlet bound the word at `index` to any value parameter.
    pub(super) fn binds_word(&self, index: usize) -> bool {
        self.words
            .iter()
            .chain(&self.attached_words)
            .any(|(_, bound)| *bound == index)
    }

    /// Every value the parameter `name` bound: one, or a comma collection.
    pub(crate) fn values(&self, name: &str) -> Option<&[String]> {
        self.values
            .iter()
            .find(|(bound, _)| *bound == name)
            .map(|(_, values)| values.as_slice())
    }

    /// The single value the parameter `name` bound. A collection is an error.
    pub(crate) fn value(&self, name: &str) -> Result<Option<&str>, &'static str> {
        match self.values(name) {
            None => Ok(None),
            Some([value]) => Ok(Some(value)),
            Some(_) => Err("PowerShell parameter binds a collection"),
        }
    }

    /// The single value the parameter `name` bound where the request spells
    /// it: None where it bound none, a collection, or an expandable word or
    /// one holding `$`, whose value the analysis does not establish.
    /// `arguments` are the words the parameters were read from.
    pub(crate) fn literal_value(&self, arguments: &[PsWord], name: &str) -> Option<&str> {
        let expandable = self
            .word(name)
            .is_some_and(|index| arguments[index].expandable);
        self.value(name)
            .ok()
            .flatten()
            .filter(|value| !expandable && !value.contains('$'))
    }

    /// The paths the wildcard path parameter or `-LiteralPath` binds, and
    /// whether they expand wildcards. The two belong to different parameter
    /// sets, so binding both is an error PowerShell raises before running.
    pub(super) fn paths(&self, parameter: &str) -> Result<Option<(&[String], bool)>, &'static str> {
        match (self.values(parameter), self.values("LiteralPath")) {
            (Some(_), Some(_)) => Err("PowerShell binds a path and a literal path"),
            (Some(paths), None) => Ok(Some((paths, true))),
            (None, Some(paths)) => Ok(Some((paths, false))),
            (None, None) => Ok(None),
        }
    }

    /// Raise the boundary for positional arguments nothing bound, and return
    /// whether there were none.
    pub(super) fn complete(
        &self,
        builder: &mut PlanBuilder,
        node: ProvenanceRef,
        command: &str,
    ) -> bool {
        self.complete_reading(builder, node, command, |_, _| false)
    }

    /// As `complete`, where the cmdlet's model reads some computed values
    /// itself: `established(name, index)` says the value word at `index`,
    /// bound to `name`, is one it establishes, as a web request reads a
    /// hashtable literal's entries.
    pub(super) fn complete_reading(
        &self,
        builder: &mut PlanBuilder,
        node: ProvenanceRef,
        command: &str,
        established: impl Fn(&str, usize) -> bool,
    ) -> bool {
        if self.unbound > 0 {
            powershell_boundary(
                builder,
                node,
                &format!("PowerShell {command} has an unbound operand"),
            );
            return false;
        }
        self.unknown.is_empty()
            && self
                .unestablished
                .iter()
                .all(|(name, index)| established(name, *index))
    }

    pub(crate) fn has_unknown(&self) -> bool {
        !self.unknown.is_empty() || !self.unestablished.is_empty()
    }
}

pub(super) fn bind_cmdlet_parameters(
    builder: &mut PlanBuilder,
    node: ProvenanceRef,
    arguments: &[PsWord],
    cmdlet: &Cmdlet,
) -> Result<PsBoundParameters, &'static str> {
    let bound = read_cmdlet_parameters(arguments, cmdlet)?;
    for detail in &bound.unknown {
        powershell_boundary(builder, node, detail);
    }
    Ok(bound)
}

/// Bind one cmdlet's arguments as PowerShell does: named parameters first,
/// including `-Name:value` with the value attached, then positional arguments
/// in position order. Unknown parameters may take a value, so only earlier
/// positional bindings and explicitly named bindings are retained.
pub(crate) fn read_cmdlet_parameters(
    arguments: &[PsWord],
    cmdlet: &Cmdlet,
) -> Result<PsBoundParameters, &'static str> {
    let mut bound = PsBoundParameters::default();
    let mut positional = Vec::new();
    let mut arguments = arguments.iter().enumerate().peekable();
    let mut uncertain_position = None;
    while let Some((index, argument)) = arguments.next() {
        if argument.text == "--" && !argument.quoted {
            positional.extend(arguments);
            break;
        }
        let Some(name) = parameter_name(argument) else {
            positional.push((index, argument));
            continue;
        };
        let (name, attached) = match name.split_once(':') {
            Some((name, value)) => (name, Some(value)),
            None => (name, None),
        };
        if name == "?" && attached.is_none() {
            return Err("PowerShell cmdlet help request");
        }
        let Some(parameter) = parameter(name, cmdlet)? else {
            let detail = if attached.is_none()
                && arguments
                    .peek()
                    .is_some_and(|(_, next)| parameter_name(next).is_none())
            {
                uncertain_position.get_or_insert(index + 1);
                format!(
                    "PowerShell {} parameter name is unknown: -{name} may take operand {}",
                    cmdlet.name,
                    index + 2,
                )
            } else {
                format!(
                    "PowerShell {} parameter name is unknown: -{name}",
                    cmdlet.name
                )
            };
            bound.unknown.push(detail);
            continue;
        };
        match parameter {
            Parameter::Switch(name) => {
                let value = match attached {
                    None => true,
                    // `-Name:'$true'` passes a string, which PowerShell
                    // refuses to bind to a switch.
                    Some(_) if argument.quoted => {
                        return Err("PowerShell switch value is not a literal boolean");
                    }
                    Some(value) if value.eq_ignore_ascii_case("$true") => true,
                    Some(value) if value.eq_ignore_ascii_case("$false") => false,
                    // A bareword (`yes`, `inf`) is a string, which the binder refuses.
                    Some(value) if value.chars().all(|c| c.is_ascii_alphabetic() || c == '_') => {
                        return Err("PowerShell switch value is not a literal boolean");
                    }
                    // A switch also binds a number, zero as false
                    // (about_Parameters), so `-WhatIf:0` makes the change.
                    Some(value) if value.parse::<f64>().is_ok() => {
                        value.parse::<f64>().is_ok_and(|number| number != 0.0)
                    }
                    // `-WhatIf` only withholds the change, and a value this
                    // reader cannot settle (`-WhatIf:$dry`, `-WhatIf:0x0`)
                    // may be false: the cmdlet is read as making its change,
                    // and the statement is incomplete.
                    Some(_) if name == "WhatIf" => {
                        bound
                            .unknown
                            .push("PowerShell -WhatIf value is not a literal boolean".to_string());
                        continue;
                    }
                    Some(_) => return Err("PowerShell switch value is not a literal boolean"),
                };
                if bound.bound(name) {
                    return Err("PowerShell parameter is bound more than once");
                }
                bound.switches.push((name, value));
            }
            Parameter::Valued(name) => {
                let (value_index, value, values) = match attached {
                    Some(value) if !value.is_empty() => {
                        bound.attached_words.push((name, index));
                        (index, argument, vec![value.to_string()])
                    }
                    _ => {
                        let (index, value) = arguments
                            .next_if(|(_, value)| parameter_name(value).is_none())
                            .ok_or("PowerShell parameter has no value")?;
                        bound.words.push((name, index));
                        (index, value, value.values())
                    }
                };
                if bound.bound(name) {
                    return Err("PowerShell parameter is bound more than once");
                }
                if matches!(
                    value.expansion,
                    PsExpansion::Unestablished | PsExpansion::Subexpression
                ) {
                    bound.unestablished.push((name, value_index));
                } else {
                    bound.values.push((name, values));
                }
            }
        }
    }
    let positions = cmdlet
        .positions
        .iter()
        .copied()
        // -LiteralPath takes the place of the wildcard path parameter in its
        // own parameter set, so no positional argument binds that one.
        .filter(|name| {
            !(bound.bound(name)
                || bound.bound("LiteralPath") && matches!(*name, "Path" | "FilePath"))
        })
        .collect::<Vec<_>>();
    for (position, (index, argument)) in positional.into_iter().enumerate() {
        if uncertain_position.is_some_and(|first| index >= first) {
            break;
        }
        match positions.get(position) {
            Some(name) => {
                bound.words.push((name, index));
                if matches!(
                    argument.expansion,
                    PsExpansion::Unestablished | PsExpansion::Subexpression
                ) {
                    bound.unestablished.push((name, index));
                } else {
                    bound.values.push((name, argument.values()));
                }
            }
            None => bound.unbound += 1,
        }
    }
    Ok(bound)
}

/// Whether `argument` passes the common `-WhatIf` switch an attached value
/// (`-WhatIf:$dry`, `-wi:0`). The binder settles that value itself, reading
/// one it cannot settle as no preview, so a variable in it is never expanded
/// as a path.
pub(super) fn attached_what_if_value(argument: &PsWord) -> bool {
    parameter_name(argument)
        .and_then(|name| name.split_once(':'))
        .is_some_and(|(name, _)| {
            name.eq_ignore_ascii_case("WhatIf") || name.eq_ignore_ascii_case("wi")
        })
}

fn parameter_name(argument: &PsWord) -> Option<&str> {
    let name = argument.text.strip_prefix('-')?;
    (name.starts_with(|c: char| c.is_alphabetic() || matches!(c, '-' | '?'))
        && (!argument.quoted || !argument.leading_quote && name.contains(':')))
    .then_some(name)
}

/// The parameter a written name binds. PowerShell accepts any prefix that
/// names exactly one of the cmdlet's parameters.
fn parameter(name: &str, cmdlet: &Cmdlet) -> Result<Option<Parameter>, &'static str> {
    let name = match name.to_ascii_lowercase().as_str() {
        "wi" => "WhatIf",
        "cf" => "Confirm",
        "vb" => "Verbose",
        "db" => "Debug",
        "ea" => "ErrorAction",
        "wa" => "WarningAction",
        "infa" => "InformationAction",
        "proga" => "ProgressAction",
        "ev" => "ErrorVariable",
        "wv" => "WarningVariable",
        "iv" => "InformationVariable",
        "ov" => "OutVariable",
        "ob" => "OutBuffer",
        "pv" => "PipelineVariable",
        _ => name,
    };
    let candidates = cmdlet
        .switches
        .iter()
        .chain(COMMON_SWITCHES)
        .map(|candidate| (true, *candidate))
        .chain(
            cmdlet
                .values
                .iter()
                .chain(COMMON_VALUES)
                .map(|candidate| (false, *candidate)),
        );
    let parameter = |(switch, candidate): (bool, &'static str)| {
        if switch {
            Parameter::Switch(candidate)
        } else {
            Parameter::Valued(candidate)
        }
    };
    if let Some(exact) = candidates
        .clone()
        .find(|(_, candidate)| candidate.eq_ignore_ascii_case(name))
    {
        return Ok(Some(parameter(exact)));
    }
    let mut prefixed = candidates.filter(|(_, candidate)| {
        candidate
            .get(..name.len())
            .is_some_and(|prefix| candidate.len() > name.len() && prefix.eq_ignore_ascii_case(name))
    });
    match (prefixed.next(), prefixed.next()) {
        (Some(candidate), None) => Ok(Some(parameter(candidate))),
        (Some(_), Some(_)) => Err("PowerShell parameter name is ambiguous"),
        _ => Ok(None),
    }
}
