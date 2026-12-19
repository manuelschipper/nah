//! The PowerShell registry provider, where a cmdlet's path is a registry
//! path (`HKCU:\...`, `HKLM:\...`, `Registry::HKEY_*\...`):
//! `Set-ItemProperty`, `New-ItemProperty` and `Remove-ItemProperty` on the
//! values of a key; `New-Item` creating a key; `Remove-Item`, `Copy-Item`
//! and `Move-Item` deleting, copying and moving keys; and `Get-Item`,
//! `Get-ItemProperty`, `Get-ChildItem` and `Test-Path`, which only read. On
//! any other path these cmdlets belong to another provider, and this module
//! leaves them to the caller.

use effinterp_proto::{AttrValue, ProvenanceKind, ProvenanceRef, ResourceExpr};

use crate::builder::PlanBuilder;
use crate::models::common::Attrs;
use crate::models::system::{
    REGISTRY_DELETE, REGISTRY_WRITE, registry_effect, registry_key_resource,
};
use crate::value::unresolved_resource;

use super::cmdlet_parameters::{
    COPY_ITEM, Cmdlet, GET_CHILD_ITEM, GET_ITEM, GET_ITEM_PROPERTY, MOVE_ITEM, NEW_ITEM,
    NEW_ITEM_PROPERTY, PsBoundParameters, REMOVE_ITEM, REMOVE_ITEM_PROPERTY, SET_ITEM_PROPERTY,
    TEST_PATH, bind_cmdlet_parameters, read_cmdlet_parameters,
};
use super::powershell_boundary;
use super::ps_words::PsWord;

/// The `ROOT\Key` spelling a registry provider path names, or `None` for a
/// path of another provider. PowerShell maps only the `HKCU:` and `HKLM:`
/// drives to the registry by default; a `Registry::` qualified path names
/// any root key in either spelling. PowerShell separates provider path
/// segments with `/` as well as `\`.
fn registry_provider_key(path: &str) -> Option<String> {
    let path = path.replace('/', "\\");
    if let Some((provider, rest)) = path.split_once("::") {
        return (provider.eq_ignore_ascii_case("Registry")
            || provider.eq_ignore_ascii_case("Microsoft.PowerShell.Core\\Registry"))
        .then(|| rest.to_string());
    }
    let (drive, rest) = path.split_once(':')?;
    if !(drive.eq_ignore_ascii_case("HKCU") || drive.eq_ignore_ascii_case("HKLM")) {
        return None;
    }
    // `HKCU:Key` is relative to the drive's current location, which a
    // session may have moved; only the drive root and rooted paths are known.
    let rest = match rest {
        "" => "",
        rest => rest.strip_prefix('\\')?,
    };
    Some(if rest.is_empty() {
        drive.to_string()
    } else {
        format!("{drive}\\{rest}")
    })
}

/// Whether a bound path is a registry provider path. A `Registry::` path
/// whose root is unknown still belongs to the registry provider.
fn is_registry_path(path: &str) -> bool {
    registry_provider_key(path).is_some()
}

/// What a registry provider cmdlet does to the keys it names.
enum RegistryCmdlet {
    /// Sets, creates or removes the values of a key, or creates a key.
    Property {
        operation: &'static str,
        model: &'static str,
    },
    /// `Remove-Item`: deletes each key with every key below it.
    RemoveKey,
    /// `Copy-Item` and `Move-Item`: copies each key to the destination, and
    /// a move deletes the source.
    TransferKey { moves: bool, model: &'static str },
    /// Reads keys or values and changes nothing.
    Read,
}

/// The registry provider cmdlets, by the cmdlet a command name runs.
const REGISTRY_CMDLETS: &[(&Cmdlet, RegistryCmdlet)] = &[
    (
        &SET_ITEM_PROPERTY,
        RegistryCmdlet::Property {
            operation: REGISTRY_WRITE,
            model: "powershell/set-itemproperty@v1",
        },
    ),
    (
        &NEW_ITEM_PROPERTY,
        RegistryCmdlet::Property {
            operation: REGISTRY_WRITE,
            model: "powershell/new-itemproperty@v1",
        },
    ),
    (
        &REMOVE_ITEM_PROPERTY,
        RegistryCmdlet::Property {
            operation: REGISTRY_DELETE,
            model: "powershell/remove-itemproperty@v1",
        },
    ),
    (
        &NEW_ITEM,
        RegistryCmdlet::Property {
            operation: REGISTRY_WRITE,
            model: "powershell/new-item-registry-key@v1",
        },
    ),
    (&REMOVE_ITEM, RegistryCmdlet::RemoveKey),
    (
        &COPY_ITEM,
        RegistryCmdlet::TransferKey {
            moves: false,
            model: "powershell/copy-item-registry-key@v1",
        },
    ),
    (
        &MOVE_ITEM,
        RegistryCmdlet::TransferKey {
            moves: true,
            model: "powershell/move-item-registry-key@v1",
        },
    ),
    (&GET_ITEM, RegistryCmdlet::Read),
    (&GET_ITEM_PROPERTY, RegistryCmdlet::Read),
    (&GET_CHILD_ITEM, RegistryCmdlet::Read),
    (&TEST_PATH, RegistryCmdlet::Read),
];

/// The parameters of a cmdlet only the registry provider models here.
pub(super) fn registry_read_cmdlet(command: &str) -> Option<&'static Cmdlet> {
    REGISTRY_CMDLETS
        .iter()
        .find(|(cmdlet, kind)| {
            matches!(kind, RegistryCmdlet::Read) && cmdlet.name.eq_ignore_ascii_case(command)
        })
        .map(|(cmdlet, _)| *cmdlet)
}

/// Model a registry provider cmdlet, when `command` is one this provider
/// serves and its path is a registry path. `None` leaves the command to the
/// caller; `Some` says whether the command was fully understood.
pub(super) fn registry_provider_command(
    builder: &mut PlanBuilder,
    command: &str,
    arguments: &[PsWord],
    node: ProvenanceRef,
) -> Option<bool> {
    let (cmdlet, kind) = REGISTRY_CMDLETS
        .iter()
        .find(|(cmdlet, _)| cmdlet.name.eq_ignore_ascii_case(command))?;
    let probe = read_cmdlet_parameters(arguments, cmdlet).ok()?;
    // PowerShell hands each path to its own provider. Only a command whose
    // every path, under `-Path` and `-LiteralPath` alike, is a registry path
    // belongs here whole; with any other path among them the caller's model
    // keeps that path's effects and refuses the registry ones.
    let paths = [cmdlet.positions[0], "LiteralPath"]
        .into_iter()
        .filter_map(|parameter| probe.values(parameter))
        .flatten()
        .collect::<Vec<_>>();
    if paths.is_empty() || !paths.iter().all(|path| is_registry_path(path)) {
        return None;
    }
    let bound = match bind_cmdlet_parameters(builder, node, arguments, cmdlet) {
        Ok(bound) => bound,
        Err(detail) => {
            powershell_boundary(builder, node, detail);
            return Some(false);
        }
    };
    // A computed key or value name cannot be projected as its raw source
    // spelling. Other computed parameters do not erase the established key
    // the command changes.
    if [cmdlet.positions[0], "LiteralPath", "Name"]
        .into_iter()
        .filter_map(|parameter| bound.word(parameter))
        .any(|index| arguments[index].expansion != super::ps_words::PsExpansion::Text)
    {
        return Some(false);
    }
    Some(match kind {
        RegistryCmdlet::Property { operation, model } => {
            registry_cmdlet(builder, cmdlet, operation, model, &bound, node)
        }
        RegistryCmdlet::RemoveKey => remove_registry_keys(builder, &bound, node),
        RegistryCmdlet::TransferKey { moves, model } => {
            transfer_registry_keys(builder, cmdlet, *moves, model, &bound, node)
        }
        // A read of a key or its values changes nothing.
        RegistryCmdlet::Read => match bound.paths("Path") {
            Ok(_) => bound.complete(builder, node, cmdlet.name),
            Err(detail) => {
                powershell_boundary(builder, node, detail);
                false
            }
        },
    })
}

/// The key each bound `-Path` names, `None` for one this provider does not
/// establish: a wildcard, which reaches whichever keys match it when the
/// cmdlet runs, or a path of another provider or relative to a location the
/// session may have moved.
fn bound_registry_keys(paths: &[String], wildcards: bool) -> Vec<Option<String>> {
    paths
        .iter()
        .map(|path| {
            registry_provider_key(path).filter(|_| !(wildcards && path.contains(['*', '?', '['])))
        })
        .collect()
}

/// The registry resource of a key this provider established, raising the
/// boundary that says why not where it names no known key.
fn established_key_resource(
    builder: &mut PlanBuilder,
    node: ProvenanceRef,
    command: &str,
    key: Option<&str>,
) -> ResourceExpr {
    let resource = registry_key_resource(key, None);
    if matches!(resource, ResourceExpr::Unresolved { .. }) {
        powershell_boundary(
            builder,
            node,
            &format!("PowerShell {command} registry path is not a known key"),
        );
    }
    resource
}

/// `Remove-Item` on registry keys deletes each key with its values and every
/// key below it, as `reg delete KEY` does. Without `-Recurse` PowerShell
/// first asks before removing a key that has subkeys, which the call may
/// answer; the delete is stated whole either way. `-Include`, `-Exclude`
/// and `-Filter` select keys by name, which this model does not apply: the
/// delete names every key the path does.
fn remove_registry_keys(
    builder: &mut PlanBuilder,
    bound: &PsBoundParameters,
    node: ProvenanceRef,
) -> bool {
    let command = REMOVE_ITEM.name;
    let (paths, wildcards) = match bound.paths("Path") {
        Ok(Some(paths)) => paths,
        Ok(None) => {
            powershell_boundary(builder, node, "PowerShell Remove-Item has no literal path");
            return false;
        }
        Err(detail) => {
            powershell_boundary(builder, node, detail);
            return false;
        }
    };
    if bound.switch("WhatIf") {
        return bound.complete(builder, node, command);
    }
    let mut complete = bound.complete(builder, node, command);
    let filtered = ["Include", "Exclude", "Filter"]
        .iter()
        .any(|filter| bound.bound(filter));
    if filtered {
        complete = false;
        powershell_boundary(
            builder,
            node,
            "PowerShell Remove-Item filters are not applied to the registry keys it removes",
        );
    }
    let exact = complete;
    let model = builder.node(
        ProvenanceKind::ModelApplication {
            model: "powershell/remove-item-registry-key@v1".into(),
        },
        &[node],
    );
    for key in bound_registry_keys(paths, wildcards) {
        let resource = established_key_resource(builder, node, command, key.as_deref());
        let established = !matches!(resource, ResourceExpr::Unresolved { .. });
        complete &= established;
        registry_effect(
            builder,
            REGISTRY_DELETE,
            resource,
            Attrs::new(),
            exact && established,
            vec![node, model],
        );
    }
    complete
}

/// `Copy-Item` and `Move-Item` on registry keys. The copy lands at the
/// destination key, or below it under the source key's name where the
/// destination already exists; which one is not known without the registry,
/// so the write reaches the destination with every key below it. `Copy-Item`
/// without `-Recurse` copies only the key and its values, still possibly
/// below the destination. A move also deletes each source key whole. The
/// registry provider does not copy to or from another provider, so a
/// destination this provider does not establish is an unresolved key.
fn transfer_registry_keys(
    builder: &mut PlanBuilder,
    cmdlet: &Cmdlet,
    moves: bool,
    model: &str,
    bound: &PsBoundParameters,
    node: ProvenanceRef,
) -> bool {
    let command = cmdlet.name;
    let (sources, wildcards) = match bound.paths("Path") {
        Ok(Some(paths)) => paths,
        Ok(None) => {
            powershell_boundary(
                builder,
                node,
                &format!("PowerShell {command} does not name its source"),
            );
            return false;
        }
        Err(detail) => {
            powershell_boundary(builder, node, detail);
            return false;
        }
    };
    if bound.switch("WhatIf") {
        return bound.complete(builder, node, command);
    }
    let mut complete = bound.complete(builder, node, command);
    if ["Include", "Exclude", "Filter"]
        .iter()
        .any(|filter| bound.bound(filter))
    {
        complete = false;
        powershell_boundary(
            builder,
            node,
            &format!("PowerShell {command} filters are not applied to the registry keys it copies"),
        );
    }
    let model = builder.node(
        ProvenanceKind::ModelApplication {
            model: model.into(),
        },
        &[node],
    );
    let destination = match bound.value(cmdlet.positions[1]) {
        Ok(Some(destination)) => registry_provider_key(destination),
        _ => None,
    };
    let landing = established_key_resource(builder, node, command, destination.as_deref());
    complete &= !matches!(landing, ResourceExpr::Unresolved { .. });
    registry_effect(
        builder,
        REGISTRY_WRITE,
        landing,
        [("recursive".into(), AttrValue::Bool(true))].into(),
        false,
        vec![node, model],
    );
    for key in bound_registry_keys(sources, wildcards) {
        // A source the provider does not establish is a boundary even where
        // the copy only reads it.
        let resource = established_key_resource(builder, node, command, key.as_deref());
        let established = key.is_some();
        complete &= established;
        if !moves {
            continue;
        }
        registry_effect(
            builder,
            REGISTRY_DELETE,
            resource,
            Attrs::new(),
            complete && established,
            vec![node, model],
        );
    }
    complete
}

fn registry_cmdlet(
    builder: &mut PlanBuilder,
    cmdlet: &Cmdlet,
    operation: &str,
    model: &str,
    bound: &PsBoundParameters,
    node: ProvenanceRef,
) -> bool {
    let Ok(Some((paths, wildcards))) = bound.paths("Path") else {
        powershell_boundary(
            builder,
            node,
            &format!("PowerShell {} has no single path parameter", cmdlet.name),
        );
        return false;
    };
    if bound.switch("WhatIf") {
        return bound.complete(builder, node, cmdlet.name);
    }
    let complete = bound.complete(builder, node, cmdlet.name);
    let new_key = cmdlet.name == NEW_ITEM.name;
    // New-Item creates the key `-Name` names below `-Path`; the property
    // cmdlets act on the `-Name` values of the key `-Path` names. A value
    // name this grammar cannot read leaves the effect on some value of the
    // key it does not name.
    let names: Vec<Option<&str>> = match bound.values("Name") {
        Some(names) if !new_key => names.iter().map(|name| Some(name.as_str())).collect(),
        // New-Item -Value sets the new key's default value.
        _ if new_key && bound.bound("Value") => vec![Some("")],
        _ => vec![None],
    };
    let mut attributes = Attrs::new();
    if cmdlet.name == REMOVE_ITEM_PROPERTY.name {
        // Remove-ItemProperty removes values, never the key or its subkeys.
        attributes.insert("values_only".into(), AttrValue::Bool(true));
    } else if new_key && bound.switch("Force") {
        // New-Item -Force on a key that exists replaces it whole, dropping
        // its values and every key below it.
        attributes.insert("recursive".into(), AttrValue::Bool(true));
    } else if new_key && !bound.bound("Value") {
        attributes.insert("creates_key".into(), AttrValue::Bool(true));
    }
    let child = if new_key {
        match bound.value("Name") {
            Ok(child) => child,
            Err(_) => {
                powershell_boundary(builder, node, "PowerShell New-Item binds several names");
                return false;
            }
        }
    } else {
        None
    };
    let exact = complete && bound.unbound == 0;
    let model = builder.node(
        ProvenanceKind::ModelApplication {
            model: model.into(),
        },
        &[node],
    );
    let mut understood = complete;
    for path in paths {
        let key = registry_provider_key(path);
        // A wildcard path reaches whichever keys match it when the cmdlet runs.
        let wildcard = wildcards && path.contains(['*', '?', '[']);
        // `-Name` is a provider path below `-Path`, with `/` separating its
        // segments as in `-Path`.
        let key = match (key, child) {
            (Some(key), Some(child)) => Some(format!(
                "{}\\{}",
                key.trim_end_matches('\\'),
                child.replace('/', "\\").trim_matches('\\')
            )),
            (key, _) => key,
        };
        for name in &names {
            let resource = if wildcard {
                understood = false;
                unresolved_resource("reg")
            } else {
                registry_key_resource(key.as_deref(), *name)
            };
            if matches!(resource, ResourceExpr::Unresolved { .. }) {
                understood = false;
                powershell_boundary(
                    builder,
                    node,
                    &format!(
                        "PowerShell {} registry path is not a known key",
                        cmdlet.name
                    ),
                );
            }
            registry_effect(
                builder,
                operation,
                resource,
                attributes.clone(),
                exact && !wildcard,
                vec![node, model],
            );
        }
    }
    understood
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_provider_paths_name_keys_in_reg_spelling() {
        for (path, key) in [
            (r"HKCU:\Software\Run", r"HKCU\Software\Run"),
            (r"hklm:/SOFTWARE/Run", r"hklm\SOFTWARE\Run"),
            ("HKCU:", "HKCU"),
            (r"Registry::HKEY_USERS\S-1-5-18", r"HKEY_USERS\S-1-5-18"),
            (
                r"Microsoft.PowerShell.Core\Registry::HKCU\Software",
                r"HKCU\Software",
            ),
        ] {
            assert_eq!(registry_provider_key(path).as_deref(), Some(key), "{path}");
        }
        for other in [
            r"C:\Windows",
            r"HKCU:Software",
            r"Env:\PATH",
            r"FileSystem::C:\x",
        ] {
            assert_eq!(registry_provider_key(other), None, "{other}");
        }
    }
}
