//! How Windows tools spell a registry key: a root key name (`HKCU`,
//! `HKEY_CURRENT_USER`, ...) and the key path below it. `reg.exe`, `.reg`
//! files and the PowerShell registry provider all read these through
//! [`registry_key_resource`], after removing their own qualifiers.

use effinterp_proto::{Effect, Modality, Operation, ProvenanceRef, RegistryHive, RequestAssurance};
use effinterp_proto::{ExecutionRealm, ResourceExpr, ResourceIdentity};

use crate::builder::PlanBuilder;
use crate::models::common::Attrs;
use crate::value::unresolved_resource;

/// Sets one registry value, or creates a key.
pub(crate) const REGISTRY_WRITE: &str = "system.registry_write";
/// Removes one registry value, or a key with every key below it.
pub(crate) const REGISTRY_DELETE: &str = "system.registry_delete";

/// The hive a root key name selects, in either spelling Windows accepts and
/// any letter case: the abbreviations `reg.exe` documents (`HKLM`, `HKCU`,
/// `HKCR`, `HKU`, `HKCC`) and the registry API names (`HKEY_LOCAL_MACHINE`,
/// ...).
pub(crate) fn registry_hive(name: &str) -> Option<RegistryHive> {
    [
        ("HKCU", "HKEY_CURRENT_USER", RegistryHive::CurrentUser),
        ("HKLM", "HKEY_LOCAL_MACHINE", RegistryHive::LocalMachine),
        ("HKCR", "HKEY_CLASSES_ROOT", RegistryHive::ClassesRoot),
        ("HKU", "HKEY_USERS", RegistryHive::Users),
        ("HKCC", "HKEY_CURRENT_CONFIG", RegistryHive::CurrentConfig),
    ]
    .into_iter()
    .find(|(short, long, _)| name.eq_ignore_ascii_case(short) || name.eq_ignore_ascii_case(long))
    .map(|(_, _, hive)| hive)
}

/// The registry key that `ROOT\Sub\Key` names on this machine, or `None`
/// when the spelling names no local key: an unknown root, a doubled `\`
/// separator, or a remote `\\Machine\ROOT\...` key. A trailing `\` is
/// dropped, as `reg.exe` drops it. `/` is an ordinary character in a key
/// name, not a separator.
pub(crate) fn registry_key(text: &str) -> Option<(RegistryHive, String)> {
    if text.starts_with('\\') {
        return None;
    }
    let (root, key) = text.split_once('\\').unwrap_or((text, ""));
    let hive = registry_hive(root)?;
    let key = key.strip_suffix('\\').unwrap_or(key);
    (key.is_empty() || !key.split('\\').any(str::is_empty)).then(|| (hive, key.to_string()))
}

/// The resource for a key, or one value in it (`Some("")` for the key's
/// default value). A spelling that names no local key leaves the registry
/// target unresolved.
pub(crate) fn registry_key_resource(text: Option<&str>, value: Option<&str>) -> ResourceExpr {
    match text.and_then(registry_key) {
        Some((hive, key)) => ResourceExpr::Concrete {
            identity: ResourceIdentity::RegistryKey {
                hive,
                key,
                value: value.map(str::to_string),
            },
        },
        None => unresolved_resource("reg"),
    }
}

/// Record one registry effect on the host. `exact` says the invocation was
/// read whole, so the request is exactly what it states.
pub(crate) fn registry_effect(
    builder: &mut PlanBuilder,
    operation: &str,
    resource: ResourceExpr,
    attributes: Attrs,
    exact: bool,
    provenance: Vec<ProvenanceRef>,
) -> Option<u32> {
    builder.effect(Effect {
        id: Default::default(),
        operation: Operation::new(operation),
        resource,
        attributes,
        modality: Modality::May,
        request_assurance: if exact {
            RequestAssurance::Exact
        } else {
            RequestAssurance::Conservative
        },
        realm: ExecutionRealm::Host,
        condition: None,
        execution: Default::default(),
        provenance,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_keys_read_both_root_spellings_and_refuse_what_names_no_local_key() {
        let run = r"Software\Microsoft\Windows\CurrentVersion\Run";
        for spelled in [
            format!(r"HKCU\{run}"),
            format!(r"hkey_current_user\{run}\"),
            format!(r"HkCu\{run}"),
        ] {
            assert_eq!(
                registry_key(&spelled),
                Some((RegistryHive::CurrentUser, run.to_string())),
                "{spelled}"
            );
        }
        assert_eq!(
            registry_key("HKLM"),
            Some((RegistryHive::LocalMachine, String::new()))
        );
        assert_eq!(
            registry_key(r"HKU\S-1-5-18\a/b"),
            Some((RegistryHive::Users, "S-1-5-18\\a/b".into()))
        );
        for refused in [
            r"\\server\HKLM\Software",
            r"HKXX\Software",
            r"HKCU\Software\\Run",
            r"C:\Windows",
            "",
        ] {
            assert_eq!(registry_key(refused), None, "{refused}");
        }
    }
}
