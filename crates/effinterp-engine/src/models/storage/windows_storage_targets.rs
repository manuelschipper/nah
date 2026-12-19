//! The disks, partitions and volumes Windows storage tools destroy (`format`,
//! `diskpart`, and the Storage module's `Clear-Disk`, `Format-Volume`,
//! `Initialize-Disk` and `Remove-Partition`), named once for all of them.
//!
//! A whole disk is the block device `\\.\PhysicalDriveN`: Windows numbers a
//! disk the same way in every tool, and that device path is what a raw
//! writer such as `dd of=\\.\PhysicalDrive1` names. A volume or partition is a
//! storage volume Windows manages (`WINDOWS_STORAGE_MANAGER`), named by its
//! drive letter (`D:`), its partition device (`\Device\Harddisk0\Partition2`)
//! or the selector the request gave, so destroying it is a live-volume loss.

use effinterp_proto::{AttrValue, ProvenanceRef, ResourceExpr, ResourceIdentity};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{Attrs, arg_effect, system_full};
use crate::word::Word;

/// The storage-volume manager of every Windows volume and partition.
pub(crate) const WINDOWS_STORAGE_MANAGER: &str = "windows";

/// One thing a Windows storage tool destroys, ready to be the resource of a
/// `system.storage_destroy` effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WindowsStorageTarget {
    /// A whole disk by its number, `\\.\PhysicalDriveN`.
    PhysicalDrive(u32),
    /// A volume or partition Windows manages, by the name `WINDOWS_STORAGE_MANAGER` knows it as.
    Volume(String),
}

impl WindowsStorageTarget {
    /// A disk number as Windows tools spell it: decimal digits only.
    pub(crate) fn disk_number(text: &str) -> Option<Self> {
        (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| text.parse().ok().map(Self::PhysicalDrive))
            .flatten()
    }

    /// A volume by its drive letter, written `D`, `D:` or `D:\`.
    pub(crate) fn drive_letter(text: &str) -> Option<Self> {
        let letter = text
            .strip_suffix(":\\")
            .or_else(|| text.strip_suffix(':'))
            .unwrap_or(text);
        let mut chars = letter.chars();
        match (chars.next(), chars.next()) {
            (Some(letter), None) if letter.is_ascii_alphabetic() => {
                Some(Self::Volume(format!("{}:", letter.to_ascii_uppercase())))
            }
            _ => None,
        }
    }

    /// Partition `partition` of disk `disk`, by its partition device.
    pub(crate) fn partition(disk: &str, partition: &str) -> Option<Self> {
        let digits =
            |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
        (digits(disk) && digits(partition))
            .then(|| Self::Volume(format!("\\Device\\Harddisk{disk}\\Partition{partition}")))
    }

    /// The device path a raw writer would name for a whole disk.
    pub(crate) fn physical_drive_path(&self) -> Option<String> {
        match self {
            Self::PhysicalDrive(number) => Some(format!("\\\\.\\PhysicalDrive{number}")),
            Self::Volume(_) => None,
        }
    }

    /// The `system.storage_destroy` resource and attributes for this target.
    pub(crate) fn destroy_resource(&self) -> (ResourceExpr, Attrs) {
        let mut attributes = Attrs::new();
        let identity = match self {
            Self::PhysicalDrive(_) => {
                attributes.insert("whole_device".into(), AttrValue::Bool(true));
                ResourceIdentity::BlockDevice {
                    device: self.physical_drive_path().unwrap_or_default(),
                }
            }
            Self::Volume(name) => ResourceIdentity::StorageVolume {
                manager: WINDOWS_STORAGE_MANAGER.into(),
                name: name.clone(),
            },
        };
        (ResourceExpr::Concrete { identity }, attributes)
    }
}

/// Emit what a command-line tool's destruction of `target` does: the
/// `system.storage_destroy` effect, and for a whole disk the raw write over
/// its device path that `dd of=\\.\PhysicalDriveN` would also make.
pub(super) fn destroy_windows_storage(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    target: &WindowsStorageTarget,
) {
    let (resource, attributes) = target.destroy_resource();
    arg_effect(
        builder,
        ctx,
        model_node,
        index,
        crate::models::system::STORAGE_DESTROY,
        resource,
        attributes,
    );
    if let Some(path) = target.physical_drive_path() {
        let mut attributes = Attrs::new();
        attributes.insert("raw_device".into(), AttrValue::Bool(true));
        arg_effect(
            builder,
            ctx,
            model_node,
            index,
            "filesystem.write",
            ctx.resolve_fs_word(&Word::literal(&path)),
            attributes,
        );
    }
    system_full(builder);
}
