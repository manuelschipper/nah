//! Filesystem guard parts in reducer attribution order.
//!
//! Their queries match engine effects. The host path reach and unresolved
//! tree delete modules use the bridge's evidence to finish those matches,
//! and filesystem block reasons explain the effects the reducer attributes.

use crate::registry::GuardDefinition;

mod disk_overwrite;
mod filesystem_block_reasons;
mod filesystem_queries;
mod fork_bomb;
mod git_discard_reach;
mod host_integrity;
mod host_path_reach;
mod permission_grants;
mod protected_tree_changes;
mod startup_changes;
mod unresolved_tree_delete;

pub(crate) use filesystem_block_reasons::{
    describes_every_filesystem_effect, filesystem_effects_reason,
};
pub(crate) use filesystem_queries::unbounded_created_link_clause;
pub use host_path_reach::{HostRule, ReachEndpoint, ReachedPath};
pub(crate) use protected_tree_changes::PROJECT_DELETE_HOST_RULE;
pub(crate) use startup_changes::startup_registry_entry_qualifies;
pub(crate) use unresolved_tree_delete::{
    delete_target_from_previous_directory, delete_target_from_program_output,
    unresolved_tree_delete,
};

/// Registers the filesystem guard parts in the reducer's attribution order.
pub(crate) fn filesystem_guard_definitions() -> Vec<GuardDefinition> {
    vec![
        host_integrity::auth_files_modify(),
        protected_tree_changes::system_files_modify(),
        protected_tree_changes::system_files_modify_unbounded_created_link(),
        protected_tree_changes::home_folder_modify(),
        protected_tree_changes::outside_workspace_delete_known_path(),
        protected_tree_changes::outside_home_delete(),
        unresolved_tree_delete::outside_workspace_delete_program_output(),
        unresolved_tree_delete::outside_workspace_delete_previous_directory(),
        unresolved_tree_delete::outside_workspace_delete_unknown_path(),
        permission_grants::permissions_weaken(),
        permission_grants::setuid_setgid(),
        host_integrity::privileged_command_shadow(),
        protected_tree_changes::project_delete(),
        protected_tree_changes::files_delete(),
        disk_overwrite::disk_overwrite_raw_device(),
        startup_changes::shell_profile_write(),
        startup_changes::startup_service_change(),
        startup_changes::startup_item_add(),
        disk_overwrite::disk_overwrite_storage_volume(),
        fork_bomb::fork_bomb(),
    ]
}
