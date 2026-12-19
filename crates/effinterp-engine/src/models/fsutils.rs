//! Registration for filesystem utility and editor command models.

use crate::models::CommandModel;

mod dest_in_dir;
mod head_tail;
mod listed_glob_members;
mod metadata_reads;
mod named_pipes;
mod operand_requests;
mod patch_command;
mod sed;
mod tee;
mod vim_ex;

pub(crate) use dest_in_dir::{dest_in_dir, resolve_fs_pattern_in_directory};
use head_tail::HeadTail;
pub(super) use listed_glob_members::listed_glob_members;
use metadata_reads::{LsMetadata, StatMetadata};
use named_pipes::NamedPipeCreation;
pub(super) use operand_requests::requested_operand_effect;
use patch_command::PatchCommand;
use sed::Sed;
pub use sed::sed_substitution;
use tee::Tee;
pub(crate) use tee::tee_single_file_output;
pub(super) use tee::tee_truncates;
use vim_ex::VimEx;

/// The filesystem utility models in command registry order.
pub(super) fn fsutils_models() -> Vec<Box<dyn CommandModel>> {
    vec![
        Box::new(NamedPipeCreation { mknod: false }),
        Box::new(NamedPipeCreation { mknod: true }),
        Box::new(Tee),
        Box::new(HeadTail),
        Box::new(Sed),
        Box::new(LsMetadata),
        Box::new(StatMetadata),
        Box::new(PatchCommand),
        Box::new(VimEx),
    ]
}
