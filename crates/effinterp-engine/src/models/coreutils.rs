//! Registration for the handwritten coreutils command models and shell stdout recovery.

use crate::models::CommandModel;

mod awk;
mod base64;
mod command_stdout;
mod cut;
mod grep;
mod inert;
mod line_editors;
mod openssl;
mod pager;
mod sort;
mod tree_search;
mod wc;
mod xxd_decode;

use awk::Awk;
use base64::Base64;
pub(crate) use command_stdout::{coreutils_stdout_value, resolved_link_stdout};
use cut::Cut;
use grep::Grep;
use inert::InertUtilities;
use line_editors::{Ed, Ex};
use openssl::OpenSsl;
use pager::Pager;
pub(crate) use pager::windows_more_causal_bindings;
use sort::Sort;
pub(crate) use sort::sort_file_operands;
use tree_search::{ACK_TREE_SEARCH, AG_TREE_SEARCH};
use wc::Wc;
pub(crate) use xxd_decode::with_xxd_decode;

/// Handwritten models registered after the declarative command models.
pub(crate) fn coreutils_models() -> Vec<Box<dyn CommandModel>> {
    vec![
        Box::new(Sort),
        Box::new(Wc),
        Box::new(Grep),
        Box::new(AG_TREE_SEARCH),
        Box::new(ACK_TREE_SEARCH),
        Box::new(Pager),
        Box::new(Base64),
        Box::new(Cut),
        Box::new(Awk),
        Box::new(InertUtilities),
        Box::new(OpenSsl),
        Box::new(Ed),
        Box::new(Ex),
    ]
}
