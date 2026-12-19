//! Workspace gates: dependency direction, purity, packaging, test layout and tool knowledge,
//! linked as this package's one integration test binary.

mod clippy;
mod deps;
mod git_isolation;
mod git_option_classes;
mod name_lists_ratchet;
mod one_option_grammar;
mod purity;
mod release;
mod shipped_data_has_reader;
mod test_layout;
mod tool_knowledge;
mod trajectory_surveys;
