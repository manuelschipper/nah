#![allow(clippy::disallowed_macros, clippy::disallowed_methods)]

// One integration test binary for this crate. Every file under tests/suite/
// is a module here rather than its own linked executable, which keeps each
// worktree's target/ small. Add new integration tests as modules below and run
// one module with `cargo test -p nah-corpus --test suite <module>::`.

// These tests use Unix shell and Git fixtures with Nah's real hook.
mod created_links;
#[cfg(unix)]
mod false_block_rate;
mod guard_floor;
mod guard_knowledge;
mod harness;
#[cfg(unix)]
mod hook_rows;
mod legacy_import;
mod machine_wide_folders;
mod pytest_collection;
#[cfg(unix)]
mod session_replay;
mod stale_script_launch;
mod unread_step_invariant;
mod windows_coverage;
