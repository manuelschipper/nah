//! cmd's `start`, which launches a program in a process of its own and,
//! without `/wait`, goes on without waiting for it:
//! `start ["TITLE"] [/b] [/i] [/min|/max] [/wait] [priority] PROGRAM ARGS`.
//! The first argument is a window title when it is quoted.

use crate::builder::PlanBuilder;

use super::{CmdWalk, CmdWord, Line, StageInput};

/// Switches `start` takes alone. `/d DIR`, `/node` and `/affinity` take a
/// value and stay outside the grammar.
const START_SWITCHES: [&str; 12] = [
    "b",
    "i",
    "min",
    "max",
    "separate",
    "shared",
    "low",
    "normal",
    "high",
    "realtime",
    "abovenormal",
    "belownormal",
];

impl CmdWalk<'_> {
    /// Launch the program `start` names, counting a launch it does not wait
    /// for as a background launch.
    pub(super) fn start_command(
        &mut self,
        builder: &mut PlanBuilder,
        operands: &[CmdWord],
    ) -> Result<(), String> {
        // A quoted word before the program is the window title, before or
        // after the switches; only the first one is.
        let mut rest = operands;
        let mut titled = false;
        let mut waits = false;
        while let Some((first, tail)) = rest.split_first() {
            if first.opens_quoted && !titled {
                titled = true;
                rest = tail;
                continue;
            }
            let Some(switch) = first
                .text()
                .and_then(|text| text.strip_prefix('/').map(str::to_ascii_lowercase))
            else {
                break;
            };
            match switch.as_str() {
                "wait" => waits = true,
                switch if START_SWITCHES.contains(&switch) => {}
                switch => return Err(format!("cmd start switch /{switch} is not modeled here")),
            }
            rest = tail;
        }
        let Some(program) = rest.first() else {
            return Err("cmd start names no program".into());
        };
        if !waits {
            self.background_launches += 1;
            if self.launches_running_batch(program) {
                self.note_background_self_launch(builder);
            }
        }
        // The started program has streams of its own, not the pipe's.
        self.collect_stage_launch = false;
        self.apply(
            builder,
            &Line {
                words: rest.to_vec(),
                redirects: Vec::new(),
            },
            StageInput::default(),
            None,
        )
    }
}
