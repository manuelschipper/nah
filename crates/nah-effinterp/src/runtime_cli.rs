// Runtime-CLI recognition over the engine's stated control changes and
// literal launch argv.

use nah_proto::runtime::HOOK_RUNTIME_NAMES;

/// Recognizes an agent-runtime CLI invocation that reaches nah's wiring: a nah
/// state mutation or a runtime plugin mutation, which the engine's model of
/// the program states (`stated_control`), or a launch that bypasses hooks.
/// Returns the runtime's name from `HOOK_RUNTIME_NAMES`, or `"nah"` for nah
/// itself. Ordinary invocations of the same programs return `None`.
/// `managed_runtimes` are the runtimes a managed install runs Nah for here.
pub fn recognize_runtime_cli(
    executable: &str,
    argv: &[String],
    stated_control: bool,
    managed_runtimes: &[String],
) -> Option<&'static str> {
    let program = nah_proto::labels::normalized_program(executable);
    if !stated_control
        && !nah_proto::runtime_protection::runtime_launch_bypass(executable, argv, managed_runtimes)
    {
        return None;
    }
    if program == "nah" {
        Some("nah")
    } else {
        runtime_name_for_program(&program)
    }
}

/// The hook runtime name a launch executable runs, through its aliases.
fn runtime_name_for_program(program: &str) -> Option<&'static str> {
    let name = match program {
        "agy" => "antigravity",
        program => program,
    };
    HOOK_RUNTIME_NAMES
        .iter()
        .copied()
        .find(|runtime| *runtime == name)
}
