//! Program behavior shared by model, shell and repository analysis.
//! A name lookup alone does not establish the identity of a launched program.

pub use effinterp_model_schema::{ProgramCapability, ProgramMode, ProgramModel, ProgramRoleKind};

pub(crate) mod decoder;
pub(crate) mod folder_printer;
pub(crate) mod locator;
pub mod package_manager;

/// The mode, capabilities and argument forms a program has in one role.
pub struct ProgramRole {
    pub mode: Option<ProgramMode>,
    pub command_model: Option<ProgramModel>,
    pub arguments: &'static [&'static [&'static str]],
    pub capabilities: &'static [ProgramCapability],
    pub cache_arguments: &'static [&'static [&'static str]],
    pub package_ecosystem: Option<&'static str>,
    pub runs_project_code: bool,
}

/// Whether the exact shell basename qualifies for this capability.
pub fn shell_has_capability(program: &str, capability: ProgramCapability) -> bool {
    program_role(program, ProgramRoleKind::Shell)
        .is_some_and(|role| role.capabilities.contains(&capability))
}

/// The interpreter mode of a basename for the requested input form.
pub fn interpreter_mode(program: &str, capability: ProgramCapability) -> Option<ProgramMode> {
    let program = crate::models::versioned_python_program(program).unwrap_or(program);
    let role = program_role(program, ProgramRoleKind::Interpreter)
        .filter(|role| role.capabilities.contains(&capability))?;
    role.mode
}

/// Whether the exact wrapper basename qualifies for this capability.
pub fn wrapper_has_capability(program: &str, capability: ProgramCapability) -> bool {
    program_role(program, ProgramRoleKind::Wrapper)
        .is_some_and(|role| role.capabilities.contains(&capability))
}

include!(concat!(env!("OUT_DIR"), "/program_roles.rs"));
