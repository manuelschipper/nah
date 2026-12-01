use super::{ProgramModel, ProgramRoleKind, program_role};

/// The registry ecosystem a package manager's effects name.
pub(crate) fn ecosystem(program: &str) -> Option<&'static str> {
    program_role(program, ProgramRoleKind::PackageManager)?.package_ecosystem
}

/// The ecosystem of an installer handled by the shared package-manager model.
pub(crate) fn model_ecosystem(program: &str) -> Option<&'static str> {
    let role = program_role(program, ProgramRoleKind::PackageManager)?;
    if role.command_model != Some(ProgramModel::PackageManager) {
        return None;
    }
    role.package_ecosystem
}

/// Whether the package manager can select scripts from package.json.
pub fn runs_manifest_scripts(program: &str) -> bool {
    model_ecosystem(program) == Some("npm")
}

/// Whether the package manager can run code from a project directory.
pub fn runs_project_code(program: &str) -> bool {
    program_role(program, ProgramRoleKind::PackageManager)
        .is_some_and(|role| role.runs_project_code)
}
