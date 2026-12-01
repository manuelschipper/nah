use super::{ProgramMode, ProgramRoleKind, program_role};

/// A shell query known to print a folder even when the folder is unresolved.
pub(crate) fn prints_path<T: AsRef<str>>(
    program: &str,
    arguments: impl Iterator<Item = Option<T>>,
) -> bool {
    let Some(role) = program_role(program, ProgramRoleKind::FolderPrinter) else {
        return false;
    };
    let arguments = arguments.collect::<Vec<_>>();
    if role.mode == Some(ProgramMode::Dirname) {
        let operands = match arguments.as_slice() {
            [Some(separator), operands @ ..] if separator.as_ref() == "--" => operands,
            operands => operands,
        };
        return matches!(operands, [operand]
            if !operand.as_ref().is_some_and(|operand| operand.as_ref().starts_with('-')));
    }
    let Some(mut arguments) = arguments
        .iter()
        .map(|word| word.as_ref().map(AsRef::as_ref))
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    if role.mode == Some(ProgramMode::OptionalOperand)
        && let [_, operand] = arguments.as_slice()
        && !operand.starts_with('-')
    {
        arguments.pop();
    }
    role.arguments.contains(&arguments.as_slice())
        // Cache-only roles retain the unresolved folder hint they had before
        // gaining a settings resolver. Mixed roles require resolved cache text.
        || (role.arguments.is_empty() && role.cache_arguments.contains(&arguments.as_slice()))
}

/// A cache query whose output is available only through its model's resolver.
pub(crate) fn prints_cache(program: &str, arguments: &[&str]) -> bool {
    program_role(program, ProgramRoleKind::FolderPrinter)
        .is_some_and(|role| role.cache_arguments.contains(&arguments))
}
