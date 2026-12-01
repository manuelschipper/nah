use super::{ProgramMode, ProgramRoleKind, program_role};

/// The literal executable named by a documented path lookup.
pub(crate) fn located_program<'a>(program: &str, arguments: &[&'a str]) -> Option<&'a str> {
    let role = program_role(program, ProgramRoleKind::Locator)?;
    let (&name, pattern) = arguments.split_last()?;
    let form = match role.mode {
        None => pattern,
        Some(ProgramMode::FindOption) => find_option(pattern)?,
        _ => return None,
    };
    (role.arguments.contains(&form)
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-')))
    .then_some(name)
}

/// The xcrun query may select an SDK or toolchain before its find option.
fn find_option<'a, 'b>(pattern: &'a [&'b str]) -> Option<&'a [&'b str]> {
    let (option, prefix) = pattern.split_last()?;
    let mut options = prefix.iter();
    while let Some(option) = options.next() {
        match *option {
            "--sdk" | "-sdk" | "--toolchain" | "-toolchain" => {
                options.next()?;
            }
            "-v" | "--verbose" | "-n" | "--no-cache" | "-l" | "--log" => {}
            _ => return None,
        }
    }
    Some(std::slice::from_ref(option))
}
