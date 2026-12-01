use effinterp_proto::{ProvenanceRef, ResourceExpr};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::paths::process_identity_with_cwd;
use crate::value::{SemanticValue, SemanticValueKind};
use crate::word::{Word, WordPart};

use super::command_boundaries::unmodeled;

/// With only its spelling as evidence, a program's identity is accepted for
/// a bare name or a path in a system program directory. A backslash counts as
/// a path separator here. PATH search can leave a bare name's identity unresolved.
pub(crate) fn established_program(argv0: &Word) -> bool {
    let Some(text) = argv0.as_literal() else {
        return false;
    };
    if !text.contains(['/', '\\']) {
        return true;
    }
    matches!(
        std::path::Path::new(text)
            .parent()
            .and_then(std::path::Path::to_str),
        Some("/bin" | "/sbin" | "/usr/bin" | "/usr/sbin")
    )
}

/// The command name a model dispatches on: an established program's basename,
/// or else the literal path, which names no modeled tool.
pub(crate) fn dispatch_program_name(argv0: &Word) -> Option<&str> {
    let text = argv0.as_literal()?;
    if !established_program(argv0) {
        return Some(text);
    }
    text.rsplit('/').next()
}

/// A symbolic executable directory can preserve a shared literal basename while its path
/// stays symbolic in the execution input.
pub(super) fn identify_exec_process<'a>(
    argv: &'a [Word],
    cwd_resource: Option<ResourceExpr>,
    runtime_cwd: Option<&str>,
    separators: &[char],
) -> (Option<&'a str>, Option<SemanticValue>) {
    let has_cwd_resource = cwd_resource.is_some();
    let literal_basename = match argv[0].parts.last() {
        Some(WordPart::Literal(tail)) => tail.rsplit_once(separators).map(|(_, name)| name),
        Some(WordPart::Union(alternatives)) => {
            let mut names = alternatives
                .iter()
                .map(|alternative| match alternative.parts.last() {
                    Some(WordPart::Literal(tail)) => {
                        tail.rsplit_once(separators).map(|(_, name)| name)
                    }
                    _ => None,
                });
            names
                .next()
                .flatten()
                .filter(|name| names.all(|candidate| candidate == Some(*name)))
        }
        _ => None,
    }
    .filter(|name| !name.is_empty());
    let process = argv[0].as_literal().or(literal_basename).map(|_| {
        let mut process = SemanticValue::from(ResourceExpr::Concrete {
            identity: process_identity_with_cwd(argv, cwd_resource),
        });
        if let Some(name) = literal_basename
            && let SemanticValueKind::Process { executable, .. } = &mut process.kind
        {
            *executable = name.to_string();
        }
        if !has_cwd_resource
            && runtime_cwd.is_none()
            && let SemanticValueKind::Process { cwd, .. } = &mut process.kind
        {
            *cwd = Some(Box::new(SemanticValue::parameter("cwd")));
        }
        process
    });
    (literal_basename, process)
}

/// The platform spelling selects a model while process identity keeps the executable as invoked.
pub(super) fn platform_executable_name(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    arg0: ProvenanceRef,
    name: &str,
    bare: bool,
    dialect: effinterp_proto::OsDialect,
) -> Option<String> {
    // A bare name selects its program the way the platform the command runs
    // on resolves executables.
    let cwd_path = match &ctx.cwd_resource {
        Some(ResourceExpr::Concrete {
            identity: effinterp_proto::ResourceIdentity::FsPath { path },
        }) => Some(path.as_str()),
        _ => None,
    };
    let mut platform_name = bare
        .then(|| crate::models::program_name(name, cwd_path).into_owned())
        .filter(|platform_name| *platform_name != name);
    // A Windows host runs `node.exe` as node from any cwd, including a POSIX
    // shell's, and by a path as well as by name. A Linux host may be WSL,
    // whose interop runs a Windows `.exe` found on PATH; elsewhere on Linux
    // the name is an unrelated file, whose behavior stays a boundary. On
    // macOS, the exact clipboard command can also be a local launcher spelling.
    if platform_name.is_none()
        && (bare
            && (dialect != effinterp_proto::OsDialect::Macos
                || name.eq_ignore_ascii_case("powershell.exe")
                    && crate::models::clipboard::windows_powershell_clipboard_command(ctx.argv))
            || dialect == effinterp_proto::OsDialect::Windows)
        && let Some(stem) = if dialect == effinterp_proto::OsDialect::Windows {
            crate::models::windows_executable_stem(name)
        } else {
            crate::models::exe_stem(name)
        }
    {
        if dialect != effinterp_proto::OsDialect::Windows {
            let platform = if dialect == effinterp_proto::OsDialect::Macos {
                "as a native macOS executable"
            } else {
                "outside WSL interop"
            };
            unmodeled(
                builder,
                arg0,
                &format!("no model for command {name:?} {platform}"),
            );
        }
        platform_name = Some(stem);
    }
    // A Windows host also finds a program's file without regard to case, so
    // `GIT` runs git; Linux and macOS keep the name as spelled.
    if platform_name.is_none()
        && dialect == effinterp_proto::OsDialect::Windows
        && name.bytes().any(|byte| byte.is_ascii_uppercase())
    {
        platform_name = Some(name.to_ascii_lowercase());
    }
    platform_name
}
