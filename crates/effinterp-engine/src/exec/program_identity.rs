use effinterp_proto::{OsDialect, ProvenanceRef, ResourceExpr};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::paths::process_identity_with_cwd;
use crate::value::{SemanticValue, SemanticValueKind};
use crate::word::{Word, WordPart};

use super::command_boundaries::unmodeled;

/// With only its spelling as evidence, a program's identity is accepted for
/// a bare name or a path in a standard program directory of the host
/// `dialect` (`program_path_trusted`). A Windows batch file can forward to
/// another program, and PATH search can leave a bare name unresolved.
pub(crate) fn established_program(argv0: &Word, dialect: OsDialect) -> bool {
    let Some(text) = argv0.as_literal() else {
        return false;
    };
    !windows_batch_program(text, dialect)
        && (!text.contains(['/', '\\']) || program_path_trusted(text, dialect))
}

/// Whether Windows runs this spelling as a batch file whose name alone
/// cannot establish the identity of its target program.
pub(super) fn windows_batch_program(spelling: &str, dialect: OsDialect) -> bool {
    dialect == OsDialect::Windows
        && spelling
            .rsplit(['/', '\\'])
            .next()
            .is_some_and(|name| crate::models::windows_batch_stem(name).is_some())
}

/// Whether the executable at `path` lies in a standard program directory of
/// the host `dialect`: the one list Nah's excuses also read
/// (`effinterp_proto::standard_program_directory`). A backslash separates
/// the directory only on Windows, where a `/`-rooted path is a POSIX
/// spelling (Git Bash, MSYS2) judged by the POSIX list.
fn program_path_trusted(path: &str, dialect: OsDialect) -> bool {
    let windows = dialect == OsDialect::Windows;
    let spelling = if windows {
        path.replace('\\', "/")
    } else {
        path.to_owned()
    };
    let Some((directory, _)) = spelling.rsplit_once('/') else {
        return false;
    };
    let list = if windows && spelling.starts_with('/') {
        OsDialect::Unknown
    } else {
        dialect
    };
    effinterp_proto::standard_program_directory(
        if directory.is_empty() { "/" } else { directory },
        list,
        list == OsDialect::Windows,
    )
}

/// Whether a model applied to this launch may not describe the program that
/// runs, so its effects carry `UNESTABLISHED_IDENTITY_MODEL`: the spelled
/// path is not established (`established_program`: a symbolic directory, or
/// one outside the standard program directories), PATH holds a value Nah
/// cannot read at all, so no entry was searched
/// (`PathSelection::search_path_unreadable`), or the search certified an
/// executable that neither its PATH entry nor the file it links to places
/// in a standard program directory. A search that read the entries the call
/// spells and left only an inherited tail, or an entry an unread step may
/// have changed, in doubt is not doubted here: that step's own gap refuses
/// every excuse, and the launch keeps the dangers it raises alone. Windows
/// tools commonly run by a drive-qualified path outside `System32`, so such
/// a spelling is not doubted; the GNU tar Homebrew installs under its
/// stable `opt` entry is the tool its name says on macOS.
pub(super) fn launch_identity_doubted(
    argv0: &Word,
    dialect: OsDialect,
    certified: Option<&super::path_search::CertifiedPath>,
    search_path_unreadable: bool,
) -> bool {
    if search_path_unreadable {
        return true;
    }
    if let Some(selected) = certified {
        return !(program_path_trusted(&selected.entry, dialect)
            || program_path_trusted(&selected.path, dialect)
            || dialect == OsDialect::Macos
                && effinterp_proto::homebrew_gnu_tar_entry(&selected.entry, &selected.path));
    }
    !established_program(argv0, dialect) && !windows_drive_path(argv0, dialect)
}

/// A literal drive-qualified Windows spelling (`C:\tools\git.exe`).
fn windows_drive_path(argv0: &Word, dialect: OsDialect) -> bool {
    dialect == OsDialect::Windows
        && argv0.as_literal().is_some_and(|text| {
            let bytes = text.as_bytes();
            bytes.len() > 2
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && matches!(bytes[2], b'/' | b'\\')
        })
}

/// The program name a path-spelled head word gives every program it may
/// run: the name after the last separator of its final literal part, or the
/// one such name every alternative of a final choice ends in. `"$d/rm"` with
/// `d` unknown names `rm` whichever directory `d` holds, and the model is
/// selected by that name. `None` for a bare word, an empty name, or a final
/// part that is not literal. A literal path qualifies too, so callers that
/// care whether the word is exact test that first.
pub(crate) fn fixed_program_name<'a>(word: &'a Word, separators: &[char]) -> Option<&'a str> {
    match word.parts.last() {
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
    .filter(|name| !name.is_empty())
}

/// The command name a model dispatches on: an established program's basename,
/// or else the literal path, which names no modeled tool.
pub(crate) fn dispatch_program_name(argv0: &Word, dialect: OsDialect) -> Option<&str> {
    let text = argv0.as_literal()?;
    if !established_program(argv0, dialect) {
        return Some(text);
    }
    text.rsplit(['/', '\\']).next()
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
    let literal_basename = fixed_program_name(&argv[0], separators);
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
    // Then the platform's own spelling rule, which `utility_name` shares
    // (`platform_file_program`): a Windows host runs `NODE.exe` as node from
    // any cwd, by a path as well as by name. A Linux host may be WSL, whose
    // interop runs a Windows `.exe` found on PATH; elsewhere on Linux the name
    // is an unrelated file, whose behavior stays a boundary. On macOS, the
    // exact clipboard command can also be a local launcher spelling.
    if platform_name.is_none() {
        let macos_clipboard_launcher = bare
            && dialect == effinterp_proto::OsDialect::Macos
            && name.eq_ignore_ascii_case("powershell.exe")
            && crate::models::clipboard::windows_powershell_clipboard_command(ctx.argv);
        platform_name = if macos_clipboard_launcher {
            crate::models::exe_stem(name)
        } else {
            crate::models::platform_file_program(name, bare, dialect)
        };
        if platform_name.is_some() && dialect != effinterp_proto::OsDialect::Windows {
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
    }
    platform_name
}
