//! `wsl`, the Windows Subsystem for Linux launcher: runs a command inside a
//! Linux distribution on this machine.
//!
//! Realm: the command runs in the distribution's own Linux userland, stated
//! as `ExecutionRealm::Container { runtime: "wsl", name }`, where `name` is
//! the `-d`/`--distribution` operand, and `?` when it is absent or unknown:
//! which distribution is the default is host configuration this analysis
//! does not read, and no distribution name may contain `?`.
//! WSL 2 runs each distribution as an isolated instance in its utility VM, so
//! the distribution's own files (`/etc`, `/home`, `/`) are not the host's.
//! The host's drives are its exception: WSL mounts each Windows drive under
//! `/mnt/<drive letter>` (DrvFs automount), so an effect on `/mnt/c/...`
//! is also an effect on the host's `C:/...`. The model states those mounts
//! as bind mounts and projects every filesystem effect through them, as
//! `docker run -v` is projected, so host path guards see `C:/Windows` for
//! `/mnt/c/Windows`. When the analyzed host is itself a WSL distribution (its
//! working directory is a POSIX path), its drives are at the same
//! `/mnt/<drive>` paths, and the mounts map those paths to themselves.
//!
//! Working directory: `wsl` translates the caller's Windows working
//! directory to its DrvFs path (`C:\work` runs in `/mnt/c/work`); a caller
//! already under `/mnt/<drive>` keeps it. `--cd ~`, its shorthand `wsl ~`
//! (which cmd and PowerShell pass through unexpanded), a `--cd` whose text is
//! unknown, and a directory with no DrvFs path start somewhere unknown here,
//! never in the caller's directory. So is `~` itself: the distribution's
//! environment does not inherit the host's (`HOME` is the Linux account's,
//! which `-u` selects).
//!
//! Command line (Microsoft's "Basic commands for WSL"): options come first;
//! `-e`/`--exec` runs the rest as an argv without a shell, as does
//! `--shell-type none`; otherwise the rest, or everything after `--`, is
//! the command line the user's default shell runs as its `-c` script. The
//! caller hands that command line over the Windows way, each argument with
//! whitespace, a double quote or no text wrapped in double quotes, which is
//! the text the Linux shell then parses. With no command, the default shell
//! reads its script from stdin.
//!
//! Processes: the distribution shares this machine's processors and memory,
//! so unbounded process growth inside it is also stated on the host.
//!
//! Unsupported: the management verbs (`--shutdown`, `--terminate`,
//! `--unregister`, `--install`, `--export`, `--import`, `--mount`, ...) run
//! no Linux command and are stated as an unmodeled subcommand; no guard reads
//! a distribution's lifecycle. A `wsl.conf` that moves the automount root or
//! turns automount off is not read.

use effinterp_proto::{
    BoundaryClass, BoundaryReason, ContainerStorage, CoverageLevel, Domain, ExecutionEdgeKind,
    ExecutionRealm, PathPlatform, ProvenanceRef, ResourceExpr, ResourceIdentity, Subject,
};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan_detached};
use crate::models::common::{arg_node, boundary, code_execution, unrecognized_arguments_boundary};
use crate::models::container::project_bind_mount_effects;
use crate::models::subprocess::WRAP_DOMAINS;
use crate::models::{CommandModel, InvocationCtx};
use crate::nest::{Transition, word_resource};
use crate::word::Word;

/// `wsl [options] [command line]`; see the module documentation.
pub(super) struct Wsl;

/// `wsl` options that take the next word as their value, from Microsoft's
/// "Basic commands for WSL" reference. The value is always a separate word.
const WSL_VALUE_OPTIONS: &[&str] = &[
    "-d",
    "--distribution",
    "--distribution-id",
    "-u",
    "--user",
    "--cd",
    "--shell-type",
];

/// `wsl` options that manage WSL or its distributions and run no Linux
/// command. Whatever follows one is its own arguments, never a command line.
const WSL_MANAGEMENT_OPTIONS: &[&str] = &[
    "--debug-shell",
    "--export",
    "--import",
    "--import-in-place",
    "--install",
    "--manage",
    "--mount",
    "--set-default",
    "-s",
    "--set-default-version",
    "--set-version",
    "--shutdown",
    "--terminate",
    "-t",
    "--uninstall",
    "--unmount",
    "--unregister",
    "--update",
];

/// `wsl` options that only print state and run no Linux command.
const WSL_REPORT_OPTIONS: &[&str] = &["--help", "--list", "-l", "--status", "--version", "-v"];

/// A `wsl` option that runs no Linux command.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WslControl {
    /// Manages WSL or its distributions.
    Manage,
    /// Only prints state.
    Report,
}

/// How `wsl` runs what follows its options.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WslCommandMode {
    /// The default shell runs the command line as its `-c` script.
    DefaultShell,
    /// The argv runs directly (`-e`, `--exec`, `--shell-type none`).
    Exec,
}

/// Where the Linux command starts, as the options state it.
#[derive(Clone, Copy)]
enum WslStartDirectory<'a> {
    /// No option names one: the caller's directory, translated.
    Caller,
    /// `~` or `--cd ~`.
    Home,
    /// `--cd DIR`.
    Given(&'a Word),
}

/// The parsed options of one `wsl` call.
struct WslInvocation<'a> {
    command_start: usize,
    mode: WslCommandMode,
    distribution: Option<&'a Word>,
    start_directory: WslStartDirectory<'a>,
    management_verb: Option<(&'a str, WslControl)>,
    unknown: Vec<(u32, String)>,
}

impl CommandModel for Wsl {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "microsoft/wsl@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["wsl"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let invocation = parse_wsl_invocation(ctx.argv);
        if !invocation.unknown.is_empty() {
            // wsl refuses an option it does not know and runs nothing.
            unrecognized_arguments_boundary(
                builder,
                model_node,
                &WRAP_DOMAINS,
                &invocation.unknown,
            );
            return;
        }
        if let Some((verb, kind)) = invocation.management_verb {
            if kind == WslControl::Report {
                builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
            } else {
                boundary(
                    builder,
                    model_node,
                    BoundaryReason::UNMODELED_SUBCOMMAND,
                    BoundaryClass::Unmodeled,
                    &["filesystem", "process", "system"],
                    &format!("wsl {verb} manages WSL distributions and is not modeled"),
                );
            }
            return;
        }
        if !builder.is_host_realm() {
            // `wsl.exe` names the Windows launcher; from inside a container
            // or a remote host it is that realm's program, not modeled here.
            boundary(
                builder,
                model_node,
                BoundaryReason::UNMODELED_COMMAND,
                BoundaryClass::Unmodeled,
                &WRAP_DOMAINS,
                "wsl outside the host realm",
            );
            return;
        }
        let realm = ExecutionRealm::Container {
            runtime: "wsl".to_string(),
            name: invocation
                .distribution
                .and_then(Word::as_literal)
                .filter(|name| !name.is_empty())
                .unwrap_or("?")
                .to_string(),
        };
        // The host context names a Windows host even where the call has no
        // working directory, as for code a startup profile runs later.
        let host_windows = ctx.os_dialect(builder) == effinterp_proto::OsDialect::Windows
            || crate::paths::path_platform(ctx.cwd) == PathPlatform::Windows;
        let mounts = drvfs_mounts(host_windows);
        let cwd = wsl_working_directory(ctx.cwd, invocation.start_directory, host_windows);
        let rest = &ctx.argv[invocation.command_start.min(ctx.argv.len())..];
        let effect_start = builder.effects_len();
        if rest.is_empty() {
            nest_wsl_stdin_shell(builder, ctx, model_node, &realm, &mounts, cwd.as_deref());
        } else {
            let arg = arg_node(builder, ctx, invocation.command_start as u32);
            let argv_provenance =
                ctx.argv_provenance_range(builder, invocation.command_start..ctx.argv.len());
            let source = (invocation.mode == WslCommandMode::DefaultShell)
                .then(|| windows_command_line(rest))
                .flatten();
            let transition = match source {
                Some(source) => Transition::file(Subject::Shell {
                    source,
                    cwd: cwd.clone(),
                    context: Default::default(),
                })
                .kind(ExecutionEdgeKind::ContainerRealm),
                // An argument whose text is not known still reaches the
                // command; the exec reading carries it as unresolved.
                None => Transition::exec(rest.iter().map(word_resource).collect(), rest.to_vec())
                    .exec_cwd(cwd.as_deref())
                    .argv_provenance(Some(argv_provenance.as_slice()))
                    .kind(ExecutionEdgeKind::ContainerRealm),
            };
            ctx.nest.nest(
                builder,
                transition
                    .cwd(Some(wsl_cwd_resource(cwd.as_deref())), None)
                    .source_cwd(cwd.as_deref())
                    .stdin(ctx.stdin)
                    .runtime_cwd(cwd.as_deref())
                    .realm(realm.clone())
                    .mounts(mounts.clone()),
                &[model_node, arg],
                ctx.depth,
            );
        }
        project_bind_mount_effects(builder, effect_start, &realm, &mounts, &[model_node]);
        project_wsl_process_growth(builder, effect_start, &realm, model_node);
    }
}

/// Every WSL distribution runs on this machine's processors and memory, so
/// unbounded process growth inside one (a self-spawning loop or a fork bomb)
/// exhausts this computer too. The distribution's effect stays; its host
/// consequence is added beside it, with no working directory, because the
/// processes run in the distribution, not in a host folder.
fn project_wsl_process_growth(
    builder: &mut PlanBuilder,
    start: usize,
    realm: &ExecutionRealm,
    model_node: ProvenanceRef,
) {
    let growth: Vec<_> = (start..builder.effects_len())
        .filter_map(|index| builder.effect_at(index))
        .filter(|effect| {
            &effect.realm == realm
                && effect.operation.as_str() == "process.code_execution"
                && (effect.attributes.contains_key("process_growth")
                    || effect.attributes.get("source")
                        == Some(&effinterp_proto::AttrValue::String("loop".into())))
        })
        .cloned()
        .collect();
    for mut effect in growth {
        effect.realm = ExecutionRealm::Host;
        if let ResourceExpr::Concrete {
            identity: ResourceIdentity::Process { cwd, .. },
        } = &mut effect.resource
        {
            *cwd = None;
        }
        effect.provenance.push(model_node);
        builder.effect(effect);
    }
}

/// Read `wsl`'s options with the shared detached-value scanner. Options end
/// at the first command word, at `--`, or after `-e`/`--exec`; `~` among
/// them starts in the Linux home and option reading goes on after it.
fn parse_wsl_invocation(argv: &[Word]) -> WslInvocation<'_> {
    let mut invocation = WslInvocation {
        command_start: argv.len(),
        mode: WslCommandMode::DefaultShell,
        distribution: None,
        start_directory: WslStartDirectory::Caller,
        management_verb: None,
        unknown: Vec::new(),
    };
    // The scanner reads its slice's first word as the program name, so the
    // slice for options starting at `from` begins one word earlier.
    let mut from = 1;
    while from <= argv.len() {
        let offset = from - 1;
        let scanned = scan_detached(
            &argv[offset..],
            &FlagSpec {
                allow_abbreviation: false,
                value_flags: WSL_VALUE_OPTIONS,
                known_flags: &[],
            },
            true,
        );
        let at = |index: u32| offset + index as usize;
        let mut start = scanned
            .operands
            .first()
            .map_or(argv.len(), |(index, _)| at(*index));
        let mut ends_options = false;
        if let Some(dashdash) = scanned.dashdash.map(at).filter(|index| *index < start) {
            start = dashdash + 1;
            ends_options = true;
        }
        // Dashed words that take no value, in order: the first that ends
        // option reading wins, and a later one belongs to the command line.
        for (index, word) in &scanned.unknown_flags {
            let index = at(*index);
            if index >= start {
                break;
            }
            // The detached scanner reports only fully literal words.
            let Some(word) = argv[index].as_literal() else {
                invocation.unknown.push((index as u32, word.clone()));
                continue;
            };
            if matches!(word, "-e" | "--exec") {
                invocation.mode = WslCommandMode::Exec;
                start = index + 1;
                ends_options = true;
                break;
            }
            let control = if WSL_MANAGEMENT_OPTIONS.contains(&word) {
                Some(WslControl::Manage)
            } else if WSL_REPORT_OPTIONS.contains(&word) {
                Some(WslControl::Report)
            } else {
                None
            };
            if let Some(control) = control {
                invocation.management_verb = Some((word, control));
                return invocation;
            }
            if word != "--system" {
                invocation.unknown.push((index as u32, word.to_string()));
            }
        }
        for flag in scanned.flags.iter().filter(|flag| at(flag.index) < start) {
            let value = flag
                .value_index
                .map(|index| &argv[at(index)])
                .filter(|_| flag.value.is_some());
            match flag.name {
                "-d" | "--distribution" => invocation.distribution = value,
                "--cd" => {
                    if let Some(directory) = value {
                        invocation.start_directory = WslStartDirectory::Given(directory);
                    }
                }
                "--shell-type" => {
                    if value.and_then(Word::as_literal) == Some("none") {
                        invocation.mode = WslCommandMode::Exec;
                    }
                }
                _ => {}
            }
        }
        if !ends_options && argv.get(start).and_then(Word::as_literal) == Some("~") {
            invocation.start_directory = WslStartDirectory::Home;
            from = start + 1;
            continue;
        }
        invocation.command_start = start;
        return invocation;
    }
    invocation
}

/// WSL's DrvFs automount of every drive letter at `/mnt/<letter>`. On a
/// Windows host each lands on the drive's root (`C:/`); on a host that is
/// itself a WSL distribution the drives are already at those paths.
fn drvfs_mounts(host_windows: bool) -> Vec<ContainerStorage> {
    ('a'..='z')
        .map(|letter| {
            let container_path = format!("/mnt/{letter}");
            let host_path = if host_windows {
                format!("{}:/", letter.to_ascii_uppercase())
            } else {
                container_path.clone()
            };
            ContainerStorage::BindMount {
                host_path: ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path: host_path },
                },
                container_path: ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath {
                        path: container_path,
                    },
                },
                read_only: false,
            }
        })
        .collect()
}

/// The directory the Linux command starts in, or `None` when it is unknown
/// here, such as the Linux user's home.
fn wsl_working_directory(
    host_cwd: Option<&str>,
    start: WslStartDirectory,
    host_windows: bool,
) -> Option<String> {
    match start {
        WslStartDirectory::Home => None,
        // `--cd ~` is the Linux home; a path starting with `/` is a Linux
        // path; anything else must be an absolute Windows path.
        WslStartDirectory::Given(cd) => {
            let cd = cd.as_literal()?;
            if cd == "~" {
                None
            } else if cd.starts_with('/') {
                Some(effinterp_proto::normalize_path(cd, PathPlatform::Posix))
            } else {
                drvfs_path(cd)
            }
        }
        WslStartDirectory::Caller if host_windows => drvfs_path(host_cwd?),
        WslStartDirectory::Caller => host_cwd
            .filter(|cwd| drvfs_path_letter(cwd).is_some())
            .map(str::to_string),
    }
}

/// The Linux command's working directory as a resource. An unknown one is
/// the unbound `cwd` parameter: a nested shell given none would start in the
/// caller's directory, which is a host path, not the distribution's.
fn wsl_cwd_resource(cwd: Option<&str>) -> ResourceExpr {
    cwd.map_or_else(
        || ResourceExpr::Parameter { name: "cwd".into() },
        crate::value::fs_path_resource,
    )
}

/// The DrvFs path of an absolute Windows drive path: `C:\work` is
/// `/mnt/c/work`.
fn drvfs_path(windows_path: &str) -> Option<String> {
    let mut chars = windows_path.chars();
    let letter = chars.next().filter(char::is_ascii_alphabetic)?;
    if chars.next() != Some(':') {
        return None;
    }
    let rest = chars.as_str();
    if !(rest.is_empty() || rest.starts_with(['/', '\\'])) {
        return None;
    }
    let rest = rest.replace('\\', "/");
    Some(effinterp_proto::normalize_path(
        &format!("/mnt/{}/{rest}", letter.to_ascii_lowercase()),
        PathPlatform::Posix,
    ))
}

/// The drive letter of a path under `/mnt/<letter>`.
fn drvfs_path_letter(path: &str) -> Option<char> {
    let rest = path.strip_prefix("/mnt/")?;
    let mut chars = rest.chars();
    let letter = chars.next().filter(char::is_ascii_alphabetic)?;
    matches!(chars.next(), None | Some('/')).then_some(letter)
}

/// The command line a Windows caller passes for these arguments, which the
/// Linux default shell parses: each argument holding whitespace or a double
/// quote, or empty, is wrapped in double quotes with the quotes and the
/// backslashes before them escaped. `None` when an argument's text is not
/// known.
fn windows_command_line(words: &[Word]) -> Option<String> {
    let mut line = String::new();
    for word in words {
        let text = word.as_literal()?;
        if !line.is_empty() {
            line.push(' ');
        }
        if !text.is_empty() && !text.contains([' ', '\t', '\n', '"']) {
            line.push_str(text);
            continue;
        }
        line.push('"');
        let mut backslashes = 0;
        for ch in text.chars() {
            match ch {
                '\\' => backslashes += 1,
                '"' => {
                    line.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                    line.push('"');
                    backslashes = 0;
                }
                _ => {
                    line.extend(std::iter::repeat_n('\\', backslashes));
                    line.push(ch);
                    backslashes = 0;
                }
            }
        }
        line.extend(std::iter::repeat_n('\\', backslashes * 2));
        line.push('"');
    }
    Some(line)
}

/// `wsl` with no command starts the default shell, which reads its script
/// from stdin.
fn nest_wsl_stdin_shell(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    realm: &ExecutionRealm,
    mounts: &[ContainerStorage],
    cwd: Option<&str>,
) {
    let Some(source) = ctx.stdin_source(builder) else {
        // The script is unread: `wsl` itself is stated as running code
        // from stdin, as `ssh` with no command is. No distribution
        // execution is entered, so the effect stays in the caller's realm.
        code_execution(
            effinterp_proto::RequestAssurance::Conservative,
            builder,
            ctx,
            model_node,
            None,
            "stdin",
            Default::default(),
        );
        return;
    };
    let mut provenance = vec![model_node];
    provenance.extend(
        ctx.stdin
            .iter()
            .flat_map(|stdin| stdin.provenance.iter().copied()),
    );
    ctx.nest.nest(
        builder,
        Transition::file(Subject::Shell {
            source,
            cwd: cwd.map(str::to_string),
            context: Default::default(),
        })
        .kind(ExecutionEdgeKind::ContainerRealm)
        .cwd(Some(wsl_cwd_resource(cwd)), None)
        .source_cwd(cwd)
        .runtime_cwd(cwd)
        .realm(realm.clone())
        .mounts(mounts.to_vec()),
        &provenance,
        ctx.depth,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_command_line_quotes_as_a_windows_caller_does() {
        let words = |items: &[&str]| {
            items
                .iter()
                .map(|item| Word::literal(*item))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            windows_command_line(&words(&["bash", "-c", ":(){ :|:& };:"])).as_deref(),
            Some("bash -c \":(){ :|:& };:\"")
        );
        assert_eq!(
            windows_command_line(&words(&["echo", "", "a\"b", "c d\\"])).as_deref(),
            Some("echo \"\" \"a\\\"b\" \"c d\\\\\"")
        );
        assert_eq!(
            drvfs_path("C:\\workspace\\project").as_deref(),
            Some("/mnt/c/workspace/project")
        );
        assert_eq!(drvfs_path("D:/").as_deref(), Some("/mnt/d"));
        assert_eq!(drvfs_path("relative"), None);
    }
}
